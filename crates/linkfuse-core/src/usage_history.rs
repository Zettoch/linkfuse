//! Data use of earlier days, per connection, for the History tab and "this month".
//!
//! File (strict TOML, written atomically via a temp file + rename):
//! ```toml
//! [days."2026-11-05"]
//! "Ethernet 3" = 123456789
//! ```
//! Limits: at most 256 KB, 400 days, 32 names per day and 64 different names in the whole file
//! (names that differ only in case are one name). A name must look like an adapter name (1 to 256
//! characters, no control or text-direction characters). A file that breaks a limit, doesn't
//! parse or is empty is malformed: the next write moves it to `usage-history.toml.bad` (replacing
//! an older one; if that name is taken by a folder, `.bad2` to `.bad9`) and starts a new file. It
//! is never overwritten silently.
//!
//! Writes keep the larger value when a day is written twice, so writing a day again is harmless.
//! Writing a day keeps that day's month and the 12 before it (and any later days). This goes by
//! the day written, not by the clock: a clock that jumps ahead for a moment can't wipe the
//! history. A rename drops no days.
//!
//! The tunnel's own bytes are kept under the reserved name [`TUNNEL`]. It is not a connection:
//! those bytes are already counted on the link that carried them. Readers that list
//! connections leave it out ([`History::without_tunnel`]).

use crate::clock::Date;
use crate::iface::sanitize_label;
use crate::names::key;
use crate::safe_write;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Largest file we read or write.
pub const MAX_FILE_BYTES: u64 = 256 * 1024;
/// Most days kept in the file.
pub const MAX_DAYS: usize = 400;
/// Most connections per day.
pub const MAX_NAMES_PER_DAY: usize = 32;
/// Most different connection names in the whole file (names that differ only in case are one).
/// It also bounds what the History screen lays out.
pub const MAX_NAMES: usize = 64;
/// Longest connection name (characters), as for adapter names.
pub const MAX_NAME_CHARS: usize = 256;
/// The reserved name of the tunnel's bytes (into and out of the tunnel, per day). Not a
/// connection: these bytes are also counted on the link that carried them, so they never count
/// toward a link's cap or totals. Chosen so no real adapter is likely to have it; it is a valid
/// name in both files (a quoted TOML key).
pub const TUNNEL: &str = "(LinkFuse tunnel)";

/// Whether `name` is [`TUNNEL`], with the same case rule as every name in the history.
pub fn is_tunnel(name: &str) -> bool {
    crate::names::same(name, TUNNEL)
}
/// Months kept before the current one.
const KEEP_MONTHS_BEFORE: i32 = 12;

const HEADER: &str = "# LinkFuse data use per day and connection (bytes). Written by LinkFuse.\n\n";

/// Guards every read-modify-write of the file in this process.
static LOCK: Mutex<()> = Mutex::new(());

/// Bytes used per day and connection name.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "HistoryFile", into = "HistoryFile")]
pub struct History {
    pub days: BTreeMap<Date, BTreeMap<String, u64>>,
}

/// The file as TOML sees it: dates as `YYYY-MM-DD` strings.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryFile {
    #[serde(default)]
    days: BTreeMap<String, BTreeMap<String, u64>>,
}

impl TryFrom<HistoryFile> for History {
    type Error = &'static str;

    fn try_from(f: HistoryFile) -> Result<Self, Self::Error> {
        if f.days.len() > MAX_DAYS {
            return Err("too many days");
        }
        let mut days = BTreeMap::new();
        let mut seen: HashSet<String> = HashSet::new();
        for (date_key, names) in f.days {
            let date = parse_date(&date_key).ok_or("a date doesn't parse")?;
            if names.len() > MAX_NAMES_PER_DAY {
                return Err("too many names in a day");
            }
            for n in names.keys() {
                if !valid_name(n) {
                    return Err("a name is not valid");
                }
                seen.insert(key(n));
                if seen.len() > MAX_NAMES {
                    return Err("too many different names");
                }
            }
            // Zeros are not written; drop any that were added by hand.
            let names: BTreeMap<String, u64> = names.into_iter().filter(|(_, b)| *b > 0).collect();
            if !names.is_empty() {
                days.insert(date, names);
            }
        }
        Ok(History { days })
    }
}

impl From<History> for HistoryFile {
    fn from(h: History) -> Self {
        let days = h
            .days
            .into_iter()
            .map(|(d, names)| (d.to_string(), names.into_iter().filter(|(_, b)| *b > 0).collect::<BTreeMap<_, _>>()))
            .filter(|(_, names)| !names.is_empty())
            .collect();
        HistoryFile { days }
    }
}

/// A real calendar date written exactly as `Date` writes it (so 2026-02-30 is rejected).
fn parse_date(s: &str) -> Option<Date> {
    let d = Date::parse(s)?;
    (Date::from_days(d.days()) == d).then_some(d)
}

/// Same rules as adapter names: 1 to 256 characters, nothing `sanitize_label` would replace.
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= MAX_NAME_CHARS && sanitize_label(name) == name
}

/// Why the file could not be used.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("history file could not be read: {0}")]
    Io(#[from] io::Error),
    #[error("history file is larger than 256 KB")]
    TooLarge,
    #[error("history file is malformed: {0}")]
    Malformed(&'static str),
}

/// Read the file. A missing file gives an empty history (not an error). A link is not read (an
/// `Io` error).
pub fn load(path: &Path) -> Result<History, LoadError> {
    let bytes = match safe_write::read_bounded(path, MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(History::default()),
        Err(e) if e.kind() == io::ErrorKind::FileTooLarge => return Err(LoadError::TooLarge),
        Err(e) => return Err(e.into()),
    };
    // LinkFuse always writes a header line, so an empty file is a write that didn't finish.
    if bytes.is_empty() {
        return Err(LoadError::Malformed("the file is empty"));
    }
    let text = String::from_utf8(bytes).map_err(|_| LoadError::Malformed("not UTF-8"))?;
    // The parser's message may quote the file, so it is not kept.
    toml::from_str::<History>(&text).map_err(|_| LoadError::Malformed("not valid history TOML"))
}

/// Read the file for display only. Never writes; a bad file gives an empty history and a WARN.
pub fn read(path: &Path) -> History {
    match load(path) {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(error = %e, "data use history could not be read; showing none");
            History::default()
        }
    }
}

/// Write atomically (temp file flushed to disk, then renamed into place; links are not followed,
/// see [`safe_write`]). The file always keeps
/// to the limits, so [`load`] accepts it: what breaks one is left out (see
/// [`History::keep_to_limits`]), and if the text would be over the size limit, the oldest days
/// are dropped until it fits.
pub fn save(path: &Path, history: &History) -> io::Result<()> {
    let mut h = history.clone();
    h.keep_to_limits();
    let text = loop {
        let body = toml::to_string(&h).map_err(io::Error::other)?;
        let text = format!("{HEADER}{body}");
        if text.len() as u64 <= MAX_FILE_BYTES || h.days.is_empty() {
            break text;
        }
        h.days.pop_first();
        tracing::warn!("data use history is too large; dropping the oldest day");
    };
    safe_write::write_atomic(path, text.as_bytes())
}

impl History {
    /// Add a day's use. Per name the larger value is kept, so writing a day twice is harmless.
    /// Zeros, invalid names and new names past the limits (32 a day, 64 in all) are skipped.
    /// Names are matched without regard to case; the new spelling is kept.
    pub fn record(&mut self, date: Date, used: &BTreeMap<String, u64>) {
        if parse_date(&date.to_string()) != Some(date) {
            return;
        }
        let mut known = self.name_keys();
        let day = self.days.entry(date).or_default();
        for (name, &bytes) in used {
            // TOML integers are signed 64-bit.
            let bytes = bytes.min(i64::MAX as u64);
            if bytes == 0 || !valid_name(name) {
                continue;
            }
            let k = key(name);
            let old = match day.keys().find(|n| key(n) == k).cloned() {
                Some(existing) => day.remove(&existing).unwrap_or(0),
                None if day.len() >= MAX_NAMES_PER_DAY => continue,
                None if !known.contains(&k) && known.len() >= MAX_NAMES => continue,
                None => 0,
            };
            known.insert(k);
            day.insert(name.clone(), old.max(bytes));
        }
        if day.is_empty() {
            self.days.remove(&date);
        }
    }

    /// Every name in the history, in lower case.
    fn name_keys(&self) -> HashSet<String> {
        self.days.values().flat_map(|names| names.keys()).map(|n| key(n)).collect()
    }

    /// Leave out what [`load`] would refuse: invalid dates and names, zeros, names past 32 a day
    /// or 64 in all, and the oldest days past 400. The oldest days' names come first, so new
    /// names are the ones left out, as in [`History::record`].
    fn keep_to_limits(&mut self) {
        let mut known: HashSet<String> = HashSet::new();
        self.days.retain(|date, names| {
            if parse_date(&date.to_string()) != Some(*date) {
                return false;
            }
            let mut kept = 0;
            names.retain(|n, bytes| {
                let k = key(n);
                let ok = *bytes > 0
                    && valid_name(n)
                    && kept < MAX_NAMES_PER_DAY
                    && (known.contains(&k) || known.len() < MAX_NAMES);
                if ok {
                    *bytes = (*bytes).min(i64::MAX as u64);
                    kept += 1;
                    known.insert(k);
                }
                ok
            });
            !names.is_empty()
        });
        while self.days.len() > MAX_DAYS {
            self.days.pop_first();
        }
    }

    /// Keep the month of `day` and the 12 months before it (plus anything later), and at most
    /// 400 days.
    pub fn prune(&mut self, day: Date) {
        let first = day.month_index() - KEEP_MONTHS_BEFORE;
        self.days.retain(|d, names| d.month_index() >= first && !names.is_empty());
        while self.days.len() > MAX_DAYS {
            self.days.pop_first();
        }
    }

    /// Move `from`'s use to `to` on every day (added to what `to` already has), then remove
    /// `from`. Names are matched without regard to case; `to`'s spelling is kept.
    /// The tunnel's reserved name is never renamed, nor renamed to.
    pub fn rename(&mut self, from: &str, to: &str) {
        if !valid_name(to) || is_tunnel(from) || is_tunnel(to) {
            return;
        }
        let (from_key, to_key) = (key(from), key(to));
        for names in self.days.values_mut() {
            let moved: Vec<String> = names.keys().filter(|n| key(n) == from_key).cloned().collect();
            if moved.is_empty() {
                continue;
            }
            let mut sum: u64 = moved.iter().filter_map(|n| names.remove(n)).fold(0, u64::saturating_add);
            let existing: Vec<String> = names.keys().filter(|n| key(n) == to_key).cloned().collect();
            for n in existing {
                sum = sum.saturating_add(names.remove(&n).unwrap_or(0));
            }
            names.insert(to.to_string(), sum.min(i64::MAX as u64));
        }
    }

    /// Total use per name in one month.
    pub fn month_totals(&self, year: u16, month: u8) -> BTreeMap<String, u64> {
        let mut out: BTreeMap<String, u64> = BTreeMap::new();
        for (_, names) in self.days.iter().filter(|(d, _)| d.year == year && d.month == month) {
            for (name, &bytes) in names {
                let e = out.entry(name.clone()).or_default();
                *e = e.saturating_add(bytes);
            }
        }
        out
    }

    /// The history without the tunnel's bytes ([`TUNNEL`]): connections only.
    pub fn without_tunnel(mut self) -> History {
        self.days.retain(|_, names| {
            names.retain(|n, _| !is_tunnel(n));
            !names.is_empty()
        });
        self
    }

    /// The `n` days ending with `today`, oldest first. A day with no record has an empty map.
    /// `n` is capped at 400.
    pub fn last_days(&self, today: Date, n: usize) -> Vec<(Date, BTreeMap<String, u64>)> {
        let n = n.min(MAX_DAYS) as i32;
        (0..n)
            .map(|i| {
                let d = today.add_days(i - (n - 1));
                (d, self.days.get(&d).cloned().unwrap_or_default())
            })
            .collect()
    }
}

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `usage-history.toml.bad` next to the file.
fn bad_path(path: &Path) -> PathBuf {
    path.with_extension("toml.bad")
}

/// The names a damaged file may be moved to: `.bad`, then `.bad2` to `.bad9`.
fn bad_paths(path: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    std::iter::once(bad_path(path)).chain((2..=9).map(|i| path.with_extension(format!("toml.bad{i}"))))
}

/// Load for a write. A malformed or oversized file is moved to `.bad` (or, if that fails, for
/// example because a folder has the name, `.bad2` to `.bad9`) and an empty history is returned.
/// A file that can't be read at all (a link, say), or can't be moved, is an error: nothing is
/// overwritten. Nothing is moved if the folder is a link (see [`safe_write::check_folder`]).
fn load_for_write(path: &Path) -> io::Result<History> {
    match load(path) {
        Ok(h) => Ok(h),
        Err(LoadError::Io(e)) => Err(e),
        Err(e) => {
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                safe_write::check_folder(dir)?;
            }
            let mut last = None;
            for bad in bad_paths(path) {
                match std::fs::rename(path, &bad) {
                    Ok(()) => {
                        let name = bad.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        tracing::warn!(error = %e, file = %name, "data use history was damaged and moved aside; starting a new one");
                        return Ok(History::default());
                    }
                    Err(err) => last = Some(err),
                }
            }
            tracing::warn!(error = %e, "data use history is damaged and could not be moved aside; leaving it as it is");
            Err(last.unwrap_or_else(|| io::Error::other("could not move the damaged history file")))
        }
    }
}

/// Write one finished day's use (`used` by name), keeping the larger value per name. Then keep
/// only `date`'s month and the 12 before it (and any later days).
///
/// Pruning goes by `date`, never by the clock: if the clock jumps ahead, the real day that ends
/// at that moment is written and nothing older is lost. Only a clock that stays wrong past the
/// end of a wrong day writes that day and prunes by it.
///
/// A `date` that isn't a real date (2026-02-31, say, from a hand-edited `usage.toml`) writes
/// nothing.
pub fn append_day(path: &Path, date: Date, used: &BTreeMap<String, u64>) -> io::Result<()> {
    if Date::from_days(date.days()) != date {
        tracing::warn!("not a real date; not saved to the data use history");
        return Ok(());
    }
    let _guard = lock();
    let mut h = load_for_write(path)?;
    h.record(date, used);
    h.prune(date);
    save(path, &h)
}

/// Move every day's use of `from` to `to` in the file (after a cap followed a phone). Without a
/// file there is nothing to move, and no file is created. Nothing is pruned: a rename adds no
/// days or names, so the file stays within the limits.
pub fn rename_in_file(path: &Path, from: &str, to: &str) -> io::Result<()> {
    let _guard = lock();
    if !path.exists() {
        return Ok(());
    }
    let mut h = load_for_write(path)?;
    h.rename(from, to);
    save(path, &h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reserved_name_matches_like_other_names_and_is_never_renamed() {
        // The same case rule as every history name (full Unicode lower case): the Kelvin sign
        // lower-cases to "k".
        assert!(is_tunnel("(Lin\u{212A}Fuse TUNNEL)"));
        assert!(is_tunnel("(linkfuse tunnel)") && !is_tunnel("tunnel"));
        let mut h = History::default();
        h.record(d(2026, 11, 5), &used(&[("phone", 10), (TUNNEL, 4)]));
        let before = h.clone();
        h.rename(TUNNEL, "phone");
        h.rename("phone", TUNNEL);
        h.rename("phone", "(LINKFUSE TUNNEL)");
        assert_eq!(h, before, "the tunnel's bytes never move to a connection, nor the other way");
    }

    #[test]
    fn the_tunnel_is_not_a_connection() {
        let mut h = History::default();
        assert!(valid_name(TUNNEL));
        h.record(d(2026, 11, 5), &used(&[("phone", 10), ("tunnel", 2), ("(linkfuse TUNNEL)", 4)]));
        h.record(d(2026, 11, 6), &used(&[(TUNNEL, 3)]));
        let links = h.clone().without_tunnel();
        assert_eq!(
            links.days,
            BTreeMap::from([(d(2026, 11, 5), used(&[("phone", 10), ("tunnel", 2)]))]),
            "the tunnel-only day is gone; an adapter called just \"tunnel\" stays"
        );
        assert_eq!(h.month_totals(2026, 11).get(TUNNEL), Some(&3));

        // The strict file format takes the name (spaces, parentheses) and gives it back.
        let path = tmp_path("tunnel-name");
        append_day(&path, d(2026, 11, 7), &used(&[(TUNNEL, 9)])).expect("append");
        assert_eq!(load(&path).expect("strict load").days[&d(2026, 11, 7)], used(&[(TUNNEL, 9)]));
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }

    fn d(year: u16, month: u8, day: u8) -> Date {
        Date { year, month, day }
    }

    fn used(items: &[(&str, u64)]) -> BTreeMap<String, u64> {
        items.iter().map(|(n, b)| (n.to_string(), *b)).collect()
    }

    fn tmp_path(name: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!("linkfuse-usage-history-test-{}-{name}", std::process::id()))
            .join("usage-history.toml")
    }

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().expect("dir")).expect("mkdir");
        std::fs::write(p, text).expect("write");
    }

    fn cleanup(p: &Path) {
        let _ = std::fs::remove_dir_all(p.parent().expect("dir"));
    }

    fn malformed(p: &Path) -> bool {
        matches!(load(p), Err(LoadError::Malformed(_) | LoadError::TooLarge))
    }

    #[test]
    fn save_and_load_round_trip() {
        let p = tmp_path("roundtrip");
        let mut h = History::default();
        h.record(d(2026, 11, 5), &used(&[("Ethernet 3", 123_456_789), ("Wi-Fi", 7)]));
        h.record(d(2026, 11, 6), &used(&[("Ethernet 3", 1)]));
        save(&p, &h).expect("save");
        let text = std::fs::read_to_string(&p).expect("read");
        assert!(text.starts_with('#'), "header comment");
        assert!(text.contains("[days.2026-11-05]") || text.contains("[days.\"2026-11-05\"]"), "{text}");
        assert_eq!(load(&p).expect("load"), h);
        assert!(!p.with_extension("toml.tmp").exists(), "temp file renamed away");
        cleanup(&p);
    }

    #[test]
    fn hand_written_file_loads() {
        let p = tmp_path("hand");
        write(&p, "# c\n[days.\"2026-11-05\"]\n\"Ethernet 3\" = 123456789\n");
        let h = load(&p).expect("load");
        assert_eq!(h.days.get(&d(2026, 11, 5)), Some(&used(&[("Ethernet 3", 123_456_789)])));
        cleanup(&p);
    }

    #[test]
    fn each_limit_makes_the_file_malformed() {
        let p = tmp_path("limits");

        write(&p, &"#".repeat(MAX_FILE_BYTES as usize + 1));
        assert!(matches!(load(&p), Err(LoadError::TooLarge)), "size");

        let mut text = String::new();
        let mut day = d(2025, 1, 1);
        for _ in 0..=MAX_DAYS {
            text.push_str(&format!("[days.\"{day}\"]\nx = 1\n"));
            day = day.add_days(1);
        }
        write(&p, &text);
        assert!(malformed(&p), "too many days");

        let mut text = String::from("[days.\"2026-11-05\"]\n");
        for i in 0..=MAX_NAMES_PER_DAY {
            text.push_str(&format!("\"n{i}\" = 1\n"));
        }
        write(&p, &text);
        assert!(malformed(&p), "too many names");

        write(&p, &format!("[days.\"2026-11-05\"]\n\"{}\" = 1\n", "a".repeat(MAX_NAME_CHARS + 1)));
        assert!(malformed(&p), "long name");
        write(&p, &format!("[days.\"2026-11-05\"]\n\"{}\" = 1\n", "a".repeat(MAX_NAME_CHARS)));
        assert!(load(&p).is_ok(), "256 characters is fine");
        write(&p, "[days.\"2026-11-05\"]\n\"a\\u202Eb\" = 1\n");
        assert!(malformed(&p), "text-direction character");
        write(&p, "[days.\"2026-11-05\"]\n\"\" = 1\n");
        assert!(malformed(&p), "empty name");

        for bad in ["2026-13-01", "2026-02-30", "26-11-05", "yesterday", "2026-11-5"] {
            write(&p, &format!("[days.\"{bad}\"]\nx = 1\n"));
            assert!(malformed(&p), "bad date key {bad}");
        }

        write(&p, "other = 1\n");
        assert!(malformed(&p), "unknown field");
        write(&p, "[days.\"2026-11-05\"]\nx = -1\n");
        assert!(malformed(&p), "negative value");
        write(&p, "[days.\"2026-11-05\"]\nx = \"1\"\n");
        assert!(malformed(&p), "string value");
        cleanup(&p);
    }

    #[test]
    fn size_and_day_limits_are_inclusive() {
        let p = tmp_path("edges");

        // Exactly 256 KB is read; one byte more is too large.
        let mut text = String::from("[days.\"2026-11-05\"]\nx = 1\n");
        text.push_str(&"#".repeat(MAX_FILE_BYTES as usize - text.len()));
        assert_eq!(text.len() as u64, MAX_FILE_BYTES);
        write(&p, &text);
        assert!(load(&p).is_ok(), "exactly at the limit");
        text.push('#');
        write(&p, &text);
        assert!(matches!(load(&p), Err(LoadError::TooLarge)));

        // Exactly 400 days load; the file stays small enough that only the day count matters.
        let days_text = |count: usize| {
            let mut text = String::new();
            let mut day = d(2026, 1, 1);
            for _ in 0..count {
                text.push_str(&format!("[days.\"{day}\"]\nx = 1\n"));
                day = day.add_days(1);
            }
            text
        };
        write(&p, &days_text(MAX_DAYS));
        assert_eq!(load(&p).expect("400 days").days.len(), MAX_DAYS);
        write(&p, &days_text(MAX_DAYS + 1));
        assert!(matches!(load(&p), Err(LoadError::Malformed(_))), "401 days");

        // Exactly 32 names load.
        let mut text = String::from("[days.\"2026-11-05\"]\n");
        for i in 0..MAX_NAMES_PER_DAY {
            text.push_str(&format!("\"n{i}\" = 1\n"));
        }
        write(&p, &text);
        assert_eq!(load(&p).expect("32 names").days[&d(2026, 11, 5)].len(), MAX_NAMES_PER_DAY);
        cleanup(&p);
    }

    #[test]
    fn an_oversized_file_is_moved_to_bad_on_write() {
        let p = tmp_path("oversize-bad");
        let text = "#".repeat(MAX_FILE_BYTES as usize + 1);
        write(&p, &text);
        append_day(&p, d(2026, 11, 11), &used(&[("a", 5)])).expect("append");
        assert_eq!(std::fs::metadata(bad_path(&p)).expect("bad").len(), text.len() as u64);
        assert_eq!(load(&p).expect("load").days.len(), 1);
        cleanup(&p);
    }

    #[test]
    fn an_empty_file_is_malformed_and_moved_to_bad_on_write() {
        // A crash can leave a 0-byte file behind. It is not a valid history.
        let p = tmp_path("empty");
        write(&p, "");
        assert!(matches!(load(&p), Err(LoadError::Malformed(_))));
        assert_eq!(read(&p), History::default());
        append_day(&p, d(2026, 11, 11), &used(&[("a", 5)])).expect("append");
        assert_eq!(std::fs::metadata(bad_path(&p)).expect("bad").len(), 0, "the empty file is kept as .bad");
        assert_eq!(load(&p).expect("load").days.get(&d(2026, 11, 11)), Some(&used(&[("a", 5)])));
        cleanup(&p);
    }

    /// `count` different names spread over days of at most 32 names, as a hand-written file.
    fn names_text(count: usize) -> String {
        let mut text = String::new();
        for i in 0..count {
            if i % MAX_NAMES_PER_DAY == 0 {
                text.push_str(&format!("[days.\"2026-11-{:02}\"]\n", 1 + i / MAX_NAMES_PER_DAY));
            }
            text.push_str(&format!("\"n{i:03}\" = 1\n"));
        }
        text
    }

    #[test]
    fn too_many_names_in_the_whole_file_is_malformed() {
        let p = tmp_path("names-file");
        write(&p, &names_text(MAX_NAMES));
        assert!(load(&p).is_ok(), "64 names is fine");
        write(&p, &names_text(MAX_NAMES + 1));
        assert!(matches!(load(&p), Err(LoadError::Malformed(_))), "65 names");

        // Names that differ only in case are one name.
        let mut text = names_text(MAX_NAMES);
        text.push_str("[days.\"2026-11-20\"]\n\"N000\" = 1\n\"N063\" = 2\n");
        write(&p, &text);
        assert!(load(&p).is_ok(), "the same names in other case");
        cleanup(&p);
    }

    #[test]
    fn record_drops_new_names_past_the_file_limit() {
        let mut h = History::default();
        // 30 new names a day for three days: 90 offered, the first 64 kept.
        for i in 0..3 {
            let names: BTreeMap<String, u64> = (0..30).map(|j| (format!("n{:03}", i * 30 + j), 1)).collect();
            h.record(d(2026, 11, 1 + i as u8), &names);
        }
        let all: std::collections::BTreeSet<&String> = h.days.values().flat_map(|n| n.keys()).collect();
        assert_eq!(all.len(), MAX_NAMES);
        assert_eq!(h.days[&d(2026, 11, 3)].len(), 4);
        assert!(!all.iter().any(|n| n.as_str() >= "n064"), "the newest names are the ones dropped");

        // A known name still counts, in any case; a new one doesn't.
        h.record(d(2026, 11, 4), &used(&[("N000", 5), ("new", 1)]));
        assert_eq!(h.days[&d(2026, 11, 4)], used(&[("N000", 5)]));

        let p = tmp_path("names-record");
        save(&p, &h).expect("save");
        assert_eq!(load(&p).expect("a file within the limits"), h);
        cleanup(&p);
    }

    #[test]
    fn save_never_writes_a_file_past_the_name_limits() {
        // Built by hand, not with `record`: save still keeps to the limits, so load accepts it.
        let mut h = History::default();
        for i in 0..3u8 {
            let names: BTreeMap<String, u64> = (0..40).map(|j| (format!("d{i}n{j:02}"), 1)).collect();
            h.days.insert(d(2026, 11, 1 + i), names);
        }
        h.days.insert(d(2026, 11, 9), used(&[("bad\u{202E}name", 1), ("ok", 0)]));
        let p = tmp_path("names-save");
        save(&p, &h).expect("save");
        let loaded = load(&p).expect("a file within the limits");
        assert!(loaded.days.values().all(|n| n.len() <= MAX_NAMES_PER_DAY));
        let all: std::collections::BTreeSet<&String> = loaded.days.values().flat_map(|n| n.keys()).collect();
        assert_eq!(all.len(), MAX_NAMES, "the oldest days' names are kept first");
        assert_eq!(loaded.days[&d(2026, 11, 1)].len(), MAX_NAMES_PER_DAY);
        assert!(!loaded.days.contains_key(&d(2026, 11, 9)), "invalid names and zeros are not written");
        cleanup(&p);
    }

    #[test]
    fn appending_from_two_threads_keeps_both_days() {
        let p = tmp_path("threads");
        cleanup(&p);
        let handles: Vec<_> = (1..=2u8)
            .map(|n| {
                let p = p.clone();
                std::thread::spawn(move || {
                    // Many writes each, so the two threads overlap.
                    for i in 0..25u8 {
                        let day = d(2026, 11, n * 5 + i % 5);
                        append_day(&p, day, &used(&[("a", u64::from(i) + 1)])).expect("append");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("thread");
        }
        let h = load(&p).expect("a readable file, not torn");
        let kept: Vec<Date> = h.days.keys().copied().collect();
        let want: Vec<Date> = (5..10u8).chain(10..15).map(|n| d(2026, 11, n)).collect();
        assert_eq!(kept, want, "both threads' days are there");
        // Largest value per day wins (25 writes: i = 0..25, day = base + i % 5, value i + 1).
        assert_eq!(h.days[&d(2026, 11, 5)], used(&[("a", 21)]));
        assert_eq!(h.days[&d(2026, 11, 10)], used(&[("a", 21)]));
        assert!(!bad_path(&p).exists(), "no write saw a half-written file");
        cleanup(&p);
    }

    #[test]
    fn append_prunes_the_day_just_before_the_window() {
        let p = tmp_path("prune-edge");
        // 13 months back from January 2027 starts on 2026-01-01: the day before is dropped.
        append_day(&p, d(2025, 12, 31), &used(&[("a", 1)])).expect("append");
        append_day(&p, d(2026, 1, 1), &used(&[("a", 2)])).expect("append");
        append_day(&p, d(2027, 1, 3), &used(&[("a", 3)])).expect("append");
        let h = load(&p).expect("load");
        assert_eq!(h.days.keys().copied().collect::<Vec<_>>(), vec![d(2026, 1, 1), d(2027, 1, 3)]);
        cleanup(&p);
    }

    #[test]
    fn pruning_goes_by_the_day_written_not_by_the_clock() {
        // `append_day` has no "today": a clock that is far ahead can't make it drop real days.
        let p = tmp_path("prune-written");
        append_day(&p, d(2026, 1, 10), &used(&[("a", 1)])).expect("append");
        append_day(&p, d(2026, 6, 1), &used(&[("a", 2)])).expect("append");
        append_day(&p, d(2026, 11, 11), &used(&[("a", 3)])).expect("append");
        let kept = |p: &Path| load(p).expect("load").days.keys().copied().collect::<Vec<_>>();
        assert_eq!(kept(&p), vec![d(2026, 1, 10), d(2026, 6, 1), d(2026, 11, 11)]);

        // An older day (a late catch-up) keeps the newer days.
        append_day(&p, d(2025, 12, 1), &used(&[("a", 4)])).expect("append");
        assert_eq!(kept(&p), vec![d(2025, 12, 1), d(2026, 1, 10), d(2026, 6, 1), d(2026, 11, 11)]);
        cleanup(&p);
    }

    #[test]
    fn a_rename_prunes_nothing() {
        // A rename adds no days, so it keeps every day, even ones a write would drop.
        let p = tmp_path("rename-noprune");
        write(&p, "[days.\"2024-01-01\"]\na = 1\n[days.\"2026-11-05\"]\na = 2\n");
        rename_in_file(&p, "a", "b").expect("rename");
        let h = load(&p).expect("load");
        assert_eq!(h.days[&d(2024, 1, 1)], used(&[("b", 1)]));
        assert_eq!(h.days[&d(2026, 11, 5)], used(&[("b", 2)]));
        cleanup(&p);
    }

    #[test]
    fn missing_file_is_empty_and_read_creates_nothing() {
        let p = tmp_path("missing");
        cleanup(&p);
        assert_eq!(load(&p).expect("load"), History::default());
        assert_eq!(read(&p), History::default());
        assert!(!p.exists());
        assert!(!p.parent().expect("dir").exists(), "no folder created");
        rename_in_file(&p, "a", "b").expect("nothing to rename");
        assert!(!p.exists(), "a rename creates no file");
    }

    #[test]
    fn malformed_file_moves_to_bad_and_a_fresh_file_starts() {
        let p = tmp_path("bad");
        let bad = bad_path(&p);
        assert!(bad.ends_with("usage-history.toml.bad"));

        write(&p, "garbage = [");
        assert_eq!(read(&p), History::default(), "read shows nothing");
        assert_eq!(std::fs::read_to_string(&p).expect("read"), "garbage = [", "read doesn't touch the file");

        append_day(&p, d(2026, 11, 11), &used(&[("a", 5)])).expect("append");
        assert_eq!(std::fs::read_to_string(&bad).expect("bad"), "garbage = [");
        assert_eq!(load(&p).expect("load").days.get(&d(2026, 11, 11)), Some(&used(&[("a", 5)])));

        write(&p, "second = 2");
        rename_in_file(&p, "a", "b").expect("rename");
        assert_eq!(std::fs::read_to_string(&bad).expect("bad"), "second = 2", "older .bad replaced");
        assert_eq!(load(&p).expect("load"), History::default());
        cleanup(&p);
    }

    #[test]
    fn a_folder_at_the_bad_name_uses_the_next_name() {
        let p = tmp_path("bad-folder");
        cleanup(&p);
        write(&p, "garbage = [");
        std::fs::create_dir_all(bad_path(&p)).expect("a folder named .bad");
        append_day(&p, d(2026, 11, 11), &used(&[("a", 5)])).expect("append");
        assert!(bad_path(&p).is_dir(), "the folder is left alone");
        assert_eq!(std::fs::read_to_string(p.with_extension("toml.bad2")).expect("bad2"), "garbage = [");
        assert_eq!(load(&p).expect("load").days.get(&d(2026, 11, 11)), Some(&used(&[("a", 5)])));

        // Every name taken by a folder: the damaged file stays, and the write fails.
        std::fs::remove_file(p.with_extension("toml.bad2")).expect("remove bad2");
        for bad in bad_paths(&p) {
            std::fs::create_dir_all(bad).expect("mkdir");
        }
        write(&p, "again = [");
        assert!(append_day(&p, d(2026, 11, 12), &used(&[("a", 5)])).is_err());
        assert_eq!(std::fs::read_to_string(&p).expect("read"), "again = [", "left as it is");
        cleanup(&p);
    }

    #[cfg(windows)]
    #[test]
    fn a_damaged_file_in_a_linked_folder_is_not_moved() {
        let p = tmp_path("bad-junction");
        cleanup(&p);
        let real = p.parent().expect("dir").join("real");
        std::fs::create_dir_all(&real).expect("mkdir");
        let link = p.parent().expect("dir").join("link");
        if !crate::safe_write::tests::make_junction(&link, &real) {
            cleanup(&p);
            return;
        }
        let through = link.join("usage-history.toml");
        write(&real.join("usage-history.toml"), "garbage = [");
        assert!(append_day(&through, d(2026, 11, 11), &used(&[("a", 5)])).is_err());
        assert_eq!(std::fs::read_to_string(real.join("usage-history.toml")).expect("read"), "garbage = [");
        assert!(bad_paths(&real.join("usage-history.toml")).all(|b| !b.exists()), "nothing moved");
        let _ = std::fs::remove_dir(&link);
        cleanup(&p);
    }

    #[test]
    fn a_date_that_is_not_real_writes_nothing() {
        // From a hand-edited usage.toml: "2026-02-31" parses as a Date but is no real day.
        let p = tmp_path("unreal");
        cleanup(&p);
        append_day(&p, d(2026, 2, 31), &used(&[("a", 5)])).expect("nothing to do");
        assert!(!p.exists(), "no file created");

        // A damaged file isn't moved aside for it either.
        write(&p, "garbage = [");
        append_day(&p, d(2026, 2, 31), &used(&[("a", 5)])).expect("nothing to do");
        assert_eq!(std::fs::read_to_string(&p).expect("read"), "garbage = [");
        assert!(!bad_path(&p).exists());
        cleanup(&p);
    }

    #[test]
    fn writing_a_day_twice_keeps_the_larger_value() {
        let p = tmp_path("merge");
        let day = d(2026, 11, 11);
        append_day(&p, day, &used(&[("a", 100), ("b", 1)])).expect("append");
        append_day(&p, day, &used(&[("a", 40), ("b", 9), ("c", 3)])).expect("append");
        assert_eq!(load(&p).expect("load").days.get(&day), Some(&used(&[("a", 100), ("b", 9), ("c", 3)])));
        cleanup(&p);
    }

    #[test]
    fn zeros_are_skipped() {
        let mut h = History::default();
        h.record(d(2026, 11, 5), &used(&[("a", 0), ("b", 2)]));
        h.record(d(2026, 11, 6), &used(&[("a", 0)]));
        assert_eq!(h.days.len(), 1, "a day of zeros isn't stored");
        assert_eq!(h.days.get(&d(2026, 11, 5)), Some(&used(&[("b", 2)])));
        let text = toml::to_string(&h).expect("toml");
        assert!(!text.contains("a ="), "{text}");
    }

    #[test]
    fn record_respects_names_per_day_and_name_rules() {
        let mut h = History::default();
        let many: BTreeMap<String, u64> = (0..40).map(|i| (format!("n{i:02}"), 1)).collect();
        h.record(d(2026, 11, 5), &many);
        assert_eq!(h.days[&d(2026, 11, 5)].len(), MAX_NAMES_PER_DAY);
        h.record(d(2026, 11, 6), &used(&[("bad\u{0}name", 1), ("", 1)]));
        assert!(!h.days.contains_key(&d(2026, 11, 6)));
        h.record(d(2026, 11, 7), &used(&[("Phone", 5)]));
        h.record(d(2026, 11, 7), &used(&[("PHONE", 3)]));
        assert_eq!(h.days[&d(2026, 11, 7)], used(&[("PHONE", 5)]), "case-insensitive, new spelling");
    }

    #[test]
    fn rename_sums_into_an_existing_name_case_insensitively() {
        let mut h = History::default();
        h.record(d(2026, 11, 5), &used(&[("Ethernet 3", 10), ("Ethernet 4", 5)]));
        h.record(d(2026, 11, 6), &used(&[("Ethernet 3", 7)]));
        h.record(d(2026, 11, 7), &used(&[("Wi-Fi", 1)]));
        h.rename("ETHERNET 3", "ethernet 4");
        assert_eq!(h.days[&d(2026, 11, 5)], used(&[("ethernet 4", 15)]));
        assert_eq!(h.days[&d(2026, 11, 6)], used(&[("ethernet 4", 7)]));
        assert_eq!(h.days[&d(2026, 11, 7)], used(&[("Wi-Fi", 1)]), "other days untouched");

        h.rename("Wi-Fi", "WI-FI");
        assert_eq!(h.days[&d(2026, 11, 7)], used(&[("WI-FI", 1)]), "respelling keeps the value");

        let p = tmp_path("rename");
        save(&p, &h).expect("save");
        rename_in_file(&p, "ethernet 4", "Ethernet 9").expect("rename");
        assert_eq!(load(&p).expect("load").days[&d(2026, 11, 5)], used(&[("Ethernet 9", 15)]));
        cleanup(&p);
    }

    #[test]
    fn prune_keeps_thirteen_months_across_a_year_boundary() {
        let mut h = History::default();
        for day in [d(2025, 12, 31), d(2026, 1, 1), d(2026, 6, 15), d(2027, 1, 14)] {
            h.record(day, &used(&[("a", 1)]));
        }
        h.prune(d(2027, 1, 15));
        let kept: Vec<Date> = h.days.keys().copied().collect();
        assert_eq!(kept, vec![d(2026, 1, 1), d(2026, 6, 15), d(2027, 1, 14)]);
    }

    #[test]
    fn month_totals_sum_one_month() {
        let mut h = History::default();
        h.record(d(2026, 10, 31), &used(&[("a", 100)]));
        h.record(d(2026, 11, 1), &used(&[("a", 1), ("b", 2)]));
        h.record(d(2026, 11, 30), &used(&[("a", 3)]));
        h.record(d(2025, 11, 2), &used(&[("a", 50)]));
        assert_eq!(h.month_totals(2026, 11), used(&[("a", 4), ("b", 2)]));
        assert!(h.month_totals(2026, 12).is_empty());
    }

    #[test]
    fn last_days_fills_gaps_across_a_month_end() {
        let mut h = History::default();
        h.record(d(2026, 10, 30), &used(&[("a", 1)]));
        h.record(d(2026, 11, 2), &used(&[("b", 2)]));
        let days = h.last_days(d(2026, 11, 2), 5);
        let dates: Vec<Date> = days.iter().map(|(d, _)| *d).collect();
        assert_eq!(dates, vec![d(2026, 10, 29), d(2026, 10, 30), d(2026, 10, 31), d(2026, 11, 1), d(2026, 11, 2)]);
        assert!(days[0].1.is_empty());
        assert_eq!(days[1].1, used(&[("a", 1)]));
        assert!(days[2].1.is_empty() && days[3].1.is_empty());
        assert_eq!(days[4].1, used(&[("b", 2)]));
        assert_eq!(h.last_days(d(2026, 11, 2), 30).len(), 30);
        assert!(h.last_days(d(2026, 11, 2), 0).is_empty());
    }

    #[test]
    fn save_drops_oldest_days_to_stay_under_the_size_limit() {
        let mut h = History::default();
        let mut day = d(2026, 1, 1);
        for _ in 0..40 {
            let names: BTreeMap<String, u64> =
                (0..MAX_NAMES_PER_DAY).map(|i| (format!("{i:02}{}", "x".repeat(250)), u64::MAX)).collect();
            h.record(day, &names);
            day = day.add_days(1);
        }
        let p = tmp_path("size");
        save(&p, &h).expect("save");
        assert!(std::fs::metadata(&p).expect("meta").len() <= MAX_FILE_BYTES);
        let loaded = load(&p).expect("load");
        assert!(!loaded.days.is_empty() && loaded.days.len() < 40);
        assert_eq!(loaded.days.keys().last(), h.days.keys().last(), "newest day kept");
        cleanup(&p);
    }
}
