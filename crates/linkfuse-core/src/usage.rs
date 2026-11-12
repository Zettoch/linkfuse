//! Persisting today's per-link data usage, so restarting LinkFuse doesn't reset daily caps.
//!
//! File (TOML, written atomically via a temp file + rename, without following links; see
//! [`crate::safe_write`]):
//! ```toml
//! date = "2026-11-05"
//! [used]
//! "Ethernet 3" = 123456789
//! ```
//! A file from an earlier day is not restored (a new day starts at zero); its numbers go to the
//! history file instead (see [`crate::usage_history`]). Only usage of traffic LinkFuse itself
//! carries is counted; its own small health checks are not.
//!
//! [`Tracker`] is the one place that knows which day the counters belong to. It finishes a day
//! (the counters reset, then the day goes to the history) in the 5 s background task and when
//! LinkFuse stops, so a stop just after midnight doesn't save yesterday's use under today's date.
//! If the history can't be written, the finished day is kept and tried again on every save.

use crate::clock::{self, Date};
use crate::link::LinkTable;
use crate::safe_write;
use crate::usage_history::{self, History};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::task::JoinHandle;

pub const SAVE_INTERVAL: Duration = Duration::from_secs(5);
const MAX_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageFile {
    pub date: String,
    #[serde(default)]
    pub used: BTreeMap<String, u64>,
}

/// Read the usage file. Missing, unreadable, oversized or malformed files yield `None`
/// (worst case a restart forgets earlier usage; it never blocks startup). A link is not read.
pub fn load(path: &Path) -> Option<UsageFile> {
    let bytes = match safe_write::read_bounded(path, MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) if e.kind() == io::ErrorKind::FileTooLarge => {
            tracing::warn!(path = %path.display(), "usage file is too large; ignoring it");
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "usage file could not be read; ignoring it");
            return None;
        }
    };
    // The parser's message may quote the file, so it is not logged.
    match String::from_utf8(bytes).ok().and_then(|text| toml::from_str::<UsageFile>(&text).ok()) {
        Some(f) => Some(f),
        None => {
            tracing::warn!(path = %path.display(), "usage file is not valid usage TOML; ignoring it");
            None
        }
    }
}

/// Usage to restore for `today` (empty if the file is from another day).
pub fn usage_for(file: Option<UsageFile>, today: Date) -> HashMap<String, u64> {
    match file {
        Some(f) if Date::parse(&f.date) == Some(today) => f.used.into_iter().collect(),
        _ => HashMap::new(),
    }
}

/// Current usage of every link that has carried anything today.
pub fn snapshot(table: &LinkTable, today: Date) -> UsageFile {
    let used = table
        .links()
        .iter()
        .map(|l| (l.name.clone(), l.used_today()))
        .filter(|(_, b)| *b > 0)
        .collect();
    UsageFile { date: today.to_string(), used }
}

/// Write atomically: a crash mid-write leaves the old file intact. Links are not followed (see
/// [`safe_write`]).
pub fn save(path: &Path, file: &UsageFile) -> io::Result<()> {
    let text = toml::to_string(file).map_err(io::Error::other)?;
    safe_write::write_atomic(path, text.as_bytes())
}

/// Start-up: restore today's usage from `usage_path` into the table.
///
/// - The file is from `today`: its numbers are restored.
/// - It is from an earlier day (LinkFuse wasn't running at midnight): that day is written to the
///   history file at `history_path`, and today starts at zero.
/// - It is from a later day (the clock was wrong, or was set back): nothing is restored or
///   written, with a warning. The history only keeps days that have happened.
///
/// Returns the earlier day if writing it to the history failed, so it can be tried again.
pub fn restore(table: &LinkTable, usage_path: &Path, history_path: Option<&Path>, today: Date) -> Option<Day> {
    let Some(file) = load(usage_path) else {
        table.restore_usage(HashMap::new());
        return None;
    };
    let mut failed = None;
    match Date::parse(&file.date) {
        Some(date) if date == today => {}
        Some(date) if date < today => {
            if let Err(e) = write_history(history_path, date, &file.used) {
                tracing::warn!(%date, error = %e, "could not save the day's data use to the history; trying again every 5 s");
                failed = Some((date, file.used.clone()));
            }
        }
        Some(date) => {
            tracing::warn!(%date, %today, "the usage file is from a later day (was the clock wrong?); not using it");
        }
        None => tracing::warn!("the usage file has no valid date; not using it"),
    }
    let usage = usage_for(Some(file), today);
    if !usage.is_empty() {
        tracing::info!(links = usage.len(), "restored today's data usage");
    }
    table.restore_usage(usage);
    failed
}

/// A finished day and its use per connection name.
pub type Day = (Date, BTreeMap<String, u64>);

/// Write a finished day to the history file. `Ok` when there is nothing to write (no history
/// file, or no use). The caller logs a failure and keeps the day to try again: the counters must
/// still reset and `usage.toml` must still be saved.
fn write_history(history_path: Option<&Path>, date: Date, used: &BTreeMap<String, u64>) -> io::Result<()> {
    let Some(path) = history_path else { return Ok(()) };
    if used.values().all(|b| *b == 0) {
        return Ok(()); // nothing to keep
    }
    usage_history::append_day(path, date, used)?;
    tracing::info!(%date, links = used.len(), "saved the day's data use to the history");
    Ok(())
}

/// The one owner of "which day is it" for data use. It finishes a day (the day's use goes to the
/// history file, then every counter starts again from zero) and saves today's use to
/// `usage.toml`. Used by the 5 s background task and by the engine when it stops.
///
/// Every method takes "today" as a parameter, so tests can choose the date.
///
/// If a finished day can't be written to the history (the file is locked, the disk is full), it
/// is kept in memory and tried again on every [`Tracker::tick`], including the one when LinkFuse
/// stops. Only one such day is kept: the oldest. If another day fails while one is waiting, the
/// newer one is not kept (with a warning). Writing a day twice is harmless, so a retry is safe.
#[derive(Debug)]
pub struct Tracker {
    /// The day the counters belong to, and a finished day still to be written. Held during a
    /// whole [`Tracker::tick`], so the background task and a stop at the same moment can't both
    /// finish the same day.
    state: Mutex<DayState>,
    /// `usage.toml`; `None` (no `APPDATA`, tests) means nothing is saved.
    usage_path: Option<PathBuf>,
    /// `usage-history.toml`; `None` means finished days aren't kept.
    history_path: Option<PathBuf>,
    /// The finished days of the tracked day's month in the history file, per name (see
    /// [`Tracker::month_saved_with`]). Locked after `state`, never before it. Held while a day is
    /// finished, from the counters' reset until it holds the finished day.
    month_saved: Mutex<BTreeMap<String, u64>>,
}

#[derive(Debug)]
struct DayState {
    /// The day the counters belong to.
    day: Date,
    /// A finished day whose history write failed; tried again on every tick.
    pending: Option<Day>,
}

impl Tracker {
    /// Track `today`, without reading any file (see [`Tracker::start`]).
    pub fn new(today: Date, usage_path: Option<PathBuf>, history_path: Option<PathBuf>) -> Tracker {
        Tracker {
            state: Mutex::new(DayState { day: today, pending: None }),
            usage_path,
            history_path,
            month_saved: Mutex::default(),
        }
    }

    /// Start-up: [`restore`] today's use (an older day goes to the history), then track `today`.
    pub fn start(table: &LinkTable, today: Date, usage_path: Option<PathBuf>, history_path: Option<PathBuf>) -> Tracker {
        let failed = usage_path.as_deref().and_then(|p| restore(table, p, history_path.as_deref(), today));
        let tracker = Tracker::new(today, usage_path, history_path);
        tracker.lock().pending = failed;
        tracker.refresh_month(today);
        tracker
    }

    /// The day the counters belong to.
    #[cfg(test)]
    fn day(&self) -> Date {
        self.lock().day
    }

    /// The finished day still waiting to be written to the history, if any.
    #[cfg(test)]
    fn pending(&self) -> Option<Day> {
        self.lock().pending.clone()
    }

    /// The month's saved days alone (see [`Tracker::month_saved_with`]).
    #[cfg(test)]
    fn month_saved(&self) -> BTreeMap<String, u64> {
        self.month().clone()
    }

    /// Run `f` (which reads the links' counters) and take the data use of this month's finished
    /// days, per connection name, from the history file, in one step. Today's use is not in it:
    /// that is in the links' counters. Names are spelled as in the history file, which may differ
    /// in case from an adapter's name now, so match them without regard to case. The month is
    /// read again at start, when a day is finished and after [`Tracker::rename`].
    ///
    /// No day can finish in between, so the two always fit together: "this month" (saved days
    /// plus today) never dips, and never counts the finished day twice, while a day is finished.
    pub fn month_saved_with<R>(&self, f: impl FnOnce() -> R) -> (R, BTreeMap<String, u64>) {
        let month = self.month();
        (f(), month.clone())
    }

    fn lock(&self) -> MutexGuard<'_, DayState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn month(&self) -> MutexGuard<'_, BTreeMap<String, u64>> {
        self.month_saved.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The month of `day` in the history file. A bad file gives an empty month (with a warning);
    /// it is never written here.
    fn read_month(&self, day: Date) -> BTreeMap<String, u64> {
        match &self.history_path {
            Some(p) => usage_history::read(p).month_totals(day.year, day.month),
            None => BTreeMap::new(),
        }
    }

    /// Read the month of `day` from the history file into the cache.
    fn refresh_month(&self, day: Date) {
        let totals = self.read_month(day);
        *self.month() = totals;
    }

    /// A cap followed a phone to a new adapter name: move the use of `from` to `to` on every day
    /// in the history (see [`usage_history::rename_in_file`]; it drops no days) and in a day still
    /// waiting to be written, then read this month again.
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let mut state = self.lock();
        if let Some((date, used)) = state.pending.take() {
            let mut h = History { days: BTreeMap::from([(date, used)]) };
            h.rename(from, to);
            state.pending = h.days.pop_first();
        }
        let Some(path) = &self.history_path else { return Ok(()) };
        usage_history::rename_in_file(path, from, to)?;
        self.refresh_month(state.day);
        Ok(())
    }

    /// If `today` is another day, finish the old one first. Then save today's use to
    /// `usage.toml`. Returns the result of that save (`Ok` when there is no file). A finished day
    /// whose history write failed earlier is tried again first.
    pub fn tick(&self, table: &LinkTable, today: Date) -> io::Result<()> {
        let mut state = self.lock();
        self.retry_pending(&mut state);
        if today != state.day {
            self.finish_day(table, &mut state, today);
            state.day = today;
        }
        match &self.usage_path {
            Some(p) => save(p, &snapshot(table, state.day)),
            None => Ok(()),
        }
    }

    /// Try again to write a finished day whose history write failed. Quiet when it fails again:
    /// the first failure was logged, and this runs every 5 s.
    fn retry_pending(&self, state: &mut DayState) {
        let Some((date, used)) = &state.pending else { return };
        match write_history(self.history_path.as_deref(), *date, used) {
            Ok(()) => {
                state.pending = None;
                self.refresh_month(state.day);
            }
            Err(e) => tracing::debug!(%date, error = %e, "the day's data use still can't be saved to the history"),
        }
    }

    /// The day in `state` is over: reset every counter, write the old day's use to the history
    /// (or keep it to try again), and read the month of `today` again.
    fn finish_day(&self, table: &LinkTable, state: &mut DayState, today: Date) {
        let old = state.day;
        // Held until the month holds the finished day, so a status read sees the counters and
        // the month both from before or both from after (see `month_saved_with`).
        let mut month = self.month();
        // The old day's numbers, taken just before the reset so almost no traffic falls between
        // the two (traffic during the slow history write below counts for the new day). Caps
        // are per day, so the old day's totals aren't needed after this.
        let used = snapshot(table, old).used;
        table.start_new_day();
        tracing::info!(date = %today, "new day: data usage counters reset");
        // A crash from here on loses nothing: usage.toml still holds the old date and its last
        // save (at most 5 s old) until `tick` saves the new day after this, and the next start
        // writes an older usage.toml to the history.
        if old < today {
            if let Err(e) = write_history(self.history_path.as_deref(), old, &used) {
                match &state.pending {
                    None => {
                        tracing::warn!(date = %old, error = %e, "could not save the day's data use to the history; trying again every 5 s");
                        state.pending = Some((old, used));
                    }
                    Some((waiting, _)) => tracing::warn!(
                        date = %old,
                        %waiting,
                        error = %e,
                        "could not save the day's data use to the history; an earlier day is still waiting, so this one is not kept"
                    ),
                }
            }
        } else {
            // The clock went back (it was ahead, or the time zone changed). The old day is now in
            // the future. It is not written: the history only keeps days that have happened, and
            // when the clock reaches that day again it is written at its end like any other day.
            // Writing it now too would put two separate counts under one date, and only the
            // larger one is kept. The counters still reset, so today's cap starts from zero.
            tracing::warn!(old = %old, %today, "the date went back; the old day is not saved to the history");
        }
        // A new month starts empty; the same month now includes the finished day.
        *month = self.read_month(today);
    }
}

/// Background task: every [`SAVE_INTERVAL`] (5 s), finish the day at local midnight and save
/// today's use (see [`Tracker::tick`]).
pub fn spawn(table: Arc<LinkTable>, tracker: Arc<Tracker>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SAVE_INTERVAL);
        tick.tick().await;
        loop {
            tick.tick().await;
            if let Err(e) = tracker.tick(&table, clock::today()) {
                tracing::warn!(error = %e, "saving data usage failed");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::iface::LinkKind;
    use crate::link::LinkAddrs;

    fn tmp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("linkfuse-usage-test-{}-{name}", std::process::id())).join("usage.toml")
    }

    #[test]
    fn save_and_load_round_trip() {
        let p = tmp_path("roundtrip");
        let f = UsageFile { date: "2026-11-05".into(), used: BTreeMap::from([("Ethernet 3".into(), 123)]) };
        save(&p, &f).expect("save");
        assert_eq!(load(&p), Some(f));
        assert!(!p.with_extension("toml.tmp").exists(), "temp file renamed away");
        let _ = std::fs::remove_dir_all(p.parent().expect("dir"));
    }

    #[test]
    fn other_day_or_bad_file_restores_nothing() {
        let today = Date { year: 2026, month: 11, day: 5 };
        let yesterday = UsageFile { date: "2026-11-04".into(), used: BTreeMap::from([("x".into(), 9)]) };
        assert!(usage_for(Some(yesterday), today).is_empty());
        let todays = UsageFile { date: "2026-11-05".into(), used: BTreeMap::from([("x".into(), 9)]) };
        assert_eq!(usage_for(Some(todays), today).get("x"), Some(&9));
        assert!(usage_for(None, today).is_empty());

        let p = tmp_path("bad");
        std::fs::create_dir_all(p.parent().expect("dir")).expect("mkdir");
        std::fs::write(&p, "date = 5\nnonsense").expect("write");
        assert_eq!(load(&p), None, "malformed file is ignored, not fatal");
        std::fs::write(&p, vec![b'#'; 70 * 1024]).expect("write");
        assert_eq!(load(&p), None, "oversized file is ignored");
        let _ = std::fs::remove_dir_all(p.parent().expect("dir"));
    }

    #[test]
    fn snapshot_lists_links_with_usage() {
        let t = LinkTable::new(Config::default());
        let a = t.add_static("phone", LinkKind::Usb, LinkAddrs::default(), 1);
        t.add_static("idle", LinkKind::Wifi, LinkAddrs::default(), 1);
        a.restore_usage(1_000);
        a.add_down(500);
        let s = snapshot(&t, Date { year: 2026, month: 11, day: 5 });
        assert_eq!(s.date, "2026-11-05");
        assert_eq!(s.used, BTreeMap::from([("phone".to_string(), 1_500)]));
    }

    const D: Date = Date { year: 2026, month: 11, day: 5 };

    /// A fresh folder with the paths of `usage.toml` and `usage-history.toml` in it.
    fn tmp_files(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("linkfuse-tracker-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        (dir.join("usage.toml"), dir.join("usage-history.toml"))
    }

    fn cleanup(usage: &Path) {
        let _ = std::fs::remove_dir_all(usage.parent().expect("dir"));
    }

    /// A table with one link that has carried `bytes` today.
    fn table_with(bytes: u64) -> (LinkTable, Arc<crate::link::Link>) {
        let t = LinkTable::new(Config::default());
        let l = t.add_static("phone", LinkKind::Usb, LinkAddrs::default(), 1);
        l.restore_usage(bytes / 2);
        l.add_down(bytes - bytes / 2);
        (t, l)
    }

    fn history_day(path: &Path, date: Date) -> Option<BTreeMap<String, u64>> {
        usage_history::load(path).expect("history readable").days.get(&date).cloned()
    }

    fn phone(bytes: u64) -> BTreeMap<String, u64> {
        BTreeMap::from([("phone".to_string(), bytes)])
    }

    #[test]
    fn rollover_writes_the_finished_day_then_resets() {
        let (usage, history) = tmp_files("rollover");
        let (t, l) = table_with(1_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        tracker.tick(&t, D).expect("save");
        assert_eq!(history_day(&history, D), None, "the day isn't over yet");

        let next = D.add_days(1);
        tracker.tick(&t, next).expect("save");
        assert_eq!(history_day(&history, D), Some(phone(1_000)));
        assert_eq!(l.used_today(), 0, "counters reset");
        assert_eq!(tracker.day(), next);
        let saved = load(&usage).expect("usage.toml");
        assert_eq!(saved.date, next.to_string());
        assert!(saved.used.is_empty(), "the new day starts empty: {saved:?}");
        cleanup(&usage);
    }

    #[test]
    fn a_stop_after_midnight_finishes_the_old_day() {
        // The engine calls `tick` with the date of the moment it stops. Here that's just after
        // midnight, before the 5 s task noticed the new day.
        let (usage, history) = tmp_files("stop");
        let (t, l) = table_with(7_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        let next = D.add_days(1);
        tracker.tick(&t, next).expect("save on stop");
        assert_eq!(history_day(&history, D), Some(phone(7_000)));
        assert_eq!(history_day(&history, next), None);
        assert_eq!(l.used_today(), 0);
        let saved = load(&usage).expect("usage.toml");
        assert_eq!(saved, UsageFile { date: next.to_string(), used: BTreeMap::new() }, "nothing of the old day under the new date");

        // Starting again on the same day restores nothing of the old day.
        let (t2, l2) = table_with(0);
        let _ = Tracker::start(&t2, next, Some(usage.clone()), Some(history.clone()));
        assert_eq!(l2.used_today(), 0);
        cleanup(&usage);
    }

    #[test]
    fn an_older_usage_file_goes_to_the_history_on_start() {
        let (usage, history) = tmp_files("catchup");
        let yesterday = D.add_days(-1);
        save(&usage, &UsageFile { date: yesterday.to_string(), used: phone(5_000) }).expect("save");
        let (t, l) = table_with(0);
        let tracker = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
        assert_eq!(tracker.day(), D);
        assert_eq!(history_day(&history, yesterday), Some(phone(5_000)));
        assert_eq!(l.used_today(), 0, "today starts empty");

        // Today's file is restored as before, and not written to the history.
        save(&usage, &UsageFile { date: D.to_string(), used: phone(3_000) }).expect("save");
        let (t, l) = table_with(0);
        let _ = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
        assert_eq!(l.used_today(), 3_000);
        assert_eq!(history_day(&history, D), None);
        cleanup(&usage);
    }

    #[test]
    fn ticks_on_the_same_day_write_no_history() {
        let (usage, history) = tmp_files("sameday");
        let (t, _l) = table_with(2_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        tracker.tick(&t, D).expect("save");
        tracker.tick(&t, D).expect("save");
        assert!(!history.exists(), "no history file written");
        assert_eq!(load(&usage), Some(UsageFile { date: D.to_string(), used: phone(2_000) }));
        cleanup(&usage);
    }

    #[test]
    fn a_failed_history_write_still_resets_and_saves() {
        let (usage, history) = tmp_files("histfail");
        std::fs::create_dir_all(&history).expect("a folder where the history file should be");
        let (t, l) = table_with(4_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        let next = D.add_days(1);
        tracker.tick(&t, next).expect("usage.toml is still saved");
        assert_eq!(l.used_today(), 0, "counters reset");
        assert_eq!(load(&usage), Some(UsageFile { date: next.to_string(), used: BTreeMap::new() }));
        assert!(history.is_dir(), "the folder is left alone");
        cleanup(&usage);
    }

    #[test]
    fn a_failed_history_write_is_tried_again() {
        let (usage, history) = tmp_files("retry");
        std::fs::create_dir_all(&history).expect("a folder where the history file should be");
        let (t, l) = table_with(4_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        let next = D.add_days(1);
        tracker.tick(&t, next).expect("usage.toml is still saved");
        assert_eq!(tracker.pending(), Some((D, phone(4_000))), "kept to try again");
        tracker.tick(&t, next).expect("save");
        assert_eq!(tracker.pending(), Some((D, phone(4_000))), "still failing: still kept");

        // The path is fixed: the next tick writes the day, and only that day.
        std::fs::remove_dir(&history).expect("fix the path");
        l.add_down(10);
        tracker.tick(&t, next).expect("save");
        assert_eq!(tracker.pending(), None);
        assert_eq!(history_day(&history, D), Some(phone(4_000)));
        assert_eq!(history_day(&history, next), None, "today is not over");
        assert_eq!(tracker.month_saved(), phone(4_000), "the month sees it");
        tracker.tick(&t, next).expect("save");
        assert_eq!(history_day(&history, D), Some(phone(4_000)), "written once, not added twice");
        cleanup(&usage);
    }

    #[test]
    fn only_the_oldest_failed_day_is_kept() {
        let (usage, history) = tmp_files("retry-oldest");
        std::fs::create_dir_all(&history).expect("a folder where the history file should be");
        let (t, l) = table_with(4_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        tracker.tick(&t, D.add_days(1)).expect("save");
        l.add_down(500);
        tracker.tick(&t, D.add_days(2)).expect("save");
        assert_eq!(tracker.pending(), Some((D, phone(4_000))), "the older day stays");

        std::fs::remove_dir(&history).expect("fix the path");
        tracker.tick(&t, D.add_days(2)).expect("save");
        assert_eq!(file_days(&history), vec![D], "the newer failed day was not kept");
        cleanup(&usage);
    }

    #[test]
    fn the_stop_tick_writes_a_waiting_day() {
        // The engine's stop calls `tick` once more: a day still waiting gets one last try.
        let (usage, history) = tmp_files("retry-stop");
        std::fs::create_dir_all(&history).expect("a folder where the history file should be");
        let (t, _l) = table_with(4_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        let next = D.add_days(1);
        tracker.tick(&t, next).expect("save");
        std::fs::remove_dir(&history).expect("fix the path");
        tracker.tick(&t, next).expect("save on stop");
        assert_eq!(history_day(&history, D), Some(phone(4_000)));
        cleanup(&usage);
    }

    #[test]
    fn a_failed_catch_up_is_tried_again() {
        let (usage, history) = tmp_files("retry-catchup");
        let yesterday = D.add_days(-1);
        save(&usage, &UsageFile { date: yesterday.to_string(), used: phone(5_000) }).expect("save");
        std::fs::create_dir_all(&history).expect("a folder where the history file should be");
        let (t, _l) = table_with(0);
        let tracker = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
        assert_eq!(tracker.pending(), Some((yesterday, phone(5_000))));

        std::fs::remove_dir(&history).expect("fix the path");
        tracker.tick(&t, D).expect("save");
        assert_eq!(history_day(&history, yesterday), Some(phone(5_000)));
        assert_eq!(tracker.pending(), None);
        cleanup(&usage);
    }

    #[test]
    fn a_rename_moves_a_waiting_day_too() {
        let (usage, history) = tmp_files("retry-rename");
        std::fs::create_dir_all(&history).expect("a folder where the history file should be");
        let (t, _l) = table_with(4_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        tracker.tick(&t, D.add_days(1)).expect("save");
        assert!(tracker.rename("PHONE", "Phone 2").is_err(), "the history file still can't be read");
        assert_eq!(tracker.pending(), Some((D, BTreeMap::from([("Phone 2".to_string(), 4_000)]))));
        cleanup(&usage);
    }

    #[test]
    fn a_usage_file_that_is_not_text_is_ignored() {
        let p = tmp_path("binary");
        std::fs::create_dir_all(p.parent().expect("dir")).expect("mkdir");
        std::fs::write(&p, [0xff, 0xfe, 0x00, 0x41]).expect("write");
        assert_eq!(load(&p), None);
        // Exactly at the size limit is read; one byte more is too large.
        let mut text = String::from("date = \"2026-11-05\"\n#");
        text.push_str(&"x".repeat(MAX_FILE_BYTES as usize - text.len()));
        std::fs::write(&p, &text).expect("write");
        assert_eq!(load(&p).map(|f| f.date), Some("2026-11-05".to_string()));
        text.push('x');
        std::fs::write(&p, &text).expect("write");
        assert_eq!(load(&p), None);
        let _ = std::fs::remove_dir_all(p.parent().expect("dir"));
    }

    #[test]
    fn a_date_that_goes_back_resets_but_writes_no_future_day() {
        let (usage, history) = tmp_files("clockback");
        let (t, l) = table_with(6_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        let earlier = D.add_days(-1);
        tracker.tick(&t, earlier).expect("save");
        assert!(!history.exists(), "the later day is not written");
        assert_eq!(l.used_today(), 0, "counters reset");
        assert_eq!(tracker.day(), earlier);
        assert_eq!(load(&usage), Some(UsageFile { date: earlier.to_string(), used: BTreeMap::new() }));

        // A usage file from a later day is neither restored nor written at start.
        save(&usage, &UsageFile { date: D.to_string(), used: phone(9_000) }).expect("save");
        let (t, l) = table_with(0);
        let _ = Tracker::start(&t, earlier, Some(usage.clone()), Some(history.clone()));
        assert_eq!(l.used_today(), 0);
        assert!(!history.exists());
        cleanup(&usage);
    }

    #[test]
    fn without_files_the_day_still_rolls_over() {
        let (t, l) = table_with(1_000);
        let tracker = Tracker::new(D, None, None);
        tracker.tick(&t, D.add_days(1)).expect("nothing to save");
        assert_eq!(l.used_today(), 0);
        assert!(tracker.month_saved().is_empty());
        tracker.rename("phone", "phone 2").expect("no history: nothing to do");
    }

    /// What the history file holds for the month of `day`.
    fn file_month(history: &Path, day: Date) -> BTreeMap<String, u64> {
        usage_history::load(history).expect("history readable").month_totals(day.year, day.month)
    }

    #[test]
    fn the_month_includes_a_day_finished_within_it() {
        let (usage, history) = tmp_files("month-same");
        usage_history::append_day(&history, D.add_days(-2), &phone(100)).expect("append");
        let (t, _l) = table_with(1_000);
        let tracker = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
        assert_eq!(tracker.month_saved(), phone(100), "read at start");

        let next = D.add_days(1);
        tracker.tick(&t, next).expect("save");
        assert_eq!(tracker.month_saved(), phone(1_100), "the finished day is in");
        assert_eq!(tracker.month_saved(), file_month(&history, next));
        cleanup(&usage);
    }

    #[test]
    fn a_new_month_starts_empty() {
        let (usage, history) = tmp_files("month-new");
        let last = Date { year: 2026, month: 11, day: 30 };
        usage_history::append_day(&history, Date { year: 2026, month: 11, day: 10 }, &phone(100)).expect("append");
        let (t, l) = table_with(1_000);
        let tracker = Tracker::start(&t, last, Some(usage.clone()), Some(history.clone()));
        assert_eq!(tracker.month_saved(), phone(100));

        let first = Date { year: 2026, month: 12, day: 1 };
        tracker.tick(&t, first).expect("save");
        assert_eq!(file_month(&history, last), phone(1_100), "November is complete in the file");
        assert!(tracker.month_saved().is_empty(), "nothing of November: {:?}", tracker.month_saved());

        l.add_down(50);
        let second = first.add_days(1);
        tracker.tick(&t, second).expect("save");
        assert_eq!(tracker.month_saved(), phone(50));
        assert_eq!(tracker.month_saved(), file_month(&history, second));
        cleanup(&usage);
    }

    #[test]
    fn a_year_end_rolls_the_month_and_keeps_december() {
        let (usage, history) = tmp_files("year-end");
        let last = Date { year: 2026, month: 12, day: 31 };
        usage_history::append_day(&history, last.add_days(-3), &phone(100)).expect("append");
        let (t, l) = table_with(1_000);
        let tracker = Tracker::start(&t, last, Some(usage.clone()), Some(history.clone()));
        assert_eq!(tracker.month_saved(), phone(100));

        let first = Date { year: 2027, month: 1, day: 1 };
        tracker.tick(&t, first).expect("save");
        assert_eq!(tracker.day(), first);
        assert_eq!(history_day(&history, last), Some(phone(1_000)), "31 December is in the file");
        assert_eq!(file_month(&history, last), phone(1_100));
        assert!(tracker.month_saved().is_empty(), "January 2027 starts empty: {:?}", tracker.month_saved());
        assert_eq!(l.used_today(), 0);
        assert_eq!(load(&usage), Some(UsageFile { date: "2027-01-01".into(), used: BTreeMap::new() }));

        // The first January day lands in January, not December.
        l.add_down(40);
        tracker.tick(&t, first.add_days(1)).expect("save");
        assert_eq!(tracker.month_saved(), phone(40));
        assert_eq!(history_day(&history, first), Some(phone(40)));
        cleanup(&usage);
    }

    #[test]
    fn several_days_old_usage_file_writes_only_that_one_day() {
        let (usage, history) = tmp_files("catchup-old");
        let then = D.add_days(-4);
        save(&usage, &UsageFile { date: then.to_string(), used: phone(5_000) }).expect("save");
        let (t, l) = table_with(0);
        let tracker = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
        let h = usage_history::load(&history).expect("history");
        assert_eq!(h.days.keys().copied().collect::<Vec<_>>(), vec![then], "only the day in the file");
        assert_eq!(h.days[&then], phone(5_000));
        assert_eq!(l.used_today(), 0);
        assert_eq!(tracker.month_saved(), phone(5_000), "the month cache sees it at once");

        // A catch-up across a month end puts the day in its own month.
        cleanup(&usage);
        let (usage, history) = tmp_files("catchup-old-month");
        let old = Date { year: 2026, month: 10, day: 30 };
        save(&usage, &UsageFile { date: old.to_string(), used: phone(8) }).expect("save");
        let (t, _l) = table_with(0);
        let tracker = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
        assert_eq!(history_day(&history, old), Some(phone(8)));
        assert!(tracker.month_saved().is_empty(), "October isn't this month");
        cleanup(&usage);
    }

    #[test]
    fn catching_up_twice_does_not_double_the_day() {
        // A crash after the history write but before usage.toml was replaced: the next start sees
        // the same old file again. The larger value is kept, so the day isn't counted twice.
        let (usage, history) = tmp_files("catchup-twice");
        let then = D.add_days(-1);
        save(&usage, &UsageFile { date: then.to_string(), used: phone(5_000) }).expect("save");
        for _ in 0..2 {
            let (t, _l) = table_with(0);
            let tracker = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
            assert_eq!(history_day(&history, then), Some(phone(5_000)));
            assert_eq!(tracker.month_saved(), phone(5_000));
        }
        cleanup(&usage);
    }

    #[test]
    fn an_old_usage_file_with_zeros_or_no_history_path_writes_nothing() {
        let (usage, history) = tmp_files("catchup-none");
        let then = D.add_days(-1);
        save(&usage, &UsageFile { date: then.to_string(), used: phone(0) }).expect("save");
        let (t, _l) = table_with(0);
        let _ = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
        assert!(!history.exists(), "a day of zeros isn't written");

        save(&usage, &UsageFile { date: then.to_string(), used: phone(5) }).expect("save");
        let _ = Tracker::start(&t, D, Some(usage.clone()), None);
        assert!(!history.exists(), "no history path: nothing written");
        cleanup(&usage);
    }

    #[test]
    fn a_rename_moves_the_month_too() {
        let (usage, history) = tmp_files("month-rename");
        let day = D.add_days(-1);
        let both = BTreeMap::from([("Ethernet 3".to_string(), 100), ("Ethernet 4".to_string(), 5)]);
        usage_history::append_day(&history, day, &both).expect("append");
        let (t, _l) = table_with(0);
        let tracker = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
        assert_eq!(tracker.month_saved(), both);

        tracker.rename("ethernet 3", "Ethernet 4").expect("rename");
        let moved = BTreeMap::from([("Ethernet 4".to_string(), 105)]);
        assert_eq!(history_day(&history, day), Some(moved.clone()), "moved and summed in the file");
        assert_eq!(tracker.month_saved(), moved);
        cleanup(&usage);
    }

    #[test]
    fn a_rename_without_a_history_file_creates_none() {
        let (usage, history) = tmp_files("month-rename-none");
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));
        tracker.rename("Ethernet 3", "Ethernet 4").expect("nothing to do");
        assert!(!history.exists());
        assert!(tracker.month_saved().is_empty());
        cleanup(&usage);
    }

    /// The days in the history file.
    fn file_days(history: &Path) -> Vec<Date> {
        usage_history::load(history).expect("history readable").days.keys().copied().collect()
    }

    #[test]
    fn a_clock_that_jumps_ahead_does_not_wipe_the_history() {
        let (usage, history) = tmp_files("clock-ahead");
        let (jan, jun) = (Date { year: 2026, month: 1, day: 10 }, Date { year: 2026, month: 6, day: 1 });
        usage_history::append_day(&history, jan, &phone(1)).expect("append");
        usage_history::append_day(&history, jun, &phone(2)).expect("append");
        let (t, l) = table_with(1_000);
        let tracker = Tracker::new(D, Some(usage.clone()), Some(history.clone()));

        // The clock jumps two years ahead: the real day ends and is written; nothing is lost.
        let ahead = Date { year: 2028, month: 11, day: 5 };
        tracker.tick(&t, ahead).expect("save");
        assert_eq!(file_days(&history), vec![jan, jun, D]);
        assert_eq!(l.used_today(), 0);

        // A rename while the clock is still ahead drops nothing either.
        tracker.rename("phone", "Phone 2").expect("rename");
        assert_eq!(file_days(&history), vec![jan, jun, D]);
        assert_eq!(history_day(&history, jan), Some(BTreeMap::from([("Phone 2".to_string(), 1)])));
        cleanup(&usage);
    }

    #[test]
    fn a_status_read_never_sees_a_day_half_finished() {
        // "This month" is the saved days plus today's counter. While a day is finished, a read
        // must see both before or both after, never the reset counter with the old month.
        let (usage, history) = tmp_files("consistent");
        usage_history::append_day(&history, D.add_days(-1), &phone(100)).expect("append");
        let (t, l) = table_with(1_000);
        let tracker = Tracker::start(&t, D, Some(usage.clone()), Some(history.clone()));
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                tracker.tick(&t, D.add_days(1)).expect("save");
                done.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            loop {
                let finished = done.load(std::sync::atomic::Ordering::SeqCst);
                let (today, month) = tracker.month_saved_with(|| l.used_today());
                assert_eq!(today + month.values().sum::<u64>(), 1_100, "today {today}, month {month:?}");
                if finished {
                    break;
                }
            }
        });
        assert_eq!(tracker.month_saved_with(|| l.used_today()), (0, phone(1_100)));
        cleanup(&usage);
    }
}
