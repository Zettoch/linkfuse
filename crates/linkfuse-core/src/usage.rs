//! Persisting today's per-link data usage, so restarting LinkFuse doesn't reset daily caps.
//!
//! File (TOML, written atomically via a temp file + rename):
//! ```toml
//! date = "2026-11-05"
//! [used]
//! "Ethernet 3" = 123456789
//! ```
//! A file from an earlier day is ignored (a new day starts at zero). Only usage of traffic
//! LinkFuse itself carries is counted; its own small health checks are not.

use crate::clock::{self, Date};
use crate::link::LinkTable;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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
/// (worst case a restart forgets earlier usage; it never blocks startup).
pub fn load(path: &Path) -> Option<UsageFile> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        tracing::warn!(path = %path.display(), "usage file is too large; ignoring it");
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    match toml::from_str::<UsageFile>(&text) {
        Ok(f) => Some(f),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "usage file is malformed; ignoring it");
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

/// Write atomically: a crash mid-write leaves the old file intact.
pub fn save(path: &Path, file: &UsageFile) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text = toml::to_string(file).map_err(io::Error::other)?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

/// Restore today's usage from `path` into the table.
pub fn restore(table: &LinkTable, path: &Path) {
    let usage = usage_for(load(path), clock::today());
    if !usage.is_empty() {
        tracing::info!(links = usage.len(), "restored today's data usage");
    }
    table.restore_usage(usage);
}

/// Background task: roll over at local midnight and save every [`SAVE_INTERVAL`] (5 s).
pub fn spawn(table: Arc<LinkTable>, path: PathBuf) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut day = clock::today();
        let mut tick = tokio::time::interval(SAVE_INTERVAL);
        tick.tick().await;
        loop {
            tick.tick().await;
            let now = clock::today();
            if now != day {
                // Caps are per day, so yesterday's totals aren't needed any more.
                table.start_new_day();
                tracing::info!(date = %now, "new day: data usage counters reset");
                day = now;
            }
            if let Err(e) = save(&path, &snapshot(&table, day)) {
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
}
