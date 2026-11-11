//! A record of crashes (panics), so they can be looked into later.
//!
//! [`install`] sets a panic hook that writes what failed and where (file and line) to the log and
//! appends it to `%LOCALAPPDATA%\LinkFuse\crash.log`. Release builds are stripped, so there is no
//! useful backtrace: the place in the code is what helps. The file keeps only the latest crashes
//! (it is cut to the newest half once it passes [`MAX_CRASH_LOG_BYTES`]).

use std::fs::OpenOptions;
use std::io::Write;
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};

/// The crash file never grows past this.
pub const MAX_CRASH_LOG_BYTES: u64 = 64 * 1024;

/// Record every panic in the log and in `crash_log` (if given), then let Rust's own handling go
/// on as before. `program`: which program this is, for the record.
pub fn install(crash_log: Option<PathBuf>, program: &'static str) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let what = describe(info);
        tracing::error!("LinkFuse crashed: {what}");
        if let Some(path) = &crash_log {
            let entry = format!(
                "{} {program} {}: {what}\n",
                linkfuse_core::clock::now_local(),
                env!("CARGO_PKG_VERSION")
            );
            record(path, &entry);
        }
        previous(info);
    }));
}

/// One line: the thread, the message and the place in the code.
fn describe(info: &PanicHookInfo<'_>) -> String {
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("(no message)");
    let place = info.location().map_or_else(|| "an unknown place".to_string(), |l| format!("{}:{}", l.file(), l.line()));
    let thread = std::thread::current();
    let message: String = message.chars().take(1000).map(|c| if c.is_control() { ' ' } else { c }).collect();
    format!("thread {:?} at {place}: {message}", thread.name().unwrap_or("unnamed"))
}

/// Append `entry` to the crash file, first cutting the file to its newest half if it would grow
/// past the limit. Errors are ignored: recording a crash must never cause another one.
fn record(path: &Path, entry: &str) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let len = std::fs::metadata(path).map_or(0, |m| m.len());
    if len + entry.len() as u64 > MAX_CRASH_LOG_BYTES
        && let Ok(old) = std::fs::read(path)
    {
        // Keep the newest half, starting at a line.
        let cut = old.len() / 2;
        let start = old[cut..].iter().position(|&b| b == b'\n').map_or(old.len(), |p| cut + p + 1);
        let _ = std::fs::write(path, &old[start..]);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(entry.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_crash_file_keeps_the_newest_crashes_only() {
        let dir = std::env::temp_dir().join(format!("linkfuse-crash-test-{}", std::process::id()));
        let path = dir.join("crash.log");
        let _ = std::fs::remove_dir_all(&dir);
        record(&path, "first crash\n");
        record(&path, "second crash\n");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "first crash\nsecond crash\n");

        let line = format!("{}\n", "x".repeat(99));
        for _ in 0..2000 {
            record(&path, &line); // 200 KB in all
        }
        record(&path, "newest crash\n");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.len() as u64 <= MAX_CRASH_LOG_BYTES, "{} bytes", text.len());
        assert!(!text.contains("first crash"), "the oldest went first");
        assert!(text.ends_with("newest crash\n"));
        assert!(text.lines().all(|l| l == "newest crash" || l.len() == 99), "only whole lines are kept");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
