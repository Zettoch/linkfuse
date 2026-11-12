//! A record of crashes (panics), so they can be looked into later.
//!
//! [`install`] sets a panic hook that writes what failed and where (file and line) to the log and
//! appends it to `%LOCALAPPDATA%\LinkFuse\crash.log`. Release builds are stripped, so there is no
//! useful backtrace: the place in the code is what helps. The file keeps only the latest crashes
//! (it is cut to the newest half once it passes [`MAX_CRASH_LOG_BYTES`]).

use linkfuse_core::safe_write;
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// The crash file never grows past this.
pub const MAX_CRASH_LOG_BYTES: u64 = 64 * 1024;

/// One crash record written at a time in this process.
static LOCK: Mutex<()> = Mutex::new(());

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

/// Add `entry` to the crash file, first cutting the file to its newest half if it would grow
/// past the limit. The file is read with a size limit and written whole with
/// [`safe_write::write_atomic`], so a link at its name is never followed. A file that can't be
/// read (missing, too large, a link) starts again. Errors are ignored: recording a crash must
/// never cause another one.
fn record(path: &Path, entry: &str) {
    // Two threads that crash at once take turns, so neither record is lost. A panic in here
    // would abort the program rather than run this hook again, so this can't deadlock.
    let _turn = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let mut text = safe_write::read_bounded(path, MAX_CRASH_LOG_BYTES).unwrap_or_default();
    if (text.len() + entry.len()) as u64 > MAX_CRASH_LOG_BYTES {
        // Keep the newest half, starting at a line.
        let cut = text.len() / 2;
        let start = text.get(cut..).and_then(|rest| rest.iter().position(|&b| b == b'\n')).map_or(text.len(), |p| cut + p + 1);
        text.drain(..start);
    }
    text.extend_from_slice(entry.as_bytes());
    let _ = safe_write::write_atomic(path, &text);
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

    #[test]
    fn a_crash_file_that_is_too_large_or_a_link_starts_again() {
        let dir = std::env::temp_dir().join(format!("linkfuse-crash-links-{}", std::process::id()));
        let path = dir.join("crash.log");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        // Not written by LinkFuse (it never grows past the limit): not read, started again.
        std::fs::write(&path, vec![b'x'; MAX_CRASH_LOG_BYTES as usize * 4]).expect("write");
        record(&path, "a crash\n");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "a crash\n");

        // A hard link at the name: the name is replaced, the other file is unchanged.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim\n").expect("write");
        std::fs::remove_file(&path).expect("remove");
        std::fs::hard_link(&victim, &path).expect("hard link");
        record(&path, "another crash\n");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim\n");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "victim\nanother crash\n");

        #[cfg(windows)]
        {
            std::fs::remove_file(&path).expect("remove");
            if let Err(e) = std::os::windows::fs::symlink_file(&victim, &path) {
                crate::logfile::tests::skip_or_fail(&format!("the file link part: can't make one here ({e}); needs Developer Mode or admin"));
            } else {
                record(&path, "third crash\n");
                assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim\n", "the link's target is unchanged");
                assert_eq!(std::fs::read_to_string(&path).expect("read"), "third crash\n", "a link is not read");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
