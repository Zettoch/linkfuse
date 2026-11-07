//! One LinkFuse window at a time.
//!
//! The running window holds a lock on `linkfuse-gui.lock`. A second copy (e.g. the desktop
//! shortcut double-clicked while LinkFuse sits in the tray) finds the lock taken, leaves a
//! `show-window` request for the running window to come to the front, and exits, without
//! touching its log or settings.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

pub enum Instance {
    /// This is the only window; keep the value alive for as long as the program runs.
    First(Option<File>),
    /// Another window is already running.
    Second,
}

/// Take the single-instance lock. If the lock file can't be used at all (no `%LOCALAPPDATA%`,
/// permissions), carry on as the only window rather than refuse to start.
pub fn acquire(lock_path: Option<&Path>) -> Instance {
    let Some(path) = lock_path else { return Instance::First(None) };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // Opened without truncating: the file only exists to be locked.
    let file = match OpenOptions::new().create(true).truncate(false).write(true).open(path) {
        Ok(f) => f,
        Err(_) => return Instance::First(None),
    };
    match file.try_lock() {
        Ok(()) => Instance::First(Some(file)),
        Err(TryLockError::WouldBlock) => Instance::Second,
        Err(TryLockError::Error(_)) => Instance::First(None),
    }
}

/// Second copy: ask the running window to show itself.
pub fn request_show(request_path: Option<&Path>) {
    if let Some(p) = request_path {
        let _ = std::fs::write(p, b"show");
    }
}

/// Running window: whether a second copy asked to show the window (the request is consumed).
pub fn take_show_request(request_path: Option<&Path>) -> bool {
    request_path.is_some_and(|p| std::fs::remove_file(p).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_copy_is_detected_and_can_ask_the_first_to_show() {
        let dir = std::env::temp_dir().join(format!("linkfuse-instance-test-{}", std::process::id()));
        let lock = dir.join("gui.lock");
        let show = dir.join("show-window");
        let first = acquire(Some(&lock));
        assert!(matches!(first, Instance::First(Some(_))));
        assert!(matches!(acquire(Some(&lock)), Instance::Second), "lock is held");

        assert!(!take_show_request(Some(&show)), "nothing asked yet");
        request_show(Some(&show));
        assert!(take_show_request(Some(&show)));
        assert!(!take_show_request(Some(&show)), "a request is used once");

        drop(first);
        assert!(matches!(acquire(Some(&lock)), Instance::First(Some(_))), "free again after the first exits");
        assert!(matches!(acquire(None), Instance::First(None)), "no lock path: run anyway");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
