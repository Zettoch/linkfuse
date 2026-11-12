//! One LinkFuse window at a time.
//!
//! The running window holds a lock on `linkfuse-gui.lock`. A second copy (e.g. the desktop
//! shortcut double-clicked while LinkFuse sits in the tray) finds the lock taken, leaves a
//! `show-window` request for the running window to come to the front, and exits, without
//! touching its log or settings.
//!
//! Both files are in `%LOCALAPPDATA%\LinkFuse`, which any program running as you can change, so
//! neither is opened through a link (see [`safe_write`]).

use linkfuse_core::safe_write;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

pub enum Instance {
    /// This is the only window; keep the value alive for as long as the program runs.
    First(Option<File>),
    /// Another window is already running.
    Second,
}

/// Take the single-instance lock. If the lock file can't be used at all (no `%LOCALAPPDATA%`,
/// permissions, its folder is a link), carry on as the only window rather than refuse to start.
pub fn acquire(lock_path: Option<&Path>) -> Instance {
    let Some(path) = lock_path else { return Instance::First(None) };
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(dir);
        if safe_write::check_folder(dir).is_err() {
            return Instance::First(None);
        }
    }
    let Some(file) = open_lock_file(path) else { return Instance::First(None) };
    match file.try_lock() {
        Ok(()) => Instance::First(Some(file)),
        Err(TryLockError::WouldBlock) => Instance::Second,
        Err(TryLockError::Error(_)) => Instance::First(None),
    }
}

/// Open (or create) the lock file without following a link. Opened without truncating: the file
/// only exists to be locked, and nothing is ever written to it. A link at its name (planted: the
/// running window's lock is never a link) is removed, which removes the link and not its target,
/// and the file is made again once.
fn open_lock_file(path: &Path) -> Option<File> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    match safe_write::open_no_follow(path, &options) {
        Ok(f) => Some(f),
        Err(_) if safe_write::is_link(path) => {
            std::fs::remove_file(path).ok()?;
            safe_write::open_no_follow(path, &options).ok()
        }
        Err(_) => None,
    }
}

/// Second copy: ask the running window to show itself. Written with
/// [`safe_write::write_atomic`], so a link at the name is replaced, never followed.
pub fn request_show(request_path: Option<&Path>) {
    if let Some(p) = request_path {
        let _ = safe_write::write_atomic(p, b"show");
    }
}

/// Running window: whether a second copy asked to show the window (the request is consumed).
/// Nothing is removed if the folder is a link (see [`safe_write::check_folder`]).
pub fn take_show_request(request_path: Option<&Path>) -> bool {
    request_path.is_some_and(|p| {
        if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty())
            && safe_write::check_folder(dir).is_err()
        {
            return false;
        }
        std::fs::remove_file(p).is_ok()
    })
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

    /// A test that can't make a link skips here, but fails in CI, where links can be made.
    fn skip_or_fail(why: &str) {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "in CI: {why}");
        eprintln!("skipped: {why}");
    }

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-instance-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn hard_links_at_the_lock_and_request_names_do_not_change_other_files() {
        let dir = tmp_dir("hardlink");
        let lock = dir.join("gui.lock");
        let show = dir.join("show-window");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim").expect("write");

        // A hard link is a plain second name: it is locked, never written or emptied.
        std::fs::hard_link(&victim, &lock).expect("hard link at the lock name");
        let first = acquire(Some(&lock));
        assert!(matches!(first, Instance::First(Some(_))));
        assert!(matches!(acquire(Some(&lock)), Instance::Second), "a second copy still sees the lock");
        drop(first);
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim");

        std::fs::hard_link(&victim, &show).expect("hard link at the request name");
        request_show(Some(&show));
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim", "the name is replaced, not written through");
        assert!(take_show_request(Some(&show)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn file_links_at_the_lock_and_request_names_are_not_followed() {
        let dir = tmp_dir("symlink");
        let lock = dir.join("gui.lock");
        let show = dir.join("show-window");
        let missing = dir.join("missing.txt");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim").expect("write");
        if let Err(e) = std::os::windows::fs::symlink_file(&missing, &lock) {
            skip_or_fail(&format!("can't make a file link here ({e}); needs Developer Mode or admin"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let first = acquire(Some(&lock));
        assert!(matches!(first, Instance::First(Some(_))), "the link is replaced by a real lock file");
        assert!(!missing.exists(), "the link's target was not created");
        assert!(!safe_write::is_link(&lock));
        assert!(matches!(acquire(Some(&lock)), Instance::Second), "a second copy still sees the lock");
        drop(first);

        std::os::windows::fs::symlink_file(&victim, &show).expect("second link");
        request_show(Some(&show));
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim");
        assert!(take_show_request(Some(&show)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
