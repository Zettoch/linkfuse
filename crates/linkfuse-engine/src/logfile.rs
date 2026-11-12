//! Log files that can't grow without limit.
//!
//! LinkFuse can run for weeks from the tray, so its log file is capped: when it would pass
//! [`MAX_LOG_BYTES`], it is emptied and starts again with a note saying so. A failing log file
//! never stops LinkFuse (write errors are ignored).

use linkfuse_core::safe_write;
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

pub const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const RESTART_NOTE: &[u8] = b"--- log restarted: it reached its 5 MiB limit ---\n";

#[derive(Debug)]
pub struct LogFile {
    max: u64,
    /// The file and how many bytes it holds.
    inner: Mutex<(File, u64)>,
}

impl LogFile {
    /// Start a new log file, creating its folder. The previous run's log is kept next to it as
    /// `<name>.prev.log` (see [`previous_path`]), so a crash can still be looked into after
    /// LinkFuse was opened again.
    pub fn create(path: &Path) -> io::Result<Arc<LogFile>> {
        Self::create_with_limit(path, MAX_LOG_BYTES)
    }

    /// The log folder can be changed by any program running as you, so links are never followed
    /// (see [`safe_write`]): a folder that is a link is refused, and the log is a new file.
    fn create_with_limit(path: &Path, max: u64) -> io::Result<Arc<LogFile>> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
            safe_write::check_folder(dir)?;
        }
        // Keep the last log as `.prev.log`. A rename moves a link itself, never its target, and
        // replaces a link at the new name the same way. A plain folder at the log name is left
        // alone (the log can't be made then).
        if std::fs::symlink_metadata(path).is_ok_and(|m| !m.is_dir()) && std::fs::rename(path, previous_path(path)).is_err() {
            // For example a folder at `.prev.log`. Remove the old log instead (a link is removed,
            // not its target); if even that fails, there is no log file.
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Arc::new(LogFile { max, inner: Mutex::new((safe_write::create_new(path)?, 0)) }))
    }

    /// Append `buf`, starting the file over first if it would pass the limit.
    pub fn write(&self, buf: &[u8]) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (file, len) = &mut *guard;
        if *len + buf.len() as u64 > self.max {
            let restarted = file.set_len(0).and_then(|()| file.seek(SeekFrom::Start(0))).and_then(|_| file.write_all(RESTART_NOTE));
            *len = if restarted.is_ok() { RESTART_NOTE.len() as u64 } else { *len };
        }
        if file.write_all(buf).is_ok() {
            *len += buf.len() as u64;
        }
    }
}

/// Where the previous run's log is kept: `linkfuse-gui.log` → `linkfuse-gui.prev.log`.
pub fn previous_path(path: &Path) -> std::path::PathBuf {
    path.with_extension("prev.log")
}

/// A cheap handle to a [`LogFile`] that implements [`Write`] (one per log event, as
/// `tracing_subscriber` expects).
#[derive(Debug, Clone)]
pub struct LogWriter(pub Arc<LogFile>);

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A test that can't make a link skips, but fails in CI (GitHub Actions), where links can be made.
    pub(crate) fn skip_or_fail(why: &str) {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "in CI: {why}");
        eprintln!("skipped: {why}");
    }

    #[test]
    fn starts_over_instead_of_growing_past_the_limit() {
        let dir = std::env::temp_dir().join(format!("linkfuse-logfile-test-{}", std::process::id()));
        let path = dir.join("test.log");
        let log = LogFile::create_with_limit(&path, 100).expect("create");
        let line = [b'x'; 30];
        for _ in 0..3 {
            log.write(&line);
        }
        assert_eq!(std::fs::metadata(&path).expect("meta").len(), 90);
        log.write(&line); // 120 > 100: start over
        let text = std::fs::read(&path).expect("read");
        assert!(text.starts_with(RESTART_NOTE));
        assert_eq!(text.len(), RESTART_NOTE.len() + 30);
        for _ in 0..20 {
            LogWriter(Arc::clone(&log)).write_all(&line).expect("write");
        }
        assert!(std::fs::metadata(&path).expect("meta").len() <= 100);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_previous_runs_log_is_kept() {
        let dir = std::env::temp_dir().join(format!("linkfuse-logfile-prev-{}", std::process::id()));
        let path = dir.join("linkfuse-gui.log");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(previous_path(&path), dir.join("linkfuse-gui.prev.log"));
        LogFile::create(&path).expect("create").write(b"first run\n");
        LogFile::create(&path).expect("create").write(b"second run\n");
        LogFile::create(&path).expect("create").write(b"third run\n");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "third run\n");
        assert_eq!(std::fs::read_to_string(previous_path(&path)).expect("read"), "second run\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-logfile-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn a_folder_at_the_previous_name_drops_the_old_log() {
        let dir = tmp_dir("prev-folder");
        let path = dir.join("linkfuse-gui.log");
        std::fs::write(&path, "old run\n").expect("write");
        std::fs::create_dir_all(previous_path(&path)).expect("a folder named .prev.log");
        LogFile::create(&path).expect("create").write(b"new run\n");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "new run\n");
        assert!(previous_path(&path).is_dir(), "the folder is left alone");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_at_the_log_name_means_no_log_file() {
        let dir = tmp_dir("log-folder");
        let path = dir.join("linkfuse-gui.log");
        std::fs::create_dir_all(path.join("inside")).expect("a folder named like the log");
        assert!(LogFile::create(&path).is_err());
        assert!(path.join("inside").is_dir(), "the folder is left alone");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hard_link_at_the_log_name_does_not_empty_the_other_file() {
        let dir = tmp_dir("hardlink");
        let path = dir.join("linkfuse-gui.log");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim").expect("write");

        // Rotated away: the link becomes `.prev.log`, the victim is unchanged.
        std::fs::hard_link(&victim, &path).expect("hard link at the log name");
        LogFile::create(&path).expect("create").write(b"run\n");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "run\n");

        // The rename fails (a folder at `.prev.log`): the link is removed, not written through.
        std::fs::remove_file(previous_path(&path)).expect("remove prev");
        std::fs::create_dir_all(previous_path(&path)).expect("a folder named .prev.log");
        std::fs::remove_file(&path).expect("remove log");
        std::fs::hard_link(&victim, &path).expect("hard link at the log name");
        LogFile::create(&path).expect("create").write(b"another run\n");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "another run\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn file_links_at_the_log_names_are_not_followed() {
        let dir = tmp_dir("symlink");
        let path = dir.join("linkfuse-gui.log");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim").expect("write");
        let missing = dir.join("missing.txt");
        // A link to a missing file at the log name, and a link to a file at `.prev.log`.
        if let Err(e) = std::os::windows::fs::symlink_file(&missing, &path) {
            skip_or_fail(&format!("can't make a file link here ({e}); needs Developer Mode or admin"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        std::os::windows::fs::symlink_file(&victim, previous_path(&path)).expect("second link");
        LogFile::create(&path).expect("create").write(b"run\n");
        assert!(!missing.exists(), "the link's target was not created");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "run\n");
        assert!(!std::fs::symlink_metadata(&path).expect("meta").file_type().is_symlink());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_linked_log_folder_is_refused() {
        let dir = tmp_dir("junction");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).expect("mkdir");
        let link = dir.join("link");
        if !make_junction(&link, &real) {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert!(LogFile::create(&link.join("linkfuse-gui.log")).is_err());
        assert!(std::fs::read_dir(&real).expect("list").next().is_none(), "nothing written");
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A junction at `link` to `real` (no special rights needed), made by Windows' own `mklink`.
    #[cfg(windows)]
    fn make_junction(link: &Path, real: &Path) -> bool {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let made = std::process::Command::new(linkfuse_core::hardening::system_dir().join("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(real)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let ok = matches!(made, Ok(s) if s.success());
        if !ok {
            skip_or_fail(&format!("can't make a junction here ({made:?})"));
        }
        ok
    }
}
