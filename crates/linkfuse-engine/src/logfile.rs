//! Log files that can't grow without limit.
//!
//! LinkFuse can run for weeks from the tray, so its log file is capped: when it would pass
//! [`MAX_LOG_BYTES`], it is emptied and starts again with a note saying so. A failing log file
//! never stops LinkFuse (write errors are ignored).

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

    fn create_with_limit(path: &Path, max: u64) -> io::Result<Arc<LogFile>> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        if path.is_file() {
            let _ = std::fs::rename(path, previous_path(path));
        }
        Ok(Arc::new(LogFile { max, inner: Mutex::new((File::create(path)?, 0)) }))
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
mod tests {
    use super::*;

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
}
