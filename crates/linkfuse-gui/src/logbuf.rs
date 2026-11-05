//! Logging for the window: every log line goes to the log file and to a small in-memory list
//! that the Log screen shows.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};

/// Lines kept for the Log screen.
pub const MAX_LINES: usize = 300;
/// Longer lines are cut (keeps memory bounded whatever is logged).
const MAX_LINE_CHARS: usize = 1000;

#[derive(Debug, Clone, Default)]
pub struct LogLines(Arc<Mutex<VecDeque<String>>>);

impl LogLines {
    pub fn push_text(&self, text: &str) {
        let mut q = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if q.len() == MAX_LINES {
                q.pop_front();
            }
            q.push_back(line.chars().take(MAX_LINE_CHARS).collect());
        }
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).iter().cloned().collect()
    }
}

/// `tracing_subscriber` writer: the file (if it could be opened) plus [`LogLines`].
#[derive(Clone)]
pub struct Tee {
    pub file: Option<Arc<Mutex<File>>>,
    pub lines: LogLines,
}

impl Write for Tee {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(f) = &self.file {
            // A failing log file must never break LinkFuse.
            let _ = f.lock().unwrap_or_else(PoisonError::into_inner).write_all(buf);
        }
        self.lines.push_text(&String::from_utf8_lossy(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(f) = &self.file {
            let _ = f.lock().unwrap_or_else(PoisonError::into_inner).flush();
        }
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Tee {
    type Writer = Tee;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_lines_and_length() {
        let l = LogLines::default();
        for i in 0..(MAX_LINES + 50) {
            l.push_text(&format!("line {i}\n"));
        }
        let s = l.snapshot();
        assert_eq!(s.len(), MAX_LINES);
        assert_eq!(s[0], "line 50");
        l.push_text(&"x".repeat(5000));
        assert_eq!(l.snapshot().last().map(|s| s.chars().count()), Some(MAX_LINE_CHARS));
        l.push_text("\n\n  \n");
        assert_eq!(l.snapshot().len(), MAX_LINES, "blank lines are skipped");
    }
}
