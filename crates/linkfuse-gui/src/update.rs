//! *Check for updates* on the Settings page: which version GitHub has as the newest release.
//!
//! Only when the button is clicked. Windows' own `curl.exe` asks for the address that
//! [`LATEST_URL`] leads to, which ends in the newest version's number; the page itself is not
//! loaded, and nothing is downloaded, installed or opened. The window runs as administrator, so
//! it gives the user a link to copy instead of opening a browser as administrator.

use linkfuse_core::hardening::{ToolError, ToolOutput, ToolRun, run_system_tool};
use std::fmt;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

/// The page of the newest release: what is asked, and what *Copy link* copies.
pub const LATEST_URL: &str = "https://github.com/Zettoch/linkfuse/releases/latest";

/// Where [`LATEST_URL`] leads, up to the version.
const TAG_PREFIX: &str = "https://github.com/Zettoch/linkfuse/releases/tag/v";

/// `--disable` must come first: without it curl reads a `.curlrc` from the user's folders, which
/// any program running as the user can write.
const CURL_ARGS: [&str; 14] = [
    "--disable",
    "--silent",
    "--show-error",
    "--proto",
    "=https",
    "--max-redirs",
    "0",
    "--max-time",
    "10",
    "--output",
    "NUL",
    "--write-out",
    "%{redirect_url}",
    LATEST_URL,
];

/// curl stops by itself after 10 s; this is for one that doesn't. The environment is cleared
/// because curl takes a proxy, a certificate file and its settings folder from variables.
const CURL_RUN: ToolRun = ToolRun { timeout: Duration::from_secs(15), max_read: 4096, clean_env: true };

/// The longest answer that is looked at.
const MAX_ANSWER: usize = 200;

/// The longest error text of curl's that is shown.
const MAX_ERROR_CHARS: usize = 120;

/// A released version, `X.Y.Z`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u16, pub u16, pub u16);

impl Version {
    /// Exactly three numbers of 1 to 4 digits; `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s.split('.').map(|part| {
            let digits = (1..=4).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse().ok()).flatten()
        });
        let version = Self(parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The version of this program.
pub fn this_version() -> Version {
    let version = Version::parse(env!("CARGO_PKG_VERSION"));
    debug_assert!(version.is_some(), "the package version is X.Y.Z");
    version.unwrap_or(Version(0, 0, 0))
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing newer than this program is released.
    Newest,
    Newer(Version),
    /// Why it couldn't be checked.
    Failed(String),
}

impl Outcome {
    pub fn message(&self) -> String {
        match self {
            Self::Newest => "You have the newest version.".into(),
            Self::Newer(version) => format!("LinkFuse {version} is out."),
            Self::Failed(why) => format!("Couldn't check: {}.", why.trim_end_matches('.')),
        }
    }
}

/// Compares `this` version with the newest one, asked with `run` (curl with [`CURL_ARGS`]).
fn check(this: Version, run: impl FnOnce() -> Result<ToolOutput, ToolError>) -> Outcome {
    let failed = |why: &str| Outcome::Failed(why.to_owned());
    match run() {
        Ok(out) if out.success => match newest_version(&out.stdout) {
            Some(newest) if newest > this => Outcome::Newer(newest),
            Some(_) => Outcome::Newest,
            None => failed("GitHub's answer was not understood"),
        },
        Ok(out) => Outcome::Failed(curl_error(&out.stderr)),
        Err(ToolError::Missing) => failed("Windows' curl.exe was not found"),
        Err(ToolError::TooLong) => failed("GitHub did not answer in time"),
        Err(ToolError::Start(_)) => failed("curl.exe could not start"),
    }
}

/// Asks GitHub. Blocks for up to 15 s.
pub fn check_now() -> Outcome {
    check(this_version(), || run_system_tool("curl.exe", &CURL_ARGS, CURL_RUN))
}

/// The version in curl's answer: the address of its release page, and nothing else. A hotel's
/// sign-in page or a proxy's error page is no answer.
fn newest_version(answer: &[u8]) -> Option<Version> {
    let answer = answer.trim_ascii_end();
    if answer.len() > MAX_ANSWER {
        return None;
    }
    Version::parse(std::str::from_utf8(answer).ok()?.strip_prefix(TAG_PREFIX)?)
}

/// The first line of curl's error output, short and printable.
fn curl_error(stderr: &[u8]) -> String {
    let line = stderr.split(|b| matches!(b, b'\r' | b'\n')).next().unwrap_or_default();
    let line = line.strip_prefix(b"curl:").unwrap_or(line).trim_ascii();
    if line.is_empty() {
        return "curl failed".into();
    }
    let printable = |&b: &u8| if b == b' ' || b.is_ascii_graphic() { char::from(b) } else { '?' };
    line.iter().take(MAX_ERROR_CHARS).map(printable).collect()
}

/// The Settings page's check: one at a time, on its own thread.
#[derive(Debug, Default)]
pub struct UpdateCheck {
    job: Option<Receiver<Outcome>>,
    /// What the last check found.
    pub result: Option<Outcome>,
    /// The link was copied since that check.
    pub copied: bool,
}

impl UpdateCheck {
    /// A check is under way.
    pub fn checking(&self) -> bool {
        self.job.is_some()
    }

    /// Starts `check` unless one is under way. `wake` is called when it is done.
    pub fn start(&mut self, check: impl FnOnce() -> Outcome + Send + 'static, wake: impl FnOnce() + Send + 'static) {
        if self.checking() {
            return;
        }
        self.result = None;
        self.copied = false;
        let (tx, rx) = channel();
        let spawned = std::thread::Builder::new().name("update-check".into()).spawn(move || {
            let _ = tx.send(check());
            wake();
        });
        match spawned {
            Ok(_) => self.job = Some(rx),
            Err(e) => {
                tracing::warn!("could not check for updates: {e}");
                self.result = Some(Outcome::Failed("the check could not start".into()));
            }
        }
    }

    /// Takes the result of a check that is done.
    pub fn poll(&mut self) {
        let Some(rx) = &self.job else { return };
        let outcome = match rx.try_recv() {
            Ok(outcome) => outcome,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Outcome::Failed("the check stopped".into()),
        };
        self.job = None;
        self.result = Some(outcome);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    const THIS: Version = Version(0, 8, 2);

    fn answered(stdout: &[u8]) -> Outcome {
        check(THIS, || Ok(ToolOutput { success: true, stdout: stdout.to_vec(), stderr: Vec::new() }))
    }

    fn failed_with(stderr: &[u8]) -> Outcome {
        check(THIS, || Ok(ToolOutput { success: false, stdout: Vec::new(), stderr: stderr.to_vec() }))
    }

    fn failed(why: &str) -> Outcome {
        Outcome::Failed(why.into())
    }

    #[test]
    fn versions_parse_strictly() {
        assert_eq!(Version::parse("0.8.2"), Some(Version(0, 8, 2)));
        assert_eq!(Version::parse("10.0.1234"), Some(Version(10, 0, 1234)));
        for bad in ["", "0.8", "0.8.2.1", "0.8.x", "00000.1.1", "0.8.2-rc1", " 0.8.2", "+1.0.0", "0..2", "0.8.٢"] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
        assert_eq!(this_version().to_string(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn the_answer_must_be_the_tag_address() {
        for end in ["", "\r\n", "\n"] {
            let answer = format!("https://github.com/Zettoch/linkfuse/releases/tag/v0.9.0{end}");
            assert_eq!(answered(answer.as_bytes()), Outcome::Newer(Version(0, 9, 0)), "{answer:?}");
        }
    }

    #[test]
    fn a_foreign_redirect_is_not_understood() {
        let long = "a".repeat(300);
        for answer in [
            "",
            "https://example.com/Zettoch/linkfuse/releases/tag/v9.9.9",
            "http://github.com/Zettoch/linkfuse/releases/tag/v0.9.0",
            "https://github.com/Zettoch/linkfuse/releases/tag/v0.9.0/x",
            "https://github.com/Zettoch/linkfuse/releases/tag/0.9.0",
            "https://github.com/Zettoch/linkfuse/releases",
            " https://github.com/Zettoch/linkfuse/releases/tag/v0.9.0",
            long.as_str(),
        ] {
            assert_eq!(answered(answer.as_bytes()), failed("GitHub's answer was not understood"), "{answer:?}");
        }
        assert_eq!(answered(b"\xff\xfe"), failed("GitHub's answer was not understood"));
    }

    #[test]
    fn same_or_older_is_the_newest() {
        let newest = |this, tag: &str| {
            let stdout = format!("https://github.com/Zettoch/linkfuse/releases/tag/v{tag}").into_bytes();
            check(this, || Ok(ToolOutput { success: true, stdout, stderr: Vec::new() }))
        };
        assert_eq!(newest(THIS, "0.8.2"), Outcome::Newest);
        assert_eq!(newest(THIS, "0.8.1"), Outcome::Newest);
        assert_eq!(newest(Version(0, 8, 9), "0.8.10"), Outcome::Newer(Version(0, 8, 10)), "numbers, not text");
    }

    #[test]
    fn curls_error_becomes_one_short_line() {
        let dns = failed("(6) Could not resolve host: github.com");
        assert_eq!(failed_with(b"curl: (6) Could not resolve host: github.com\r\nmore"), dns);
        assert_eq!(failed_with(&[b'x'; 500]), failed(&"x".repeat(120)));
        assert_eq!(failed_with(b"bad \x1b[31m\xe9 name"), failed("bad ?[31m? name"));
        for nothing in [&b""[..], b"\r\n", b"curl: "] {
            assert_eq!(failed_with(nothing), failed("curl failed"));
        }
    }

    #[test]
    fn runner_errors_are_named() {
        assert_eq!(check(THIS, || Err(ToolError::Missing)), failed("Windows' curl.exe was not found"));
        assert_eq!(check(THIS, || Err(ToolError::TooLong)), failed("GitHub did not answer in time"));
        let start = || Err(ToolError::Start(std::io::Error::other("x")));
        assert_eq!(check(THIS, start), failed("curl.exe could not start"));
    }

    #[test]
    fn the_messages() {
        assert_eq!(Outcome::Newest.message(), "You have the newest version.");
        assert_eq!(Outcome::Newer(Version(0, 9, 0)).message(), "LinkFuse 0.9.0 is out.");
        assert_eq!(failed("x").message(), "Couldn't check: x.");
        assert_eq!(failed("SSL failed.").message(), "Couldn't check: SSL failed.", "one full stop");
    }

    #[test]
    fn curl_args_are_fixed() {
        // First, or curl reads the user's .curlrc before it sees it.
        assert_eq!(CURL_ARGS.first(), Some(&"--disable"));
        assert_eq!(CURL_ARGS.last(), Some(&LATEST_URL));
        for pair in [
            ["--proto", "=https"],
            ["--max-redirs", "0"],
            ["--max-time", "10"],
            ["--output", "NUL"],
            ["--write-out", "%{redirect_url}"],
        ] {
            assert!(CURL_ARGS.windows(2).any(|w| w == pair), "{pair:?}");
        }
        assert!(!CURL_ARGS.iter().any(|a| ["-L", "--location", "-k", "--insecure"].contains(a)));
    }

    #[test]
    fn a_second_click_while_checking_starts_nothing() {
        let mut update = UpdateCheck::default();
        let (go, wait) = mpsc::channel::<()>();
        let (woken, wake) = mpsc::channel();
        update.start(
            move || {
                let _ = wait.recv();
                Outcome::Newest
            },
            move || woken.send(()).expect("the test waits"),
        );
        assert!(update.checking());
        update.start(|| failed("a second check"), || panic!("a second check ran"));
        update.poll();
        assert!(update.checking() && update.result.is_none());

        go.send(()).expect("the check waits");
        wake.recv().expect("it ends");
        update.poll();
        assert!(!update.checking());
        assert_eq!(update.result, Some(Outcome::Newest));
    }

    #[test]
    fn a_new_check_clears_the_last_result() {
        let mut update = UpdateCheck { result: Some(failed("x")), copied: true, ..Default::default() };
        update.start(|| Outcome::Newest, || {});
        assert!(update.result.is_none() && !update.copied);
    }

    #[test]
    fn a_check_that_dies_can_be_tried_again() {
        let (tx, rx) = mpsc::channel();
        let mut update = UpdateCheck { job: Some(rx), ..Default::default() };
        drop(tx);
        update.poll();
        assert!(!update.checking());
        assert_eq!(update.result, Some(failed("the check stopped")));
    }

    #[test]
    fn copying_reaches_windows() {
        // Without this feature egui keeps what is copied to itself, and says nothing.
        let manifest = include_str!("../Cargo.toml");
        let eframe = manifest.lines().find(|l| l.starts_with("eframe = ")).expect("eframe's line");
        assert!(eframe.contains("\"clipboard\""), "{eframe}");
    }

    /// The real request: `cargo test -p linkfuse-gui update -- --ignored`.
    #[test]
    #[ignore = "asks github.com"]
    fn really_asks_github() {
        let outcome = check_now();
        assert!(matches!(outcome, Outcome::Newest | Outcome::Newer(_)), "{outcome:?}");
    }
}
