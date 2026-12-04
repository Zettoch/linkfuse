//! Protections for a program that runs as administrator.

use std::path::PathBuf;
use std::time::Duration;

/// Turn on Windows' Redirection Guard for this process, so it doesn't follow filesystem
/// junctions that a non-administrator created. LinkFuse runs as administrator and writes in
/// folders any program running as you can change (`%APPDATA%\LinkFuse`,
/// `%LOCALAPPDATA%\LinkFuse`); without this, such a program could put a junction there and make
/// LinkFuse write where it shouldn't. Needs Windows 10 21H2, Windows 11 or later; the error says
/// why it isn't on.
pub fn enable_redirection_guard() -> Result<(), String> {
    imp::enable_redirection_guard()
}

/// The Windows system folder (normally `C:\Windows\System32`), asked from Windows itself.
/// LinkFuse runs Windows' own tools (netsh, schtasks, whoami, reg) from here, by full path.
///
/// The `SystemRoot` environment variable is not used for this: a program running as you can set
/// it for the programs you start afterwards, including the ones you start as administrator, and
/// so point them at its own copy of those tools.
pub fn system_dir() -> PathBuf {
    imp::system_dir()
}

/// Whether this process runs as administrator (a high or system integrity level). Asks
/// Windows' own `whoami.exe`, by full path from [`system_dir`], without a console window, and
/// waits for it at most [`WHOAMI_TIMEOUT`]. `false` when it can't tell (also after the
/// timeout), and on other systems. Blocks while `whoami` runs: call it off a window's thread
/// and off an async runtime's threads.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        const HIGH: &str = "S-1-16-12288";
        const SYSTEM: &str = "S-1-16-16384";
        whoami(&["/groups"]).is_some_and(|out| {
            let text = String::from_utf8_lossy(&out);
            text.contains(HIGH) || text.contains(SYSTEM)
        })
    }
    #[cfg(not(windows))]
    false
}

/// This process's Windows user as a SID, like `S-1-5-21-…-1001`. An administrator console of
/// the same user has the same SID. Asks Windows' own `whoami.exe /user`, by full path from
/// [`system_dir`], without a console window, and waits for it at most [`WHOAMI_TIMEOUT`].
/// `None` when it can't tell (also after the timeout), and on other systems. Blocks like
/// [`is_elevated`].
pub fn current_user_sid() -> Option<String> {
    #[cfg(windows)]
    {
        parse_user_sid(&whoami(&["/user", "/fo", "csv", "/nh"])?)
    }
    #[cfg(not(windows))]
    None
}

/// How long LinkFuse waits for `whoami.exe`. It normally answers well within a second. One that
/// takes longer is stopped, and its answer counts as unknown: not administrator, no user
/// (which keeps the tunnel off when the pairing record needs the user: fail closed).
pub const WHOAMI_TIMEOUT: Duration = Duration::from_secs(5);

/// How often a running `whoami.exe` is checked for having ended.
#[cfg(windows)]
const WHOAMI_CHECK_EVERY: Duration = Duration::from_millis(10);

/// The most output of `whoami.exe` that is read. `/groups` lists every group of the user, a
/// few kilobytes; a `whoami` that writes more never ends in time and counts as failed.
#[cfg(windows)]
const MAX_WHOAMI_READ: u64 = 256 * 1024;

/// Runs Windows' own `whoami.exe` with the fixed `args`: by full path from [`system_dir`] (never
/// from an environment variable), without a console window, input and error output closed.
/// Its output when it ends well within [`WHOAMI_TIMEOUT`]; else `None`, and one still running
/// is stopped.
#[cfg(windows)]
fn whoami(args: &[&str]) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    /// No console window flashes up for the call.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut child = Command::new(system_dir().join("whoami.exe"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;
    // Read on another thread while this one waits: a full pipe would hold `whoami` up.
    let reader = child.stdout.take().and_then(|out| {
        std::thread::Builder::new()
            .name("whoami-output".into())
            .spawn(move || {
                let mut text = Vec::new();
                out.take(MAX_WHOAMI_READ).read_to_end(&mut text).map(|_| text)
            })
            .ok()
    });
    let Some(reader) = reader else {
        child.stop();
        return None;
    };
    let started = std::time::Instant::now();
    let well = ended_well(
        &mut child,
        || started.elapsed() >= WHOAMI_TIMEOUT,
        || std::thread::sleep(WHOAMI_CHECK_EVERY),
    );
    if !well {
        // Not waited for: if `whoami` couldn't be stopped, its output stays open, and the
        // reader ends on its own when it does.
        return None;
    }
    // `whoami` has ended, so its output is closed and the reader done.
    reader.join().ok()?.ok()
}

/// A program that was started, as [`ended_well`] waits for it.
#[cfg_attr(not(windows), allow(dead_code))]
trait Running {
    /// `Some(true)` once it ended well, `Some(false)` once it failed, `None` while it runs.
    fn ended(&mut self) -> std::io::Result<Option<bool>>;
    /// Stops it, and waits until it has gone.
    fn stop(&mut self);
}

impl Running for std::process::Child {
    fn ended(&mut self) -> std::io::Result<Option<bool>> {
        Ok(self.try_wait()?.map(|status| status.success()))
    }
    fn stop(&mut self) {
        // Wait only for a program that was stopped: after a failed kill, waiting could take as
        // long as the program runs, and the 5 s limit would mean nothing.
        if self.kill().is_ok() {
            let _ = self.wait();
        }
    }
}

/// Waits for `child` to end: `pause` between checks, until `too_long` says so. Whether it ended
/// well. One still running then, or that can't be checked, is stopped and counts as failed.
#[cfg_attr(not(windows), allow(dead_code))]
fn ended_well(child: &mut impl Running, mut too_long: impl FnMut() -> bool, mut pause: impl FnMut()) -> bool {
    loop {
        match child.ended() {
            Ok(Some(well)) => return well,
            Ok(None) if !too_long() => pause(),
            Ok(None) | Err(_) => break,
        }
    }
    child.stop();
    false
}

/// The longest output of `whoami /user /fo csv /nh` that is read: a name of up to a few hundred
/// characters and a SID.
const MAX_WHOAMI_OUTPUT: usize = 1024;

/// The longest SID text: `S-1-`, an authority and 15 parts of up to 10 digits each.
const MAX_SID_CHARS: usize = 184;

/// The SID in the output of `whoami /user /fo csv /nh`: exactly one line,
/// `"<domain>\<user>","<SID>"`. `None` for anything else (strict: the SID decides which pairing
/// records count as this user's).
pub fn parse_user_sid(out: &[u8]) -> Option<String> {
    if out.len() > MAX_WHOAMI_OUTPUT {
        return None;
    }
    // The name may be in the console's code page; only the SID (ASCII) is used.
    let text = String::from_utf8_lossy(out);
    let line = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(&text);
    if line.contains(['\r', '\n']) {
        return None;
    }
    let (name, sid) = line.strip_suffix('"')?.rsplit_once("\",\"")?;
    let name = name.strip_prefix('"')?;
    if name.is_empty() || name.contains('"') || !is_sid(sid) {
        return None;
    }
    Some(sid.to_string())
}

/// Whether `text` is a SID as Windows writes it: `S-1-<authority>-<part>…`, decimal numbers,
/// with 1 to 15 parts after the authority.
fn is_sid(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("S-1-") else { return false };
    let numbers: Vec<&str> = rest.split('-').collect();
    text.len() <= MAX_SID_CHARS
        && (2..=16).contains(&numbers.len())
        && numbers.iter().all(|n| (1..=15).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows::Win32::System::SystemServices::{
        PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY, PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0,
    };
    use windows::Win32::System::Threading::{ProcessRedirectionTrustPolicy, SetProcessMitigationPolicy};

    /// `EnforceRedirectionTrust`, bit 0 of the policy's flags.
    const ENFORCE: u32 = 1;

    pub fn enable_redirection_guard() -> Result<(), String> {
        let policy =
            PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY { Anonymous: PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0 { Flags: ENFORCE } };
        // SAFETY: Windows reads exactly `size_of` bytes from `policy`, a plain struct that
        // outlives the call, and doesn't keep the pointer.
        unsafe {
            SetProcessMitigationPolicy(
                ProcessRedirectionTrustPolicy,
                (&raw const policy).cast(),
                size_of::<PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY>(),
            )
        }
        .map_err(|e| e.to_string())
    }

    pub fn system_dir() -> PathBuf {
        // 260 is MAX_PATH, the longest the system folder's path can be.
        let mut buf = [0u16; 260];
        // SAFETY: Windows writes at most `buf.len()` UTF-16 units into `buf`, which is ours and
        // outlives the call.
        let len = unsafe { GetSystemDirectoryW(Some(&mut buf[..])) } as usize;
        if len == 0 || len >= buf.len() {
            // Not seen on a real system. Still never the environment: this fixed path.
            return PathBuf::from(r"C:\Windows\System32");
        }
        PathBuf::from(OsString::from_wide(&buf[..len]))
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::PathBuf;

    pub fn enable_redirection_guard() -> Result<(), String> {
        Ok(())
    }

    pub fn system_dir() -> PathBuf {
        PathBuf::from(r"C:\Windows\System32")
    }
}

#[cfg(test)]
mod sid_tests {
    use super::parse_user_sid;

    const SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

    #[test]
    fn the_sid_is_read_from_whoamis_one_line() {
        let line = format!("\"desktop-abc\\someone\",\"{SID}\"\r\n");
        assert_eq!(parse_user_sid(line.as_bytes()).as_deref(), Some(SID));
        // Without the line end, or with a bare LF: the same.
        assert_eq!(parse_user_sid(line.trim_end().as_bytes()).as_deref(), Some(SID));
        assert_eq!(parse_user_sid(format!("\"pc\\me\",\"{SID}\"\n").as_bytes()).as_deref(), Some(SID));
        // A name that isn't UTF-8 (the console's code page) still gives the SID.
        let mut odd = b"\"pc\\J\x81rgen\",\"".to_vec();
        odd.extend_from_slice(SID.as_bytes());
        odd.extend_from_slice(b"\"\r\n");
        assert_eq!(parse_user_sid(&odd).as_deref(), Some(SID));
        // Well-known SIDs have fewer parts.
        assert_eq!(parse_user_sid(b"\"nt authority\\system\",\"S-1-5-18\"").as_deref(), Some("S-1-5-18"));
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            String::new(),
            "\r\n".into(),
            SID.into(),
            format!("\"{SID}\""),
            format!("\"pc\\me\",{SID}"),
            format!("\"pc\\me\",\"{SID}"),
            format!("pc\\me,\"{SID}\""),
            format!("\"\",\"{SID}\""),
            format!("\"pc\\me\",\"{SID}\"\r\n\"pc\\other\",\"{SID}\""),
            format!("\"pc\\me\",\"{SID}\"\r\n\r\n"),
            format!("\"pc\\me\",\"{SID}\",\"more\""),
            format!("\"pc\\\"me\",\"{SID}\""),
            "\"pc\\me\",\"S-1-5\"".into(),
            "\"pc\\me\",\"S-2-5-21-1\"".into(),
            "\"pc\\me\",\"s-1-5-21-1\"".into(),
            "\"pc\\me\",\"S-1-5-21-\"".into(),
            "\"pc\\me\",\"S-1-5--21\"".into(),
            "\"pc\\me\",\"S-1-0x5-21\"".into(),
            "\"pc\\me\",\"S-1-5-21-1 \"".into(),
            "\"pc\\me\",\"S-1-5-21-1234567890123456\"".into(),
            format!("\"pc\\me\",\"S-1-5{}\"", "-1".repeat(16)),
            "INFO: no user".into(),
        ] {
            assert_eq!(parse_user_sid(bad.as_bytes()), None, "{bad:?}");
        }
        // Too much output is not read.
        let long = format!("\"{}\",\"{SID}\"", "a".repeat(2000));
        assert_eq!(parse_user_sid(long.as_bytes()), None);
    }
}

#[cfg(test)]
mod wait_tests {
    use super::{Running, ended_well};
    use std::cell::Cell;
    use std::io;

    /// A made-up program: ends (well or not) at the given check, or never.
    struct Fake {
        ends_at: Option<(u32, bool)>,
        checks: u32,
        broken: bool,
        stopped: u32,
    }

    fn fake(ends_at: Option<(u32, bool)>) -> Fake {
        Fake { ends_at, checks: 0, broken: false, stopped: 0 }
    }

    impl Running for Fake {
        fn ended(&mut self) -> io::Result<Option<bool>> {
            self.checks += 1;
            if self.broken {
                return Err(io::Error::other("can't tell"));
            }
            Ok(self.ends_at.filter(|(at, _)| self.checks >= *at).map(|(_, well)| well))
        }
        fn stop(&mut self) {
            self.stopped += 1;
        }
    }

    #[test]
    fn a_program_that_ends_in_time_gives_its_result() {
        // Counted, not timed: "too long" is the fifth pause here.
        for well in [true, false] {
            let mut child = fake(Some((3, well)));
            let pauses = Cell::new(0);
            assert_eq!(ended_well(&mut child, || pauses.get() >= 5, || pauses.set(pauses.get() + 1)), well);
            assert_eq!((child.checks, pauses.get(), child.stopped), (3, 2, 0), "never stopped");
        }
        // Done at the first check: no pause at all.
        let mut child = fake(Some((1, true)));
        let pauses = Cell::new(0);
        assert!(ended_well(&mut child, || pauses.get() >= 5, || pauses.set(pauses.get() + 1)));
        assert_eq!((child.checks, pauses.get()), (1, 0));
    }

    #[test]
    fn a_program_that_takes_too_long_is_stopped_and_counts_as_failed() {
        let mut child = fake(None);
        let pauses = Cell::new(0);
        assert!(!ended_well(&mut child, || pauses.get() >= 5, || pauses.set(pauses.get() + 1)));
        assert_eq!(child.stopped, 1, "stopped once");
        assert_eq!(pauses.get(), 5);
        // Ending only after the limit is too late too.
        let mut child = fake(Some((50, true)));
        let pauses = Cell::new(0);
        assert!(!ended_well(&mut child, || pauses.get() >= 5, || pauses.set(pauses.get() + 1)));
        assert_eq!(child.stopped, 1);
    }

    #[test]
    fn a_program_that_cant_be_checked_is_stopped_and_counts_as_failed() {
        let mut child = Fake { broken: true, ..fake(Some((1, true))) };
        assert!(!ended_well(&mut child, || false, || {}));
        assert_eq!((child.checks, child.stopped), (1, 1));
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn redirection_guard_switches_on() {
        assert_eq!(super::enable_redirection_guard(), Ok(()));
    }

    #[test]
    fn the_system_folder_comes_from_windows() {
        let dir = super::system_dir();
        assert!(dir.is_absolute(), "{}", dir.display());
        assert!(dir.join("netsh.exe").is_file(), "{}", dir.display());
    }
}
