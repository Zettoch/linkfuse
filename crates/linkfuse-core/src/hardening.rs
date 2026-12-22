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

/// The most output of `whoami.exe` that is read. `/groups` lists every group of the user, a
/// few kilobytes; a `whoami` that writes more never ends in time and counts as failed.
#[cfg(windows)]
const MAX_WHOAMI_READ: u64 = 256 * 1024;

/// Runs Windows' own `whoami.exe` with the fixed `args` ([`run_system_tool`]). Its output when it
/// ends well within [`WHOAMI_TIMEOUT`]; else `None`.
#[cfg(windows)]
fn whoami(args: &[&str]) -> Option<Vec<u8>> {
    let run = ToolRun { timeout: WHOAMI_TIMEOUT, max_read: MAX_WHOAMI_READ, clean_env: false };
    let out = run_system_tool("whoami.exe", args, run).ok()?;
    out.success.then_some(out.stdout)
}

/// How [`run_system_tool`] runs a tool.
#[derive(Debug, Clone, Copy)]
pub struct ToolRun {
    /// A tool still running after this is stopped.
    pub timeout: Duration,
    /// The most that is read of its output, and of its error output.
    pub max_read: u64,
    /// The tool gets no environment variable but `SystemRoot`: for tools that take settings
    /// from variables, which a program running as you can set for elevated programs too.
    pub clean_env: bool,
}

/// What a tool that ended wrote.
#[derive(Debug)]
pub struct ToolOutput {
    /// It ended with exit code 0.
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Why a tool gave no output.
#[derive(Debug)]
pub enum ToolError {
    /// Not in the Windows system folder.
    Missing,
    /// It could not be started, or its output not read.
    Start(std::io::Error),
    /// Still running after the timeout; it was stopped.
    TooLong,
}

/// Runs a tool of Windows' own with fixed `args`: by full path from [`system_dir`] (never from an
/// environment variable), without a console window and without input. Blocks until it ends, at
/// most [`ToolRun::timeout`].
#[cfg(windows)]
pub fn run_system_tool(exe: &str, args: &[&str], run: ToolRun) -> Result<ToolOutput, ToolError> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    /// No console window flashes up for the call.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    /// How often the running tool is checked for having ended.
    const CHECK_EVERY: Duration = Duration::from_millis(10);

    let path = system_dir().join(exe);
    if !path.is_file() {
        return Err(ToolError::Missing);
    }
    let mut command = Command::new(path);
    if run.clean_env {
        command.env_clear().env("SystemRoot", system_root());
    }
    let mut child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(ToolError::Start)?;
    // Read on other threads while this one waits: a full pipe would hold the tool up.
    let readers = read_aside(child.stdout.take(), run.max_read)
        .and_then(|out| Ok((out, read_aside(child.stderr.take(), run.max_read)?)));
    let (stdout, stderr) = match readers {
        Ok(readers) => readers,
        Err(e) => {
            child.stop();
            return Err(ToolError::Start(e));
        }
    };
    let started = std::time::Instant::now();
    let ended =
        wait_until_ended(&mut child, || started.elapsed() >= run.timeout, || std::thread::sleep(CHECK_EVERY));
    // The readers are not waited for here: if the tool couldn't be stopped, its output stays
    // open, and they end on their own when it does.
    let success = ended.ok_or(ToolError::TooLong)?;
    // The tool has ended, so its output is closed and the readers done.
    let done = |reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>| {
        reader.join().unwrap_or_else(|_| Err(std::io::Error::other("the reader failed"))).map_err(ToolError::Start)
    };
    Ok(ToolOutput { success, stdout: done(stdout)?, stderr: done(stderr)? })
}

/// There are no Windows tools on other systems.
#[cfg(not(windows))]
pub fn run_system_tool(_exe: &str, _args: &[&str], _run: ToolRun) -> Result<ToolOutput, ToolError> {
    Err(ToolError::Missing)
}

/// Reads a tool's output, at most `max` bytes, on a thread of its own.
#[cfg(windows)]
fn read_aside(
    from: Option<impl std::io::Read + Send + 'static>,
    max: u64,
) -> std::io::Result<std::thread::JoinHandle<std::io::Result<Vec<u8>>>> {
    use std::io::Read;
    std::thread::Builder::new().name("tool-output".into()).spawn(move || {
        let mut read = Vec::new();
        if let Some(from) = from {
            from.take(max).read_to_end(&mut read)?;
        }
        Ok(read)
    })
}

/// The Windows folder (normally `C:\Windows`): the parent of [`system_dir`].
#[cfg(windows)]
fn system_root() -> PathBuf {
    system_dir().parent().map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
}

/// A program that was started, as [`wait_until_ended`] waits for it.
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
/// well; `None` for one still running then, or that can't be checked: it is stopped.
#[cfg_attr(not(windows), allow(dead_code))]
fn wait_until_ended(
    child: &mut impl Running,
    mut too_long: impl FnMut() -> bool,
    mut pause: impl FnMut(),
) -> Option<bool> {
    loop {
        match child.ended() {
            Ok(Some(well)) => return Some(well),
            Ok(None) if !too_long() => pause(),
            Ok(None) | Err(_) => break,
        }
    }
    child.stop();
    None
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
    use super::{Running, wait_until_ended};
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
            let ended = wait_until_ended(&mut child, || pauses.get() >= 5, || pauses.set(pauses.get() + 1));
            assert_eq!(ended, Some(well));
            assert_eq!((child.checks, pauses.get(), child.stopped), (3, 2, 0), "never stopped");
        }
        // Done at the first check: no pause at all.
        let mut child = fake(Some((1, true)));
        let pauses = Cell::new(0);
        let ended = wait_until_ended(&mut child, || pauses.get() >= 5, || pauses.set(pauses.get() + 1));
        assert_eq!(ended, Some(true));
        assert_eq!((child.checks, pauses.get()), (1, 0));
    }

    #[test]
    fn a_program_that_takes_too_long_is_stopped() {
        let mut child = fake(None);
        let pauses = Cell::new(0);
        assert_eq!(wait_until_ended(&mut child, || pauses.get() >= 5, || pauses.set(pauses.get() + 1)), None);
        assert_eq!(child.stopped, 1, "stopped once");
        assert_eq!(pauses.get(), 5);
        // Ending only after the limit is too late too.
        let mut child = fake(Some((50, true)));
        let pauses = Cell::new(0);
        assert_eq!(wait_until_ended(&mut child, || pauses.get() >= 5, || pauses.set(pauses.get() + 1)), None);
        assert_eq!(child.stopped, 1);
    }

    #[test]
    fn a_program_that_cant_be_checked_is_stopped() {
        let mut child = Fake { broken: true, ..fake(Some((1, true))) };
        assert_eq!(wait_until_ended(&mut child, || false, || {}), None);
        assert_eq!((child.checks, child.stopped), (1, 1));
    }
}

/// Real Windows tools that only print or wait: nothing on the PC changes.
#[cfg(all(test, windows))]
mod tool_tests {
    use super::{ToolError, ToolRun, run_system_tool, system_dir, system_root};
    use std::time::Duration;

    const RUN: ToolRun = ToolRun { timeout: Duration::from_secs(20), max_read: 64 * 1024, clean_env: false };

    #[test]
    fn the_system_root_is_the_parent_of_system_dir() {
        assert_eq!(Some(system_root().as_path()), system_dir().parent());
    }

    #[test]
    fn output_errors_and_success_are_told_apart() {
        let out = run_system_tool("cmd.exe", &["/d", "/c", "echo out& echo err>&2"], RUN).expect("ran");
        assert!(out.success);
        assert_eq!((out.stdout.trim_ascii(), out.stderr.trim_ascii()), (&b"out"[..], &b"err"[..]));
        let out = run_system_tool("cmd.exe", &["/d", "/c", "exit 3"], RUN).expect("ran");
        assert!(!out.success);
    }

    #[test]
    fn a_clean_environment_holds_nothing_of_the_users() {
        // Cargo sets this one for every test, so an environment that isn't cleared has it.
        const SET: &str = "CARGO_MANIFEST_DIR=";
        let vars = |clean_env| {
            let out = run_system_tool("cmd.exe", &["/d", "/c", "set"], ToolRun { clean_env, ..RUN }).expect("ran");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert!(vars(false).contains(SET));
        let clean = vars(true);
        assert!(!clean.contains(SET), "{clean}");
        let root = format!("SystemRoot={}", system_root().display());
        assert!(clean.lines().any(|l| l.eq_ignore_ascii_case(&root)), "{clean}");
    }

    #[test]
    fn a_missing_tool_and_a_slow_one_are_named() {
        assert!(matches!(run_system_tool("no-such-tool.exe", &[], RUN), Err(ToolError::Missing)));
        let run = ToolRun { timeout: Duration::from_millis(300), ..RUN };
        assert!(matches!(run_system_tool("ping.exe", &["-n", "30", "127.0.0.1"], run), Err(ToolError::TooLong)));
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
