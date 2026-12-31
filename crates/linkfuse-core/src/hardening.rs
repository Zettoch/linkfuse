//! Protections for a program that runs as administrator.

#[cfg(windows)]
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::time::Duration;

/// Keeps only the environment variables LinkFuse needs, sets the ones that name Windows' own
/// folders from Windows itself, and takes the current folder out of the places Windows looks for
/// DLLs in. Call it once, first: before the program starts threads. The error says why the current
/// folder is still one of those places, for the log. Does nothing on other systems.
pub fn clean_environment() -> Result<(), String> {
    #[cfg(windows)]
    {
        let current_folder = imp::leave_out_the_current_folder();
        imp::change_environment(&environment_change(std::env::vars_os().map(|(name, _)| name), system_variables()));
        // Only now: Windows may use the variables set above to answer.
        imp::set_environment(&environment_change([], folder_variables()).set);
        current_folder
    }
    #[cfg(not(windows))]
    Ok(())
}

/// The Program Files folder, asked from Windows itself. `None` when Windows doesn't say, and on
/// other systems.
pub fn program_files() -> Option<PathBuf> {
    imp::program_files()
}

/// The variables that stay as they are, in any mix of upper and lower case. The user's own folders
/// and names, facts about the PC, and what the log and the console's colours read.
#[cfg(windows)]
const KEPT_VARIABLES: [&str; 20] = [
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "TEMP",
    "TMP",
    "USERNAME",
    "USERDOMAIN",
    "COMPUTERNAME",
    "SESSIONNAME",
    "OS",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "RUST_LOG",
    "NO_COLOR",
    "TERM",
];

/// The variables that name the Windows folder and what is in it.
#[cfg(windows)]
fn system_variables() -> [(&'static str, Option<OsString>); 7] {
    let (system, root) = (system_dir(), system_root());
    // The Windows folder is always on a drive with a letter: `C:`.
    let drive = root.components().next().map(|drive| drive.as_os_str().to_owned());
    let mut path = OsString::from(&system);
    for folder in [root.clone(), system.join("Wbem")] {
        path.push(";");
        path.push(folder);
    }
    [
        ("SystemRoot", Some(root.clone().into())),
        ("windir", Some(root.into())),
        ("SystemDrive", drive),
        ("ComSpec", Some(system.join("cmd.exe").into())),
        ("PATH", Some(path)),
        ("PATHEXT", Some(".COM;.EXE;.BAT;.CMD".into())),
        ("DriverData", Some(system.join(r"Drivers\DriverData").into())),
    ]
}

/// The variables that name the folders for programs, their data and all users' files.
#[cfg(windows)]
fn folder_variables() -> [(&'static str, Option<OsString>); 9] {
    imp::folder_variables().map(|(name, folder)| (name, folder.map(Into::into)))
}

/// What [`clean_environment`] changes: first `remove`, then `set`.
#[cfg(windows)]
struct EnvironmentChange {
    remove: Vec<OsString>,
    set: Vec<(&'static str, OsString)>,
}

/// The change for an environment with the variables `names`: only [`KEPT_VARIABLES`] and the names
/// Windows hides (they start with `=`) stay, and `own` is set. One of `own` without a value is
/// only removed.
#[cfg(windows)]
fn environment_change(
    names: impl IntoIterator<Item = OsString>,
    own: impl IntoIterator<Item = (&'static str, Option<OsString>)>,
) -> EnvironmentChange {
    EnvironmentChange {
        remove: names.into_iter().filter(|name| !stays(name)).collect(),
        set: own.into_iter().filter_map(|(name, value)| Some((name, value?))).collect(),
    }
}

#[cfg(windows)]
fn stays(name: &OsStr) -> bool {
    // A name that isn't valid Unicode is none of LinkFuse's.
    name.to_str().is_some_and(|n| n.starts_with('=') || is_kept(n))
}

/// Whether `name` is one of [`KEPT_VARIABLES`].
#[cfg(windows)]
fn is_kept(name: &str) -> bool {
    KEPT_VARIABLES.iter().any(|kept| kept.eq_ignore_ascii_case(name))
}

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
    use std::ffi::{CStr, CString, OsStr, OsString, c_char};
    use std::mem::transmute;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, SetDllDirectoryW};
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows::Win32::System::SystemServices::{
        PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY, PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0,
    };
    use windows::Win32::System::Threading::{ProcessRedirectionTrustPolicy, SetProcessMitigationPolicy};
    use windows::Win32::UI::Shell::{
        FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesCommon, FOLDERID_ProgramFilesCommonX64,
        FOLDERID_ProgramFilesCommonX86, FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86, FOLDERID_Public,
        KF_FLAG_DEFAULT, SHGetKnownFolderPath,
    };
    use windows::core::{GUID, HSTRING, PCSTR, PCWSTR, s, w};

    /// A function of a DLL before it has its own type.
    type Function = unsafe extern "system" fn() -> isize;
    type PutWide = unsafe extern "C" fn(name: *const u16, value: *const u16) -> i32;
    type Put = unsafe extern "C" fn(name: *const c_char, value: *const c_char) -> i32;
    /// A list of zero-ended texts with null at its end, or null.
    type Table = *const *const c_char;
    type FindTable = unsafe extern "C" fn() -> *const Table;
    #[cfg(test)]
    type Initialize = unsafe extern "C" fn() -> i32;
    #[cfg(test)]
    type Get = unsafe extern "C" fn(name: *const c_char) -> *const c_char;
    #[cfg(test)]
    type GetWide = unsafe extern "C" fn(name: *const u16) -> *const u16;

    /// The function `name` of `dll`. `None` when the DLL is not loaded or has none.
    fn dll_function(dll: PCWSTR, name: PCSTR) -> Option<Function> {
        // SAFETY: Windows only reads the zero-ended name. Every caller passes a constant of the program.
        let dll = unsafe { GetModuleHandleW(dll) }.ok()?;
        // SAFETY: `dll` is a loaded DLL. The ones asked for here are Windows' own C runtimes, which stay
        // loaded. The name is as above.
        unsafe { GetProcAddress(dll, name) }
    }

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

    /// Windows doesn't look for DLLs in the current folder from now on.
    pub fn leave_out_the_current_folder() -> Result<(), String> {
        // SAFETY: Windows only reads the zero-ended text, which is part of the program.
        unsafe { SetDllDirectoryW(w!("")) }.map_err(|e| e.to_string())
    }

    /// Changes the copies of the C runtimes first and Windows' own last, so that one is right whatever
    /// the runtimes do.
    pub fn change_environment(change: &super::EnvironmentChange) {
        let kept: Vec<_> = std::env::vars_os().filter(|(name, _)| name.to_str().is_some_and(super::is_kept)).collect();
        for copy in COPIES.iter().filter_map(RuntimeCopy::find) {
            for name in &change.remove {
                // An empty value removes the variable.
                copy.put(name, OsStr::new(""));
            }
            copy.sweep();
            // The runtime may have given the value of another variable to one that stays (see
            // `sweep`), so those get their own values again.
            copy.put_all(&kept);
            copy.put_all(&change.set);
        }
        for name in &change.remove {
            // SAFETY: on Windows this is safe in any program, also while other threads run.
            unsafe { std::env::remove_var(name) };
        }
        set_in_windows(&kept);
        set_in_windows(&change.set);
    }

    /// Sets variables in the copies of the C runtimes, then in Windows' own.
    pub fn set_environment(set: &[(&'static str, OsString)]) {
        for copy in COPIES.iter().filter_map(RuntimeCopy::find) {
            copy.put_all(set);
        }
        set_in_windows(set);
    }

    fn set_in_windows(set: &[(impl AsRef<OsStr>, OsString)]) {
        for (name, value) in set {
            // SAFETY: on Windows this is safe in any program, also while other threads run.
            unsafe { std::env::set_var(name, value) };
        }
    }

    pub fn program_files() -> Option<PathBuf> {
        known_folder(&FOLDERID_ProgramFiles)
    }

    /// Where a C runtime of Windows keeps a copy of the environment, for the DLLs that use it: the DLL
    /// and the names of what LinkFuse uses of it.
    struct CopyNames {
        dll: PCWSTR,
        put_wide: PCSTR,
        put: PCSTR,
        /// Gives the place of the narrow copy's table.
        table: PCSTR,
        /// `table` is a function that gives the place. Else it is the variable at that place.
        table_is_function: bool,
    }

    /// All the copies. They are looked up while the program runs, not linked: the program holds a C
    /// runtime of its own, whose functions have the same names. (That one has a copy of the environment
    /// too, but nothing in LinkFuse reads it.)
    const COPIES: [CopyNames; 3] = [
        CopyNames {
            dll: w!("ucrtbase.dll"),
            put_wide: s!("_wputenv_s"),
            put: s!("_putenv_s"),
            table: s!("__p__environ"),
            table_is_function: true,
        },
        // The same DLL has a second copy, for parts of Windows.
        CopyNames {
            dll: w!("ucrtbase.dll"),
            put_wide: s!("_o__wputenv_s"),
            put: s!("_o__putenv_s"),
            table: s!("_o___p__environ"),
            table_is_function: true,
        },
        CopyNames {
            dll: w!("msvcrt.dll"),
            put_wide: s!("_wputenv_s"),
            put: s!("_putenv_s"),
            table: s!("_environ"),
            table_is_function: false,
        },
    ];

    /// One of [`COPIES`], found in the process.
    struct RuntimeCopy {
        put_wide: PutWide,
        put: Put,
        table: *const Table,
    }

    /// A C runtime can end the process when it is given a name or value of 32,767 characters or more
    /// (its `_MAX_ENV`).
    const MAX_RUNTIME_CHARS: usize = 32_766;

    impl RuntimeCopy {
        /// `None` when no DLL has loaded that runtime, or a function is missing. A runtime that is loaded
        /// later makes its copy from Windows' cleaned one.
        fn find(names: &CopyNames) -> Option<Self> {
            let (put_wide, put) = (dll_function(names.dll, names.put_wide)?, dll_function(names.dll, names.put)?);
            let table = dll_function(names.dll, names.table)?;
            // SAFETY: the types are the functions' own. The one for the table takes nothing and gives the
            // place where the runtime keeps the table's address. A variable has its own address.
            unsafe {
                Some(Self {
                    put_wide: transmute::<Function, PutWide>(put_wide),
                    put: transmute::<Function, Put>(put),
                    table: if names.table_is_function {
                        transmute::<Function, FindTable>(table)()
                    } else {
                        table as *const Table
                    },
                })
            }
        }

        fn put_all(&self, set: &[(impl AsRef<OsStr>, OsString)]) {
            for (name, value) in set {
                self.put(name.as_ref(), value);
            }
        }

        fn put(&self, name: &OsStr, value: &OsStr) {
            let (name, value) = (HSTRING::from(name), HSTRING::from(value));
            if name.len() > MAX_RUNTIME_CHARS || value.len() > MAX_RUNTIME_CHARS {
                // Nothing can ask the runtime for the whole of a name that long. It may have a shorter
                // one in the narrow copy: see `sweep`.
                return;
            }
            // SAFETY: the runtime only reads the two zero-ended texts, which outlive the call and are
            // short enough (see above), and locks its copy while it changes it. An error is ignored:
            // the sweep and Windows' own copy, written last, put it right. What `getenv` gave before may
            // be freed: this runs before the program starts threads, and nothing of the program holds it.
            // DLLs that other programs put into the process are expected to follow the runtime's rules.
            unsafe { (self.put_wide)(name.as_ptr(), value.as_ptr()) };
        }

        /// Removes the variables that don't stay from the narrow copy, by the names that copy has. They
        /// can differ from Windows' names: in the PC's code page some characters become ASCII ones, and
        /// U+FF1D becomes `=`, so the name ends there and the rest belongs to the value.
        fn sweep(&self) {
            // All names first: each change can move the table.
            let mut names = Vec::new();
            // SAFETY: the table's address is null (no copy yet, it will be made from Windows' cleaned
            // one) or that of a list of zero-ended texts with null at its end. Nothing changes it
            // meanwhile: this runs before the program starts threads, and a DLL that another program put
            // into the process has no reason to change it at this moment.
            unsafe {
                let mut entry = *self.table;
                while !entry.is_null() && !(*entry).is_null() {
                    let text = CStr::from_ptr(*entry).to_bytes();
                    // `=` as the first character is a part of the name.
                    let end = text.iter().skip(1).position(|byte| *byte == b'=').map_or(text.len(), |at| at + 1);
                    names.push(text[..end].to_vec());
                    entry = entry.add(1);
                }
            }
            for name in names {
                let stays = std::str::from_utf8(&name).is_ok_and(|name| super::stays(OsStr::new(name)));
                // Nothing can ask the runtime for a name that is too long.
                if stays || name.len() > MAX_RUNTIME_CHARS {
                    continue;
                }
                let Ok(name) = CString::new(name) else { continue };
                // SAFETY: as in `put`.
                unsafe { (self.put)(name.as_ptr(), c"".as_ptr()) };
            }
        }
    }

    pub fn folder_variables() -> [(&'static str, Option<PathBuf>); 9] {
        [
            ("ProgramFiles", &FOLDERID_ProgramFiles),
            ("ProgramFiles(x86)", &FOLDERID_ProgramFilesX86),
            ("ProgramW6432", &FOLDERID_ProgramFilesX64),
            ("CommonProgramFiles", &FOLDERID_ProgramFilesCommon),
            ("CommonProgramFiles(x86)", &FOLDERID_ProgramFilesCommonX86),
            ("CommonProgramW6432", &FOLDERID_ProgramFilesCommonX64),
            ("ProgramData", &FOLDERID_ProgramData),
            ("ALLUSERSPROFILE", &FOLDERID_ProgramData),
            ("PUBLIC", &FOLDERID_Public),
        ]
        .map(|(name, id)| (name, known_folder(id)))
    }

    fn known_folder(id: &GUID) -> Option<PathBuf> {
        // SAFETY: Windows only reads `id`, which outlives the call. On success it gives a
        // zero-ended path in memory of its own.
        let text = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }.ok()?;
        // SAFETY: `text` is that path, copied here before it is freed below.
        let path = PathBuf::from(OsString::from_wide(unsafe { text.as_wide() }));
        // SAFETY: `text` came from the call above, is freed once, and isn't used afterwards.
        unsafe { CoTaskMemFree(Some(text.0.cast())) };
        path.is_absolute().then_some(path)
    }

    /// Whether Windows finds the DLL `name` in the places it looks in.
    #[cfg(test)]
    pub fn finds_dll(name: &str) -> bool {
        use windows::Win32::Foundation::FreeLibrary;
        use windows::Win32::System::LibraryLoader::LoadLibraryW;
        // SAFETY: Windows only reads the zero-ended name, which outlives the call. The tests ask
        // for a copy of one of Windows' own DLLs, and the handle is freed once.
        unsafe { LoadLibraryW(&HSTRING::from(name)).is_ok_and(|dll| FreeLibrary(dll).is_ok()) }
    }

    /// The copies of the environment the tests look at, in the order of [`COPIES`]: the DLL, and its
    /// functions that read a variable from the narrow copy and from the one as UTF-16.
    #[cfg(test)]
    const READERS: [(PCWSTR, PCSTR, PCSTR); 3] = [
        (w!("ucrtbase.dll"), s!("getenv"), s!("_wgetenv")),
        (w!("ucrtbase.dll"), s!("_o_getenv"), s!("_o__wgetenv")),
        (w!("msvcrt.dll"), s!("getenv"), s!("_wgetenv")),
    ];

    /// Loads Windows' C runtimes and lets them make their copies of the environment, as DLLs that use
    /// them do. Changes nothing where there is one.
    #[cfg(test)]
    pub fn make_runtime_copies() -> bool {
        use windows::Win32::System::LibraryLoader::LoadLibraryW;
        for dll in [w!("ucrtbase.dll"), w!("msvcrt.dll")] {
            // SAFETY: Windows only reads the zero-ended name, and the DLL stays loaded.
            if unsafe { LoadLibraryW(dll) }.is_err() {
                return false;
            }
        }
        // msvcrt.dll makes its copy when it is loaded.
        [s!("_initialize_narrow_environment"), s!("_o__initialize_narrow_environment")].into_iter().all(|name| {
            let Some(initialize) = dll_function(w!("ucrtbase.dll"), name) else { return false };
            // SAFETY: the type is the function's own. It takes nothing and only fills in memory of the
            // runtime. No other thread of the test's process uses that copy.
            unsafe { transmute::<Function, Initialize>(initialize)() == 0 }
        })
    }

    /// The variable `name` in the narrow copy number `copy`.
    #[cfg(test)]
    pub fn runtime_variable(copy: usize, name: &str) -> Option<String> {
        let (dll, get, _) = READERS[copy];
        let (name, get) = (CString::new(name).ok()?, dll_function(dll, get)?);
        // SAFETY: the type is the function's own. The runtime only reads the zero-ended name. It gives
        // null or a zero-ended text of its own, copied here at once; no other thread of the test's
        // process changes it.
        unsafe {
            let value = transmute::<Function, Get>(get)(name.as_ptr());
            (!value.is_null()).then(|| CStr::from_ptr(value).to_string_lossy().into_owned())
        }
    }

    /// The same in the copy as UTF-16, which the runtime makes at the first use.
    #[cfg(test)]
    pub fn runtime_wide_variable(copy: usize, name: &str) -> Option<String> {
        let (dll, _, get) = READERS[copy];
        let get = dll_function(dll, get)?;
        // SAFETY: as in `runtime_variable`.
        unsafe {
            let value = PCWSTR(transmute::<Function, GetWide>(get)(HSTRING::from(name).as_ptr()));
            (!value.is_null()).then(|| String::from_utf16_lossy(value.as_wide()))
        }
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

    pub fn program_files() -> Option<PathBuf> {
        None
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
mod environment_tests {
    use super::{clean_environment, environment_change, imp, program_files, system_dir, system_root};
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    /// Variables LinkFuse has no use for. All made up; the last one begins like one that stays.
    const UNUSED: [&str; 4] = ["A_MADE_UP_NAME", "Another_Made_Up_Name", "MADE_UP_PATH", "APPDATA2"];

    /// The ones that name Windows' own folders and settings.
    const OWN: [&str; 16] = [
        "SystemRoot",
        "windir",
        "SystemDrive",
        "ComSpec",
        "PATH",
        "PATHEXT",
        "DriverData",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "CommonProgramW6432",
        "ProgramData",
        "ALLUSERSPROFILE",
        "PUBLIC",
    ];

    /// A name that isn't valid Unicode: half of a surrogate pair.
    fn odd_name() -> OsString {
        OsString::from_wide(&[u16::from(b'X'), 0xD800])
    }

    /// `vars` after the change for them and `own`.
    fn after(vars: &[(OsString, &str)], own: Vec<(&'static str, Option<OsString>)>) -> BTreeMap<OsString, OsString> {
        let change = environment_change(vars.iter().map(|(name, _)| name.clone()), own);
        let mut left: BTreeMap<OsString, OsString> = vars.iter().map(|(n, v)| (n.clone(), v.into())).collect();
        for name in &change.remove {
            assert!(left.remove(name).is_some(), "{name:?} is removed once");
        }
        left.extend(change.set.into_iter().map(|(name, value)| (name.into(), value)));
        left
    }

    #[test]
    fn only_the_variables_linkfuse_needs_stay() {
        let mut vars: Vec<(OsString, &str)> = UNUSED.iter().map(|name| (name.into(), "x")).collect();
        vars.extend([
            (odd_name(), "x"),
            ("APPDATA".into(), r"C:\Users\me\AppData\Roaming"),
            ("LocalAppData".into(), r"C:\Users\me\AppData\Local"),
            ("rust_log".into(), "info"),
            ("NO_COLOR".into(), "1"),
            ("TERM".into(), "xterm"),
            ("=C:".into(), r"C:\somewhere"),
        ]);
        let left = after(&vars, Vec::new());
        let want: BTreeMap<OsString, OsString> = vars[UNUSED.len() + 1..].iter().map(|(n, v)| (n.clone(), v.into())).collect();
        assert_eq!(left, want);
    }

    #[test]
    fn windows_own_variables_get_windows_own_values() {
        let vars = [("SYSTEMROOT", r"D:\other"), ("Path", r"D:\other"), ("ProgramFiles", r"D:\other"), ("ProgramData", r"D:\other")]
            .map(|(name, value)| (name.into(), value));
        let own = vec![
            ("SystemRoot", Some(r"C:\Windows".into())),
            ("PATH", Some(r"C:\Windows\System32".into())),
            ("ProgramFiles", Some(r"C:\Program Files".into())),
            // Windows didn't say: gone, not left as it was.
            ("ProgramData", None),
        ];
        let want: [(OsString, OsString); 3] = [
            ("SystemRoot".into(), r"C:\Windows".into()),
            ("PATH".into(), r"C:\Windows\System32".into()),
            ("ProgramFiles".into(), r"C:\Program Files".into()),
        ];
        assert_eq!(after(&vars, own), BTreeMap::from(want));
    }

    /// Set only for the child process of the test below.
    const CHILD: &str = "LINKFUSE_TEST_CHILD";
    /// A DLL that is only in the current folder, and one that is only in a folder on `PATH`.
    const PROBES: [&str; 2] = ["linkfuse-probe-here.dll", "linkfuse-probe-path.dll"];

    /// `MADE_UP`, but its first letter is not ASCII. The C runtime's copy may hold it as `MADE_UP`.
    const NOT_ASCII: &str = "\u{ff2d}ADE_UP";
    /// Lengths of names around the longest one the C runtime takes, 32,766.
    const LONG: [usize; 3] = [32_766, 32_767, 33_000];

    /// Names with a character that is `=` in the C runtime's copy: there the name ends before it.
    fn names_that_end_early() -> [String; 4] {
        [
            // Nothing is left of this name.
            "\u{ff1d}LF_FIRST".into(),
            "LF_PROBE\u{ff1d}C:\\some\\file".into(),
            format!("LF_LONG\u{ff1d}{}", "L".repeat(33_000)),
            // The plain name is one that stays.
            "APPDATA\u{ff1d}C:\\some\\file".into(),
        ]
    }

    /// Runs in a process of its own, started by the test below; does nothing without it.
    #[test]
    #[ignore = "run by the test below"]
    fn child_cleans_its_environment_and_prints_it() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        assert!(imp::make_runtime_copies());
        let show = |when: &str| {
            println!("{when} found: {:?}", PROBES.map(imp::finds_dll));
            for copy in 0..3 {
                for name in ["A_MADE_UP_NAME", "MADE_UP", "LF_PROBE", "LF_LONG", "SystemRoot", "PATH", "PUBLIC", "APPDATA", "NO_COLOR"] {
                    let short = |value: Option<String>| value.map(|value| value.chars().take(60).collect::<String>());
                    let (narrow, wide) = (imp::runtime_variable(copy, name), imp::runtime_wide_variable(copy, name));
                    println!("{when} copy {copy} {name}: {:?} {:?}", short(narrow), short(wide));
                }
            }
        };
        println!();
        show("before");
        println!("first time: {:?}", clean_environment());
        show("after");
        println!("program files: {:?}", program_files());
        for (name, value) in std::env::vars_os() {
            println!("var {name:?}={value:?}");
        }
        println!("second time: {:?}", clean_environment());
    }

    #[test]
    fn a_process_that_cleans_its_environment_keeps_only_what_it_needs() {
        let dir = std::env::temp_dir().join(format!("linkfuse-environment-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp folder");
        let on_path = dir.join("on-path");
        std::fs::create_dir_all(&on_path).expect("temp folder");
        for (folder, probe) in [&dir, &on_path].into_iter().zip(PROBES) {
            std::fs::copy(system_dir().join("version.dll"), folder.join(probe)).expect("a copy of a DLL");
        }
        let out = std::process::Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", "hardening::environment_tests::child_cleans_its_environment_and_prints_it"])
            .args(["--ignored", "--nocapture", "--test-threads=1"])
            .current_dir(&dir)
            .env_clear()
            .envs(UNUSED.map(|name| (name, "1")))
            .envs(OWN.map(|name| (name, r"Q:\other")))
            .env("PATH", &on_path)
            .env(odd_name(), "1")
            .env(NOT_ASCII, "1")
            .envs(LONG.map(|length| ("L".repeat(length), "1")))
            .envs(names_that_end_early().map(|name| (name, "1")))
            .env("NO_COLOR", "")
            .env(CHILD, "1")
            .env("APPDATA", r"C:\kept\Roaming")
            .env("localappdata", r"C:\kept\Local")
            .output()
            .expect("the child ran");
        let _ = std::fs::remove_dir_all(&dir);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}\n{}", String::from_utf8_lossy(&out.stderr));

        let (system, root) = (system_dir(), system_root());
        let drive = root.to_str().expect("a plain path")[..2].to_string();
        let path = format!("{};{};{}", system.display(), root.display(), system.join("Wbem").display());
        let windows_own = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("Windows sets {name}"));
        let (programs, common) = (windows_own("ProgramFiles"), windows_own("CommonProgramFiles"));
        let want = BTreeMap::from([
            ("APPDATA", r"C:\kept\Roaming".to_string()),
            ("localappdata", r"C:\kept\Local".into()),
            ("NO_COLOR", String::new()),
            ("SystemRoot", root.display().to_string()),
            ("windir", root.display().to_string()),
            ("SystemDrive", drive),
            ("ComSpec", system.join("cmd.exe").display().to_string()),
            ("PATH", path.clone()),
            ("PATHEXT", ".COM;.EXE;.BAT;.CMD".into()),
            ("DriverData", system.join(r"Drivers\DriverData").display().to_string()),
            ("ProgramFiles", programs.clone()),
            ("ProgramFiles(x86)", windows_own("ProgramFiles(x86)")),
            ("ProgramW6432", programs.clone()),
            ("CommonProgramFiles", common.clone()),
            ("CommonProgramFiles(x86)", windows_own("CommonProgramFiles(x86)")),
            ("CommonProgramW6432", common),
            ("ProgramData", windows_own("ProgramData")),
            ("ALLUSERSPROFILE", windows_own("ProgramData")),
            ("PUBLIC", windows_own("PUBLIC")),
        ]);
        let mut want: Vec<String> = want.iter().map(|(name, value)| format!("var {name:?}={value:?}")).collect();
        let mut left: Vec<&str> = text.lines().filter(|l| l.starts_with("var ")).collect();
        want.sort_unstable();
        left.sort_unstable();
        assert_eq!(left, want);
        let has = |line: String| assert!(text.lines().any(|l| l == line), "no line {line}\n{text}");
        has("first time: Ok(())".into());
        has("second time: Ok(())".into());
        has(format!("program files: {:?}", Some(&programs)));
        // Every copy a C runtime of Windows has is the same.
        let path: String = path.chars().take(60).collect();
        for copy in 0..3 {
            has(format!("before copy {copy} A_MADE_UP_NAME: {0:?} {0:?}", Some("1")));
            has(format!("before copy {copy} SystemRoot: {0:?} {0:?}", Some(r"Q:\other")));
            for name in ["A_MADE_UP_NAME", "MADE_UP", "LF_PROBE", "LF_LONG"] {
                has(format!("after copy {copy} {name}: None None"));
            }
            has(format!("after copy {copy} SystemRoot: {0:?} {0:?}", Some(&root)));
            has(format!("after copy {copy} PATH: {0:?} {0:?}", Some(&path)));
            has(format!("after copy {copy} PUBLIC: {0:?} {0:?}", Some(windows_own("PUBLIC"))));
            has(format!("after copy {copy} APPDATA: {0:?} {0:?}", Some(r"C:\kept\Roaming")));
            // The runtimes have no empty values: a variable set to one is not there.
            has(format!("after copy {copy} NO_COLOR: None None"));
        }
        // Neither the current folder nor one on the old PATH is a place to find DLLs in any more.
        has("before found: [true, true]".into());
        has("after found: [false, false]".into());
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
