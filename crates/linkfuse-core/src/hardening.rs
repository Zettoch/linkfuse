//! Protections for a program that runs as administrator.

use std::path::PathBuf;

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
/// Windows' own `whoami.exe`, by full path from [`system_dir`], without a console window.
/// `false` when it can't tell, and on other systems.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// No console window flashes up for the call.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const HIGH: &str = "S-1-16-12288";
        const SYSTEM: &str = "S-1-16-16384";
        std::process::Command::new(system_dir().join("whoami.exe"))
            .arg("/groups")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| {
                let text = String::from_utf8_lossy(&o.stdout);
                o.status.success() && (text.contains(HIGH) || text.contains(SYSTEM))
            })
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    false
}

/// This process's Windows user as a SID, like `S-1-5-21-…-1001`. An administrator console of
/// the same user has the same SID. Asks Windows' own `whoami.exe /user`, by full path from
/// [`system_dir`], without a console window. `None` when it can't tell, and on other systems.
pub fn current_user_sid() -> Option<String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// No console window flashes up for the call.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = std::process::Command::new(system_dir().join("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_user_sid(&out.stdout)
    }
    #[cfg(not(windows))]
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
