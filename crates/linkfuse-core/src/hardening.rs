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
