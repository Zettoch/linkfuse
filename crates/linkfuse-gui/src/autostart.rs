//! "Start LinkFuse when I log in": a Windows scheduled task that runs `linkfuse-gui.exe --tray`
//! at the user's logon with the highest privileges (so no UAC prompt at every login).
//!
//! That task starts LinkFuse as administrator, so it may only point at a copy that only
//! administrators can change: one under Program Files. A copy in a user folder could be replaced
//! by any program running as the user, which would then get administrator rights at the next
//! login; for such copies the option is refused.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

pub const TASK_NAME: &str = "LinkFuse";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// The task exists and starts this copy.
    On,
    Off,
    /// A LinkFuse task exists but starts another program or copy.
    OtherTarget,
    /// The option can't be used here; the reason is for the user.
    Unavailable(String),
}

/// This program's path, if it's in Windows' own Program Files folder.
fn own_exe() -> Result<PathBuf> {
    allowed_exe(std::env::current_exe().context("finding LinkFuse's own path")?, linkfuse_core::hardening::program_files())
}

/// The path of the program `exe`, if it's in an administrators-only location: under `folder`, the
/// Program Files folder.
fn allowed_exe(exe: PathBuf, folder: Option<PathBuf>) -> Result<PathBuf> {
    let exe = plain(std::fs::canonicalize(&exe).unwrap_or(exe));
    let pf = folder.context("Windows didn't say where Program Files is")?;
    let pf = plain(std::fs::canonicalize(&pf).unwrap_or(pf));
    if !is_inside(&exe, &pf) {
        bail!(
            "Only available when LinkFuse is installed in {} (this copy is in {}). \
             It starts LinkFuse as administrator, so it must point at a copy only administrators can change.",
            pf.display(),
            exe.parent().unwrap_or(&exe).display()
        );
    }
    Ok(exe)
}

/// `\\?\C:\x` (what `canonicalize` returns on Windows) as the ordinary `C:\x`, which is what the
/// task should run and what the user sees. Other forms are returned unchanged.
fn plain(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') && rest.as_bytes()[0].is_ascii_alphabetic() => PathBuf::from(rest),
        _ => path,
    }
}

/// Whether `path` is inside `dir` (component-wise, ignoring case as Windows does).
fn is_inside(path: &Path, dir: &Path) -> bool {
    let lower = |p: &Path| p.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
    let (p, d) = (lower(path), lower(dir));
    p.len() > d.len() && p.starts_with(&d)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// The task definition. Runs for `user` only (their SID), at their logon, elevated, with no time limit
/// (the default would stop it after 3 days) and at normal priority (the default is below normal).
fn task_xml(exe: &Path, user: &str) -> String {
    let dir = exe.parent().unwrap_or(exe);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts LinkFuse in the tray when you log in.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>--tray</Arguments>
      <WorkingDirectory>{dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        user = xml_escape(user),
        exe = xml_escape(&exe.display().to_string()),
        dir = xml_escape(&dir.display().to_string()),
    )
}

/// The task for the Windows user with this SID.
fn task_for(exe: &Path, sid: Option<String>) -> Result<String> {
    Ok(task_xml(exe, &sid.context("Windows didn't say which user you are")?))
}

#[cfg(windows)]
mod sys {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Output};

    /// No console window flashes up for the schtasks call.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// Always the system's own schtasks.exe: never one found on PATH, or in a folder an
    /// environment variable names.
    fn schtasks(args: &[&std::ffi::OsStr]) -> Result<Output> {
        Command::new(linkfuse_core::hardening::system_dir().join("schtasks.exe"))
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("running schtasks.exe")
    }

    fn failure(out: &Output) -> String {
        let text = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if text.is_empty() { String::from_utf8_lossy(&out.stdout).trim().to_string() } else { text }
    }

    pub fn status() -> Status {
        let exe = match own_exe() {
            Ok(e) => e,
            Err(e) => return Status::Unavailable(format!("{e:#}")),
        };
        // A task created as administrator is invisible to a non-administrator query, so
        // without this, "not found" would wrongly read as "off".
        if !linkfuse_core::hardening::is_elevated() {
            return Status::Unavailable(
                "Open LinkFuse from its desktop shortcut (it runs as administrator) to see or change this.".into(),
            );
        }
        match schtasks(&["/Query".as_ref(), "/TN".as_ref(), TASK_NAME.as_ref(), "/XML".as_ref()]) {
            Ok(out) if out.status.success() => {
                let xml = String::from_utf8_lossy(&out.stdout);
                let want = format!("<Command>{}</Command>", xml_escape(&exe.display().to_string()));
                if xml.to_lowercase().contains(&want.to_lowercase()) { Status::On } else { Status::OtherTarget }
            }
            Ok(_) => Status::Off, // no such task
            Err(e) => Status::Unavailable(format!("{e:#}")),
        }
    }

    pub fn enable() -> Result<()> {
        let exe = own_exe()?;
        let xml = task_for(&exe, linkfuse_core::hardening::current_user_sid())?;
        // Written next to the program (an administrators-only folder), so nothing else can change
        // it between writing and schtasks reading it. UTF-16 with a byte-order mark, as schtasks
        // expects.
        let dir = exe.parent().context("LinkFuse's folder")?;
        let file = dir.join("linkfuse-task.xml");
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(&file, bytes).with_context(|| format!("writing {}", file.display()))?;
        let out = schtasks(&["/Create".as_ref(), "/TN".as_ref(), TASK_NAME.as_ref(), "/XML".as_ref(), file.as_os_str(), "/F".as_ref()]);
        let _ = std::fs::remove_file(&file);
        let out = out?;
        if !out.status.success() {
            bail!("Windows refused to create the startup task: {}", failure(&out));
        }
        tracing::info!(exe = %exe.display(), "start at login: on");
        Ok(())
    }

    pub fn disable() -> Result<()> {
        let out = schtasks(&["/Delete".as_ref(), "/TN".as_ref(), TASK_NAME.as_ref(), "/F".as_ref()])?;
        if !out.status.success() {
            bail!("Windows refused to remove the startup task: {}", failure(&out));
        }
        tracing::info!("start at login: off");
        Ok(())
    }
}

#[cfg(windows)]
pub use sys::{disable, enable, status};

#[cfg(not(windows))]
pub fn status() -> Status {
    Status::Unavailable("Only available on Windows.".into())
}
#[cfg(not(windows))]
pub fn enable() -> Result<()> {
    bail!("Only available on Windows.")
}
#[cfg(not(windows))]
pub fn disable() -> Result<()> {
    bail!("Only available on Windows.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_copies_under_the_folder_count() {
        let pf = Path::new(r"C:\Program Files");
        assert!(is_inside(Path::new(r"C:\Program Files\LinkFuse\linkfuse-gui.exe"), pf));
        assert!(is_inside(Path::new(r"c:\program files\LinkFuse\linkfuse-gui.exe"), pf), "case-insensitive");
        assert!(!is_inside(Path::new(r"C:\Program Files Evil\linkfuse-gui.exe"), pf), "not a prefix match");
        assert!(!is_inside(Path::new(r"C:\Users\me\Downloads\linkfuse-gui.exe"), pf));
        assert!(!is_inside(pf, pf));
    }

    #[test]
    fn verbatim_drive_paths_become_ordinary() {
        assert_eq!(plain(PathBuf::from(r"\\?\C:\Program Files\LinkFuse\linkfuse-gui.exe")), PathBuf::from(r"C:\Program Files\LinkFuse\linkfuse-gui.exe"));
        assert_eq!(plain(PathBuf::from(r"C:\x\y.exe")), PathBuf::from(r"C:\x\y.exe"));
        assert_eq!(plain(PathBuf::from(r"\\?\UNC\server\share\y.exe")), PathBuf::from(r"\\?\UNC\server\share\y.exe"), "network paths unchanged");
        let pf = Path::new(r"C:\Program Files");
        assert!(!is_inside(&plain(PathBuf::from(r"\\?\UNC\server\share\y.exe")), pf));
    }

    #[test]
    fn task_xml_is_escaped_and_complete() {
        let xml = task_xml(Path::new(r"C:\Program Files\Link&Fuse\linkfuse-gui.exe"), r"PC\Al<i>");
        assert!(xml.contains(r"<Command>C:\Program Files\Link&amp;Fuse\linkfuse-gui.exe</Command>"));
        assert!(xml.contains(r"<WorkingDirectory>C:\Program Files\Link&amp;Fuse</WorkingDirectory>"));
        assert!(xml.contains(r"<UserId>PC\Al&lt;i&gt;</UserId>"));
        for must in ["<Arguments>--tray</Arguments>", "<RunLevel>HighestAvailable</RunLevel>", "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", "<LogonTrigger>"] {
            assert!(xml.contains(must), "{must}");
        }
    }

    #[test]
    fn a_copy_outside_the_given_folder_is_refused() {
        let dir = std::env::temp_dir().join(format!("linkfuse-autostart-test-{}", std::process::id()));
        let programs = dir.join("Programs");
        let copy = |folder: &str| {
            let folder = dir.join(folder);
            std::fs::create_dir_all(&folder).expect("temp folder");
            let exe = folder.join("linkfuse-gui.exe");
            std::fs::write(&exe, "").expect("temp file");
            exe
        };
        let (inside, outside) = (copy(r"Programs\LinkFuse"), copy(r"Programs Other\LinkFuse"));
        let ok = allowed_exe(inside, Some(programs.clone()));
        let refused = allowed_exe(outside.clone(), Some(programs)).map_err(|e| e.to_string());
        let unknown = allowed_exe(outside, None);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(ok.expect("allowed").ends_with(r"Programs\LinkFuse\linkfuse-gui.exe"));
        assert!(refused.expect_err("refused").starts_with("Only available when LinkFuse is installed in "));
        assert!(unknown.is_err(), "no folder, no permission");
    }

    #[test]
    fn the_task_is_for_the_users_sid() {
        const SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
        let exe = Path::new(r"C:\Program Files\LinkFuse\linkfuse-gui.exe");
        let xml = task_for(exe, Some(SID.into())).expect("a task");
        // Whose logon starts it, and whom it runs as.
        assert_eq!(xml.matches(&format!("<UserId>{SID}</UserId>")).count(), 2, "{xml}");
        assert_eq!(xml.matches("<UserId>").count(), 2);
        let e = task_for(exe, None).expect_err("no user, no task");
        assert_eq!(e.to_string(), "Windows didn't say which user you are");
    }

    #[test]
    fn a_development_copy_is_refused() {
        // Tests run from target\debug, which is not under Program Files.
        assert!(matches!(status(), Status::Unavailable(_)));
        assert!(enable().is_err());
    }
}
