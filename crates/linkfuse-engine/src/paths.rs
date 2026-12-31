//! Where LinkFuse keeps its files (per user, never the current folder).
//!
//! A config file planted in a folder you happen to run LinkFuse from (Downloads, a cloned repo)
//! must not be able to change settings, so only these fixed locations are used.

use std::ffi::OsString;
use std::path::PathBuf;

fn appdata(file: &str) -> Option<PathBuf> {
    Some(folder(std::env::var_os("APPDATA"))?.join("LinkFuse").join(file))
}

fn local_appdata(file: &str) -> Option<PathBuf> {
    Some(folder(std::env::var_os("LOCALAPPDATA"))?.join("LinkFuse").join(file))
}

/// The folder a variable names. `None` when the variable is not set or not a plain full path.
fn folder(variable: Option<OsString>) -> Option<PathBuf> {
    variable.filter(|text| text.to_str().is_some_and(is_plain_full_path)).map(PathBuf::from)
}

/// Whether `path` is a full path in its plain form: `X:\...` or `\\server\share\...`, with no part
/// that Windows reads as something else than a name.
fn is_plain_full_path(path: &str) -> bool {
    if let Some(rest) = path.strip_prefix(r"\\") {
        let has_server_and_share = rest.split('\\').take(2).filter(|part| !part.is_empty()).count() == 2;
        return has_server_and_share && rest.split('\\').all(is_plain_name);
    }
    let start = path.as_bytes();
    start.len() >= 3 && start[0].is_ascii_alphabetic() && start[1..3] == *br":\" && path[3..].split('\\').all(is_plain_name)
}

/// Whether Windows takes one part of a path as it is written (but for device names such as `NUL`,
/// where no folder can be made). That leaves out `.` and `..`, and
/// names that end with a dot or a space, which Windows drops. An empty part (a backslash at the end,
/// or two in a row) changes nothing.
fn is_plain_name(part: &str) -> bool {
    !part.ends_with(['.', ' ']) && !part.contains(|c: char| c.is_control() || r#"/:*?"<>|"#.contains(c))
}

/// What to say in the log when LinkFuse has no place for its files. Without this, settings that
/// aren't read would look like lost ones.
pub fn problems() -> Vec<&'static str> {
    problems_with(std::env::var_os("APPDATA"), std::env::var_os("LOCALAPPDATA"))
}

fn problems_with(appdata: Option<OsString>, local_appdata: Option<OsString>) -> Vec<&'static str> {
    let appdata = folder(appdata).is_none().then_some(
        "%APPDATA% is not set to a plain full path: LinkFuse has no folder for your settings, data use and tunnel key",
    );
    let local_appdata = folder(local_appdata).is_none().then_some(
        "%LOCALAPPDATA% is not set to a plain full path: no log file is written, and LinkFuse can't tell whether \
         its window is already open",
    );
    appdata.into_iter().chain(local_appdata).collect()
}

/// `%APPDATA%\LinkFuse\linkfuse.toml`
pub fn config_path() -> Option<PathBuf> {
    appdata("linkfuse.toml")
}

/// `%APPDATA%\LinkFuse\usage.toml`: today's data usage (for daily caps).
pub fn usage_path() -> Option<PathBuf> {
    appdata("usage.toml")
}

/// `%APPDATA%\LinkFuse\usage-history.toml`: data use of earlier days (History tab, this month).
pub fn usage_history_path() -> Option<PathBuf> {
    appdata("usage-history.toml")
}

/// `%APPDATA%\LinkFuse\tunnel-key.bin`: this PC's tunnel key, encrypted for the current Windows
/// user (see `tunnel_key`).
pub fn tunnel_key_path() -> Option<PathBuf> {
    appdata("tunnel-key.bin")
}

/// `%APPDATA%\LinkFuse\game-routes.toml`: the routes learned for games set to "auto".
pub fn game_routes_path() -> Option<PathBuf> {
    appdata("game-routes.toml")
}

/// `%LOCALAPPDATA%\LinkFuse\linkfuse.log`: the console app's log (`--log`), replaced on each
/// start.
pub fn log_path() -> Option<PathBuf> {
    local_appdata("linkfuse.log")
}

/// `%LOCALAPPDATA%\LinkFuse\linkfuse-gui.log`: the window's log (separate, so running the console
/// app with `--log` at the same time doesn't overwrite it).
pub fn gui_log_path() -> Option<PathBuf> {
    local_appdata("linkfuse-gui.log")
}

/// `%LOCALAPPDATA%\LinkFuse\crash.log`: the latest crashes of either program (see `crash`).
pub fn crash_log_path() -> Option<PathBuf> {
    local_appdata("crash.log")
}

/// `%LOCALAPPDATA%\LinkFuse\linkfuse-gui.lock`: held (locked) by the running window, so a second
/// copy can tell that one is already open.
pub fn gui_lock_path() -> Option<PathBuf> {
    local_appdata("linkfuse-gui.lock")
}

/// `%LOCALAPPDATA%\LinkFuse\show-window`: a second copy creates this to ask the running window to
/// come to the front.
pub fn show_request_path() -> Option<PathBuf> {
    local_appdata("show-window")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_full_path_is_used() {
        for good in [
            r"C:\Users\me\AppData\Roaming",
            r"d:\Users\Jürgen O'Neil (work)\AppData\Local\",
            r"C:\",
            r"C:\Users\me\..dots.in..names",
            r"\\server\share",
            r"\\server\share$\me\AppData\Roaming",
            r"\\server.example\share\me\",
        ] {
            assert!(is_plain_full_path(good), "{good}");
        }
        for bad in [
            "",
            " ",
            // Relative, also to a drive or to the current drive.
            "AppData",
            r".\AppData",
            r"..\AppData",
            "C:",
            "C:AppData",
            r"C:AppData\Roaming",
            r"\AppData",
            // Steps up or in place, also as Windows reads them: it drops dots and spaces at the end.
            r"C:\Users\me\..\other",
            r"C:\Users\..",
            r"C:\Users\.\me",
            r"C:\Users\.. \me",
            r"C:\Users\me.",
            r"C:\Users\me ",
            r"\\server\share\..\other",
            // Other forms of a path.
            r"\\?\C:\Users\me",
            r"\\?\UNC\server\share\me",
            r"\\.\C:\Users\me",
            r"\\.\pipe\me",
            r"\??\C:\Users\me",
            "C:/Users/me",
            r"C:\Users/me",
            "//server/share/me",
            r"\/server\share\me",
            // No server or share.
            r"\\",
            r"\\server",
            r"\\server\",
            r"\\\share\me",
            r"\\server\\me",
            // No drive letter, or characters no name can have.
            r"1:\Users\me",
            r"Ä:\Users\me",
            r"CD:\Users\me",
            r"C:\Users\me:stream",
            r"C:\Users\%USERNAME%?",
            r"C:\Users\me*",
            r#"C:\Users\"me""#,
            r"C:\Users\<me>",
            r"C:\Users\a|b",
            "C:\\Users\\me\n",
            r" C:\Users\me",
        ] {
            assert!(!is_plain_full_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_folder_that_isnt_used_is_said() {
        let set = |text: &str| Some(OsString::from(text));
        let (good, bad) = (r"C:\Users\me\AppData", r"AppData");
        assert_eq!(folder(set(good)), Some(PathBuf::from(good)));
        assert_eq!((folder(set(bad)), folder(None)), (None, None));
        assert!(problems_with(set(good), set(good)).is_empty());
        for missing in [set(bad), set(""), None] {
            let said = problems_with(missing.clone(), set(good));
            assert!(said.len() == 1 && said[0].starts_with("%APPDATA% ") && said[0].contains("settings"), "{said:?}");
            let said = problems_with(set(good), missing.clone());
            assert!(said.len() == 1 && said[0].starts_with("%LOCALAPPDATA% ") && said[0].contains("log"), "{said:?}");
            assert_eq!(problems_with(missing.clone(), missing).len(), 2);
        }
    }
}
