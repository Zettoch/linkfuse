//! Where LinkFuse keeps its files (per user, never the current folder).
//!
//! A config file planted in a folder you happen to run LinkFuse from (Downloads, a cloned repo)
//! must not be able to change settings, so only these fixed locations are used.

use std::path::PathBuf;

fn appdata(file: &str) -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("APPDATA")?).join("LinkFuse").join(file))
}

fn local_appdata(file: &str) -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("LinkFuse").join(file))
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
