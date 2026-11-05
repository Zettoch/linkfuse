//! Where LinkFuse keeps its files (per user, never the current folder).
//!
//! A config file planted in a folder you happen to run LinkFuse from (Downloads, a cloned repo)
//! must not be able to change settings, so only these fixed locations are used.

use std::path::PathBuf;

/// `%APPDATA%\LinkFuse\linkfuse.toml`
pub fn config_path() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("APPDATA")?).join("LinkFuse").join("linkfuse.toml"))
}

/// `%APPDATA%\LinkFuse\usage.toml`: today's data usage (for daily caps).
pub fn usage_path() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("APPDATA")?).join("LinkFuse").join("usage.toml"))
}

/// `%LOCALAPPDATA%\LinkFuse\linkfuse.log`: local (not roaming), replaced on each start.
pub fn log_path() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("LinkFuse").join("linkfuse.log"))
}

/// `%LOCALAPPDATA%\LinkFuse\linkfuse-gui.log`: the window's log (separate, so running the console
/// app with `--log` at the same time doesn't overwrite it).
pub fn gui_log_path() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("LinkFuse").join("linkfuse-gui.log"))
}

/// Create (truncate) the log file, creating its folder.
pub fn open_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::File::create(path)
}
