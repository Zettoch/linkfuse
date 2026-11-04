//! Pointing IPv4 internet traffic at the LinkFuse adapter.
//!
//! Two half-default routes, `0.0.0.0/1` and `128.0.0.0/1`, beat the normal `0.0.0.0/0` default
//! route (longer prefix) without touching it, and leave LAN routes (longer still) alone.
//! They are added with `store=active`, so they never survive a reboot, and they belong to the
//! LinkFuse adapter, so Windows removes them when the adapter goes away (including on crash).
//!
//! `netsh.exe` is run by absolute path from System32, without a shell, with fixed arguments.

use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const SPLIT_DEFAULT: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];

fn netsh_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("netsh.exe")
}

/// Arguments for adding or deleting one on-link route on interface `if_index`.
pub fn route_args(add: bool, prefix: &str, if_index: u32) -> Vec<String> {
    let mut v: Vec<String> = ["interface", "ipv4", if add { "add" } else { "delete" }, "route"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    v.push(format!("prefix={prefix}"));
    v.push(format!("interface={if_index}"));
    v.push("nexthop=0.0.0.0".into());
    if add {
        v.push("metric=1".into());
    }
    v.push("store=active".into());
    v
}

fn run_netsh(args: &[String]) -> io::Result<()> {
    let out = Command::new(netsh_path())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    if out.status.success() {
        return Ok(());
    }
    let msg: String = String::from_utf8_lossy(&out.stdout)
        .chars()
        .chain(String::from_utf8_lossy(&out.stderr).chars())
        .filter(|c| !c.is_control() || *c == ' ')
        .take(300)
        .collect();
    Err(io::Error::other(format!("netsh {} failed: {}", args.join(" "), msg.trim())))
}

/// Routes added by LinkFuse; removed again when dropped.
#[derive(Debug)]
pub struct RouteGuard {
    if_index: u32,
    added: Vec<&'static str>,
}

impl RouteGuard {
    /// Add both half-default routes, or none (rolls back on failure).
    pub fn add_split_default(if_index: u32) -> io::Result<Self> {
        let mut guard = RouteGuard { if_index, added: Vec::new() };
        for prefix in SPLIT_DEFAULT {
            run_netsh(&route_args(true, prefix, if_index))?; // on error, `guard` drops and rolls back
            guard.added.push(prefix);
        }
        Ok(guard)
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        for prefix in self.added.drain(..) {
            if let Err(e) = run_netsh(&route_args(false, prefix, self.if_index)) {
                // Not fatal: the routes go away with the adapter anyway.
                tracing::debug!(error = %e, "route removal failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netsh_is_an_absolute_system32_path() {
        let p = netsh_path();
        assert!(p.is_absolute());
        assert!(p.ends_with(r"System32\netsh.exe"));
    }

    #[test]
    fn route_arguments_are_fixed_and_non_persistent() {
        assert_eq!(
            route_args(true, "0.0.0.0/1", 42),
            ["interface", "ipv4", "add", "route", "prefix=0.0.0.0/1", "interface=42", "nexthop=0.0.0.0", "metric=1", "store=active"]
        );
        assert_eq!(
            route_args(false, "128.0.0.0/1", 7),
            ["interface", "ipv4", "delete", "route", "prefix=128.0.0.0/1", "interface=7", "nexthop=0.0.0.0", "store=active"]
        );
    }
}
