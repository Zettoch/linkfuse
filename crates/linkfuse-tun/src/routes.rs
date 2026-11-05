//! Pointing internet traffic at the LinkFuse adapter.
//!
//! Two half-default routes per address family (`0.0.0.0/1` + `128.0.0.0/1`, and for IPv6
//! `::/1` + `8000::/1`) beat the normal default route (longer prefix) without touching it, and
//! leave LAN, link-local and multicast routes (longer still) alone. They are added with
//! `store=active`, so they never survive a reboot, and they belong to the LinkFuse adapter, so
//! Windows removes them when the adapter goes away (including on crash).
//!
//! `netsh.exe` is run by absolute path from System32, without a shell, with fixed arguments.

use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const SPLIT_DEFAULT_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
pub const SPLIT_DEFAULT_V6: [&str; 2] = ["::/1", "8000::/1"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

fn netsh_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("netsh.exe")
}

/// Arguments for adding or deleting one on-link route on interface `if_index`.
pub fn route_args(add: bool, family: Family, prefix: &str, if_index: u32) -> Vec<String> {
    let (fam, nexthop) = match family {
        Family::V4 => ("ipv4", "nexthop=0.0.0.0"),
        Family::V6 => ("ipv6", "nexthop=::"),
    };
    let mut v: Vec<String> = ["interface", fam, if add { "add" } else { "delete" }, "route"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    v.push(format!("prefix={prefix}"));
    v.push(format!("interface={if_index}"));
    v.push(nexthop.into());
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
    added: Vec<(Family, &'static str)>,
}

impl RouteGuard {
    /// Add the half-default routes for IPv4 and, if `ipv6`, IPv6 — all or none (rolls back on
    /// failure).
    pub fn add_split_default(if_index: u32, ipv6: bool) -> io::Result<Self> {
        let mut guard = RouteGuard { if_index, added: Vec::new() };
        let v6: &[&'static str] = if ipv6 { &SPLIT_DEFAULT_V6 } else { &[] };
        let wanted = SPLIT_DEFAULT_V4.iter().map(|p| (Family::V4, *p)).chain(v6.iter().map(|p| (Family::V6, *p)));
        for (family, prefix) in wanted {
            run_netsh(&route_args(true, family, prefix, if_index))?; // on error, `guard` drops and rolls back
            guard.added.push((family, prefix));
        }
        Ok(guard)
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        for (family, prefix) in self.added.drain(..) {
            if let Err(e) = run_netsh(&route_args(false, family, prefix, self.if_index)) {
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
            route_args(true, Family::V4, "0.0.0.0/1", 42),
            ["interface", "ipv4", "add", "route", "prefix=0.0.0.0/1", "interface=42", "nexthop=0.0.0.0", "metric=1", "store=active"]
        );
        assert_eq!(
            route_args(false, Family::V4, "128.0.0.0/1", 7),
            ["interface", "ipv4", "delete", "route", "prefix=128.0.0.0/1", "interface=7", "nexthop=0.0.0.0", "store=active"]
        );
        assert_eq!(
            route_args(true, Family::V6, "8000::/1", 9),
            ["interface", "ipv6", "add", "route", "prefix=8000::/1", "interface=9", "nexthop=::", "metric=1", "store=active"]
        );
    }
}
