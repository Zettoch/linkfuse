//! Pointing internet traffic at the LinkFuse adapter.
//!
//! Two half-default routes per address family (`0.0.0.0/1` + `128.0.0.0/1`, and for IPv6
//! `::/1` + `8000::/1`) beat the normal default route (longer prefix) without touching it, and
//! leave LAN, link-local and multicast routes (longer still) alone. They are added with
//! `store=active`, so they never survive a reboot, and they belong to the LinkFuse adapter, so
//! Windows removes them when the adapter goes away (including on crash). The IPv4 pair is there
//! for as long as whole-system mode runs; the IPv6 pair only while LinkFuse captures IPv6 (see
//! `v6capture`).
//!
//! `netsh.exe` is run by absolute path from the system folder Windows itself reports (not the
//! `SystemRoot` environment variable), without a shell, with fixed arguments, and without a
//! console window (the LinkFuse window has none to share, so each run would otherwise
//! flash one). The routes are added, and removed, all at once: each netsh run takes about a
//! tenth of a second.
//!
//! For the tunnel's domain rules the adapter can also get a DNS server inside its own subnet
//! (answered by LinkFuse) and the lowest interface metric, so Windows sends its DNS questions
//! there ([`DnsGuard`]).

use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const SPLIT_DEFAULT_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
pub const SPLIT_DEFAULT_V6: [&str; 2] = ["::/1", "8000::/1"];
/// The IPv6 pair as routes for a [`RouteGuard`].
pub(crate) const SPLIT_DEFAULT_V6_ROUTES: [(Family, &str); 2] =
    [(Family::V6, SPLIT_DEFAULT_V6[0]), (Family::V6, SPLIT_DEFAULT_V6[1])];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

fn netsh_path() -> PathBuf {
    linkfuse_core::hardening::system_dir().join("netsh.exe")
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

pub(crate) fn run_netsh(args: &[String]) -> io::Result<()> {
    let mut cmd = Command::new(netsh_path());
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// CREATE_NO_WINDOW: no console window for the run.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output()?;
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

/// Run `run` for every item at the same time (one thread each); results in the items' order.
pub(crate) fn all_at_once<T: Sync, R: Send>(items: &[T], run: impl Fn(&T) -> R + Sync) -> Vec<R> {
    std::thread::scope(|scope| {
        let run = &run;
        let running: Vec<_> = items.iter().map(|item| scope.spawn(move || run(item))).collect();
        // A run that panicked is passed on: that is a bug, not a netsh failure.
        running.into_iter().map(|t| t.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))).collect()
    })
}

/// Runs one netsh command (tests use a fake).
pub(crate) type Runner = fn(&[String]) -> io::Result<()>;

/// Routes added by LinkFuse; removed again when dropped.
#[derive(Debug)]
pub struct RouteGuard {
    if_index: u32,
    added: Vec<(Family, &'static str)>,
    run: Runner,
}

impl RouteGuard {
    /// Add the half-default routes for IPv4, both or neither: if one fails, the other is removed
    /// again. (The IPv6 pair comes and goes with `V6Capture`.)
    pub fn add_split_default_v4(if_index: u32) -> io::Result<Self> {
        let wanted = SPLIT_DEFAULT_V4.map(|p| (Family::V4, p));
        Self::add(if_index, &wanted, run_netsh)
    }

    fn add(if_index: u32, wanted: &[(Family, &'static str)], run: Runner) -> io::Result<Self> {
        let mut guard = Self::empty(if_index, run);
        match guard.add_missing(wanted) {
            Err(e) => Err(e), // `guard` drops here and removes what was added
            Ok(()) => Ok(guard),
        }
    }

    /// A guard that holds no routes yet, for interface `if_index` (see [`RouteGuard::add_missing`]).
    pub(crate) fn empty(if_index: u32, run: Runner) -> Self {
        RouteGuard { if_index, added: Vec::new(), run }
    }

    /// Whether the guard holds every route in `wanted`.
    pub(crate) fn holds(&self, wanted: &[(Family, &'static str)]) -> bool {
        wanted.iter().all(|r| self.added.contains(r))
    }

    /// Whether the guard holds no route.
    pub(crate) fn is_empty(&self) -> bool {
        self.added.is_empty()
    }

    /// Add the routes in `wanted` that the guard doesn't hold yet, all at once. The ones that
    /// work are held (and removed on drop) even if another fails. `Err`: the first failure.
    pub(crate) fn add_missing(&mut self, wanted: &[(Family, &'static str)]) -> io::Result<()> {
        let missing: Vec<(Family, &'static str)> = wanted.iter().filter(|r| !self.added.contains(r)).copied().collect();
        let (if_index, run) = (self.if_index, self.run);
        let results = all_at_once(&missing, |(family, prefix)| run(&route_args(true, *family, prefix, if_index)));
        let mut first_error = None;
        for (route, result) in missing.into_iter().zip(results) {
            match result {
                Ok(()) => self.added.push(route),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Remove every route the guard holds, all at once. The ones that fail stay held, so a
    /// later call (or the drop) tries them again. `Err`: the first failure.
    pub(crate) fn remove_all(&mut self) -> io::Result<()> {
        let held = std::mem::take(&mut self.added);
        let (if_index, run) = (self.if_index, self.run);
        let results = all_at_once(&held, |(family, prefix)| run(&route_args(false, *family, prefix, if_index)));
        let mut first_error = None;
        for (route, result) in held.into_iter().zip(results) {
            if let Err(e) = result {
                self.added.push(route);
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        if let Err(e) = self.remove_all() {
            // Not fatal: the routes go away with the adapter anyway.
            tracing::debug!(error = %e, "route removal failed");
        }
    }
}

/// The interface metric the adapter gets while LinkFuse answers its DNS. Windows asks the DNS
/// servers of the adapter with the lowest metric first.
pub const ADAPTER_METRIC: u32 = 1;

/// Arguments for giving interface `if_index` the metric [`ADAPTER_METRIC`] until the next boot.
pub fn metric_args(if_index: u32) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "interface".into(),
        format!("interface={if_index}"),
        format!("metric={ADAPTER_METRIC}"),
        "store=active".into(),
    ]
}

/// Arguments for making `server` the only IPv4 DNS server of interface `if_index`. No dynamic
/// DNS registration, and no check of the server (it would wait for an answer that LinkFuse
/// itself gives only once the adapter runs).
pub fn dns_set_args(if_index: u32, server: Ipv4Addr) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={if_index}"),
        "source=static".into(),
        format!("address={server}"),
        "register=none".into(),
        "validate=no".into(),
    ]
}

/// Arguments for removing every IPv4 DNS server set on interface `if_index`.
pub fn dns_clear_args(if_index: u32) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "delete".into(),
        "dnsservers".into(),
        format!("name={if_index}"),
        "address=all".into(),
        "validate=no".into(),
    ]
}

/// The adapter's DNS server and interface metric, set by LinkFuse. Dropping it removes the DNS
/// server again.
///
/// netsh has no "for now only" option for DNS servers: Windows keeps them with the adapter's
/// settings. The adapter is removed when LinkFuse stops, but call
/// [`DnsGuard::clear_leftover`] after creating it, in case a crash left the setting behind.
/// The metric is set with `store=active` and can't be put back to "automatic" by netsh, so it
/// is left as it is; it goes with the adapter.
#[derive(Debug)]
pub struct DnsGuard {
    if_index: u32,
    dns_set: bool,
    run: Runner,
}

impl DnsGuard {
    /// Make `server` the DNS server of interface `if_index` and give it the lowest metric. Both
    /// or neither: if one fails, the DNS server is taken back.
    pub fn set(if_index: u32, server: Ipv4Addr) -> io::Result<Self> {
        Self::set_with(if_index, server, run_netsh)
    }

    fn set_with(if_index: u32, server: Ipv4Addr, run: Runner) -> io::Result<Self> {
        let commands = [dns_set_args(if_index, server), metric_args(if_index)];
        let mut results = all_at_once(&commands, |args| run(args)).into_iter();
        let (dns, metric) = (results.next(), results.next());
        let mut guard = DnsGuard { if_index, dns_set: false, run };
        let mut first_error = None;
        match dns {
            Some(Ok(())) => guard.dns_set = true,
            Some(Err(e)) => first_error = Some(e),
            None => {}
        }
        if let Some(Err(e)) = metric {
            first_error.get_or_insert(e);
        }
        match first_error {
            Some(e) => Err(e), // `guard` drops here and removes the DNS server if it was set
            None => Ok(guard),
        }
    }

    /// Remove any DNS server set on interface `if_index`, such as one left by a crash. netsh
    /// may report a failure when there is nothing to remove: the caller logs it at debug
    /// level and goes on.
    pub fn clear_leftover(if_index: u32) -> io::Result<()> {
        Self::clear_leftover_with(if_index, run_netsh)
    }

    fn clear_leftover_with(if_index: u32, run: Runner) -> io::Result<()> {
        run(&dns_clear_args(if_index))
    }
}

impl Drop for DnsGuard {
    fn drop(&mut self) {
        if self.dns_set
            && let Err(e) = (self.run)(&dns_clear_args(self.if_index))
        {
            // Not fatal: the adapter is removed at stop anyway.
            tracing::debug!(error = %e, "removing the adapter's DNS server failed");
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
        assert!(p.to_string_lossy().to_lowercase().ends_with(r"system32\netsh.exe"), "{}", p.display());
    }

    #[test]
    fn all_at_once_keeps_the_order_and_runs_in_parallel() {
        let start = std::time::Instant::now();
        let out = all_at_once(&[3u64, 1, 2], |n| {
            std::thread::sleep(std::time::Duration::from_millis(*n * 60));
            *n * 10
        });
        assert_eq!(out, [30, 10, 20], "results in the items' order");
        assert!(start.elapsed() < std::time::Duration::from_millis(330), "in parallel: {:?}", start.elapsed());
    }

    const WANTED: [(Family, &str); 2] = [(Family::V4, "0.0.0.0/1"), (Family::V4, "128.0.0.0/1")];

    static ADDED_THEN_REMOVED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    fn all_succeed(args: &[String]) -> io::Result<()> {
        ADDED_THEN_REMOVED.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    static ONE_REFUSED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    fn second_refused(args: &[String]) -> io::Result<()> {
        ONE_REFUSED.lock().expect("lock").push(args.join(" "));
        if args.iter().any(|a| a == "add") && args.iter().any(|a| a == "prefix=128.0.0.0/1") {
            Err(io::Error::other("refused"))
        } else {
            Ok(())
        }
    }

    #[test]
    fn routes_are_added_together_and_removed_when_dropped() {
        let guard = RouteGuard::add(7, &WANTED, all_succeed).expect("added");
        assert_eq!(guard.added, WANTED);
        drop(guard);
        let mut calls = ADDED_THEN_REMOVED.lock().expect("lock").clone();
        calls.sort();
        assert_eq!(calls, [
            "interface ipv4 add route prefix=0.0.0.0/1 interface=7 nexthop=0.0.0.0 metric=1 store=active",
            "interface ipv4 add route prefix=128.0.0.0/1 interface=7 nexthop=0.0.0.0 metric=1 store=active",
            "interface ipv4 delete route prefix=0.0.0.0/1 interface=7 nexthop=0.0.0.0 store=active",
            "interface ipv4 delete route prefix=128.0.0.0/1 interface=7 nexthop=0.0.0.0 store=active",
        ]);
    }

    #[test]
    fn if_one_route_fails_the_others_are_taken_back() {
        assert!(RouteGuard::add(7, &WANTED, second_refused).is_err());
        let calls = ONE_REFUSED.lock().expect("lock").clone();
        assert_eq!(calls.len(), 3, "two adds, then removing the one that worked: {calls:?}");
        assert!(calls.contains(&"interface ipv4 delete route prefix=0.0.0.0/1 interface=7 nexthop=0.0.0.0 store=active".to_string()));
        assert!(!calls.iter().any(|c| c.contains("delete") && c.contains("128.0.0.0/1")), "never added, so not removed");
    }

    const DNS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 0, 2);
    const SET_METRIC: &str = "interface ipv4 set interface interface=7 metric=1 store=active";
    const SET_DNS: &str = "interface ipv4 set dnsservers name=7 source=static address=198.18.0.2 register=none validate=no";
    const CLEAR_DNS: &str = "interface ipv4 delete dnsservers name=7 address=all validate=no";

    #[test]
    fn dns_and_metric_arguments_are_fixed() {
        assert_eq!(metric_args(7).join(" "), SET_METRIC);
        assert_eq!(dns_set_args(7, DNS).join(" "), SET_DNS);
        assert_eq!(dns_clear_args(7).join(" "), CLEAR_DNS);
    }

    static DNS_OK: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    fn dns_all_succeed(args: &[String]) -> io::Result<()> {
        DNS_OK.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[test]
    fn dns_and_metric_are_set_and_dns_undone_on_drop() {
        let guard = DnsGuard::set_with(7, DNS, dns_all_succeed).expect("set");
        let mut calls = DNS_OK.lock().expect("lock").clone();
        calls.sort();
        assert_eq!(calls, [SET_DNS, SET_METRIC]);
        drop(guard);
        let calls = DNS_OK.lock().expect("lock").clone();
        // The metric is only set for now (store=active) and goes with the adapter.
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[2], CLEAR_DNS);
    }

    static METRIC_REFUSED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    fn metric_refused(args: &[String]) -> io::Result<()> {
        METRIC_REFUSED.lock().expect("lock").push(args.join(" "));
        if args.iter().any(|a| a == "metric=1") { Err(io::Error::other("refused")) } else { Ok(()) }
    }

    static DNS_REFUSED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    fn dns_refused(args: &[String]) -> io::Result<()> {
        DNS_REFUSED.lock().expect("lock").push(args.join(" "));
        if args.iter().any(|a| a == "dnsservers") { Err(io::Error::other("refused")) } else { Ok(()) }
    }

    #[test]
    fn if_dns_or_metric_fails_what_was_set_is_taken_back() {
        assert!(DnsGuard::set_with(7, DNS, metric_refused).is_err());
        let calls = METRIC_REFUSED.lock().expect("lock").clone();
        assert_eq!(calls.len(), 3, "both set, then the DNS server taken back: {calls:?}");
        assert_eq!(calls[2], CLEAR_DNS);

        assert!(DnsGuard::set_with(7, DNS, dns_refused).is_err());
        let calls = DNS_REFUSED.lock().expect("lock").clone();
        assert_eq!(calls.len(), 2, "the DNS server was never set, so nothing to take back: {calls:?}");
        assert!(!calls.contains(&CLEAR_DNS.to_string()));
    }

    static LEFTOVER: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    fn leftover(args: &[String]) -> io::Result<()> {
        LEFTOVER.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[test]
    fn a_leftover_dns_server_can_be_cleared() {
        DnsGuard::clear_leftover_with(7, leftover).expect("cleared");
        assert_eq!(*LEFTOVER.lock().expect("lock"), [CLEAR_DNS]);
    }

    static CLEAR_FAILS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    fn clear_fails(args: &[String]) -> io::Result<()> {
        CLEAR_FAILS.lock().expect("lock").push(args.join(" "));
        if args.iter().any(|a| a == "delete") { Err(io::Error::other("netsh failed")) } else { Ok(()) }
    }

    #[test]
    fn dropping_the_dns_guard_survives_a_failing_clear_and_clears_once() {
        let guard = DnsGuard::set_with(7, DNS, clear_fails).expect("set");
        drop(guard); // must not panic
        let calls = CLEAR_FAILS.lock().expect("lock").clone();
        assert_eq!(calls.iter().filter(|c| c.as_str() == CLEAR_DNS).count(), 1, "{calls:?}");
    }

    static BOTH_FAIL: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    fn both_fail(args: &[String]) -> io::Result<()> {
        BOTH_FAIL.lock().expect("lock").push(args.join(" "));
        Err(io::Error::other("refused"))
    }

    #[test]
    fn if_both_commands_fail_nothing_is_cleared_and_leftover_errors_are_reported() {
        assert!(DnsGuard::set_with(7, DNS, both_fail).is_err());
        let calls = BOTH_FAIL.lock().expect("lock").clone();
        assert_eq!(calls.len(), 2, "no clear for a server that was never set: {calls:?}");
        assert!(DnsGuard::clear_leftover_with(7, both_fail).is_err());
        assert_eq!(BOTH_FAIL.lock().expect("lock").last().map(String::as_str), Some(CLEAR_DNS));
    }

    #[test]
    fn dns_arguments_use_the_index_and_server_given() {
        assert!(dns_set_args(0, Ipv4Addr::new(1, 2, 3, 4)).contains(&"name=0".to_string()));
        assert!(dns_set_args(4_294_967_295, Ipv4Addr::new(1, 2, 3, 4)).contains(&"address=1.2.3.4".to_string()));
        for args in [metric_args(12), dns_set_args(12, DNS), dns_clear_args(12)] {
            assert!(args.iter().all(|a| !a.contains(' ') && !a.is_empty()), "one token per argument: {args:?}");
        }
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
