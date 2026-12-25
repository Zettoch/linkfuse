//! Public IP per link, used to detect links that share one internet line.
//!
//! Two links with the same public IP leave through the same internet connection (for example
//! Wi-Fi from a second router that is plugged into the first), so combining them can't add
//! speed. LinkFuse warns about that.
//!
//! The lookup asks `api.ipify.org` over plain HTTP; the reply contains only your IP. It's used
//! only for this warning, so a tampered reply can at worst cause a wrong warning. It can be
//! turned off with `health.public_ip_check = false`.
//!
//! A link is looked up as soon as it is up (and again as soon as its network changes), so the
//! window shows its public IP within about a second of starting; after that, every
//! `health.public_ip_interval_secs`.

use crate::dial::{Target, connect_from, resolve};
use crate::link::{Link, LinkSnapshot, LinkTable};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

pub const SERVICE_HOST: &str = "api.ipify.org";
const TIMEOUT: Duration = Duration::from_secs(8);
const MAX_RESPONSE: u64 = 4 * 1024;
/// How often the checker looks for links to look up: a link that just came up (or whose network
/// changed) is looked up within this time.
const WAKE: Duration = Duration::from_millis(250);
/// After a failed lookup the next try waits this long, doubling with each failure in a row (5,
/// 10, 20, 40, then 80 s), but never longer than the normal interval.
const RETRY_FIRST: Duration = Duration::from_secs(5);
/// The longest interval used, whatever the config says (keeps the time arithmetic in range).
const MAX_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// When a link's next lookup is due, and how many lookups in a row have failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Due {
    at: Instant,
    failures: u32,
}

/// Whether a link needs a lookup now: never looked up, its public IP forgotten because its
/// network changed (unless the last lookup failed: then it waits its turn), or simply due.
fn is_due(due: Option<&Due>, knows_ip: bool, now: Instant) -> bool {
    match due {
        None => true,
        Some(d) if !knows_ip && d.failures == 0 => true,
        Some(d) => d.at <= now,
    }
}

/// How long to wait after `failures` (at least 1) failed lookups in a row.
fn retry_after(failures: u32, interval: Duration) -> Duration {
    RETRY_FIRST.saturating_mul(1 << failures.saturating_sub(1).min(4)).min(interval)
}

/// Look up the public IP seen through one link. Returns it with the TCP connect time.
pub async fn lookup(link: &Link) -> io::Result<(IpAddr, Duration)> {
    let addrs = resolve(&Target::Domain(SERVICE_HOST.into(), 80), TIMEOUT).await?;
    let (local, remote) = addrs
        .iter()
        .find_map(|a| link.local_addr_for(a.ip()).map(|l| (l, *a)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "link has no address family the IP service supports"))?;

    let start = std::time::Instant::now();
    let mut s = connect_from(local, remote, TIMEOUT).await?;
    let connect_time = start.elapsed();
    let req = format!("GET / HTTP/1.1\r\nHost: {SERVICE_HOST}\r\nConnection: close\r\nUser-Agent: linkfuse\r\n\r\n");
    s.write_all(req.as_bytes()).await?;
    let mut body = Vec::new();
    tokio::time::timeout(TIMEOUT, (&mut s).take(MAX_RESPONSE).read_to_end(&mut body))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IP service timed out"))??;
    parse_response(&body)
        .map(|ip| (ip, connect_time))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unexpected reply from IP service"))
}

/// Accept only `HTTP/1.x 200` with a body that is exactly one IP address.
fn parse_response(raw: &[u8]) -> Option<IpAddr> {
    let text = std::str::from_utf8(raw).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.lines().next()?;
    let mut parts = status.split(' ');
    let (Some(ver), Some("200")) = (parts.next(), parts.next()) else { return None };
    if !ver.starts_with("HTTP/1.") {
        return None;
    }
    body.trim().parse().ok()
}

/// Groups of present links that share a public IP (2 or more links each), sorted by IP.
pub fn shared_lines(snaps: &[LinkSnapshot]) -> Vec<(IpAddr, Vec<String>)> {
    let mut by_ip: BTreeMap<IpAddr, Vec<String>> = BTreeMap::new();
    for s in snaps.iter().filter(|s| s.present) {
        if let Some(ip) = s.public_ip {
            by_ip.entry(ip).or_default().push(s.name.clone());
        }
    }
    by_ip.into_iter().filter(|(_, names)| names.len() >= 2).collect()
}

/// Human-readable warning lines for shared lines (empty if none).
pub fn shared_line_warnings(snaps: &[LinkSnapshot]) -> Vec<String> {
    shared_lines(snaps).iter().map(|(ip, names)| shared_line_warning(*ip, names)).collect()
}

fn shared_line_warning(ip: IpAddr, names: &[String]) -> String {
    // Two lines, so it fits a standard 120-column terminal.
    format!(
        "Note: {} share one internet line (same public IP {ip}).\n      Combining them won't add \
         speed; use a different internet source (e.g. phone tethering) for that.",
        names.join(" and ")
    )
}

/// Look up the public IP of every present link once, all at the same time, and set the ones
/// found on the links. Lookups not done after `timeout` are given up. Used by the first-run
/// setup, before LinkFuse runs: there are no health checks then, so links aren't "up" yet.
pub async fn check_all(table: &LinkTable, timeout: Duration) {
    check_all_with(table, timeout, |link| async move { lookup(&link).await.map(|(ip, _)| ip) }).await;
}

/// `check_all` with the lookup supplied (tests use a fake one).
async fn check_all_with<F, Fut>(table: &LinkTable, timeout: Duration, lookup: F)
where
    F: Fn(Arc<Link>) -> Fut,
    Fut: Future<Output = io::Result<IpAddr>> + Send + 'static,
{
    let deadline = Instant::now() + timeout;
    let mut lookups: JoinSet<(Arc<Link>, io::Result<IpAddr>)> = JoinSet::new();
    for link in table.links().into_iter().filter(|l| l.is_present()) {
        let res = lookup(Arc::clone(&link));
        lookups.spawn(async move { (link, res.await) });
    }
    // Dropping the set at the end stops the lookups still under way.
    while let Ok(Some(done)) = tokio::time::timeout_at(deadline, lookups.join_next()).await {
        match done {
            Ok((link, Ok(ip))) => {
                tracing::info!(link = %link.name, %ip, "public IP");
                link.set_public_ip(Some(ip));
            }
            Ok((link, Err(e))) => tracing::debug!(link = %link.name, error = %e, "public IP check failed"),
            Err(e) => tracing::debug!("public IP check failed: {e}"),
        }
    }
}

type LookupResult = (Arc<Link>, io::Result<(IpAddr, Duration)>);

/// Spawn the checker, or `None` if disabled in the config.
pub fn spawn(table: Arc<LinkTable>) -> Option<JoinHandle<()>> {
    let cfg = table.config().health.clone();
    if !cfg.public_ip_check {
        return None;
    }
    Some(tokio::spawn(async move {
        let interval = cfg.public_ip_interval().min(MAX_INTERVAL);
        let mut due: HashMap<usize, Due> = HashMap::new(); // by link id
        // Lookups under way (task -> link id): one per link at most, each on its own, so a slow
        // link never holds up the others.
        let mut lookups: JoinSet<LookupResult> = JoinSet::new();
        let mut running: HashMap<tokio::task::Id, usize> = HashMap::new();
        let mut last_warned: Vec<(IpAddr, Vec<String>)> = Vec::new();
        let mut wake = tokio::time::interval(WAKE);
        wake.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = wake.tick() => {
                    let now = Instant::now();
                    for link in table.links().into_iter().filter(|l| l.is_up()) {
                        let busy = running.values().any(|id| *id == link.id);
                        if busy || !is_due(due.get(&link.id), link.public_ip().is_some(), now) {
                            continue;
                        }
                        let id = link.id;
                        let task = lookups.spawn(async move {
                            let res = lookup(&link).await;
                            (link, res)
                        });
                        running.insert(task.id(), id);
                    }
                }
                Some(done) = lookups.join_next_with_id() => {
                    let (link, res) = match done {
                        Ok((task, (link, res))) => {
                            running.remove(&task);
                            (link, res)
                        }
                        Err(e) => {
                            // The lookup task failed (a bug): count it as a failed lookup.
                            if let Some(id) = running.remove(&e.id()) {
                                let failures = due.get(&id).map_or(0, |d| d.failures).saturating_add(1);
                                due.insert(id, Due { at: Instant::now() + retry_after(failures, interval), failures });
                            }
                            continue;
                        }
                    };
                    match res {
                        Ok((ip, _)) => {
                            if link.public_ip() != Some(ip) {
                                tracing::info!(link = %link.name, %ip, "public IP");
                            }
                            link.set_public_ip(Some(ip));
                            due.insert(link.id, Due { at: Instant::now() + interval, failures: 0 });
                        }
                        Err(e) => {
                            let failures = due.get(&link.id).map_or(0, |d| d.failures).saturating_add(1);
                            tracing::debug!(link = %link.name, error = %e, "public IP check failed");
                            due.insert(link.id, Due { at: Instant::now() + retry_after(failures, interval), failures });
                        }
                    }
                    let shared = shared_lines(&table.snapshot());
                    if shared != last_warned {
                        for (ip, names) in &shared {
                            tracing::warn!("{}", shared_line_warning(*ip, names));
                        }
                        last_warned = shared;
                    }
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iface::LinkKind;

    fn snap(name: &str, ip: Option<&str>, present: bool) -> LinkSnapshot {
        LinkSnapshot {
            id: 0,
            name: name.into(),
            kind: LinkKind::Ethernet,
            v4: None,
            v6: None,
            weight: 1,
            weight_manual: false,
            present,
            up: present,
            rtt_ms: None,
            latency: None,
            active: 0,
            total: 0,
            bytes_up: 0,
            bytes_down: 0,
            peak_bps: 0,
            public_ip: ip.map(|s| s.parse().expect("ip")),
            used_today: 0,
            data_cap: None,
            capped: false,
            degraded: false,
        }
    }

    #[test]
    fn links_are_looked_up_at_once_and_failures_back_off() {
        let now = Instant::now();
        assert!(is_due(None, false, now), "never looked up: at once");
        let ok = Due { at: now + Duration::from_secs(600), failures: 0 };
        assert!(!is_due(Some(&ok), true, now), "known IP: wait for the interval");
        assert!(is_due(Some(&ok), false, now), "network changed (IP forgotten): at once");
        assert!(is_due(Some(&Due { at: now, failures: 0 }), true, now), "interval over");
        let failed = Due { at: now + Duration::from_secs(5), failures: 1 };
        assert!(!is_due(Some(&failed), false, now), "after a failure, wait the retry time");

        let interval = Duration::from_secs(600);
        let waits: Vec<u64> = (1..=7).map(|f| retry_after(f, interval).as_secs()).collect();
        assert_eq!(waits, [5, 10, 20, 40, 80, 80, 80]);
        assert_eq!(retry_after(3, Duration::from_secs(15)), Duration::from_secs(15), "never longer than the interval");
        assert_eq!(retry_after(u32::MAX, interval), Duration::from_secs(80));
    }

    #[test]
    fn response_parsing_is_strict() {
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n203.0.113.7"),
            Some("203.0.113.7".parse().expect("ip"))
        );
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\n\r\n2001:db8::1\n"), Some("2001:db8::1".parse().expect("ip")));
        assert_eq!(parse_response(b"HTTP/1.1 403 Forbidden\r\n\r\n1.2.3.4"), None);
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\n\r\n<html>1.2.3.4</html>"), None);
        assert_eq!(parse_response(b"garbage"), None);
        assert_eq!(parse_response(b"FTP/1 200 OK\r\n\r\n1.2.3.4"), None);
    }

    #[test]
    fn detects_shared_lines() {
        let snaps = [
            snap("Ethernet 2", Some("203.0.113.7"), true),
            snap("Wi-Fi", Some("203.0.113.7"), true),
            snap("Phone", Some("114.5.6.7"), true),
            snap("Unknown", None, true),
        ];
        let shared = shared_lines(&snaps);
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].1, vec!["Ethernet 2".to_string(), "Wi-Fi".to_string()]);
        let w = shared_line_warnings(&snaps);
        assert!(w[0].contains("Ethernet 2 and Wi-Fi") && w[0].contains("203.0.113.7"));
    }

    fn adapter(name: &str, ip: &str) -> crate::iface::Interface {
        crate::iface::Interface {
            name: name.into(),
            description: String::new(),
            kind: LinkKind::Ethernet,
            up: true,
            addrs: vec![ip.parse().expect("ip")],
            gateways: vec!["10.0.0.1".parse().expect("ip")],
            adapter_id: None,
            dns: Vec::new(),
            networks: Vec::new(),
        }
    }

    #[tokio::test]
    async fn one_round_checks_present_links_and_gives_up_after_the_timeout() {
        let table = LinkTable::new(crate::Config::default());
        let all = ["Ethernet 2", "Wi-Fi", "Phone", "Slow", "Gone"].map(|n| adapter(n, "10.0.0.2"));
        table.apply(all.to_vec());
        table.apply(all[..4].to_vec()); // "Gone" was unplugged
        assert!(table.links().iter().all(|l| !l.is_up()), "not health-checked: pending");
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        let start = std::time::Instant::now();
        check_all_with(&table, Duration::from_millis(300), move |link| {
            seen.lock().expect("lock").push(link.name.clone());
            async move {
                match link.name.as_str() {
                    "Phone" => Err(io::Error::new(io::ErrorKind::TimedOut, "no reply")),
                    "Slow" => std::future::pending().await,
                    _ => Ok("203.0.113.7".parse().expect("ip")),
                }
            }
        })
        .await;
        assert!(start.elapsed() < Duration::from_secs(5), "the slow lookup is given up");
        let mut asked = asked.lock().expect("lock").clone();
        asked.sort();
        assert_eq!(asked, ["Ethernet 2", "Phone", "Slow", "Wi-Fi"], "absent links are skipped");
        let ips: Vec<(String, Option<IpAddr>)> = table.snapshot().into_iter().map(|s| (s.name, s.public_ip)).collect();
        let ip: IpAddr = "203.0.113.7".parse().expect("ip");
        assert_eq!(
            ips,
            [
                ("Ethernet 2".to_string(), Some(ip)),
                ("Wi-Fi".to_string(), Some(ip)),
                ("Phone".to_string(), None),
                ("Slow".to_string(), None),
                ("Gone".to_string(), None),
            ]
        );
        assert_eq!(shared_lines(&table.snapshot()), [(ip, vec!["Ethernet 2".to_string(), "Wi-Fi".to_string()])]);
    }

    #[tokio::test]
    async fn a_round_with_no_links_returns_at_once() {
        let table = LinkTable::new(crate::Config::default());
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&asked);
        let start = std::time::Instant::now();
        check_all_with(&table, Duration::from_secs(60), move |_| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { Ok("203.0.113.7".parse().expect("ip")) }
        })
        .await;
        assert!(start.elapsed() < Duration::from_secs(5), "nothing to wait for: not the whole timeout");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Only absent links: the same.
        let gone = adapter("Gone", "10.0.0.2");
        table.apply(vec![gone]);
        table.apply(Vec::new());
        let start = std::time::Instant::now();
        check_all_with(&table, Duration::from_secs(60), |_| async { Ok("203.0.113.7".parse().expect("ip")) }).await;
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(table.snapshot().iter().all(|s| s.public_ip.is_none()), "an absent link gets no IP");
    }

    #[tokio::test]
    async fn a_round_where_every_lookup_hangs_ends_at_the_timeout_with_no_ips() {
        let table = LinkTable::new(crate::Config::default());
        table.apply(["Ethernet 2", "Wi-Fi", "Phone"].map(|n| adapter(n, "10.0.0.2")).to_vec());
        let timeout = Duration::from_millis(300);
        let start = std::time::Instant::now();
        check_all_with(&table, timeout, |_| std::future::pending()).await;
        let took = start.elapsed();
        assert!(took >= timeout - Duration::from_millis(50), "waits for the lookups until the timeout: {took:?}");
        assert!(took < Duration::from_secs(5), "and not longer: {took:?}");
        assert!(table.snapshot().iter().all(|s| s.public_ip.is_none()), "unknown, not made up");
    }

    #[tokio::test]
    async fn a_lookup_that_answers_after_the_timeout_is_not_used() {
        let table = LinkTable::new(crate::Config::default());
        table.apply(["Fast", "Late"].map(|n| adapter(n, "10.0.0.2")).to_vec());
        check_all_with(&table, Duration::from_millis(200), |link| async move {
            if link.name == "Late" {
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
            Ok("203.0.113.7".parse().expect("ip"))
        })
        .await;
        let got: Vec<(String, bool)> = table.snapshot().into_iter().map(|s| (s.name, s.public_ip.is_some())).collect();
        assert_eq!(got, [("Fast".to_string(), true), ("Late".to_string(), false)]);
        // The late lookup was stopped with the set: it doesn't set the IP afterwards.
        tokio::time::sleep(Duration::from_millis(1600)).await;
        assert!(table.snapshot()[1].public_ip.is_none());
    }

    #[test]
    fn no_warning_for_distinct_or_absent_links() {
        let snaps = [
            snap("A", Some("1.1.1.1"), true),
            snap("B", Some("2.2.2.2"), true),
            snap("C", Some("1.1.1.1"), false), // unplugged
        ];
        assert!(shared_lines(&snaps).is_empty());
    }
}
