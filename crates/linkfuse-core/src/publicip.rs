//! Public IP per link, used to detect links that share one internet line.
//!
//! Two links with the same public IP leave through the same internet connection (for example
//! Wi-Fi from a second router that is plugged into the first), so combining them can't add
//! speed. LinkFuse warns about that.
//!
//! The lookup asks `api.ipify.org` over plain HTTP; the reply contains only your IP. It's used
//! only for this warning, so a tampered reply can at worst cause a wrong warning. It can be
//! turned off with `health.public_ip_check = false`.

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
const CHECK_TICK: Duration = Duration::from_secs(30);
const RETRY_BASE: Duration = Duration::from_secs(60);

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
    shared_lines(snaps)
        .into_iter()
        .map(|(ip, names)| {
            // Two lines, so it fits a standard 120-column terminal.
            format!(
                "Note: {} share one internet line (same public IP {ip}).\n      Combining them won't add \
                 speed; use a different internet source (e.g. phone tethering) for that.",
                names.join(" and ")
            )
        })
        .collect()
}

/// Spawn the periodic checker, or `None` if disabled in the config.
pub fn spawn(table: Arc<LinkTable>) -> Option<JoinHandle<()>> {
    let cfg = table.config().health.clone();
    if !cfg.public_ip_check {
        return None;
    }
    Some(tokio::spawn(async move {
        let interval = cfg.public_ip_interval();
        let mut next_due: HashMap<usize, (Instant, u32)> = HashMap::new(); // id -> (due, failures)
        let mut last_warned: Vec<(IpAddr, Vec<String>)> = Vec::new();
        let mut tick = tokio::time::interval(CHECK_TICK);
        loop {
            tick.tick().await;
            let now = Instant::now();
            let mut checks = JoinSet::new();
            for link in table.links().into_iter().filter(|l| l.is_up()) {
                let due = next_due.get(&link.id).is_none_or(|(d, _)| *d <= now) || link.public_ip().is_none();
                let backing_off = next_due.get(&link.id).is_some_and(|(d, f)| *f > 0 && *d > now);
                if due && !backing_off {
                    checks.spawn(async move {
                        let res = lookup(&link).await;
                        (link, res)
                    });
                }
            }
            while let Some(Ok((link, res))) = checks.join_next().await {
                match res {
                    Ok((ip, _)) => {
                        if link.public_ip() != Some(ip) {
                            tracing::info!(link = %link.name, %ip, "public IP");
                        }
                        link.set_public_ip(Some(ip));
                        next_due.insert(link.id, (Instant::now() + interval, 0));
                    }
                    Err(e) => {
                        let fails = next_due.get(&link.id).map_or(0, |(_, f)| *f).saturating_add(1);
                        let wait = RETRY_BASE.saturating_mul(1 << fails.min(4)).min(interval);
                        tracing::debug!(link = %link.name, error = %e, "public IP check failed");
                        next_due.insert(link.id, (Instant::now() + wait, fails));
                    }
                }
            }
            let shared = shared_lines(&table.snapshot());
            if shared != last_warned {
                for line in shared_line_warnings(&table.snapshot()) {
                    tracing::warn!("{line}");
                }
                last_warned = shared;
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
            rate_bps: 0,
            peak_bps: 0,
            public_ip: ip.map(|s| s.parse().expect("ip")),
            used_today: 0,
            data_cap: None,
            capped: false,
        }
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
