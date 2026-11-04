//! Opening outbound TCP connections pinned to a specific link.
//!
//! Windows uses the strong host model: a socket bound to an adapter's local IP sends through
//! that adapter (using its default gateway). So binding the source address is enough to pin
//! a connection to a link without admin rights or drivers.

use crate::link::{ActiveGuard, Link, LinkTable};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream};

/// How many different links to try before giving up on a connection.
const MAX_LINK_ATTEMPTS: usize = 3;
/// How many of the target's resolved addresses to try per link.
const MAX_ADDRS_PER_LINK: usize = 2;

/// Where a client wants to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Addr(SocketAddr),
    Domain(String, u16),
}

impl Target {
    /// Build a target from a host (domain, IPv4, or IPv6 with or without brackets) and port.
    /// Returns `None` for port 0 or a malformed host.
    pub fn from_host(host: &str, port: u16) -> Option<Target> {
        if port == 0 {
            return None;
        }
        let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Some(Target::Addr(SocketAddr::new(ip, port)));
        }
        valid_domain(host).then(|| Target::Domain(host.to_ascii_lowercase(), port))
    }
}

fn valid_domain(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with(['.', '-'])
        && !h.contains("..")
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Addr(a) => write!(f, "{a}"),
            Target::Domain(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

/// Connect to `remote` with the source address `local` (which pins the link).
pub async fn connect_from(local: IpAddr, remote: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let sock = if remote.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    sock.bind(SocketAddr::new(local, 0))?;
    let stream = tokio::time::timeout(timeout, sock.connect(remote))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Resolve a target to socket addresses using the system resolver.
pub async fn resolve(target: &Target, timeout: Duration) -> io::Result<Vec<SocketAddr>> {
    match target {
        Target::Addr(a) => Ok(vec![*a]),
        Target::Domain(host, port) => {
            let addrs: Vec<SocketAddr> = tokio::time::timeout(timeout, tokio::net::lookup_host((host.as_str(), *port)))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??
                .collect();
            if addrs.is_empty() {
                Err(io::Error::new(io::ErrorKind::NotFound, "host has no addresses"))
            } else {
                Ok(addrs)
            }
        }
    }
}

/// An established outbound connection and the link it uses.
#[derive(Debug)]
pub struct Dialed {
    pub stream: TcpStream,
    pub link: Arc<Link>,
    /// Keeps the link's active-connection count up while the connection lives.
    pub guard: ActiveGuard,
}

impl LinkTable {
    /// Connect to `target` over the best link, falling back to other links on failure.
    /// `timeout` applies to each step; the whole call is capped at `2 * timeout`.
    pub async fn dial(&self, target: &Target, timeout: Duration) -> io::Result<Dialed> {
        tokio::time::timeout(timeout.saturating_mul(2), self.dial_inner(target, timeout))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connection attempt timed out"))?
    }

    async fn dial_inner(&self, target: &Target, timeout: Duration) -> io::Result<Dialed> {
        let mut addrs = resolve(target, timeout).await?;
        let via_dns = matches!(target, Target::Domain(..));
        let policy = self.dest_policy();
        let before = addrs.len();
        addrs.retain(|a| policy.check(a.ip(), via_dns).is_ok());
        if addrs.is_empty() {
            tracing::debug!(%target, "destination blocked by policy");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination not allowed (loopback, link-local, or a domain resolving to a private address)",
            ));
        }
        if addrs.len() < before {
            tracing::debug!(%target, dropped = before - addrs.len(), "ignored blocked addresses");
        }
        let want_v4 = addrs.iter().any(SocketAddr::is_ipv4);
        let want_v6 = addrs.iter().any(SocketAddr::is_ipv6);

        let mut tried = Vec::new();
        let mut last_err = None;
        for _ in 0..MAX_LINK_ATTEMPTS {
            let Some(link) = self.pick(want_v4, want_v6, &tried) else { break };
            tried.push(link.id);
            // Count the connection as active *before* connecting so concurrent picks spread out.
            let guard = link.begin();

            let candidates = addrs
                .iter()
                .filter_map(|a| link.local_addr_for(a.ip()).map(|l| (l, *a)))
                .take(MAX_ADDRS_PER_LINK);
            for (local, remote) in candidates {
                match connect_from(local, remote, timeout).await {
                    Ok(stream) => {
                        link.record_connect();
                        tracing::debug!(%target, link = %link.name, "connected");
                        return Ok(Dialed { stream, link, guard });
                    }
                    Err(e) => {
                        tracing::debug!(%target, link = %link.name, error = %e, "connect failed");
                        // The target itself refused: another link won't help.
                        if e.kind() == io::ErrorKind::ConnectionRefused {
                            return Err(e);
                        }
                        last_err = Some(e);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no usable link is up")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::iface::LinkKind;
    use crate::link::LinkAddrs;
    use crate::policy::DestPolicy;
    use std::net::Ipv4Addr;

    #[test]
    fn target_parsing() {
        assert_eq!(
            Target::from_host("Example.COM", 443),
            Some(Target::Domain("example.com".into(), 443))
        );
        assert_eq!(
            Target::from_host("[::1]", 80),
            Some(Target::Addr("[::1]:80".parse().expect("addr")))
        );
        assert_eq!(
            Target::from_host("1.2.3.4", 80),
            Some(Target::Addr("1.2.3.4:80".parse().expect("addr")))
        );
        assert_eq!(Target::from_host("example.com", 0), None);
        assert_eq!(Target::from_host("", 80), None);
        assert_eq!(Target::from_host("bad host", 80), None);
        assert_eq!(Target::from_host("a..b", 80), None);
        assert_eq!(Target::from_host("evil.com/x", 80), None);
        assert_eq!(Target::from_host(&"a".repeat(254), 80), None);
    }

    #[tokio::test]
    async fn dial_through_loopback_link() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let t = LinkTable::new(Config::default())
            .with_dest_policy(DestPolicy { allow_loopback: true, ..DestPolicy::default() });
        let link = t.add_static(
            "lo",
            LinkKind::Ethernet,
            LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None },
            1,
        );
        let d = t
            .dial(&Target::Addr(SocketAddr::from(([127, 0, 0, 1], port))), Duration::from_secs(2))
            .await
            .expect("dial");
        assert_eq!(d.link.id, link.id);
        assert_eq!(link.active(), 1);
        assert_eq!(link.snapshot().total, 1);
        drop(d);
        assert_eq!(link.active(), 0);
    }

    #[tokio::test]
    async fn dial_without_links_fails() {
        let t = LinkTable::new(Config::default());
        let err = t
            .dial(&Target::Addr("1.1.1.1:443".parse().expect("addr")), Duration::from_secs(1))
            .await
            .expect_err("must fail");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }

    #[tokio::test]
    async fn default_policy_blocks_loopback_and_dns_to_private() {
        let t = LinkTable::new(Config::default());
        t.add_static("lo", LinkKind::Ethernet, LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None }, 1);
        for target in [
            Target::Addr("127.0.0.1:80".parse().expect("addr")),
            Target::Addr("169.254.169.254:80".parse().expect("addr")),
            Target::Domain("localhost".into(), 80),
        ] {
            let err = t.dial(&target, Duration::from_secs(2)).await.expect_err("must be blocked");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{target}");
        }
    }
}
