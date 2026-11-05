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
use tokio::task::JoinSet;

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
        self.dial_with(target, timeout, connect_from).await
    }

    /// `dial` with the connect function supplied (tests use a fake one to simulate dead links).
    ///
    /// Links are raced: the best link is tried first; if it hasn't connected within
    /// [`RACE_DELAY`], the next link is tried in parallel, and the first connection wins (the
    /// others are cancelled). A failed attempt starts the next link at once. Errors that point at
    /// the link itself (timeouts, vanished address, network unreachable) are reported so the
    /// health monitor checks that link immediately.
    async fn dial_with<C, F>(&self, target: &Target, timeout: Duration, connector: C) -> io::Result<Dialed>
    where
        C: Fn(IpAddr, SocketAddr, Duration) -> F + Clone + Send + Sync + 'static,
        F: std::future::Future<Output = io::Result<TcpStream>> + Send + 'static,
    {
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

        let mut tried: Vec<usize> = Vec::new();
        let mut set: JoinSet<Attempt> = JoinSet::new();
        // Start an attempt on the next best link not tried yet; false if there is none.
        let launch = |tried: &mut Vec<usize>, set: &mut JoinSet<Attempt>| -> bool {
            if tried.len() >= MAX_LINK_ATTEMPTS {
                return false;
            }
            let Some(link) = self.pick(want_v4, want_v6, tried) else { return false };
            tried.push(link.id);
            // Count the connection as active *before* connecting so concurrent picks spread out.
            let guard = link.begin();
            let candidates: Vec<(IpAddr, SocketAddr)> = addrs
                .iter()
                .filter_map(|a| link.local_addr_for(a.ip()).map(|l| (l, *a)))
                .take(MAX_ADDRS_PER_LINK)
                .collect();
            let connector = connector.clone();
            set.spawn(async move {
                let mut err = io::Error::new(io::ErrorKind::Unsupported, "link has no address of the destination's family");
                for (local, remote) in candidates {
                    match connector(local, remote, timeout).await {
                        Ok(stream) => return (link, guard, Ok(stream)),
                        Err(e) => {
                            let refused = e.kind() == io::ErrorKind::ConnectionRefused;
                            err = e;
                            if refused {
                                break;
                            }
                        }
                    }
                }
                (link, guard, Err(err))
            });
            true
        };

        if !launch(&mut tried, &mut set) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "no usable link is up"));
        }
        let mut can_launch = true;
        let mut last_err = None;
        loop {
            tokio::select! {
                res = set.join_next() => match res {
                    Some(Ok((link, guard, Ok(stream)))) => {
                        link.record_connect();
                        tracing::debug!(%target, link = %link.name, "connected");
                        return Ok(Dialed { stream, link, guard }); // dropping `set` cancels the rest
                    }
                    Some(Ok((link, _guard, Err(e)))) => {
                        tracing::debug!(%target, link = %link.name, error = %e, "connect failed");
                        // The target itself refused: another link won't help.
                        if e.kind() == io::ErrorKind::ConnectionRefused {
                            return Err(e);
                        }
                        if is_link_error(&e) {
                            self.report_problem(&link);
                            if is_address_gone(&e) {
                                self.request_refresh(); // the adapter's address is gone (unplugged?)
                            }
                        }
                        last_err = Some(e);
                        if can_launch && !launch(&mut tried, &mut set) {
                            can_launch = false;
                        }
                        if set.is_empty() {
                            break;
                        }
                    }
                    Some(Err(_)) => {}
                    None => break,
                },
                () = tokio::time::sleep(RACE_DELAY), if can_launch => {
                    if !launch(&mut tried, &mut set) {
                        can_launch = false;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no usable link is up")))
    }
}

/// Start the next link in parallel if the current attempt hasn't connected after this long.
pub const RACE_DELAY: Duration = Duration::from_millis(1500);

type Attempt = (Arc<Link>, ActiveGuard, io::Result<TcpStream>);

/// Whether a connect error points at the link rather than the destination.
fn is_link_error(e: &io::Error) -> bool {
    is_address_gone(e)
        || matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::NetworkUnreachable | io::ErrorKind::NetworkDown)
}

/// Whether an error means the socket's local address no longer exists (adapter unplugged).
/// Windows reports this as WSAEADDRNOTAVAIL (10049) on bind/connect, and, as seen in live
/// testing, WSAEINVAL (10022) on sending from a socket whose adapter was just removed.
pub fn is_address_gone(e: &io::Error) -> bool {
    const WSAEINVAL: i32 = 10022;
    e.kind() == io::ErrorKind::AddrNotAvailable || (cfg!(windows) && e.raw_os_error() == Some(WSAEINVAL))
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

    /// Two loopback "links" with different source addresses, so a fake connector can treat
    /// one as dead. Link `slow` has the higher weight, so it is tried first.
    fn race_table() -> (LinkTable, Arc<Link>, Arc<Link>) {
        let t = LinkTable::new(Config::default())
            .with_dest_policy(DestPolicy { allow_loopback: true, ..DestPolicy::default() });
        let slow = t.add_static("slow", LinkKind::Usb, LinkAddrs { v4: Some(Ipv4Addr::new(127, 0, 0, 2)), v6: None }, 10);
        let fast = t.add_static("fast", LinkKind::Ethernet, LinkAddrs { v4: Some(Ipv4Addr::new(127, 0, 0, 3)), v6: None }, 1);
        (t, slow, fast)
    }

    const DEAD_SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

    #[test]
    fn address_gone_errors() {
        assert!(is_address_gone(&io::Error::from(io::ErrorKind::AddrNotAvailable)));
        #[cfg(windows)]
        assert!(is_address_gone(&io::Error::from_raw_os_error(10022)), "WSAEINVAL after unplug");
        assert!(!is_address_gone(&io::Error::from(io::ErrorKind::ConnectionRefused)));
        assert!(is_link_error(&io::Error::from(io::ErrorKind::TimedOut)));
        assert!(!is_link_error(&io::Error::from(io::ErrorKind::ConnectionRefused)));
    }

    #[tokio::test]
    async fn a_silently_dead_link_is_raced_after_the_delay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let target = Target::Addr(listener.local_addr().expect("addr"));
        let (t, slow, fast) = race_table();
        // "slow" never answers (a dead link); "fast" connects for real.
        let connector = |local: IpAddr, remote: SocketAddr, _timeout: Duration| async move {
            if local == DEAD_SOURCE {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Err(io::Error::new(io::ErrorKind::TimedOut, "never answers"))
            } else {
                TcpStream::connect(remote).await
            }
        };
        let start = std::time::Instant::now();
        let d = t.dial_with(&target, Duration::from_secs(10), connector).await.expect("dial");
        let took = start.elapsed();
        assert_eq!(d.link.id, fast.id, "the second link won");
        assert!(took >= RACE_DELAY && took < RACE_DELAY + Duration::from_secs(1), "took {took:?}");
        drop(d);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(slow.active(), 0, "the cancelled attempt released its count");
    }

    #[tokio::test]
    async fn a_failing_link_moves_on_at_once_and_is_reported() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let target = Target::Addr(listener.local_addr().expect("addr"));
        let (t, slow, fast) = race_table();
        // "slow" fails immediately, the way a socket on a vanished adapter address does.
        let connector = |local: IpAddr, remote: SocketAddr, _timeout: Duration| async move {
            if local == DEAD_SOURCE {
                Err(io::Error::from(io::ErrorKind::AddrNotAvailable))
            } else {
                TcpStream::connect(remote).await
            }
        };
        let start = std::time::Instant::now();
        let d = t.dial_with(&target, Duration::from_secs(10), connector).await.expect("dial");
        assert_eq!(d.link.id, fast.id);
        assert!(start.elapsed() < Duration::from_millis(500), "no waiting for the race delay");
        assert!(slow.take_suspect(), "the broken link was reported");
        assert!(t.take_refresh_wanted(), "and an adapter rescan requested");
    }
}
