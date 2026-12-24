//! Handling connections captured by the virtual adapter.
//!
//! - TCP: dial the real destination with [`LinkTable::dial`] (scheduler, destination policy,
//!   retries on other links) and relay with the same relay the proxy uses. In whole-system mode
//!   the dial is done before the stack answers the program's SYN (see `predial`), and the flow
//!   takes that connection.
//! - UDP: per flow, a UDP socket bound to the chosen link's address and connected to the
//!   destination; datagrams are relayed both ways until the flow is idle. With game mode on,
//!   game (non-bulk) UDP flows use the lowest, most stable latency link.
//! - Anything else (ICMP, ...) is dropped.

use crate::pipe::Broken;
use crate::predial::PreDial;
use linkfuse_core::config::{DataSaver, Ipv6Mode};
use linkfuse_core::link::{FlowKind, UdpGuard};
use linkfuse_core::{Dialed, Link, LinkTable, Target};
use linkfuse_proxy::relay;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Largest UDP payload we relay (IPv4 maximum).
const MAX_DATAGRAM: usize = 65_507;

/// What the stack's flows share.
#[derive(Debug)]
pub(crate) struct FlowCtx {
    pub(crate) table: Arc<LinkTable>,
    pub(crate) limits: Arc<Semaphore>,
    pub(crate) connect_timeout: Duration,
    pub(crate) idle: relay::IdleRule,
    pub(crate) udp_idle: Duration,
    /// The virtual adapter's own subnet; never dialed out.
    pub(crate) own_net: (Ipv4Addr, u8),
    /// "backup" mode: after a UDP flow moved back to a link without a cap, how long before it may
    /// move back again. [`MOVE_BACK_HOLD`] outside tests.
    pub(crate) move_back_hold: Duration,
    /// Where TCP flows find the connection dialed before their SYN was answered. `None`: each
    /// flow dials itself.
    pub(crate) predial: Option<Arc<PreDial>>,
    /// Connections that must end with a reset for the program; shared with the stack's pipe.
    pub(crate) broken: Arc<Broken>,
}

/// See [`FlowCtx::move_back_hold`].
pub(crate) const MOVE_BACK_HOLD: Duration = Duration::from_secs(30);

impl FlowCtx {
    pub(crate) fn is_own(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => in_net(v4, self.own_net.0, self.own_net.1),
            IpAddr::V6(_) => false,
        }
    }
}

/// Whether `ip` is inside `net/prefix`.
pub fn in_net(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

/// The connection slot (one of `max_connections`, [`FlowCtx::limits`]) for a captured TCP
/// connection from the program's `src` to `dst`, and the connection dialed before its SYN was
/// answered, if there is one ([`PreDial::take`]). That one brings the slot its dial took, so a
/// flow never holds two. Without one, a free slot is taken. `None`: no slot is free.
pub(crate) fn claim_tcp(
    ctx: &FlowCtx,
    src: SocketAddr,
    dst: SocketAddr,
) -> Option<(OwnedSemaphorePermit, Option<Dialed>)> {
    if let Some(claimed) = ctx.predial.as_ref().and_then(|p| p.take(src, dst)) {
        return Some((claimed.permit, Some(claimed.stream)));
    }
    let permit = Arc::clone(&ctx.limits).try_acquire_owned().ok()?;
    Some((permit, None))
}

/// The program's side of a connection, and whether it got the site's normal end.
struct App<S> {
    inner: S,
    closed: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for App<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for App<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    /// The stack is done with this only when the program confirmed all data and the end.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.closed |= matches!(res, Poll::Ready(Ok(())));
        res
    }
}

/// Relay one captured TCP connection from the program's `src` to `dst`, over `dialed` (dialed
/// before its SYN was answered, see [`claim_tcp`]). Without one, it dials itself first. If it
/// doesn't end normally, the program sees that too: a download that broke off isn't whole.
pub(crate) async fn tcp_flow<S: AsyncRead + AsyncWrite + Unpin>(
    app: S,
    src: SocketAddr,
    dst: SocketAddr,
    dialed: Option<Dialed>,
    ctx: &FlowCtx,
) {
    let mut app = App { inner: app, closed: false };
    let flow = ctx.broken.flow(src, dst);
    let dialed = match dialed {
        Some(dialed) => Some(dialed),
        None => match ctx.table.dial(&Target::Addr(dst), ctx.connect_timeout).await {
            Ok(dialed) => Some(dialed),
            Err(e) => {
                tracing::debug!(%dst, error = %e, "system-mode TCP connect failed");
                None
            }
        },
    };
    let whole = match dialed {
        Some(dialed) => relay::run(&mut app, dialed, &ctx.idle).await,
        None => false,
    };
    if !whole {
        // Before `app` is dropped: that closes the program's side.
        flow.broke_off(app.closed);
    }
}

/// How often a UDP flow checks for idleness and for its link going down.
const UDP_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Choose a link for a UDP flow: game (latency-sensitive) flows get the lowest, most stable
/// latency link; others are spread like TCP, but balanced by UDP flow count.
pub(crate) fn pick_for_udp(ctx: &FlowCtx, dst: SocketAddr, exclude: &[usize]) -> Option<Arc<Link>> {
    let game = ctx.table.config().game.is_latency_sensitive_udp(dst.port());
    if game {
        ctx.table.pick_low_latency(dst.is_ipv4(), dst.is_ipv6(), exclude)
    } else {
        ctx.table.pick_kind(FlowKind::Udp, dst.is_ipv4(), dst.is_ipv6(), exclude)
    }
}

/// The outbound side of a UDP flow: a socket bound to one link, connected to the destination.
///
/// UDP flows are counted separately from TCP connections (`udp_active`): a DNS lookup or game
/// flow that lingers until its idle timeout isn't bulk load, so it must not push downloads off
/// a link, but new UDP flows should still spread out among themselves.
struct Outbound {
    link: Arc<Link>,
    sock: UdpSocket,
    _flow: UdpGuard,
}

async fn open_outbound(link: Arc<Link>, dst: SocketAddr) -> io::Result<Outbound> {
    let local = link
        .local_addr_for(dst.ip())
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "link has no address of this family"))?;
    let sock = UdpSocket::bind(SocketAddr::new(local, 0)).await?;
    sock.connect(dst).await?;
    link.record_connect();
    let flow = link.begin_udp();
    Ok(Outbound { link, sock, _flow: flow })
}

/// Why a UDP flow should leave its link.
enum MoveReason {
    /// The health monitor marked the link down.
    LinkDown,
    /// Sending or receiving failed in a way that points at the link (e.g. its address vanished).
    SocketError(io::Error),
    /// "backup" mode: the flow is on a link with a cap, and a healthy link without one is back.
    BackHome,
}

/// Whether a flow on `link` should go back to a healthy link without a cap ("backup" mode only).
/// `since_back`: how long ago this flow last moved back (`None`: never), so a line that keeps
/// coming and going doesn't drag the flow back and forth.
fn wants_back_home(ctx: &FlowCtx, link: &Link, dst: SocketAddr, since_back: Option<Duration>) -> bool {
    let table = &ctx.table;
    table.config().links.data_saver == DataSaver::Backup
        && link.data_cap().is_some()
        && since_back.is_none_or(|d| d >= ctx.move_back_hold)
        && table.links().iter().any(|l| l.is_healthy() && l.data_cap().is_none() && l.local_addr_for(dst.ip()).is_some())
}

/// Relay one captured UDP flow. `app` reads/writes whole datagrams.
///
/// The flow stays on its link for its whole life (moving it changes the source address the
/// server sees, which can drop a game session), **except** when that link goes down or its
/// socket breaks: then it moves to the next-best link at once, because a dead link would end
/// the session anyway. In "backup" mode a flow on a link with a cap also moves back once a
/// link without one is healthy again; after moving back, not again for `move_back_hold`.
pub(crate) async fn udp_flow<S: AsyncRead + AsyncWrite + Unpin>(
    mut app: S,
    dst: SocketAddr,
    ctx: &FlowCtx,
) -> io::Result<()> {
    if ctx.table.dest_policy().check(dst.ip(), false).is_err() {
        tracing::debug!(%dst, "system-mode UDP destination blocked by policy");
        return Ok(());
    }
    // Route mode with no link able to carry IPv6: drop the new flow quietly, so apps retry over
    // IPv4. (New IPv6 TCP connections get a reset in the adapter reader instead.)
    if dst.is_ipv6() && ctx.table.config().system.ipv6 == Ipv6Mode::Route && !ctx.table.has_usable_v6() {
        tracing::debug!(%dst, "system-mode IPv6 UDP flow dropped: no link has usable IPv6");
        return Ok(());
    }
    let link = pick_for_udp(ctx, dst, &[])
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no usable link is up"))?;
    let mut out = open_outbound(link, dst).await?;

    let mut from_app = vec![0u8; MAX_DATAGRAM];
    let mut from_net = vec![0u8; MAX_DATAGRAM];
    let mut last_activity = Instant::now();
    let mut moved_back: Option<Instant> = None;
    let mut check = tokio::time::interval(UDP_CHECK_INTERVAL);
    check.tick().await; // the first tick fires immediately

    loop {
        let reason = tokio::select! {
            r = app.read(&mut from_app) => {
                let n = match r {
                    Ok(n) => n,
                    // The stack ends idle UDP flows with TimedOut: a normal end, not an error.
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => return Ok(()),
                    Err(e) => return Err(e),
                };
                if n == 0 {
                    return Ok(()); // flow closed by the stack
                }
                last_activity = Instant::now();
                match out.sock.send(&from_app[..n]).await {
                    Ok(_) => {
                        out.link.add_up(n as u64);
                        None
                    }
                    Err(e) => Some(MoveReason::SocketError(e)),
                }
            }
            r = out.sock.recv(&mut from_net) => match r {
                Ok(n) => {
                    // One write = one datagram. Never `write_all`: a short write would otherwise
                    // be "completed" as a second, bogus datagram.
                    let written = app.write(&from_net[..n]).await?;
                    if written < n {
                        tracing::debug!(n, written, "UDP datagram larger than the virtual adapter's MTU was cut");
                    }
                    out.link.add_down(n as u64);
                    last_activity = Instant::now();
                    None
                }
                // Windows reports an ICMP "port unreachable" from the destination as a reset on
                // the next receive. That's about the destination, not the link: keep going.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => None,
                Err(e) => Some(MoveReason::SocketError(e)),
            },
            _ = check.tick() => {
                if last_activity.elapsed() >= ctx.udp_idle {
                    return Ok(());
                }
                if !out.link.is_up() {
                    Some(MoveReason::LinkDown)
                } else {
                    wants_back_home(ctx, &out.link, dst, moved_back.map(|t| t.elapsed())).then_some(MoveReason::BackHome)
                }
            }
        };
        let Some(reason) = reason else { continue };

        if let MoveReason::SocketError(e) = &reason {
            ctx.table.report_problem(&out.link);
            if linkfuse_core::dial::is_address_gone(e) {
                ctx.table.request_refresh(); // the adapter's address is gone (unplugged?)
            }
        }
        let back = matches!(reason, MoveReason::BackHome);
        let moved = match pick_for_udp(ctx, dst, &[out.link.id]) {
            // Going back only makes sense to a link without a cap.
            Some(next) if back && next.data_cap().is_some() => false,
            Some(next) => match open_outbound(Arc::clone(&next), dst).await {
                Ok(new_out) => {
                    let why = match &reason {
                        MoveReason::LinkDown => "link down".to_string(),
                        MoveReason::SocketError(e) => format!("socket error: {e}"),
                        MoveReason::BackHome => "home line healthy again".to_string(),
                    };
                    let msg = if back { "moved UDP flow back" } else { "moved UDP flow" };
                    // The remote address only at debug level, like every other address.
                    tracing::info!(from = %out.link.name, to = %next.name, %why, "{msg}");
                    tracing::debug!(%dst, "the moved UDP flow's remote address");
                    out = new_out; // drops (closes) the old socket
                    if back {
                        moved_back = Some(Instant::now());
                    }
                    true
                }
                Err(e) => {
                    tracing::debug!(%dst, error = %e, "UDP failover failed");
                    false
                }
            },
            None => false,
        };
        // Nowhere to go: a down link is retried at the next check; a broken socket can't be.
        if !moved && let MoveReason::SocketError(e) = reason {
            return Err(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::link::LinkAddrs;
    use linkfuse_core::{Config, DestPolicy, LinkKind};

    #[test]
    fn subnet_math() {
        let net = Ipv4Addr::new(198, 18, 0, 1);
        assert!(in_net(Ipv4Addr::new(198, 18, 0, 2), net, 30));
        assert!(in_net(Ipv4Addr::new(198, 18, 0, 3), net, 30));
        assert!(!in_net(Ipv4Addr::new(198, 18, 0, 4), net, 30));
        assert!(in_net(Ipv4Addr::new(198, 19, 255, 255), net, 15));
        assert!(!in_net(Ipv4Addr::new(198, 20, 0, 0), net, 15));
        assert!(in_net(Ipv4Addr::new(1, 2, 3, 4), net, 0));
        assert!(in_net(net, net, 32));
    }

    /// The program's address in these tests.
    const PROGRAM: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 50_000);

    fn ctx(policy: DestPolicy) -> FlowCtx {
        let table = Arc::new(LinkTable::new(Config::default()).with_dest_policy(policy));
        table.add_static("lo", LinkKind::Ethernet, LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None }, 1);
        FlowCtx {
            table,
            limits: Arc::new(Semaphore::new(16)),
            connect_timeout: Duration::from_secs(2),
            idle: relay::IdleRule::new(Duration::from_secs(5), Arc::new(Semaphore::new(16)), 16),
            udp_idle: Duration::from_millis(500),
            own_net: (Ipv4Addr::new(198, 18, 0, 1), 30),
            move_back_hold: MOVE_BACK_HOLD,
            predial: None,
            broken: Broken::unconnected(),
        }
    }

    /// A UDP echo server on loopback; returns its address.
    async fn udp_echo() -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = s.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                let _ = s.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn udp_round_trip_and_counters() {
        let echo = udp_echo().await;
        let c = Arc::new(ctx(DestPolicy { allow_loopback: true, ..DestPolicy::default() }));
        let (mut app, stack_side) = tokio::io::duplex(4096);
        let flow = tokio::spawn({
            let c = Arc::clone(&c);
            async move { udp_flow(stack_side, echo, &c).await }
        });
        app.write_all(b"ping-1").await.expect("write");
        let mut buf = [0u8; 64];
        let n = app.read(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"ping-1");
        // Flow ends by itself after the idle timeout.
        flow.await.expect("join").expect("flow ok");
        let s = &c.table.snapshot()[0];
        assert_eq!((s.bytes_up, s.bytes_down, s.total, s.active), (6, 6, 1, 0));
    }

    /// A stream whose reads fail with TimedOut, like ipstack's UDP stream when a flow goes idle.
    struct IdleTimedOut;
    impl AsyncRead for IdleTimedOut {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
        }
    }
    impl AsyncWrite for IdleTimedOut {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn idle_udp_flow_ends_without_error() {
        let echo = udp_echo().await;
        let c = ctx(DestPolicy { allow_loopback: true, ..DestPolicy::default() });
        udp_flow(IdleTimedOut, echo, &c).await.expect("idle end is not an error");
    }

    /// Two links that both reach loopback, for choice and failover tests.
    fn two_link_ctx(udp_idle: Duration) -> (FlowCtx, Arc<Link>, Arc<Link>) {
        let table = Arc::new(
            LinkTable::new(Config::default()).with_dest_policy(DestPolicy { allow_loopback: true, ..DestPolicy::default() }),
        );
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let a = table.add_static("a", LinkKind::Ethernet, v4, 1);
        let b = table.add_static("b", LinkKind::Wifi, v4, 1);
        let c = FlowCtx {
            table,
            limits: Arc::new(Semaphore::new(16)),
            connect_timeout: Duration::from_secs(2),
            idle: relay::IdleRule::new(Duration::from_secs(5), Arc::new(Semaphore::new(16)), 16),
            udp_idle,
            own_net: (Ipv4Addr::new(198, 18, 0, 1), 30),
            move_back_hold: MOVE_BACK_HOLD,
            predial: None,
            broken: Broken::unconnected(),
        };
        (c, a, b)
    }

    #[test]
    fn game_udp_uses_lowest_latency_link_and_bulk_udp_does_not() {
        let (c, a, b) = two_link_ctx(Duration::from_secs(1));
        for _ in 0..3 {
            a.record_probe(Some(Duration::from_millis(250)), 2); // laggy
            b.record_probe(Some(Duration::from_millis(15)), 2); // fast
        }
        let game: SocketAddr = "1.2.3.4:27015".parse().expect("addr");
        let quic: SocketAddr = "1.2.3.4:443".parse().expect("addr");
        assert_eq!(c.table.game_link(), None);
        assert!(pick_for_udp(&c, quic, &[]).is_some());
        assert_eq!(c.table.game_link(), None, "bulk UDP never sets the game link");
        for _ in 0..5 {
            assert_eq!(pick_for_udp(&c, game, &[]).map(|l| l.id), Some(b.id), "always the low-latency link");
        }
        assert_eq!(c.table.game_link(), Some(b.id));
    }

    #[tokio::test]
    async fn udp_flow_moves_to_another_link_when_its_link_goes_down() {
        let echo = udp_echo().await;
        let (c, a, b) = two_link_ctx(Duration::from_secs(10));
        a.record_probe(Some(Duration::from_millis(5)), 2); // a is the game link
        b.record_probe(Some(Duration::from_millis(50)), 2);
        let c = Arc::new(c);
        let (mut app, stack_side) = tokio::io::duplex(4096);
        let flow = tokio::spawn({
            let c = Arc::clone(&c);
            async move { udp_flow(stack_side, echo, &c).await }
        });

        let mut buf = [0u8; 64];
        app.write_all(b"one").await.expect("write");
        let n = app.read(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"one");
        assert_eq!((a.snapshot().total, b.snapshot().total), (1, 0), "started on a");

        // Link a dies; within one check interval the flow moves to b and keeps working.
        a.record_probe(None, 1);
        tokio::time::sleep(UDP_CHECK_INTERVAL + Duration::from_millis(500)).await;
        app.write_all(b"two").await.expect("write");
        let n = app.read(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"two");
        assert_eq!(b.snapshot().total, 1, "moved to b");
        assert_eq!(b.snapshot().bytes_down, 3, "reply came back over b");
        assert_eq!((a.active(), b.active()), (0, 0), "UDP flows don't count as active TCP load");
        assert_eq!((a.udp_active(), b.udp_active()), (0, 1), "counted as one UDP flow, on b");
        flow.abort();
    }

    #[tokio::test]
    async fn udp_to_blocked_destination_is_dropped() {
        let echo = udp_echo().await;
        let c = ctx(DestPolicy::default()); // loopback not allowed
        let (_app, stack_side) = tokio::io::duplex(4096);
        udp_flow(stack_side, echo, &c).await.expect("returns quietly");
        assert_eq!(c.table.snapshot()[0].total, 0, "nothing was opened");
    }

    #[tokio::test]
    async fn route_mode_drops_ipv6_udp_when_no_link_has_usable_ipv6() {
        let cfg = Config::from_toml("[system]\nipv6 = \"route\"").expect("valid");
        let table = Arc::new(LinkTable::new(cfg));
        table.add_static("lo", LinkKind::Ethernet, LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None }, 1);
        let c = FlowCtx { table, ..ctx(DestPolicy::default()) };
        let (_app, stack_side) = tokio::io::duplex(4096);
        let dst: SocketAddr = "[2606:4700:4700::1111]:443".parse().expect("addr");
        udp_flow(stack_side, dst, &c).await.expect("dropped quietly, not an error");
        assert_eq!(c.table.snapshot()[0].total, 0, "nothing was opened");
    }

    #[tokio::test]
    async fn tcp_flow_relays_through_a_link() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dst = l.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        let c = ctx(DestPolicy { allow_loopback: true, ..DestPolicy::default() });
        let (mut app, stack_side) = tokio::io::duplex(4096);
        let table = Arc::clone(&c.table);
        tokio::spawn(async move { tcp_flow(stack_side, PROGRAM, dst, None, &c).await });
        app.write_all(b"hello").await.expect("write");
        let mut buf = [0u8; 5];
        app.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"hello");
        assert_eq!(table.snapshot()[0].total, 1);
    }

    #[tokio::test]
    async fn tcp_flow_takes_the_connection_dialed_before_the_syn_was_answered() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dst = l.local_addr().expect("addr");
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        // One connection slot: the pre-dial takes it, and the flow must use that same one.
        let limits = Arc::new(Semaphore::new(1));
        let c = FlowCtx { limits: Arc::clone(&limits), ..ctx(DestPolicy { allow_loopback: true, ..DestPolicy::default() }) };
        let table = Arc::clone(&c.table);
        let (stack_tx, mut stack_rx) = tokio::sync::mpsc::channel(4);
        let (replies_tx, _replies_rx) = tokio::sync::mpsc::channel(4);
        let predial =
            PreDial::for_table(Arc::clone(&table), c.connect_timeout, c.own_net, Arc::clone(&limits), stack_tx, replies_tx);
        let mut syn = Vec::new();
        etherparse::PacketBuilder::ipv4([198, 18, 0, 1], [127, 0, 0, 1], 64)
            .tcp(50_000, dst.port(), 1, 64_240)
            .syn()
            .write(&mut syn, &[])
            .expect("build");
        assert!(predial.takes_syn(&syn, std::time::Instant::now()));
        // Dialed: the held SYN goes on to the stack.
        assert_eq!(stack_rx.recv().await, Some(syn));
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(limits.available_permits(), 0, "the dial holds the slot");

        let c = Arc::new(FlowCtx { predial: Some(Arc::new(predial)), ..c });
        let src: SocketAddr = "198.18.0.1:50000".parse().expect("addr");
        // Another connection finds no free slot...
        assert!(claim_tcp(&c, "198.18.0.1:50001".parse().expect("addr"), dst).is_none());
        // ...while the pre-dialed one brings its own.
        let (permit, dialed) = claim_tcp(&c, src, dst).expect("claimed");
        assert!(dialed.is_some());
        assert_eq!(limits.available_permits(), 0, "the same slot, not a second one");
        let (mut app, stack_side) = tokio::io::duplex(4096);
        let flow = tokio::spawn({
            let c = Arc::clone(&c);
            async move {
                let _permit = permit;
                tcp_flow(stack_side, src, dst, dialed, &c).await;
            }
        });
        app.write_all(b"hello").await.expect("write");
        let mut buf = [0u8; 5];
        app.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"hello");
        assert_eq!(table.snapshot()[0].total, 1, "one dial, not two");
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
        // The flow ends: its slot is free again.
        drop(app);
        flow.await.expect("join");
        assert_eq!(limits.available_permits(), 1);
    }

    #[test]
    fn own_subnet_detection() {
        let c = ctx(DestPolicy::default());
        assert!(c.is_own("198.18.0.2".parse().expect("ip")));
        assert!(!c.is_own("8.8.8.8".parse().expect("ip")));
        assert!(!c.is_own("::1".parse().expect("ip")));
    }

    /// Home `a` and a phone `b` with a cap, in data saver `mode`, with a short move-back hold.
    fn home_phone_ctx(mode: &str, hold: Duration) -> (Arc<FlowCtx>, Arc<Link>, Arc<Link>) {
        let cfg = Config::from_toml(&format!("[links]\ndata_saver = \"{mode}\"")).expect("valid");
        let table = Arc::new(LinkTable::new(cfg).with_dest_policy(DestPolicy { allow_loopback: true, ..DestPolicy::default() }));
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let a = table.add_static("home", LinkKind::Ethernet, v4, 1);
        let b = table.add_static("phone", LinkKind::Usb, v4, 1);
        b.set_data_cap(Some(1 << 30));
        let c = FlowCtx { table, move_back_hold: hold, ..ctx(DestPolicy::default()) };
        let c = FlowCtx { udp_idle: Duration::from_secs(60), ..c };
        (Arc::new(c), a, b)
    }

    async fn echo_once(app: &mut tokio::io::DuplexStream, msg: &[u8]) {
        let mut buf = [0u8; 64];
        app.write_all(msg).await.expect("write");
        let n = app.read(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], msg);
    }

    #[tokio::test]
    async fn udp_flow_moves_back_when_home_is_healthy_again() {
        let echo = udp_echo().await;
        let (c, home, phone) = home_phone_ctx("backup", Duration::from_secs(2));
        home.record_probe(None, 1); // home down: the flow starts on the phone
        let (mut app, stack_side) = tokio::io::duplex(4096);
        let flow = tokio::spawn({
            let c = Arc::clone(&c);
            async move { udp_flow(stack_side, echo, &c).await }
        });
        echo_once(&mut app, b"one").await;
        assert_eq!(phone.udp_active(), 1, "started on the phone");

        home.record_probe(Some(Duration::from_millis(10)), 1); // home is back
        tokio::time::sleep(Duration::from_secs(2) + UDP_CHECK_INTERVAL + Duration::from_millis(500)).await;
        echo_once(&mut app, b"two").await;
        assert_eq!((home.udp_active(), phone.udp_active()), (1, 0), "moved back home");
        assert_eq!(home.snapshot().bytes_down, 3, "reply came back over home");
        flow.abort();
    }

    #[tokio::test]
    async fn a_short_outage_does_not_wait_for_the_hold() {
        let echo = udp_echo().await;
        // The real 30 s hold: a flow that never moved back must not wait for it.
        let (c, home, phone) = home_phone_ctx("backup", Duration::from_secs(30));
        let (mut app, stack_side) = tokio::io::duplex(4096);
        let flow = tokio::spawn({
            let c = Arc::clone(&c);
            async move { udp_flow(stack_side, echo, &c).await }
        });
        echo_once(&mut app, b"one").await;
        home.record_probe(None, 1); // a short outage: the flow goes to the phone
        tokio::time::sleep(UDP_CHECK_INTERVAL + Duration::from_millis(300)).await;
        assert_eq!(phone.udp_active(), 1, "on the phone during the outage");
        home.record_probe(Some(Duration::from_millis(10)), 1); // back after a few seconds
        tokio::time::sleep(UDP_CHECK_INTERVAL + Duration::from_millis(500)).await;
        assert_eq!((home.udp_active(), phone.udp_active()), (1, 0), "back home at once");
        flow.abort();
    }

    #[tokio::test]
    async fn udp_flow_does_not_move_back_twice_within_the_hold() {
        let echo = udp_echo().await;
        let hold = Duration::from_secs(3);
        let (c, home, phone) = home_phone_ctx("backup", hold);
        home.record_probe(None, 1); // starts on the phone
        let (mut app, stack_side) = tokio::io::duplex(4096);
        let flow = tokio::spawn({
            let c = Arc::clone(&c);
            async move { udp_flow(stack_side, echo, &c).await }
        });
        echo_once(&mut app, b"one").await;
        home.record_probe(Some(Duration::from_millis(10)), 1);
        tokio::time::sleep(UDP_CHECK_INTERVAL + Duration::from_millis(500)).await;
        assert_eq!(home.udp_active(), 1, "moved back home");

        // Home drops again: the flow goes to the phone at once, but having just moved back it
        // waits out the hold before moving back a second time.
        home.record_probe(None, 1);
        tokio::time::sleep(UDP_CHECK_INTERVAL + Duration::from_millis(300)).await;
        assert_eq!(phone.udp_active(), 1, "moved to the phone");
        home.record_probe(Some(Duration::from_millis(10)), 1);
        tokio::time::sleep(UDP_CHECK_INTERVAL).await;
        assert_eq!(phone.udp_active(), 1, "still within the hold");
        tokio::time::sleep(hold).await;
        assert_eq!((home.udp_active(), phone.udp_active()), (1, 0), "back home after the hold");
        flow.abort();
    }

    #[tokio::test]
    async fn when_full_mode_never_moves_back() {
        let echo = udp_echo().await;
        let (c, home, phone) = home_phone_ctx("when_full", Duration::from_secs(1));
        home.record_probe(None, 1);
        let (mut app, stack_side) = tokio::io::duplex(4096);
        let flow = tokio::spawn({
            let c = Arc::clone(&c);
            async move { udp_flow(stack_side, echo, &c).await }
        });
        echo_once(&mut app, b"one").await;
        home.record_probe(Some(Duration::from_millis(10)), 1);
        tokio::time::sleep(Duration::from_secs(1) + UDP_CHECK_INTERVAL * 2).await;
        assert_eq!((home.udp_active(), phone.udp_active()), (0, 1), "stays on the phone");
        flow.abort();
    }

    /// The program's end of one TCP connection through the stack, driven packet by packet.
    struct Program {
        to_stack: tokio::sync::mpsc::Sender<Vec<u8>>,
        from_stack: tokio::sync::mpsc::Receiver<Vec<u8>>,
        dst: SocketAddr,
        seq: u32,
        /// The next byte expected from the site.
        want: u32,
        got: Vec<u8>,
        /// The site closed its side.
        closed: bool,
        /// The connection was reset.
        reset: bool,
    }

    impl Program {
        /// Connects to `dst` through a stack and [`tcp_flow`]. `idle` is the relay's limit,
        /// `stack_timeout` the stack's own.
        async fn connect(dst: SocketAddr, idle: Duration, stack_timeout: Duration) -> Self {
            let (to_stack, in_rx) = tokio::sync::mpsc::channel(64);
            let (out_tx, from_stack) = tokio::sync::mpsc::channel(64);
            let mut ip_cfg = ipstack::IpStackConfig::default();
            ip_cfg.mtu(1500).expect("mtu");
            let mut tcp_cfg = ipstack::TcpConfig::default();
            tcp_cfg.timeout = stack_timeout;
            ip_cfg.with_tcp_config(tcp_cfg);
            let (pipe, broken) = crate::pipe::PacketPipe::new(in_rx, out_tx, stack_timeout);
            let mut stack = ipstack::IpStack::new(ip_cfg, pipe);
            tokio::spawn(async move {
                let c = FlowCtx { broken, ..ctx(DestPolicy { allow_loopback: true, ..DestPolicy::default() }) };
                let c = FlowCtx { idle: relay::IdleRule::new(idle, Arc::clone(&c.limits), 16), ..c };
                while let Ok(ipstack::IpStackStream::Tcp(app)) = stack.accept().await {
                    tcp_flow(app, PROGRAM, dst, None, &c).await;
                }
            });
            let mut program = Self { to_stack, from_stack, dst, seq: 1_000, want: 0, got: Vec::new(), closed: false, reset: false };
            program.send(true, false, &[]).await;
            program.receive().await; // SYN-ACK
            program
        }

        /// A new connection from the same port.
        async fn reconnect(&mut self) {
            (self.seq, self.closed, self.reset) = (9_000_000, false, false);
            self.got.clear();
            self.send(true, false, &[]).await;
            self.receive().await; // SYN-ACK
            self.send(false, false, &[]).await;
        }

        async fn send(&mut self, syn: bool, fin: bool, data: &[u8]) {
            let std::net::IpAddr::V4(dst) = self.dst.ip() else { panic!("IPv4 only") };
            let step = etherparse::PacketBuilder::ipv4([198, 18, 0, 1], dst.octets(), 64)
                .tcp(50_000, self.dst.port(), self.seq, 64_240);
            let step = if syn { step.syn() } else { step.ack(self.want) };
            let step = if fin { step.fin() } else { step };
            let mut pkt = Vec::new();
            step.write(&mut pkt, data).expect("build");
            self.seq = self.seq.wrapping_add(data.len() as u32 + u32::from(syn) + u32::from(fin));
            self.to_stack.send(pkt).await.expect("to the stack");
        }

        /// Takes one packet of the site and acknowledges what it brought.
        async fn receive(&mut self) {
            let wait = Duration::from_secs(5);
            let pkt = tokio::time::timeout(wait, self.from_stack.recv()).await.expect("a packet").expect("open");
            let sliced = etherparse::SlicedPacket::from_ip(&pkt).expect("valid");
            let Some(etherparse::TransportSlice::Tcp(tcp)) = sliced.transport else { panic!("not TCP") };
            if tcp.rst() {
                // Windows takes a reset only with exactly the next sequence number.
                assert_eq!(tcp.sequence_number(), self.want);
                self.reset = true;
                return;
            }
            if tcp.syn() {
                self.want = tcp.sequence_number().wrapping_add(1);
            } else if tcp.sequence_number() == self.want {
                self.got.extend_from_slice(tcp.payload());
                self.want = self.want.wrapping_add(tcp.payload().len() as u32 + u32::from(tcp.fin()));
                self.closed |= tcp.fin();
            }
            if tcp.syn() || tcp.fin() || !tcp.payload().is_empty() {
                self.send(false, false, &[]).await;
            }
        }
    }

    // A program may close its sending side and then wait for the answer (`nc`, `ssh host cmd <
    // file`, some database and backup tools). The answer must still arrive whole.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_answer_still_arrives_after_the_program_closed_its_sending_side() {
        const ANSWER: usize = 50_000;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dst = l.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let mut request = Vec::new();
            s.read_to_end(&mut request).await.expect("the request and its end");
            assert_eq!(request, b"question");
            for chunk in vec![7u8; ANSWER].chunks(10_000) {
                tokio::time::sleep(Duration::from_millis(50)).await;
                s.write_all(chunk).await.expect("answer");
            }
        });
        let mut program = Program::connect(dst, Duration::from_secs(60), Duration::from_secs(60)).await;
        program.send(false, true, b"question").await;
        while !program.closed {
            program.receive().await;
            assert!(!program.reset);
        }
        assert_eq!(program.got.len(), ANSWER);
        assert!(program.got.iter().all(|b| *b == 7));
    }

    // A download that breaks off must not look finished, or the program keeps half a file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_the_site_resets_is_reset_for_the_program_too() {
        const PART: usize = 30_000;
        for half_closed in [false, true] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let dst = l.local_addr().expect("addr");
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.expect("accept");
                let mut request = [0u8; 8];
                s.read_exact(&mut request).await.expect("request");
                s.write_all(&[7u8; PART]).await.expect("a part of the answer");
                tokio::time::sleep(Duration::from_millis(300)).await;
                s.set_zero_linger().expect("reset on drop");
                drop(s);
                let (mut s, _) = l.accept().await.expect("the next one");
                s.write_all(b"again").await.expect("answer");
            });
            let mut program = Program::connect(dst, Duration::from_secs(60), Duration::from_secs(60)).await;
            program.send(false, half_closed, b"question").await;
            while !program.reset {
                program.receive().await;
                assert!(!program.closed, "a normal end after {} bytes", program.got.len());
            }
            assert_eq!(program.got.len(), PART);
            // The stack is done with it too: the same port works again at once.
            program.reconnect().await;
            while !program.closed {
                program.receive().await;
                assert!(!program.reset);
            }
            assert_eq!(program.got, b"again");
        }
    }

    // The site ended its side normally first, so the program has nothing to wait for. If the
    // connection then breaks off, what the program still sends must not seem to arrive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_that_breaks_after_the_sites_normal_end_is_reset_too() {
        for resets in [true, false] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let dst = l.local_addr().expect("addr");
            let idle = Duration::from_secs(if resets { 60 } else { 2 });
            let mut program = Program::connect(dst, idle, Duration::from_secs(60)).await;
            program.send(false, false, &[]).await; // the handshake's last packet
            let (mut site, _) = l.accept().await.expect("accept");
            site.shutdown().await.expect("shutdown");
            while !program.closed {
                program.receive().await;
            }
            assert!(!program.reset, "the program may still send");
            let mut kept = Some(site);
            if resets {
                let site = kept.take().expect("still there");
                site.set_zero_linger().expect("reset on drop");
                drop(site);
            }
            // Without a packet of the program: the relay's limit for a half-closed one.
            for _ in 0..50 {
                if resets {
                    program.send(false, false, b"lost").await;
                }
                program.receive().await;
                if program.reset {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(program.reset);
        }
    }

    // Only the relay's limit ends a silent connection: each look of the relay (here every 2 s)
    // starts the stack's own limit over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_connection_outlives_the_stacks_own_limit() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dst = l.local_addr().expect("addr");
        let mut program = Program::connect(dst, Duration::from_secs(8), Duration::from_secs(3)).await;
        let (mut site, _) = l.accept().await.expect("accept");
        program.send(false, false, &[]).await; // the handshake's last packet
        tokio::time::sleep(Duration::from_secs(5)).await;
        site.write_all(b"still there").await.expect("write");
        while program.got.len() < 11 {
            program.receive().await;
        }
        assert_eq!(program.got, b"still there");
    }
}
