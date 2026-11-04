//! Handling connections captured by the virtual adapter.
//!
//! - TCP: dial the real destination with [`LinkTable::dial`] (scheduler, destination policy,
//!   retries on other links) and relay with the same relay the proxy uses.
//! - UDP: per flow, a UDP socket bound to the chosen link's address and connected to the
//!   destination; datagrams are relayed both ways until the flow is idle.
//! - Anything else (ICMP, ...) is dropped.

use linkfuse_core::{Link, LinkTable, Target};
use linkfuse_proxy::relay;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

/// Largest UDP payload we relay (IPv4 maximum).
const MAX_DATAGRAM: usize = 65_507;

#[derive(Debug)]
pub struct FlowCtx {
    pub table: Arc<LinkTable>,
    pub limits: Arc<Semaphore>,
    pub connect_timeout: Duration,
    pub idle: Duration,
    pub udp_idle: Duration,
    /// The virtual adapter's own subnet; never dialed out.
    pub own_net: (Ipv4Addr, u8),
}

impl FlowCtx {
    pub fn is_own(&self, ip: IpAddr) -> bool {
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

/// Relay one captured TCP connection.
pub async fn tcp_flow<S: AsyncRead + AsyncWrite + Unpin>(app: S, dst: SocketAddr, ctx: &FlowCtx) {
    match ctx.table.dial(&Target::Addr(dst), ctx.connect_timeout).await {
        Ok(dialed) => relay::run(app, dialed, ctx.idle).await,
        Err(e) => tracing::debug!(%dst, error = %e, "system-mode TCP connect failed"),
    }
}

/// Relay one captured UDP flow. `app` reads/writes whole datagrams.
pub async fn udp_flow<S: AsyncRead + AsyncWrite + Unpin>(mut app: S, dst: SocketAddr, ctx: &FlowCtx) -> io::Result<()> {
    if ctx.table.dest_policy().check(dst.ip(), false).is_err() {
        tracing::debug!(%dst, "system-mode UDP destination blocked by policy");
        return Ok(());
    }
    let link = ctx
        .table
        .pick(dst.is_ipv4(), dst.is_ipv6(), &[])
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no usable link is up"))?;
    let local = link
        .local_addr_for(dst.ip())
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "link has no address of this family"))?;
    let sock = UdpSocket::bind(SocketAddr::new(local, 0)).await?;
    sock.connect(dst).await?;
    let _guard = link.begin();
    link.record_connect();
    relay_datagrams(&mut app, &sock, &link, ctx.udp_idle).await
}

async fn relay_datagrams<S: AsyncRead + AsyncWrite + Unpin>(
    app: &mut S,
    sock: &UdpSocket,
    link: &Link,
    idle: Duration,
) -> io::Result<()> {
    let mut from_app = vec![0u8; MAX_DATAGRAM];
    let mut from_net = vec![0u8; MAX_DATAGRAM];
    loop {
        tokio::select! {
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
                sock.send(&from_app[..n]).await?;
                link.add_up(n as u64);
            }
            r = sock.recv(&mut from_net) => {
                let n = r?;
                // One write = one datagram. Never `write_all`: a short write would otherwise
                // be "completed" as a second, bogus datagram.
                let written = app.write(&from_net[..n]).await?;
                if written < n {
                    tracing::debug!(n, written, "UDP datagram larger than the virtual adapter's MTU was cut");
                }
                link.add_down(n as u64);
            }
            () = tokio::time::sleep(idle) => return Ok(()),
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

    fn ctx(policy: DestPolicy) -> FlowCtx {
        let table = Arc::new(LinkTable::new(Config::default()).with_dest_policy(policy));
        table.add_static("lo", LinkKind::Ethernet, LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None }, 1);
        FlowCtx {
            table,
            limits: Arc::new(Semaphore::new(16)),
            connect_timeout: Duration::from_secs(2),
            idle: Duration::from_secs(5),
            udp_idle: Duration::from_millis(500),
            own_net: (Ipv4Addr::new(198, 18, 0, 1), 30),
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

    #[tokio::test]
    async fn udp_to_blocked_destination_is_dropped() {
        let echo = udp_echo().await;
        let c = ctx(DestPolicy::default()); // loopback not allowed
        let (_app, stack_side) = tokio::io::duplex(4096);
        udp_flow(stack_side, echo, &c).await.expect("returns quietly");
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
        tokio::spawn(async move { tcp_flow(stack_side, dst, &c).await });
        app.write_all(b"hello").await.expect("write");
        let mut buf = [0u8; 5];
        app.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"hello");
        assert_eq!(table.snapshot()[0].total, 1);
    }

    #[test]
    fn own_subnet_detection() {
        let c = ctx(DestPolicy::default());
        assert!(c.is_own("198.18.0.2".parse().expect("ip")));
        assert!(!c.is_own("8.8.8.8".parse().expect("ip")));
        assert!(!c.is_own("::1".parse().expect("ip")));
    }
}
