//! Bidirectional copy between client and upstream, with per-link byte counters and an idle timeout.

use linkfuse_core::link::Activity;
use linkfuse_core::{Dialed, Link};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

/// A connection may always be silent for this long (unless the limit is lower).
const ALWAYS_ALLOWED: Duration = Duration::from_secs(300);

/// When a silent connection is closed: after `limit`. TCP keep-alive (see `linkfuse_core::dial`)
/// closes a dead one long before that. Two kinds go after [`ALWAYS_ALLOWED`], so they can't pile
/// up:
/// - one that is closed in one direction, since many programs and servers forget those;
/// - any, while less than a quarter of the connection slots is free.
#[derive(Debug, Clone)]
pub struct IdleRule {
    limit: Duration,
    always_allowed: Duration,
    slots: Arc<Semaphore>,
    max: usize,
}

impl IdleRule {
    /// `slots`: the free ones of `max` connection slots.
    pub fn new(limit: Duration, slots: Arc<Semaphore>, max: usize) -> Self {
        Self { limit, always_allowed: ALWAYS_ALLOWED.min(limit), slots, max }
    }

    fn closes(&self, silent: Duration, half_closed: bool) -> bool {
        let few_slots = || self.slots.available_permits() < (self.max / 4).max(1);
        silent >= self.limit || (silent >= self.always_allowed && (half_closed || few_slots()))
    }

    fn ticker(&self) -> tokio::time::Interval {
        tokio::time::interval((self.always_allowed / 4).clamp(Duration::from_secs(1), MAX_TICK))
    }
}

/// The longest time between two looks at a connection.
const MAX_TICK: Duration = Duration::from_secs(30);

/// Wraps the upstream stream: reads count as download, writes as upload.
struct Counted<S> {
    inner: S,
    link: Arc<Link>,
    activity: Arc<Activity>,
    /// One direction is closed: the program's (we shut the upstream down) or the site's.
    half_closed: Arc<AtomicBool>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = res {
            let n = (buf.filled().len() - before) as u64;
            if n > 0 {
                self.link.add_down(n);
                self.activity.touch();
            } else if buf.remaining() > 0 {
                self.half_closed.store(true, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.link.add_up(n as u64);
            self.activity.touch();
        }
        res
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.half_closed.store(true, Ordering::Relaxed);
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Copy buffer per direction. Larger than tokio's 8 KiB default to keep CPU use low at
/// high speeds.
const BUF: usize = 64 * 1024;

/// Relay both directions until both sides closed, one fails, or `idle` closes it. Returns whether
/// both sides closed normally.
/// `client` is the app side: a proxy client socket ([`run_proxied`]) or a captured system-mode
/// connection.
pub async fn run<C: AsyncRead + AsyncWrite + Unpin>(mut client: C, dialed: Dialed, idle: &IdleRule) -> bool {
    let Dialed { stream, link, guard } = dialed;
    let activity = guard.activity();
    activity.touch(); // the idle time starts now
    let half_closed = Arc::new(AtomicBool::new(false));
    let mut upstream = Counted {
        inner: stream,
        link: Arc::clone(&link),
        activity: Arc::clone(&activity),
        half_closed: Arc::clone(&half_closed),
    };

    let copy = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut upstream, BUF, BUF);
    tokio::pin!(copy);
    let mut check = idle.ticker();
    check.tick().await; // first tick fires immediately

    let whole = loop {
        tokio::select! {
            res = &mut copy => {
                if let Err(e) = &res {
                    tracing::debug!(link = %link.name, error = %e, "a connection broke off");
                }
                break res.is_ok();
            }
            _ = check.tick() => {
                if activity.idle_for().is_some_and(|silent| idle.closes(silent, half_closed.load(Ordering::Relaxed))) {
                    tracing::debug!(link = %link.name, "closing idle connection");
                    break false;
                }
            }
        }
    };
    drop(guard);
    whole
}

/// How long a program that is cut off can still read the last data it was sent. Windows throws away
/// what a program has not read when a reset arrives, and some sites reset right after a whole
/// answer.
const TIME_TO_READ: Duration = Duration::from_secs(1);

/// How often to look whether that program is gone.
const LOOK_AGAIN: Duration = Duration::from_millis(20);

/// A program's connection to the proxy. Until the site's normal end was passed on, closing it is a
/// reset: a normal end would make a download that broke off look complete. This also goes for a
/// relay that is stopped.
pub(crate) struct Program {
    sock: TcpStream,
    /// The site ended normally, and the program was told.
    ended: bool,
    /// When it was last sent something; `None` once it is gone.
    last_sent: Option<Instant>,
}

impl Program {
    /// The program was just sent the proxy's answer, if any.
    pub(crate) fn new(sock: TcpStream) -> Self {
        Self { sock, ended: false, last_sent: Some(Instant::now()) }
    }

    /// Closes the connection. Unless both sides ended normally (`whole`), Windows may reset it, so
    /// a program that is still there first gets time to read. What it sends meanwhile is not read
    /// (only looked at), so that it notices that this goes nowhere.
    pub(crate) async fn close(self, whole: bool) {
        if let Some(sent) = self.last_sent
            && !whole
        {
            let gone = async {
                while self.sock.peek(&mut [0u8; 1]).await.is_ok() {
                    tokio::time::sleep(LOOK_AGAIN).await;
                }
            };
            let _ = tokio::time::timeout(TIME_TO_READ.saturating_sub(sent.elapsed()), gone).await;
        }
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.sock.set_zero_linger();
        }
    }
}

impl AsyncRead for Program {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let res = Pin::new(&mut self.sock).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Err(_))) {
            self.last_sent = None;
        }
        res
    }
}

impl AsyncWrite for Program {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.sock).poll_write(cx, buf);
        if let Poll::Ready(sent) = &res {
            self.last_sent = sent.is_ok().then(Instant::now);
        }
        res
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sock).poll_flush(cx)
    }
    /// The relays call this only after the site's normal end, when everything was sent to the program.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = Pin::new(&mut self.sock).poll_shutdown(cx);
        if matches!(res, Poll::Ready(Ok(()))) {
            self.ended = true;
        }
        res
    }
}

/// [`run`] for a program that uses a proxy (CONNECT, SOCKS).
pub(crate) async fn run_proxied(mut program: Program, dialed: Dialed, idle: &IdleRule) {
    let whole = run(&mut program, dialed, idle).await;
    program.close(whole).await;
}

/// Plain-HTTP forwarding of a single request: send at most `body_remaining` more bytes from
/// the client (the rest of this request's body), and relay the response until the origin
/// closes. Nothing the client sends after the body reaches this upstream.
pub(crate) async fn run_forward(mut program: Program, dialed: Dialed, body_remaining: u64, idle: &IdleRule) {
    let Dialed { stream, link, guard } = dialed;
    let activity = guard.activity();
    activity.touch(); // the idle time starts now
    let (ur, uw) = stream.into_split();
    {
        let (cr, mut cw) = tokio::io::split(&mut program);
        // The response's end is the connection's end, so this only means that the client closed its
        // side: it may still wait for the response, or be gone.
        let half_closed = Arc::new(AtomicBool::new(false));
        let mut up_r =
            Counted { inner: ur, link: Arc::clone(&link), activity: Arc::clone(&activity), half_closed: Arc::clone(&half_closed) };
        let mut up_w =
            Counted { inner: uw, link: Arc::clone(&link), activity: Arc::clone(&activity), half_closed: Arc::clone(&half_closed) };

        let body = async {
            let mut limited = tokio::io::BufReader::with_capacity(BUF, cr.take(body_remaining));
            if let Err(e) = tokio::io::copy_buf(&mut limited, &mut up_w).await {
                tracing::trace!(error = %e, "request body copy ended");
            }
            // Only to notice when the client goes away.
            let mut cr = limited.into_inner().into_inner();
            let _ = tokio::io::copy(&mut cr, &mut tokio::io::sink()).await;
            half_closed.store(true, Ordering::Relaxed);
            // Keep the upstream write half open: dropping it would half-close the connection,
            // which some servers treat as an aborted request.
            std::future::pending::<()>().await;
        };
        let response = async {
            let mut reader = tokio::io::BufReader::with_capacity(BUF, &mut up_r);
            if let Err(e) = tokio::io::copy_buf(&mut reader, &mut cw).await {
                tracing::debug!(link = %link.name, error = %e, "a connection broke off");
                return;
            }
            let _ = cw.shutdown().await;
        };
        tokio::pin!(body, response);
        let mut check = idle.ticker();
        check.tick().await;

        loop {
            tokio::select! {
                () = &mut response => break,
                () = &mut body => {}
                _ = check.tick() => {
                    if activity.idle_for().is_some_and(|silent| idle.closes(silent, half_closed.load(Ordering::Relaxed))) {
                        tracing::debug!(link = %link.name, "closing idle connection");
                        break;
                    }
                }
            }
        }
    }
    drop(guard);
    let whole = program.ended;
    program.close(whole).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::link::LinkAddrs;
    use linkfuse_core::{Config, DestPolicy, LinkKind, LinkTable, Target};
    use tokio::net::TcpListener;

    const S: Duration = Duration::from_secs(1);

    fn rule(max: usize, taken: usize) -> IdleRule {
        IdleRule::new(7440 * S, Arc::new(Semaphore::new(max - taken)), max)
    }

    #[test]
    fn a_silent_connection_stays_unless_it_is_half_closed_or_slots_are_scarce() {
        let plenty = rule(1024, 100);
        assert!(!plenty.closes(301 * S, false), "300 s used to be the end");
        assert!(!plenty.closes(7439 * S, false));
        assert!(plenty.closes(7440 * S, false));
        assert!(!plenty.closes(299 * S, true));
        assert!(plenty.closes(300 * S, true));
        assert!(!rule(1024, 768).closes(300 * S, false), "a quarter is still free");
        assert!(rule(1024, 769).closes(300 * S, false));
        assert!(!rule(1024, 1024).closes(299 * S, false));
        assert!(rule(3, 3).closes(300 * S, false) && !rule(3, 2).closes(300 * S, false), "a very low maximum");
        // A lower limit in the settings counts for all.
        let low = IdleRule::new(60 * S, Arc::new(Semaphore::new(8)), 8);
        assert!(low.closes(60 * S, false) && !low.closes(59 * S, true));
    }

    /// A connection to a site, and the site's end.
    async fn dialed() -> (Dialed, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let policy = DestPolicy { allow_loopback: true, ..DestPolicy::default() };
        let table = LinkTable::new(Config::default()).with_dest_policy(policy);
        let addrs = LinkAddrs { v4: Some(std::net::Ipv4Addr::LOCALHOST), v6: None };
        table.add_static("lo", LinkKind::Ethernet, addrs, 1);
        let dialed = table.dial(&Target::Addr(l.local_addr().expect("addr")), 5 * S).await.expect("dial");
        let (site, _) = l.accept().await.expect("accept");
        (dialed, site)
    }

    /// A relayed connection: the program's end, the site's end, and the relay's task.
    async fn relayed(idle: IdleRule) -> (tokio::io::DuplexStream, TcpStream, tokio::task::JoinHandle<bool>) {
        let (dialed, site) = dialed().await;
        let (app, client) = tokio::io::duplex(1024);
        (app, site, tokio::spawn(async move { run(client, dialed, &idle).await }))
    }

    // A program that polls a silent site and gives up each time must not fill the slots.
    #[tokio::test]
    async fn a_plain_http_request_whose_client_left_is_closed() {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        let request = async || {
            let mut client = TcpStream::connect(addr).await.expect("connect");
            let (sock, _) = l.accept().await.expect("accept");
            let (dialed, mut site) = dialed().await;
            let idle = IdleRule { always_allowed: S, ..rule(8, 0) };
            let relay = tokio::spawn(async move { run_forward(Program::new(sock), dialed, 4, &idle).await });
            client.write_all(b"bodymore").await.expect("body");
            let mut body = [0u8; 4];
            site.read_exact(&mut body).await.expect("body");
            assert_eq!(&body, b"body");
            (client, site, relay)
        };
        let (client, mut site, waiting) = request().await;
        let (gone, _site, left) = request().await;
        drop(gone);
        tokio::time::timeout(10 * S, left).await.expect("closed").expect("join");
        assert!(!waiting.is_finished(), "a client that waits is left alone");
        // Nothing after the body reaches the site.
        site.write_all(b"response").await.expect("response");
        site.shutdown().await.expect("shutdown");
        let mut rest = Vec::new();
        let (mut from_site, mut client) = (site, client);
        client.read_to_end(&mut rest).await.expect("read");
        assert_eq!(rest, b"response");
        tokio::time::timeout(10 * S, waiting).await.expect("ends").expect("join");
        rest.clear();
        let _ = from_site.read_to_end(&mut rest).await;
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn an_idle_close_is_a_normal_end_only_after_the_sites_end() {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        for site_ends in [true, false] {
            let mut client = TcpStream::connect(l.local_addr().expect("addr")).await.expect("connect");
            let (sock, _) = l.accept().await.expect("accept");
            let (dialed, mut site) = dialed().await;
            let idle = IdleRule { always_allowed: S, limit: 2 * S, ..rule(8, 0) };
            let relay = tokio::spawn(async move { run_proxied(Program::new(sock), dialed, &idle).await });
            site.write_all(b"data").await.expect("data");
            if site_ends {
                site.shutdown().await.expect("shutdown");
            }
            // The program reads nothing until the relay has given up.
            tokio::time::timeout(10 * S, relay).await.expect("closed").expect("join");
            let mut got = Vec::new();
            let end = client.read_to_end(&mut got).await;
            if site_ends {
                assert_eq!((got.as_slice(), end.expect("a normal end")), (b"data".as_slice(), 4));
            } else {
                assert_eq!(end.expect_err("cut off").kind(), io::ErrorKind::ConnectionReset);
            }
        }
    }

    #[tokio::test]
    async fn the_relay_notices_which_silent_connections_to_close() {
        let short = |taken| IdleRule { always_allowed: S, ..rule(8, taken) };
        let (open_app, open_site, open) = relayed(short(0)).await;
        let (_scarce_app, _scarce_site, scarce) = relayed(short(8)).await;
        let (mut app_closed, _site, by_app) = relayed(short(0)).await;
        app_closed.shutdown().await.expect("shutdown");
        let (_app, mut site_closed, by_site) = relayed(short(0)).await;
        site_closed.shutdown().await.expect("shutdown");
        let start = Instant::now();
        for (what, relay) in [("scarce", scarce), ("the program closed", by_app), ("the site closed", by_site)] {
            let whole = tokio::time::timeout(10 * S, relay).await.unwrap_or_else(|_| panic!("{what}: still open"));
            assert!(!whole.expect("join"), "{what}: not a normal end");
        }
        assert!(start.elapsed() >= S / 2, "not at once");
        assert!(!open.is_finished(), "a whole silent connection stays");
        drop((open_app, open_site));
        assert!(tokio::time::timeout(10 * S, open).await.expect("ends with its two ends").expect("join"));
    }
}
