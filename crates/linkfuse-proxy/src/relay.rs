//! Bidirectional copy between client and upstream, with per-link byte counters and an idle timeout.

use linkfuse_core::link::Activity;
use linkfuse_core::{Dialed, Link};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

/// Wraps the upstream stream: reads count as download, writes as upload.
struct Counted<S> {
    inner: S,
    link: Arc<Link>,
    activity: Arc<Activity>,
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
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Copy buffer per direction. Larger than tokio's 8 KiB default to keep CPU use low at
/// high speeds.
const BUF: usize = 64 * 1024;

fn idle_ticker(idle: Duration) -> tokio::time::Interval {
    tokio::time::interval((idle / 4).clamp(Duration::from_secs(1), Duration::from_secs(30)))
}

fn is_idle(activity: &Activity, idle: Duration) -> bool {
    activity.idle_for().is_some_and(|silent| silent >= idle)
}

/// Relay both directions until either side closes or nothing moves for `idle`.
/// `client` is the app side: a proxy client socket (CONNECT, SOCKS) or a captured system-mode
/// connection.
pub async fn run<C: AsyncRead + AsyncWrite + Unpin>(mut client: C, dialed: Dialed, idle: Duration) {
    let Dialed { stream, link, guard } = dialed;
    let activity = guard.activity();
    activity.touch(); // the idle time starts now
    let mut upstream = Counted { inner: stream, link: Arc::clone(&link), activity: Arc::clone(&activity) };

    let copy = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut upstream, BUF, BUF);
    tokio::pin!(copy);
    let mut check = idle_ticker(idle);
    check.tick().await; // first tick fires immediately

    loop {
        tokio::select! {
            res = &mut copy => {
                if let Err(e) = res {
                    tracing::trace!(link = %link.name, error = %e, "relay ended");
                }
                break;
            }
            _ = check.tick() => {
                if is_idle(&activity, idle) {
                    tracing::debug!(link = %link.name, "closing idle connection");
                    break;
                }
            }
        }
    }
    drop(guard);
}

/// Plain-HTTP forwarding of a single request: send at most `body_remaining` more bytes from
/// the client (the rest of this request's body), and relay the response until the origin
/// closes. Nothing the client sends after the body reaches this upstream.
pub async fn run_forward(client: TcpStream, dialed: Dialed, body_remaining: u64, idle: Duration) {
    let Dialed { stream, link, guard } = dialed;
    let activity = guard.activity();
    activity.touch(); // the idle time starts now
    let (ur, uw) = stream.into_split();
    let (cr, mut cw) = client.into_split();
    let mut up_r = Counted { inner: ur, link: Arc::clone(&link), activity: Arc::clone(&activity) };
    let mut up_w = Counted { inner: uw, link: Arc::clone(&link), activity: Arc::clone(&activity) };

    let body = async {
        let mut limited = tokio::io::BufReader::with_capacity(BUF, cr.take(body_remaining));
        if let Err(e) = tokio::io::copy_buf(&mut limited, &mut up_w).await {
            tracing::trace!(error = %e, "request body copy ended");
        }
        // Keep the upstream write half open: dropping it would half-close the connection,
        // which some servers treat as an aborted request.
        std::future::pending::<()>().await;
    };
    let response = async {
        let mut reader = tokio::io::BufReader::with_capacity(BUF, &mut up_r);
        if let Err(e) = tokio::io::copy_buf(&mut reader, &mut cw).await {
            tracing::trace!(error = %e, "response copy ended");
        }
        let _ = cw.shutdown().await;
    };
    tokio::pin!(body, response);
    let mut check = idle_ticker(idle);
    check.tick().await;

    loop {
        tokio::select! {
            () = &mut response => break,
            () = &mut body => {}
            _ = check.tick() => {
                if is_idle(&activity, idle) {
                    tracing::debug!(link = %link.name, "closing idle connection");
                    break;
                }
            }
        }
    }
    drop(guard);
}
