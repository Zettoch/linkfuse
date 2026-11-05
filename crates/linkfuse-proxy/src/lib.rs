//! Local proxy servers (SOCKS5 and HTTP) that send each new connection over a different link.

pub mod auth;
pub mod http;
pub mod relay;
pub mod socks5;

use auth::Credentials;
use linkfuse_core::LinkTable;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Shared state for all proxy connections.
#[derive(Debug)]
pub struct ProxyCtx {
    pub table: Arc<LinkTable>,
    pub limits: Arc<Semaphore>,
    pub connect_timeout: Duration,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub allow_non_local: bool,
    /// When set, every client must log in.
    pub creds: Option<Credentials>,
}

impl ProxyCtx {
    pub fn from_table(table: Arc<LinkTable>) -> Self {
        let p = &table.config().proxy;
        Self {
            limits: Arc::new(Semaphore::new(p.max_connections)),
            connect_timeout: p.connect_timeout(),
            handshake_timeout: p.handshake_timeout(),
            idle_timeout: p.idle_timeout(),
            allow_non_local: p.allow_non_local,
            creds: p.credentials().map(|(u, pw)| Credentials::new(u, pw)),
            table: Arc::clone(&table),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Socks5,
    Http,
}

/// Accept connections forever on `listener`.
pub async fn serve(listener: TcpListener, proto: Protocol, ctx: Arc<ProxyCtx>) {
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                // e.g. too many open files: back off instead of spinning.
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !ctx.allow_non_local && !is_local(peer) {
            tracing::warn!(%peer, "rejected connection from non-local address");
            continue;
        }
        let Ok(permit) = Arc::clone(&ctx.limits).try_acquire_owned() else {
            tracing::warn!(%peer, "connection limit reached; dropping connection");
            continue;
        };
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            let _permit = permit;
            let res = match proto {
                Protocol::Socks5 => socks5::handle(sock, &ctx).await.map_err(|e| e.to_string()),
                Protocol::Http => http::handle(sock, &ctx).await.map_err(|e| e.to_string()),
            };
            if let Err(e) = res {
                tracing::debug!(%peer, error = %e, "proxy connection ended with error");
            }
        });
    }
}

fn is_local(peer: SocketAddr) -> bool {
    peer.ip().to_canonical().is_loopback()
}

/// Run an async step with the handshake timeout.
pub(crate) async fn with_timeout<T, E: From<io::Error>>(
    d: Duration,
    f: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    tokio::time::timeout(d, f)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client handshake timed out"))?
}

/// Bind and serve in the background. The listener lives as long as the server task, so the
/// address is never freed (fine for tests and one-shot programs). Use [`bind_and_spawn`] to be
/// able to stop the server.
pub async fn bind_and_serve(addr: SocketAddr, proto: Protocol, ctx: Arc<ProxyCtx>) -> io::Result<SocketAddr> {
    bind_and_spawn(addr, proto, ctx).await.map(|(local, _task)| local)
}

/// Bind and serve in the background; aborting the returned task closes the listener and frees
/// the port (already accepted connections finish on their own).
pub async fn bind_and_spawn(
    addr: SocketAddr,
    proto: Protocol,
    ctx: Arc<ProxyCtx>,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    Ok((local, tokio::spawn(serve(listener, proto, ctx))))
}
