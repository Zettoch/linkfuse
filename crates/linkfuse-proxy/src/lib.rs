//! Local proxy servers (SOCKS5 and HTTP) that send each new connection over a different link.
//! They only accept clients on this computer.

pub mod http;
mod refuse;
pub mod relay;
pub mod socks5;

use linkfuse_core::LinkTable;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Shared state for all proxy connections.
#[derive(Debug)]
pub struct ProxyCtx {
    pub table: Arc<LinkTable>,
    pub limits: Arc<Semaphore>,
    pub connect_timeout: Duration,
    pub handshake_timeout: Duration,
    pub idle: relay::IdleRule,
}

impl ProxyCtx {
    pub fn from_table(table: Arc<LinkTable>) -> Self {
        let p = &table.config().proxy;
        let limits = Arc::new(Semaphore::new(p.max_connections));
        Self {
            idle: relay::IdleRule::new(p.idle_timeout(), Arc::clone(&limits), p.max_connections),
            limits,
            connect_timeout: p.connect_timeout(),
            handshake_timeout: p.handshake_timeout(),
            table: Arc::clone(&table),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Socks5,
    Http,
}

/// Accept connections forever on `listener`. The connections belong to this task: when it is
/// aborted (LinkFuse stops or restarts), every connection it accepted is closed too.
pub async fn serve(listener: TcpListener, proto: Protocol, ctx: Arc<ProxyCtx>) {
    let mut conns = JoinSet::new();
    loop {
        while conns.try_join_next().is_some() {} // forget connections that have finished
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                // e.g. too many open files: back off instead of spinning.
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // The listener is on loopback (the config allows nothing else); checked again here so a
        // mistake elsewhere can never open the proxy to the network.
        // Addresses only at debug level, like every other address.
        if !is_local(peer) {
            tracing::warn!("rejected connection from another computer");
            tracing::debug!(%peer, "the rejected connection's address");
            continue;
        }
        let Ok(permit) = Arc::clone(&ctx.limits).try_acquire_owned() else {
            tracing::warn!("connection limit reached; dropping connection");
            tracing::debug!(%peer, "the dropped connection's address");
            continue;
        };
        let ctx = Arc::clone(&ctx);
        conns.spawn(async move {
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

/// Bind and serve in the background; aborting the returned task closes the listener, frees the
/// port and closes the connections it accepted.
pub async fn bind_and_spawn(
    addr: SocketAddr,
    proto: Protocol,
    ctx: Arc<ProxyCtx>,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    Ok((local, tokio::spawn(serve(listener, proto, ctx))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::Config;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn stopping_the_proxy_closes_its_connections() {
        let ctx = Arc::new(ProxyCtx::from_table(Arc::new(LinkTable::new(Config::default()))));
        let (addr, server) = bind_and_spawn("127.0.0.1:0".parse().expect("addr"), Protocol::Socks5, ctx).await.expect("bind");
        let mut client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        // Accepted, and now waiting for its SOCKS greeting (for up to the 10 s handshake timeout).
        tokio::time::sleep(Duration::from_millis(100)).await;
        server.abort();
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf)).await;
        assert!(matches!(read, Ok(Ok(0) | Err(_))), "closed at once, not left waiting: {read:?}");
    }
}
