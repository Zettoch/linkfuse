//! Ending a client's connection after a refusal, so that the refusal arrives.
//!
//! When a socket is closed while data from the other side is still unread, Windows sends a
//! reset, and the other side then loses what it had not read yet: the answer. A program that
//! sent more than the proxy read (a request's body, data sent early) would see only a broken
//! connection, not why.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long to wait for the client to close its side. The connection keeps its slot meanwhile.
pub(crate) const DRAIN: Duration = Duration::from_secs(2);

/// Call after sending a refusal: says that nothing more comes, then reads and discards what the
/// client still sends until it closes, for at most [`DRAIN`].
pub(crate) async fn finish(sock: &mut TcpStream) {
    if sock.shutdown().await.is_err() {
        return; // the client is gone already
    }
    let drain = async {
        let mut buf = vec![0u8; 16 * 1024];
        while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
    };
    let _ = tokio::time::timeout(DRAIN, drain).await;
}
