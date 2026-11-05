//! Packet pipe between the virtual adapter and the userspace TCP/IP stack.
//!
//! `ipstack` reads and writes whole IP packets through `AsyncRead`/`AsyncWrite`. The adapter
//! side runs in two tasks connected by bounded channels; this type is the stack's end.
//! - Reads deliver exactly one packet; packets larger than the reader's buffer are dropped
//!   (never truncated, which would corrupt them).
//! - Writes never block: if the adapter is behind, the packet is dropped, as a congested router
//!   would. TCP retransmits; UDP apps already expect loss.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, error::TrySendError};

/// Packets dropped by the pipe (oversized or channel full), for diagnostics.
#[derive(Debug, Default)]
pub struct PipeStats {
    pub dropped_in: AtomicU64,
    pub dropped_out: AtomicU64,
    /// IPv6 packets answered with a refusal (system mode, ipv6 = "block").
    pub v6_refused: AtomicU64,
}

#[derive(Debug)]
pub struct PacketPipe {
    from_adapter: mpsc::Receiver<Vec<u8>>,
    to_adapter: mpsc::Sender<Vec<u8>>,
    stats: Arc<PipeStats>,
}

impl PacketPipe {
    pub fn new(from_adapter: mpsc::Receiver<Vec<u8>>, to_adapter: mpsc::Sender<Vec<u8>>, stats: Arc<PipeStats>) -> Self {
        Self { from_adapter, to_adapter, stats }
    }
}

impl AsyncRead for PacketPipe {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.from_adapter.poll_recv(cx) {
                Poll::Ready(Some(pkt)) if pkt.is_empty() => continue,
                Poll::Ready(Some(pkt)) if pkt.len() > buf.remaining() => {
                    self.stats.dropped_in.fetch_add(1, Relaxed);
                    continue;
                }
                Poll::Ready(Some(pkt)) => {
                    buf.put_slice(&pkt);
                    return Poll::Ready(Ok(()));
                }
                // Adapter side gone: end of stream.
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for PacketPipe {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.to_adapter.try_send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(TrySendError::Full(_)) => {
                self.stats.dropped_out.fetch_add(1, Relaxed);
                Poll::Ready(Ok(buf.len()))
            }
            Err(TrySendError::Closed(_)) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type TestPipe = (PacketPipe, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>, Arc<PipeStats>);

    fn pipe(cap: usize) -> TestPipe {
        let (in_tx, in_rx) = mpsc::channel(cap);
        let (out_tx, out_rx) = mpsc::channel(cap);
        let stats = Arc::new(PipeStats::default());
        (PacketPipe::new(in_rx, out_tx, Arc::clone(&stats)), in_tx, out_rx, stats)
    }

    #[tokio::test]
    async fn reads_one_packet_at_a_time_and_drops_oversized() {
        let (mut p, tx, _rx, stats) = pipe(8);
        tx.send(vec![1; 10]).await.expect("send");
        tx.send(vec![2; 100]).await.expect("send"); // too big for a 50-byte buffer
        tx.send(vec![]).await.expect("send"); // empty: skipped
        tx.send(vec![3; 20]).await.expect("send");
        let mut buf = [0u8; 50];
        assert_eq!(p.read(&mut buf).await.expect("read"), 10);
        assert_eq!(&buf[..10], &[1; 10]);
        assert_eq!(p.read(&mut buf).await.expect("read"), 20, "oversized and empty packets skipped");
        assert_eq!(stats.dropped_in.load(Relaxed), 1);
        drop(tx);
        assert_eq!(p.read(&mut buf).await.expect("read"), 0, "EOF when adapter side closes");
    }

    #[tokio::test]
    async fn writes_never_block_and_drop_when_full() {
        let (mut p, _tx, mut rx, stats) = pipe(1);
        p.write_all(&[9; 30]).await.expect("write");
        p.write_all(&[8; 30]).await.expect("write"); // channel full -> dropped, not blocked
        assert_eq!(stats.dropped_out.load(Relaxed), 1);
        assert_eq!(rx.recv().await.expect("pkt"), vec![9; 30]);
        drop(rx);
        assert!(p.write_all(&[7; 5]).await.is_err(), "error once the adapter side is gone");
    }
}
