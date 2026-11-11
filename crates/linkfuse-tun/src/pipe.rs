//! Packet pipe between the virtual adapter and the userspace TCP/IP stack.
//!
//! `ipstack` reads and writes whole IP packets through `AsyncRead`/`AsyncWrite`. The adapter
//! side runs in two tasks connected by bounded channels; this type is the stack's end.
//! - Reads deliver exactly one packet; packets larger than the reader's buffer are dropped
//!   (never truncated, which would corrupt them). Once the adapter side is gone, reads fail.
//! - Writes never block: if the adapter is behind, the packet is dropped, as a congested router
//!   would. TCP retransmits; UDP apps already expect loss.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, error::TrySendError};

#[derive(Debug)]
pub struct PacketPipe {
    from_adapter: mpsc::Receiver<Vec<u8>>,
    to_adapter: mpsc::Sender<Vec<u8>>,
}

impl PacketPipe {
    pub fn new(from_adapter: mpsc::Receiver<Vec<u8>>, to_adapter: mpsc::Sender<Vec<u8>>) -> Self {
        Self { from_adapter, to_adapter }
    }
}

impl AsyncRead for PacketPipe {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.from_adapter.poll_recv(cx) {
                // Empty or too big for the stack's buffer: skip it.
                Poll::Ready(Some(pkt)) if pkt.is_empty() || pkt.len() > buf.remaining() => continue,
                Poll::Ready(Some(pkt)) => {
                    buf.put_slice(&pkt);
                    return Poll::Ready(Ok(()));
                }
                // Adapter side gone: an error, not an empty read. The stack would take an empty
                // read for a packet and ask again at once, spinning; an error makes it wait.
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for PacketPipe {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.to_adapter.try_send(buf.to_vec()) {
            // Full: dropped, like a congested router.
            Ok(()) | Err(TrySendError::Full(_)) => Poll::Ready(Ok(buf.len())),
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

    type TestPipe = (PacketPipe, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>);

    fn pipe(cap: usize) -> TestPipe {
        let (in_tx, in_rx) = mpsc::channel(cap);
        let (out_tx, out_rx) = mpsc::channel(cap);
        (PacketPipe::new(in_rx, out_tx), in_tx, out_rx)
    }

    #[tokio::test]
    async fn reads_one_packet_at_a_time_and_drops_oversized() {
        let (mut p, tx, _rx) = pipe(8);
        tx.send(vec![1; 10]).await.expect("send");
        tx.send(vec![2; 100]).await.expect("send"); // too big for a 50-byte buffer
        tx.send(vec![]).await.expect("send"); // empty: skipped
        tx.send(vec![3; 20]).await.expect("send");
        let mut buf = [0u8; 50];
        assert_eq!(p.read(&mut buf).await.expect("read"), 10);
        assert_eq!(&buf[..10], &[1; 10]);
        assert_eq!(p.read(&mut buf).await.expect("read"), 20, "oversized and empty packets skipped");
        assert_eq!(&buf[..20], &[3; 20]);
        drop(tx);
        assert!(p.read(&mut buf).await.is_err(), "an error once the adapter side is gone");
    }

    #[tokio::test]
    async fn writes_never_block_and_drop_when_full() {
        let (mut p, _tx, mut rx) = pipe(1);
        p.write_all(&[9; 30]).await.expect("write");
        p.write_all(&[8; 30]).await.expect("write"); // channel full -> dropped, not blocked
        assert_eq!(rx.recv().await.expect("pkt"), vec![9; 30]);
        assert!(rx.try_recv().is_err(), "the second packet was dropped");
        drop(rx);
        assert!(p.write_all(&[7; 5]).await.is_err(), "error once the adapter side is gone");
    }
}
