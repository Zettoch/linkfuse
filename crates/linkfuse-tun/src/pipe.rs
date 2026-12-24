//! Packet pipe between the virtual adapter and the userspace TCP/IP stack.
//!
//! `ipstack` reads and writes whole IP packets through `AsyncRead`/`AsyncWrite`. The adapter
//! side runs in two tasks connected by bounded channels; this type is the stack's end.
//! - Reads deliver exactly one packet; packets larger than the reader's buffer are dropped
//!   (never truncated, which would corrupt them). Once the adapter side is gone, reads fail.
//! - Writes never block: if the adapter is behind, the packet is dropped, as a congested router
//!   would. TCP retransmits; UDP apps already expect loss.
//! - `ipstack` has no way to reset a connection: dropping one always closes it normally, and a
//!   program would take a download that broke off for a whole one. So the last packet of a
//!   connection listed in [`Broken`] is turned into a reset here.

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, error::TrySendError};

/// How long a connection stays in [`Broken`]. The stack repeats its last packet until the program
/// answers, and gives up well before this.
const KEEP_BROKEN: Duration = Duration::from_secs(300);

/// The connections that broke off, by the program's address and the site's.
#[derive(Debug, Default)]
pub struct Broken(Mutex<HashMap<(SocketAddr, SocketAddr), Instant>>);

impl Broken {
    fn map(&self) -> MutexGuard<'_, HashMap<(SocketAddr, SocketAddr), Instant>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// This connection must end with a reset. Call it before the stack's stream is dropped.
    pub fn add(&self, program: SocketAddr, site: SocketAddr, now: Instant) {
        let mut map = self.map();
        map.retain(|_, since| now.duration_since(*since) < KEEP_BROKEN);
        map.insert((program, site), now);
    }

    /// A new connection between the same two addresses starts afresh.
    pub fn forget(&self, program: SocketAddr, site: SocketAddr) {
        self.map().remove(&(program, site));
    }

    /// `pkt` from the stack as a reset, if it closes a connection listed here.
    fn reset(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        let map = self.map();
        if map.is_empty() {
            return None;
        }
        let sliced = SlicedPacket::from_ip(pkt).ok()?;
        let Some(TransportSlice::Tcp(tcp)) = &sliced.transport else { return None };
        if !tcp.fin() {
            return None;
        }
        let (site, program): (IpAddr, IpAddr) = match &sliced.net {
            Some(NetSlice::Ipv4(ip)) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
            Some(NetSlice::Ipv6(ip)) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
            _ => return None,
        };
        let key = (SocketAddr::new(program, tcp.destination_port()), SocketAddr::new(site, tcp.source_port()));
        if !map.contains_key(&key) {
            return None;
        }
        // Same sequence number: the stack sends it once all data is confirmed, so it is exactly
        // the one the program expects next, as a reset needs.
        let mut header = tcp.to_header();
        (header.fin, header.psh, header.rst) = (false, false, true);
        header.checksum = match (site, program) {
            (IpAddr::V4(s), IpAddr::V4(p)) => header.calc_checksum_ipv4_raw(s.octets(), p.octets(), tcp.payload()),
            (IpAddr::V6(s), IpAddr::V6(p)) => header.calc_checksum_ipv6_raw(s.octets(), p.octets(), tcp.payload()),
            _ => return None,
        }
        .ok()?;
        // The TCP part is the packet's end: the stack adds nothing after it.
        let at = pkt.len().checked_sub(tcp.slice().len())?;
        let mut out = pkt.to_vec();
        out.get_mut(at..at + header.header_len())?.copy_from_slice(&header.to_bytes());
        Some(out)
    }
}

#[derive(Debug)]
pub struct PacketPipe {
    from_adapter: mpsc::Receiver<Vec<u8>>,
    to_adapter: mpsc::Sender<Vec<u8>>,
    broken: Arc<Broken>,
}

impl PacketPipe {
    pub fn new(
        from_adapter: mpsc::Receiver<Vec<u8>>,
        to_adapter: mpsc::Sender<Vec<u8>>,
        broken: Arc<Broken>,
    ) -> Self {
        Self { from_adapter, to_adapter, broken }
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
        match self.to_adapter.try_send(self.broken.reset(buf).unwrap_or_else(|| buf.to_vec())) {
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
        (PacketPipe::new(in_rx, out_tx, Arc::default()), in_tx, out_rx)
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

    #[test]
    fn only_the_last_packet_of_a_broken_connection_becomes_a_reset() {
        for v6 in [false, true] {
            let ip = |last: u8| -> IpAddr {
                if v6 { [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last].into() } else { [198, 18, 0, last].into() }
            };
            let (program, site) = (SocketAddr::new(ip(1), 50_000), SocketAddr::new(ip(9), 443));
            let packet = |port: u16, fin: bool| {
                let step = match (site.ip(), program.ip()) {
                    (IpAddr::V4(s), IpAddr::V4(p)) => etherparse::PacketBuilder::ipv4(s.octets(), p.octets(), 64),
                    (IpAddr::V6(s), IpAddr::V6(p)) => etherparse::PacketBuilder::ipv6(s.octets(), p.octets(), 64),
                    _ => unreachable!(),
                };
                let step = step.tcp(443, port, 7_000, 500).ack(42).psh();
                let step = if fin { step.fin() } else { step };
                let mut pkt = Vec::new();
                step.write(&mut pkt, &[]).expect("build");
                pkt
            };
            let broken = Broken::default();
            let now = Instant::now();
            assert_eq!(broken.reset(&packet(50_000, true)), None, "not listed");
            broken.add(program, site, now);
            assert_eq!(broken.reset(&packet(50_000, false)), None, "not its last packet");
            assert_eq!(broken.reset(&packet(50_001, true)), None, "another connection");
            let reset = broken.reset(&packet(50_000, true)).expect("a reset");
            // What the builder makes of the same packet, checksum included.
            let mut want = packet(50_000, false);
            let sliced = SlicedPacket::from_ip(&reset).expect("valid");
            let Some(TransportSlice::Tcp(tcp)) = &sliced.transport else { panic!("not TCP") };
            assert!(tcp.rst() && tcp.ack() && !tcp.fin() && !tcp.psh());
            assert_eq!((tcp.sequence_number(), tcp.acknowledgment_number()), (7_000, 42));
            let sum = match (site.ip(), program.ip()) {
                (IpAddr::V4(s), IpAddr::V4(p)) => tcp.to_header().calc_checksum_ipv4_raw(s.octets(), p.octets(), &[]),
                (IpAddr::V6(s), IpAddr::V6(p)) => tcp.to_header().calc_checksum_ipv6_raw(s.octets(), p.octets(), &[]),
                _ => unreachable!(),
            };
            assert_eq!(tcp.checksum(), sum.expect("sum"));
            // Nothing but the flags and the checksum differs.
            let tcp_at = want.len() - 20;
            for at in [13, 16, 17] {
                want[tcp_at + at] = reset[tcp_at + at];
            }
            assert_eq!(reset, want);
            // The stack may repeat it; a new connection on the same ports starts afresh.
            assert!(broken.reset(&packet(50_000, true)).is_some());
            broken.forget(program, site);
            assert_eq!(broken.reset(&packet(50_000, true)), None);
            // Old ones go.
            broken.add(program, site, now);
            broken.add(site, program, now + KEEP_BROKEN);
            assert_eq!(broken.map().len(), 1);
        }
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
