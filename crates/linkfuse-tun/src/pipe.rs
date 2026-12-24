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
//!   connection that broke off (see [`Broken`]) is turned into a reset here.

use etherparse::{NetSlice, PacketBuilder, PacketBuilderStep, SlicedPacket, TcpHeader, TransportSlice};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, error::TrySendError};

/// The program's address and the site's.
type Pair = (SocketAddr, SocketAddr);

/// The most connections that wait for their reset. Normally they are gone at once; a few stay,
/// such as when the program resets its side at the same moment.
const MAX_ENDED: usize = 4096;

/// The connections that broke off.
#[derive(Debug)]
pub struct Broken {
    state: Mutex<State>,
    /// Packets for the stack that don't come from the adapter.
    to_stack: mpsc::UnboundedSender<Vec<u8>>,
    /// How long an entry stays. Longer than the stack keeps a connection, or its last packet
    /// could still come out as a normal end.
    keep: Duration,
}

#[derive(Debug, Default)]
struct State {
    /// The flow that has each pair now. A program may use a pair again while the relay of the
    /// connection before still runs.
    flows: HashMap<Pair, Live>,
    next: u64,
    ended: HashMap<Pair, Ended>,
}

#[derive(Debug)]
struct Live {
    id: u64,
    /// The stack's last packet, the site's normal end, already left for the program.
    fin_left: bool,
}

#[derive(Debug)]
struct Ended {
    since: Instant,
    /// As in [`Live`].
    fin_left: bool,
}

/// A TCP connection of a program, while it is relayed.
#[derive(Debug)]
pub struct Flow {
    broken: Arc<Broken>,
    pair: Pair,
    id: u64,
}

impl Drop for Flow {
    fn drop(&mut self) {
        let mut state = self.broken.state();
        if state.flows.get(&self.pair).is_some_and(|live| live.id == self.id) {
            state.flows.remove(&self.pair);
        }
    }
}

impl Flow {
    /// This connection must end with a reset. Call it before the stack's stream is dropped.
    pub fn broke_off(self) {
        let mut state = self.broken.state();
        let Some(fin_left) = state.flows.get(&self.pair).filter(|live| live.id == self.id).map(|live| live.fin_left) else {
            return; // The program already uses the pair for a new connection.
        };
        if state.ended.len() >= MAX_ENDED
            && let Some(oldest) = state.ended.iter().min_by_key(|(_, ended)| ended.since).map(|(pair, _)| *pair)
        {
            state.ended.remove(&oldest);
        }
        state.ended.insert(self.pair, Ended { since: Instant::now(), fin_left });
        drop(state);
        // Once its last packet left, the stack has nothing more to send, and would accept and lose
        // what the program still sends. This packet fits no open connection: the stack answers it
        // with a bare ACK, which has the right numbers for a reset. If it already forgot the
        // connection, as after a reset of the program, it answers with a reset.
        if let Some(pkt) = tcp_packet(self.pair.0, self.pair.1, |tcp| tcp.syn().ack(0), 0) {
            let _ = self.broken.to_stack.send(pkt);
        }
    }
}

/// A TCP packet without data.
fn tcp_packet(
    from: SocketAddr,
    to: SocketAddr,
    flags: impl FnOnce(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>,
    seq: u32,
) -> Option<Vec<u8>> {
    let step = match (from.ip(), to.ip()) {
        (IpAddr::V4(f), IpAddr::V4(t)) => PacketBuilder::ipv4(f.octets(), t.octets(), 64),
        (IpAddr::V6(f), IpAddr::V6(t)) => PacketBuilder::ipv6(f.octets(), t.octets(), 64),
        _ => return None,
    };
    let mut pkt = Vec::new();
    flags(step.tcp(from.port(), to.port(), seq, 0)).write(&mut pkt, &[]).ok()?;
    Some(pkt)
}

impl Broken {
    fn new(keep: Duration) -> (Arc<Self>, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (to_stack, from_here) = mpsc::unbounded_channel();
        (Arc::new(Self { state: Mutex::default(), to_stack, keep }), from_here)
    }

    /// One that isn't connected to a stack.
    #[cfg(test)]
    pub fn unconnected() -> Arc<Self> {
        Self::new(Duration::from_secs(300)).0
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new connection of a program. It starts afresh, whatever became of one before it between
    /// the same two addresses.
    pub fn flow(self: &Arc<Self>, program: SocketAddr, site: SocketAddr) -> Flow {
        let pair = (program, site);
        let mut state = self.state();
        let now = Instant::now();
        state.ended.retain(|_, ended| now.duration_since(ended.since) < self.keep);
        state.ended.remove(&pair);
        state.next += 1;
        let id = state.next;
        state.flows.insert(pair, Live { id, fin_left: false });
        drop(state);
        Flow { broken: Arc::clone(self), pair, id }
    }

    /// Sends `pkt` from the stack to the adapter. If it ends a connection that broke off, it goes
    /// as a reset.
    fn send(&self, pkt: &[u8], to_adapter: &mpsc::Sender<Vec<u8>>) -> Result<(), TrySendError<Vec<u8>>> {
        // The lock is held until the packet left, so that `broke_off` knows whether it did.
        let mut state = self.state();
        let Some((pair, what)) = state.look_at(pkt, self.keep) else {
            drop(state);
            return to_adapter.try_send(pkt.to_vec());
        };
        match what {
            What::NewOrGone => {
                state.ended.remove(&pair);
                to_adapter.try_send(pkt.to_vec())
            }
            What::Fin => {
                to_adapter.try_send(pkt.to_vec())?;
                if let Some(live) = state.flows.get_mut(&pair) {
                    live.fin_left = true;
                }
                Ok(())
            }
            What::Reset { to_program, to_stack } => {
                to_adapter.try_send(to_program)?;
                // Windows doesn't answer a reset, so the stack hears here that the connection is
                // over. Otherwise it would repeat its last packet for minutes, and a new
                // connection from the same port would wait for that.
                state.ended.remove(&pair);
                let _ = self.to_stack.send(to_stack);
                Ok(())
            }
        }
    }
}

/// What a packet of the stack means for its connection.
#[derive(Debug, PartialEq, Eq)]
enum What {
    /// The answer to a new connection, or the stack doesn't know the connection any more.
    NewOrGone,
    /// The normal end.
    Fin,
    /// The connection broke off: the packet as a reset, and the reset that ends the connection in
    /// the stack.
    Reset { to_program: Vec<u8>, to_stack: Vec<u8> },
}

/// The byte with a TCP packet's flags. The stack sends no IPv6 extension headers.
fn tcp_flags(pkt: &[u8]) -> Option<u8> {
    let tcp_at = match pkt.first()? >> 4 {
        4 if *pkt.get(9)? == 6 => usize::from(pkt.first()? & 15) * 4,
        6 if *pkt.get(6)? == 6 => 40,
        _ => return None,
    };
    pkt.get(tcp_at + 13).copied()
}

const FIN: u8 = 1;

impl State {
    /// `None` for all packets that need nothing special.
    fn look_at(&self, pkt: &[u8], keep: Duration) -> Option<(Pair, What)> {
        let flags = tcp_flags(pkt)?;
        if self.ended.is_empty() && flags & FIN == 0 {
            return None;
        }
        let sliced = SlicedPacket::from_ip(pkt).ok()?;
        let Some(TransportSlice::Tcp(tcp)) = &sliced.transport else { return None };
        let (site, program): (IpAddr, IpAddr) = match &sliced.net {
            Some(NetSlice::Ipv4(ip)) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
            Some(NetSlice::Ipv6(ip)) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
            _ => return None,
        };
        let pair = (SocketAddr::new(program, tcp.destination_port()), SocketAddr::new(site, tcp.source_port()));
        if tcp.syn() || tcp.rst() {
            return Some((pair, What::NewOrGone));
        }
        let Some(ended) = self.ended.get(&pair).filter(|ended| ended.since.elapsed() < keep) else {
            return tcp.fin().then_some((pair, What::Fin));
        };
        // The stack closes a connection once the program confirmed all data. So its last packet,
        // and any after it, has exactly the sequence number the program expects next, as a reset
        // needs.
        if !tcp.fin() && !(ended.fin_left && tcp.payload().is_empty()) {
            return None;
        }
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
        let mut to_program = pkt.to_vec();
        to_program.get_mut(at..at + header.header_len())?.copy_from_slice(&header.to_bytes());
        let to_stack = tcp_packet(pair.0, pair.1, |tcp| tcp.rst(), tcp.acknowledgment_number())?;
        Some((pair, What::Reset { to_program, to_stack }))
    }
}

#[derive(Debug)]
pub struct PacketPipe {
    from_adapter: mpsc::Receiver<Vec<u8>>,
    to_adapter: mpsc::Sender<Vec<u8>>,
    from_broken: mpsc::UnboundedReceiver<Vec<u8>>,
    broken: Arc<Broken>,
}

impl PacketPipe {
    /// `stack_timeout`: how long the stack keeps a silent connection.
    pub fn new(
        from_adapter: mpsc::Receiver<Vec<u8>>,
        to_adapter: mpsc::Sender<Vec<u8>>,
        stack_timeout: Duration,
    ) -> (Self, Arc<Broken>) {
        let (broken, from_broken) = Broken::new(stack_timeout.saturating_mul(2));
        (Self { from_adapter, to_adapter, from_broken, broken: Arc::clone(&broken) }, broken)
    }
}

impl AsyncRead for PacketPipe {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(Some(pkt)) = self.from_broken.poll_recv(cx)
            && pkt.len() <= buf.remaining()
        {
            buf.put_slice(&pkt);
            return Poll::Ready(Ok(()));
        }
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
        match self.broken.send(buf, &self.to_adapter) {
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
        (PacketPipe::new(in_rx, out_tx, Duration::from_secs(300)).0, in_tx, out_rx)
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
    fn only_the_end_of_a_broken_connection_becomes_a_reset() {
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
            let (broken, mut to_stack) = Broken::new(Duration::from_secs(300));
            let (to_adapter, mut adapter) = mpsc::channel(1);
            let mut sent = |pkt: &[u8]| {
                broken.send(pkt, &to_adapter).expect("room");
                adapter.try_recv().expect("sent")
            };
            let (fin, ack) = (packet(50_000, true), packet(50_000, false));
            let flow = broken.flow(program, site);
            flow.broke_off();
            to_stack.try_recv().expect("the question");
            assert_eq!(sent(&ack), ack, "not its last packet");
            let another = packet(50_001, true);
            assert_eq!(sent(&another), another);
            // While the adapter is behind, nothing left: the stack repeats it.
            to_adapter.try_send(Vec::new()).expect("fill");
            assert!(broken.send(&fin, &to_adapter).is_err());
            assert!(to_stack.try_recv().is_err());
            adapter.try_recv().expect("empty again");
            let mut sent = |pkt: &[u8]| {
                broken.send(pkt, &to_adapter).expect("room");
                adapter.try_recv().expect("sent")
            };
            let reset = sent(&fin);
            let other = to_stack.try_recv().expect("the stack hears of it");
            // The stack's side: from the program, with the number the stack expects next.
            let sliced = SlicedPacket::from_ip(&other).expect("valid");
            let Some(TransportSlice::Tcp(tcp)) = &sliced.transport else { panic!("not TCP") };
            assert!(tcp.rst() && !tcp.syn() && !tcp.fin());
            assert_eq!((tcp.source_port(), tcp.destination_port(), tcp.sequence_number()), (50_000, 443, 42));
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
            assert_eq!(sent(&fin), fin, "used up");

            // The normal end left before: any packet without data will do.
            let flow = broken.flow(program, site);
            assert_eq!(sent(&fin), fin);
            flow.broke_off();
            assert_ne!(sent(&ack), ack);

            // The program uses the port again: that connection isn't touched.
            let old = broken.flow(program, site);
            let new = broken.flow(program, site);
            old.broke_off();
            assert_eq!(sent(&fin), fin, "the old one's relay ended late");
            new.broke_off();
            assert!(!broken.state().ended.is_empty());
            for flags in [|tcp: PacketBuilderStep<TcpHeader>| tcp.syn().ack(1), |tcp: PacketBuilderStep<TcpHeader>| tcp.rst()] {
                let pkt = tcp_packet(site, program, flags, 0).expect("build");
                broken.flow(program, site).broke_off();
                assert_eq!(sent(&pkt), pkt);
                assert!(broken.state().ended.is_empty(), "a new one was answered, or the stack forgot it");
            }
            assert!(broken.state().flows.is_empty(), "nothing is kept of flows that ended");

            // Old ones go.
            let (broken, _to_stack) = Broken::new(Duration::ZERO);
            broken.flow(program, site).broke_off();
            broken.send(&fin, &to_adapter).expect("room");
            assert_eq!(adapter.try_recv().expect("sent"), fin);
            drop(broken.flow(site, program));
            assert!(broken.state().ended.is_empty());
        }
    }

    #[test]
    fn the_list_of_broken_connections_stays_short() {
        let (broken, _to_stack) = Broken::new(Duration::from_secs(300));
        let program = |n: usize| SocketAddr::from(([198, 18, 0, 1], u16::try_from(n).expect("port")));
        let site = SocketAddr::from(([192, 0, 2, 1], 443));
        for n in 0..MAX_ENDED + 10 {
            broken.flow(program(n), site).broke_off();
        }
        let state = broken.state();
        assert_eq!(state.ended.len(), MAX_ENDED);
        assert!(state.ended.contains_key(&(program(MAX_ENDED + 9), site)), "the newest is there");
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
