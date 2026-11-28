//! Direct TCP connections are answered only after the dial (whole-system mode).
//!
//! `ipstack` answers a SYN at once (with a SYN-ACK). Without this, a program saw each direct
//! connection open before LinkFuse had dialed it: a port check always said "open", and a
//! closed port looked like a connection that then closed. So the bare SYN (SYN without ACK)
//! of a new direct connection is held here while LinkFuse dials the destination:
//! - connected: the held SYN goes to the stack, which answers it like a fresh one. The flow
//!   then takes the dialed connection ([`PreDial::take`]) instead of dialing again.
//! - refused (or another error that is not a time-out): the program gets a reset.
//! - timed out: nothing is sent, so the program sees a timeout, as without LinkFuse.
//!
//! Windows sends the SYN again while it waits (after about 1 s, then 2 s more). Those retries
//! are dropped, so each connection is dialed once. After a time-out, the connection's SYNs are
//! dropped for [`TIMED_OUT_HOLD`]. IPv4 and IPv6 are handled alike.
//!
//! `max_connections` still caps outbound connections: a dial takes a connection slot before it
//! starts, the flow then keeps that same slot ([`Claimed`]), and a refused, timed-out or
//! unclaimed dial gives it back. With no slot free, nothing is dialed and the program gets a
//! reset.
//!
//! SYNs to LinkFuse's own addresses (its subnet, and the DNS server 198.18.0.2) go to the stack
//! as before. Tunnel flows never reach the stack, so they never come here.

use crate::dns::ADAPTER_DNS;
use crate::flows::in_net;
use crate::splitter::TCP;
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use linkfuse_core::{Dialed, LinkTable, Target};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;

/// How long a dialed connection waits for the stack to accept it. Then it is closed.
pub(crate) const UNCLAIMED_CLOSE: Duration = Duration::from_secs(10);
/// How long a connection whose dial timed out drops its program's SYNs, from the time-out on.
pub(crate) const TIMED_OUT_HOLD: Duration = Duration::from_secs(30);
/// Most connections known here at once (dialing, dialed, or timed out). A new one beyond this
/// has its SYN dropped (the program sends it again).
pub(crate) const MAX_WAITING: usize = 1024;

/// How a dial ended.
pub(crate) enum DialOutcome<S = Dialed> {
    Connected(S),
    /// The destination refused, or another error that is not a time-out: the program gets a
    /// reset.
    Refused,
    /// Nothing is sent: the program times out.
    TimedOut,
}

/// A dial in progress.
pub(crate) type DialFuture<S = Dialed> = Pin<Box<dyn Future<Output = DialOutcome<S>> + Send>>;
type DialFn<S> = Box<dyn Fn(SocketAddr) -> DialFuture<S> + Send + Sync>;

/// The outcome of a real dial (`LinkTable::dial`) for `dst`.
pub(crate) fn outcome(dst: SocketAddr, dialed: io::Result<Dialed>) -> DialOutcome {
    match dialed {
        Ok(d) => DialOutcome::Connected(d),
        Err(e) => {
            tracing::debug!(%dst, error = %e, "system-mode TCP connect failed");
            if e.kind() == io::ErrorKind::TimedOut { DialOutcome::TimedOut } else { DialOutcome::Refused }
        }
    }
}

impl PreDial {
    /// The pre-dialer of whole-system mode: it dials with `table.dial(.., timeout)`, the same
    /// dial a flow made before.
    pub(crate) fn for_table(
        table: Arc<LinkTable>,
        timeout: Duration,
        own_net: (Ipv4Addr, u8),
        limits: Arc<Semaphore>,
        stack: mpsc::Sender<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> PreDial {
        let dial = move |dst: SocketAddr| -> DialFuture {
            let table = Arc::clone(&table);
            Box::pin(async move { outcome(dst, table.dial(&Target::Addr(dst), timeout).await) })
        };
        PreDial::new(dial, own_net, limits, stack, replies)
    }
}

/// What became of a SYN given to [`PreDial::on_syn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SynStep {
    /// The first SYN of a connection: kept until its dial is done.
    Hold,
    /// A retry while the dial runs or after it timed out, or no room: gone.
    Drop,
    /// No connection slot is free (`max_connections`): not dialed, the program got a reset.
    Refuse,
}

/// A dialed connection and its connection slot (one of `max_connections`). The flow keeps the
/// slot for as long as it relays.
pub(crate) struct Claimed<S = Dialed> {
    pub(crate) stream: S,
    pub(crate) permit: OwnedSemaphorePermit,
}

/// A connection: the program's address and port, and the destination.
type Key = (SocketAddr, SocketAddr);

enum State<S> {
    Dialing,
    /// Dialed; the held SYN went to the stack, and the flow has not taken it yet.
    Ready(Claimed<S>),
    /// The flow took it. Kept until [`UNCLAIMED_CLOSE`] after the dial, so a retry of the same
    /// SYN that crossed the stack's answer is not dialed again.
    Taken,
    /// The dial timed out: SYNs are dropped until then.
    TimedOut(Instant),
}

struct Entry<S> {
    /// Tells this connection from a later one on the same ports.
    id: u64,
    /// The first sequence number of its SYN.
    isn: u32,
    /// When its first SYN came.
    started: Instant,
    state: State<S>,
}

struct Waiting<S> {
    entries: HashMap<Key, Entry<S>>,
    next_id: u64,
}

impl<S> Waiting<S> {
    /// Removes `key`'s entry if it is still connection `id`, and returns it (the caller drops it
    /// after the lock).
    fn remove(&mut self, key: Key, id: u64) -> Option<Entry<S>> {
        match self.entries.get(&key) {
            Some(e) if e.id == id => self.entries.remove(&key),
            _ => None,
        }
    }
}

/// The lock's content, also when a panic poisoned it (every change is short and leaves it whole).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Holds the SYN of each new direct TCP connection until LinkFuse has dialed it (see the
/// module's doc). Dropping it stops the dials that still run.
pub(crate) struct PreDial<S = Dialed> {
    dial: DialFn<S>,
    /// The adapter's subnet: never dialed here.
    own_net: (Ipv4Addr, u8),
    /// The connection slots (`max_connections`), shared with the stack's other flows. A dial
    /// takes one before it starts; the flow then keeps it.
    limits: Arc<Semaphore>,
    /// To the stack (the held SYN).
    stack: mpsc::Sender<Vec<u8>>,
    /// To the adapter writer (resets).
    replies: mpsc::Sender<Vec<u8>>,
    waiting: Arc<Mutex<Waiting<S>>>,
    /// One task per dial. They hold no reference to this, so dropping it aborts them.
    tasks: Mutex<JoinSet<()>>,
}

impl<S> std::fmt::Debug for PreDial<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreDial").field("own_net", &self.own_net).finish_non_exhaustive()
    }
}

impl<S: Send + 'static> PreDial<S> {
    /// `dial` connects to a destination (in whole-system mode `LinkTable::dial`, so the
    /// destination policy and link racing apply). `own_net` is the adapter's subnet. Each dial
    /// takes one of `limits`' permits. Held SYNs go to `stack`, resets to `replies` (the adapter
    /// writer).
    pub(crate) fn new(
        dial: impl Fn(SocketAddr) -> DialFuture<S> + Send + Sync + 'static,
        own_net: (Ipv4Addr, u8),
        limits: Arc<Semaphore>,
        stack: mpsc::Sender<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        PreDial {
            dial: Box::new(dial),
            own_net,
            limits,
            stack,
            replies,
            waiting: Arc::new(Mutex::new(Waiting { entries: HashMap::new(), next_id: 0 })),
            tasks: Mutex::new(JoinSet::new()),
        }
    }

    /// Whether `pkt`, on its way to the stack, is the bare SYN of a direct connection. Then
    /// this keeps it ([`PreDial::on_syn`]: held or dropped) and the caller sends nothing.
    /// `false` for everything else, and for SYNs to LinkFuse's own addresses: send it on.
    pub(crate) fn takes_syn(&self, pkt: &[u8], now: Instant) -> bool {
        let Some((src, dst, _)) = bare_syn(pkt) else { return false };
        if self.is_own(dst.ip()) {
            return false;
        }
        self.on_syn(src, dst, pkt.to_vec(), now);
        true
    }

    fn is_own(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => v4 == ADAPTER_DNS || in_net(v4, self.own_net.0, self.own_net.1),
            IpAddr::V6(_) => false,
        }
    }

    /// A SYN from `src` to `dst`. The first one starts the dial and is held. Retries while it
    /// runs, or until the flow took it, are dropped, and so are SYNs for [`TIMED_OUT_HOLD`]
    /// after the dial timed out. A SYN with another first sequence number after the flow took
    /// its connection is a new connection on the same ports.
    ///
    /// A dial takes a connection slot first. With none free (`max_connections` reached), nothing
    /// is dialed and the program gets a reset at once: it fails fast, as in 0.6, where the stack
    /// answered and then dropped the connection, instead of waiting for retries that may never
    /// find a free slot.
    pub(crate) fn on_syn(&self, src: SocketAddr, dst: SocketAddr, syn: Vec<u8>, now: Instant) -> SynStep {
        let key = (src, dst);
        let isn = bare_syn(&syn).map_or(0, |(_, _, isn)| isn);
        let mut w = lock(&self.waiting);
        if let Some(e) = w.entries.get(&key) {
            let retry = match e.state {
                State::Dialing | State::Ready(_) => true,
                State::Taken => e.isn == isn,
                State::TimedOut(until) => now < until,
            };
            if retry {
                return SynStep::Drop;
            }
            // Taken or timed out: it holds no connection.
            w.entries.remove(&key);
        }
        if w.entries.len() >= MAX_WAITING {
            // Those only save a second dial: make room for one that waits.
            w.entries.retain(|_, e| !matches!(e.state, State::Taken | State::TimedOut(_)));
            if w.entries.len() >= MAX_WAITING {
                return SynStep::Drop;
            }
        }
        let Ok(permit) = Arc::clone(&self.limits).try_acquire_owned() else {
            drop(w);
            tracing::warn!("system mode connection limit reached; refusing a new TCP connection");
            self.send_reset(&syn);
            return SynStep::Refuse;
        };
        let id = w.next_id;
        w.next_id += 1;
        w.entries.insert(key, Entry { id, isn, started: now, state: State::Dialing });
        drop(w);

        let dial = (self.dial)(dst);
        let job = Job {
            key,
            id,
            syn,
            permit,
            waiting: Arc::clone(&self.waiting),
            stack: self.stack.clone(),
            replies: self.replies.clone(),
        };
        let mut tasks = lock(&self.tasks);
        while tasks.try_join_next().is_some() {} // forget finished dials
        tasks.spawn(job.run(dial));
        SynStep::Hold
    }

    fn send_reset(&self, syn: &[u8]) {
        send_reset(&self.replies, syn);
    }

    /// The dialed connection from `src` to `dst` with its connection slot, once: the stack
    /// accepted its SYN. `None` when there is none (not dialed here, closed unclaimed, or taken
    /// already).
    pub(crate) fn take(&self, src: SocketAddr, dst: SocketAddr) -> Option<Claimed<S>> {
        let mut w = lock(&self.waiting);
        let e = w.entries.get_mut(&(src, dst))?;
        match std::mem::replace(&mut e.state, State::Taken) {
            State::Ready(claimed) => Some(claimed),
            other => {
                e.state = other;
                None
            }
        }
    }
}

/// Answers a SYN with a reset (to the adapter writer; dropped if it is full: the program's next
/// SYN gets one). The builders the adapter reader uses for its own refusals.
fn send_reset(replies: &mpsc::Sender<Vec<u8>>, syn: &[u8]) {
    let reset = if crate::v6block::is_ipv6(syn) { crate::v6block::reject(syn) } else { crate::v6block::reject_v4_tcp(syn) };
    if let Some(reset) = reset {
        let _ = replies.try_send(reset);
    }
}

/// One dial, and what follows it. Its connection slot is given back when it ends, unless the
/// flow took it with the connection.
struct Job<S> {
    key: Key,
    id: u64,
    syn: Vec<u8>,
    permit: OwnedSemaphorePermit,
    waiting: Arc<Mutex<Waiting<S>>>,
    stack: mpsc::Sender<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
}

impl<S: Send + 'static> Job<S> {
    async fn run(self, dial: DialFuture<S>) {
        let begun = tokio::time::Instant::now();
        match dial.await {
            DialOutcome::Connected(stream) => {
                let claimed = Claimed { stream, permit: self.permit };
                let unused = {
                    let mut w = lock(&self.waiting);
                    match w.entries.get_mut(&self.key) {
                        Some(e) if e.id == self.id => {
                            e.state = State::Ready(claimed);
                            None
                        }
                        _ => Some(claimed),
                    }
                };
                if unused.is_some() {
                    return; // closed here, outside the lock
                }
                // Ready before the SYN goes: the stack's accept takes the connection.
                if self.stack.send(self.syn).await.is_ok() {
                    tokio::time::sleep(UNCLAIMED_CLOSE).await;
                }
                let gone = lock(&self.waiting).remove(self.key, self.id);
                drop(gone); // an unclaimed connection closes here, and gives its slot back
            }
            DialOutcome::Refused => {
                let gone = lock(&self.waiting).remove(self.key, self.id);
                drop(gone);
                drop(self.permit);
                send_reset(&self.replies, &self.syn);
            }
            DialOutcome::TimedOut => {
                {
                    let mut w = lock(&self.waiting);
                    if let Some(e) = w.entries.get_mut(&self.key).filter(|e| e.id == self.id) {
                        e.state = State::TimedOut(e.started + begun.elapsed() + TIMED_OUT_HOLD);
                    }
                }
                drop(self.permit);
            }
        }
    }
}

/// The SYN, RST and ACK flags in a TCP header's 14th byte.
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// The program's address, the destination and the first sequence number of a bare SYN (SYN
/// without ACK or RST), IPv4 or IPv6. `None` for anything else, a fragment too. A quick look
/// at the bytes comes first: most packets to the stack are not SYNs.
fn bare_syn(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, u32)> {
    let flags_at = match pkt.first()? >> 4 {
        4 if *pkt.get(9)? == TCP => Some(usize::from(pkt[0] & 0x0f) * 4 + 13),
        6 if *pkt.get(6)? == TCP => Some(40 + 13),
        // IPv6 with extension headers: the full read below decides.
        6 => None,
        _ => return None,
    };
    if flags_at.and_then(|at| pkt.get(at)).is_some_and(|f| f & (SYN | ACK | RST) != SYN) {
        return None;
    }
    let sliced = SlicedPacket::from_ip(pkt).ok()?;
    if sliced.is_ip_payload_fragmented() {
        return None;
    }
    let Some(TransportSlice::Tcp(tcp)) = &sliced.transport else { return None };
    if !tcp.syn() || tcp.ack() || tcp.rst() {
        return None;
    }
    let (src, dst): (IpAddr, IpAddr) = match &sliced.net {
        Some(NetSlice::Ipv4(ip)) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
        Some(NetSlice::Ipv6(ip)) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
        _ => return None,
    };
    Some((SocketAddr::new(src, tcp.source_port()), SocketAddr::new(dst, tcp.destination_port()), tcp.sequence_number()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datapath::{Dispatch, LookupQueue, TunnelSend};
    use crate::splitter::{Splitter, SplitterConfig};
    use crate::tunnel::TunnelDown;
    use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
    use linkfuse_core::config::{TunnelConfig, TunnelMode};
    use linkfuse_core::{LiveRules, TunnelRules};
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const APP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    const SITE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const OWN_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 30);
    const ISN: u32 = 1_000;

    /// A SYN from the program's port `sport` to `dst`, with the first sequence number `isn`.
    fn syn_to(sport: u16, dst: SocketAddr, isn: u32) -> Vec<u8> {
        let mut v = Vec::new();
        match dst {
            SocketAddr::V4(d) => PacketBuilder::ipv4(APP.octets(), d.ip().octets(), 64)
                .tcp(sport, d.port(), isn, 64_240)
                .syn()
                .write(&mut v, &[])
                .expect("build"),
            SocketAddr::V6(d) => PacketBuilder::ipv6(V6_APP.octets(), d.ip().octets(), 64)
                .tcp(sport, d.port(), isn, 64_240)
                .syn()
                .write(&mut v, &[])
                .expect("build"),
        }
        v
    }

    const V6_APP: Ipv6Addr = Ipv6Addr::new(0xfd4c, 0x696e, 0x6b46, 0, 0, 0, 0, 1);

    fn src(sport: u16) -> SocketAddr {
        SocketAddr::from((APP, sport))
    }

    fn site(port: u16) -> SocketAddr {
        SocketAddr::from((SITE, port))
    }

    /// A dialed connection in the tests: counts how many were closed (dropped).
    #[derive(Debug)]
    struct Stream(Arc<AtomicUsize>);

    impl Drop for Stream {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// What the fake dialer does: after `after`, connect, refuse, or time out.
    #[derive(Debug, Clone, Copy)]
    enum Plan {
        Connect,
        Refuse,
        TimeOut,
    }

    /// A pre-dialer with a fake dialer, and the ends it sends to.
    struct Rig {
        predial: PreDial<Stream>,
        dials: Arc<Mutex<Vec<SocketAddr>>>,
        closed: Arc<AtomicUsize>,
        /// The connection slots (`max_connections`).
        limits: Arc<Semaphore>,
        stack: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Receiver<Vec<u8>>,
    }

    impl Rig {
        fn new(plan: Plan, after: Duration) -> Rig {
            Rig::with_slots(plan, after, 4096)
        }

        /// With `slots` connection slots.
        fn with_slots(plan: Plan, after: Duration, slots: usize) -> Rig {
            let limits = Arc::new(Semaphore::new(slots));
            let (stack_tx, stack) = mpsc::channel(16);
            let (replies_tx, replies) = mpsc::channel(16);
            let dials = Arc::new(Mutex::new(Vec::new()));
            let closed = Arc::new(AtomicUsize::new(0));
            let (d, c) = (Arc::clone(&dials), Arc::clone(&closed));
            let predial = PreDial::new(
                move |dst| {
                    d.lock().expect("lock").push(dst);
                    let c = Arc::clone(&c);
                    Box::pin(async move {
                        tokio::time::sleep(after).await;
                        match plan {
                            Plan::Connect => DialOutcome::Connected(Stream(c)),
                            Plan::Refuse => DialOutcome::Refused,
                            Plan::TimeOut => DialOutcome::TimedOut,
                        }
                    })
                },
                OWN_NET,
                Arc::clone(&limits),
                stack_tx,
                replies_tx,
            );
            Rig { predial, dials, closed, limits, stack, replies }
        }

        fn dials(&self) -> usize {
            self.dials.lock().expect("lock").len()
        }

        fn stack_got(&mut self) -> Vec<Vec<u8>> {
            std::iter::from_fn(|| self.stack.try_recv().ok()).collect()
        }

        fn replies_got(&mut self) -> Vec<Vec<u8>> {
            std::iter::from_fn(|| self.replies.try_recv().ok()).collect()
        }
    }

    /// Lets the paused clock run on by `d` (the spawned dials run meanwhile).
    async fn wait(d: Duration) {
        tokio::time::sleep(d).await;
    }

    const fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[tokio::test(start_paused = true)]
    async fn syn_is_held_until_the_dial_connects() {
        let mut rig = Rig::new(Plan::Connect, secs(2));
        let base = Instant::now();
        let syn = syn_to(50_000, site(443), ISN);
        assert_eq!(rig.predial.on_syn(src(50_000), site(443), syn.clone(), base), SynStep::Hold);
        assert_eq!(rig.dials(), 1);
        wait(Duration::from_millis(1_900)).await;
        assert!(rig.stack_got().is_empty(), "no answer while the dial runs");
        assert!(rig.predial.take(src(50_000), site(443)).is_none(), "nothing to take yet");
        wait(Duration::from_millis(200)).await;
        assert_eq!(rig.stack_got(), vec![syn], "the held SYN goes to the stack once connected");
        assert!(rig.replies_got().is_empty());
        let claimed = rig.predial.take(src(50_000), site(443));
        assert!(claimed.is_some(), "the flow takes the dialed connection");
        assert!(rig.predial.take(src(50_000), site(443)).is_none(), "only once");
        assert!(rig.predial.take(src(50_001), site(443)).is_none(), "another connection has none");
        assert_eq!(rig.closed.load(Ordering::SeqCst), 0);
    }

    /// The reset in `pkt`: (its TCP flags show RST, its ports, its acknowledgment number).
    fn reset_of(pkt: &[u8]) -> (bool, u16, u16, u32) {
        let sliced = SlicedPacket::from_ip(pkt).expect("a packet");
        let Some(TransportSlice::Tcp(tcp)) = sliced.transport else { panic!("not TCP") };
        (tcp.rst(), tcp.source_port(), tcp.destination_port(), tcp.acknowledgment_number())
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_dial_answers_with_a_reset() {
        let mut rig = Rig::new(Plan::Refuse, Duration::from_millis(50));
        let base = Instant::now();
        let syn = syn_to(50_000, site(81), ISN);
        assert_eq!(rig.predial.on_syn(src(50_000), site(81), syn, base), SynStep::Hold);
        wait(Duration::from_millis(100)).await;
        let replies = rig.replies_got();
        assert_eq!(replies.len(), 1, "one reset");
        assert_eq!(reset_of(&replies[0]), (true, 81, 50_000, ISN + 1), "a reset for the SYN, back to the program");
        let sliced = SlicedPacket::from_ip(&replies[0]).expect("a packet");
        let Some(NetSlice::Ipv4(ip)) = sliced.net else { panic!("IPv4") };
        assert_eq!((ip.header().source_addr(), ip.header().destination_addr()), (SITE, APP));
        assert!(rig.stack_got().is_empty(), "the stack never sees it");
        assert!(rig.predial.take(src(50_000), site(81)).is_none());

        // Windows sends the SYN again after a reset: each try is dialed, as each would reach
        // the server without LinkFuse.
        let again = syn_to(50_000, site(81), ISN);
        assert_eq!(rig.predial.on_syn(src(50_000), site(81), again, base + secs(1)), SynStep::Hold);
        wait(Duration::from_millis(100)).await;
        assert_eq!((rig.dials(), rig.replies_got().len()), (2, 1));

        // IPv6: the same, with an IPv6 reset.
        let v6: SocketAddr = "[2001:db8::7]:81".parse().expect("addr");
        let v6_src = SocketAddr::from((V6_APP, 50_002));
        let syn = syn_to(50_002, v6, ISN);
        assert!(rig.predial.takes_syn(&syn, base + secs(2)));
        wait(Duration::from_millis(100)).await;
        let replies = rig.replies_got();
        assert_eq!(replies.len(), 1, "one IPv6 reset");
        assert!(crate::v6block::is_ipv6(&replies[0]));
        assert_eq!(reset_of(&replies[0]), (true, 81, 50_002, ISN + 1));
        assert!(rig.predial.take(v6_src, v6).is_none());
        assert!(rig.stack_got().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_timed_out_dial_sends_nothing_and_drops_retries_for_30s() {
        let mut rig = Rig::new(Plan::TimeOut, secs(10));
        // The same moment on both clocks: `base` for the SYNs, `start` for the paused timers.
        let (base, start) = (Instant::now(), tokio::time::Instant::now());
        let (from, to) = (src(50_000), site(81));
        let syn = || syn_to(50_000, site(81), ISN);
        assert_eq!(rig.predial.on_syn(from, to, syn(), base), SynStep::Hold);
        // Windows' retries while the dial runs (at 1 s and 3 s), then after it timed out (at
        // 10 s), within 30 s of the time-out: all dropped.
        for at in [1, 3, 11, 13, 39] {
            tokio::time::sleep_until(start + secs(at)).await;
            assert_eq!(rig.predial.on_syn(from, to, syn(), base + secs(at)), SynStep::Drop, "at {at} s");
        }
        assert_eq!(rig.dials(), 1, "one dial in total");
        assert!(rig.stack_got().is_empty(), "no answer");
        assert!(rig.replies_got().is_empty(), "no reset");
        assert!(rig.predial.take(from, to).is_none());
        // 30 s after the time-out, a SYN is a new try.
        tokio::time::sleep_until(start + secs(41)).await;
        assert_eq!(rig.predial.on_syn(from, to, syn(), base + secs(41)), SynStep::Hold);
        assert_eq!(rig.dials(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn retries_while_dialing_start_no_second_dial() {
        let mut rig = Rig::new(Plan::Connect, Duration::from_millis(1_500));
        let base = Instant::now();
        let (from, to) = (src(50_000), site(443));
        let syn = syn_to(50_000, site(443), ISN);
        assert_eq!(rig.predial.on_syn(from, to, syn.clone(), base), SynStep::Hold);
        wait(Duration::from_millis(500)).await;
        assert_eq!(rig.predial.on_syn(from, to, syn.clone(), base + Duration::from_millis(500)), SynStep::Drop);
        wait(Duration::from_millis(500)).await;
        assert_eq!(rig.predial.on_syn(from, to, syn.clone(), base + secs(1)), SynStep::Drop);
        assert_eq!(rig.dials(), 1);
        wait(secs(1)).await;
        assert_eq!(rig.stack_got(), vec![syn.clone()], "one SYN reaches the stack");
        // Connected, not yet taken: a late retry is dropped too.
        assert_eq!(rig.predial.on_syn(from, to, syn.clone(), base + secs(2)), SynStep::Drop);
        let stream = rig.predial.take(from, to).expect("dialed").stream;
        // Taken: a retry of the same SYN that crossed the stack's answer is still dropped...
        assert_eq!(rig.predial.on_syn(from, to, syn, base + secs(3)), SynStep::Drop);
        assert_eq!(rig.dials(), 1);
        assert!(rig.stack_got().is_empty());
        // ...but a new connection on the same ports (another first sequence number) is dialed.
        let new = syn_to(50_000, site(443), ISN + 99_999);
        assert_eq!(rig.predial.on_syn(from, to, new, base + secs(4)), SynStep::Hold);
        assert_eq!(rig.dials(), 2);
        // Other connections are their own.
        let other = syn_to(50_001, site(443), ISN);
        assert_eq!(rig.predial.on_syn(src(50_001), to, other, base + secs(4)), SynStep::Hold);
        assert_eq!(rig.dials(), 3);
        drop(stream);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unclaimed_stream_closes_after_10s() {
        let mut rig = Rig::new(Plan::Connect, Duration::ZERO);
        let base = Instant::now();
        let (from, to) = (src(50_000), site(443));
        assert_eq!(rig.predial.on_syn(from, to, syn_to(50_000, site(443), ISN), base), SynStep::Hold);
        wait(Duration::from_millis(10)).await;
        assert_eq!(rig.stack_got().len(), 1);
        wait(Duration::from_millis(9_900)).await;
        assert_eq!(rig.closed.load(Ordering::SeqCst), 0, "still waiting at 9.9 s");
        wait(Duration::from_millis(200)).await;
        assert_eq!(rig.closed.load(Ordering::SeqCst), 1, "closed at 10 s");
        assert!(rig.predial.take(from, to).is_none(), "gone");

        // A taken stream is the flow's: the timer leaves it alone.
        let (from, to) = (src(50_001), site(443));
        assert_eq!(rig.predial.on_syn(from, to, syn_to(50_001, site(443), ISN), base + secs(11)), SynStep::Hold);
        wait(Duration::from_millis(10)).await;
        let stream = rig.predial.take(from, to).expect("dialed").stream;
        wait(secs(20)).await;
        assert_eq!(rig.closed.load(Ordering::SeqCst), 1, "the taken one is still open");
        drop(stream);
        assert_eq!(rig.closed.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_predial_stops_its_dials() {
        let rig = Rig::new(Plan::Connect, secs(5));
        assert_eq!(rig.predial.on_syn(src(50_000), site(443), syn_to(50_000, site(443), ISN), Instant::now()), SynStep::Hold);
        let Rig { predial, closed, limits, mut stack, .. } = rig;
        let free = limits.available_permits();
        drop(predial);
        // The aborted dial is dropped on the runtime's next turn.
        wait(secs(6)).await;
        assert_eq!(limits.available_permits(), free + 1, "its slot is free again");
        assert!(stack.try_recv().is_err(), "the dial was stopped");
        assert_eq!(closed.load(Ordering::SeqCst), 0, "it never connected");
    }

    /// A tunnel that counts what it is sent.
    #[derive(Default)]
    struct CountingTunnel(AtomicUsize);

    impl TunnelSend for CountingTunnel {
        fn send(&self, _pkt: &[u8]) -> Result<(), TunnelDown> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A dispatcher with fake ends, see [`dispatch`].
    struct Ends {
        d: Dispatch,
        tunnel: Arc<CountingTunnel>,
        stack: mpsc::Receiver<Vec<u8>>,
        /// Kept so the unanswered lookup queue stays full rather than closed.
        _lookups: Box<dyn Send>,
    }

    /// A dispatcher in tunnel `mode` (the tunnel up) that uses `predial`.
    fn dispatch(mode: TunnelMode, predial: Arc<PreDial>) -> Ends {
        let rules = Arc::new(LiveRules::new(TunnelRules::new(&TunnelConfig { mode, ..TunnelConfig::default() })));
        let splitter = Splitter::new(
            Arc::clone(&rules),
            Box::new(|_| Vec::new()),
            Box::new(|| true),
            SplitterConfig { server: None, own_net: OWN_NET, udp_idle: secs(60) },
        );
        let (stack_tx, stack_rx) = mpsc::channel(16);
        let (replies, _) = mpsc::channel(16);
        let (dns, _) = mpsc::channel(16);
        let tunnel = Arc::new(CountingTunnel::default());
        // Full: a flow that would wait for its program is decided at once.
        let (lookups, rx) = LookupQueue::unanswered();
        let d = Dispatch {
            forgotten_tcp: splitter.forgotten_tcp_count(),
            splitter: Arc::new(Mutex::new(splitter)),
            rules,
            tunnel: tunnel.clone(),
            stack: stack_tx,
            replies,
            dns,
            lookups,
            predial: Some(predial),
        };
        Ends { d, tunnel, stack: stack_rx, _lookups: Box::new(rx) }
    }

    /// A real-typed pre-dialer whose dials never end, and its dial count.
    fn counting_predial() -> (Arc<PreDial>, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        let (stack, _) = mpsc::channel(16);
        let (replies, _) = mpsc::channel(16);
        let predial = PreDial::new(
            move |_| {
                c.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::pending())
            },
            OWN_NET,
            Arc::new(Semaphore::new(16)),
            stack,
            replies,
        );
        (Arc::new(predial), count)
    }

    #[tokio::test(start_paused = true)]
    async fn own_and_tunnel_syns_are_not_predialed() {
        let now = Instant::now();
        let (predial, dials) = counting_predial();
        // LinkFuse's own addresses: the DNS server 198.18.0.2, and the rest of its subnet.
        for dst in [SocketAddr::from(([198, 18, 0, 2], 53)), SocketAddr::from(([198, 18, 0, 3], 443))] {
            assert!(!predial.takes_syn(&syn_to(50_000, dst, ISN), now), "{dst}");
        }
        // Not a new connection: an ACK, a SYN-ACK, a reset, UDP.
        let mut v = Vec::new();
        PacketBuilder::ipv4(APP.octets(), SITE.octets(), 64).tcp(50_000, 443, ISN, 64_240).ack(5).write(&mut v, &[1]).expect("build");
        assert!(!predial.takes_syn(&v, now), "ACK");
        let mut v = Vec::new();
        PacketBuilder::ipv4(APP.octets(), SITE.octets(), 64).tcp(50_000, 443, ISN, 64_240).syn().ack(5).write(&mut v, &[]).expect("build");
        assert!(!predial.takes_syn(&v, now), "SYN-ACK");
        let mut v = Vec::new();
        PacketBuilder::ipv4(APP.octets(), SITE.octets(), 64).tcp(50_000, 443, ISN, 64_240).syn().rst().write(&mut v, &[]).expect("build");
        assert!(!predial.takes_syn(&v, now), "SYN with RST");
        let mut v = Vec::new();
        PacketBuilder::ipv4(APP.octets(), SITE.octets(), 64).udp(50_000, 443).write(&mut v, &[1]).expect("build");
        assert!(!predial.takes_syn(&v, now), "UDP");
        assert!(!predial.takes_syn(&[0x45, 0, 0], now), "cut short");
        assert_eq!(dials.load(Ordering::SeqCst), 0);
        // A direct connection's SYN is held.
        assert!(predial.takes_syn(&syn_to(50_000, site(443), ISN), now));
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        // Through the dispatcher: a tunnel flow's SYN goes to the tunnel, not dialed here...
        let (predial, dials) = counting_predial();
        let mut e = dispatch(TunnelMode::All, predial);
        assert!(e.d.ipv4(&syn_to(50_010, site(443), ISN), now).await);
        assert_eq!((e.tunnel.0.load(Ordering::SeqCst), dials.load(Ordering::SeqCst)), (1, 0));
        assert!(e.stack.try_recv().is_err());
        // ...and a DNS question over TCP to 198.18.0.2 reaches the stack at once.
        let dns = syn_to(50_011, SocketAddr::from(([198, 18, 0, 2], 53)), ISN);
        assert!(e.d.ipv4(&dns, now).await);
        assert_eq!(e.stack.try_recv().expect("to the stack"), dns);
        assert_eq!(dials.load(Ordering::SeqCst), 0);

        // A direct flow's SYN, with the mode Off (past the splitter) or not, is held.
        for mode in [TunnelMode::Off, TunnelMode::OnlyListed] {
            let (predial, dials) = counting_predial();
            let mut e = dispatch(mode, predial);
            assert!(e.d.ipv4(&syn_to(50_020, site(443), ISN), now).await);
            assert_eq!((e.tunnel.0.load(Ordering::SeqCst), dials.load(Ordering::SeqCst)), (0, 1), "{mode:?}");
            assert!(e.stack.try_recv().is_err(), "{mode:?}: held");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn at_the_connection_limit_no_dial_starts_and_the_program_gets_a_reset() {
        let mut rig = Rig::with_slots(Plan::Refuse, secs(1), 1);
        let base = Instant::now();
        assert_eq!(rig.predial.on_syn(src(50_000), site(443), syn_to(50_000, site(443), ISN), base), SynStep::Hold);
        assert_eq!(rig.limits.available_permits(), 0, "the dial holds the only slot");
        // No slot: not dialed, a reset at once.
        assert_eq!(rig.predial.on_syn(src(50_001), site(443), syn_to(50_001, site(443), ISN), base), SynStep::Refuse);
        assert_eq!(rig.dials(), 1);
        let replies = rig.replies_got();
        assert_eq!(replies.len(), 1);
        assert_eq!(reset_of(&replies[0]), (true, 443, 50_001, ISN + 1));
        assert!(rig.predial.take(src(50_001), site(443)).is_none());
        // Its next SYN, once the slot is free, is dialed.
        wait(Duration::from_millis(1_100)).await;
        assert_eq!(rig.replies_got().len(), 1, "the first dial's refusal");
        assert_eq!(rig.limits.available_permits(), 1);
        assert_eq!(rig.predial.on_syn(src(50_001), site(443), syn_to(50_001, site(443), ISN), base + secs(2)), SynStep::Hold);
        assert_eq!(rig.dials(), 2);
        assert!(rig.stack_got().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_permit_is_released_when_a_dial_is_refused_times_out_or_is_never_claimed() {
        let base = Instant::now();
        for plan in [Plan::Refuse, Plan::TimeOut] {
            let rig = Rig::with_slots(plan, secs(1), 1);
            assert_eq!(rig.predial.on_syn(src(50_000), site(81), syn_to(50_000, site(81), ISN), base), SynStep::Hold);
            assert_eq!(rig.limits.available_permits(), 0, "{plan:?}: held while dialing");
            wait(Duration::from_millis(1_100)).await;
            assert_eq!(rig.limits.available_permits(), 1, "{plan:?}: free after the dial");
        }
        // Dialed but never claimed: held until it closes at 10 s.
        let rig = Rig::with_slots(Plan::Connect, Duration::ZERO, 1);
        let start = tokio::time::Instant::now();
        assert_eq!(rig.predial.on_syn(src(50_000), site(443), syn_to(50_000, site(443), ISN), base), SynStep::Hold);
        tokio::time::sleep_until(start + Duration::from_millis(9_900)).await;
        assert_eq!(rig.limits.available_permits(), 0, "the dialed connection holds it");
        tokio::time::sleep_until(start + Duration::from_millis(10_100)).await;
        assert_eq!(rig.limits.available_permits(), 1, "closed unclaimed: free");
        // Claimed: the slot goes with the connection, and is free when the flow drops it.
        assert_eq!(rig.predial.on_syn(src(50_001), site(443), syn_to(50_001, site(443), ISN), base + secs(11)), SynStep::Hold);
        wait(Duration::from_millis(10)).await;
        let claimed = rig.predial.take(src(50_001), site(443)).expect("dialed");
        wait(secs(20)).await;
        assert_eq!(rig.limits.available_permits(), 0, "the flow has it, past the 10 s");
        drop(claimed);
        assert_eq!(rig.limits.available_permits(), 1);
    }

    #[test]
    fn only_a_timed_out_dial_leaves_the_program_without_an_answer() {
        let to = site(81);
        let timed_out = |kind: io::ErrorKind| matches!(outcome(to, Err(kind.into())), DialOutcome::TimedOut);
        assert!(timed_out(io::ErrorKind::TimedOut));
        // Refused, blocked by the destination policy, no link up, unreachable: a reset.
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotConnected,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
        ] {
            assert!(matches!(outcome(to, Err(kind.into())), DialOutcome::Refused), "{kind:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_table_drops_new_syns_but_makes_room_from_timed_out_ones() {
        let mut rig = Rig::new(Plan::TimeOut, secs(1));
        let base = Instant::now();
        for port in 0..MAX_WAITING as u16 {
            let p = 10_000 + port;
            assert_eq!(rig.predial.on_syn(src(p), site(81), syn_to(p, site(81), ISN), base), SynStep::Hold);
        }
        // Every one is still dialing: no room.
        assert_eq!(rig.predial.on_syn(src(60_000), site(81), syn_to(60_000, site(81), ISN), base), SynStep::Drop);
        assert_eq!(rig.dials(), MAX_WAITING);
        // They timed out: those make room.
        wait(secs(2)).await;
        assert_eq!(rig.predial.on_syn(src(60_000), site(81), syn_to(60_000, site(81), ISN), base + secs(2)), SynStep::Hold);
        assert_eq!(rig.dials(), MAX_WAITING + 1);
        assert!(rig.stack_got().is_empty() && rig.replies_got().is_empty());
    }
}
