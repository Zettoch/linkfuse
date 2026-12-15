//! Direct TCP connections are answered only after the dial (whole-system mode).
//!
//! `ipstack` answers a SYN at once (with a SYN-ACK). Without this, a program saw each direct
//! connection open before LinkFuse had dialed it: a port check always said "open", and a
//! closed port looked like a connection that then closed. So the bare SYN (SYN without ACK)
//! of a new direct connection is held here while LinkFuse dials the destination:
//! - connected: the held SYN goes to the stack, which answers it like a fresh one. The flow
//!   then takes the dialed connection ([`PreDial::take`]) instead of dialing again.
//! - refused (or another error that is not a time-out): the program gets a reset.
//! - timed out: nothing is sent, so the program sees a timeout, as without LinkFuse. A dial
//!   that failed only after a whole connect timeout counts as timed out too (see [`outcome`]).
//!
//! Windows sends the SYN again while it waits (after 1 s, then after longer and longer waits).
//! Those retries are dropped, so each connection is dialed once. After a time-out, the
//! connection's SYNs are dropped for [`TIMED_OUT_HOLD`]. A SYN is held for at most
//! [`MAX_HOLD`]: Windows gives up on a connection soon after. IPv4 and IPv6 are handled alike.
//!
//! `max_connections` still caps outbound connections: a dial takes a connection slot before it
//! starts, the flow then keeps that same slot ([`Claimed`]), and a refused, timed-out or
//! unclaimed dial gives it back. So a slot is held while a connection is dialed, and while a
//! dialed one waits for the stack to hand it to a flow (at most [`UNCLAIMED_CLOSE`]). With no
//! slot free, nothing is dialed and the program gets a reset.
//!
//! SYNs to LinkFuse's own addresses (its subnet, and the DNS server 198.18.0.2) go to the stack
//! as before. Tunnel flows never reach the stack, so they never come here.

use crate::datapath::DropLog;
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
/// The longest a SYN is held for its dial; then the dial counts as timed out. Windows gives up
/// on a connection after some 20-30 s with its usual settings, and would only reset a later
/// answer. With the default connect timeout (10 s, and `LinkTable::dial` takes at most twice
/// that) the default dial ends by then; a longer `connect_timeout_secs` is cut to it.
pub(crate) const MAX_HOLD: Duration = Duration::from_secs(20);

/// How a dial ended.
pub(crate) enum DialOutcome<S = Dialed> {
    Connected(S),
    /// The destination refused, or another error that is not a time-out (see [`outcome`]): the
    /// program gets a reset.
    Refused,
    /// Nothing is sent: the program times out.
    TimedOut,
}

/// A dial in progress.
pub(crate) type DialFuture<S = Dialed> = Pin<Box<dyn Future<Output = DialOutcome<S>> + Send>>;
type DialFn<S> = Box<dyn Fn(SocketAddr) -> DialFuture<S> + Send + Sync>;

/// The outcome of a real dial (`LinkTable::dial`) for `dst`. `ran_out`: the dial took at least
/// one whole connect timeout.
///
/// A time-out is `TimedOut`. After `ran_out`, any other error is `TimedOut` too, except a
/// refusal. The dial gives the last attempt's error, and an attempt over another link may have
/// failed in another way after one timed out (to a destination, an attempt is one address over
/// one link, and only a time-out takes the whole connect timeout). A refusal comes from the
/// destination itself, so it is always `Refused`.
pub(crate) fn outcome(dst: SocketAddr, dialed: io::Result<Dialed>, ran_out: bool) -> DialOutcome {
    match dialed {
        Ok(d) => DialOutcome::Connected(d),
        Err(e) => {
            tracing::debug!(%dst, error = %e, "system-mode TCP connect failed");
            let timed_out = e.kind() == io::ErrorKind::TimedOut
                || (ran_out && e.kind() != io::ErrorKind::ConnectionRefused);
            if timed_out { DialOutcome::TimedOut } else { DialOutcome::Refused }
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
            Box::pin(async move {
                let begun = tokio::time::Instant::now();
                let dialed = table.dial(&Target::Addr(dst), timeout).await;
                outcome(dst, dialed, begun.elapsed() >= timeout)
            })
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
    /// Makes room for one more (see [`PreDial::on_syn`]). `false`: every one is still dialing or
    /// waits for its flow.
    fn make_room(&mut self, now: Instant) -> bool {
        self.entries.retain(|_, e| match e.state {
            State::Taken => false,
            State::TimedOut(until) => now < until,
            State::Dialing | State::Ready(_) => true,
        });
        if self.entries.len() < MAX_WAITING {
            return true;
        }
        let held = self.entries.iter().filter_map(|(k, e)| match e.state {
            State::TimedOut(until) => Some((until, *k)),
            _ => None,
        });
        let Some((_, first)) = held.min() else { return false };
        self.entries.remove(&first);
        true
    }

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
    /// SYNs refused for want of a slot, for a rate-limited warning.
    refusals: Mutex<DropLog>,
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
            refusals: Mutex::new(DropLog::default()),
            tasks: Mutex::new(JoinSet::new()),
        }
    }

    /// Whether `pkt`, on its way to the stack, is the bare SYN of a direct connection. Then
    /// this keeps it ([`PreDial::on_syn`]: held, dropped, or refused with a reset) and the caller
    /// sends nothing. `false` for everything else, and for SYNs to LinkFuse's own addresses:
    /// send it on.
    pub(crate) fn takes_syn(&self, pkt: &[u8], now: Instant) -> bool {
        let Some((src, dst, isn)) = bare_syn(pkt) else { return false };
        if self.is_own(dst.ip()) {
            return false;
        }
        self.on_syn(src, dst, isn, pkt.to_vec(), now);
        true
    }

    fn is_own(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => v4 == ADAPTER_DNS || in_net(v4, self.own_net.0, self.own_net.1),
            IpAddr::V6(_) => false,
        }
    }

    /// The SYN `syn` from `src` to `dst`, with the first sequence number `isn`. The first one
    /// starts the dial and is held. Retries while it runs, or until the flow took it, are
    /// dropped, and so are SYNs for [`TIMED_OUT_HOLD`] after the dial timed out. A SYN with
    /// another first sequence number after the flow took its connection is a new connection on
    /// the same ports.
    ///
    /// A dial takes a connection slot first. With none free (`max_connections` reached), nothing
    /// is dialed and the program gets a reset at once: it fails fast, as in 0.6, where the stack
    /// answered and then dropped the connection, instead of waiting for retries that may never
    /// find a free slot. The warning about it comes at most every 10 s, with the count since the
    /// last one; the others are at debug level.
    ///
    /// With [`MAX_WAITING`] connections known, room is made first from those that hold nothing:
    /// taken by their flow, or past their hold after a time-out. Then from the one whose hold
    /// ends first (a retry of it is dialed again, which beats refusing new connections for up
    /// to 30 s). With every one still dialing, the SYN is dropped.
    pub(crate) fn on_syn(&self, src: SocketAddr, dst: SocketAddr, isn: u32, syn: Vec<u8>, now: Instant) -> SynStep {
        let key = (src, dst);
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
        let Ok(permit) = Arc::clone(&self.limits).try_acquire_owned() else {
            drop(w);
            match lock(&self.refusals).note(now) {
                Some(refused) => {
                    tracing::warn!(refused, "system mode connection limit reached; refusing a new TCP connection");
                }
                None => tracing::debug!("system mode connection limit reached; refusing a new TCP connection"),
            }
            self.send_reset(&syn);
            return SynStep::Refuse;
        };
        // Only with a slot: a SYN refused anyway takes no held connection's place.
        if w.entries.len() >= MAX_WAITING && !w.make_room(now) {
            drop(w);
            drop(permit);
            return SynStep::Drop;
        }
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
    let reset = if crate::v6block::is_ipv6(syn) {
        crate::v6block::reject(syn)
    } else {
        crate::v6block::reject_v4_tcp(syn)
    };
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
        // Dropping the dial stops it.
        match tokio::time::timeout(MAX_HOLD, dial).await.unwrap_or(DialOutcome::TimedOut) {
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

/// The IPv6 next-header values of extension headers that a TCP header may follow: hop-by-hop
/// options, routing, fragment, destination options, authentication, mobility, HIP and shim6.
const V6_EXTENSIONS: [u8; 8] = [0, 43, 44, 60, 51, 135, 139, 140];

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
        6 if V6_EXTENSIONS.contains(pkt.get(6)?) => None,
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

    /// The program's address for a connection to `dst` (IPv4 or IPv6, like `syn_to`).
    fn src_of(sport: u16, dst: SocketAddr) -> SocketAddr {
        match dst {
            SocketAddr::V4(_) => src(sport),
            SocketAddr::V6(_) => SocketAddr::from((V6_APP, sport)),
        }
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
        /// Connect to port 443, time out on other ports.
        ConnectTo443,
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
                            Plan::ConnectTo443 if dst.port() == 443 => DialOutcome::Connected(Stream(c)),
                            Plan::Refuse => DialOutcome::Refused,
                            Plan::TimeOut | Plan::ConnectTo443 => DialOutcome::TimedOut,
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

        /// The program's SYN from port `sport` to `dst`, with the first sequence number `isn`.
        fn syn(&self, sport: u16, dst: SocketAddr, isn: u32, now: Instant) -> SynStep {
            self.predial.on_syn(src_of(sport, dst), dst, isn, syn_to(sport, dst, isn), now)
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
        assert_eq!(rig.predial.on_syn(src(50_000), site(443), ISN, syn.clone(), base), SynStep::Hold);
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
        assert_eq!(rig.predial.on_syn(src(50_000), site(81), ISN, syn, base), SynStep::Hold);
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
        assert_eq!(rig.predial.on_syn(src(50_000), site(81), ISN, again, base + secs(1)), SynStep::Hold);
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
        assert_eq!(rig.predial.on_syn(from, to, ISN, syn(), base), SynStep::Hold);
        // Windows' retries while the dial runs (at 1 s and 3 s), then after it timed out (at
        // 10 s), within 30 s of the time-out: all dropped.
        for at in [1, 3, 11, 13, 39] {
            tokio::time::sleep_until(start + secs(at)).await;
            assert_eq!(rig.predial.on_syn(from, to, ISN, syn(), base + secs(at)), SynStep::Drop, "at {at} s");
        }
        assert_eq!(rig.dials(), 1, "one dial in total");
        assert!(rig.stack_got().is_empty(), "no answer");
        assert!(rig.replies_got().is_empty(), "no reset");
        assert!(rig.predial.take(from, to).is_none());
        // 30 s after the time-out, a SYN is a new try.
        tokio::time::sleep_until(start + secs(41)).await;
        assert_eq!(rig.predial.on_syn(from, to, ISN, syn(), base + secs(41)), SynStep::Hold);
        assert_eq!(rig.dials(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn retries_while_dialing_start_no_second_dial() {
        let mut rig = Rig::new(Plan::Connect, Duration::from_millis(1_500));
        let base = Instant::now();
        let (from, to) = (src(50_000), site(443));
        let syn = syn_to(50_000, site(443), ISN);
        assert_eq!(rig.predial.on_syn(from, to, ISN, syn.clone(), base), SynStep::Hold);
        wait(Duration::from_millis(500)).await;
        assert_eq!(rig.predial.on_syn(from, to, ISN, syn.clone(), base + Duration::from_millis(500)), SynStep::Drop);
        wait(Duration::from_millis(500)).await;
        assert_eq!(rig.predial.on_syn(from, to, ISN, syn.clone(), base + secs(1)), SynStep::Drop);
        assert_eq!(rig.dials(), 1);
        wait(secs(1)).await;
        assert_eq!(rig.stack_got(), vec![syn.clone()], "one SYN reaches the stack");
        // Connected, not yet taken: a late retry is dropped too.
        assert_eq!(rig.predial.on_syn(from, to, ISN, syn.clone(), base + secs(2)), SynStep::Drop);
        let stream = rig.predial.take(from, to).expect("dialed").stream;
        // Taken: a retry of the same SYN that crossed the stack's answer is still dropped...
        assert_eq!(rig.predial.on_syn(from, to, ISN, syn, base + secs(3)), SynStep::Drop);
        assert_eq!(rig.dials(), 1);
        assert!(rig.stack_got().is_empty());
        // ...but a new connection on the same ports (another first sequence number) is dialed.
        let new = syn_to(50_000, site(443), ISN + 99_999);
        assert_eq!(rig.predial.on_syn(from, to, ISN + 99_999, new, base + secs(4)), SynStep::Hold);
        assert_eq!(rig.dials(), 2);
        // Other connections are their own.
        let other = syn_to(50_001, site(443), ISN);
        assert_eq!(rig.predial.on_syn(src(50_001), to, ISN, other, base + secs(4)), SynStep::Hold);
        assert_eq!(rig.dials(), 3);
        drop(stream);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unclaimed_stream_closes_after_10s() {
        let mut rig = Rig::new(Plan::Connect, Duration::ZERO);
        let base = Instant::now();
        let (from, to) = (src(50_000), site(443));
        assert_eq!(rig.syn(50_000, site(443), ISN, base), SynStep::Hold);
        wait(Duration::from_millis(10)).await;
        assert_eq!(rig.stack_got().len(), 1);
        wait(Duration::from_millis(9_900)).await;
        assert_eq!(rig.closed.load(Ordering::SeqCst), 0, "still waiting at 9.9 s");
        wait(Duration::from_millis(200)).await;
        assert_eq!(rig.closed.load(Ordering::SeqCst), 1, "closed at 10 s");
        assert!(rig.predial.take(from, to).is_none(), "gone");

        // A taken stream is the flow's: the timer leaves it alone.
        let (from, to) = (src(50_001), site(443));
        assert_eq!(rig.syn(50_001, site(443), ISN, base + secs(11)), SynStep::Hold);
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
        assert_eq!(rig.syn(50_000, site(443), ISN, Instant::now()), SynStep::Hold);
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
        fn send(&self, _pkt: &[u8], _: linkfuse_core::Treatment) -> Result<(), TunnelDown> {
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
        let cfg = TunnelConfig { mode, ..TunnelConfig::default() };
        let rules = Arc::new(LiveRules::new(TunnelRules::new(&cfg, &Default::default(), &Default::default())));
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
        let tcp = || PacketBuilder::ipv4(APP.octets(), SITE.octets(), 64).tcp(50_000, 443, ISN, 64_240);
        let mut v = Vec::new();
        tcp().ack(5).write(&mut v, &[1]).expect("build");
        assert!(!predial.takes_syn(&v, now), "ACK");
        let mut v = Vec::new();
        tcp().syn().ack(5).write(&mut v, &[]).expect("build");
        assert!(!predial.takes_syn(&v, now), "SYN-ACK");
        let mut v = Vec::new();
        tcp().syn().rst().write(&mut v, &[]).expect("build");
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
        assert_eq!(rig.syn(50_000, site(443), ISN, base), SynStep::Hold);
        assert_eq!(rig.limits.available_permits(), 0, "the dial holds the only slot");
        // No slot: not dialed, a reset at once.
        assert_eq!(rig.syn(50_001, site(443), ISN, base), SynStep::Refuse);
        assert_eq!(rig.dials(), 1);
        let replies = rig.replies_got();
        assert_eq!(replies.len(), 1);
        assert_eq!(reset_of(&replies[0]), (true, 443, 50_001, ISN + 1));
        assert!(rig.predial.take(src(50_001), site(443)).is_none());
        // Its next SYN, once the slot is free, is dialed.
        wait(Duration::from_millis(1_100)).await;
        assert_eq!(rig.replies_got().len(), 1, "the first dial's refusal");
        assert_eq!(rig.limits.available_permits(), 1);
        assert_eq!(rig.syn(50_001, site(443), ISN, base + secs(2)), SynStep::Hold);
        assert_eq!(rig.dials(), 2);
        assert!(rig.stack_got().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_permit_is_released_when_a_dial_is_refused_times_out_or_is_never_claimed() {
        let base = Instant::now();
        for plan in [Plan::Refuse, Plan::TimeOut] {
            let rig = Rig::with_slots(plan, secs(1), 1);
            assert_eq!(rig.syn(50_000, site(81), ISN, base), SynStep::Hold);
            assert_eq!(rig.limits.available_permits(), 0, "{plan:?}: held while dialing");
            wait(Duration::from_millis(1_100)).await;
            assert_eq!(rig.limits.available_permits(), 1, "{plan:?}: free after the dial");
        }
        // Dialed but never claimed: held until it closes at 10 s.
        let rig = Rig::with_slots(Plan::Connect, Duration::ZERO, 1);
        let start = tokio::time::Instant::now();
        assert_eq!(rig.syn(50_000, site(443), ISN, base), SynStep::Hold);
        tokio::time::sleep_until(start + Duration::from_millis(9_900)).await;
        assert_eq!(rig.limits.available_permits(), 0, "the dialed connection holds it");
        tokio::time::sleep_until(start + Duration::from_millis(10_100)).await;
        assert_eq!(rig.limits.available_permits(), 1, "closed unclaimed: free");
        // Claimed: the slot goes with the connection, and is free when the flow drops it.
        assert_eq!(rig.syn(50_001, site(443), ISN, base + secs(11)), SynStep::Hold);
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
        let timed_out = |kind: io::ErrorKind, ran_out: bool| {
            matches!(outcome(to, Err(kind.into()), ran_out), DialOutcome::TimedOut)
        };
        assert!(timed_out(io::ErrorKind::TimedOut, false));
        assert!(timed_out(io::ErrorKind::TimedOut, true));
        // Refused, blocked by the destination policy, no link up, unreachable: a reset.
        let others = [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotConnected,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::AddrNotAvailable,
        ];
        for kind in others.into_iter().chain([io::ErrorKind::ConnectionRefused]) {
            assert!(!timed_out(kind, false), "{kind:?}");
        }
        // After a whole connect timeout, an attempt timed out, and another link's attempt then
        // failed in another way: the honest answer is a timeout. A refusal is still a reset.
        for kind in others {
            assert!(timed_out(kind, true), "{kind:?} after a time-out");
        }
        assert!(!timed_out(io::ErrorKind::ConnectionRefused, true));
    }

    /// How many connections the pre-dialer knows now.
    fn known(rig: &Rig) -> usize {
        lock(&rig.predial.waiting).entries.len()
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_table_makes_room_from_taken_and_expired_connections_first() {
        // Port 443 connects after 1 s, port 81 times out after 1 s.
        let mut rig = Rig::new(Plan::ConnectTo443, secs(1));
        let (base, start) = (Instant::now(), tokio::time::Instant::now());
        // One connection a flow takes, and the rest that time out.
        assert_eq!(rig.syn(10_000, site(443), ISN, base), SynStep::Hold);
        for p in 10_001..10_000 + MAX_WAITING as u16 {
            assert_eq!(rig.syn(p, site(81), ISN, base), SynStep::Hold);
        }
        // Every one is still dialing: no room.
        assert_eq!(rig.syn(60_000, site(81), ISN, base), SynStep::Drop);
        assert_eq!(rig.dials(), MAX_WAITING);
        tokio::time::sleep_until(start + secs(2)).await;
        let _flow = rig.predial.take(src(10_000), site(443)).expect("dialed");
        // Room from the taken one. The timed-out ones stay: their retries are still dropped.
        assert_eq!(rig.syn(60_000, site(81), ISN, base + secs(2)), SynStep::Hold);
        assert_eq!(rig.syn(10_001, site(81), ISN, base + secs(2)), SynStep::Drop, "still in its hold");
        assert_eq!(rig.dials(), MAX_WAITING + 1);

        // Full of time-outs in their hold: a new connection still gets room, from the one whose
        // hold ends first. Better one retry dialed again than no new connections for 30 s.
        tokio::time::sleep_until(start + secs(4)).await;
        assert_eq!(rig.syn(60_001, site(81), ISN, base + secs(4)), SynStep::Hold);
        assert_eq!(rig.dials(), MAX_WAITING + 2);
        assert_eq!(known(&rig), MAX_WAITING, "only one made room");
        assert_eq!(rig.syn(60_000, site(81), ISN, base + secs(4)), SynStep::Drop, "a later hold stays");

        // Once their hold is over (31 s), all of those make room at once.
        tokio::time::sleep_until(start + secs(32)).await;
        assert_eq!(rig.syn(60_002, site(81), ISN, base + secs(32)), SynStep::Hold);
        assert_eq!(known(&rig), 3, "60_000 and 60_001 (still held) and 60_002");
        assert_eq!(rig.stack_got().len(), 1, "only the connection to port 443");
        assert!(rig.replies_got().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_syn_refused_for_want_of_a_slot_makes_no_room_in_a_full_table() {
        let mut rig = Rig::new(Plan::TimeOut, secs(1));
        let (base, start) = (Instant::now(), tokio::time::Instant::now());
        for p in 10_000..10_000 + MAX_WAITING as u16 {
            assert_eq!(rig.syn(p, site(81), ISN, base), SynStep::Hold);
        }
        // All of them timed out and are in their hold; then every slot is taken.
        tokio::time::sleep_until(start + secs(2)).await;
        let free = rig.limits.available_permits();
        let _all = Arc::clone(&rig.limits).try_acquire_many_owned(u32::try_from(free).expect("count")).expect("slots");
        // Refused (a reset): no held connection lost its place for it.
        assert_eq!(rig.syn(60_000, site(81), ISN, base + secs(2)), SynStep::Refuse);
        assert_eq!(known(&rig), MAX_WAITING);
        assert_eq!(rig.replies_got().len(), 1);
        assert_eq!(rig.dials(), MAX_WAITING);
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_syn_waits_at_most_20_s_for_its_dial() {
        // Windows gives up on a connection after some 20-30 s: a dial that ends later is no use.
        const HOLD: Duration = secs(20);
        let mut rig = Rig::with_slots(Plan::Connect, secs(25), 1);
        let (base, start) = (Instant::now(), tokio::time::Instant::now());
        assert_eq!(rig.syn(50_000, site(443), ISN, base), SynStep::Hold);
        tokio::time::sleep_until(start + HOLD - Duration::from_millis(100)).await;
        assert_eq!(rig.limits.available_permits(), 0, "still dialing");
        tokio::time::sleep_until(start + HOLD + Duration::from_millis(100)).await;
        assert_eq!(rig.limits.available_permits(), 1, "given up: the slot is free");
        tokio::time::sleep_until(start + secs(30)).await;
        assert!(rig.stack_got().is_empty(), "never answered");
        assert!(rig.replies_got().is_empty(), "no reset: the program sees a timeout");
        assert_eq!(rig.closed.load(Ordering::SeqCst), 0, "the dial stopped before it connected");
        // As after any time-out, Windows' retries are dropped for 30 s.
        assert_eq!(rig.syn(50_000, site(443), ISN, base + secs(30)), SynStep::Drop);
        assert_eq!(rig.dials(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_connection_limit_warning_comes_once_per_10_s_with_a_count() {
        let log = crate::testlog::record();
        let rig = Rig::with_slots(Plan::Connect, secs(1), 0);
        let base = Instant::now();
        // The first refusal warns at once; the next ones within 10 s only at debug level.
        for (port, at) in [(50_000, 0), (50_000, 1), (50_000, 3), (50_001, 9), (50_002, 10), (50_003, 11)] {
            assert_eq!(rig.syn(port, site(443), ISN, base + secs(at)), SynStep::Refuse, "at {at} s");
        }
        let warned = log.matching(tracing::Level::WARN, "connection limit reached");
        assert_eq!(warned.len(), 2, "{warned:?}");
        assert!(warned[0].ends_with("refused=1"), "{warned:?}");
        assert!(warned[1].ends_with("refused=4"), "the three in between are counted: {warned:?}");
        assert_eq!(log.matching(tracing::Level::DEBUG, "connection limit reached").len(), 4);
        assert_eq!(rig.dials(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_replaced_before_its_dial_ends_closes_the_dialed_one() {
        // Nothing replaces a connection that is dialing today; this guards the path that closes
        // a dial nobody waits for any more.
        let mut rig = Rig::with_slots(Plan::Connect, secs(1), 1);
        let base = Instant::now();
        let (from, to) = (src(50_000), site(443));
        assert_eq!(rig.syn(50_000, site(443), ISN, base), SynStep::Hold);
        lock(&rig.predial.waiting).entries.get_mut(&(from, to)).expect("known").id = u64::MAX;
        wait(Duration::from_millis(1_100)).await;
        assert_eq!(rig.closed.load(Ordering::SeqCst), 1, "closed at once");
        assert_eq!(rig.limits.available_permits(), 1, "its slot is free");
        assert!(rig.stack_got().is_empty(), "its SYN never goes to the stack");
        assert!(rig.predial.take(from, to).is_none(), "the other connection has nothing to take");
    }

    /// `pkt` (IPv6) with a hop-by-hop options header and a destination options header (8 bytes
    /// each) in front of its payload.
    fn behind_v6_extensions(pkt: &[u8]) -> Vec<u8> {
        let mut p = pkt[..40].to_vec();
        p.extend_from_slice(&[60, 0, 1, 4, 0, 0, 0, 0]); // hop-by-hop, then destination options
        p.extend_from_slice(&[pkt[6], 0, 1, 4, 0, 0, 0, 0]); // destination options, then TCP
        p.extend_from_slice(&pkt[40..]);
        p[6] = 0;
        let len = u16::from_be_bytes([p[4], p[5]]) + 16;
        p[4..6].copy_from_slice(&len.to_be_bytes());
        p
    }

    #[test]
    fn an_ipv6_syn_behind_extension_headers_is_found_and_other_ipv6_is_not() {
        let v6: SocketAddr = "[2001:db8::7]:443".parse().expect("addr");
        let syn = behind_v6_extensions(&syn_to(50_000, v6, ISN));
        assert_eq!(bare_syn(&syn), Some((src_of(50_000, v6), v6, ISN)));
        assert_eq!(bare_syn(&syn_to(50_000, v6, ISN)), Some((src_of(50_000, v6), v6, ISN)));
        // UDP, ICMPv6, "no next header": no SYN, with or without extension headers in front.
        let mut udp = Vec::new();
        PacketBuilder::ipv6(V6_APP.octets(), [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7], 64)
            .udp(50_000, 443)
            .write(&mut udp, &[1])
            .expect("build");
        assert_eq!(bare_syn(&udp), None);
        assert_eq!(bare_syn(&behind_v6_extensions(&udp)), None);
        for next in [58, 59, 50] {
            let mut other = syn_to(50_000, v6, ISN);
            other[6] = next;
            assert_eq!(bare_syn(&other), None, "next header {next}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_ipv6_syn_behind_extension_headers_waits_for_its_dial() {
        let mut rig = Rig::new(Plan::Connect, secs(1));
        let v6: SocketAddr = "[2001:db8::7]:443".parse().expect("addr");
        let syn = behind_v6_extensions(&syn_to(50_000, v6, ISN));
        assert!(rig.predial.takes_syn(&syn, Instant::now()));
        assert_eq!(rig.dials(), 1);
        assert!(rig.stack_got().is_empty(), "held");
        wait(Duration::from_millis(1_100)).await;
        assert_eq!(rig.stack_got(), vec![syn], "then to the stack, as it came");
        assert!(rig.predial.take(src_of(50_000, v6), v6).is_some());
    }

}
