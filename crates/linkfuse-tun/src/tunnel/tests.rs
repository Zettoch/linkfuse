//! Tunnel client tests against the real server core, in-process.
//!
//! Two loopback addresses stand in for two links: 127.0.0.2 ("home", no cap) and 127.0.0.3
//! ("phone", with a daily cap). A shim between the client and its sockets can drop all
//! datagrams of one link (both ways), break every open socket, and counts what each link sent.
//!
//! Time is tokio's paused clock, and it only moves when a test steps it. A blocking task holds
//! back tokio's automatic time jumps for the whole test, and after each step the test waits a
//! little real time, so the loopback datagrams of that step arrive before time moves on. The
//! server runs on the same paused clock, so the one-way delays its stamps give are those of
//! the shim.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use linkfuse_core::{Config, Link, LinkKind, LinkTable, Treatment, link::LinkAddrs};
use linkfuse_server::testing::{FakeDeviceHandle, fake_device};
use linkfuse_server::{DEFAULT_CLIENT_INNER, ServerConfig};
use linkfuse_wire::control::{Control, Features, PlanEntry, ReportEntry, TimedEntry};
use linkfuse_wire::frame::{Flags, Header, Kind};
use linkfuse_wire::keys::StaticKeypair;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::*;

const HOME: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const PHONE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const CLIENT_INNER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const PUBLIC: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

// ---------------------------------------------------------------------------------------------
// The shim.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ShimState {
    /// Links whose datagrams are lost, both ways.
    dropped: Mutex<HashSet<Ipv4Addr>>,
    /// Datagrams of a kind byte that are lost on their way to the client on a link.
    lost_incoming: Mutex<HashSet<(Ipv4Addr, u8)>>,
    /// Links that lose datagrams at random, both ways: (percent, state of the generator).
    random_loss: Mutex<HashMap<Ipv4Addr, (u64, u64)>>,
    /// Datagrams lost by `lost_incoming` or `random_loss`: (on the way out, on the way in).
    lost: (AtomicUsize, AtomicUsize),
    /// Datagrams sent per link and kind byte (dropped ones included).
    sent: Mutex<HashMap<(Ipv4Addr, u8), usize>>,
    /// Sockets opened so far.
    opened: AtomicUsize,
    /// Sockets open now (not yet dropped).
    live: AtomicUsize,
    /// Sends the system refused with `WouldBlock`.
    would_block: AtomicUsize,
    serial: AtomicU64,
    /// Every datagram sent, in order (dropped ones included).
    log: Mutex<Vec<Sent>>,
    /// UDP payload bytes that reached the client, per link.
    received: Mutex<HashMap<Ipv4Addr, u64>>,
    /// Answer every handshake init with forged responses that carry its session id.
    forge_resp: AtomicBool,
    /// Where to put datagrams that "arrive" on a link's current socket.
    injectors: Mutex<HashMap<Ipv4Addr, UnboundedSender<Vec<u8>>>>,
    /// The next this many `PathActive` datagrams are lost (on any link).
    lose_path_actives: AtomicUsize,
    /// Links whose sends the system refuses with `WouldBlock` (a full socket buffer).
    refused: Mutex<HashSet<Ipv4Addr>>,
    /// Links whose sends the system refuses with `WSAENOBUFS` (Windows has no buffer left).
    no_buffers: Mutex<HashSet<Ipv4Addr>>,
    /// Handshake responses on these links reach the client this much later.
    slow_responses: Mutex<HashMap<Ipv4Addr, Duration>>,
    /// Datagrams of these kinds that the client sends are lost (a 0.7 server drops `Control`).
    lost_kinds: Mutex<HashSet<u8>>,
    /// Datagrams of these kinds that the client sends on these links are lost.
    lost_on_link: Mutex<HashSet<(Ipv4Addr, u8)>>,
    /// The sockets of these links fail from now on.
    failed_links: Mutex<HashSet<Ipv4Addr>>,
    /// What the client sends on these links leaves this much later.
    delays: Mutex<HashMap<Ipv4Addr, Duration>>,
    /// Every datagram that reached the client: its link, kind and flags.
    arrived: Mutex<Vec<(Ipv4Addr, u8, u8)>>,
    /// Datagrams of these kinds that would reach the client are kept in `held` instead.
    held_kinds: Mutex<HashSet<u8>>,
    held: Mutex<Vec<(Ipv4Addr, Vec<u8>)>>,
    /// Keep-alives' answers on these links reach the client this much later.
    late_answers: Mutex<HashMap<Ipv4Addr, Duration>>,
    /// The way out of these links has a speed and a queue.
    lines: Mutex<HashMap<Ipv4Addr, Line>>,
}

/// The way out of a link: a speed, and a queue in front of it.
#[derive(Debug)]
struct Line {
    bps: u64,
    /// The longest queue, as time. What comes when it is full is lost.
    buffer: Duration,
    /// When it has sent all it took.
    free: Instant,
    /// The queue that each datagram found.
    queues: Vec<Duration>,
}

impl Line {
    /// How long a datagram of `len` bytes sent now takes. `None`: it is lost.
    fn take(&mut self, len: usize) -> Option<Duration> {
        let now = Instant::now();
        let queue = self.free.saturating_duration_since(now);
        self.queues.push(queue);
        if queue > self.buffer {
            return None;
        }
        let time = queue + Duration::from_nanos(len as u64 * 8 * 1_000_000_000 / self.bps);
        self.free = now + time;
        Some(time)
    }
}

#[derive(Debug, Clone, Copy)]
struct Sent {
    at: Instant,
    ip: Ipv4Addr,
    kind: u8,
    session: u32,
    len: usize,
    flags: u8,
    counter: u64,
}

#[derive(Debug, Clone)]
struct ShimNet {
    state: Arc<ShimState>,
    /// Sockets with a serial below this value are broken.
    broken: Arc<watch::Sender<u64>>,
}

impl ShimNet {
    fn new() -> ShimNet {
        ShimNet {
            state: Arc::new(ShimState::default()),
            broken: Arc::new(watch::channel(0).0),
        }
    }

    fn drop_link(&self, ip: Ipv4Addr, drop: bool) {
        let mut d = self.state.dropped.lock().expect("lock");
        if drop {
            d.insert(ip);
        } else {
            d.remove(&ip);
        }
    }

    fn sent(&self, ip: Ipv4Addr, kind: Kind) -> usize {
        let sent = self.state.sent.lock().expect("lock");
        sent.get(&(ip, kind as u8)).copied().unwrap_or(0)
    }

    fn handshakes(&self) -> usize {
        self.sent(HOME, Kind::HandshakeInit) + self.sent(PHONE, Kind::HandshakeInit)
    }

    fn opened(&self) -> usize {
        self.state.opened.load(Ordering::SeqCst)
    }

    fn would_block(&self) -> usize {
        self.state.would_block.load(Ordering::SeqCst)
    }

    fn live(&self) -> usize {
        self.state.live.load(Ordering::SeqCst)
    }

    fn log(&self) -> Vec<Sent> {
        self.state.log.lock().expect("lock").clone()
    }

    /// Datagrams sent on all links, of all kinds.
    fn total_sent(&self) -> usize {
        self.state.log.lock().expect("lock").len()
    }

    fn bytes_sent(&self, ip: Ipv4Addr) -> u64 {
        let log = self.state.log.lock().expect("lock");
        log.iter().filter(|s| s.ip == ip).map(|s| s.len as u64).sum()
    }

    fn bytes_received(&self, ip: Ipv4Addr) -> u64 {
        self.state.received.lock().expect("lock").get(&ip).copied().unwrap_or(0)
    }

    fn forge_responses(&self, on: bool) {
        self.state.forge_resp.store(on, Ordering::SeqCst);
    }

    /// Makes `datagram` arrive on the link's current socket, as if the server sent it.
    fn inject(&self, ip: Ipv4Addr, datagram: Vec<u8>) {
        if let Some(tx) = self.state.injectors.lock().expect("lock").get(&ip) {
            let _ = tx.send(datagram);
        }
    }

    /// The session id of the newest transport datagram (data or keep-alive) the client sent.
    fn last_transport_session(&self) -> Option<u32> {
        let log = self.state.log.lock().expect("lock");
        log.iter()
            .rev()
            .find(|s| s.kind == Kind::Keepalive as u8 || s.kind == Kind::Data as u8)
            .map(|s| s.session)
    }

    /// Loses the next `n` `PathActive` datagrams.
    fn lose_path_actives(&self, n: usize) {
        self.state.lose_path_actives.store(n, Ordering::SeqCst);
    }

    /// Path actives still to be lost.
    fn path_actives_to_lose(&self) -> usize {
        self.state.lose_path_actives.load(Ordering::SeqCst)
    }

    /// Sends on `ip` are refused with `WouldBlock` while `on`.
    fn refuse_sends(&self, ip: Ipv4Addr, on: bool) {
        let mut r = self.state.refused.lock().expect("lock");
        if on {
            r.insert(ip);
        } else {
            r.remove(&ip);
        }
    }

    /// Sends on `ip` are refused with `WSAENOBUFS` while `on`.
    fn no_buffers(&self, ip: Ipv4Addr, on: bool) {
        let mut n = self.state.no_buffers.lock().expect("lock");
        if on {
            n.insert(ip);
        } else {
            n.remove(&ip);
        }
    }

    /// Handshake responses on `ip` reach the client `by` later (a phone whose upload is full).
    fn slow_responses(&self, ip: Ipv4Addr, by: Duration) {
        self.state.slow_responses.lock().expect("lock").insert(ip, by);
    }

    /// Datagrams of `kind` that the client sends are lost from now on.
    fn lose_kind(&self, kind: Kind) {
        self.state.lost_kinds.lock().expect("lock").insert(kind as u8);
    }

    /// Datagrams of `kind` that the client sends on `ip` are lost (`on`) or not.
    fn lose_kind_on(&self, ip: Ipv4Addr, kind: Kind, on: bool) {
        let mut lost = self.state.lost_on_link.lock().expect("lock");
        if on {
            lost.insert((ip, kind as u8));
        } else {
            lost.remove(&(ip, kind as u8));
        }
    }

    /// Datagrams of `kind` that reach `ip` are lost (`on`) or not.
    fn lose_incoming(&self, ip: Ipv4Addr, kind: Kind, on: bool) {
        let mut lost = self.state.lost_incoming.lock().expect("lock");
        if on {
            lost.insert((ip, kind as u8));
        } else {
            lost.remove(&(ip, kind as u8));
        }
    }

    /// `ip` loses `percent` of its datagrams from now on, both ways: the same ones every run.
    fn lose_at_random(&self, ip: Ipv4Addr, percent: u64) {
        let seed = 0x9e37_79b9_7f4a_7c15;
        self.state.random_loss.lock().expect("lock").insert(ip, (percent, seed));
    }

    /// How many datagrams were lost on the way out and on the way in.
    fn lost(&self) -> (usize, usize) {
        (self.state.lost.0.load(Ordering::SeqCst), self.state.lost.1.load(Ordering::SeqCst))
    }

    /// Keeps back what reaches the client of `kind` (`on`), or lets it through again.
    fn hold_kind(&self, kind: Kind, on: bool) {
        let mut held = self.state.held_kinds.lock().expect("lock");
        if on {
            held.insert(kind as u8);
        } else {
            held.remove(&(kind as u8));
        }
    }

    /// The datagrams of `kind` held back so far, each with its link.
    fn held(&self, kind: Kind) -> Vec<(Ipv4Addr, Vec<u8>)> {
        let held = self.state.held.lock().expect("lock");
        held.iter().filter(|(_, d)| d.get(1) == Some(&(kind as u8))).cloned().collect()
    }

    /// The flags of each datagram of `kind` that reached the client on `ip`.
    fn arrived(&self, ip: Ipv4Addr, kind: Kind) -> Vec<u8> {
        let arrived = self.state.arrived.lock().expect("lock");
        arrived.iter().filter(|a| a.0 == ip && a.1 == kind as u8).map(|a| a.2).collect()
    }

    /// The datagrams of `kind` the client sent on `ip`.
    fn sent_of(&self, ip: Ipv4Addr, kind: Kind) -> Vec<Sent> {
        self.log().into_iter().filter(|s| s.ip == ip && s.kind == kind as u8).collect()
    }

    /// The sockets of `ip` fail from now on: a waiting receive returns an error at once.
    fn fail_link(&self, ip: Ipv4Addr) {
        self.state.failed_links.lock().expect("lock").insert(ip);
        // Wakes every waiting receive, so it looks again.
        self.broken.send_modify(|_| {});
    }

    /// What the client sends on `ip` leaves `by` later from now on: the link's round trip
    /// grows by `by`.
    fn delay(&self, ip: Ipv4Addr, by: Duration) {
        self.state.delays.lock().expect("lock").insert(ip, by);
    }

    /// The way out of `ip` has this speed from now on, and a queue of at most `buffer`.
    fn line(&self, ip: Ipv4Addr, bps: u64, buffer: Duration) {
        let line = Line { bps, buffer, free: Instant::now(), queues: Vec::new() };
        self.state.lines.lock().expect("lock").insert(ip, line);
    }

    /// The queue that each datagram sent on the line of `ip` found since the last call.
    fn queues(&self, ip: Ipv4Addr) -> Vec<Duration> {
        let mut lines = self.state.lines.lock().expect("lock");
        lines.get_mut(&ip).map(|l| std::mem::take(&mut l.queues)).expect("a line")
    }

    /// The answers to keep-alives on `ip` come `by` later from now on, as behind a full download.
    fn answers_late(&self, ip: Ipv4Addr, by: Duration) {
        self.state.late_answers.lock().expect("lock").insert(ip, by);
    }

    /// Every socket open now fails from now on, the way sockets do after the PC slept.
    fn break_all(&self) {
        let next = self.state.serial.load(Ordering::SeqCst);
        self.broken.send_replace(next);
    }
}

struct ShimSocket {
    inner: Arc<UdpSocket>,
    local: Ipv4Addr,
    serial: u64,
    state: Arc<ShimState>,
    broken: watch::Receiver<u64>,
    forged_tx: UnboundedSender<Vec<u8>>,
    forged_rx: tokio::sync::Mutex<UnboundedReceiver<Vec<u8>>>,
}

impl Drop for ShimSocket {
    fn drop(&mut self) {
        self.state.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ShimSocket {
    fn is_broken(&self) -> bool {
        *self.broken.borrow() > self.serial || self.state.failed_links.lock().expect("lock").contains(&self.local)
    }

    fn is_dropped(&self) -> bool {
        self.state.dropped.lock().expect("lock").contains(&self.local)
    }

    /// Whether the link's random loss takes the next datagram (xorshift).
    fn unlucky(&self) -> bool {
        let mut links = self.state.random_loss.lock().expect("lock");
        links.get_mut(&self.local).is_some_and(|(percent, x)| {
            *x ^= *x << 13;
            *x ^= *x >> 7;
            *x ^= *x << 17;
            *x % 100 < *percent
        })
    }

    /// Whether `d` is lost on its way to the client.
    fn lost_on_the_way_in(&self, d: &[u8]) -> bool {
        let kind = d.get(1).copied().unwrap_or(0);
        let lost = self.state.lost_incoming.lock().expect("lock").contains(&(self.local, kind))
            || self.unlucky();
        if lost {
            self.state.lost.1.fetch_add(1, Ordering::SeqCst);
        }
        lost
    }

    /// Keeps `d` back if its kind is held, or for a while if it is an answer that comes late.
    fn hold(&self, d: &[u8]) -> bool {
        let late = self.state.late_answers.lock().expect("lock").get(&self.local).copied();
        if let Some(by) = late.filter(|_| d.get(1) == Some(&(Kind::Keepalive as u8))) {
            let (tx, d) = (self.forged_tx.clone(), d.to_vec());
            tokio::spawn(async move {
                tokio::time::sleep(by).await;
                let _ = tx.send(d);
            });
            return true;
        }
        let held = d.get(1).is_some_and(|k| self.state.held_kinds.lock().expect("lock").contains(k));
        if held {
            self.state.held.lock().expect("lock").push((self.local, d.to_vec()));
        }
        held
    }

    /// Counts a datagram that reached the client.
    fn note_arrival(&self, d: &[u8]) {
        *self.state.received.lock().expect("lock").entry(self.local).or_default() += d.len() as u64;
        let (kind, flags) = (d.get(1).copied().unwrap_or(0), d.get(3).copied().unwrap_or(0));
        self.state.arrived.lock().expect("lock").push((self.local, kind, flags));
    }
}

fn broken_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the test broke this socket")
}

impl Net for ShimNet {
    type Socket = ShimSocket;

    fn open(&self, local: Ipv4Addr, server: SocketAddr) -> io::Result<ShimSocket> {
        let inner = UdpNet.open(local, server)?;
        self.state.opened.fetch_add(1, Ordering::SeqCst);
        self.state.live.fetch_add(1, Ordering::SeqCst);
        let (forged_tx, forged_rx) = mpsc::unbounded_channel();
        self.state
            .injectors
            .lock()
            .expect("lock")
            .insert(local, forged_tx.clone());
        Ok(ShimSocket {
            inner: Arc::new(inner),
            local,
            serial: self.state.serial.fetch_add(1, Ordering::SeqCst),
            state: self.state.clone(),
            broken: self.broken.subscribe(),
            forged_tx,
            forged_rx: tokio::sync::Mutex::new(forged_rx),
        })
    }
}

impl PathSocket for ShimSocket {
    fn try_send(&self, datagram: &[u8]) -> io::Result<()> {
        if self.is_broken() {
            return Err(broken_pipe());
        }
        let kind = datagram.get(1).copied().unwrap_or(0);
        if self.state.refused.lock().expect("lock").contains(&self.local) {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        if self.state.no_buffers.lock().expect("lock").contains(&self.local) {
            return Err(io::Error::from_raw_os_error(10055));
        }
        let lose_kind = self.state.lost_kinds.lock().expect("lock").contains(&kind)
            || self.state.lost_on_link.lock().expect("lock").contains(&(self.local, kind));
        let unlucky = self.unlucky();
        if unlucky {
            self.state.lost.0.fetch_add(1, Ordering::SeqCst);
        }
        let lose = lose_kind
            || unlucky
            || kind == Kind::PathActive as u8
                && self
                .state
                .lose_path_actives
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
        // Only what really left the socket is counted (a refused send is a `WouldBlock`).
        let result = if self.is_dropped() || lose {
            Ok(())
        } else {
            let line = self.state.lines.lock().expect("lock").get_mut(&self.local).map(|l| l.take(datagram.len()));
            let delay = self.state.delays.lock().expect("lock").get(&self.local).copied();
            let delay = match line {
                Some(None) => return Ok(()),
                Some(Some(late)) => Some(late + delay.unwrap_or_default()),
                None => delay,
            };
            match delay {
                // Late, as on a slower line: the round trip of this link grows by `delay`.
                Some(delay) => {
                    let (sock, d) = (Arc::clone(&self.inner), datagram.to_vec());
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = PathSocket::try_send(&*sock, &d);
                    });
                    Ok(())
                }
                None => PathSocket::try_send(&*self.inner, datagram),
            }
        };
        if let Err(e) = &result {
            if e.kind() == io::ErrorKind::WouldBlock {
                self.state.would_block.fetch_add(1, Ordering::SeqCst);
            }
            return result;
        }
        *self
            .state
            .sent
            .lock()
            .expect("lock")
            .entry((self.local, kind))
            .or_default() += 1;
        let header = Header::parse_flagged(datagram).ok().map(|(h, _)| h);
        let session = header.map_or(0, |h| h.session);
        self.state.log.lock().expect("lock").push(Sent {
            at: Instant::now(),
            ip: self.local,
            kind,
            session,
            len: datagram.len(),
            flags: datagram.get(3).copied().unwrap_or(0),
            counter: header.map_or(0, |h| h.counter),
        });
        if kind == Kind::HandshakeInit as u8 && self.state.forge_resp.load(Ordering::SeqCst) {
            // Wrong answers with the right session id (it is in clear in the init). They
            // reach the client before the server's real answer can.
            let mut random = Vec::new();
            Header::new(Kind::HandshakeResp, session, 0, 0).write(&mut random);
            random.extend_from_slice(&[0x5a; linkfuse_wire::session::HANDSHAKE_RESP_LEN - 16]);
            let mut empty = Vec::new();
            Header::new(Kind::HandshakeResp, session, 0, 0).write(&mut empty);
            let _ = self.forged_tx.send(random);
            let _ = self.forged_tx.send(empty);
        }
        result
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut broken = self.broken.clone();
        let serial = self.serial;
        let (state, local) = (self.state.clone(), self.local);
        let failed = |s: &ShimState, ip| s.failed_links.lock().expect("lock").contains(&ip);
        loop {
            let mut forged = self.forged_rx.lock().await;
            // The arms only decide; the late delivery below waits outside the `select!`.
            let n = tokio::select! {
                biased;
                f = forged.recv() => {
                    if let Some(d) = f {
                        buf[..d.len()].copy_from_slice(&d);
                        return Ok(d.len());
                    }
                    continue;
                }
                got = self.inner.recv(buf) => {
                    let n = got?;
                    if self.is_broken() {
                        return Err(broken_pipe());
                    }
                    if self.is_dropped() || self.lost_on_the_way_in(&buf[..n]) || self.hold(&buf[..n]) {
                        continue;
                    }
                    n
                }
                _ = broken.wait_for(|&b| b > serial || failed(&state, local)) => return Err(broken_pipe()),
            };
            drop(forged);
            let slow = (buf.get(1) == Some(&(Kind::HandshakeResp as u8)))
                .then(|| self.state.slow_responses.lock().expect("lock").get(&self.local).copied())
                .flatten();
            if let Some(by) = slow {
                tokio::time::sleep(by).await;
            }
            self.note_arrival(&buf[..n]);
            return Ok(n);
        }
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        if self.is_broken() {
            return Err(broken_pipe());
        }
        if let Ok(mut forged) = self.forged_rx.try_lock()
            && let Ok(d) = forged.try_recv()
        {
            buf[..d.len()].copy_from_slice(&d);
            return Ok(d.len());
        }
        loop {
            let n = PathSocket::try_recv(&*self.inner, buf)?;
            if self.is_broken() {
                return Err(broken_pipe());
            }
            if !self.is_dropped() && !self.lost_on_the_way_in(&buf[..n]) && !self.hold(&buf[..n]) {
                self.note_arrival(&buf[..n]);
                return Ok(n);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Time.
// ---------------------------------------------------------------------------------------------

/// Holds back tokio's automatic time jumps while it lives (a running blocking task does that).
struct Frozen {
    _hold: std::sync::mpsc::Sender<()>,
}

fn freeze() -> Frozen {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || {
        let _ = rx.recv();
    });
    Frozen { _hold: tx }
}

/// Lets loopback datagrams arrive and be handled, in real time, while the clock stands still.
async fn settle() {
    let _ = tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_micros(1500))).await;
}

// ---------------------------------------------------------------------------------------------
// The server.
// ---------------------------------------------------------------------------------------------

struct Server {
    task: JoinHandle<io::Result<()>>,
    dev: FakeDeviceHandle,
}

fn copy_key(k: &StaticKeypair) -> StaticKeypair {
    StaticKeypair::from_private_base64(&k.private_to_base64()).expect("key")
}

async fn start_server(addr: SocketAddr, key: &StaticKeypair, client: &StaticKeypair) -> (Server, SocketAddr) {
    // After a restart the old socket may take a moment to close.
    let mut socket = None;
    for _ in 0..50 {
        match UdpSocket::bind(addr).await {
            Ok(s) => {
                socket = Some(s);
                break;
            }
            Err(_) => settle().await,
        }
    }
    let socket = socket.expect("bind the server");
    let addr = socket.local_addr().expect("addr");
    let (device, dev) = fake_device();
    let cfg = ServerConfig {
        listen: addr,
        keypair: copy_key(key),
        client: client.public,
        client_inner: DEFAULT_CLIENT_INNER,
        // Answers a measurement of `PUBLIC` at once (0.8). It never touches the network.
        pinger: Some(linkfuse_server::measure::SharedPinger::new(
            linkfuse_server::measure::FakePinger::new(Duration::ZERO).answer(PUBLIC, MEASURED),
        )),
    };
    // On tokio's paused clock, as the client: both ends see the same time.
    let clock = || Instant::now().into_std();
    let task = tokio::spawn(linkfuse_server::testing::run_with_clock(cfg, socket, device, clock));
    (Server { task, dev }, addr)
}

/// A well-formed IPv4 packet carrying `seq`.
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, seq: u32) -> Vec<u8> {
    let mut p = vec![0u8; 24];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&24u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..24].copy_from_slice(&seq.to_be_bytes());
    p
}

fn up_packet(seq: u32) -> Vec<u8> {
    ipv4(CLIENT_INNER, PUBLIC, seq)
}

fn down_packet(seq: u32) -> Vec<u8> {
    ipv4(PUBLIC, CLIENT_INNER, seq)
}

fn seq_of(p: &[u8]) -> u32 {
    let b: [u8; 4] = p.get(20..24).and_then(|b| b.try_into().ok()).expect("a test packet");
    u32::from_be_bytes(b)
}

// ---------------------------------------------------------------------------------------------
// The rig.
// ---------------------------------------------------------------------------------------------

/// The entries of a path report, with times or without.
fn entries_of(report: &Control) -> Vec<ReportEntry> {
    match report {
        Control::PathReport(entries) => entries.clone(),
        Control::TimedReport(entries) => entries.iter().map(|e| e.entry).collect(),
        other => panic!("not a report: {other:?}"),
    }
}

struct Rig {
    // Dropped last, so time stays frozen while the rest shuts down.
    client: Option<TunnelClient>,
    server: Server,
    addr: SocketAddr,
    server_key: StaticKeypair,
    client_key: StaticKeypair,
    net: ShimNet,
    home: Arc<Link>,
    phone: Arc<Link>,
    adapter: mpsc::Receiver<Vec<u8>>,
    _table: Arc<LinkTable>,
    _frozen: Frozen,
}

impl Rig {
    async fn new() -> Rig {
        Rig::build(true).await
    }

    /// `phone_cap`: whether the phone link has a daily cap (a capped standby path gets
    /// keep-alives every 5 s, an uncapped one every second).
    async fn build(phone_cap: bool) -> Rig {
        Rig::build_with(phone_cap, ClientOptions::default(), false).await
    }

    /// `old_server`: the server never sees the client's control messages, as a 0.7 server
    /// drops them unread.
    async fn build_with(phone_cap: bool, options: ClientOptions, old_server: bool) -> Rig {
        let frozen = freeze();
        let server_key = StaticKeypair::generate();
        let client_key = StaticKeypair::generate();
        let (server, addr) =
            start_server("127.0.0.1:0".parse().expect("addr"), &server_key, &client_key).await;
        let table = Arc::new(LinkTable::new(Config::default()));
        let home = table.add_static(
            "home",
            LinkKind::Ethernet,
            LinkAddrs { v4: Some(HOME), v6: None },
            10,
        );
        let phone = table.add_static(
            "phone",
            LinkKind::Usb,
            LinkAddrs { v4: Some(PHONE), v6: None },
            1,
        );
        phone.set_data_cap(phone_cap.then_some(1 << 30));
        let (to_adapter, adapter) = mpsc::channel(1024);
        let net = ShimNet::new();
        if old_server {
            net.lose_kind(Kind::Control);
        }
        let params = TunnelParams {
            server: addr,
            server_key: server_key.public,
            keypair: copy_key(&client_key),
        };
        let client = TunnelClient::start_with_options(
            net.clone(),
            params,
            table.clone(),
            to_adapter,
            Arc::default(),
            options,
        );
        Rig {
            client: Some(client),
            server,
            addr,
            server_key,
            client_key,
            net,
            home,
            phone,
            adapter,
            _table: table,
            _frozen: frozen,
        }
    }

    fn client(&self) -> &TunnelClient {
        self.client.as_ref().expect("client")
    }

    fn state(&self) -> TunnelState {
        self.client().state()
    }

    fn path(&self) -> Option<String> {
        match self.state() {
            TunnelState::Up { path, .. } => Some(path),
            _ => None,
        }
    }

    /// The features the server offered; `None` while not up.
    fn features(&self) -> Option<Features> {
        match self.state() {
            TunnelState::Up { features, .. } => Some(features),
            _ => None,
        }
    }

    /// Whether the features are known (the Hello settled); `None` while not up.
    fn features_known(&self) -> Option<bool> {
        match self.state() {
            TunnelState::Up { features_known, .. } => Some(features_known),
            _ => None,
        }
    }

    /// The path reports the client sent so far, of both kinds.
    fn reports(&self) -> Vec<Vec<ReportEntry>> {
        let sent = self.client().shared.sent_reports.lock().expect("lock");
        sent.iter().map(entries_of).collect()
    }

    /// The path plans the client sent so far.
    fn plans(&self) -> Vec<Vec<PlanEntry>> {
        self.client().shared.sent_plans.lock().expect("lock").clone()
    }

    /// Moves the clock by `d`, then lets the datagrams of that moment arrive.
    async fn step(&self, d: Duration) {
        tokio::time::advance(d).await;
        settle().await;
    }

    async fn run_for(&self, total: Duration, step: Duration) {
        let end = Instant::now() + total;
        while Instant::now() < end {
            self.step(step).await;
        }
    }

    /// Steps 10 ms at a time until `cond` holds. Returns how long it took, or `None` after
    /// `max`.
    async fn wait_until(&mut self, max: Duration, mut cond: impl FnMut(&mut Rig) -> bool) -> Option<Duration> {
        let start = Instant::now();
        loop {
            if cond(self) {
                return Some(start.elapsed());
            }
            if start.elapsed() >= max {
                return None;
            }
            self.step(Duration::from_millis(10)).await;
        }
    }

    async fn wait_up_on(&mut self, link: &str, max: Duration) -> Duration {
        let link = link.to_string();
        let took = self.wait_until(max, |r| r.path().as_deref() == Some(link.as_str())).await;
        took.unwrap_or_else(|| panic!("not up on {link} after {max:?}: {:?}", self.state()))
    }

    /// The packets the server wrote to its device so far.
    async fn device_packets(&mut self) -> Vec<Vec<u8>> {
        let mut got = Vec::new();
        while let Some(p) = self.server.dev.next_written(Duration::ZERO).await {
            got.push(p);
        }
        got
    }

    fn adapter_packets(&mut self) -> Vec<Vec<u8>> {
        let mut got = Vec::new();
        while let Ok(p) = self.adapter.try_recv() {
            got.push(p);
        }
        got
    }

    /// Checks both directions: one packet up to the server's device, one down to the adapter.
    async fn both_ways(&mut self, seq: u32, max: Duration) -> bool {
        self.device_packets().await;
        self.adapter_packets();
        let start = Instant::now();
        let (mut up, mut down) = (false, false);
        while start.elapsed() < max {
            if !up {
                let _ = self.client().send(&up_packet(seq), Treatment::default());
            }
            if !down {
                self.server.dev.inject(&down_packet(seq)).await.expect("inject");
            }
            self.step(Duration::from_millis(50)).await;
            up |= self.device_packets().await.iter().any(|p| seq_of(p) == seq);
            down |= self.adapter_packets().iter().any(|p| seq_of(p) == seq);
            if up && down {
                return true;
            }
        }
        false
    }

    async fn restart_server(&mut self) {
        self.server.task.abort();
        let _ = (&mut self.server.task).await;
        let (server, _) = start_server(self.addr, &self.server_key, &self.client_key).await;
        self.server = server;
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.server.task.abort();
        if let Some(c) = self.client.take() {
            c.stop();
        }
    }
}

const SEC: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn packets_flow_through_the_tunnel() {
    let mut r = Rig::new().await;
    assert_eq!(r.state(), TunnelState::Connecting);
    r.wait_up_on("home", 2 * SEC).await;

    for seq in 0..5 {
        r.client().send(&up_packet(seq), Treatment::default()).expect("tunnel up");
    }
    for seq in 100..105 {
        r.server.dev.inject(&down_packet(seq)).await.expect("inject");
    }
    r.run_for(SEC / 2, Duration::from_millis(10)).await;
    let up: Vec<u32> = r.device_packets().await.iter().map(|p| seq_of(p)).collect();
    assert_eq!(up, vec![0, 1, 2, 3, 4]);
    let down: Vec<u32> = r.adapter_packets().iter().map(|p| seq_of(p)).collect();
    assert_eq!(down, vec![100, 101, 102, 103, 104]);

    // Data use is counted on the carrying link, keep-alives included.
    r.run_for(6 * SEC, Duration::from_millis(50)).await;
    let home = r.home.snapshot();
    let phone = r.phone.snapshot();
    assert!(home.bytes_up > 5 * 24 && home.bytes_down > 5 * 24, "{home:?}");
    assert!(phone.bytes_up > 0 && phone.bytes_down > 0, "phone keep-alives: {phone:?}");
    assert_eq!(r.net.sent(PHONE, Kind::Data), 0, "the phone carries no data");
    // The keep-alive answers give a round-trip time (zero here: time stands still).
    assert!(matches!(r.state(), TunnelState::Up { .. }));
}

#[test]
fn the_up_flag_follows_every_state_change() {
    // `send` reads only this flag, not the whole state.
    let s = Shared::new();
    assert!(!s.is_up(), "connecting");
    s.set(TunnelState::Up {
        path: "home".into(),
        rtt_ms: 1,
        features: Features(0),
        features_known: false,
        bonding: Vec::new(),
    });
    assert!(s.is_up());
    s.set(TunnelState::Unavailable { since: std::time::Instant::now() });
    assert!(!s.is_up());
    s.set(TunnelState::Up {
        path: "phone".into(),
        rtt_ms: 9,
        features: Features(0),
        features_known: false,
        bonding: Vec::new(),
    });
    assert!(s.is_up());
    s.set(TunnelState::Connecting);
    assert!(!s.is_up());
}

#[tokio::test(start_paused = true)]
async fn too_long_and_unavailable_sends() {
    let mut r = Rig::new().await;
    // Not up yet: the caller must send directly.
    assert_eq!(r.client().send(&up_packet(1), Treatment::default()), Err(TunnelDown));
    r.wait_up_on("home", 2 * SEC).await;
    // A packet longer than the tunnel carries is dropped, the next one goes through.
    let mut long = up_packet(2);
    long.resize(MAX_INNER_FOR_TEST + 1, 0);
    assert_eq!(r.client().send(&long, Treatment::default()), Ok(()));
    r.client().send(&up_packet(3), Treatment::default()).expect("up");
    r.run_for(SEC / 2, Duration::from_millis(10)).await;
    let up: Vec<u32> = r.device_packets().await.iter().map(|p| seq_of(p)).collect();
    assert_eq!(up, vec![3]);
}

const MAX_INNER_FOR_TEST: usize = linkfuse_wire::session::MAX_INNER;

#[tokio::test(start_paused = true)]
async fn active_path_death_switches_in_under_2s() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    r.device_packets().await;
    let handshakes = r.net.handshakes();

    // A stream of numbered packets, one every 20 ms, for 6 s; home dies after 1 s.
    let start = Instant::now();
    let mut arrivals: Vec<(u32, Duration)> = Vec::new();
    let mut seq = 0u32;
    while start.elapsed() < 6 * SEC {
        if start.elapsed() >= SEC {
            r.net.drop_link(HOME, true);
        }
        if start.elapsed().as_millis().is_multiple_of(20) {
            r.client().send(&up_packet(seq), Treatment::default()).expect("still up");
            seq += 1;
        }
        r.step(Duration::from_millis(10)).await;
        for p in r.device_packets().await {
            arrivals.push((seq_of(&p), start.elapsed()));
        }
    }
    assert!(arrivals.len() > 200, "{} packets arrived", arrivals.len());
    let gap = arrivals
        .windows(2)
        .map(|w| w[1].1 - w[0].1)
        .max()
        .expect("arrivals");
    assert!(gap < 2 * SEC, "the stream stopped for {gap:?}");
    assert!(arrivals.last().expect("last").1 > 5 * SEC, "it goes on to the end");
    assert_eq!(r.path().as_deref(), Some("phone"));
    assert_eq!(r.net.handshakes(), handshakes, "no handshake in between");
    assert!(r.both_ways(9999, SEC).await, "answers come back on the phone too");
}

#[tokio::test(start_paused = true)]
async fn back_to_home_when_healthy() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.net.drop_link(HOME, true);
    r.wait_up_on("phone", 3 * SEC).await;
    assert!(r.both_ways(1, SEC).await);

    r.net.drop_link(HOME, false);
    let took = r.wait_up_on("home", 3 * SEC).await;
    assert!(took <= 2 * SEC, "back home after {took:?}");
    let before = r.net.sent(HOME, Kind::Data);
    assert!(r.both_ways(2, SEC).await);
    assert!(r.net.sent(HOME, Kind::Data) > before, "data goes over home again");
}

#[tokio::test(start_paused = true)]
async fn unavailable_after_5s_then_recovers() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(50)).await;

    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    let took = r
        .wait_until(6 * SEC, |r| matches!(r.state(), TunnelState::Unavailable { .. }))
        .await
        .expect("unavailable");
    assert!(took <= 5 * SEC + Duration::from_millis(100), "after {took:?}");
    assert_eq!(r.client().send(&up_packet(1), Treatment::default()), Err(TunnelDown));
    // It stays unavailable while nothing answers, and keeps trying.
    r.run_for(10 * SEC, Duration::from_millis(50)).await;
    assert!(matches!(r.state(), TunnelState::Unavailable { .. }));

    r.net.drop_link(HOME, false);
    r.net.drop_link(PHONE, false);
    let took = r.wait_up_on("home", 5 * SEC).await;
    assert!(took < 2 * SEC, "up again after {took:?}");
    assert!(r.both_ways(2, SEC).await);
}

#[tokio::test(start_paused = true)]
async fn client_rehandshakes_after_server_restart() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    assert!(r.both_ways(1, SEC).await);
    let handshakes = r.net.handshakes();

    r.restart_server().await;
    let start = Instant::now();
    assert!(r.both_ways(2, 5 * SEC).await, "{:?}", r.state());
    assert!(start.elapsed() < 5 * SEC);
    assert!(r.net.handshakes() > handshakes, "a new handshake");
    r.wait_up_on("home", SEC).await;
}

#[tokio::test(start_paused = true)]
async fn client_recovers_when_all_sockets_fail() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    assert!(r.both_ways(1, SEC).await);
    let opened = r.net.opened();

    r.net.break_all();
    let start = Instant::now();
    r.step(Duration::from_millis(10)).await;
    assert!(r.both_ways(2, 5 * SEC).await, "{:?}", r.state());
    assert!(start.elapsed() < 5 * SEC);
    assert!(r.net.opened() >= opened + 2, "both sockets were opened again");
    assert_eq!(r.path().as_deref(), Some("home"));
}

#[tokio::test(start_paused = true)]
async fn keepalive_rate_on_capped_standby_is_5s() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    let phone = r.net.sent(PHONE, Kind::Keepalive);
    let home = r.net.sent(HOME, Kind::Keepalive);

    r.run_for(30 * SEC, Duration::from_millis(10)).await;
    let phone = r.net.sent(PHONE, Kind::Keepalive) - phone;
    let home = r.net.sent(HOME, Kind::Keepalive) - home;
    assert!((5..=7).contains(&phone), "{phone} keep-alives on the phone in 30 s");
    // The active path while idle: one every 250 ms.
    assert!((110..=125).contains(&home), "{home} keep-alives on home in 30 s");
    assert_eq!(r.path().as_deref(), Some("home"));
}

#[tokio::test(start_paused = true)]
async fn rekey_keeps_the_tunnel_up() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    let handshakes = r.net.handshakes();
    let start = Instant::now();
    while start.elapsed() < 130 * SEC {
        r.step(Duration::from_millis(50)).await;
        assert!(matches!(r.state(), TunnelState::Up { .. }), "{:?}", r.state());
    }
    assert_eq!(r.net.handshakes(), handshakes + 1, "one rekey after 120 s");
    assert!(r.both_ways(1, SEC).await);
}

// ---------------------------------------------------------------------------------------------
// Tests added by the tester (task 7).
// ---------------------------------------------------------------------------------------------

/// Header and body of a datagram that looks right but was not made by the server.
fn forged(kind: Kind, session: u32, counter: u64, body_len: usize) -> Vec<u8> {
    let mut d = Vec::new();
    Header::new(kind, session, 0, counter).write(&mut d);
    // Not a constant, so no check can pass by luck of a repeated pattern.
    d.extend((0..body_len).map(|i| (counter as u8).wrapping_mul(31).wrapping_add(i as u8)));
    d
}

fn is_sealed(kind: u8) -> bool {
    kind != Kind::HandshakeInit as u8 && kind != Kind::HandshakeResp as u8
}

/// The times (since `t0`) of the handshake inits sent on `ip`.
fn init_times(net: &ShimNet, ip: Ipv4Addr, t0: Instant) -> Vec<Duration> {
    net.log()
        .iter()
        .filter(|s| s.ip == ip && s.kind == Kind::HandshakeInit as u8)
        .map(|s| s.at - t0)
        .collect()
}

fn near(a: Duration, b: Duration, tol: Duration) -> bool {
    a.abs_diff(b) <= tol
}

#[tokio::test(start_paused = true)]
async fn forged_handshake_responses_with_our_session_id_do_not_end_the_attempt() {
    let mut r = Rig::new().await;
    // Every init is answered, before the server can, by two wrong responses with its id.
    r.net.forge_responses(true);
    r.wait_up_on("home", 3 * SEC).await;
    let first_init = r.net.log().iter().find(|s| s.kind == Kind::HandshakeInit as u8).map(|s| s.at).expect("an init");
    let took = Instant::now() - first_init;
    assert!(took < SEC / 2, "up {took:?} after the first init: it must not wait for the timeout");
    assert_eq!(r.net.sent(HOME, Kind::HandshakeInit), 1, "one attempt on home");
    assert_eq!(r.net.sent(PHONE, Kind::HandshakeInit), 0, "no fallback to the phone");
    assert!(r.both_ways(1, SEC).await);
}

#[tokio::test(start_paused = true)]
async fn garbage_with_the_right_session_id_does_not_keep_the_tunnel_alive() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(50)).await;
    let session = r.net.last_transport_session().expect("a session");

    // The real links stop; only forged datagrams (right header, no valid tag) arrive.
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    let start = Instant::now();
    let mut counter = 1 << 20;
    let mut unavailable = None;
    while start.elapsed() < 15 * SEC {
        if start.elapsed().as_millis().is_multiple_of(100) {
            for ip in [HOME, PHONE] {
                for (kind, len) in [
                    (Kind::Keepalive, 8 + 16),
                    (Kind::Data, 24 + 16),
                    (Kind::PathActive, 1 + 16),
                    (Kind::HandshakeResp, linkfuse_wire::session::HANDSHAKE_RESP_LEN - 16),
                ] {
                    r.net.inject(ip, forged(kind, session, counter, len));
                    counter += 1;
                }
            }
        }
        r.step(Duration::from_millis(10)).await;
        if unavailable.is_none() && matches!(r.state(), TunnelState::Unavailable { .. }) {
            unavailable = Some(start.elapsed());
        }
    }
    let at = unavailable.expect("garbage must not keep the tunnel up");
    assert!(at <= 5 * SEC + Duration::from_millis(100), "unavailable after {at:?}");
    assert!(matches!(r.state(), TunnelState::Unavailable { .. }), "{:?}", r.state());
    assert_eq!(r.client().send(&up_packet(1), Treatment::default()), Err(TunnelDown));
}

/// The keep-alives go over real loopback sockets while the clock is paused, so on a slow
/// machine the one sent at the very edge of the window may be counted in the next window.
/// The rate is what matters: allow one either way.
fn assert_about(got: usize, want: usize, what: &str) {
    assert!(got.abs_diff(want) <= 1, "{what}: {got}, want {want} (± 1)");
}

#[tokio::test(start_paused = true)]
async fn keepalive_counts_in_30s_with_a_capped_phone_are_exact() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(2 * SEC, Duration::from_millis(10)).await;
    let before = (r.net.sent(HOME, Kind::Keepalive), r.net.sent(PHONE, Kind::Keepalive));
    r.run_for(30 * SEC, Duration::from_millis(10)).await;
    let home = r.net.sent(HOME, Kind::Keepalive) - before.0;
    let phone = r.net.sent(PHONE, Kind::Keepalive) - before.1;
    assert_about(home, 120, "active: one per 250 ms");
    assert_about(phone, 6, "capped standby: one per 5 s");
    assert_eq!(r.path().as_deref(), Some("home"));
}

#[tokio::test(start_paused = true)]
async fn keepalive_counts_in_30s_with_an_uncapped_standby_are_exact() {
    let mut r = Rig::build(false).await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(2 * SEC, Duration::from_millis(10)).await;
    let before = (r.net.sent(HOME, Kind::Keepalive), r.net.sent(PHONE, Kind::Keepalive));
    r.run_for(30 * SEC, Duration::from_millis(10)).await;
    let home = r.net.sent(HOME, Kind::Keepalive) - before.0;
    let phone = r.net.sent(PHONE, Kind::Keepalive) - before.1;
    assert_about(home, 120, "active: one per 250 ms");
    assert_about(phone, 30, "uncapped standby: one per second");
    assert_eq!(r.path().as_deref(), Some("home"));
}

#[tokio::test(start_paused = true)]
async fn the_active_path_is_not_pinged_while_traffic_arrives() {
    // A valid packet in the last 250 ms already shows the path works: no keep-alive then.
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(10)).await;
    let before = r.net.sent(HOME, Kind::Keepalive);
    let start = Instant::now();
    let mut seq = 0;
    while start.elapsed() < 10 * SEC {
        // Server traffic every 100 ms.
        if start.elapsed().as_millis().is_multiple_of(100) {
            r.server.dev.inject(&down_packet(seq)).await.expect("inject");
            seq += 1;
        }
        r.step(Duration::from_millis(10)).await;
    }
    let sent = r.net.sent(HOME, Kind::Keepalive) - before;
    assert!(sent <= 2, "{sent} keep-alives on a busy path");
    assert_eq!(r.adapter_packets().len() as u32, seq);
}

#[tokio::test(start_paused = true)]
async fn data_use_is_added_to_the_link_that_carried_the_datagrams() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;

    async fn traffic(r: &mut Rig, from: u32) {
        for seq in from..from + 20 {
            r.client().send(&up_packet(seq), Treatment::default()).expect("up");
            r.server.dev.inject(&down_packet(seq)).await.expect("inject");
            r.step(Duration::from_millis(50)).await;
        }
        r.run_for(3 * SEC, Duration::from_millis(50)).await;
        // Let the last datagrams in flight be counted.
        for _ in 0..5 {
            r.step(Duration::from_millis(1)).await;
        }
    }
    let check = |r: &Rig| {
        for (ip, link) in [(HOME, &r.home), (PHONE, &r.phone)] {
            let s = link.snapshot();
            assert_eq!(s.bytes_up, r.net.bytes_sent(ip), "bytes up on {ip}");
            assert_eq!(s.bytes_down, r.net.bytes_received(ip), "bytes down on {ip}");
        }
    };

    traffic(&mut r, 0).await;
    check(&r);
    let home_data = r.net.sent(HOME, Kind::Data);
    assert_eq!(home_data, 20);
    assert_eq!(r.net.sent(PHONE, Kind::Data), 0);
    // A data datagram is header + packet + tag.
    let data_len = r.net.log().iter().find(|s| s.kind == Kind::Data as u8).map(|s| s.len);
    assert_eq!(data_len, Some(16 + 24 + 16));
    let phone_before = r.phone.snapshot();

    // Home stops answering: the data goes over the phone and is counted there.
    r.net.drop_link(HOME, true);
    r.wait_up_on("phone", 3 * SEC).await;
    let home_frozen = r.home.snapshot();
    traffic(&mut r, 100).await;
    check(&r);
    assert!(r.net.sent(PHONE, Kind::Data) >= 20, "the phone carries the data now");
    let phone = r.phone.snapshot();
    assert!(phone.bytes_up >= phone_before.bytes_up + 20 * (16 + 24 + 16));
    // Home still gets its keep-alives, but none of the 20 data packets.
    assert_eq!(r.net.sent(HOME, Kind::Data), home_data);
    assert!(r.home.snapshot().bytes_up >= home_frozen.bytes_up);
}

#[tokio::test(start_paused = true)]
async fn send_while_unavailable_fails_at_once_and_queues_nothing() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(50)).await;
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    r.wait_until(6 * SEC, |r| matches!(r.state(), TunnelState::Unavailable { .. }))
        .await
        .expect("unavailable");
    r.device_packets().await;

    let virtual_before = Instant::now();
    let real = std::time::Instant::now();
    for seq in 1000..11_000 {
        assert_eq!(r.client().send(&up_packet(seq), Treatment::default()), Err(TunnelDown));
    }
    assert!(real.elapsed() < Duration::from_secs(2), "send must not wait");
    assert_eq!(Instant::now(), virtual_before, "send must not wait on the clock");

    // When the tunnel is back, nothing sent while it was down comes out of a queue.
    r.net.drop_link(HOME, false);
    r.net.drop_link(PHONE, false);
    r.wait_until(40 * SEC, |r| matches!(r.state(), TunnelState::Up { .. }))
        .await
        .expect("recovers");
    r.run_for(SEC, Duration::from_millis(50)).await;
    let stale = r.device_packets().await.iter().filter(|p| seq_of(p) >= 1000).count();
    assert_eq!(stale, 0, "packets refused while unavailable were queued anyway");
}

#[tokio::test(start_paused = true)]
async fn send_while_connecting_to_a_dead_server_is_refused() {
    let r = Rig::new().await;
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    assert_eq!(r.state(), TunnelState::Connecting);
    assert_eq!(r.client().send(&up_packet(1), Treatment::default()), Err(TunnelDown));
    r.run_for(SEC + SEC / 2, Duration::from_millis(50)).await;
    assert_eq!(r.state(), TunnelState::Connecting, "the first round is still running");
    assert_eq!(r.client().send(&up_packet(2), Treatment::default()), Err(TunnelDown));
}

#[tokio::test(start_paused = true)]
async fn handshake_backoff_is_1_2_4_8_16_30_30_seconds() {
    let r = Rig::new().await;
    // Nothing gets through from the first moment on.
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    let t0 = Instant::now();
    let mut states = Vec::new();
    while t0.elapsed() < 140 * SEC {
        r.step(Duration::from_millis(50)).await;
        let at = t0.elapsed();
        if at == Duration::from_millis(1500) || at == Duration::from_millis(2100) {
            states.push(r.state());
        }
    }
    assert_eq!(states[0], TunnelState::Connecting);
    assert!(matches!(states[1], TunnelState::Unavailable { .. }), "{:?}", states[1]);

    // A round tries home, then the phone right after home's wait ran out. Each path waits
    // 1 s on its first try, 2 s on its second and 3 s from the third on, so a round lasts 2,
    // 4, then 6 s. The next round starts after the backoff: rounds begin at 0, 3, 9, 19, 33,
    // 55, 91, 127 s.
    let tol = Duration::from_millis(60);
    let starts = init_times(&r.net, HOME, t0);
    let expected_secs = [0, 3, 9, 19, 33, 55, 91, 127];
    assert_eq!(starts.len(), expected_secs.len(), "{starts:?}");
    for (got, want) in starts.iter().zip(expected_secs) {
        assert!(near(*got, Duration::from_secs(want), tol), "{starts:?}");
    }
    let phone = init_times(&r.net, PHONE, t0);
    let expected_phone_secs = [1, 5, 12, 22, 36, 58, 94, 130];
    assert_eq!(phone.len(), expected_phone_secs.len(), "{phone:?}");
    for (got, want) in phone.iter().zip(expected_phone_secs) {
        assert!(near(*got, Duration::from_secs(want), tol), "{phone:?}");
    }
    let round_secs = [2, 4, 6, 6, 6, 6, 6];
    let gaps: Vec<u64> = starts
        .windows(2)
        .zip(round_secs)
        .map(|(w, round)| (w[1] - w[0]).as_secs() - round)
        .collect();
    assert_eq!(gaps, vec![1, 2, 4, 8, 16, 30, 30]);
}

#[tokio::test(start_paused = true)]
async fn a_completed_handshake_resets_the_backoff() {
    let mut r = Rig::new().await;
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    let t0 = Instant::now();
    // Rounds at 0 and 3 s failed (the second at 7 s): the wait is 2 s now, and the next round
    // starts at 9 s.
    r.run_for(8 * SEC, Duration::from_millis(50)).await;
    r.net.drop_link(HOME, false);
    r.net.drop_link(PHONE, false);
    r.wait_up_on("home", 10 * SEC).await;

    let up_at = Instant::now() - t0;
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    r.run_for(25 * SEC, Duration::from_millis(50)).await;
    let after: Vec<Duration> = init_times(&r.net, HOME, t0).into_iter().filter(|t| *t > up_at).collect();
    assert!(after.len() >= 2, "{after:?}");
    // The round after the failed one starts 4 s (home waits 1 s again, the phone 3 s: it never
    // answered) + 1 s (the first backoff) later, not after the 8 s the old backoff would have
    // reached.
    let gap = after[1] - after[0];
    assert!(near(gap, 5 * SEC, Duration::from_millis(60)), "{after:?}");
}

#[test]
fn handshake_wait_steps_are_1_2_3_seconds() {
    assert_eq!(handshake_wait(0), SEC);
    assert_eq!(handshake_wait(1), 2 * SEC);
    assert_eq!(handshake_wait(2), 3 * SEC);
    assert_eq!(handshake_wait(3), 3 * SEC);
    assert_eq!(handshake_wait(u32::MAX), 3 * SEC);
}

#[tokio::test(start_paused = true)]
async fn a_slow_answer_after_two_failures_is_still_accepted() {
    let mut r = Rig::new().await;
    // Home answers 2.5 s late; the phone does not answer at all. Home's tries wait 1 s, then
    // 2 s (both too short), then 3 s: the third try at 9 s gets its answer at 11.5 s.
    r.net.slow_responses(HOME, Duration::from_millis(2500));
    r.net.drop_link(PHONE, true);
    r.wait_up_on("home", 13 * SEC).await;
    assert_eq!(r.net.sent(HOME, Kind::HandshakeInit), 3, "up on the third try");
    assert!(r.both_ways(1, 2 * SEC).await);
}

#[tokio::test(start_paused = true)]
async fn a_success_resets_the_wait() {
    let mut r = Rig::new().await;
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    let t0 = Instant::now();
    // Round 3 (home at 9 s) waits 3 s on each path.
    r.run_for(13 * SEC, Duration::from_millis(50)).await;
    let tol = Duration::from_millis(60);
    let (home, phone) = (init_times(&r.net, HOME, t0), init_times(&r.net, PHONE, t0));
    assert!(near(phone[2] - home[2], 3 * SEC, tol), "{home:?} {phone:?}");

    // Only home comes back: its next try is answered, and its wait is 1 s again. The phone
    // never answered, so it keeps waiting 3 s.
    r.net.drop_link(HOME, false);
    r.wait_up_on("home", 15 * SEC).await;
    let up_at = Instant::now() - t0;
    r.run_for(SEC, Duration::from_millis(50)).await;
    r.net.drop_link(HOME, true);
    r.run_for(10 * SEC, Duration::from_millis(50)).await;
    let home: Vec<Duration> = init_times(&r.net, HOME, t0).into_iter().filter(|t| *t > up_at).collect();
    let phone: Vec<Duration> = init_times(&r.net, PHONE, t0).into_iter().filter(|t| *t > up_at).collect();
    assert!(!home.is_empty() && !phone.is_empty(), "{home:?} {phone:?}");
    assert!(near(phone[0] - home[0], SEC, tol), "{home:?} {phone:?}");
}

#[tokio::test(start_paused = true)]
async fn fail_open_still_comes_after_5_s() {
    let r = Rig::new().await;
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    let t0 = Instant::now();
    let mut unavailable_at = None;
    while t0.elapsed() < 20 * SEC {
        r.step(Duration::from_millis(50)).await;
        let unavailable = matches!(r.state(), TunnelState::Unavailable { .. });
        match (unavailable, unavailable_at) {
            (true, None) => unavailable_at = Some(t0.elapsed()),
            // Once unavailable it stays so, through the longer tries of later rounds.
            (false, Some(at)) => panic!("available again after {at:?}: {:?}", r.state()),
            _ => {}
        }
    }
    // The first round (1 s per path) ends at 2 s, as in 0.6, well before 5 s.
    let at = unavailable_at.expect("unavailable");
    assert!(near(at, 2 * SEC, Duration::from_millis(100)), "{at:?}");
    assert!(at <= 5 * SEC);
}

#[tokio::test(start_paused = true)]
async fn rekey_at_120s_loses_no_packet_and_leaves_no_gap_in_a_continuous_stream() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(20)).await;
    let handshakes = r.net.handshakes();
    r.device_packets().await;
    r.adapter_packets();

    let start = Instant::now();
    let mut up: Vec<(u32, Duration)> = Vec::new();
    let mut down: Vec<(u32, Duration)> = Vec::new();
    let mut sent = 0u32;
    while start.elapsed() < 135 * SEC {
        r.client().send(&up_packet(sent), Treatment::default()).expect("up throughout");
        r.server.dev.inject(&down_packet(sent)).await.expect("inject");
        sent += 1;
        r.step(Duration::from_millis(20)).await;
        let now = start.elapsed();
        up.extend(r.device_packets().await.iter().map(|p| (seq_of(p), now)));
        down.extend(r.adapter_packets().iter().map(|p| (seq_of(p), now)));
    }
    for _ in 0..5 {
        r.step(Duration::from_millis(20)).await;
        let now = start.elapsed();
        up.extend(r.device_packets().await.iter().map(|p| (seq_of(p), now)));
        down.extend(r.adapter_packets().iter().map(|p| (seq_of(p), now)));
    }
    assert_eq!(r.net.handshakes(), handshakes + 1, "exactly one rekey");
    for (name, got) in [("up", &up), ("down", &down)] {
        let mut seqs: Vec<u32> = got.iter().map(|(s, _)| *s).collect();
        seqs.sort_unstable();
        assert_eq!(seqs, (0..sent).collect::<Vec<_>>(), "{name}: every packet once, none lost");
        let gap = got.windows(2).map(|w| w[1].1 - w[0].1).max().expect("packets");
        assert!(gap <= Duration::from_millis(60), "{name}: a gap of {gap:?}");
    }
    assert!(matches!(r.state(), TunnelState::Up { .. }));
}

#[tokio::test(start_paused = true)]
async fn an_expired_session_is_not_used_and_a_new_handshake_follows() {
    let t0 = Instant::now();
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(50)).await;
    let old = r.net.last_transport_session().expect("a session");

    // The links go away for good, as far as the 180 s of the session are concerned. The
    // rekey at 120 s cannot finish, so the session ages to its end.
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    while Instant::now() - t0 < 200 * SEC {
        r.step(Duration::from_millis(50)).await;
    }
    let log = r.net.log();
    // The session is as old as the first handshake init that really went out.
    let created = log.iter().find(|s| s.kind == Kind::HandshakeInit as u8).map(|s| s.at).expect("an init");
    assert!(
        log.iter().any(|s| is_sealed(s.kind) && s.session == old && s.at - t0 > 100 * SEC),
        "the session is in use until it expires"
    );
    let late = log
        .iter()
        .filter(|s| is_sealed(s.kind) && s.session == old && s.at - created > 180 * SEC + Duration::from_millis(100))
        .count();
    assert_eq!(late, 0, "{late} datagrams sealed under a session older than 180 s");
    assert!(matches!(r.state(), TunnelState::Unavailable { .. }));

    // When the links return, a new handshake brings the tunnel back (after the backoff).
    r.net.drop_link(HOME, false);
    r.net.drop_link(PHONE, false);
    r.wait_until(40 * SEC, |r| matches!(r.state(), TunnelState::Up { .. }))
        .await
        .expect("up again");
    assert!(r.both_ways(7, 2 * SEC).await);
    let new = r.net.last_transport_session().expect("session");
    assert_ne!(new, old, "a new session, not the expired one");
}

/// After `stop`: every socket is closed, nothing is sent any more, the adapter queue is closed.
async fn assert_silent_after_stop(r: &mut Rig) {
    let client = r.client.take().expect("client");
    client.stop();
    for _ in 0..3 {
        settle().await;
    }
    assert_eq!(r.net.live(), 0, "all sockets are closed");
    let sent = r.net.total_sent();
    let opened = r.net.opened();
    // The server still talks to the old ports; nobody answers.
    let _ = r.server.dev.inject(&down_packet(1)).await;
    r.run_for(40 * SEC, Duration::from_millis(100)).await;
    assert_eq!(r.net.total_sent(), sent, "stray datagrams after stop");
    assert_eq!(r.net.opened(), opened, "no socket is opened again after stop");
    assert_eq!(r.net.live(), 0);
    loop {
        match r.adapter.try_recv() {
            Ok(_) => {}
            Err(mpsc::error::TryRecvError::Disconnected) => break,
            Err(mpsc::error::TryRecvError::Empty) => panic!("the adapter queue is still open"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn stop_ends_every_task_while_the_tunnel_is_up() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.net.live(), 2);
    assert_silent_after_stop(&mut r).await;
}

#[tokio::test(start_paused = true)]
async fn stop_ends_every_task_while_waiting_to_retry_a_handshake() {
    let mut r = Rig::new().await;
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    // In the middle of a backoff wait (the round at 3 s failed at 5 s).
    r.run_for(6 * SEC, Duration::from_millis(50)).await;
    assert!(matches!(r.state(), TunnelState::Unavailable { .. }));
    assert_silent_after_stop(&mut r).await;
}

#[tokio::test(start_paused = true)]
async fn dropping_the_client_without_stop_also_ends_it() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    drop(r.client.take());
    for _ in 0..3 {
        settle().await;
    }
    assert_eq!(r.net.live(), 0);
    let sent = r.net.total_sent();
    r.run_for(10 * SEC, Duration::from_millis(100)).await;
    assert_eq!(r.net.total_sent(), sent);
}

#[tokio::test(start_paused = true)]
async fn the_first_handshake_goes_out_at_once() {
    // A new tunnel must not lose its first handshake to a send the system refused: that costs
    // a second (backoff), a spurious "unavailable" state and a fallback attempt on the phone.
    let mut r = Rig::new().await;
    let took = r.wait_up_on("home", 3 * SEC).await;
    assert_eq!(r.net.would_block(), 0, "a send on a new socket was refused with WouldBlock");
    assert!(took < SEC / 2, "up after {took:?}");
    assert_eq!(r.net.sent(PHONE, Kind::HandshakeInit), 0, "no fallback attempt on the phone");
    assert_eq!(r.net.sent(HOME, Kind::HandshakeInit), 1);
}

#[tokio::test(start_paused = true)]
async fn a_lost_path_active_after_a_switch_is_sent_again() {
    // The server sends to the path named by the last PathActive. If the one after a switch is
    // lost, the downstream must still move to the new path soon.
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(50)).await;
    r.net.lose_path_actives(1);
    r.net.drop_link(HOME, true);
    r.wait_up_on("phone", 3 * SEC).await;
    assert_eq!(r.net.path_actives_to_lose(), 0, "the first PathActive on the phone was lost");

    r.adapter_packets();
    let start = Instant::now();
    let mut seq = 0;
    let arrived = loop {
        r.server.dev.inject(&down_packet(seq)).await.expect("inject");
        seq += 1;
        r.step(Duration::from_millis(50)).await;
        if !r.adapter_packets().is_empty() {
            break Some(start.elapsed());
        }
        if start.elapsed() > 5 * SEC {
            break None;
        }
    };
    let took = arrived.expect("downstream never reached the phone");
    assert!(took < 2 * SEC, "downstream on the phone after {took:?}");
}

#[tokio::test(start_paused = true)]
async fn the_client_does_not_spin_while_unavailable() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    r.wait_until(7 * SEC, |r| matches!(r.state(), TunnelState::Unavailable { .. }))
        .await
        .expect("unavailable");
    r.run_for(6 * SEC, Duration::from_millis(50)).await;

    // 1 ms steps: a loop that wakes every millisecond would wake 10,000 times in 10 s.
    let before = r.client().wakes();
    for _ in 0..10_000 {
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    settle().await;
    let wakes = r.client().wakes() - before;
    // Keep-alives (4/s + 1/s), path choice (4/s), link sync (1/s) and handshake retries.
    assert!(wakes < 200, "{wakes} wakes in 10 s while unavailable");
    assert!(matches!(r.state(), TunnelState::Unavailable { .. }));
}

#[tokio::test(start_paused = true)]
async fn a_keepalive_refused_by_a_full_buffer_does_not_mark_the_path_dead() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(50)).await;
    let phone_switches = r.net.sent(PHONE, Kind::PathActive);

    // Every send on home is refused for 3 s: nothing leaves, so nothing waits for an answer.
    r.net.refuse_sends(HOME, true);
    let start = Instant::now();
    while start.elapsed() < 3 * SEC {
        r.step(Duration::from_millis(10)).await;
        assert_eq!(r.path().as_deref(), Some("home"), "after {:?}", start.elapsed());
    }
    assert_eq!(r.net.sent(PHONE, Kind::PathActive), phone_switches, "no switch to the phone");
    r.net.refuse_sends(HOME, false);
    assert!(r.both_ways(1, SEC).await);
}

/// Seen live on 2026-12-27: Windows had no buffer for one moment, and the client closed the
/// sockets of both links. The tunnel was gone, and new connections went directly.
#[tokio::test(start_paused = true)]
async fn a_moment_without_buffers_only_loses_datagrams() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(50)).await;
    let (opened, switches) = (r.net.opened(), r.net.sent(PHONE, Kind::PathActive));

    // Three moments of 0.8 s, and 0.1 s between them in which datagrams leave again.
    for _ in 0..3 {
        for on in [true, false] {
            r.net.no_buffers(HOME, on);
            r.net.no_buffers(PHONE, on);
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(if on { 800 } else { 100 }) {
                r.client().send(&up_packet(0), Treatment::default()).expect("the tunnel is up");
                r.step(Duration::from_millis(10)).await;
                assert!(r.client().is_up(), "after {:?}", start.elapsed());
                assert_eq!(r.path().as_deref(), Some("home"), "after {:?}", start.elapsed());
            }
        }
    }
    assert_eq!(r.net.opened(), opened, "no socket was closed");
    assert_eq!(r.net.sent(PHONE, Kind::PathActive), switches, "no switch to the phone");
    r.device_packets().await;
    assert!(r.both_ways(1, SEC).await);
}

/// A socket that can send nothing for a second is broken: without this the path would never be
/// dead, because nothing that left waits for an answer.
#[tokio::test(start_paused = true)]
async fn a_socket_that_stays_without_buffers_is_given_up() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(SEC, Duration::from_millis(50)).await;
    let opened = r.net.opened();

    r.net.no_buffers(HOME, true);
    r.run_for(Duration::from_millis(900), Duration::from_millis(10)).await;
    assert_eq!((r.path().as_deref(), r.net.opened()), (Some("home"), opened), "not before 1 s");
    r.run_for(Duration::from_millis(700), Duration::from_millis(10)).await;
    assert_eq!(r.path().as_deref(), Some("phone"));
    // The home link stays short: its socket is opened again and again, but each new one is given up
    // at its first refused send, so the phone goes on carrying the uploads.
    r.device_packets().await;
    let mut came = 0;
    for seq in 0..500 {
        r.client().send(&up_packet(seq), Treatment::default()).expect("the tunnel is up");
        r.step(Duration::from_millis(10)).await;
        came += r.device_packets().await.len();
    }
    assert!(r.net.opened() > opened, "the socket was opened again");
    assert!(came >= 450, "{came} of 500 uploads came");

    // The new socket works once Windows has buffers again.
    r.net.no_buffers(HOME, false);
    r.run_for(5 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.path().as_deref(), Some("home"));
    r.device_packets().await;
    assert!(r.both_ways(1, SEC).await);
}

#[tokio::test(start_paused = true)]
async fn bytes_are_counted_both_ways() {
    let day = Arc::new(AtomicU64::new(1_000));
    let mut r = Rig::new().await;
    // A second client on the same rig would fight over the session: count with the rig's own.
    let counters = Arc::clone(r.client().counters());
    r.wait_up_on("home", 2 * SEC).await;
    assert_eq!((counters.up(), counters.down()), (0, 0), "keep-alives and handshakes are not IP bytes");
    for seq in 0..3 {
        r.client().send(&up_packet(seq), Treatment::default()).expect("up");
    }
    for seq in 10..12 {
        r.server.dev.inject(&down_packet(seq)).await.expect("inject");
    }
    r.run_for(SEC / 2, Duration::from_millis(10)).await;
    assert_eq!(r.device_packets().await.len(), 3);
    assert_eq!(r.adapter_packets().len(), 2);
    assert_eq!(counters.up(), 3 * 24, "the IP packets sent into the tunnel");
    assert_eq!(counters.down(), 2 * 24, "the IP packets that came out of it");

    // The day's counter (the engine's usage tracker) gets both directions.
    let c = TunnelCounters::new(Some(Arc::clone(&day)));
    c.add_up(5);
    c.add_down(7);
    assert_eq!((c.up(), c.down()), (5, 7));
    assert_eq!(day.load(Ordering::Relaxed), 1_012);
}

#[tokio::test(start_paused = true)]
async fn shutdown_ends_the_task_and_closes_the_sockets() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    assert!(r.net.live() >= 2, "a socket per link");
    let client = r.client.take().expect("client");
    let shared = Arc::clone(&client.shared);
    client.shutdown().await;
    // The client task has ended when `shutdown` returns: it can't send or answer any more.
    let wakes = shared.wakes.load(Ordering::Relaxed);
    let sent = r.net.total_sent();
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    assert_eq!(shared.wakes.load(Ordering::Relaxed), wakes, "the loop no longer runs");
    assert_eq!(r.net.total_sent(), sent, "nothing more is sent");
    assert_eq!(r.net.live(), 0, "every path socket is closed");
}

// ---------------------------------------------------------------------------------------------
// A path socket that can flood the client (0.7).
// ---------------------------------------------------------------------------------------------

/// The server's end of a fake path: it answers the handshake itself, and hands the client
/// data datagrams sealed beforehand, as fast as the client reads them. Reading costs nothing,
/// so the client is always the slow side. No real socket and no real server: the tests count
/// events instead of time.
struct FloodState {
    server_key: StaticKeypair,
    client_key: linkfuse_wire::keys::PublicKey,
    responder: Mutex<linkfuse_wire::session::Responder>,
    session: Mutex<Option<linkfuse_wire::session::Session>>,
    /// Datagrams ready for the client.
    queue: Mutex<std::collections::VecDeque<Vec<u8>>>,
    ready: tokio::sync::Notify,
    next_down: AtomicU64,
    /// The client's counters: their down bytes tell how many data datagrams it opened.
    counters: Arc<TunnelCounters>,
    /// Every upload that left the client: its number, and the datagrams opened by then.
    uploads: Mutex<Vec<(u32, u64)>>,
    /// Datagrams read so far.
    reads: AtomicU64,
    /// Packets queued for the tunnel when the reader takes datagram number `.0`: a burst of
    /// uploads while the reader is ahead of the client.
    burst: Mutex<Option<Burst>>,
    /// The datagrams the client had opened when the burst was queued.
    burst_opened: AtomicU64,
    /// When each handshake init arrived.
    inits: Mutex<Vec<Instant>>,
    /// Answers keep-alives, so that time may pass (`FloodRig::run_for`).
    echo: AtomicBool,
    /// What it answers to a `Hello`. `None`: nothing.
    offers: Mutex<Option<Features>>,
    /// The control messages the client sent.
    controls: Mutex<Vec<Control>>,
}

/// When (the read number), into which queue, and what.
type Burst = (u64, mpsc::Sender<client::Up>, Vec<Vec<u8>>);

#[derive(Clone)]
struct FloodNet(Arc<FloodState>);

struct FloodSocket(Arc<FloodState>);

/// The size of `down_packet`.
const DOWN_LEN: u64 = 24;

impl FloodNet {
    fn new(server_key: &StaticKeypair, client_key: &StaticKeypair, counters: Arc<TunnelCounters>) -> FloodNet {
        FloodNet(Arc::new(FloodState {
            server_key: copy_key(server_key),
            client_key: client_key.public,
            responder: Mutex::new(linkfuse_wire::session::Responder::new()),
            session: Mutex::new(None),
            queue: Mutex::new(std::collections::VecDeque::new()),
            ready: tokio::sync::Notify::new(),
            next_down: AtomicU64::new(0),
            counters,
            uploads: Mutex::new(Vec::new()),
            reads: AtomicU64::new(0),
            burst: Mutex::new(None),
            burst_opened: AtomicU64::new(0),
            inits: Mutex::new(Vec::new()),
            echo: AtomicBool::new(false),
            offers: Mutex::new(None),
            controls: Mutex::new(Vec::new()),
        }))
    }

    /// When each handshake init arrived.
    fn inits(&self) -> Vec<Instant> {
        self.0.inits.lock().expect("lock").clone()
    }

    /// Makes `datagrams` ready for the client as they are.
    fn push_raw(&self, datagrams: Vec<Vec<u8>>) {
        self.0.queue.lock().expect("lock").extend(datagrams);
        self.0.ready.notify_one();
    }

    /// Queues `packets` into `up` (the client's queue) once `after` more datagrams were read.
    fn burst_after(&self, after: u64, up: mpsc::Sender<client::Up>, packets: Vec<Vec<u8>>) {
        let at = self.0.reads.load(Ordering::SeqCst) + after;
        *self.0.burst.lock().expect("lock") = Some((at, up, packets));
    }

    /// The datagrams opened when the burst was queued; `None` before.
    fn burst_opened(&self) -> Option<u64> {
        let fired = self.0.burst.lock().expect("lock").is_none();
        fired.then(|| self.0.burst_opened.load(Ordering::SeqCst))
    }

    /// The data datagrams the client opened so far.
    fn opened(&self) -> u64 {
        self.0.counters.down() / DOWN_LEN
    }

    fn uploads(&self) -> Vec<(u32, u64)> {
        self.0.uploads.lock().expect("lock").clone()
    }

    /// Seals `n` data datagrams (numbered on from the last ones) and makes them ready at once.
    fn push_data(&self, n: usize) {
        let s = &self.0;
        let mut session = s.session.lock().expect("lock");
        let session = session.as_mut().expect("a session");
        let mut queue = s.queue.lock().expect("lock");
        for _ in 0..n {
            let seq = s.next_down.fetch_add(1, Ordering::SeqCst);
            let mut out = Vec::new();
            let packet = down_packet(u32::try_from(seq).expect("seq"));
            session.seal(Kind::Data, 0, &packet, &mut out).expect("seal");
            queue.push_back(out);
        }
        drop(queue);
        s.ready.notify_one();
    }

    /// Seals `packet` as the server would, with `flags`. The caller makes it ready.
    fn seal(&self, flags: Flags, packet: &[u8]) -> Vec<u8> {
        self.seal_kind(Kind::Data, flags, packet)
    }

    fn seal_kind(&self, kind: Kind, flags: Flags, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let session = self.0.session.lock().expect("lock");
        let sealer = session.as_ref().expect("a session").sealer();
        sealer.seal_flagged(kind, 0, flags, payload, &mut out).expect("seal");
        out
    }

    /// Seals `control` as the server would and makes it ready at once.
    fn push_control(&self, control: &Control) {
        self.push_raw(vec![self.seal_control(control)]);
    }

    fn seal_control(&self, control: &Control) -> Vec<u8> {
        let mut payload = Vec::new();
        control.encode(&mut payload);
        self.seal_kind(Kind::Control, Flags::NONE, &payload)
    }

    /// From now on the server answers keep-alives, and a `Hello` with `offers`.
    fn serve(&self, offers: Option<Features>) {
        self.0.echo.store(true, Ordering::SeqCst);
        *self.0.offers.lock().expect("lock") = offers;
    }

    /// The control messages the client sent since the last call.
    fn take_controls(&self) -> Vec<Control> {
        std::mem::take(&mut *self.0.controls.lock().expect("lock"))
    }

    /// Datagrams not read yet.
    fn waiting(&self) -> usize {
        self.0.queue.lock().expect("lock").len()
    }
}

impl FloodState {
    /// What `datagram` of the client holds, if the session of now opens it.
    fn open(&self, datagram: &[u8]) -> Option<Vec<u8>> {
        let mut plain = Vec::new();
        let mut session = self.session.lock().expect("lock");
        session.as_mut()?.open(datagram, &mut plain).ok()?;
        Some(plain)
    }

    fn next(&self) -> Option<Vec<u8>> {
        let d = self.queue.lock().expect("lock").pop_front()?;
        let read = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        let due = {
            let mut burst = self.burst.lock().expect("lock");
            if burst.as_ref().is_some_and(|(at, _, _)| read >= *at) { burst.take() } else { None }
        };
        if let Some((_, up, packets)) = due {
            self.burst_opened.store(self.counters.down() / DOWN_LEN, Ordering::SeqCst);
            for p in packets {
                up.try_send(client::Up::packet(p)).expect("room in the upload queue");
            }
        }
        Some(d)
    }
}

impl Net for FloodNet {
    type Socket = FloodSocket;

    fn open(&self, _local: Ipv4Addr, _server: SocketAddr) -> io::Result<FloodSocket> {
        Ok(FloodSocket(self.0.clone()))
    }
}

impl PathSocket for FloodSocket {
    fn try_send(&self, datagram: &[u8]) -> io::Result<()> {
        let s = &self.0;
        let Ok((header, _)) = Header::parse_flagged(datagram) else {
            return Ok(());
        };
        match header.kind {
            Kind::HandshakeInit => {
                s.inits.lock().expect("lock").push(Instant::now());
                let mut responder = s.responder.lock().expect("lock");
                let now = std::time::Instant::now();
                if let Ok((session, resp)) = responder.respond(&s.server_key, &s.client_key, datagram, now) {
                    *s.session.lock().expect("lock") = Some(session);
                    s.queue.lock().expect("lock").push_back(resp);
                    s.ready.notify_one();
                }
            }
            Kind::Data => {
                let mut plain = Vec::new();
                let mut session = s.session.lock().expect("lock");
                if let Some(session) = session.as_mut()
                    && session.open_flagged(datagram, &mut plain, true).is_ok()
                {
                    let opened = s.counters.down() / DOWN_LEN;
                    s.uploads.lock().expect("lock").push((seq_of(&plain), opened));
                }
            }
            Kind::Keepalive if s.echo.load(Ordering::SeqCst) => {
                if let Some(plain) = s.open(datagram) {
                    let net = FloodNet(s.clone());
                    net.push_raw(vec![net.seal_kind(Kind::Keepalive, Flags::NONE, &plain)]);
                }
            }
            Kind::Control => {
                if let Some(plain) = s.open(datagram) {
                    let control = Control::decode(&plain).expect("a control message");
                    let offers = *s.offers.lock().expect("lock");
                    if let (Control::Hello { .. }, Some(features)) = (&control, offers) {
                        FloodNet(s.clone()).push_control(&Control::Hello { features });
                    }
                    s.controls.lock().expect("lock").push(control);
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(d) = self.0.next() {
                buf[..d.len()].copy_from_slice(&d);
                return Ok(d.len());
            }
            self.0.ready.notified().await;
        }
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let d = self.0.next().ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))?;
        buf[..d.len()].copy_from_slice(&d);
        Ok(d.len())
    }
}

struct FloodRig {
    client: TunnelClient,
    net: FloodNet,
    adapter: mpsc::Receiver<Vec<u8>>,
    _table: Arc<LinkTable>,
    _frozen: Frozen,
}

impl FloodRig {
    /// A client with one path ("home") on a flood socket, up. The clock stands still.
    async fn up() -> FloodRig {
        // Room for everything a test sends, so no packet is lost to a full adapter queue.
        FloodRig::up_with(1, 1 << 16).await
    }

    /// Like `up`, with `links` paths, and a queue of `queue` packets to the adapter. The paths
    /// read the same datagrams: when both wait, the one that waits longer gets the next.
    async fn up_with(links: u8, queue: usize) -> FloodRig {
        FloodRig::build(links, queue, ClientOptions::default()).await
    }

    /// Like `up`, with `options`.
    async fn up_options(options: ClientOptions) -> FloodRig {
        FloodRig::build(1, 1 << 16, options).await
    }

    async fn build(links: u8, queue: usize, options: ClientOptions) -> FloodRig {
        let frozen = freeze();
        let server_key = StaticKeypair::generate();
        let client_key = StaticKeypair::generate();
        let table = Arc::new(LinkTable::new(Config::default()));
        for (name, ip) in [("home", HOME), ("second", PHONE)].into_iter().take(links.into()) {
            table.add_static(name, LinkKind::Ethernet, LinkAddrs { v4: Some(ip), v6: None }, 10);
        }
        let counters = Arc::new(TunnelCounters::default());
        let net = FloodNet::new(&server_key, &client_key, counters.clone());
        let (to_adapter, adapter) = mpsc::channel(queue);
        let params = TunnelParams {
            server: "127.0.0.1:9".parse().expect("addr"),
            server_key: server_key.public,
            keypair: copy_key(&client_key),
        };
        let client = TunnelClient::start_with_options(net.clone(), params, table.clone(), to_adapter, counters, options);
        let r = FloodRig { client, net, adapter, _table: table, _frozen: frozen };
        assert!(r.yield_until(|r| r.client.is_up()).await, "not up: {:?}", r.client.state());
        r.yield_until(|_| false).await;
        r
    }

    /// Lets the tasks run (the clock does not move) until `cond` holds, at most 10,000 turns.
    async fn yield_until(&self, mut cond: impl FnMut(&FloodRig) -> bool) -> bool {
        for _ in 0..10_000 {
            if cond(self) {
                return true;
            }
            tokio::task::yield_now().await;
        }
        cond(self)
    }

    fn features(&self) -> Option<Features> {
        match self.client.state() {
            TunnelState::Up { features, .. } => Some(features),
            _ => None,
        }
    }

    /// Lets `time` pass, 50 ms at a time.
    async fn run_for(&self, time: Duration) {
        let end = Instant::now() + time;
        while Instant::now() < end {
            tokio::time::advance(Duration::from_millis(50)).await;
            for _ in 0..200 {
                tokio::task::yield_now().await;
            }
        }
    }

    /// Lets time pass until the client makes a new session. It took the answer already.
    async fn next_session(&self) {
        let before = self.net.inits().len();
        for _ in 0..130 * 20 {
            self.run_for(Duration::from_millis(50)).await;
            if self.net.inits().len() > before {
                return;
            }
        }
        panic!("no new session");
    }

    /// Bonded downloads for half a second. Returns for each path report the client sent about
    /// them whether it has times.
    async fn reports_with_times(&self) -> Vec<bool> {
        self.net.take_controls();
        for seq in 0..10 {
            self.net.push_raw(vec![self.net.seal(Flags::BONDED, &flow_down(seq, 200))]);
            self.run_for(Duration::from_millis(50)).await;
        }
        let sent = self.net.take_controls();
        sent.iter()
            .filter_map(|c| match c {
                Control::PathReport(_) => Some(false),
                Control::TimedReport(_) => Some(true),
                _ => None,
            })
            .collect()
    }

    /// Waits until the client has handled every datagram.
    async fn all_read(&self) {
        assert!(self.yield_until(|r| r.net.waiting() == 0).await, "not all read");
        self.yield_until(|_| false).await;
    }

    /// The adapter takes `n` packets.
    fn take(&mut self, n: usize) {
        for _ in 0..n {
            self.adapter.try_recv().expect("a packet");
        }
    }

    /// Needs two links. Bonded packets 0 and 1 go out, and the reorder buffer is full with
    /// `MAX_HELD` after them. Packet 2 and every `every`th after it are missing. Returns those:
    /// each one that comes lets out the held ones up to the next.
    async fn hold_a_full_release(&self, every: usize) -> Vec<Vec<u8>> {
        self.net.push_control(&Control::Hello { features: Features::ALL_08 });
        self.yield_until(|_| false).await;
        let seal = |seq: usize| {
            self.net.seal(Flags::BONDED, &flow_down(u32::try_from(seq).expect("seq"), 200))
        };
        // Bonded data on both paths: from now on a bonded packet waits for a lower counter.
        for seq in [0, 1] {
            self.net.push_raw(vec![seal(seq)]);
            self.yield_until(|_| false).await;
        }
        let (mut missing, mut held) = (Vec::new(), Vec::new());
        for i in 0.. {
            if held.len() == MAX_HELD {
                break;
            }
            let to = if i % every == 0 { &mut missing } else { &mut held };
            to.push(seal(2 + i));
        }
        self.net.push_raw(held);
        self.all_read().await;
        assert_eq!(self.adapter.len(), 2, "the others wait");
        missing
    }

    fn left(&self, seq: u32) -> Option<u64> {
        self.net.uploads().iter().find(|(s, _)| *s == seq).map(|(_, opened)| *opened)
    }
}

#[tokio::test(start_paused = true)]
async fn upload_moves_while_a_download_floods_the_client() {
    let r = FloodRig::up().await;
    let start = Instant::now();
    let batch = client::RECV_BATCH as u64;
    let mut pushed = 0;

    // Uploads queued while the reader runs ahead of the client (in the middle of its reads):
    // `last` leaves after at most one batch of opened datagrams, and the download still flows
    // then (more of it waits to be opened).
    let mut burst = async |packets: std::ops::Range<u32>| {
        pushed += 2000;
        r.net.push_data(2000);
        let last = packets.end - 1;
        r.net.burst_after(500, r.client.up.clone(), packets.map(up_packet).collect());
        assert!(r.yield_until(|r| r.left(last).is_some()).await, "upload {last} never left");
        let before = r.net.burst_opened().expect("the uploads were queued");
        let at = r.left(last).expect("left");
        assert!(at - before <= batch, "upload {last} waited behind {} datagrams", at - before);
        assert!(at < pushed, "the download ran dry: the test proves nothing");
    };
    // One upload at a time.
    for seq in 0..10 {
        burst(seq..seq + 1).await;
    }
    // Two batches of uploads at once: one batch of the download at most in between.
    burst(100..100 + 2 * batch as u32).await;

    // Far more uploads than the queue holds: the rest is dropped, like on a full link.
    pushed += 3000;
    r.net.push_data(3000);
    for seq in 1000..6000 {
        r.client.send(&up_packet(seq), Treatment::default()).expect("up");
    }
    let last = 1000 + UP_QUEUE as u32 - 1;
    assert!(r.yield_until(|r| r.left(last).is_some()).await, "the queued uploads never left");
    // Let the download end, then make sure nothing more comes out of a queue.
    assert!(r.yield_until(|r| r.net.opened() == pushed).await, "the download did not end");
    r.yield_until(|_| false).await;
    let big: Vec<u32> = r.net.uploads().iter().map(|(s, _)| *s).filter(|s| *s >= 1000).collect();
    assert_eq!(big, (1000..=last).collect::<Vec<_>>(), "the queue holds {UP_QUEUE}, in order");

    // Everything in order, and no time passed: nothing waited on a timer.
    let ups: Vec<u32> = r.net.uploads().iter().map(|(s, _)| *s).collect();
    assert!(ups.is_sorted(), "uploads in order");
    assert_eq!(r.net.waiting(), 0);
    assert_eq!(Instant::now(), start);
    assert!(r.client.is_up());
}

/// The longest release of the reorder buffer (`MAX_HELD` packets) fits in the queue to the
/// adapter, with room for what comes right after it.
#[tokio::test(start_paused = true)]
async fn a_full_release_reaches_the_adapter() {
    let mut r = FloodRig::up_with(2, DOWN_QUEUE).await;
    let mut rest = r.hold_a_full_release(usize::MAX).await;
    // The missing one comes, with 1,000 plain packets behind it. The adapter takes nothing
    // meanwhile.
    let last = 3 + MAX_HELD + 1000;
    rest.extend((3 + MAX_HELD..last).map(|seq| {
        r.net.seal(Flags::NONE, &flow_down(u32::try_from(seq).expect("seq"), 200))
    }));
    r.net.push_raw(rest);
    r.all_read().await;
    let mut got = Vec::new();
    while let Ok(p) = r.adapter.try_recv() {
        got.push(udp_seq(&p) as usize);
    }
    assert_eq!(got.len(), last, "some were dropped");
    assert!(got.iter().copied().eq(0..last), "in order");
}

/// With several gaps, what the reorder buffer holds goes out in parts, one per gap that is filled.
/// All of it fits, in 2 and 4 parts and in parts of 9 and 4 packets. The missing packets never
/// waited: they fit as long as `DOWN_PLAIN` of them do.
#[tokio::test(start_paused = true)]
async fn a_full_release_in_parts_reaches_the_adapter() {
    // The missing packets come one by one, or in one burst.
    for (every, burst) in [(MAX_HELD / 2 + 1, 1), (MAX_HELD / 4 + 1, 1), (10, MAX_HELD), (5, MAX_HELD)] {
        let mut r = FloodRig::up_with(2, DOWN_QUEUE).await;
        let missing = r.hold_a_full_release(every).await;
        let not_held = 2 + missing.len();
        for late in missing.chunks(burst) {
            r.net.push_raw(late.to_vec());
            r.all_read().await;
        }
        let mut got = Vec::new();
        while let Ok(p) = r.adapter.try_recv() {
            got.push(udp_seq(&p) as usize);
        }
        assert_eq!(got.len(), MAX_HELD + not_held.min(DOWN_PLAIN), "every {every}");
        assert!(got.is_sorted(), "in order, every {every}");
        let held = got.iter().filter(|&&seq| seq >= 2 && (seq - 2) % every != 0).count();
        assert_eq!(held, MAX_HELD, "every {every}");
    }
}

/// Plain packets that come between the parts of a release get in too, until `DOWN_PLAIN` packets
/// that never waited are in the queue.
#[tokio::test(start_paused = true)]
async fn plain_packets_get_in_between_the_parts_of_a_release() {
    let mut r = FloodRig::up_with(2, DOWN_QUEUE).await;
    let missing = r.hold_a_full_release(10).await;
    let net = r.net.clone();
    let ping = |n: usize| {
        let seq = u32::try_from(100_000 + n).expect("seq");
        net.seal(Flags::NONE, &flow_down(seq, 200))
    };
    let not_held = 2 + missing.len();
    let mut burst = Vec::new();
    for (n, late) in missing.into_iter().enumerate() {
        burst.push(late);
        if n % 10 == 0 {
            burst.push(ping(n));
        }
    }
    let pings = burst.len() + 2 - not_held;
    r.net.push_raw(burst);
    r.all_read().await;
    assert_eq!(r.adapter.len(), MAX_HELD + not_held + pings, "all of them");
    // Up to the limit, and not more.
    r.net.push_raw((0..100).map(ping).collect());
    r.all_read().await;
    assert_eq!(r.adapter.len(), MAX_HELD + DOWN_PLAIN);
    // Pings get in again as soon as the adapter has taken some that never waited: 0 and 1.
    r.take(2);
    r.net.push_raw((0..100).map(ping).collect());
    r.all_read().await;
    assert_eq!(r.adapter.len(), MAX_HELD + DOWN_PLAIN);
}

/// The room for a long release is not for plain downloads: with an adapter that takes nothing,
/// `DOWN_PLAIN` of them wait, with a server of 0.7 and of 0.8. So pings don't wait longer.
#[tokio::test(start_paused = true)]
async fn plain_downloads_do_not_fill_the_room_for_a_release() {
    for hello in [false, true] {
        let mut r = FloodRig::up_with(1, DOWN_QUEUE).await;
        if hello {
            r.net.push_control(&Control::Hello { features: Features::ALL_08 });
        }
        r.net.push_data(3000);
        r.all_read().await;
        assert_eq!(r.adapter.len(), DOWN_PLAIN, "hello {hello}");
        // The adapter takes some: only their places are free again.
        r.take(100);
        r.net.push_data(3000);
        r.all_read().await;
        assert_eq!(r.adapter.len(), DOWN_PLAIN, "hello {hello}");
    }
}

/// A download that comes faster than the adapter takes it does not get the places of a long
/// release as that leaves: the queue is short again once the release is gone.
#[tokio::test(start_paused = true)]
async fn plain_downloads_do_not_take_over_the_places_of_a_release() {
    let mut r = FloodRig::up_with(2, DOWN_QUEUE).await;
    let missing = r.hold_a_full_release(usize::MAX).await;
    r.take(2);
    r.net.push_raw(missing);
    r.all_read().await;
    let mut release = MAX_HELD + 1;
    assert_eq!(r.adapter.len(), release);
    while release > 0 {
        r.net.push_data(1500);
        r.all_read().await;
        let plain = r.adapter.len() - release;
        assert!((1000..=DOWN_PLAIN).contains(&plain), "{plain} besides {release} of the release");
        let taken = release.min(1200);
        r.take(taken);
        release -= taken;
    }
    r.net.push_data(1500);
    r.all_read().await;
    assert_eq!(r.adapter.len(), DOWN_PLAIN);
}

#[tokio::test(start_paused = true)]
async fn received_datagrams_are_drained_in_batches() {
    let mut r = FloodRig::up().await;
    while r.adapter.try_recv().is_ok() {}
    let wakes = r.client.wakes();

    // 32 datagrams wait on the socket: the client takes them in one pass.
    r.net.push_data(client::RECV_BATCH);
    assert!(r.yield_until(|r| r.net.opened() == client::RECV_BATCH as u64).await, "not all opened");
    r.yield_until(|_| false).await;
    assert_eq!(r.client.wakes() - wakes, 1, "one wake for the whole batch");
    let mut got = Vec::new();
    while let Ok(p) = r.adapter.try_recv() {
        got.push(seq_of(&p));
    }
    assert_eq!(got, (0..client::RECV_BATCH as u32).collect::<Vec<_>>(), "all of them, in order");

    // One more than a batch: two passes, still in order.
    let wakes = r.client.wakes();
    r.net.push_data(client::RECV_BATCH + 1);
    r.yield_until(|_| false).await;
    assert_eq!(r.client.wakes() - wakes, 2);
    let mut got = Vec::new();
    while let Ok(p) = r.adapter.try_recv() {
        got.push(seq_of(&p));
    }
    let first = client::RECV_BATCH as u32;
    assert_eq!(got, (first..2 * first + 1).collect::<Vec<_>>());
}

// ---------------------------------------------------------------------------------------------
// 0.7.1.
// ---------------------------------------------------------------------------------------------

/// The params of a client with a new key, for a server with `server_key`.
fn params_for(server_key: &StaticKeypair) -> TunnelParams {
    TunnelParams {
        server: "127.0.0.1:9".parse().expect("addr"),
        server_key: server_key.public,
        keypair: StaticKeypair::generate(),
    }
}

/// Lets the tasks run (the clock does not move) until `done`, at most 10,000 turns.
async fn turns_until(mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..10_000 {
        if done() {
            return true;
        }
        tokio::task::yield_now().await;
    }
    done()
}

#[tokio::test(start_paused = true)]
async fn a_batch_without_a_session_is_dropped_with_one_log_line() {
    let log = crate::testlog::record();
    let _frozen = freeze();
    let server_key = StaticKeypair::generate();
    let table = Arc::new(LinkTable::new(Config::default()));
    table.add_static("home", LinkKind::Ethernet, LinkAddrs { v4: Some(HOME), v6: None }, 10);
    let counters = Arc::new(TunnelCounters::default());
    // The server knows another client: it never answers, so the client has no session.
    let net = FloodNet::new(&server_key, &StaticKeypair::generate(), counters.clone());
    let (to_adapter, _adapter) = mpsc::channel(16);
    let client = TunnelClient::start_with(net.clone(), params_for(&server_key), table, to_adapter, counters);
    assert!(turns_until(|| net.inits().len() == 1).await, "the handshake init went out");

    // A whole batch of data datagrams arrives (sent under an old session, or forged).
    let batch = client::RECV_BATCH;
    net.push_raw((0..batch as u64).map(|n| forged(Kind::Data, 7, n, 24 + 16)).collect());
    let no_session = || log.matching(tracing::Level::DEBUG, "no session");
    assert!(turns_until(|| !no_session().is_empty()).await, "the batch was not handled");
    turns_until(|| false).await;
    let lines = no_session();
    assert_eq!(lines.len(), 1, "one line for the batch: {lines:?}");
    assert!(lines[0].contains(&format!("count={batch}")), "{lines:?}");
    assert_eq!(client.state(), TunnelState::Connecting);
}

/// The adapter of a link "home" on 192.0.2.2, for `LinkTable::apply`: such a link can go away
/// and come back. (The tests' loopback links can't: Windows' adapter list never has them.)
fn home_adapter() -> linkfuse_core::Interface {
    linkfuse_core::Interface {
        name: "home".into(),
        description: String::new(),
        kind: LinkKind::Ethernet,
        up: true,
        addrs: vec![Ipv4Addr::new(192, 0, 2, 2).into()],
        gateways: vec![Ipv4Addr::new(192, 0, 2, 1).into()],
        adapter_id: None,
        dns: Vec::new(),
        networks: Vec::new(),
    }
}

#[tokio::test(start_paused = true)]
async fn a_path_that_comes_back_waits_1_s_again() {
    let log = crate::testlog::record();
    let server_key = StaticKeypair::generate();
    let table = Arc::new(LinkTable::new(Config::default()));
    table.apply(vec![home_adapter()]);
    let counters = Arc::new(TunnelCounters::default());
    // The server never answers (it knows another client). No real socket: the clock runs on
    // by itself whenever every task waits.
    let net = FloodNet::new(&server_key, &StaticKeypair::generate(), counters.clone());
    let (to_adapter, _adapter) = mpsc::channel(16);
    let t0 = Instant::now();
    let _client = TunnelClient::start_with(net.clone(), params_for(&server_key), table.clone(), to_adapter, counters);
    // One path, so each round is one try: at 0, 2 and 6 s, waiting 1, 2 and 3 s. The next
    // round starts at 13 s.
    tokio::time::sleep_until(t0 + Duration::from_millis(10_500)).await;
    // The link goes away; the client drops its path at its next look (each second)...
    table.apply(Vec::new());
    tokio::time::sleep_until(t0 + Duration::from_millis(11_500)).await;
    assert_eq!(log.matching(tracing::Level::INFO, "the tunnel path is gone").len(), 1);
    // ...and comes back: a new path, whose first try waits 1 s.
    table.apply(vec![home_adapter()]);
    tokio::time::sleep_until(t0 + 25 * SEC).await;
    let at: Vec<Duration> = net.inits().iter().map(|t| *t - t0).collect();
    // The try at 13 s fails at 14 s, and the next round is 8 s later: 22 s. With the old
    // path's 3 s wait, it would be 24 s.
    let want = [0, 2, 6, 13, 22];
    assert_eq!(at.len(), want.len(), "{at:?}");
    for (got, want) in at.iter().zip(want) {
        assert!(near(*got, Duration::from_secs(want), Duration::from_millis(20)), "{at:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_rekey_that_succeeds_resets_the_wait() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    let log = r.net.log();
    let created = log.iter().find(|s| s.kind == Kind::HandshakeInit as u8).map(|s| s.at).expect("an init");
    // Both links stop answering just before the rekey is due (120 s after the session began).
    // Its rounds at 120 s (1 s per path) and 123 s (2 s per path) fail. Home is back before
    // the third round (129 s), and answers its try (which would wait 3 s) at once.
    while Instant::now() < created + Duration::from_millis(119_500) {
        r.step(Duration::from_millis(50)).await;
    }
    let old = r.net.last_transport_session().expect("a session");
    r.net.drop_link(HOME, true);
    r.net.drop_link(PHONE, true);
    while Instant::now() < created + Duration::from_millis(127_500) {
        r.step(Duration::from_millis(50)).await;
    }
    assert_eq!(r.net.sent(HOME, Kind::HandshakeInit), 1 + 2, "two failed tries on home");
    r.net.drop_link(HOME, false);
    r.wait_until(5 * SEC, |r| r.net.last_transport_session().is_some_and(|s| s != old))
        .await
        .expect("rekeyed");
    assert_eq!(r.net.sent(HOME, Kind::HandshakeInit), 1 + 3, "the rekey took home's third try");

    // Home stops answering again: a new round. Home's try waits 1 s again (the rekey's answer
    // reset it), so the phone's try comes 1 s after it, not 3 s.
    let from = Instant::now();
    r.net.drop_link(HOME, true);
    r.run_for(10 * SEC, Duration::from_millis(50)).await;
    let first = |ip: Ipv4Addr| {
        let log = r.net.log();
        log.iter().find(|s| s.ip == ip && s.kind == Kind::HandshakeInit as u8 && s.at > from).map(|s| s.at)
    };
    let (home, phone) = (first(HOME).expect("a try on home"), first(PHONE).expect("a try on the phone"));
    assert!(near(phone - home, SEC, Duration::from_millis(60)), "{:?}", phone - home);
}

// ---------------------------------------------------------------------------------------------
// 0.8: negotiation, bonding, send twice, plans, reports, reorder.
// ---------------------------------------------------------------------------------------------

/// What the server's fake pinger answers for `PUBLIC`.
const MEASURED: Duration = Duration::from_millis(23);

const BONDED: Treatment = Treatment { bonded: true, twice: false, game: false };
const TWICE: Treatment = Treatment { bonded: false, twice: true, game: false };

/// A UDP packet of `len` bytes (at least 32) from `src` to `dst`, carrying `seq` after the UDP
/// header.
fn udp(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), seq: u32, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len.max(32)];
    p[0] = 0x45;
    let total = u16::try_from(p.len()).expect("fits");
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.0.octets());
    p[16..20].copy_from_slice(&dst.0.octets());
    p[20..22].copy_from_slice(&src.1.to_be_bytes());
    p[22..24].copy_from_slice(&dst.1.to_be_bytes());
    p[24..26].copy_from_slice(&(total - 20).to_be_bytes());
    p[28..32].copy_from_slice(&seq.to_be_bytes());
    p
}

fn udp_seq(p: &[u8]) -> u32 {
    let b: [u8; 4] = p.get(28..32).and_then(|b| b.try_into().ok()).expect("a test packet");
    u32::from_be_bytes(b)
}

/// A packet of the test flow, up (from the client) or down (to it).
fn flow_up(seq: u32, len: usize) -> Vec<u8> {
    udp((CLIENT_INNER, 4000), (PUBLIC, 5000), seq, len)
}

fn flow_down(seq: u32, len: usize) -> Vec<u8> {
    udp((PUBLIC, 5000), (CLIENT_INNER, 4000), seq, len)
}

#[tokio::test(start_paused = true)]
async fn an_idle_phone_that_answers_1500_ms_late_stays_usable() {
    let mut r = Rig::new().await;
    r.ready().await;
    r.phone.take_suspect();
    let plans = r.plans().len();
    r.net.answers_late(PHONE, Duration::from_millis(1500));
    r.run_for(60 * SEC, Duration::from_millis(10)).await;
    assert!(!r.phone.take_suspect(), "the phone counted as dead");
    let plans = &r.plans()[plans..];
    assert!(plans.iter().all(|p| p.iter().any(|e| e.path == 1)), "{plans:?}");
}

/// The phone stops answering just after a check, and home `later` after that. How long after home
/// stopped the phone counts as dead, and the tunnel as unavailable.
async fn both_paths_gone(later: Duration) -> (Duration, Duration) {
    let mut r = Rig::new().await;
    r.ready().await;
    let checks = r.net.sent(PHONE, Kind::Keepalive);
    r.wait_until(6 * SEC, |r| r.net.sent(PHONE, Kind::Keepalive) > checks).await.expect("a check");
    r.step(Duration::from_millis(10)).await;
    r.phone.take_suspect();
    r.net.drop_link(PHONE, true);
    r.run_for(later, Duration::from_millis(10)).await;
    assert!(!r.phone.take_suspect(), "too early");
    r.net.drop_link(HOME, true);
    let dead = r.wait_until(10 * SEC, |r| r.phone.take_suspect()).await.expect("the phone counts as dead");
    let down = r.wait_until(10 * SEC, |r| !matches!(r.state(), TunnelState::Up { .. })).await.expect("unavailable");
    (dead, dead + down)
}

/// Once the home line is gone too, a dead phone is found as fast as in 0.9.1: its own check may
/// wait longer for an answer, but the active path never does.
#[tokio::test(start_paused = true)]
async fn a_gone_spare_phone_is_found_within_a_second_of_the_home_line() {
    // When home stops, and the two times in 0.9.1, in ms.
    let before = [(100, 2140, 4140), (1500, 2240, 4240), (4300, 1690, 3690), (4600, 1390, 3390), (4900, 1090, 3100)];
    for (later, dead_before, down_before) in before {
        let (dead, down) = both_paths_gone(Duration::from_millis(later)).await;
        assert!(dead <= Duration::from_millis(dead_before + 50), "{later}: dead after {dead:?}");
        assert!(down <= Duration::from_millis(down_before + 50), "{later}: unavailable after {down:?}");
    }
}

/// A line that died as the active path becomes a spare one. That alone does not bring it back.
#[tokio::test(start_paused = true)]
async fn a_dead_home_line_is_not_taken_for_alive_when_the_phone_takes_over() {
    let mut r = Rig::new().await;
    r.ready().await;
    r.net.drop_link(HOME, true);
    r.wait_up_on("phone", 3 * SEC).await;
    assert!(r.home.take_suspect());
    let start = Instant::now();
    while start.elapsed() < 6 * SEC {
        r.step(Duration::from_millis(10)).await;
        assert_eq!(r.path().as_deref(), Some("phone"), "after {:?}", start.elapsed());
    }
    assert!(!r.home.take_suspect(), "it came back and died again");
}

/// Options with `name` listed for bonding (a capped link that may carry bonded packets).
fn listing(name: &'static str) -> ClientOptions {
    ClientOptions { bonding_links: Arc::new(move |n: &str| n == name), ..ClientOptions::default() }
}

impl Rig {
    /// Up on home with the 0.9 features, and every path has its round-trip time.
    async fn ready(&mut self) {
        self.wait_up_on("home", 2 * SEC).await;
        self.wait_until(SEC, |r| r.features() == Some(Features::ALL_09)).await.expect("the features");
        self.run_for(2 * SEC, Duration::from_millis(50)).await;
    }

    /// Home's line is full for 0.3 s of bonded uploads (its round trip grows by 10 ms): its
    /// speed is found. Without that, no path takes overflow.
    async fn home_was_full(&mut self) {
        self.net.delay(HOME, Duration::from_millis(10));
        self.bonded_load(Duration::from_millis(300), 10, 1400).await;
        self.net.delay(HOME, Duration::ZERO);
    }

    /// Sends `per_step` bonded packets of `len` bytes each 10 ms for `time`.
    async fn bonded_load(&mut self, time: Duration, per_step: u32, len: usize) {
        let start = Instant::now();
        let mut seq = 0;
        while start.elapsed() < time {
            for _ in 0..per_step {
                let _ = self.client().send(&flow_up(seq, len), BONDED);
                seq += 1;
            }
            self.step(Duration::from_millis(10)).await;
            self.device_packets().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_0_7_server_leaves_features_off_without_delay() {
    let mut r = Rig::build_with(true, ClientOptions::default(), true).await;
    let took = r.wait_up_on("home", 3 * SEC).await;
    assert!(took < SEC / 2, "up after {took:?}: no wait for the Hello");
    assert_eq!(r.net.handshakes(), 1);
    assert_eq!(r.features(), Some(Features(0)));
    r.run_for(8 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.net.sent(HOME, Kind::Control), 5, "five tries of Hello, 1 s apart, then none");
    assert_eq!(r.net.sent(PHONE, Kind::Control), 0, "only on the active path");
    assert_eq!(r.features(), Some(Features(0)), "the window's notice: the server lacks them");

    // Every treatment goes flag-less, as in 0.7.1, and arrives.
    r.device_packets().await;
    let all = Treatment { bonded: true, twice: true, game: true };
    for seq in 0..10 {
        r.client().send(&up_packet(seq), all).expect("up");
    }
    r.run_for(SEC / 2, Duration::from_millis(10)).await;
    let up: Vec<u32> = r.device_packets().await.iter().map(|p| seq_of(p)).collect();
    assert_eq!(up, (0..10).collect::<Vec<_>>());
    assert!(r.net.log().iter().all(|s| s.flags == 0), "a datagram with flags went to a 0.7 server");
    assert_eq!(r.net.sent(PHONE, Kind::Data), 0);
    assert!(r.client().measure(PUBLIC).is_none());
    assert!(r.both_ways(99, SEC).await);
}

#[tokio::test(start_paused = true)]
async fn the_features_are_known_only_once_the_hello_settles() {
    // A 0.7 server: up at once, but "no features" is only final after the last Hello try. The
    // window's notice waits for that, so it never flashes while the answer may still come.
    let mut r = Rig::build_with(true, ClientOptions::default(), true).await;
    r.wait_up_on("home", 3 * SEC).await;
    assert_eq!(r.features(), Some(Features(0)));
    assert_eq!(r.features_known(), Some(false), "the Hello still waits for its answer");
    let took = r.wait_until(10 * SEC, |r| r.features_known() == Some(true)).await.expect("settled");
    assert!(took >= 3 * SEC && took <= 6 * SEC, "settled after {took:?}");
    assert_eq!(r.features(), Some(Features(0)), "the server lacks them");
    // A rekey asks again, but what was found stays known: the notice doesn't go away meanwhile.
    let handshakes = r.net.handshakes();
    let start = Instant::now();
    while start.elapsed() < 130 * SEC {
        r.step(Duration::from_millis(50)).await;
        assert_eq!(r.features_known(), Some(true), "{:?}", r.state());
    }
    assert!(r.net.handshakes() > handshakes, "a rekey happened");

    // A 0.9 server: known with its answer.
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    let took = r.wait_until(SEC, |r| r.features_known() == Some(true)).await.expect("settled");
    assert!(took < SEC / 2, "settled after {took:?}");
    assert_eq!(r.features(), Some(Features::ALL_09));
}

#[tokio::test(start_paused = true)]
async fn hello_answer_turns_features_on() {
    let mut r = Rig::new().await;
    r.wait_up_on("home", 2 * SEC).await;
    let took = r.wait_until(SEC, |r| r.features() == Some(Features::ALL_09)).await.expect("the features");
    assert!(took < SEC / 2, "features after {took:?}");
    r.run_for(5 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.net.sent(HOME, Kind::Control), 1, "one Hello, answered at once");
    let hello = r.net.sent_of(HOME, Kind::Control)[0];
    assert_eq!(hello.len, 16 + 2 + 16, "a sealed Hello");

    // A rekey: a Hello in the new session too; the features stay on throughout.
    let handshakes = r.net.handshakes();
    let start = Instant::now();
    while start.elapsed() < 120 * SEC {
        r.step(Duration::from_millis(50)).await;
        assert_eq!(r.features(), Some(Features::ALL_09), "{:?}", r.state());
    }
    assert_eq!(r.net.handshakes(), handshakes + 1, "one rekey");
    let hellos = r.net.sent_of(HOME, Kind::Control);
    assert_eq!(hellos.len(), 2, "one Hello per session");
    assert_ne!(hellos[0].session, hellos[1].session);
    assert!(r.both_ways(1, SEC).await);
}

#[tokio::test(start_paused = true)]
async fn bonded_uploads_use_both_links() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.device_packets().await;
    for seq in 0..200u32 {
        r.client().send(&flow_up(seq, 64), BONDED).expect("up");
        if seq % 10 == 9 {
            r.step(Duration::from_millis(10)).await;
        }
    }
    let mut got = Vec::new();
    let start = Instant::now();
    while start.elapsed() < SEC {
        r.step(Duration::from_millis(10)).await;
        got.extend(r.device_packets().await.iter().map(|p| udp_seq(p)));
    }
    assert_eq!(got, (0..200).collect::<Vec<_>>(), "every packet once, in order");
    let bonded = |ip| r.net.sent_of(ip, Kind::Data).iter().filter(|s| s.flags == Flags::BONDED.0).count();
    let (home, phone) = (bonded(HOME), bonded(PHONE));
    assert_eq!(home + phone, 200);
    assert!(home >= 50 && phone >= 50, "home {home}, phone {phone}");
    let plan = r.plans().last().cloned().expect("a plan went out");
    assert_eq!(plan.len(), 2, "{plan:?}");
    assert_eq!(plan.iter().map(|e| u32::from(e.share)).sum::<u32>(), 1000, "{plan:?}");
    assert!(plan.iter().all(|e| !e.overflow), "{plan:?}");
}

#[tokio::test(start_paused = true)]
async fn capped_link_not_listed_never_carries_bonded_packets() {
    // Far more than home's pace: the uploads wait, and overflow would start.
    let mut r = Rig::new().await;
    r.ready().await;
    r.home_was_full().await;
    r.bonded_load(2 * SEC, 40, 1400).await;
    assert_eq!(r.net.sent(PHONE, Kind::Data), 0, "the phone carried bonded packets");
    assert!(r.net.sent(HOME, Kind::Data) > 100);
    let plans = r.plans();
    assert!(!plans.is_empty());
    assert!(plans.iter().all(|p| p.len() == 1 && !p[0].overflow), "{plans:?}");

    // Listed, the same load spills over to the phone: the test above proves something.
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.home_was_full().await;
    r.bonded_load(2 * SEC, 40, 1400).await;
    assert!(r.net.sent(PHONE, Kind::Data) > 0, "a listed phone takes the overflow");
    let plan = r.plans().last().cloned().expect("a plan");
    assert!(plan.iter().any(|e| e.overflow && e.share == 0), "{plan:?}");
}

#[tokio::test(start_paused = true)]
async fn cap_used_up_drops_the_phone_from_the_plan_within_a_second() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    // Light bonded traffic: the plan names the phone (for overflow), though it carries none.
    r.bonded_load(SEC, 1, 200).await;
    let plan = r.plans().last().cloned().expect("a plan");
    assert_eq!(plan.len(), 2, "{plan:?}");
    assert!(plan.iter().any(|e| e.overflow), "{plan:?}");

    r.phone.set_data_cap(Some(1));
    let start = Instant::now();
    let mut seq = 1_000_000;
    let took = loop {
        let _ = r.client().send(&flow_up(seq, 200), BONDED);
        seq += 1;
        r.step(Duration::from_millis(10)).await;
        let last = r.plans().last().cloned().expect("a plan");
        if last.len() == 1 && !last[0].overflow {
            break start.elapsed();
        }
        assert!(start.elapsed() < 2 * SEC, "the phone is still in the plan: {last:?}");
    };
    assert!(took < SEC, "the plan dropped the phone after {took:?}");
    let phone = r.net.sent(PHONE, Kind::Data);
    r.bonded_load(SEC, 40, 1400).await;
    assert_eq!(r.net.sent(PHONE, Kind::Data), phone, "a phone whose cap is used up carries nothing");
}

#[tokio::test(start_paused = true)]
async fn twice_sends_one_datagram_on_two_links() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.device_packets().await;
    for seq in 0..20 {
        r.client().send(&up_packet(seq), TWICE).expect("up");
        r.step(Duration::from_millis(10)).await;
    }
    r.run_for(SEC / 2, Duration::from_millis(10)).await;
    let copies = |ip| -> Vec<(u64, usize, u32)> {
        let flags = Flags::TWICE.union(Flags::COPY).0;
        let sent = r.net.sent_of(ip, Kind::Data);
        sent.iter().filter(|s| s.flags == flags).map(|s| (s.counter, s.len, s.session)).collect()
    };
    let (home, phone) = (copies(HOME), copies(PHONE));
    assert_eq!(home.len(), 20, "{home:?}");
    assert_eq!(home, phone, "the same datagram (counter, size, session) on both links");
    let mut up: Vec<u32> = r.device_packets().await.iter().map(|p| seq_of(p)).collect();
    up.sort_unstable();
    assert_eq!(up, (0..20).collect::<Vec<_>>(), "each packet delivered once");
}

#[tokio::test(start_paused = true)]
async fn a_game_that_never_pauses_still_gets_copies_when_the_first_keepalive_was_lost() {
    // Found in a simulation of two lines: on a line with loss, the
    // home line's first keep-alive answer was lost, then a game's answers came every 20 ms.
    // The active path waits for idle before a keep-alive, so it never got a round-trip time
    // while the phone had one, and copies need one on both paths: no copies for good.
    let mut r = Rig::build(false).await;
    // Home's keep-alives are lost from the start; the phone's are answered.
    r.net.lose_kind_on(HOME, Kind::Keepalive, true);
    r.wait_up_on("home", 2 * SEC).await;
    r.wait_until(SEC, |r| r.features() == Some(Features::ALL_09)).await.expect("the features");
    r.device_packets().await;
    r.adapter_packets();
    let copies = |r: &Rig, ip| {
        let flags = Flags::TWICE.union(Flags::COPY).0;
        r.net.sent_of(ip, Kind::Data).iter().filter(|s| s.flags == flags).count()
    };
    let mut seq = 0;
    let mut game = |r: &Rig| {
        let _ = r.client().send(&up_packet(seq), TWICE);
        seq += 1;
        seq
    };
    // The game starts; its answers keep the home line busy.
    let start = Instant::now();
    while start.elapsed() < 2 * SEC {
        let s = game(&r);
        r.server.dev.inject(&down_packet(s)).await.expect("inject");
        r.step(Duration::from_millis(20)).await;
    }
    assert!(!r.net.arrived(PHONE, Kind::Keepalive).is_empty(), "the phone has a round-trip time");
    // Home's keep-alives get through again. The game goes on, never pausing: within a second
    // home has a round-trip time, and every game packet goes on both links.
    r.net.lose_kind_on(HOME, Kind::Keepalive, false);
    let mut before = None;
    let start = Instant::now();
    while start.elapsed() < 3 * SEC {
        if before.is_none() && start.elapsed() >= SEC {
            before = Some((copies(&r, HOME), copies(&r, PHONE)));
        }
        let s = game(&r);
        r.server.dev.inject(&down_packet(s)).await.expect("inject");
        r.step(Duration::from_millis(20)).await;
    }
    let before = before.expect("counted after a second");
    let after = (copies(&r, HOME), copies(&r, PHONE));
    assert_eq!((after.0 - before.0, after.1 - before.1), (100, 100), "copies before {before:?}, after {after:?}");
}

#[tokio::test(start_paused = true)]
async fn a_dying_path_flushes_the_reorder() {
    a_path_dies_in_a_bonded_download(Duration::from_millis(10)).await;
}

#[tokio::test(start_paused = true)]
async fn a_dying_path_never_turns_packets_around() {
    // A packet is held for 10 ms, longer than a step: some are still held when the phone's last
    // data gets 1 s old. Home's next packets must not overtake them.
    a_path_dies_in_a_bonded_download(Duration::from_millis(5)).await;
}

/// Review Focus 1: a bonded download over both links, four packets every `step`; the phone dies
/// in the middle. The packets are over 160 bytes: smaller ones never wait.
async fn a_path_dies_in_a_bonded_download(step: Duration) {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.adapter_packets();
    let start = Instant::now();
    let mut next = 0u32;
    let mut got: Vec<(u32, Duration)> = Vec::new();
    let mut injected_at: Vec<Duration> = Vec::new();
    let mut dead_at = None;
    while start.elapsed() < 5 * SEC {
        if dead_at.is_none() && start.elapsed() >= 2 * SEC {
            r.net.drop_link(PHONE, true);
            dead_at = Some(start.elapsed());
        }
        // Bonded uploads teach the server the flow, so its replies come bonded.
        let _ = r.client().send(&flow_up(next, 64), BONDED);
        for _ in 0..4 {
            r.server.dev.inject(&flow_down(next, 200)).await.expect("inject");
            injected_at.push(start.elapsed());
            next += 1;
        }
        r.step(step).await;
        r.device_packets().await;
        got.extend(r.adapter_packets().iter().map(|p| (udp_seq(p), start.elapsed())));
    }
    let bonded = |ip| r.net.arrived(ip, Kind::Data).iter().filter(|&&f| f & Flags::BONDED.0 != 0).count();
    assert!(bonded(HOME) > 20 && bonded(PHONE) > 20, "home {} phone {}", bonded(HOME), bonded(PHONE));
    let seqs: Vec<u32> = got.iter().map(|g| g.0).collect();
    // Nothing waits for the phone's very first packet: until it came, home carried the data
    // alone. So a few packets may come late in the first 0.1 s, and none after that.
    let mut newest = 0;
    let mut late: Vec<(u32, Duration)> = Vec::new();
    for &(seq, at) in &got {
        if seq < newest {
            late.push((seq, at));
        }
        newest = newest.max(seq);
    }
    let joined = |l: &(u32, Duration)| l.1 <= Duration::from_millis(100);
    assert!(late.len() <= 3 && late.iter().all(joined), "out of order: {late:?}");
    let gap = got.windows(2).map(|w| w[1].1 - w[0].1).max().expect("arrivals");
    assert!(gap < SEC / 2, "the download stopped for {gap:?}");
    // Once the plan has dropped the dead phone, nothing is lost.
    let dead_at = dead_at.expect("dead");
    let after: Vec<u32> = (0..next).filter(|&s| injected_at[s as usize] > dead_at + 3 * SEC / 2).collect();
    assert!(after.len() > 100);
    let missing: Vec<u32> = after.iter().copied().filter(|s| !seqs.contains(s)).collect();
    assert!(missing.is_empty(), "lost after the phone left the plan: {missing:?}");
}


#[tokio::test(start_paused = true)]
async fn a_socket_failure_flushes_the_reorder_at_once() {
    // As above, but the phone's socket fails: the held packets come out without the clock
    // moving (no hold runs out, no keepalive times out).
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.adapter_packets();
    let mut seq = 0u32;
    // The server learns the bonded flow, and downloads go over both links.
    for _ in 0..50 {
        let _ = r.client().send(&flow_up(seq, 64), BONDED);
        for _ in 0..4 {
            r.server.dev.inject(&flow_down(seq, 200)).await.expect("inject");
            seq += 1;
        }
        r.step(Duration::from_millis(10)).await;
        r.device_packets().await;
    }
    r.run_for(SEC / 2, Duration::from_millis(10)).await;
    assert_eq!(r.adapter_packets().len(), seq as usize, "all delivered before the test");
    let bonded = |r: &Rig, ip| r.net.arrived(ip, Kind::Data).iter().filter(|&&f| f & Flags::BONDED.0 != 0).count();
    assert!(bonded(&r, PHONE) > 10, "the phone carried no bonded downloads");

    // From now on the clock stands still. What comes on the phone is lost: home's datagrams
    // after a lost one wait in the reorder.
    let at = Instant::now();
    r.net.drop_link(PHONE, true);
    let home_before = bonded(&r, HOME);
    let first = seq;
    for _ in 0..40 {
        r.server.dev.inject(&flow_down(seq, 200)).await.expect("inject");
        seq += 1;
    }
    let mut got = Vec::new();
    for _ in 0..20 {
        settle().await;
        got.extend(r.adapter_packets().iter().map(|p| udp_seq(p)));
    }
    let on_home = bonded(&r, HOME) - home_before;
    assert!(on_home > 0 && on_home < 40, "{on_home} of 40 on home");
    assert!(got.len() < on_home, "nothing is held: {} of {on_home} delivered", got.len());

    // The phone's socket fails: the path is lost, and what it held comes out.
    r.net.fail_link(PHONE);
    for _ in 0..20 {
        settle().await;
        got.extend(r.adapter_packets().iter().map(|p| udp_seq(p)));
    }
    assert_eq!(Instant::now(), at, "the clock moved");
    assert_eq!(got.len(), on_home, "held packets still wait: {got:?}");
    assert!(got.is_sorted() && got.iter().all(|&s| (first..seq).contains(&s)), "{got:?}");
}

#[tokio::test(start_paused = true)]
async fn a_slow_copy_path_gets_copies_but_no_bonded_downloads() {
    // Home 20 ms, the phone 80 ms: the phone is outside the bonding set (more than 2 x 20 +
    // 20 ms) but one of the two paths for copies. The plan names it with share 0 and no
    // overflow (copies only), so the server never sends it bonded downloads.
    let mut r = Rig::build(false).await;
    r.net.delay(HOME, Duration::from_millis(20));
    r.net.delay(PHONE, Duration::from_millis(80));
    r.ready().await;
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    let game_up = |seq| udp((CLIENT_INNER, 4001), (PUBLIC, 5001), seq, 60);
    let game_down = |seq| udp((PUBLIC, 5001), (CLIENT_INNER, 4001), seq, 60);
    let mut seq = 0u32;
    let start = Instant::now();
    while start.elapsed() < 3 * SEC {
        let _ = r.client().send(&flow_up(seq, 64), BONDED);
        let _ = r.client().send(&game_up(seq), TWICE);
        // 40 x 1,400 bytes each 10 ms: far more than a path's starting rate. (That a full home
        // line sends nothing bonded to such a path either is checked in the server's tests.)
        for _ in 0..40 {
            r.server.dev.inject(&flow_down(seq, 1400)).await.expect("inject");
        }
        r.server.dev.inject(&game_down(seq)).await.expect("inject");
        seq += 1;
        r.step(Duration::from_millis(10)).await;
        r.device_packets().await;
        r.adapter_packets();
    }
    let plan = r.plans().last().cloned().expect("a plan");
    let phone_id = plan.iter().find(|e| e.share == 0).map(|e| e.path).expect("the phone in the plan");
    assert_eq!(plan.len(), 2, "{plan:?}");
    assert!(plan.iter().any(|e| e.path == phone_id && !e.overflow && e.copies), "{plan:?}");
    let count = |ip, want: Flags| r.net.arrived(ip, Kind::Data).iter().filter(|&&f| f & want.0 != 0).count();
    assert!(count(HOME, Flags::BONDED) > 1_000, "home took {} bonded", count(HOME, Flags::BONDED));
    assert_eq!(count(PHONE, Flags::BONDED), 0, "bonded downloads on the slow copy path");
    let copies = |ip| count(ip, Flags::TWICE);
    assert!(copies(HOME) > 200 && copies(PHONE) > 200, "home {} phone {}", copies(HOME), copies(PHONE));
}

#[tokio::test(start_paused = true)]
async fn a_queue_on_the_phone_keeps_it_in_bonding_but_a_slow_line_leaves() {
    // Both links answer at once, so the limit is 20 ms. The phone's round trip grows to 60 ms.
    // For a few seconds that may be a queue of our own: it stays. Still there after 10 s, it
    // is the line: the phone leaves, and it comes back with its short round trip.
    let mut r = Rig::build(false).await;
    r.ready().await;
    let paths_after = async |r: &mut Rig, time: Duration| {
        r.bonded_load(time, 1, 400).await;
        r.device_packets().await;
        r.plans().last().cloned().expect("a plan").iter().filter(|e| e.share > 0).count()
    };
    assert_eq!(paths_after(&mut r, SEC).await, 2);
    let plans = r.plans().len();
    r.net.delay(PHONE, Duration::from_millis(60));
    assert_eq!(paths_after(&mut r, 8 * SEC).await, 2, "{:?}", r.plans().last());
    assert!(r.plans()[plans..].iter().all(|p| p.iter().all(|e| e.share > 0)), "{:?}", &r.plans()[plans..]);
    assert_eq!(paths_after(&mut r, 4 * SEC).await, 1, "{:?}", r.plans().last());
    r.net.delay(PHONE, Duration::ZERO);
    assert_eq!(paths_after(&mut r, SEC).await, 2, "{:?}", r.plans().last());
}

#[tokio::test(start_paused = true)]
async fn a_server_back_as_0_7_after_no_path_answers_turns_features_off() {
    let mut r = Rig::new().await;
    r.ready().await;
    assert_eq!(r.features(), Some(Features::ALL_09));
    // The server restarts as 0.7: no path answers, and the new handshake is a full one.
    r.restart_server().await;
    r.net.lose_kind(Kind::Control);
    r.wait_until(30 * SEC, |r| r.features() == Some(Features(0))).await.expect("features off");
    assert_eq!(r.features_known(), Some(false), "asked again: not known until the Hello settles");
    // The Hello tries end; from then on no datagram has flags.
    r.run_for(6 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.features(), Some(Features(0)));
    assert_eq!(r.features_known(), Some(true));
    let from = Instant::now();
    r.device_packets().await;
    for seq in 0..20 {
        let _ = r.client().send(&flow_up(seq, 64), BONDED);
        let _ = r.client().send(&up_packet(seq), TWICE);
        r.step(Duration::from_millis(10)).await;
    }
    r.run_for(SEC, Duration::from_millis(10)).await;
    assert_eq!(r.device_packets().await.len(), 40);
    let late = r.net.log().into_iter().filter(|s| s.at >= from).collect::<Vec<_>>();
    assert!(!late.is_empty() && late.iter().all(|s| s.flags == 0), "a datagram with flags to a 0.7 server");
    assert!(r.both_ways(99, SEC).await);
}

#[tokio::test(start_paused = true)]
async fn a_changed_plan_is_sent_on_the_next_two_ticks_too() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.bonded_load(SEC, 1, 200).await;
    assert!(r.plans().last().expect("a plan").iter().any(|e| e.overflow));
    let before = r.plans().len();
    r.phone.set_data_cap(Some(1));
    let start = Instant::now();
    let mut sent = Vec::new();
    let mut seq = 1_000_000;
    while start.elapsed() < SEC {
        let _ = r.client().send(&flow_up(seq, 200), BONDED);
        seq += 1;
        r.step(Duration::from_millis(10)).await;
        let plans = r.plans();
        for plan in &plans[before + sent.len()..] {
            sent.push((start.elapsed(), plan.clone()));
        }
    }
    assert_eq!(sent.len(), 3, "the change and two repeats: {sent:?}");
    assert!(sent.iter().all(|(_, p)| p == &sent[0].1 && p.len() == 1 && !p[0].overflow), "{sent:?}");
    for w in sent.windows(2) {
        let gap = w[1].0 - w[0].0;
        assert!(near(gap, Duration::from_millis(100), Duration::from_millis(15)), "{sent:?}");
    }
}
#[tokio::test(start_paused = true)]
async fn idle_tunnel_sends_no_reports_or_plans() {
    let mut r = Rig::build(false).await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(30 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.net.sent(HOME, Kind::Control), 1, "the Hello only");
    assert_eq!(r.net.sent(PHONE, Kind::Control), 0);
    // Plain traffic changes nothing.
    assert!(r.both_ways(1, SEC).await);
    r.run_for(5 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.net.sent(HOME, Kind::Control) + r.net.sent(PHONE, Kind::Control), 1);
    assert!(r.plans().is_empty());
    assert_eq!(r.net.arrived(HOME, Kind::Control).len(), 1, "the Hello's answer only");

    // Bonded traffic brings plans and reports; a second after it ends, they stop.
    r.bonded_load(SEC, 2, 100).await;
    assert!(!r.plans().is_empty());
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    let control = r.net.sent(HOME, Kind::Control) + r.net.sent(PHONE, Kind::Control);
    let phone_keepalives = r.net.sent(PHONE, Kind::Keepalive);
    r.run_for(10 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.net.sent(HOME, Kind::Control) + r.net.sent(PHONE, Kind::Control), control);
    let phone = r.net.sent(PHONE, Kind::Keepalive) - phone_keepalives;
    assert!(phone <= 11, "{phone} keep-alives on the standby phone in 10 s: one a second again");
    match r.state() {
        TunnelState::Up { bonding, .. } => assert!(bonding.is_empty(), "{bonding:?}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn measure_without_the_feature_is_none() {
    let mut r = Rig::build_with(true, ClientOptions::default(), true).await;
    r.wait_up_on("home", 2 * SEC).await;
    assert!(r.client().measure(PUBLIC).is_none(), "while the Hello waits");
    r.run_for(6 * SEC, Duration::from_millis(50)).await;
    assert!(r.client().measure(PUBLIC).is_none(), "a 0.7 server");

    // A 0.8 server measures.
    let mut r = Rig::new().await;
    r.ready().await;
    assert!(r.client().measure(Ipv4Addr::new(10, 0, 0, 1)).is_none(), "never a private address");
    let mut rx = r.client().measure(PUBLIC).expect("the server measures");
    let mut answer = None;
    r.wait_until(3 * SEC, |_| {
        if let Ok(a) = rx.try_recv() {
            answer = Some(a);
        }
        answer.is_some()
    })
    .await
    .expect("an answer");
    assert_eq!(answer, Some(Some(MEASURED)));
}

#[tokio::test(start_paused = true)]
async fn a_control_message_before_the_hello_answer_is_dropped_unopened() {
    let log = crate::testlog::record();
    let r = FloodRig::up().await;
    // This server never answers the Hello.
    let features = |r: &FloodRig| match r.client.state() {
        TunnelState::Up { features, .. } => features,
        other => panic!("{other:?}"),
    };
    assert_eq!(features(&r), Features(0));
    r.net.push_control(&Control::PathReport(vec![ReportEntry {
        path: 0,
        bytes: 1,
        packets: 1,
        highest: 0,
        owd_rise_us: 0,
    }]));
    // As long as a Hello: opened (it may be the answer), then dropped.
    r.net.push_control(&Control::PathPlan(Vec::new()));
    let dropped = || log.matching(tracing::Level::DEBUG, "the server has not answered Hello");
    assert!(r.yield_until(|_| dropped().len() == 2).await, "{:?}", dropped());
    assert!(dropped()[0].contains("unopened"), "{:?}", dropped());
    assert_eq!(features(&r), Features(0), "nothing changed");
    // The data that follows still opens.
    let opened = r.net.opened();
    r.net.push_data(3);
    assert!(r.yield_until(|r| r.net.opened() == opened + 3).await);
    // The answer turns the features on.
    r.net.push_control(&Control::Hello { features: Features::ALL_08 });
    assert!(r.yield_until(|r| features(r) == Features::ALL_08).await, "{:?}", r.client.state());
}

// ---------------------------------------------------------------------------------------------
// Priority: the download reports of a plain download (Task 12).
// ---------------------------------------------------------------------------------------------

impl Rig {
    /// A plain download for `time`: `per_step` packets of 1,400 bytes from the server's device
    /// each 10 ms (1.1 Mbit/s for each packet per step).
    async fn plain_download(&mut self, time: Duration, per_step: u32) {
        let start = Instant::now();
        let mut seq = 0;
        while start.elapsed() < time {
            for _ in 0..per_step {
                self.server.dev.inject(&flow_down(seq, 1400)).await.expect("inject");
                seq += 1;
            }
            self.step(Duration::from_millis(10)).await;
            self.adapter_packets();
        }
    }
}

impl Rig {
    /// A plain upload for `time`: `per_step` packets of 1,400 bytes in each `step`. Returns how many
    /// were sent, and how many reached the server's device meanwhile.
    async fn plain_upload(&mut self, time: Duration, per_step: u32, step: Duration) -> (u32, u32) {
        let start = Instant::now();
        let (mut sent, mut came) = (0, 0);
        while start.elapsed() < time {
            for _ in 0..per_step {
                let _ = self.client().send(&flow_up(sent, 1400), Treatment::default());
                sent += 1;
            }
            self.step(step).await;
            came += u32::try_from(self.device_packets().await.len()).expect("fits");
        }
        (sent, came)
    }
}

/// The times of the datagrams of `kind` sent on `ip` from `from` on.
fn times_of(r: &Rig, ip: Ipv4Addr, kind: Kind, from: Instant) -> Vec<Instant> {
    r.net.sent_of(ip, kind).iter().map(|s| s.at).filter(|&at| at >= from).collect()
}

#[tokio::test(start_paused = true)]
async fn priority_on_offers_the_priority_feature() {
    let mut r = Rig::new().await;
    r.ready().await;
    assert!(r.features().is_some_and(|f| f.contains(Features::PRIORITY)));
    // Off: not offered, so the server never limits; the other features stay.
    let options = ClientOptions { priority: false, ..ClientOptions::default() };
    let mut r = Rig::build_with(true, options, false).await;
    r.wait_up_on("home", 2 * SEC).await;
    let want = Features::ALL_09.without(Features::PRIORITY);
    r.wait_until(SEC, |r| r.features() == Some(want)).await.expect("the features without priority");
}

#[tokio::test(start_paused = true)]
async fn a_plain_download_brings_reports_and_fast_keepalives_with_priority_on() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    let control = r.net.sent(HOME, Kind::Control);
    let before = r.reports().len();
    // 4 packets each 10 ms: about 4.5 Mbit/s, plain (no bonding, no copies).
    let from = Instant::now();
    r.plain_download(2 * SEC, 4).await;
    let reports = times_of(&r, HOME, Kind::Control, from);
    assert!((17..=21).contains(&reports.len()), "{} reports in 2 s: one each 100 ms", reports.len());
    for w in reports.windows(2) {
        let gap = w[1] - w[0];
        assert!(near(gap, Duration::from_millis(100), Duration::from_millis(15)), "{reports:?}");
    }
    // Each report: the download on the active path, and no real rise (nothing queues here). The
    // phone's path has its entry too, with its keep-alives' answers only.
    let sent = r.reports();
    assert_eq!(sent.len() - before, reports.len());
    let active = sent[before][0].path;
    for report in &sent[before..] {
        let download = report.iter().find(|e| e.path == active).expect("the active path");
        assert!(download.bytes > 10_000 && download.packets > 0, "{report:?}");
        assert!(report.iter().all(|e| e.path == active || e.bytes < 1_000), "{report:?}");
        // At most one step of the test clock: an answer may wait for the next step.
        assert!(report.iter().all(|e| e.owd_rise_us <= 10_000), "{report:?}");
    }
    let keepalives = times_of(&r, HOME, Kind::Keepalive, from + SEC / 2);
    assert!((13..=16).contains(&keepalives.len()), "{} keep-alives in 1.5 s: one each 100 ms", keepalives.len());
    assert!(r.plans().is_empty(), "no plan: nothing bonded");
    assert_eq!(r.net.sent(PHONE, Kind::Control), 0);
    // A second after it ends, the reports stop and the keep-alives slow down again.
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    let control_after = r.net.sent(HOME, Kind::Control);
    let quiet = Instant::now();
    r.run_for(5 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.net.sent(HOME, Kind::Control), control_after, "no reports when idle");
    let keepalives = times_of(&r, HOME, Kind::Keepalive, quiet);
    assert!(keepalives.len() <= 21, "{} keep-alives in 5 s: one each 250 ms again", keepalives.len());
    assert!(control_after > control);
}

#[tokio::test(start_paused = true)]
async fn a_plain_download_brings_no_reports_with_priority_off() {
    let options = ClientOptions { priority: false, ..ClientOptions::default() };
    let mut r = Rig::build_with(false, options, false).await;
    r.wait_up_on("home", 2 * SEC).await;
    r.run_for(3 * SEC, Duration::from_millis(50)).await;
    let control = r.net.sent(HOME, Kind::Control);
    let from = Instant::now();
    r.plain_download(2 * SEC, 4).await;
    assert_eq!(r.net.sent(HOME, Kind::Control), control, "no reports");
    let keepalives = times_of(&r, HOME, Kind::Keepalive, from);
    assert!(keepalives.len() <= 9, "{} keep-alives in 2 s of traffic: only when idle", keepalives.len());
}

#[tokio::test(start_paused = true)]
async fn a_trickle_of_plain_packets_is_not_a_download() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    let control = r.net.sent(HOME, Kind::Control);
    // 600 bytes each 10 ms: half a megabit a second, below the 1 Mbit/s that makes a download.
    let start = Instant::now();
    let mut seq = 0;
    while start.elapsed() < 2 * SEC {
        r.server.dev.inject(&flow_down(seq, 600)).await.expect("inject");
        seq += 1;
        r.step(Duration::from_millis(10)).await;
        r.adapter_packets();
    }
    assert_eq!(r.net.sent(HOME, Kind::Control), control, "no reports for a trickle");
}

#[tokio::test(start_paused = true)]
async fn an_upload_queue_never_counts_as_a_download_rise() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.plain_download(SEC, 4).await;
    // From now on what the client sends leaves 30 ms late, as behind a full upload: its round
    // trips grow, the download's one-way delay does not.
    r.net.delay(HOME, Duration::from_millis(30));
    let before = r.reports().len();
    r.plain_download(2 * SEC, 4).await;
    let entries: Vec<_> = r.reports()[before..].iter().flatten().copied().collect();
    assert!(entries.len() >= 15, "{} reports", entries.len());
    // At most one step of the test clock, far less than the 30 ms the round trip grew.
    assert!(entries.iter().all(|e| e.owd_rise_us <= 10_000), "{entries:?}");
    let TunnelState::Up { rtt_ms, .. } = r.state() else {
        panic!("not up: {:?}", r.state());
    };
    assert!(rtt_ms >= 25, "the round trip grew: {rtt_ms} ms");
}

/// A restarted server stamps from a new start, lower than before: download reports after the
/// restart show no false rise (R12b).
#[tokio::test(start_paused = true)]
async fn a_restarted_server_brings_no_false_download_rise() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.run_for(3 * SEC, Duration::from_millis(50)).await;
    r.plain_download(SEC, 4).await;
    r.restart_server().await;
    let handshakes = r.net.handshakes();
    assert!(r.both_ways(2, 5 * SEC).await, "{:?}", r.state());
    assert!(r.net.handshakes() > handshakes, "a new handshake");
    r.wait_until(10 * SEC, |r| r.features() == Some(Features::ALL_09)).await.expect("features back");
    r.run_for(SEC, Duration::from_millis(50)).await;
    let before = r.reports().len();
    r.plain_download(2 * SEC, 4).await;
    let entries: Vec<_> = r.reports()[before..].iter().flatten().copied().collect();
    assert!(entries.len() >= 15, "{} reports", entries.len());
    assert!(entries.iter().all(|e| e.owd_rise_us <= 10_000), "{entries:?}");
}

// ---------------------------------------------------------------------------------------------
// A new client, or a new client state on the server, and the plan from before (R16).
// ---------------------------------------------------------------------------------------------

impl Rig {
    /// LinkFuse restarts: the client ends, and a new one starts with the same key and links.
    /// The server keeps its session and the plan.
    fn restart_client(&mut self, options: ClientOptions) {
        self.client.take().expect("client").stop();
        let params = TunnelParams {
            server: self.addr,
            server_key: self.server_key.public,
            keypair: copy_key(&self.client_key),
        };
        let (to_adapter, adapter) = mpsc::channel(1024);
        self.adapter = adapter;
        self.client = Some(TunnelClient::start_with_options(
            self.net.clone(),
            params,
            self._table.clone(),
            to_adapter,
            Arc::default(),
            options,
        ));
    }

    /// `n` bonded packets each way, one each 10 ms. Returns how many downloads arrived.
    async fn bonded_both_ways(&mut self, from: u32, n: u32) -> usize {
        self.adapter_packets();
        let mut down = 0;
        for seq in from..from + n {
            let _ = self.client().send(&flow_up(seq, 64), BONDED);
            self.server.dev.inject(&flow_down(seq, 64)).await.expect("inject");
            self.step(Duration::from_millis(10)).await;
            self.device_packets().await;
            down += self.adapter_packets().len();
        }
        for _ in 0..30 {
            self.step(Duration::from_millis(10)).await;
            self.device_packets().await;
            down += self.adapter_packets().len();
        }
        down
    }
}

#[tokio::test(start_paused = true)]
async fn a_restarted_client_replaces_the_plan_of_the_one_before() {
    // The phone has a cap and is not listed, so the plan names only home.
    let mut r = Rig::new().await;
    r.ready().await;
    assert!(r.bonded_both_ways(0, 100).await >= 95, "bonded downloads work");
    assert!(r.plans().last().is_some_and(|p| p.len() == 1), "{:?}", r.plans());
    // Home's line dies, and LinkFuse is restarted while the server keeps the session. The new
    // plan is empty, and it must replace the one that names home.
    r.net.drop_link(HOME, true);
    r.restart_client(ClientOptions::default());
    r.wait_up_on("phone", 20 * SEC).await;
    r.wait_until(5 * SEC, |r| r.features() == Some(Features::ALL_09)).await.expect("the features");
    let down = r.bonded_both_ways(1000, 1000).await;
    assert!(down >= 950, "{down} of 1,000 bonded downloads arrived; plans {:?}", r.plans());
    assert_eq!(r.plans().first(), Some(&Vec::new()), "the first plan is sent though it is empty");
}

#[tokio::test(start_paused = true)]
async fn a_full_handshake_sends_the_plan_again_also_when_it_is_empty() {
    let mut r = Rig::new().await;
    r.ready().await;
    assert!(r.bonded_both_ways(0, 100).await >= 95, "bonded downloads work");
    // No path answers (the server keeps running), so the next handshake is a full one and the
    // client forgets what it sent. Only the phone comes back, with that handshake.
    let session = r.net.last_transport_session();
    let before = r.plans().len();
    r.net.drop_link(HOME, true);
    r.net.lose_kind_on(PHONE, Kind::Keepalive, true);
    r.wait_until(60 * SEC, |r| r.net.last_transport_session() != session).await.expect("a new session");
    r.net.lose_kind_on(PHONE, Kind::Keepalive, false);
    r.wait_up_on("phone", 5 * SEC).await;
    r.wait_until(5 * SEC, |r| r.features() == Some(Features::ALL_09)).await.expect("the features");
    let down = r.bonded_both_ways(1000, 1000).await;
    assert!(down >= 950, "{down} of 1,000 bonded downloads arrived; plans {:?}", &r.plans()[before..]);
    assert_eq!(r.plans().get(before), Some(&Vec::new()), "the first plan is sent though it is empty");
}

#[tokio::test(start_paused = true)]
async fn an_empty_first_plan_never_goes_to_a_server_without_hello() {
    let mut r = Rig::build_with(true, ClientOptions::default(), true).await;
    r.wait_up_on("home", 3 * SEC).await;
    r.bonded_load(8 * SEC, 1, 200).await;
    assert!(r.plans().is_empty(), "{:?}", r.plans());
    assert_eq!(r.net.sent(HOME, Kind::Control), 5, "the tries of Hello only");
}

// ---------------------------------------------------------------------------------------------
// A rekey whose Hello gets no answer.
// ---------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_server_back_as_0_7_just_before_a_rekey_turns_features_off() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    // The server restarts as 0.7 in the second before the rekey, so the paths never look dead
    // and the next handshake is a rekey, not a full one.
    let handshakes = r.net.handshakes();
    r.run_for(Duration::from_millis(117_500), Duration::from_millis(50)).await;
    assert_eq!(r.net.handshakes(), handshakes, "no rekey yet");
    r.restart_server().await;
    r.net.lose_kind(Kind::Control);
    r.wait_until(5 * SEC, |r| r.net.handshakes() > handshakes).await.expect("a rekey");
    r.step(Duration::from_millis(50)).await;
    assert_eq!(r.features(), Some(Features::ALL_09), "a rekey keeps them while the Hello is asked");
    r.wait_until(8 * SEC, |r| r.features() == Some(Features(0))).await.expect("features off");
    assert_eq!(r.features_known(), Some(true), "settled: the window says the server lacks them");
    let from = Instant::now();
    r.device_packets().await;
    for seq in 0..20 {
        let _ = r.client().send(&flow_up(seq, 64), BONDED);
        r.step(Duration::from_millis(10)).await;
    }
    r.run_for(SEC, Duration::from_millis(10)).await;
    assert_eq!(r.device_packets().await.len(), 20);
    assert!(r.net.log().iter().filter(|s| s.at >= from).all(|s| s.flags == 0), "flags to a 0.7 server");
}

#[tokio::test(start_paused = true)]
async fn lost_answers_at_a_rekey_do_not_switch_the_features_off() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    let handshakes = r.net.handshakes();
    // Four of the five tries are lost.
    r.net.lose_kind_on(HOME, Kind::Control, true);
    r.wait_until(125 * SEC, |r| r.net.handshakes() > handshakes).await.expect("a rekey");
    r.run_for(Duration::from_millis(3500), Duration::from_millis(50)).await;
    assert_eq!(r.features(), Some(Features::ALL_09));
    r.net.lose_kind_on(HOME, Kind::Control, false);
    r.run_for(10 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.features(), Some(Features::ALL_09), "the last try was answered");
    assert!(r.bonded_both_ways(0, 100).await >= 95);
}

// ---------------------------------------------------------------------------------------------
// A server that answers `Hello` late.
// ---------------------------------------------------------------------------------------------

const UNANSWERED: &str = "the tunnel server does not answer Hello";

#[tokio::test(start_paused = true)]
async fn a_server_that_answers_hello_late_turns_features_on() {
    let log = crate::testlog::record();
    let mut r = Rig::build(false).await;
    // Every control message is lost: before the client task first runs.
    r.net.lose_kind_on(HOME, Kind::Control, true);
    r.wait_up_on("home", 3 * SEC).await;
    r.run_for(20 * SEC, Duration::from_millis(10)).await;
    assert_eq!(r.features(), Some(Features(0)));
    assert_eq!(r.features_known(), Some(true));
    let last = r.net.sent_of(HOME, Kind::Control).last().expect("a Hello").at;
    r.net.lose_kind_on(HOME, Kind::Control, false);
    r.wait_until(31 * SEC, |r| r.features() == Some(Features::ALL_09)).await.expect("the features");
    assert!(last.elapsed() <= 31 * SEC + SEC / 10, "{:?}", last.elapsed());
    assert_eq!(r.net.handshakes(), 1, "without a new handshake");
    // Answered: asked no more.
    let hellos = r.net.sent(HOME, Kind::Control);
    r.run_for(60 * SEC, Duration::from_millis(50)).await;
    assert_eq!(r.net.sent(HOME, Kind::Control), hellos);
    assert!(r.bonded_both_ways(0, 100).await >= 95);

    // The answer is no longer missing: silence at a later rekey is said again.
    assert_eq!(log.matching(tracing::Level::INFO, UNANSWERED).len(), 1);
    r.net.lose_kind_on(HOME, Kind::Control, true);
    r.net.lose_kind_on(PHONE, Kind::Control, true);
    r.wait_until(130 * SEC, |r| r.features() == Some(Features(0))).await.expect("features off");
    assert_eq!(log.matching(tracing::Level::INFO, UNANSWERED).len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_0_7_server_is_asked_again_every_30_s_and_nothing_else_changes() {
    let log = crate::testlog::record();
    let mut r = Rig::build_with(true, ClientOptions::default(), true).await;
    r.wait_up_on("home", 3 * SEC).await;
    r.run_for(6 * SEC, Duration::from_millis(50)).await;
    let all = Treatment { bonded: true, twice: true, game: true };
    for seq in 0..294 {
        r.client().send(&up_packet(seq), all).expect("up");
        r.run_for(SEC, Duration::from_millis(50)).await;
        assert_eq!(r.features(), Some(Features(0)));
        assert_eq!(r.features_known(), Some(true), "{:?}", r.state());
    }
    assert_eq!(r.net.handshakes(), 3, "the first and two rekeys");
    assert!(r.net.log().iter().all(|s| s.flags == 0), "a datagram with flags went to a 0.7 server");
    assert_eq!(log.matching(tracing::Level::INFO, UNANSWERED).len(), 1);

    // In each session: five tries 1 s apart, then one every 30 s.
    let hellos = r.net.sent_of(HOME, Kind::Control);
    assert_eq!(r.net.sent(PHONE, Kind::Control), 0);
    let mut sessions = 0;
    for of_session in hellos.chunk_by(|a, b| a.session == b.session) {
        sessions += 1;
        let gaps: Vec<Duration> = of_session.windows(2).map(|w| w[1].at - w[0].at).collect();
        assert!(gaps.len() >= 5, "asked again: {gaps:?}");
        assert!(gaps[..4].iter().all(|&g| near(g, SEC, SEC / 10)), "{gaps:?}");
        assert!(near(gaps[4], 31 * SEC, SEC / 10), "{gaps:?}");
        assert!(gaps[5..].iter().all(|&g| near(g, 30 * SEC, SEC / 10)), "{gaps:?}");
    }
    assert_eq!(sessions, 3);
}

#[tokio::test(start_paused = true)]
async fn an_answer_to_an_earlier_sessions_hello_is_ignored() {
    let mut r = Rig::build(false).await;
    r.net.hold_kind(Kind::Control, true);
    r.wait_up_on("home", 2 * SEC).await;
    r.wait_until(SEC, |r| !r.net.held(Kind::Control).is_empty()).await.expect("an answer");
    let (link, old) = r.net.held(Kind::Control)[0].clone();
    let first = r.net.sent_of(HOME, Kind::Control)[0].session;
    // No path answers any more, so a new handshake follows. Nothing of the new session has
    // come back when the first session's answer arrives.
    r.net.hold_kind(Kind::Keepalive, true);
    r.wait_until(10 * SEC, |r| r.net.log().iter().any(|s| s.kind == Kind::Control as u8 && s.session != first))
        .await
        .expect("a Hello in a new session");
    r.net.inject(link, old);
    r.run_for(SEC / 10, Duration::from_millis(10)).await;
    assert_eq!(r.features(), Some(Features(0)), "{:?}", r.state());
    // The new session's own answer counts.
    r.net.hold_kind(Kind::Keepalive, false);
    r.net.hold_kind(Kind::Control, false);
    r.wait_until(40 * SEC, |r| r.features() == Some(Features::ALL_09)).await.expect("the features");
}

// ---------------------------------------------------------------------------------------------
// A capped phone that carries nothing (0.9).
// ---------------------------------------------------------------------------------------------

/// Whether the last plan marks the phone (path 1) for copies.
fn phone_for_copies(r: &Rig) -> bool {
    r.plans().last().expect("a plan").iter().any(|e| e.path == 1 && e.copies)
}

impl Rig {
    /// The keep-alives the phone gets in `time`, while light bonded traffic flows on home.
    async fn phone_checks(&mut self, time: Duration) -> usize {
        let before = self.net.sent(PHONE, Kind::Keepalive);
        self.bonded_load(time, 1, 200).await;
        self.net.sent(PHONE, Kind::Keepalive) - before
    }

    /// Steps until just after a keep-alive left on the phone and its answer came.
    async fn after_a_phone_check(&mut self) {
        let before = self.net.sent(PHONE, Kind::Keepalive);
        let mut seq = 2_000_000;
        while self.net.sent(PHONE, Kind::Keepalive) == before {
            let _ = self.client().send(&flow_up(seq, 200), BONDED);
            seq += 1;
            self.step(Duration::from_millis(10)).await;
        }
        self.step(Duration::from_millis(10)).await;
    }
}

/// From `t0` on, the phone was checked at once and 10 times a second, until 1 s after `last`, and
/// once a second after that.
fn assert_checked_while_carrying(r: &Rig, t0: Instant, last: Instant) {
    let checks = times_of(r, PHONE, Kind::Keepalive, t0);
    let first = *checks.first().expect("a keep-alive") - t0;
    assert!(first <= Duration::from_millis(110), "the first one after {first:?}");
    let end = last + SEC;
    let fast = checks.iter().filter(|&&at| at < end).count();
    let want = usize::try_from((end - t0).as_millis() / 100).expect("fits");
    assert!((want - 1..=want + 1).contains(&fast), "{fast} keep-alives in {:?}, want {want}", end - t0);
    let slow = checks.iter().filter(|&&at| at >= end).count();
    let after = (Instant::now() - end).as_secs() as usize;
    assert!(slow <= after + 1, "{slow} keep-alives in the {after} s after");
}

#[tokio::test(start_paused = true)]
async fn a_capped_phone_that_carries_nothing_is_checked_once_a_second() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.bonded_load(SEC, 1, 200).await;
    // With one other line the phone is always one of the two paths chosen for copies.
    assert!(phone_for_copies(&r), "{:?}", r.plans().last());
    let data = r.net.sent(PHONE, Kind::Data);
    let checks = r.phone_checks(10 * SEC).await;
    assert_eq!(r.net.sent(PHONE, Kind::Data), data, "light load stays on home");
    assert!((9..=12).contains(&checks), "{checks} keep-alives on the phone in 10 s");
}

#[tokio::test(start_paused = true)]
async fn copies_on_a_capped_phone_bring_10_checks_a_second_until_1_s_after_the_last() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.bonded_load(3 * SEC, 1, 200).await;
    // One copy.
    let t0 = Instant::now();
    r.client().send(&up_packet(1), TWICE).expect("up");
    r.bonded_load(4 * SEC, 1, 200).await;
    assert_checked_while_carrying(&r, t0, t0);
    // Copies for 2 s.
    let t0 = Instant::now();
    let mut last = t0;
    for seq in 0..20 {
        last = Instant::now();
        r.client().send(&up_packet(seq), TWICE).expect("up");
        r.bonded_load(Duration::from_millis(100), 1, 200).await;
    }
    r.bonded_load(4 * SEC, 1, 200).await;
    assert_checked_while_carrying(&r, t0, last);
}

#[tokio::test(start_paused = true)]
async fn a_copy_from_the_server_on_a_capped_phone_brings_10_checks_a_second() {
    // The phone's copy of a download may be the one that is delivered, or the refused second
    // one: both count.
    for phone_first in [true, false] {
        let mut r = Rig::build_with(true, listing("phone"), false).await;
        r.ready().await;
        // The server sends the replies of this flow twice.
        let game = udp((CLIENT_INNER, 4001), (PUBLIC, 5001), 0, 64);
        r.client().send(&game, TWICE).expect("up");
        r.bonded_load(3 * SEC, 1, 200).await;
        r.net.hold_kind(Kind::Data, true);
        let reply = udp((PUBLIC, 5001), (CLIENT_INNER, 4001), 0, 64);
        r.server.dev.inject(&reply).await.expect("inject");
        r.step(Duration::from_millis(20)).await;
        let held = r.net.held(Kind::Data);
        let of = |ip| held.iter().find(|h| h.0 == ip).map(|h| h.1.clone()).expect("a copy on each path");
        let (home, phone) = (of(HOME), of(PHONE));
        if !phone_first {
            r.net.inject(HOME, home.clone());
            r.bonded_load(2 * SEC, 1, 200).await;
        }
        let t0 = Instant::now();
        r.net.inject(PHONE, phone);
        r.step(Duration::from_millis(10)).await;
        if phone_first {
            r.net.inject(HOME, home);
        }
        r.bonded_load(3 * SEC, 1, 200).await;
        assert_checked_while_carrying(&r, t0, t0);
    }
}

/// Anyone who saw a copy can send it again with other bytes. That must not cost the phone's data.
#[tokio::test(start_paused = true)]
async fn a_replayed_copy_that_proves_nothing_keeps_the_phone_at_one_check_a_second() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    let game = udp((CLIENT_INNER, 4001), (PUBLIC, 5001), 0, 64);
    r.client().send(&game, TWICE).expect("up");
    r.bonded_load(3 * SEC, 1, 200).await;
    r.net.hold_kind(Kind::Data, true);
    let reply = udp((PUBLIC, 5001), (CLIENT_INNER, 4001), 0, 64);
    r.server.dev.inject(&reply).await.expect("inject");
    r.step(Duration::from_millis(20)).await;
    let held = r.net.held(Kind::Data);
    r.net.hold_kind(Kind::Data, false);
    let mut copy = held.iter().find(|h| h.0 == HOME).map(|h| h.1.clone()).expect("a copy on home");
    r.net.inject(HOME, copy.clone());
    r.bonded_load(2 * SEC, 1, 200).await;
    *copy.last_mut().expect("bytes") ^= 1;
    let mut checks = 0;
    for _ in 0..20 {
        r.net.inject(PHONE, copy.clone());
        checks += r.phone_checks(SEC / 2).await;
    }
    assert!(checks <= 12, "{checks} in 10 s");
}

#[tokio::test(start_paused = true)]
async fn an_uncapped_path_chosen_for_copies_keeps_10_checks_a_second() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.bonded_load(SEC, 1, 200).await;
    assert!(phone_for_copies(&r), "{:?}", r.plans().last());
    let checks = r.phone_checks(10 * SEC).await;
    assert!((95..=101).contains(&checks), "{checks} keep-alives in 10 s");
}

#[tokio::test(start_paused = true)]
async fn a_waiting_phone_that_dies_is_noticed_within_2_s() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.bonded_load(3 * SEC, 1, 200).await;
    // The worst moment: just after a check was answered.
    r.after_a_phone_check().await;
    r.net.drop_link(PHONE, true);
    let start = Instant::now();
    let mut seq = 3_000_000;
    // The plan without the phone is what stops the server's overflow too.
    while r.plans().last().expect("a plan").iter().any(|e| e.path == 1) {
        assert!(start.elapsed() < 5 * SEC, "never noticed");
        let _ = r.client().send(&flow_up(seq, 200), BONDED);
        seq += 1;
        r.step(Duration::from_millis(10)).await;
    }
    let took = start.elapsed();
    assert!(took <= Duration::from_millis(2100), "noticed after {took:?}");
}

#[tokio::test(start_paused = true)]
async fn overflow_into_a_phone_that_just_died_stops_within_about_a_second() {
    for after in [0, 500, 900, 1000, 1200, 1500] {
        let mut r = Rig::build_with(true, listing("phone"), false).await;
        r.ready().await;
        r.home_was_full().await;
        r.bonded_load(3 * SEC, 1, 200).await;
        r.after_a_phone_check().await;
        r.net.drop_link(PHONE, true);
        let died = Instant::now();
        r.bonded_load(Duration::from_millis(after), 1, 200).await;
        r.bonded_load(3 * SEC, 40, 1400).await;
        let into: Vec<Instant> = times_of(&r, PHONE, Kind::Data, died);
        let span = into.first().zip(into.last()).map(|(f, l)| *l - *f);
        assert!(after > 0 || !into.is_empty(), "no overflow at all: the test proves nothing");
        assert!(span.is_none_or(|s| s <= Duration::from_millis(1100)), "{span:?}");
        assert!(into.last().is_none_or(|&t| t - died <= Duration::from_millis(2100)), "{into:?}");
    }
}

impl Rig {
    /// The one datagram of `kind` held back that was sent to `ip`.
    fn held_on(&self, ip: Ipv4Addr, kind: Kind) -> Vec<u8> {
        let held: Vec<Vec<u8>> = self.net.held(kind).into_iter().filter(|h| h.0 == ip).map(|h| h.1).collect();
        assert_eq!(held.len(), 1, "one datagram held on {ip}");
        held[0].clone()
    }

    /// Loses one check of the waiting phone (`answer`: its answer), and checks that the path
    /// lives on: checked again soon, and once a second after that.
    async fn lose_one_check(&mut self, answer: bool) {
        self.bonded_load(3 * SEC, 1, 200).await;
        self.phone.take_suspect();
        let plans = self.plans().len();
        let lose = |net: &ShimNet, on| {
            if answer {
                net.lose_incoming(PHONE, Kind::Keepalive, on);
            } else {
                net.lose_kind_on(PHONE, Kind::Keepalive, on);
            }
        };
        lose(&self.net, true);
        let from = Instant::now();
        let before = self.net.sent(PHONE, Kind::Keepalive);
        let mut seq = 4_000_000;
        while self.net.sent(PHONE, Kind::Keepalive) == before {
            let _ = self.client().send(&flow_up(seq, 200), BONDED);
            seq += 1;
            self.step(Duration::from_millis(10)).await;
        }
        // Its answer, if it went out, arrives now.
        self.step(Duration::from_millis(10)).await;
        lose(&self.net, false);
        if answer {
            assert_eq!(self.net.lost().1, 1, "one answer lost");
        }
        self.bonded_load(3 * SEC, 1, 200).await;
        assert!(!self.phone.take_suspect(), "a problem was reported: the path counted as dead");
        let plans = &self.plans()[plans..];
        assert!(plans.iter().all(|p| p.iter().any(|e| e.path == 1)), "{plans:?}");
        let checks = times_of(self, PHONE, Kind::Keepalive, from);
        let again = checks[1] - checks[0];
        assert!(near(again, Duration::from_millis(400), Duration::from_millis(15)), "checked again after {again:?}");
        // The retry is answered, so the rest come once a second.
        assert!(checks.len() <= 6, "{} checks in about 4 s", checks.len());
    }
}

#[tokio::test(start_paused = true)]
async fn one_lost_check_does_not_kill_a_waiting_phone() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.lose_one_check(false).await;
}

#[tokio::test(start_paused = true)]
async fn one_lost_answer_does_not_kill_a_waiting_phone() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.lose_one_check(true).await;
}

#[tokio::test(start_paused = true)]
async fn a_waiting_phone_with_2_percent_loss_lives_for_10_minutes() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.bonded_load(SEC, 1, 200).await;
    r.phone.take_suspect();
    r.net.lose_at_random(PHONE, 2);
    let data = r.net.sent(PHONE, Kind::Data);
    let before = r.net.sent(PHONE, Kind::Keepalive);
    let plans = r.plans().len();
    let start = Instant::now();
    let mut seq = 0;
    while start.elapsed() < 600 * SEC {
        // Light bonded traffic on home: 5 packets a second.
        if seq % 4 == 0 {
            let _ = r.client().send(&flow_up(seq, 200), BONDED);
        }
        seq += 1;
        r.step(Duration::from_millis(50)).await;
        r.device_packets().await;
        assert!(!r.phone.take_suspect(), "dead after {:?}", start.elapsed());
    }
    let checks = r.net.sent(PHONE, Kind::Keepalive) - before;
    let (out, back) = r.net.lost();
    eprintln!("MEASURE 2 % loss: {checks} checks in 600 s, {out} lost on the way out, {back} on the way back");
    assert!(out >= 5 && back >= 5, "too little loss to prove anything: {out} and {back}");
    assert_eq!(r.net.sent(PHONE, Kind::Data), data);
    assert!(r.plans()[plans..].iter().all(|p| p.iter().any(|e| e.path == 1)));
    // One a second, and a few more after each loss.
    assert!((590..=800).contains(&checks), "{checks} checks in 600 s");
}

#[tokio::test(start_paused = true)]
async fn a_capped_phone_that_is_the_active_path_keeps_10_checks_a_second() {
    // Both links have a cap. Home's is used up when the tunnel starts, so the phone is the
    // active path; it stays so when home has room again.
    let mut r = Rig::build_with(true, ClientOptions { bonding_links: Arc::new(|_| true), ..ClientOptions::default() }, false).await;
    r.home.set_data_cap(Some(0));
    r.phone.set_data_cap(Some(1 << 30));
    r.wait_up_on("phone", 2 * SEC).await;
    r.home.set_data_cap(Some(1 << 30));
    r.wait_until(SEC, |r| r.features() == Some(Features::ALL_09)).await.expect("the features");
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    // The server sends this flow's replies twice. Its copies are held back, and later only
    // those of home get through: traffic flows, and none of it goes over the phone.
    let game = udp((CLIENT_INNER, 4001), (PUBLIC, 5001), 0, 64);
    r.client().send(&game, TWICE).expect("up");
    r.run_for(SEC / 2, Duration::from_millis(10)).await;
    r.net.hold_kind(Kind::Data, true);
    for seq in 0..24 {
        let reply = udp((PUBLIC, 5001), (CLIENT_INNER, 4001), seq, 64);
        r.server.dev.inject(&reply).await.expect("inject");
        r.step(Duration::from_millis(10)).await;
    }
    let held: Vec<Vec<u8>> =
        r.net.held(Kind::Data).into_iter().filter(|h| h.0 == HOME).map(|h| h.1).collect();
    assert_eq!(held.len(), 24);
    r.run_for(2 * SEC, Duration::from_millis(50)).await;
    let mut held = held.into_iter();
    let mut from = None;
    let mut before = 0;
    for i in 0..24 {
        r.net.inject(HOME, held.next().expect("held"));
        r.run_for(SEC / 2, Duration::from_millis(10)).await;
        // Counted from 1 s in, for 10 s.
        if i == 1 {
            from = Some(Instant::now());
            before = r.net.sent(PHONE, Kind::Keepalive);
        }
        if i == 21 {
            break;
        }
    }
    assert!((Instant::now() - from.expect("from")) >= 10 * SEC);
    let checks = r.net.sent(PHONE, Kind::Keepalive) - before;
    assert!((95..=101).contains(&checks), "{checks} checks on the active phone in 10 s");
    assert_eq!(r.path().as_deref(), Some("phone"));
}

#[tokio::test(start_paused = true)]
async fn bonded_uploads_on_a_capped_phone_bring_10_checks_a_second() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.home_was_full().await;
    r.bonded_load(3 * SEC, 1, 200).await;
    let from = Instant::now();
    // Far more than home's pace for a moment: overflow.
    r.bonded_load(Duration::from_millis(500), 40, 1400).await;
    r.bonded_load(4 * SEC, 1, 200).await;
    let sent: Vec<Sent> = r.net.sent_of(PHONE, Kind::Data).into_iter().filter(|s| s.at >= from).collect();
    assert!(!sent.is_empty() && sent.iter().all(|s| s.flags == Flags::BONDED.0), "bonded, not copies");
    let first = sent.first().expect("sent").at;
    let last = sent.last().expect("sent").at;
    assert_checked_while_carrying(&r, first, last);
}

#[tokio::test(start_paused = true)]
async fn one_bonded_packet_from_the_server_on_a_capped_phone_brings_10_checks_a_second() {
    let mut r = Rig::build_with(true, listing("phone"), false).await;
    r.ready().await;
    r.bonded_load(3 * SEC, 1, 200).await;
    r.net.hold_kind(Kind::Data, true);
    r.server.dev.inject(&flow_down(1, 64)).await.expect("inject");
    r.step(Duration::from_millis(20)).await;
    // The server sends it on home. It is brought to the phone: the header's path id says
    // nothing to the client, the socket it arrives on does.
    let reply = r.held_on(HOME, Kind::Data);
    assert_eq!(reply.get(3), Some(&Flags::BONDED.0));
    let t0 = Instant::now();
    r.net.inject(PHONE, reply);
    r.bonded_load(3 * SEC, 1, 200).await;
    assert_checked_while_carrying(&r, t0, t0);
}

// ---------------------------------------------------------------------------------------------
// Path reports with times (0.9).
// ---------------------------------------------------------------------------------------------

const NOT_OFFERED: &str = "dropped a timed path report";

fn timed_report() -> Control {
    let entry = ReportEntry { path: 0, bytes: 1, packets: 1, highest: 0, owd_rise_us: 0 };
    Control::TimedReport(vec![TimedEntry { entry, span_us: 5 }])
}

#[tokio::test(start_paused = true)]
async fn a_0_9_server_gets_reports_with_times() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.plain_download(SEC, 4).await;
    let before = r.reports().len();
    r.plain_download(2 * SEC, 4).await;
    let sent = r.client().shared.sent_reports.lock().expect("lock")[before..].to_vec();
    assert!(sent.len() >= 15, "{} reports", sent.len());
    let active = r.reports()[before][0].path;
    for report in &sent {
        let Control::TimedReport(entries) = report else {
            panic!("without times: {report:?}");
        };
        // A packet each 10 ms, a report each 100 ms.
        let download = entries.iter().find(|e| e.entry.path == active).expect("the active path");
        let span = Duration::from_micros(u64::from(download.span_us));
        assert!(near(span, Duration::from_millis(100), Duration::from_millis(20)), "{report:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_0_8_server_gets_reports_without_times() {
    let log = crate::testlog::record();
    let r = FloodRig::up().await;
    r.net.serve(Some(Features::ALL_08));
    r.run_for(2 * SEC).await;
    assert_eq!(r.features(), Some(Features::ALL_08));
    let reports = r.reports_with_times().await;
    assert!(reports.len() >= 3 && reports.iter().all(|&timed| !timed), "{reports:?}");
    // It never offered them, so one from it is dropped.
    r.net.push_control(&timed_report());
    r.all_read().await;
    assert_eq!(log.matching(tracing::Level::DEBUG, NOT_OFFERED).len(), 1);
}

/// After a rekey the server may be another version. Reports with times go out again only once
/// it has offered them in the new session, however long that takes.
#[tokio::test(start_paused = true)]
async fn a_rekey_asks_again_before_reports_with_times() {
    let log = crate::testlog::record();
    let r = FloodRig::up().await;
    r.net.serve(Some(Features::ALL_09));
    r.run_for(2 * SEC).await;
    assert_eq!(r.features(), Some(Features::ALL_09));
    let reports = r.reports_with_times().await;
    assert!(reports.len() >= 3 && reports.iter().all(|&timed| timed), "{reports:?}");
    r.net.push_control(&timed_report());
    r.all_read().await;
    assert_eq!(log.matching(tracing::Level::DEBUG, NOT_OFFERED).len(), 0, "a 0.9 server may send it");

    // Every answer of the new session is lost. The bonded downloads show that the server has
    // the Hello, so the features stay.
    r.net.serve(None);
    r.next_session().await;
    let reports = r.reports_with_times().await;
    assert!(reports.len() >= 3 && reports.iter().all(|&timed| !timed), "{reports:?}");
    r.run_for(10 * SEC).await;
    assert_eq!(r.features(), Some(Features::ALL_09));
    // The client still asks.
    r.net.serve(Some(Features::ALL_09));
    r.run_for(31 * SEC).await;
    let reports = r.reports_with_times().await;
    assert!(reports.len() >= 3 && reports.iter().all(|&timed| timed), "{reports:?}");

    // The server comes back as 0.8 just before the next rekey.
    r.net.serve(Some(Features::ALL_08));
    r.next_session().await;
    r.run_for(SEC).await;
    assert_eq!(r.features(), Some(Features::ALL_08));
    let reports = r.reports_with_times().await;
    assert!(reports.len() >= 3 && reports.iter().all(|&timed| !timed), "{reports:?}");
    r.net.push_control(&timed_report());
    r.all_read().await;
    assert_eq!(log.matching(tracing::Level::DEBUG, NOT_OFFERED).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_server_that_restarts_as_0_8_gets_reports_without_times() {
    let r = FloodRig::up().await;
    r.net.serve(Some(Features::ALL_09));
    r.run_for(2 * SEC).await;
    assert_eq!(r.features(), Some(Features::ALL_09));
    // No keep-alive is answered for a while: the next handshake is a full one.
    r.net.serve(Some(Features::ALL_08));
    r.net.0.echo.store(false, Ordering::SeqCst);
    r.next_session().await;
    r.net.0.echo.store(true, Ordering::SeqCst);
    r.run_for(2 * SEC).await;
    assert_eq!(r.features(), Some(Features::ALL_08));
    let reports = r.reports_with_times().await;
    assert!(reports.len() >= 3 && reports.iter().all(|&timed| !timed), "{reports:?}");
}

/// The server was updated from 0.8 to 0.9 just before a rekey, and its answers are lost. The
/// bonded downloads show that it has the Hello, but the client still asks: only the answer says
/// what the server takes now.
#[tokio::test(start_paused = true)]
async fn a_0_8_server_that_comes_back_as_0_9_is_asked_until_it_answers() {
    let r = FloodRig::up().await;
    r.net.serve(Some(Features::ALL_08));
    r.run_for(2 * SEC).await;
    assert_eq!(r.features(), Some(Features::ALL_08));

    r.net.serve(None);
    r.next_session().await;
    let reports = r.reports_with_times().await;
    assert!(reports.len() >= 3 && reports.iter().all(|&timed| !timed), "{reports:?}");
    // Four more tries, 1 s apart, and then one each 30 s. The features stay.
    let hellos = |r: &FloodRig| {
        let sent = r.net.take_controls();
        sent.iter().filter(|c| matches!(c, Control::Hello { .. })).count()
    };
    r.run_for(10 * SEC).await;
    assert_eq!(hellos(&r), 4);
    assert_eq!(r.features(), Some(Features::ALL_08));

    r.net.serve(Some(Features::ALL_09));
    r.run_for(31 * SEC).await;
    assert_eq!(hellos(&r), 1);
    assert_eq!(r.features(), Some(Features::ALL_09));
    let reports = r.reports_with_times().await;
    assert!(reports.len() >= 3 && reports.iter().all(|&timed| timed), "{reports:?}");
    // It answered: no more Hello in this session.
    r.run_for(31 * SEC).await;
    assert_eq!(hellos(&r), 0);
}

/// The first answer after a rekey. Another version than before: what was learned with the old
/// one goes. The packets that wait for a lower counter come out, and the server gets the plan
/// again. The same version: everything stays as it is.
#[tokio::test(start_paused = true)]
async fn other_features_after_a_rekey_start_over() {
    for (answer, starts_over) in [(Features::ALL_09, false), (Features::ALL_08, true)] {
        let mut r = FloodRig::up_with(2, 1024).await;
        let net = r.net.clone();
        net.serve(Some(Features::ALL_09));
        r.run_for(2 * SEC).await;
        assert_eq!(r.features(), Some(Features::ALL_09));
        net.serve(None);
        r.next_session().await;
        // Bonded data on both paths, and the plan goes out. Then a gap, and one that waits. No
        // answers to keep-alives meanwhile: this net hands what comes to the paths in turn, and
        // the data could all get the same one.
        net.0.echo.store(false, Ordering::SeqCst);
        for seq in 0..12 {
            net.push_raw(vec![net.seal(Flags::BONDED, &flow_down(seq, 200))]);
            r.run_for(Duration::from_millis(50)).await;
        }
        let _missing = net.seal(Flags::BONDED, &flow_down(12, 200));
        while r.adapter.try_recv().is_ok() {}
        net.push_raw(vec![net.seal(Flags::BONDED, &flow_down(13, 200))]);
        r.all_read().await;
        assert!(r.adapter.try_recv().is_err(), "it waits");
        net.take_controls();

        net.push_control(&Control::Hello { features: answer });
        r.all_read().await;
        assert_eq!(r.features(), Some(answer));
        let out = r.adapter.try_recv().ok().map(|p| udp_seq(&p));
        assert_eq!(out, starts_over.then_some(13), "{answer:?}");
        for seq in 14..20 {
            net.push_raw(vec![net.seal(Flags::BONDED, &flow_down(seq, 200))]);
            r.run_for(Duration::from_millis(50)).await;
        }
        let sent = net.take_controls();
        let plans = sent.iter().filter(|c| matches!(c, Control::PathPlan(_))).count();
        // A new plan goes out three times: one of them may be lost.
        assert_eq!(plans, if starts_over { 3 } else { 0 }, "{answer:?}: {sent:?}");
    }
}

/// No report has a time that goes back to before the flow: a path that waited had its last
/// datagram up to some seconds ago, and the speed would look far too low.
#[tokio::test(start_paused = true)]
async fn the_first_report_of_a_flow_leaves_the_idle_time_out() {
    for downloading in [false, true] {
        let mut r = Rig::build(false).await;
        r.ready().await;
        r.run_for(4 * SEC + Duration::from_millis(700), Duration::from_millis(10)).await;
        if downloading {
            r.plain_download(SEC, 4).await;
        }
        let before = r.client().shared.sent_reports.lock().expect("lock").len();
        r.bonded_load(SEC, 4, 1000).await;
        let sent = r.client().shared.sent_reports.lock().expect("lock")[before..].to_vec();
        let mut spans: std::collections::BTreeMap<u8, Vec<u32>> = Default::default();
        for report in &sent {
            let Control::TimedReport(entries) = report else {
                panic!("without times: {report:?}");
            };
            for e in entries.iter().filter(|e| e.entry.bytes > 0) {
                spans.entry(e.entry.path).or_default().push(e.span_us / 1000);
            }
        }
        assert_eq!(spans.len(), 2, "both paths: {spans:?}");
        for spans in spans.values() {
            assert_eq!(spans[0], 0, "downloading {downloading}: {spans:?}");
            assert!(spans.len() >= 6, "{spans:?}");
            assert!(spans[1..].iter().all(|ms| (1..=150).contains(ms)), "{spans:?}");
        }
    }
}

/// What comes just before the server's Hello takes counters too. A bonded packet after it never
/// waits for them.
#[tokio::test(start_paused = true)]
async fn nothing_waits_for_what_came_before_the_hello() {
    for kind in [Kind::Keepalive, Kind::Data] {
        let mut r = FloodRig::up_with(2, 1024).await;
        let net = r.net.clone();
        let first = net.seal_kind(Kind::Keepalive, Flags::NONE, &[]);
        let hello = net.seal_control(&Control::Hello { features: Features::ALL_08 });
        let payload = if kind == Kind::Data { flow_down(0, 200) } else { Vec::new() };
        let second = net.seal_kind(kind, Flags::NONE, &payload);
        // The other path is faster: the second one overtakes the Hello, and the first one is
        // the last of them.
        for d in [second, hello, first] {
            net.push_raw(vec![d]);
            r.all_read().await;
        }
        assert_eq!(r.features(), Some(Features::ALL_08));
        while r.adapter.try_recv().is_ok() {}
        // Bonded data on both paths.
        for seq in 1..=4 {
            net.push_raw(vec![net.seal(Flags::BONDED, &flow_down(seq, 200))]);
            r.all_read().await;
            assert_eq!(udp_seq(&r.adapter.try_recv().expect("not held")), seq, "after {kind:?}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Priority: plain uploads are held just under the line's speed (0.9).
// ---------------------------------------------------------------------------------------------

/// A bulk packet of a plain upload, and a small one, each with its number.
fn bulk(seq: u32) -> Vec<u8> {
    sized(seq, 1_400)
}

fn small(seq: u32) -> Vec<u8> {
    sized(seq, 100)
}

fn sized(seq: u32, len: u16) -> Vec<u8> {
    let mut p = up_packet(seq);
    p.resize(len.into(), 0);
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p
}

/// Lets the client take all that was sent to it. The clock does not move.
async fn let_it_take() {
    for _ in 0..500 {
        tokio::task::yield_now().await;
    }
}

/// A plain upload with a flood socket: the tests write the server's reports themselves.
struct Reported {
    r: FloodRig,
    /// The bulk packets sent so far.
    sent: u32,
    /// What the last report said.
    packets: u32,
}

impl Reported {
    /// Up, and the server answered `Hello` with `offers`.
    async fn new(offers: Features, options: ClientOptions) -> Reported {
        let r = FloodRig::up_options(options).await;
        r.net.serve(Some(offers));
        r.run_for(2 * SEC).await;
        Reported { r, sent: 0, packets: 0 }
    }

    /// `n` bulk packets, treated as `t`, all at once.
    async fn send(&mut self, n: u32, t: Treatment) {
        for _ in 0..n {
            self.r.client.send(&bulk(self.sent), t).expect("up");
            self.sent += 1;
        }
        let_it_take().await;
    }

    /// An upload of 50 Mbit/s for 100 ms, less than any limit in these tests.
    async fn stream(&mut self) {
        for _ in 0..20 {
            self.send(22, Treatment::default()).await;
            tokio::time::advance(Duration::from_millis(5)).await;
        }
        let_it_take().await;
    }

    /// The server's report about the last 100 ms: 85 Mbit/s came, `rise_ms` late.
    async fn report(&mut self, timed: bool, rise_ms: u32) {
        self.packets += 900;
        let highest = self.packets.into();
        let entry = ReportEntry {
            path: 0,
            bytes: 1_062_500,
            packets: self.packets,
            highest,
            owd_rise_us: rise_ms * 1_000,
        };
        let report = if timed {
            Control::TimedReport(vec![TimedEntry { entry, span_us: 100_000 }])
        } else {
            Control::PathReport(vec![entry])
        };
        self.r.net.push_control(&report);
        self.r.all_read().await;
    }

    /// Half a second of upload. Each report says that the delay rose by `rise_ms`.
    async fn load(&mut self, timed: bool, rise_ms: u32) {
        for _ in 0..5 {
            self.stream().await;
            self.report(timed, rise_ms).await;
        }
    }

    /// An upload held at 59.5 Mbit/s: the last two reports showed a rise of 30 ms. Nothing waits yet.
    async fn held() -> Reported {
        let mut u = Reported::new(Features::ALL_09, ClientOptions::default()).await;
        u.load(true, 0).await;
        for _ in 0..2 {
            u.stream().await;
            u.report(true, 30).await;
        }
        assert_eq!(u.gone().len(), u.sent as usize, "nothing waits");
        u
    }

    /// Lets `time` pass, 1 ms at a time.
    async fn wait(&self, time: Duration) {
        let end = Instant::now() + time;
        while Instant::now() < end {
            tokio::time::advance(Duration::from_millis(1)).await;
            let_it_take().await;
        }
    }

    /// The numbers of the packets that left, in order.
    fn gone(&self) -> Vec<u32> {
        self.r.net.uploads().iter().map(|&(seq, _)| seq).collect()
    }
}

/// The line is full: bulk waits here, where small packets can pass it. Every packet still goes,
/// and those of one flow in their order.
#[tokio::test(start_paused = true)]
async fn a_small_packet_passes_the_waiting_upload_and_a_flow_keeps_its_order() {
    let mut u = Reported::held().await;
    let before = u.gone().len();
    u.send(78, Treatment::default()).await;
    let waiting = 78 - (u.gone().len() - before);
    assert!((50..78).contains(&waiting), "{waiting} of 78 wait");
    u.r.client.send(&small(99_999), Treatment::default()).expect("up");
    let_it_take().await;
    assert_eq!(u.gone().last(), Some(&99_999), "it passed {waiting} packets");
    // They need 10 ms.
    u.wait(Duration::from_millis(5)).await;
    assert!(u.gone().len() < before + 79, "all went at once");
    u.wait(Duration::from_millis(8)).await;
    let flow: Vec<u32> = u.gone().into_iter().filter(|&seq| seq != 99_999).collect();
    assert_eq!(flow, (0..u.sent).collect::<Vec<_>>());
}

/// Without a limit nothing waits, also at 300 Mbit/s. So it is with any server or setting that
/// lacks one of the two features, whatever its reports say.
#[tokio::test(start_paused = true)]
async fn without_a_limit_no_upload_waits() {
    let off = || ClientOptions { priority: false, ..ClientOptions::default() };
    let without = |f| Features::ALL_09.without(f);
    for (offers, options, timed, rise_ms) in [
        (Features::ALL_09, ClientOptions::default(), true, 0),
        (Features::ALL_08, ClientOptions::default(), false, 30),
        (without(Features::PRIORITY), ClientOptions::default(), true, 30),
        (without(Features::TIMED), ClientOptions::default(), false, 30),
        (Features::ALL_09, off(), true, 30),
        (Features(0), ClientOptions::default(), false, 30),
    ] {
        let mut u = Reported::new(offers, options).await;
        u.load(timed, rise_ms).await;
        for _ in 0..50 {
            u.send(135, Treatment::default()).await;
            assert_eq!(u.gone().len(), u.sent as usize, "{offers:?}");
            tokio::time::advance(Duration::from_millis(5)).await;
        }
        assert_eq!(u.gone(), (0..u.sent).collect::<Vec<_>>());
    }
}

/// What waits is bounded, also in one burst: 100 ms of the limit. More bulk is dropped, the oldest
/// first. A small packet never is. (What may stay is less: `HeldQueue`.)
#[tokio::test(start_paused = true)]
async fn a_full_upload_queue_drops_bulk_but_no_small_packet() {
    let mut u = Reported::held().await;
    let before = u.gone().len();
    u.send(800, Treatment::default()).await;
    let at_once = u.gone().len() - before;
    for seq in 0..100 {
        u.r.client.send(&small(100_000 + seq), Treatment::default()).expect("up");
    }
    let_it_take().await;
    let small = u.gone().iter().filter(|&&seq| seq >= 100_000).count();
    assert_eq!(small, 100, "all went at once");
    u.wait(Duration::from_millis(120)).await;
    let flow: Vec<u32> = u.gone()[before..].iter().copied().filter(|&seq| seq < 100_000).collect();
    // 5 ms at 59.5 Mbit/s went at once, and the last 100 ms (743,750 bytes) were kept.
    assert!((20..=30).contains(&at_once), "{at_once} went at once");
    assert_eq!(flow[at_once..], ((u.sent - 531)..u.sent).collect::<Vec<_>>());
    assert!(flow.is_sorted(), "{flow:?}");
}

/// The server's word on its rise is final: the client's own round trip has the download's queue
/// in it too.
#[tokio::test(start_paused = true)]
async fn a_download_queue_never_limits_an_upload() {
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.net.answers_late(HOME, Duration::from_millis(40));
    let rtt = |r: &Rig| match r.state() {
        TunnelState::Up { rtt_ms, .. } => rtt_ms,
        other => panic!("not up: {other:?}"),
    };
    let (sent, came) = r.plain_upload(3 * SEC, 9, Duration::from_millis(10)).await;
    assert!(rtt(&r) >= 30, "the round trip grew: {} ms", rtt(&r));
    assert!(came + 10 >= sent, "{came} of {sent} came");
}

/// While an upload runs, the active path is timed every 100 ms, also while data comes back. A
/// second after it ends, the path has its old role again.
#[tokio::test(start_paused = true)]
async fn an_uploading_path_is_timed_every_100_ms() {
    for (priority, fast) in [(true, 19..=21), (false, 0..=9)] {
        let options = ClientOptions { priority, ..ClientOptions::default() };
        let mut r = Rig::build_with(false, options, false).await;
        r.wait_up_on("home", 2 * SEC).await;
        r.run_for(3 * SEC, Duration::from_millis(50)).await;
        let from = Instant::now();
        r.plain_upload(2 * SEC, 4, Duration::from_millis(10)).await;
        let during = times_of(&r, HOME, Kind::Keepalive, from).len();
        assert!(fast.contains(&during), "{during} keep-alives in 2 s, priority {priority}");
        r.run_for(SEC + Duration::from_millis(200), Duration::from_millis(50)).await;
        let from = Instant::now();
        // Less than 1 Mbit/s is no upload.
        r.plain_upload(2 * SEC, 1, Duration::from_millis(20)).await;
        let after = times_of(&r, HOME, Kind::Keepalive, from).len();
        assert!(after <= 9, "{after} keep-alives in 2 s, priority {priority}");
    }
}

/// The server comes back as another version while packets wait for the limit: they all go, in
/// order and without flags, and nothing waits after them. The same when it answers no Hello.
#[tokio::test(start_paused = true)]
async fn other_features_let_the_waiting_upload_go() {
    for answer in [Some(Features::ALL_08), None] {
        let mut u = Reported::held().await;
        u.r.net.serve(None);
        u.r.next_session().await;
        u.packets = 0;
        let hold = async |u: &mut Reported| {
            // The limit went in the pause. Set it again.
            for _ in 0..3 {
                u.stream().await;
                u.report(true, 30).await;
            }
            u.send(60, Treatment::default()).await;
            assert!(u.gone().len() < u.sent as usize, "some wait");
        };
        if let Some(features) = answer {
            hold(&mut u).await;
            u.r.net.push_control(&Control::Hello { features });
            u.r.all_read().await;
        } else {
            // The last of the five tries, a second apart, goes unanswered.
            u.r.run_for(Duration::from_millis(4_400)).await;
            hold(&mut u).await;
            assert_eq!(u.r.features(), Some(Features::ALL_09));
            let start = Instant::now();
            while u.r.features() == Some(Features::ALL_09) {
                assert!(start.elapsed() < SEC);
                u.send(22, Treatment::default()).await;
                tokio::time::advance(Duration::from_millis(5)).await;
            }
        }
        assert_eq!(u.r.features(), Some(answer.unwrap_or_default()));
        u.send(100, Treatment::default()).await;
        let gone = u.gone();
        assert!(gone.is_sorted(), "out of order: {gone:?}");
        assert_eq!(gone[gone.len() - 100..], ((u.sent - 100)..u.sent).collect::<Vec<_>>());
        if answer.is_some() {
            assert_eq!(gone.len(), u.sent as usize, "none is lost");
        }
    }
}

/// The server's first answer counts for the whole session. Others, with any features, change
/// nothing and write nothing: else a server could fill the log and let the upload go each time.
#[tokio::test(start_paused = true)]
async fn only_the_first_hello_of_a_session_counts() {
    let mut u = Reported::held().await;
    let before = u.gone().len();
    u.send(78, Treatment::default()).await;
    let gone = u.gone().len();
    assert!(gone < before + 78, "some wait");
    let log = crate::testlog::record();
    for features in [Features::ALL_09, Features::ALL_08, Features::ALL_09] {
        u.r.net.push_control(&Control::Hello { features });
        u.r.all_read().await;
        assert_eq!(u.r.features(), Some(Features::ALL_09), "after {features:?}");
        assert_eq!(u.gone().len(), gone, "they still wait after {features:?}");
    }
    assert_eq!(log.matching(tracing::Level::INFO, ""), Vec::<String>::new());
    // The limit is still there: 60 more wait too, and all go in their order.
    u.send(60, Treatment::default()).await;
    assert_eq!(u.gone().len(), gone);
    u.wait(Duration::from_millis(25)).await;
    assert_eq!(u.gone(), (0..u.sent).collect::<Vec<_>>());
}

/// No report for a second: the limit goes, and what waited goes out in order.
#[tokio::test(start_paused = true)]
async fn an_upload_goes_on_when_the_reports_stop() {
    let mut u = Reported::held().await;
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1_100) {
        // 112 Mbit/s: more than the limit.
        u.send(50, Treatment::default()).await;
        tokio::time::advance(Duration::from_millis(5)).await;
    }
    let before = u.sent;
    u.send(300, Treatment::default()).await;
    let gone = u.gone();
    assert!(gone.is_sorted());
    assert_eq!(gone[gone.len() - 300..], (before..u.sent).collect::<Vec<_>>());
}

/// A plain and a bonded upload at once, both faster than the line lets them be: they share it.
#[tokio::test(start_paused = true)]
async fn a_plain_and_a_bonded_upload_share_a_held_line() {
    let mut u = Reported::held().await;
    let before = u.gone().len();
    let (mut plain, mut bonded) = (HashSet::new(), HashSet::new());
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..10 {
        // Each at about 110 Mbit/s, in a random order, into a line held at 59.5 Mbit/s or a little more.
        for _ in 0..20 {
            for _ in 0..100 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let (t, seqs) = if x >> 63 == 0 { (Treatment::default(), &mut plain) } else { (BONDED, &mut bonded) };
                seqs.insert(u.sent);
                u.r.client.send(&bulk(u.sent), t).expect("up");
                u.sent += 1;
            }
            u.wait(Duration::from_millis(5)).await;
        }
        u.report(true, if i % 2 == 0 { 0 } else { 6 }).await;
    }
    let gone = u.gone();
    let share = |seqs: &HashSet<u32>| gone[before..].iter().filter(|seq| seqs.contains(seq)).count();
    let (plain, bonded) = (share(&plain), share(&bonded));
    assert!(plain + bonded >= 5_000, "plain {plain}, bonded {bonded}: 59.5 Mbit/s are 5,300 packets a second");
    assert!(plain * 2 >= bonded && bonded * 2 >= plain, "plain {plain}, bonded {bonded}");
}

/// A full line of 20 Mbit/s with a queue of 100 ms. The upload keeps nine tenths of it, and the
/// queue stays short. So it does when each wake-up of the client comes late: a wait of 1 ms
/// often takes Windows 10 to 20 ms. This clock rounds every way up to a whole step. `ready`
/// takes steps of 10 ms, so the late ones do too, and the line is there from the start: else the
/// rounding would look like a queue.
#[tokio::test(start_paused = true)]
async fn a_big_upload_keeps_its_speed_and_leaves_the_line_a_short_queue() {
    for step in [2, 10] {
        let mut r = Rig::build(false).await;
        r.net.line(HOME, 20_000_000, Duration::from_millis(100));
        r.ready().await;
        let step = Duration::from_millis(step);
        // 45 Mbit/s offered.
        let per_step = u32::try_from(step.as_millis() * 4).expect("fits");
        r.plain_upload(2 * SEC, per_step, step).await;
        r.net.queues(HOME);
        let from = Instant::now();
        let (_, came) = r.plain_upload(4 * SEC, per_step, step).await;
        // A keep-alive goes before the packets of its instant: behind them it would time those.
        let log: Vec<Sent> = r.net.log().into_iter().filter(|s| s.at >= from && s.ip == HOME).collect();
        let behind = log.windows(2).filter(|w| w[1].kind == Kind::Keepalive as u8 && w[0].at == w[1].at).count();
        assert_eq!(behind, 0, "keep-alives behind other packets, steps of {step:?}");
        let mbit = f64::from(came) * 1_400.0 * 8.0 / 4e6;
        let mut queues = r.net.queues(HOME);
        queues.sort_unstable();
        let median = queues[queues.len() / 2];
        println!("steps of {step:?}: {mbit:.1} Mbit/s, median queue {median:?}");
        assert!(mbit >= 0.9 * 20.0 * 1_400.0 / 1_432.0, "{mbit:.1} Mbit/s, steps of {step:?}");
        assert!(median <= Duration::from_millis(12), "{median:?}, steps of {step:?}");
    }
}

/// A video call, a stream or a cloud game: packets of 1,200 bytes in bursts, far below the line's speed.
struct Frames {
    /// In Mbit/s and ms.
    mbit: u64,
    every: u64,
    sent: u32,
    came: HashSet<u32>,
    owed: u64,
}

impl Frames {
    /// Home has a line of 20 Mbit/s with a queue of 100 ms.
    async fn new(mbit: u64, every: u64) -> (Rig, Frames) {
        let mut r = Rig::build(false).await;
        r.net.line(HOME, 20_000_000, Duration::from_millis(100));
        r.ready().await;
        (r, Frames { mbit, every, sent: 0, came: HashSet::new(), owed: 0 })
    }

    /// Sends for `ms`, with the clock in steps of 4 ms. Returns the number of the next packet.
    async fn run(&mut self, r: &mut Rig, ms: u64) -> u32 {
        for t in (0..ms).step_by(4) {
            if t % self.every == 0 {
                self.owed += self.mbit * 125 * self.every;
            }
            while self.owed >= 1_200 {
                self.owed -= 1_200;
                r.client().send(&flow_up(self.sent, 1_200), Treatment::default()).expect("up");
                self.sent += 1;
            }
            r.step(Duration::from_millis(4)).await;
            self.came.extend(r.device_packets().await.iter().map(|p| udp_seq(p)));
        }
        self.sent
    }

    /// The share of the packets `from..to` that never came, in percent.
    fn lost(&self, from: u32, to: u32) -> f64 {
        let lost = (from..to).filter(|seq| !self.came.contains(seq)).count();
        100.0 * lost as f64 / f64::from(to - from)
    }
}

/// One short delay that is not its own queue: a call in bursts loses next to nothing, and nothing
/// after 5 s. A burst that is gone before the next one is no queue, and what waits here shows
/// that the limit is too low.
async fn survives_a_short_delay(mbit: u64, late: u64) {
    let mut bad = Vec::new();
    for every in [16, 32, 40] {
        let (mut r, mut f) = Frames::new(mbit, every).await;
        let start = f.run(&mut r, 1_920).await;
        r.net.delay(HOME, Duration::from_millis(late));
        f.run(&mut r, 320).await;
        r.net.delay(HOME, Duration::ZERO);
        let later = f.run(&mut r, 4_640).await;
        let end = f.run(&mut r, 2_880).await;
        f.mbit = 0;
        f.run(&mut r, 400).await;
        let (first, after) = (f.lost(start, later), f.lost(later, end));
        println!("{mbit} Mbit/s each {every} ms, {late} ms late: {first:.1} % lost in 5 s, then {after:.1} %");
        if first > 2.0 || after > 0.0 {
            bad.push(every);
        }
    }
    assert!(bad.is_empty(), "too much lost with bursts each {bad:?} ms");
}

#[tokio::test(start_paused = true)]
async fn an_upload_in_bursts_survives_a_delay_of_15_ms() {
    survives_a_short_delay(3, 15).await;
}

#[tokio::test(start_paused = true)]
async fn an_upload_in_bursts_survives_a_delay_of_30_ms() {
    survives_a_short_delay(3, 30).await;
}

#[tokio::test(start_paused = true)]
async fn a_faster_upload_in_bursts_survives_a_delay_of_15_ms() {
    survives_a_short_delay(6, 15).await;
}

#[tokio::test(start_paused = true)]
async fn a_faster_upload_in_bursts_survives_a_delay_of_30_ms() {
    survives_a_short_delay(6, 30).await;
}

/// The same on a line whose delay changes all the time, by up to 10 ms.
async fn survives_jitter(every: u64) {
    for mbit in [3, 6] {
        let (mut r, mut f) = Frames::new(mbit, every).await;
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        // 30 s.
        for _ in 0..375 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            r.net.delay(HOME, Duration::from_micros(x % 10_000));
            f.run(&mut r, 80).await;
        }
        let end = f.sent;
        f.mbit = 0;
        f.run(&mut r, 400).await;
        let lost = f.lost(0, end);
        println!("{mbit} Mbit/s each {every} ms, jitter: {lost:.2} % lost in 30 s");
        assert!(lost <= 1.0, "{lost:.2} % lost, {mbit} Mbit/s in bursts each {every} ms");
    }
}

#[tokio::test(start_paused = true)]
async fn bursts_each_16_ms_survive_jitter() {
    survives_jitter(16).await;
}

#[tokio::test(start_paused = true)]
async fn bursts_each_32_ms_survive_jitter() {
    survives_jitter(32).await;
}

#[tokio::test(start_paused = true)]
async fn bursts_each_40_ms_survive_jitter() {
    survives_jitter(40).await;
}

/// Bonded uploads over two full lines, both held by their limits: what waits is bounded too, or
/// TCP would have a long queue inside the tunnel. A capped phone helps a full line as before.
#[tokio::test(start_paused = true)]
async fn bonded_uploads_wait_a_short_time_and_a_capped_phone_still_helps() {
    let step = Duration::from_millis(2);
    for capped in [false, true] {
        let mut r = Rig::build_with(capped, listing("phone"), false).await;
        for ip in [HOME, PHONE] {
            r.net.line(ip, 20_000_000, Duration::from_millis(100));
        }
        r.ready().await;
        // 67 Mbit/s offered to 20 and 20.
        let from = Instant::now();
        let (mut seq, mut came, mut waits) = (0, 0, Vec::new());
        while from.elapsed() < 5 * SEC {
            for _ in 0..12 {
                let _ = r.client().send(&flow_up(seq, 1400), BONDED);
                seq += 1;
            }
            r.step(step).await;
            let packets = r.device_packets().await;
            if from.elapsed() > 2 * SEC {
                came += packets.len();
                waits.extend(packets.iter().map(|p| step * (seq - udp_seq(p)) / 12));
            }
        }
        waits.sort_unstable();
        let late = waits[waits.len() * 95 / 100];
        let mbit = came as f64 * 1_400.0 * 8.0 / 3e6;
        let phone = r.net.sent(PHONE, Kind::Data);
        println!("capped {capped}: {mbit:.1} Mbit/s, 95 % within {late:?}, {phone} on the phone");
        assert!(mbit >= 33.0, "{mbit:.1} Mbit/s, capped {capped}");
        // Mostly 50 ms here and 100 ms in the line's own queue. With a cap up to 100 ms here
        // (`HeldQueue`'s bound, as this flood never slows down) and 100 ms in the phone's queue: a
        // capped line has no limit that keeps it short.
        let most = if capped { 200 } else { 150 };
        assert!(late <= Duration::from_millis(most), "95 % within {late:?}, capped {capped}");
    }
}

/// The bound counts the capped phone's rate, but the phone still carries only what the full home
/// line can't: nothing of an upload that fits, and of a bigger one no more than what is left.
#[tokio::test(start_paused = true)]
async fn a_capped_phone_carries_only_the_overflow_of_an_upload() {
    let step = Duration::from_millis(2);
    // Packets per 4 ms: 14, 28 and 45 Mbit/s into a home line of 20.
    for (per_two, most) in [(5, 0.0), (10, 0.45), (16, 0.6)] {
        let mut r = Rig::build_with(true, listing("phone"), false).await;
        for ip in [HOME, PHONE] {
            r.net.line(ip, 20_000_000, Duration::from_millis(100));
        }
        r.ready().await;
        let (from, mut seq, mut i) = (Instant::now(), 0, 0);
        let went = |r: &Rig| [HOME, PHONE].map(|ip| r.net.sent(ip, Kind::Data));
        let mut start = None;
        while from.elapsed() < 5 * SEC {
            // The first 2 s are the way up to the lines' speed.
            if start.is_none() && from.elapsed() >= 2 * SEC {
                start = Some((went(&r), seq));
            }
            let now = if i % 2 == 0 { per_two / 2 } else { per_two - per_two / 2 };
            for _ in 0..now {
                let _ = r.client().send(&flow_up(seq, 1400), BONDED);
                seq += 1;
            }
            i += 1;
            r.step(step).await;
            r.device_packets().await;
        }
        let ([home, phone], (before, sent)) = (went(&r), start.expect("2 s"));
        let (home, phone, seq) = (home - before[0], phone - before[1], seq - sent);
        let share = phone as f64 / f64::from(seq);
        println!("{per_two} packets each 4 ms: 2 s {before:?} of {sent}, then home {home}, phone {phone} of {seq} ({share:.2})");
        assert!(share <= most, "{phone} of {seq} on the phone");
        // 20 Mbit/s for 3 s are 5,238 packets. The home line's limit keeps it a little under that,
        // the same with a bound that leaves the phone out.
        assert!(home as f64 >= 0.8 * 5_238f64.min(f64::from(seq)), "home {home} of {seq}");
    }
}

/// A line that loses 2 % at random and has no queue is not held down. Nor is one with a queue that
/// the upload did not make: the limit lets go once it does not help.
#[tokio::test(start_paused = true)]
async fn a_line_without_a_queue_of_ours_is_not_held_down() {
    let step = Duration::from_millis(10);
    let mut r = Rig::build(false).await;
    r.ready().await;
    r.net.lose_at_random(HOME, 2);
    // 45 Mbit/s. A limit would let only 5 ms of each step go at once.
    let mut came = 0;
    for i in 0..400 {
        let before = r.net.sent(HOME, Kind::Data);
        came += r.plain_upload(step, 40, step).await.1;
        assert_eq!(r.net.sent(HOME, Kind::Data) - before, 40, "all go at once, step {i}");
    }
    println!("2 % loss: {came} of 16000");
    assert!((15_360..16_000).contains(&came), "2 % loss: {came} of 16000");

    let mut r = Rig::build(false).await;
    r.ready().await;
    r.plain_upload(SEC, 40, step).await;
    r.net.delay(HOME, Duration::from_millis(30));
    let (sent, came) = r.plain_upload(9 * SEC, 40, step).await;
    println!("a foreign queue: {came} of {sent}");
    assert!(f64::from(came) >= 0.85 * f64::from(sent), "a foreign queue: {came} of {sent}");
}

/// A short outage of a full line, whose upload is held: it has its speed again right after it.
#[tokio::test(start_paused = true)]
async fn an_upload_is_fast_again_after_a_short_outage() {
    let step = Duration::from_millis(10);
    let mut r = Rig::build(false).await;
    r.net.line(HOME, 20_000_000, Duration::from_millis(100));
    r.ready().await;
    r.plain_upload(2 * SEC, 40, step).await;
    let went = r.net.sent(HOME, Kind::Data);
    let (sent, before) = r.plain_upload(2 * SEC, 40, step).await;
    let went = r.net.sent(HOME, Kind::Data) - went;
    assert!(went < sent as usize * 6 / 10, "{went} of {sent} went: a limit holds the upload");
    r.net.drop_link(HOME, true);
    r.plain_upload(Duration::from_millis(300), 40, step).await;
    r.net.drop_link(HOME, false);
    let (_, after) = r.plain_upload(2 * SEC, 40, step).await;
    println!("before the outage {before}, after it {after}, {went} went");
    assert_eq!(r.path().as_deref(), Some("home"));
    assert!(f64::from(after) >= 0.9 * f64::from(before), "{before} before, {after} after");
}
