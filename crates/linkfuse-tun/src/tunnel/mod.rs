//! The tunnel client: an encrypted tunnel from this PC to the user's own server.
//!
//! One UDP socket per present link with an IPv4 address, each bound to that link's address
//! (Windows' strong-host model then sends it through that adapter). These are the tunnel's
//! paths. One path is active and carries the data; the others are standby. Each path gets
//! keep-alives, so the client knows which paths work:
//!
//! - the active path: every 250 ms while nothing is received on it;
//! - a standby path on a link with a daily cap (the phone): every 5 s;
//! - any other standby path: every 1 s.
//!
//! A path is dead once 1 s passed since the first datagram sent on it that got no valid
//! answer. A datagram the system refused (a full buffer) does not count: it never left. Then the
//! client moves to the best working path at once and tells the server with `PathActive`. With
//! every path dead, it starts a new handshake (the server may have restarted).
//!
//! The server sends to the path named by the last `PathActive` it got. So after a switch or a
//! handshake the client repeats `PathActive` on the active path (every 250 ms for 2 s, then every
//! second) until data from the server arrives on that path. Data on another path starts the
//! repeats again. One lost `PathActive` can't leave the downstream on a dead path.
//!
//! The tunnel is `Unavailable` after 5 s without a valid packet on any path, or when a
//! handshake round fails. The caller then sends new flows directly (fail-open). Handshakes are
//! retried after 1, 2, 4 … 30 s. One try on a path waits 1 s for the answer, 2 s after a failed
//! try on that path, and 3 s after two or more (see [`handshake_wait`]). Sessions are rekeyed
//! when `Session::needs_rekey` says so.
//!
//! Every datagram sent or received, keep-alives included, counts as data use of its link. The
//! IP packets carried (without the tunnel's headers and keep-alives) are counted apart in
//! [`TunnelCounters`].
//!
//! In whole-system mode the client lives in a [`TunnelSlot`], so it can be stopped and started
//! again without restarting whole-system mode.
//!
//! With a 0.8 server the client also says `Hello` after each new session, on the active path,
//! and repeats it every second up to 5 times until the server answers. The answer turns on the
//! features both sides have: bonding, send twice and measuring. A 0.7 server never answers:
//! then the tunnel works as in 0.7.1, without flags or control messages, and without waiting.
//! The features found stay through rekeys, also when the Hello of a rekey gets no answer. A
//! handshake made because no path answers is a new start (the server may have restarted as
//! 0.7): the features are asked again.
//!
//! Each upload carries a `Treatment` from the caller. A bonded packet goes through the shared
//! path scheduler, spread over the links of the bonding set at their measured rates. A packet
//! sent twice is sealed once and goes as the same datagram on the two best paths. A listed
//! game's packets go before bulk traffic. A link with a daily cap carries bonded or copied
//! packets only when the user listed it, only as overflow, and never once its cap is used up.
//! While bonded or copied traffic flows, the client sends the server its path plan (on change
//! and every 5 s) and a path report every 100 ms, and times every path of the bonding set
//! every 100 ms. An idle tunnel sends none of these.
//!
//! Bonded downloads go through a reorder buffer: a packet that came early waits at most the
//! paths' round-trip spread plus 10 ms (never over 100 ms) for the ones before it. It no longer
//! waits for one that is lost: once each path has brought later packets, that one can't come any
//! more. When a path dies, what waited for it goes out at once.

mod client;
mod multipath;
mod paths;
mod slot;

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use linkfuse_core::{LinkTable, Treatment};
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::multipath::MAX_HELD;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

pub use self::paths::{
    DEAD_AFTER, KEEPALIVE_ACTIVE, KEEPALIVE_BONDING, KEEPALIVE_STANDBY, KEEPALIVE_STANDBY_CAPPED,
    SPARE_DEAD_AFTER,
};
pub use self::slot::{STOP_WAIT, SlotClient, StartClient, TunnelCounters, TunnelSlot};
pub use linkfuse_wire::control::Features;

/// No valid packet on any path for this long: the tunnel is unavailable.
pub const UNAVAILABLE_AFTER: Duration = Duration::from_secs(5);

/// How long one handshake attempt on a path waits for the server's answer, after
/// `failed_in_a_row` attempts on that path got none: 1 s, then 2 s, then 3 s. A phone whose
/// upload is full can need more than 1 s a few times in a row. Only the wait of one try grows:
/// the tunnel still counts as unavailable when the round fails or after 5 s without a valid
/// packet.
pub fn handshake_wait(failed_in_a_row: u32) -> Duration {
    Duration::from_secs(u64::from(failed_in_a_row.min(2)) + 1)
}

/// The first wait after a failed handshake round. It doubles after each failed round.
pub const BACKOFF_FIRST: Duration = Duration::from_secs(1);

/// The longest wait between handshake rounds.
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Packets waiting to go into the tunnel. More are dropped, like on a full link.
const UP_QUEUE: usize = 1024;

/// The size of the queue from the tunnel to the adapter: one full release of the reorder buffer
/// (`MAX_HELD` packets come out at once, or in parts, when gaps are filled or given up), and
/// `DOWN_PLAIN` for what comes around it. More are dropped, like on a full link. The queue takes
/// memory only for the packets in it.
pub(crate) const DOWN_QUEUE: usize = MAX_HELD + DOWN_PLAIN;

/// The most packets in that queue that were not held in the reorder buffer. When the adapter is
/// slower than the line, a download fills the queue and everything waits behind it, so without
/// a release it stays this short (`client::DownQueue`).
const DOWN_PLAIN: usize = 1024;

/// What the tunnel client needs to reach the server.
pub struct TunnelParams {
    pub server: SocketAddr,
    pub server_key: PublicKey,
    pub keypair: StaticKeypair,
}

impl fmt::Debug for TunnelParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelParams")
            .field("server", &self.server)
            .field("server_key", &self.server_key)
            .finish_non_exhaustive()
    }
}

/// The state of the tunnel, for the caller and the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelState {
    /// Started; the first handshake has not finished or failed yet.
    Connecting,
    /// Packets can go through. `path`: the name of the link that carries them. `features`:
    /// what the server answered to `Hello` (none for a 0.7 server, or while it has not
    /// answered). `features_known`: whether that is settled: the server answered, or did not
    /// answer any of the Hello's first tries (a 0.7 server, or they were all lost: it is still
    /// asked every 30 s, and a late answer sets `features`). False for up to 5 s after a full
    /// handshake, while the answer to those tries may still come: `features` is empty then, but
    /// says nothing yet about the server. `bonding`: each link that carried bonded or copied
    /// traffic over the last second, with its measured share in per mille; empty while none flows.
    Up {
        path: String,
        rtt_ms: u32,
        features: Features,
        features_known: bool,
        bonding: Vec<(String, u16)>,
    },
    /// The server cannot be reached. New flows must go directly.
    Unavailable { since: Instant },
}

/// `TunnelClient::send` was called while the tunnel is not up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the tunnel is not available")]
pub struct TunnelDown;

/// State shared between the client task and the handle.
#[derive(Debug)]
pub(crate) struct Shared {
    state: Mutex<TunnelState>,
    /// Whether `state` is `Up`: read for every packet by `send`, without the lock and the
    /// copy of the state.
    up: AtomicBool,
    /// Passes of the client loop, for the tests.
    wakes: AtomicU64,
    /// When `state` first saw the task ended.
    ended: OnceLock<Instant>,
    /// The IP bytes carried.
    pub(crate) bytes: Arc<TunnelCounters>,
    /// The features the server answered with, read by `measure` without the lock.
    features: std::sync::atomic::AtomicU8,
    /// The path plans sent, for the tests.
    #[cfg(test)]
    pub(crate) sent_plans: Mutex<Vec<Vec<linkfuse_wire::control::PlanEntry>>>,
    /// The path reports sent, for the tests.
    #[cfg(test)]
    pub(crate) sent_reports: Mutex<Vec<linkfuse_wire::control::Control>>,
}

impl Shared {
    #[cfg(test)]
    fn new() -> Shared {
        Shared::with_counters(Arc::default())
    }

    fn with_counters(bytes: Arc<TunnelCounters>) -> Shared {
        Shared {
            state: Mutex::new(TunnelState::Connecting),
            up: AtomicBool::new(false),
            wakes: AtomicU64::new(0),
            ended: OnceLock::new(),
            bytes,
            features: std::sync::atomic::AtomicU8::new(0),
            #[cfg(test)]
            sent_plans: Mutex::new(Vec::new()),
            #[cfg(test)]
            sent_reports: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn set_features(&self, features: Features) {
        self.features.store(features.0, Ordering::Release);
    }

    pub(crate) fn features(&self) -> Features {
        Features(self.features.load(Ordering::Acquire))
    }

    pub(crate) fn note_wake(&self) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> TunnelState {
        match self.state.lock() {
            Ok(s) => s.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub(crate) fn set(&self, state: TunnelState) {
        let up = matches!(state, TunnelState::Up { .. });
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        *s = state;
        // Under the lock, so the flag and the state never disagree for long.
        self.up.store(up, Ordering::Release);
    }

    /// Whether the state is `Up`.
    pub(crate) fn is_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }
}

/// Which links may carry bonded or copied packets (0.8): a link with a daily cap only when this
/// says yes for its name.
pub type BondingLinks = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// How the client treats uploads (0.8). The default is 0.7.1's behaviour: no capped link
/// listed, priority on.
#[derive(Clone)]
pub struct ClientOptions {
    /// Whether a capped link may carry bonded or copied packets (as overflow), by its name.
    pub bonding_links: BondingLinks,
    /// Interactive packets (small ones, and a listed game's) go before bulk traffic.
    pub priority: bool,
}

impl Default for ClientOptions {
    fn default() -> ClientOptions {
        ClientOptions {
            bonding_links: Arc::new(|_: &str| false),
            priority: true,
        }
    }
}

impl fmt::Debug for ClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientOptions")
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
}

/// The running tunnel client. Dropping it (or `stop`) ends it and closes its sockets.
#[derive(Debug)]
pub struct TunnelClient {
    up: mpsc::Sender<client::Up>,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl TunnelClient {
    /// Starts the client. It must be called inside a tokio runtime. Packets from the server
    /// (raw IPv4) go to `to_adapter`; when that queue is full, they are dropped.
    pub fn start(
        params: TunnelParams,
        table: Arc<LinkTable>,
        to_adapter: mpsc::Sender<Vec<u8>>,
    ) -> TunnelClient {
        TunnelClient::start_counted(params, table, to_adapter, Arc::default())
    }

    /// [`TunnelClient::start`], counting the IP bytes it carries in `counters`.
    pub fn start_counted(
        params: TunnelParams,
        table: Arc<LinkTable>,
        to_adapter: mpsc::Sender<Vec<u8>>,
        counters: Arc<TunnelCounters>,
    ) -> TunnelClient {
        TunnelClient::start_counted_with(params, table, to_adapter, counters, ClientOptions::default())
    }

    /// [`TunnelClient::start_counted`] with the 0.8 options.
    pub fn start_counted_with(
        params: TunnelParams,
        table: Arc<LinkTable>,
        to_adapter: mpsc::Sender<Vec<u8>>,
        counters: Arc<TunnelCounters>,
        options: ClientOptions,
    ) -> TunnelClient {
        TunnelClient::start_with_options(UdpNet, params, table, to_adapter, counters, options)
    }

    #[cfg(test)]
    pub(crate) fn start_with<N: Net>(
        net: N,
        params: TunnelParams,
        table: Arc<LinkTable>,
        to_adapter: mpsc::Sender<Vec<u8>>,
        counters: Arc<TunnelCounters>,
    ) -> TunnelClient {
        TunnelClient::start_with_options(net, params, table, to_adapter, counters, ClientOptions::default())
    }

    pub(crate) fn start_with_options<N: Net>(
        net: N,
        params: TunnelParams,
        table: Arc<LinkTable>,
        to_adapter: mpsc::Sender<Vec<u8>>,
        counters: Arc<TunnelCounters>,
        options: ClientOptions,
    ) -> TunnelClient {
        let (up_tx, up_rx) = mpsc::channel(UP_QUEUE);
        let shared = Arc::new(Shared::with_counters(counters));
        let task = tokio::spawn(client::run(
            net,
            params,
            table,
            to_adapter,
            up_rx,
            shared.clone(),
            options,
        ));
        TunnelClient {
            up: up_tx,
            shared,
            task,
        }
    }

    /// Queues one raw IPv4 packet for the tunnel, treated as `t` says. Never waits. `Err`
    /// while the tunnel is not up: the caller then sends the flow directly. A packet that does
    /// not fit the queue or the tunnel is dropped. Without the server's features, every packet
    /// goes as in 0.7.1, whatever `t` says.
    pub fn send(&self, ip_packet: &[u8], t: Treatment) -> Result<(), TunnelDown> {
        if !self.shared.is_up() {
            return Err(TunnelDown);
        }
        match self.up.try_send(client::Up::Packet { data: ip_packet.to_vec(), t }) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(TunnelDown),
        }
    }

    /// Asks the server to measure its round-trip time to `addr` (a game server). The answer is
    /// `None` when no answer came in time. `None` at once (no receiver) when the server lacks
    /// the feature, the tunnel is not up, `addr` is one the tunnel never carries, or the queue
    /// is full.
    pub fn measure(&self, addr: Ipv4Addr) -> Option<oneshot::Receiver<Option<Duration>>> {
        if !self.shared.is_up()
            || !self.shared.features().contains(Features::MEASURE)
            || linkfuse_wire::is_never_tunnelled(addr)
        {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        self.up.try_send(client::Up::Measure { addr, reply: tx }).ok()?;
        Some(rx)
    }

    /// The tunnel's state now.
    pub fn state(&self) -> TunnelState {
        if self.task.is_finished() {
            // Only a bug ends the task early; say so instead of showing a stale state.
            return TunnelState::Unavailable {
                since: *self.shared.ended.get_or_init(Instant::now),
            };
        }
        self.shared.get()
    }

    /// Whether the tunnel is up now (`state()` is `Up`), without copying the state.
    pub fn is_up(&self) -> bool {
        self.shared.is_up() && self.is_running()
    }

    /// Whether the client still runs (only a bug ends it early).
    pub fn is_running(&self) -> bool {
        !self.task.is_finished()
    }

    /// How often the client loop woke up so far (tests check it never spins).
    #[cfg(test)]
    pub(crate) fn wakes(&self) -> u64 {
        self.shared.wakes.load(Ordering::Relaxed)
    }

    /// The IP bytes it carried.
    pub fn counters(&self) -> &Arc<TunnelCounters> {
        &self.shared.bytes
    }

    /// Stops the client and closes its sockets.
    pub fn stop(self) {
        drop(self);
    }

    /// Stops the client and waits until its task has ended (at most [`STOP_WAIT`]). After it
    /// returns, the client sends nothing more; its sockets close as their readers end (their
    /// tasks are aborted with it, and only pass datagrams to the ended task).
    pub async fn shutdown(mut self) {
        self.task.abort();
        if tokio::time::timeout(STOP_WAIT, &mut self.task).await.is_err() {
            tracing::warn!("the old tunnel client took more than a second to stop");
        }
    }
}

impl Drop for TunnelClient {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Opens the path sockets. The real one is `UdpNet`; tests use a shim that can drop packets
/// and break sockets.
pub(crate) trait Net: Send + Sync + 'static {
    type Socket: PathSocket;
    /// A UDP socket bound to `local` (port chosen by the system) and connected to `server`.
    fn open(&self, local: Ipv4Addr, server: SocketAddr) -> io::Result<Self::Socket>;
}

/// One path's socket.
pub(crate) trait PathSocket: Send + Sync + 'static {
    /// Sends one datagram without waiting. Only a really full socket buffer is `WouldBlock`.
    fn try_send(&self, datagram: &[u8]) -> io::Result<()>;
    /// Receives one datagram.
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// Receives one datagram without waiting: `WouldBlock` when none is ready.
    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize>;
}

/// Real UDP sockets.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UdpNet;

impl Net for UdpNet {
    type Socket = tokio::net::UdpSocket;

    fn open(&self, local: Ipv4Addr, server: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
        let sock = std::net::UdpSocket::bind(SocketAddr::new(local.into(), 0))?;
        // Connected: the system only gives us datagrams from the server's address.
        sock.connect(server)?;
        sock.set_nonblocking(true)?;
        tokio::net::UdpSocket::from_std(sock)
    }
}

impl PathSocket for tokio::net::UdpSocket {
    fn try_send(&self, datagram: &[u8]) -> io::Result<()> {
        // Not tokio's `try_send`: it answers `WouldBlock` until the reactor has seen the socket
        // writable once, so the first datagrams on a new socket (the handshake) would be lost.
        // A UDP send never needs to wait for readiness: send directly on the non-blocking socket.
        socket2::SockRef::from(self).send(datagram).map(|_| ())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        tokio::net::UdpSocket::recv(self, buf).await
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        // tokio's own: a `WouldBlock` clears the readiness, so the next `recv` waits again.
        tokio::net::UdpSocket::try_recv(self, buf)
    }
}

/// Errors that come from one moment or one ICMP message, not from a broken socket. Windows
/// reports an ICMP "port unreachable" for an earlier send as a reset on the next call.
pub(crate) fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

/// `WSAENOBUFS`: Windows has no buffer for this datagram right now. Rust has no `ErrorKind` for it.
/// It is not in `is_transient`: that is also for receives, where trying again at once could spin.
pub(crate) fn is_out_of_buffers(e: &io::Error) -> bool {
    const WSAENOBUFS: i32 = 10055;
    e.raw_os_error() == Some(WSAENOBUFS)
}

#[cfg(test)]
mod speed_tests;
#[cfg(test)]
mod tests;
