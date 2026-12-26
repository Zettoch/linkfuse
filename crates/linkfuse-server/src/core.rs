//! The server loop: one UDP socket, the one allowed client, one packet device.
//!
//! Rules:
//! - Nothing is ever sent in reply to a datagram that does not authenticate (bad header,
//!   unknown key, failed decryption, replay). Such datagrams are logged at debug level only,
//!   without their contents.
//! - A handshake init is checked in this order: length, mac1, then whether the same bytes were
//!   seen recently. Only then does it take a token from the handshake budget (a token bucket:
//!   `HANDSHAKES_PER_SECOND` per second, bursts of as many). So random datagrams and replays of
//!   a captured init cost no DH and cannot use up the real client's handshakes.
//! - A handshake that starts a new client state (no session at all) forgets all paths.
//! - A path id maps to the source address of the last authenticated packet on that path. A
//!   handshake does not set a path: only transport packets do.
//! - Packets from the device go to the path named by the last authenticated `PathActive`, else
//!   to the path of the last authenticated packet.
//! - A session older than 180 s is never used again; the client must handshake again.
//!
//! The server has two loops, one per direction. The daemon runs each on its own thread, with
//! its own current-thread runtime (`run_threads`):
//! - The *upload* loop receives datagrams and does everything that decides: handshakes, rate
//!   limits, paths and roaming, replay checks, opening, and writing to the device. It alone owns
//!   the sessions and the paths (`Server`).
//! - The *download* loop reads the device, checks each packet, seals it and sends it. It only
//!   uses what the upload loop publishes (`SendSide`): the send half of the session that seals
//!   now, and the path and address to send to. The upload loop publishes it whenever it changes
//!   (a new session, a confirmed rotation, an expired session, a roam), before the replies and
//!   device writes of that batch go out. The download loop reads it once per batch (and again
//!   before the batch goes out: a batch sealed with an old send half is sealed again), and also
//!   while no packets come, so it never keeps a send key the upload loop has dropped. It refuses
//!   a send half whose session has expired on its own, without waiting for the upload loop.
//!
//! Both loops work in batches (`batch`): many datagrams per system call. Each datagram and each
//! device packet still goes through the checks above on its own, in order. The device is read
//! and written by two tasks with fixed sets of buffers, so no packet costs an allocation and a
//! slow device write does not hold up the socket.
//!
//! Payloads: `Data` is one raw IPv4 packet whose source is in `ServerConfig::client_inner` and
//! whose destination is a public address (`linkfuse_wire::is_never_tunnelled`); anything else
//! is dropped. `Keepalive` is answered with a `Keepalive` on the same path, with the same
//! payload, so the client can time each path; with the client's `PRIORITY` (0.8) the answer
//! adds the server's send time (`linkfuse_wire::keepalive`). `PathActive` is one byte: the path
//! id to send on.
//!
//! 0.8 features (bonding, send twice) are used only with a client that said `Hello`:
//! - Until then the server refuses datagrams with header flags, and opens a `Control` datagram
//!   only when it is as long as a sealed `Hello`; any other control message is dropped and moves
//!   no path. It never sends flags or control messages to such a client (a 0.7 PC).
//! - A `Hello` is always answered with `Hello` on the same path. The client's features are kept
//!   until a handshake starts a new client state: after a rekey the server still takes flags
//!   and control messages. It sends them (a Hello's answer aside) only in a session the client
//!   said Hello in; the 0.8 PC says Hello in every new session.
//! - A copy (`Flags::COPY`) is delivered but never sets or moves a path's address, nor the path
//!   to send on: a `PathActive` with COPY is ignored. Each copy counts, for the path reports, on
//!   the path it arrived on: the second one too, though the replay window refuses it, when its
//!   bytes are those of the first.
//! - Bonded uploads go through the session's reorder buffer (a hold of 50 ms at most); every other
//!   counter is noted in it. A new session releases what the old one held, then starts over.
//! - `PathPlan` replaces the plan when every path it names is known.
//! - While bonded or copied uploads came in the last second, a path report about uploads goes
//!   out every 100 ms on the path to send on. A client that offered `TIMED` and `PRIORITY` (0.9)
//!   gets them about plain uploads of 1 Mbit/s or more too: one with each of its keep-alives on
//!   that path, which it then sends every 100 ms. Each says how much the delay of the upload
//!   direction rose (`UploadDelay`), so the client can hold its uploads just under the line's speed.
//!   For any other client that rise is 0, and it takes its own round trips.
//!   A report says how long the bytes took to come (`TimedReport`) only to a client that offered
//!   `TIMED` (0.9); any other gets a `PathReport`. A `TimedReport` from a client that did not
//!   offer it is dropped.
//! - The flags of uploads teach the flow table (`flows`) how to treat the replies.
//! - A `MeasureRequest`, from a client whose Hello offered `MEASURE`, starts a measurement in a
//!   task of its own (`measure`), within its limits. The upload loop never waits for it: the
//!   result comes back through a channel, and the answer goes out on the request's path.
//!
//! Downloads (0.8): the download loop takes everything the device reader has, then sends it in
//! rounds of up to `BATCH` datagrams. Small packets (`scheduler::classify`) go first in each
//! round, so an ACK or a game packet never waits behind a queue of bulk packets; this holds for
//! a 0.7 PC too, and costs no copy. In a session the client said Hello in, each packet gets its
//! flow's flags (`SharedFlows::treatment`). A packet of a bonded or send-twice flow, and every
//! packet after it while any wait there, goes through the path scheduler (`Scheduler`), which
//! paces bonded packets over the paths of the client's plan (in plan order: `overflow` makes a
//! path capped, `copies` marks it for copies). A send-twice packet is sealed once, with
//! `TWICE | COPY`, and the same datagram goes on both paths. The client's download reports
//! set each path's rate; the loss on a path is counted here (`SentLog`), from every datagram
//! sent on it, the upload loop's answers too (`Feedback`). A new plan applies to the next
//! packet that leaves the scheduler: a path the plan dropped gets nothing more.

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use linkfuse_wire::control::{Control, Features, PlanEntry, ReportEntry, TimedEntry};
use linkfuse_wire::frame::{Flags, HEADER_LEN, Header, Kind, MAX_DATAGRAM};
use linkfuse_wire::keepalive;
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::multipath::scheduler::{
    BULK_QUEUE, Class, INTERACTIVE_QUEUE, PathView, Send as Route, classify,
};
use linkfuse_wire::multipath::{
    HeldQueue, MAX_HELD, MAX_HOLD, NOTE_AHEAD, ReorderBuffer, ReportInterval, Scheduler, SentLog,
};
use linkfuse_wire::session::{
    HANDSHAKE_INIT_LEN, HandshakeError, MAX_INNER, Mac1Key, Opened, Responder, Rotating, Sealer,
    Session, SessionError, TAG_LEN,
};
use linkfuse_wire::{MAX_PATHS, is_never_tunnelled};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

use crate::batch::{BATCH, BatchSocket, DatagramIo, UdpIo};
use crate::flows::SharedFlows;
use crate::measure::{self, Done, IN_FLIGHT, Measure, SharedPinger};

// An answer of the upload loop can overtake the round that the download loop is sending. The PC's
// reorder buffer allows for that round and as many answers.
const _: () = assert!(2 * BATCH as u64 <= NOTE_AHEAD);

/// Handshakes answered per second at most.
pub(crate) const HANDSHAKES_PER_SECOND: u32 = 10;

/// The buffers for packets read from the device, each `MAX_DATAGRAM` bytes. A fixed number:
/// they go to the loop and back, and the reader waits while all of them are out.
pub(crate) const DEVICE_BUFFERS: usize = 512;

/// The most buffers one device read may fill (`PacketDevice::batch_size`). Half the set, so
/// the loop always has buffers too.
pub const MAX_READ_BATCH: usize = DEVICE_BUFFERS / 2;

/// With a download limit (`Download::trim_held`): the most bulk device packets that may wait all
/// the time, and the most they may hold of the limit's time. More that stay are dropped, oldest
/// first. A burst that is gone before the next one may be longer (`HeldQueue`).
const HELD_BULK: usize = 64;
const HELD_TIME: Duration = Duration::from_millis(10);

/// The most device packets held back by a download limit: the reader always keeps the
/// buffers for one whole read.
const HELD_MAX: usize = DEVICE_BUFFERS - MAX_READ_BATCH;

/// The buffers for packets that wait for the device writer. When all of them are in use, a
/// packet for the device is dropped, as a full network queue does. The loop lets the writer
/// catch up (`writer_catch_up`), so that only happens while the device itself is slow.
/// Packets the reorder buffer releases may wait beside them, in their own buffers
/// (`WRITE_QUEUE`).
const WRITE_BUFFERS: usize = 256;

/// The most packets that wait for the device writer: one full release of the reorder buffer
/// comes at once, and there is always room for all `WRITE_BUFFERS` besides it. The queue takes
/// memory only for the packets in it.
const WRITE_QUEUE: usize = MAX_HELD + 2 * WRITE_BUFFERS;

/// How often expired sessions are dropped when there is no traffic.
const TICK: Duration = Duration::from_secs(1);

/// The warning about inits refused as old is logged at most this often.
pub(crate) const OLD_INIT_WARN_EVERY: Duration = Duration::from_secs(60);

/// How long a bonded upload waits for a lower counter. The server cannot measure how much the
/// paths' delays differ, so it waits half the longest hold.
const UPLOAD_HOLD: Duration = Duration::from_millis(MAX_HOLD.as_millis() as u64 / 2);

/// How often a path report goes out while bonded or copied uploads come.
const REPORT_EVERY: Duration = Duration::from_millis(100);

/// Path reports go out until this long after the last bonded or copied upload, or the last
/// `REPORT_EVERY` with a plain upload in it.
const REPORT_WHILE: Duration = Duration::from_secs(1);

/// This many bytes of plain data within `REPORT_EVERY` (1 Mbit/s) are an upload to report.
const UPLOAD_BYTES: u64 = 12_500;

/// Reports about plain uploads go out with the client's keep-alives, but at least this far apart.
const REPORT_GAP: Duration = Duration::from_millis(50);

/// While bonded uploads come, the reports don't wait for keep-alives. So the rise is that of the
/// samples of this long: mostly two of them.
const DELAY_LOOKBACK: Duration = Duration::from_millis(200);

/// The base of an upload path's delay: its lowest sample over this long.
const DELAY_BASE: Duration = Duration::from_secs(10);

/// The most samples kept per path. At one each 100 ms, `DELAY_BASE` holds 100.
const DELAY_SAMPLES: usize = 256;

/// A client stamp this much (1 s) below the highest one on a path means the client's clock
/// started again: the samples of before go. Less is a keep-alive that came out of order.
const STAMP_BACK_US: u64 = 1_000_000;

/// The length of a sealed `Hello`: the only control message opened before the client's
/// `Hello`.
const HELLO_LEN: usize = HEADER_LEN + 2 + TAG_LEN;

/// How many delivered copies are remembered, so the second copy of each can be counted.
const SEEN_COPIES: usize = 64;

/// The most empty buffers kept for packets that go into the reorder buffer: 1,024 of
/// `MAX_DATAGRAM` bytes, about 1.5 MB. The buffer can hold more (`MAX_HELD`). The others are
/// allocated when they are needed and freed after, so an idle server doesn't keep them.
const SPARES: usize = 1024;

/// The most messages from the upload loop that wait for the download loop (`Feedback`). More
/// are dropped: a report or a count is missed, nothing else.
const FEEDBACK: usize = 256;

/// The most empty buffers the download side keeps for packets that go into the scheduler: as
/// many as its queues hold, about 1.9 MB.
const SCHEDULER_SPARES: usize = INTERACTIVE_QUEUE + BULK_QUEUE;

/// A packet device: the Linux TUN in the daemon, or `testing::FakeDevice`.
///
/// Implementations may write `async fn` for the methods. The futures must be `Send`.
pub trait PacketDevice: Send + Sync {
    /// Reads one packet into `buf` and returns its length.
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// Writes one packet.
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;

    /// The most packets one `recv_batch` call can give. The reader passes this many buffers,
    /// at most `MAX_READ_BATCH`.
    fn batch_size(&self) -> usize {
        1
    }

    /// Reads one or more packets: packet `i` into `bufs[i]`, its length into `lens[i]`.
    /// Returns how many, which may be 0 when a read held nothing usable. An error stops the
    /// server. The default reads one packet with `recv`.
    fn recv_batch(
        &self,
        bufs: &mut [Vec<u8>],
        lens: &mut [usize],
    ) -> impl Future<Output = io::Result<usize>> + Send {
        async move {
            let (Some(buf), Some(len)) = (bufs.first_mut(), lens.first_mut()) else {
                return Ok(0);
            };
            *len = self.recv(buf).await?;
            Ok(1)
        }
    }
}

/// What the server needs to know.
#[derive(Debug)]
pub struct ServerConfig {
    /// Where the daemon binds the UDP socket. `run` uses the socket it is given.
    pub listen: SocketAddr,
    /// The server's own key pair.
    pub keypair: StaticKeypair,
    /// The one client key that is accepted.
    pub client: PublicKey,
    /// The client's inner addresses. Data from any other source address is dropped.
    pub client_inner: Ipv4Net,
    /// Measures round-trip times for the client (`measure`). `None`: every measurement
    /// answers "no answer".
    pub pinger: Option<SharedPinger>,
}

/// The default inner network of the client: 198.18.0.0/30.
pub const DEFAULT_CLIENT_INNER: Ipv4Net = Ipv4Net {
    addr: Ipv4Addr::new(198, 18, 0, 0),
    prefix: 30,
};

/// An IPv4 network: an address and a prefix length (0 to 32). The host bits are zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Net {
    /// The network of `addr` with `prefix` bits. The host bits of `addr` are cleared.
    /// `None` for a prefix over 32.
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Option<Ipv4Net> {
        let mask = Ipv4Net::mask_of(prefix)?;
        Some(Ipv4Net {
            addr: Ipv4Addr::from(u32::from(addr) & mask),
            prefix,
        })
    }

    fn mask_of(prefix: u8) -> Option<u32> {
        match prefix {
            0 => Some(0),
            1..=32 => Some(u32::MAX << (32 - u32::from(prefix))),
            _ => None,
        }
    }

    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// True when `ip` is in this network.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        // The fields are only set by `new` and the default, so the prefix is at most 32.
        let mask = Ipv4Net::mask_of(self.prefix).unwrap_or(u32::MAX);
        u32::from(ip) & mask == u32::from(self.addr)
    }
}

/// The time source. Tests move it forward.
pub(crate) type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Runs the server until the socket or the device fails. Both loops run on the current runtime,
/// as tasks; the daemon uses `run_threads` instead, one thread per direction.
pub async fn run<D: PacketDevice + 'static>(
    cfg: ServerConfig,
    socket: UdpSocket,
    dev: Arc<D>,
) -> io::Result<()> {
    run_with_clock(cfg, socket, dev, Arc::new(Instant::now)).await
}

/// Runs the server on two threads until the socket or the device fails: the upload loop on the
/// calling thread, the download loop on a new one. Each has a current-thread runtime of its
/// own. `download` is the download thread's runtime: open the device in it
/// (`download.enter()`), so the device's reads wake that thread. The upload thread writes to
/// the device too.
///
/// The socket is one handle in the upload thread's runtime, which waits for its datagrams. The
/// download thread sends on the same handle; only when the socket is full does it wait for the
/// upload thread's runtime to see it has room again. (A second handle in the download runtime,
/// from `try_clone`, would wake the download thread for every datagram that arrives.)
///
/// When one loop stops, the other stops too, and the first error is returned.
pub fn run_threads<D: PacketDevice + 'static>(
    cfg: ServerConfig,
    socket: std::net::UdpSocket,
    dev: Arc<D>,
    download: tokio::runtime::Runtime,
) -> io::Result<()> {
    run_threads_with_clock(cfg, socket, dev, download, Arc::new(Instant::now))
}

/// `run_threads` with a clock of the caller's.
pub(crate) fn run_threads_with_clock<D: PacketDevice + 'static>(
    cfg: ServerConfig,
    socket: std::net::UdpSocket,
    dev: Arc<D>,
    download: tokio::runtime::Runtime,
    clock: Clock,
) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    let upload = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let socket = {
        let _upload_runtime = upload.enter();
        UdpIo::new(UdpSocket::from_std(socket)?)
    };
    let download_socket = BatchSocket::send_only(socket.shared());
    let (publish, published) = watch::channel(SendSide::default());
    let (stopped, download_stopped) = oneshot::channel::<io::Error>();
    let download_dev = dev.clone();
    let mut server = Server::new(cfg, clock.clone());
    let link = server.link();
    let thread = std::thread::Builder::new()
        .name("download".to_string())
        .spawn(move || {
            let result = download.block_on(download_loop(
                download_socket,
                download_dev,
                clock,
                published,
                link,
            ));
            // Ok only when the upload loop has stopped first; it has its own error then.
            if let Err(e) = result {
                let _ = stopped.send(e);
            }
        })?;
    let result = upload.block_on(async move {
        let download_stopped = async move {
            download_stopped
                .await
                .unwrap_or_else(|_| io::Error::other("the download thread stopped"))
        };
        upload_loop(
            server,
            BatchSocket::new(socket),
            dev,
            publish,
            download_stopped,
        )
        .await
    });
    // The upload loop has dropped its side of the published state, so the download loop ends.
    // The upload runtime goes first: a download send that waits for room on the socket then
    // ends with an error instead of waiting for a runtime that no longer runs.
    drop(upload);
    if thread.join().is_err() {
        warn!("the download thread panicked");
    }
    result
}

/// Aborts the task when dropped, so the device reader and writer stop with the server.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn run_with_clock<D: PacketDevice + 'static>(
    cfg: ServerConfig,
    socket: UdpSocket,
    dev: Arc<D>,
    clock: Clock,
) -> io::Result<()> {
    // One runtime: both loops use the same socket.
    let upload = UdpIo::new(socket);
    let download = upload.shared();
    run_on(
        cfg,
        BatchSocket::new(upload),
        BatchSocket::send_only(download),
        dev,
        clock,
    )
    .await
}

/// Both loops on the current runtime: the download loop as a task of its own, the upload loop
/// in this future.
pub(crate) async fn run_on<I: DatagramIo, J: DatagramIo + 'static, D: PacketDevice + 'static>(
    cfg: ServerConfig,
    upload: BatchSocket<I>,
    download: BatchSocket<J>,
    dev: Arc<D>,
    clock: Clock,
) -> io::Result<()> {
    let (publish, published) = watch::channel(SendSide::default());
    let mut server = Server::new(cfg, clock.clone());
    let link = server.link();
    let mut download = AbortOnDrop(tokio::spawn(download_loop(
        download,
        dev.clone(),
        clock,
        published,
        link,
    )));
    let download_stopped = async move {
        match (&mut download.0).await {
            Ok(Err(e)) => e,
            Ok(Ok(())) => io::Error::other("the download loop stopped"),
            Err(e) => io::Error::other(e),
        }
    };
    upload_loop(server, upload, dev, publish, download_stopped).await
}

/// The upload loop. Each wake handles a batch of up to `BATCH` datagrams from the socket. Each
/// goes through `Server` on its own, in order, exactly as one at a time; only the replies wait
/// in the queue until the batch is done, then go out in one flush. Packets for the device go to
/// the writer task, so the loop never waits for one device write (`writer_catch_up` says when it
/// waits for the writer). Returns when the socket or the device writer fails, or with the error
/// that stopped the download loop.
async fn upload_loop<I: DatagramIo, D: PacketDevice + 'static>(
    mut server: Server,
    mut socket: BatchSocket<I>,
    dev: Arc<D>,
    publish: watch::Sender<SendSide>,
    download_stopped: impl Future<Output = io::Error>,
) -> io::Result<()> {
    // The device is written in a task of its own, so the loop below only waits on cancel-safe
    // futures (socket receive, timer, the download loop's end).
    let mut writer = DeviceWriter::spawn(dev);
    let mut catch_up = CatchUp::default();
    let mut datagrams = Vec::with_capacity(BATCH);
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut download_stopped = std::pin::pin!(download_stopped);
    // The timer for held uploads and path reports (`Server::next_wake`), and the time it is set
    // for. Unset, it never wakes the loop: a 0.7 client never sets it.
    let mut wake = std::pin::pin!(tokio::time::sleep(TICK));
    let mut wake_at: Option<Instant> = None;
    // The measurements for the client run as tasks of their own; their results come back here.
    // The set aborts them when the loop ends.
    let mut measuring = JoinSet::new();
    let (measured, mut results) = mpsc::channel::<Done>(IN_FLIGHT);
    loop {
        // True after a full batch: more may be waiting.
        let mut full = false;
        tokio::select! {
            received = socket.recv_batch(&mut datagrams) => match received {
                Ok(()) => {
                    full = datagrams.len() >= BATCH;
                    let mut failed = None;
                    for (from, range) in datagrams.drain(..) {
                        let action = server.on_datagram(socket.received(range), from);
                        if let Err(e) = to_device(&mut server, &mut writer, &action) {
                            failed = Some(e);
                        }
                        if let Action::Send(to) = action {
                            socket.queue(to, &server.out);
                        }
                    }
                    if server.measure.has_jobs() {
                        start_measuring(&mut server, &mut measuring, &measured);
                    }
                    // Before anything of this batch goes out: once a reply or a written packet
                    // is seen, the download loop can see the change too.
                    server.publish(&publish);
                    socket.flush().await;
                    if let Some(e) = failed {
                        return Err(e);
                    }
                }
                Err(e) if is_transient(&e) => {
                    debug!(error = %e, "UDP receive error, ignored");
                }
                Err(e) => return Err(e),
            },
            _ = tick.tick() => {
                let now = (server.clock)();
                server.drop_expired(now);
                // Packets an expired session held go out now.
                to_device(&mut server, &mut writer, &Action::Nothing)?;
                server.publish(&publish);
            }
            () = &mut wake, if wake_at.is_some() => {
                let now = (server.clock)();
                let report = server.on_timer(now);
                let failed = to_device(&mut server, &mut writer, &Action::Nothing).err();
                if let Some(to) = report {
                    socket.queue(to, &server.out);
                }
                server.publish(&publish);
                socket.flush().await;
                if let Some(e) = failed {
                    return Err(e);
                }
                // Set it again below, even for the same time.
                wake_at = None;
            }
            // A task that ended is taken out of the set at once, so a panic is logged then.
            Some(ended) = measuring.join_next(), if !measuring.is_empty() => {
                measure::ended_in_panic(ended);
            }
            Some(done) = results.recv() => {
                let to = server.on_measured(done);
                // `on_measured` may have dropped an expired session: what it held goes out.
                let failed = to_device(&mut server, &mut writer, &Action::Nothing).err();
                if let Some(to) = to {
                    socket.queue(to, &server.out);
                }
                server.publish(&publish);
                socket.flush().await;
                if let Some(e) = failed {
                    return Err(e);
                }
            }
            e = &mut download_stopped => return Err(e),
        }
        let next = server.next_wake();
        if next != wake_at {
            if let Some(at) = next {
                let now = (server.clock)();
                let deadline = tokio::time::Instant::now() + at.saturating_duration_since(now);
                wake.as_mut().reset(deadline);
            }
            wake_at = next;
        }
        // Let the device writer run before the next batch: after a full batch, and while it has
        // `BATCH` or more packets queued. It shares this thread, and a busy socket would
        // otherwise keep it waiting: packets for the device would be dropped.
        if full || writer.queued() >= BATCH {
            catch_up.run(&writer).await;
        }
    }
}

/// Starts the measurements the server admitted, each as a task of its own in `tasks`, which
/// sends its result to `done`. Finished tasks are taken out of the set first (`reap` logs a
/// panicked one), so it holds at most `IN_FLIGHT`: a job is admitted only while fewer are in
/// flight.
fn start_measuring(server: &mut Server, tasks: &mut JoinSet<()>, done: &mpsc::Sender<Done>) {
    measure::reap(tasks);
    for job in server.measure.take_jobs() {
        tasks.spawn(job.run(done.clone()));
    }
}

/// The download loop. It takes every packet the device reader has (in its queues, see
/// `Download`), then sends in rounds: each round is up to `BATCH` datagrams, sealed on their own,
/// in order, and sent in one flush. Packets that came during a round are taken before the next
/// one, so a small packet goes out in the next round, ahead of the bulk packets still waiting.
/// Returns `Ok` when the upload loop has stopped, and an error when the device or its reader
/// fails.
///
/// The published state is read before each round, and again right before its flush. When the
/// upload loop has changed the send half or the return path in the meantime, the round is
/// sealed again with the new one (its packets are still held). Otherwise packets sealed under
/// the old session could reach the client after a reply under the new one, and the client,
/// which drops the old session then, would lose them. A change after that check can still
/// overtake a round, but only during the flush itself.
async fn download_loop<I: DatagramIo, D: PacketDevice + 'static>(
    mut socket: BatchSocket<I>,
    dev: Arc<D>,
    clock: Clock,
    mut published: watch::Receiver<SendSide>,
    link: DownloadLink,
) -> io::Result<()> {
    // The device is read in a task of its own, so the loop below only waits on cancel-safe
    // futures (channel receives, the published state, the timer).
    let mut reader = DeviceReader::spawn(dev);
    let mut down = Download::new(clock.clone(), link.flows);
    down.set_side(published.borrow_and_update().clone());
    let mut feedback = link.feedback;
    let mut incoming = Vec::with_capacity(DEVICE_BUFFERS);
    // The timer for paced packets (`Download::next_wake`), and the time it is set for. Unset,
    // it never wakes the loop: without bonding it is never set.
    let mut wake = std::pin::pin!(tokio::time::sleep(TICK));
    let mut wake_at: Option<Instant> = None;
    // True after a round that had nothing to send: wait for news before the next one.
    let mut idle = true;
    loop {
        if idle || !down.ready() {
            tokio::select! {
                // Packets first: the published state is read with each round anyway, and the
                // wait for a change is only set up when no packets are there.
                biased;
                n = reader.packets.recv_many(&mut incoming, DEVICE_BUFFERS) => {
                    if n == 0 {
                        return Err(io::Error::other("the device reader stopped"));
                    }
                }
                // A change while no packets come: take it now, so a send key that the upload
                // loop has dropped is not kept here.
                changed = published.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    down.set_side(published.borrow_and_update().clone());
                }
                note = next_feedback(&mut feedback) => down.on_feedback(note),
                () = &mut wake, if wake_at.is_some() => wake_at = None,
            }
        }
        // What came meanwhile, without waiting.
        while incoming.len() < DEVICE_BUFFERS
            && let Ok(packet) = reader.packets.try_recv()
        {
            incoming.push(packet);
        }
        match published.has_changed() {
            Ok(true) => down.set_side(published.borrow_and_update().clone()),
            Ok(false) => {}
            Err(_) => return Ok(()),
        }
        if let Some(rx) = feedback.as_mut() {
            take_feedback(rx, &mut down);
        }
        let failed = down.take(&mut incoming, |buf| reader.give_back(buf));
        let picked = down.pick();
        down.trim_held(picked, |buf| reader.give_back(buf));
        idle = down.chunk.is_empty();
        if !idle {
            down.seal_chunk(|to, datagram| socket.queue(to, datagram));
            match published.has_changed() {
                Ok(true) => {
                    let side = published.borrow_and_update().clone();
                    let again = down.side.seals_differently(&side);
                    down.set_side(side);
                    if again {
                        debug!("the send side changed during a round; sealing it again");
                        socket.discard_queued();
                        down.seal_chunk(|to, datagram| socket.queue(to, datagram));
                    }
                }
                Ok(false) => {}
                Err(_) => return Ok(()),
            }
            down.finish_chunk(|buf| reader.give_back(buf));
            socket.flush().await;
        }
        if let Some(e) = failed {
            return Err(e);
        }
        let next = down.next_wake();
        if next != wake_at {
            if let Some(at) = next {
                let now = clock();
                let deadline = tokio::time::Instant::now() + at.saturating_duration_since(now);
                wake.as_mut().reset(deadline);
            }
            wake_at = next;
        }
    }
}

/// Handles the messages from the upload loop that wait, at most `FEEDBACK` in one round: the
/// upload loop can send them as fast as they are handled, and the packets must not wait for that.
/// Returns how many.
fn take_feedback(rx: &mut mpsc::Receiver<Feedback>, down: &mut Download) -> usize {
    let mut taken = 0;
    while taken < FEEDBACK
        && let Ok(note) = rx.try_recv()
    {
        down.on_feedback(note);
        taken += 1;
    }
    taken
}

/// The next message from the upload loop. Never ends once the upload loop has dropped its side
/// (then the loop ends by the published state), nor without a channel.
async fn next_feedback(feedback: &mut Option<mpsc::Receiver<Feedback>>) -> Feedback {
    if let Some(rx) = feedback.as_mut()
        && let Some(note) = rx.recv().await
    {
        return note;
    }
    *feedback = None;
    std::future::pending().await
}

// The bound behind `writer_catch_up`: a queue under `BATCH`, the writer's own batch, and one
// more batch from the socket always fit. So does a full release (`DeviceWriter::push_released`),
// which leaves `BATCH` buffers and room for `WRITE_BUFFERS` in the queue.
const _: () = assert!(WRITE_BUFFERS >= 3 * BATCH);
const _: () = assert!(WRITE_QUEUE > MAX_HELD + 2 * BATCH + WRITE_BUFFERS);

/// Yields until the writer has fewer than `BATCH` packets queued, as long as it can run. The
/// writer holds at most `BATCH` packets besides its queue, and one batch adds at most `BATCH`
/// (and what the reorder buffer releases, in its own buffers), so the next batch always finds a
/// free buffer.
///
/// The runtime has one thread. Two yields in a row run every task that was ready: the first
/// may wake this task before others that yielded with it, and the second lets those run. So
/// a writer that did not run during two yields is waiting for the device. Then the loop goes
/// on, and a packet is dropped only when every buffer is in use: a device that takes nothing
/// never holds up the socket. A slow one that takes some does, until its queue is short again:
/// for one long release of the reorder buffer (`MAX_HELD`) at most.
///
/// Returns the writer's run count when it stopped because the writer waits for the device,
/// and `None` when the queue is short again.
async fn writer_catch_up(writer: &DeviceWriter) -> Option<u64> {
    loop {
        let runs = writer.runs();
        tokio::task::yield_now().await;
        if writer.queued() < BATCH {
            return None;
        }
        tokio::task::yield_now().await;
        if writer.queued() < BATCH {
            return None;
        }
        if writer.runs() == runs {
            return Some(runs);
        }
    }
}

/// `writer_catch_up`, but not again while the writer is still stuck: once it waited for the
/// device, the loop only yields for it again after it has run (its run count moved). A device
/// that is stuck for long would otherwise cost two yields per batch, for nothing.
///
/// Leaving the skip needs the writer to run while the loop skips, and the loop doesn't yield
/// for it then. When the socket has nothing, the loop waits and the writer runs. A socket that
/// is always ready relies on tokio's coop budget: after a task has used its budget (128 ready
/// operations), tokio's socket and timer futures return `Pending` once, so the other tasks on
/// this thread run, the writer too.
#[derive(Debug, Default)]
struct CatchUp {
    /// The writer's run count when it was last found waiting for the device.
    stuck_at: Option<u64>,
}

impl CatchUp {
    async fn run(&mut self, writer: &DeviceWriter) {
        if self.stuck_at.is_some_and(|runs| runs == writer.runs()) {
            return;
        }
        self.stuck_at = writer_catch_up(writer).await;
    }
}

/// Errors that come from one peer or one moment, not from a broken socket. Windows reports an
/// ICMP "port unreachable" for an earlier send as a reset on the next receive.
fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

/// A packet read from the device, in a buffer of the reader's set.
pub(crate) struct DevicePacket {
    /// `MAX_DATAGRAM` bytes; the packet is the first `len`.
    pub(crate) buf: Vec<u8>,
    len: usize,
}

impl DevicePacket {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

/// The task that reads the device, and its fixed set of `DEVICE_BUFFERS` buffers. Each packet
/// comes in one of them; the loop gives it back when the packet is sealed. Nothing is
/// allocated per packet.
pub(crate) struct DeviceReader {
    /// The packets, in order. After an error nothing more comes.
    pub(crate) packets: mpsc::Receiver<io::Result<DevicePacket>>,
    free: mpsc::Sender<Vec<u8>>,
    _task: AbortOnDrop<()>,
}

impl DeviceReader {
    pub(crate) fn spawn<D: PacketDevice + 'static>(dev: Arc<D>) -> DeviceReader {
        // Both channels hold every buffer at once, so sends to them never wait.
        let (tx, packets) = mpsc::channel(DEVICE_BUFFERS);
        let (free, free_rx) = mpsc::channel(DEVICE_BUFFERS);
        for _ in 0..DEVICE_BUFFERS {
            // The channel has room for all of them.
            let _ = free.try_send(vec![0u8; MAX_DATAGRAM]);
        }
        DeviceReader {
            packets,
            free,
            _task: AbortOnDrop(tokio::spawn(read_device(dev, tx, free_rx))),
        }
    }

    /// Gives a buffer back to the reader.
    pub(crate) fn give_back(&self, buf: Vec<u8>) {
        // Only fails when the reader has stopped; then the loop stops too.
        let _ = self.free.try_send(buf);
    }
}

async fn read_device<D: PacketDevice>(
    dev: Arc<D>,
    tx: mpsc::Sender<io::Result<DevicePacket>>,
    mut free: mpsc::Receiver<Vec<u8>>,
) {
    let want = dev.batch_size().clamp(1, MAX_READ_BATCH);
    let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(want);
    let mut lens = [0usize; MAX_READ_BATCH];
    loop {
        // One read may fill `want` buffers: wait until the reader has them.
        while bufs.len() < want {
            match free.recv().await {
                Some(buf) => bufs.push(buf),
                None => return,
            }
        }
        match dev.recv_batch(&mut bufs, &mut lens[..want]).await {
            Ok(n) => {
                let n = n.min(want);
                for (buf, &len) in bufs.drain(..n).zip(&lens[..n]) {
                    let packet = DevicePacket {
                        len: len.min(buf.len()),
                        buf,
                    };
                    if tx.send(Ok(packet)).await.is_err() {
                        return;
                    }
                }
            }
            Err(e) => {
                let _ = tx.send(Err(e)).await;
                return;
            }
        }
    }
}

/// The task that writes packets to the device, in order, and its fixed set of
/// `WRITE_BUFFERS` buffers. A long release of the reorder buffer adds more for a moment.
struct DeviceWriter {
    queue: mpsc::Sender<Vec<u8>>,
    free: mpsc::Receiver<Vec<u8>>,
    /// How many times the runtime has run the writer task. It does not change while the
    /// writer waits for the device (or for packets).
    runs: Arc<AtomicU64>,
    _task: AbortOnDrop<()>,
}

impl DeviceWriter {
    fn spawn<D: PacketDevice + 'static>(dev: Arc<D>) -> DeviceWriter {
        // Both channels hold every buffer of the set at once, so sends to them never wait.
        let (queue, queue_rx) = mpsc::channel(WRITE_QUEUE);
        let (free_tx, free) = mpsc::channel(WRITE_BUFFERS);
        for _ in 0..WRITE_BUFFERS {
            let _ = free_tx.try_send(Vec::with_capacity(MAX_DATAGRAM));
        }
        let runs = Arc::new(AtomicU64::new(0));
        let counted = runs.clone();
        let task = async move {
            let mut write = std::pin::pin!(write_device(dev, queue_rx, free_tx));
            std::future::poll_fn(|cx| {
                counted.fetch_add(1, Ordering::Relaxed);
                write.as_mut().poll(cx)
            })
            .await;
        };
        DeviceWriter {
            queue,
            free,
            runs,
            _task: AbortOnDrop(tokio::spawn(task)),
        }
    }

    /// Hands the packet in `packet` to the writer, without waiting; `packet` gets a free
    /// buffer in its place. When every buffer waits for the device, the packet is dropped.
    /// An error only when the writer has stopped.
    fn push(&mut self, packet: &mut Vec<u8>) -> io::Result<()> {
        let Ok(mut spare) = self.free.try_recv() else {
            if self.queue.is_closed() {
                return Err(io::Error::other("the device writer stopped"));
            }
            debug!("dropped a packet for the device: its queue is full");
            return Ok(());
        };
        spare.clear();
        std::mem::swap(packet, &mut spare);
        self.queue
            .try_send(spare)
            .map_err(|_| io::Error::other("the device writer stopped"))
    }

    /// `push` for a packet that the reorder buffer released: up to `MAX_HELD` of them come at
    /// once, far more than the set has buffers. When few are left, the packet goes in its own
    /// buffer, which is freed after the write, and `packet` is left empty. So the last `BATCH`
    /// buffers stay for the other packets of the batch, and the queue keeps room for the set.
    fn push_released(&mut self, packet: &mut Vec<u8>) -> io::Result<()> {
        if self.free.len() > BATCH || self.queue.is_closed() {
            return self.push(packet);
        }
        if self.queue.capacity() <= WRITE_BUFFERS {
            debug!("dropped a released packet for the device: its queue is full");
            return Ok(());
        }
        self.queue
            .try_send(std::mem::take(packet))
            .map_err(|_| io::Error::other("the device writer stopped"))
    }

    /// The packets in the queue that the writer has not taken yet.
    fn queued(&self) -> usize {
        self.queue.max_capacity() - self.queue.capacity()
    }

    /// How many times the writer task has run so far.
    fn runs(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }
}

async fn write_device<D: PacketDevice>(
    dev: Arc<D>,
    mut queue: mpsc::Receiver<Vec<u8>>,
    free: mpsc::Sender<Vec<u8>>,
) {
    let mut batch = Vec::with_capacity(BATCH);
    while queue.recv_many(&mut batch, BATCH).await > 0 {
        for packet in batch.drain(..) {
            if let Err(e) = dev.send(&packet).await {
                debug!(error = %e, "could not write a packet to the device");
            }
            // The channel has room for every buffer of the set. When it is full, this one came
            // on top of the set (`push_released`) and is freed.
            let _ = free.try_send(packet);
        }
    }
}

/// What the loop does after a datagram. Besides that, it always writes `Server::released` to
/// the device first.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    Nothing,
    /// Send `Server::out` to this address.
    Send(SocketAddr),
    /// Write `Server::plain` to the device.
    Device,
}

/// Hands the device packets of one step to the writer, in order: those the reorder buffer
/// released, then `Server::plain` when the action says so. Every packet is handed over even
/// after an error; the error is returned at the end.
fn to_device(server: &mut Server, writer: &mut DeviceWriter, action: &Action) -> io::Result<()> {
    let mut result = Ok(());
    if !server.released.is_empty() {
        // Taken out and put back, so the list keeps its room.
        let mut released = std::mem::take(&mut server.released);
        for mut packet in released.drain(..) {
            if let Err(e) = writer.push_released(&mut packet) {
                result = Err(e);
            }
            // `packet` is an empty buffer of the writer's set now (or the dropped packet):
            // the next packet that is held goes into it. No buffer: it went to the writer.
            if packet.capacity() > 0 && server.spares.len() < SPARES {
                packet.clear();
                server.spares.push(packet);
            }
        }
        server.released = released;
    }
    if *action == Action::Device
        && let Err(e) = writer.push(&mut server.plain)
    {
        result = Err(e);
    }
    result
}

/// A token bucket: `HANDSHAKES_PER_SECOND` tokens at most, one more every
/// 1 / `HANDSHAKES_PER_SECOND` second. It starts full.
#[derive(Debug)]
pub(crate) struct RateLimit {
    tokens: u32,
    /// When the last token was added (or the bucket became full).
    refilled: Instant,
}

/// The time for one new token.
const TOKEN_EVERY: Duration = Duration::from_millis(1000 / HANDSHAKES_PER_SECOND as u64);

impl RateLimit {
    pub(crate) fn new(now: Instant) -> RateLimit {
        RateLimit {
            tokens: HANDSHAKES_PER_SECOND,
            refilled: now,
        }
    }

    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        // A clock that goes back adds nothing (the duration saturates to 0).
        let elapsed = now.saturating_duration_since(self.refilled);
        let new = elapsed.as_nanos() / TOKEN_EVERY.as_nanos();
        if new > 0 {
            let room = HANDSHAKES_PER_SECOND - self.tokens;
            match u32::try_from(new) {
                Ok(n) if n < room => {
                    self.tokens += n;
                    self.refilled += TOKEN_EVERY * n;
                }
                _ => {
                    self.tokens = HANDSHAKES_PER_SECOND;
                    self.refilled = now;
                }
            }
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// How many recent handshake inits are remembered.
pub(crate) const SEEN_INITS: usize = 64;

/// The BLAKE2s-256 hashes of the most recent handshake inits that passed mac1 and used the
/// budget, least recently seen first. A copy of one of them is dropped before the budget, so a
/// replayed init (which the timestamp check would only refuse after the DH) cannot use up the
/// handshakes of the real client. Its size is fixed.
pub(crate) struct SeenInits {
    hashes: VecDeque<[u8; 32]>,
}

impl SeenInits {
    pub(crate) fn new() -> SeenInits {
        SeenInits {
            hashes: VecDeque::with_capacity(SEEN_INITS),
        }
    }

    pub(crate) fn hash(init: &[u8]) -> [u8; 32] {
        use blake2::Digest;
        blake2::Blake2s256::digest(init).into()
    }

    /// True when `hash` was seen before. A hit moves it to the most recent place, so an init
    /// that is replayed without pause is never pushed out.
    pub(crate) fn seen(&mut self, hash: &[u8; 32]) -> bool {
        let Some(i) = self.hashes.iter().position(|h| h == hash) else {
            return false;
        };
        if let Some(h) = self.hashes.remove(i) {
            self.hashes.push_back(h);
        }
        true
    }

    /// Remembers `hash`, pushing out the least recently seen one when full.
    pub(crate) fn insert(&mut self, hash: [u8; 32]) {
        if self.hashes.len() >= SEEN_INITS {
            self.hashes.pop_front();
        }
        self.hashes.push_back(hash);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.hashes.len()
    }
}

/// All server state. Its size is bounded: one client, 256 path slots, one reorder buffer, one
/// flow table.
struct Server {
    keypair: StaticKeypair,
    client: PublicKey,
    client_inner: Ipv4Net,
    /// The mac1 key of this server, checked on every init before anything else.
    mac1: Mac1Key,
    seen: SeenInits,
    /// One responder for the server's lifetime: it remembers the newest handshake timestamp.
    responder: Responder,
    sessions: Option<Rotating>,
    /// Path id to the source of the last authenticated packet on it. The one table keyed by
    /// something the peer chooses: a fixed array, one slot per path id, so it can't grow.
    /// Nothing is keyed by source address.
    paths: [Option<SocketAddr>; 256],
    /// The path named by the last authenticated `PathActive`.
    active: Option<u8>,
    /// The path of the last authenticated packet.
    last: Option<u8>,
    limit: RateLimit,
    /// When an init from the client was last logged as refused for an old timestamp.
    old_init_warned: Option<Instant>,
    clock: Clock,
    /// The datagram to send.
    out: Vec<u8>,
    /// The opened payload.
    plain: Vec<u8>,
    /// The features of the client's last `Hello`, those this server knows too. `None` until
    /// the client sends one (a 0.7 PC): then no flags and no control messages either way.
    features: Option<Features>,
    /// The sessions a `Hello` came in, the latest last: flags and control messages are sent
    /// only in these. Two are enough: only the current and the previous session can seal.
    hello_sessions: [Option<u32>; 2],
    /// The client's plan for downloads, as it sent it: its order is the client's ranking.
    plan: Vec<PlanEntry>,
    /// The reorder buffer and the path counts of the client's uploads.
    uploads: Uploads,
    /// How the replies of the client's flows are treated, learned from its uploads.
    flows: Arc<SharedFlows>,
    /// Where the download loop hears of reports and of datagrams sent here (`link`).
    feedback: Option<mpsc::Sender<Feedback>>,
    /// Packets for the device that the reorder buffer released, in order. The loop writes them
    /// before `plain`.
    released: Vec<Vec<u8>>,
    /// Empty buffers to take `plain`'s place when it goes into the reorder buffer.
    spares: Vec<Vec<u8>>,
    /// A control message being encoded.
    control: Vec<u8>,
    /// Which measure requests may start (`measure`).
    measure: Measure,
    /// Counts the new client states, so a measurement from before one is not answered.
    client_state: u64,
    /// Where the stamps of keep-alive answers count from (`keepalive::stamped`). `Instant` is
    /// CLOCK_MONOTONIC on Linux, which NTP may slew. A drift between this clock and the PC's
    /// reads as a delay rise: over the 10 s the PC's rise looks back, at most 5 ms at the
    /// kernel's 500 ppm slew limit, and usually far less. A cut needs 2 rising reports, and the
    /// limit's no-effect guard releases a limit that a steady drift keeps cutting.
    epoch: Instant,
}

impl Server {
    fn new(cfg: ServerConfig, clock: Clock) -> Server {
        let epoch = clock();
        Server {
            mac1: Mac1Key::new(&cfg.keypair.public),
            keypair: cfg.keypair,
            client: cfg.client,
            client_inner: cfg.client_inner,
            seen: SeenInits::new(),
            responder: Responder::new(),
            sessions: None,
            paths: [None; 256],
            active: None,
            last: None,
            limit: RateLimit::new(clock()),
            old_init_warned: None,
            clock,
            out: Vec::with_capacity(MAX_DATAGRAM),
            plain: Vec::with_capacity(MAX_DATAGRAM),
            features: None,
            hello_sessions: [None; 2],
            plan: Vec::new(),
            uploads: Uploads::new(),
            flows: Arc::default(),
            feedback: None,
            released: Vec::new(),
            spares: Vec::new(),
            control: Vec::new(),
            measure: Measure::new(cfg.pinger.unwrap_or_else(SharedPinger::none)),
            client_state: 0,
            epoch,
        }
    }

    /// Drops an expired previous session (its keys are wiped), and all sessions once the
    /// current one has expired. Then the packets held for reordering go out at once.
    fn drop_expired(&mut self, now: Instant) {
        if self
            .sessions
            .as_mut()
            .is_some_and(|r| r.drop_expired(now))
        {
            debug!("the session expired; the client must handshake again");
            self.sessions = None;
            self.uploads.stop(&mut self.released);
        }
    }

    fn on_datagram(&mut self, datagram: &[u8], from: SocketAddr) -> Action {
        let now = (self.clock)();
        let hello = self.features.is_some();
        // Flags only from a client that said Hello.
        let parsed = if hello {
            Header::parse_flagged(datagram)
        } else {
            Header::parse(datagram)
        };
        let header = match parsed {
            Ok((header, _)) => header,
            Err(e) => {
                debug!(%from, error = %e, "dropped a datagram");
                return Action::Nothing;
            }
        };
        match header.kind {
            Kind::HandshakeInit => self.on_handshake(datagram, from, now),
            Kind::HandshakeResp => {
                debug!(%from, "dropped a handshake response: the server never starts one");
                Action::Nothing
            }
            // Before Hello, as 0.7 dropped the unknown kind: unopened, unless it may be the
            // Hello itself.
            Kind::Control if !hello && datagram.len() != HELLO_LEN => {
                debug!(%from, "dropped a control message: the client sent no Hello yet");
                Action::Nothing
            }
            Kind::Data | Kind::Keepalive | Kind::PathActive | Kind::Control => {
                self.on_transport(datagram, header.session, from, now)
            }
        }
    }

    fn on_handshake(&mut self, datagram: &[u8], from: SocketAddr, now: Instant) -> Action {
        // Cheap checks first, so they do not use up the rate limit: the length, mac1 (only a
        // sender that knows the server's public key can make it), then exact repeats.
        if datagram.len() != HANDSHAKE_INIT_LEN {
            debug!(%from, "dropped a handshake: wrong length");
            return Action::Nothing;
        }
        if !self.mac1.verify(datagram) {
            debug!(%from, "dropped a handshake: wrong mac1");
            return Action::Nothing;
        }
        let hash = SeenInits::hash(datagram);
        if self.seen.seen(&hash) {
            debug!(%from, "dropped a handshake: a copy of a recent one");
            return Action::Nothing;
        }
        if !self.limit.allow(now) {
            debug!(%from, "dropped a handshake: rate limit reached");
            return Action::Nothing;
        }
        // This init now costs a DH: never again for the same bytes.
        self.seen.insert(hash);
        match self
            .responder
            .respond(&self.keypair, &self.client, datagram, now)
        {
            Ok((session, resp)) => {
                self.drop_expired(now);
                match self.sessions.as_mut() {
                    Some(sessions) => sessions.rotate(session),
                    None => {
                        // A new client state (first start, or a restart after the session
                        // expired). Paths from before are stale: forget them. The client may
                        // be another version now: it says Hello again if it is 0.8.
                        self.paths = [None; 256];
                        self.active = None;
                        self.last = None;
                        self.features = None;
                        self.hello_sessions = [None; 2];
                        self.plan.clear();
                        self.uploads.stop(&mut self.released);
                        self.flows.clear();
                        // Measurements still running are for the old state: never answered.
                        self.client_state = self.client_state.wrapping_add(1);
                        self.sessions = Some(Rotating::new(session));
                    }
                }
                debug!(%from, "handshake done");
                self.out.clear();
                self.out.extend_from_slice(&resp);
                Action::Send(from)
            }
            Err(HandshakeError::Replayed) => {
                // The init came from the paired PC (its key was checked first), but its
                // timestamp is not newer than the last accepted one. A PC whose clock jumped
                // forward once is refused like this until the server restarts, so say it at the
                // default level, once a minute at most. A replayed capture looks the same.
                debug!(%from, "dropped a handshake: its timestamp is old");
                let due = self
                    .old_init_warned
                    .is_none_or(|t| now.saturating_duration_since(t) >= OLD_INIT_WARN_EVERY);
                if due {
                    self.old_init_warned = Some(now);
                    warn!(%from, "an init from the paired PC was refused as old (clock?)");
                }
                Action::Nothing
            }
            Err(e) => {
                debug!(%from, error = %e, "dropped a handshake");
                Action::Nothing
            }
        }
    }

    fn on_transport(
        &mut self,
        datagram: &[u8],
        session: u32,
        from: SocketAddr,
        now: Instant,
    ) -> Action {
        self.drop_expired(now);
        let Some(sessions) = self.sessions.as_mut() else {
            debug!(%from, "dropped a datagram: no session");
            return Action::Nothing;
        };
        // `drop_expired` above has removed an expired previous session. A second check.
        if sessions
            .previous()
            .is_some_and(|p| p.id() == session && p.is_expired(now))
        {
            debug!(%from, "dropped a datagram: its session expired");
            return Action::Nothing;
        }
        let hello = self.features.is_some();
        let opened = match sessions.open_flagged(datagram, &mut self.plain, hello) {
            Ok(opened) => opened,
            Err(SessionError::Replayed) if hello => {
                // The second copy of a send-twice datagram comes here too.
                self.count_second_copy(datagram, from, now);
                debug!(%from, "dropped a datagram: a replay or the second copy");
                return Action::Nothing;
            }
            Err(e) => {
                debug!(%from, error = %e, "dropped a datagram");
                return Action::Nothing;
            }
        };
        let control = match opened.kind {
            Kind::Control => match Control::decode(&self.plain) {
                Ok(control) => Some(control),
                Err(e) => {
                    debug!(error = %e, "dropped a control message");
                    None
                }
            },
            _ => None,
        };
        let is_hello = matches!(control, Some(Control::Hello { .. }));
        if opened.kind == Kind::Control && !hello && !is_hello {
            debug!(%from, "dropped a control message: the client sent no Hello yet");
            return Action::Nothing;
        }

        // The packet authenticated: remember where this path is. A copy names one path but
        // may come on the other one, so it moves nothing; it counts on the path it came on.
        let copy = opened.flags.contains(Flags::COPY);
        let arrived = if copy {
            self.path_at(from)
        } else {
            self.paths[usize::from(opened.path)] = Some(from);
            self.last = Some(opened.path);
            Some(opened.path)
        };
        if let Some(Control::Hello { features }) = control {
            self.features = Some(features.intersection(Features::ALL_09));
            if !self.hello_in(opened.session) {
                self.hello_sessions = [self.hello_sessions[1], Some(opened.session)];
            }
        }
        if self.features.is_some() {
            self.uploads.enter(opened.session, &mut self.released);
            let flagged = opened.flags.contains(Flags::BONDED) || copy;
            let holds = self.holds_uploads();
            if opened.kind == Kind::Data && flagged {
                self.uploads.flagged(holds, now);
            } else if opened.kind == Kind::Data && holds {
                self.uploads.plain(datagram.len(), now);
            }
            if let Some(path) = arrived {
                self.uploads.count(path, datagram.len(), opened.counter, now);
            }
            if copy {
                self.uploads
                    .remember_copy(opened.counter, datagram, arrived);
            }
        }

        let action = match opened.kind {
            Kind::Data => self.on_data(&opened, arrived, now),
            Kind::Keepalive => {
                self.note(opened.counter, arrived, now);
                let us = now.saturating_duration_since(self.epoch).as_micros();
                let us = u64::try_from(us).unwrap_or(u64::MAX);
                if self.holds_uploads()
                    && !copy
                    && let Some((stamp, None)) = keepalive::read(&self.plain)
                {
                    // The client's stamp is in nanoseconds.
                    self.uploads.timed(opened.path, stamp / 1_000, us, now);
                    if self.hello_in(opened.session)
                        && self.return_path().is_some_and(|(path, _)| path == opened.path)
                    {
                        self.uploads.report_plain(now);
                    }
                }
                // With `PRIORITY` the answer carries our send time too: the PC times the
                // download direction alone with it. Only when the Hello came in this
                // keep-alive's session: after a new handshake the client may be 0.7, whose
                // keep-alives read only the 8 bytes they sent.
                let stamped = (self.hello_in(opened.session)
                    && self.features.is_some_and(|f| f.contains(Features::PRIORITY)))
                .then(|| keepalive::stamped(&self.plain, us))
                .flatten();
                let answer = stamped.as_ref().map_or(&self.plain[..], |s| &s[..]);
                if seal(
                    &mut self.sessions,
                    now,
                    Kind::Keepalive,
                    opened.path,
                    answer,
                    &mut self.out,
                ) {
                    self.sent_on(arrived);
                    Action::Send(from)
                } else {
                    Action::Nothing
                }
            }
            Kind::PathActive => {
                self.note(opened.counter, arrived, now);
                match self.plain[..] {
                    // A copy never moves the path to send on.
                    _ if copy => debug!("ignored a path change: it is a copy"),
                    [p] => self.active = Some(p),
                    _ => debug!("dropped a path change: the payload is not one byte"),
                }
                Action::Nothing
            }
            Kind::Control => {
                self.note(opened.counter, arrived, now);
                match control {
                    Some(control) => self.on_control(control, &opened, arrived, from, now),
                    None => Action::Nothing,
                }
            }
            // `open_flagged` never returns handshake kinds.
            Kind::HandshakeInit | Kind::HandshakeResp => Action::Nothing,
        };
        if self.features.is_some() {
            self.uploads.settle(&mut self.released);
        }
        action
    }

    /// A data packet that authenticated and came on path `arrived`: to the device if its
    /// addresses are allowed. A bonded one goes through the reorder buffer, out in `released`.
    fn on_data(&mut self, opened: &Opened, arrived: Option<u8>, now: Instant) -> Action {
        let allowed = match ipv4_addresses(&self.plain) {
            Some((src, _)) if !self.client_inner.contains(src) => {
                debug!("dropped a data packet: its source is not the client's address");
                false
            }
            Some((_, dst)) if is_never_tunnelled(dst) => {
                debug!("dropped a data packet: its destination is not a public address");
                false
            }
            Some(_) => true,
            None => {
                debug!("dropped a data packet: not a well-formed IPv4 packet");
                false
            }
        };
        if self.features.is_none() {
            return if allowed {
                Action::Device
            } else {
                Action::Nothing
            };
        }
        if !allowed {
            self.note(opened.counter, arrived, now);
            return Action::Nothing;
        }
        self.flows.learn(&self.plain, opened.flags, now);
        if opened.flags.contains(Flags::BONDED) {
            let spare = self
                .spares
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(MAX_DATAGRAM));
            let packet = std::mem::replace(&mut self.plain, spare);
            // Only a copy can come from an address that is no path: then the path it names.
            let path = arrived.unwrap_or(opened.path);
            self.uploads.reorder.push(
                opened.counter,
                path,
                opened.flags,
                packet,
                now,
                &mut self.released,
            );
            Action::Nothing
        } else {
            self.note(opened.counter, arrived, now);
            Action::Device
        }
    }

    /// A control message from a client that said Hello (or this one is the Hello), in `opened`,
    /// from `from`: the address of path `arrived`.
    fn on_control(
        &mut self,
        control: Control,
        opened: &Opened,
        arrived: Option<u8>,
        from: SocketAddr,
        now: Instant,
    ) -> Action {
        match control {
            Control::Hello { .. } => {
                self.control.clear();
                Control::Hello {
                    features: Features::ALL_09,
                }
                .encode(&mut self.control);
                if seal(
                    &mut self.sessions,
                    now,
                    Kind::Control,
                    opened.path,
                    &self.control,
                    &mut self.out,
                ) {
                    self.sent_on(arrived);
                    Action::Send(from)
                } else {
                    Action::Nothing
                }
            }
            Control::PathPlan(entries) => {
                // `decode` has checked the count, the shares and duplicates.
                if entries
                    .iter()
                    .all(|e| self.paths[usize::from(e.path)].is_some())
                {
                    self.plan = entries;
                } else {
                    debug!("ignored a path plan: it names a path that is not known");
                }
                Action::Nothing
            }
            Control::PathReport(entries) => {
                // The download loop counts the loss and sets the rates.
                self.tell(Feedback::Report {
                    session: opened.session,
                    entries,
                });
                Action::Nothing
            }
            Control::MeasureRequest { id, addr } => {
                // `decode` has refused the addresses the tunnel never carries; `request` checks
                // them again, then the limits. The loop starts the job.
                let offered = self.features.is_some_and(|f| f.contains(Features::MEASURE));
                match arrived {
                    Some(path) if offered => {
                        if let Err(why) =
                            self.measure.request(id, addr, path, self.client_state, now)
                        {
                            debug!(?why, "dropped a measure request");
                        }
                    }
                    _ => debug!("dropped a measure request: measuring was not offered"),
                }
                Action::Nothing
            }
            Control::MeasureResult { .. } => {
                debug!("ignored a measure result: only the server sends them");
                Action::Nothing
            }
            Control::TimedReport(entries) => {
                if self.timed() {
                    self.tell(Feedback::TimedReport {
                        session: opened.session,
                        entries,
                    });
                } else {
                    debug!("dropped a timed path report: the client did not offer them");
                }
                Action::Nothing
            }
        }
    }

    /// A finished measurement: seals its answer into `out`, for the path the request came on.
    /// Returns where to send it. Nothing when the client state changed since the request, the
    /// path is gone, or the client did not say Hello in the session that seals now (R1').
    fn on_measured(&mut self, done: Done) -> Option<SocketAddr> {
        let now = (self.clock)();
        self.drop_expired(now);
        let offered = self.features.is_some_and(|f| f.contains(Features::MEASURE));
        if done.client != self.client_state || !offered {
            debug!("dropped a measure result: the client state changed");
            return None;
        }
        let to = self.paths[usize::from(done.path)]?;
        let sending = self.sessions.as_ref()?.sending().id();
        if !self.hello_in(sending) {
            debug!("dropped a measure result: no Hello in the session that seals now");
            return None;
        }
        self.control.clear();
        Control::MeasureResult {
            id: done.id,
            rtt_us: done.rtt_us(),
        }
        .encode(&mut self.control);
        let sealed = seal(
            &mut self.sessions,
            now,
            Kind::Control,
            done.path,
            &self.control,
            &mut self.out,
        );
        if sealed {
            self.sent_on(Some(done.path));
        }
        sealed.then_some(to)
    }

    /// Notes a counter that brought no packet to the reorder buffer, so it fills its gap. It came
    /// on path `arrived`, if that is known.
    fn note(&mut self, counter: u64, arrived: Option<u8>, now: Instant) {
        if self.features.is_some() {
            self.uploads
                .reorder
                .note(counter, arrived, now, &mut self.released);
        }
    }

    /// The path whose address is `from`, if any.
    fn path_at(&self, from: SocketAddr) -> Option<u8> {
        (0..=u8::MAX)
            .zip(self.paths.iter())
            .find_map(|(path, addr)| (*addr == Some(from)).then_some(path))
    }

    /// A datagram the replay window refused: when it is the second copy of a delivered copy,
    /// it counts on the path it came on. Its bytes must be those of the first copy, which
    /// authenticated.
    fn count_second_copy(&mut self, datagram: &[u8], from: SocketAddr, now: Instant) {
        let Ok((header, _)) = Header::parse_flagged(datagram) else {
            return;
        };
        if !header.flags.contains(Flags::COPY) || self.uploads.session != Some(header.session) {
            return;
        }
        if let Some(path) = self.path_at(from) {
            self.uploads
                .count_second_copy(header.counter, datagram, path, now);
        }
    }

    /// When the loop must call `on_timer`: a held upload's hold runs out, or a path report is
    /// due. `None`: no timer needed.
    fn next_wake(&self) -> Option<Instant> {
        self.features?;
        let held = self.uploads.reorder.next_deadline();
        match (held, self.uploads.next_report) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Releases the held uploads whose hold ran out (into `released`), and seals a path report
    /// into `out` when one is due. Returns where to send it.
    fn on_timer(&mut self, now: Instant) -> Option<SocketAddr> {
        self.features?;
        self.uploads.reorder.poll(now, &mut self.released);
        if !self.uploads.next_report.is_some_and(|t| t <= now) {
            return None;
        }
        // Without bonded uploads, each report has a keep-alive of its own.
        let bonded = still(self.uploads.flagged, now);
        let plain = std::mem::take(&mut self.uploads.with_keepalive) && still(self.uploads.plain, now);
        self.uploads.next_report = bonded.then(|| now + REPORT_EVERY);
        if !bonded && !plain {
            return None;
        }
        let (path, to) = self.return_path()?;
        // The counts are about the session the client sends in; report under that one only,
        // and only once the client said Hello in it.
        let sending = self.sessions.as_ref()?.sending().id();
        if self.uploads.session != Some(sending) || !self.hello_in(sending) {
            return None;
        }
        let since = if bonded { now.checked_sub(DELAY_LOOKBACK) } else { self.uploads.last_report };
        let since = since.filter(|_| self.holds_uploads());
        let entries = self.uploads.take_report(since, now);
        let report = if self.timed() {
            Control::TimedReport(entries)
        } else {
            Control::PathReport(entries.into_iter().map(|e| e.entry).collect())
        };
        self.control.clear();
        report.encode(&mut self.control);
        let sealed = seal(
            &mut self.sessions,
            now,
            Kind::Control,
            path,
            &self.control,
            &mut self.out,
        );
        if sealed {
            self.sent_on(Some(path));
        }
        sealed.then_some(to)
    }

    /// The download loop's end of the links between the loops: the flow table, and a new
    /// channel for `Feedback`.
    fn link(&mut self) -> DownloadLink {
        let (tx, rx) = mpsc::channel(FEEDBACK);
        self.feedback = Some(tx);
        DownloadLink {
            flows: self.flows.clone(),
            feedback: Some(rx),
        }
    }

    /// Tells the download loop, without waiting. When its queue is full, the message is lost.
    fn tell(&self, note: Feedback) {
        if let Some(tx) = self.feedback.as_ref()
            && tx.try_send(note).is_err()
        {
            debug!("a message for the download loop was dropped");
        }
    }

    /// `out` was just sealed, to go on `path` (the path whose address it goes to). The client
    /// counts it in its download report about that path, so the download loop counts it as
    /// sent there. Only for a client that said Hello: there are no reports otherwise.
    fn sent_on(&self, path: Option<u8>) {
        if self.features.is_none() {
            return;
        }
        if let (Some(path), Ok((header, _))) = (path, Header::parse_flagged(&self.out)) {
            self.tell(Feedback::Sent {
                session: header.session,
                path,
                counter: header.counter,
            });
        }
    }

    /// True when the client offered reports with times (`TIMED`): it sends them, and gets them.
    fn timed(&self) -> bool {
        self.features.is_some_and(|f| f.contains(Features::TIMED))
    }

    /// True when the client holds its uploads by our reports (0.9, priority on): it gets them
    /// about plain uploads too, and with the rise of the upload direction's delay.
    fn holds_uploads(&self) -> bool {
        let both = Features::TIMED.union(Features::PRIORITY);
        self.features.is_some_and(|f| f.contains(both))
    }

    /// True when a `Hello` came in `session`.
    fn hello_in(&self, session: u32) -> bool {
        self.hello_sessions.contains(&Some(session))
    }

    /// Whether a Hello came in the current session and in the previous one (false without
    /// one).
    fn hellos(&self) -> (bool, bool) {
        match self.sessions.as_ref() {
            None => (false, false),
            Some(sessions) => (
                self.hello_in(sessions.current().id()),
                sessions.previous().is_some_and(|p| self.hello_in(p.id())),
            ),
        }
    }

    /// The paths whose address is known, by path id.
    fn known_paths(&self) -> impl Iterator<Item = (u8, SocketAddr)> + '_ {
        (0..=u8::MAX)
            .zip(self.paths.iter())
            .filter_map(|(path, addr)| addr.map(|addr| (path, addr)))
    }

    /// The path to send on and its address.
    fn return_path(&self) -> Option<(u8, SocketAddr)> {
        let known = |p: u8| self.paths[usize::from(p)].map(|addr| (p, addr));
        self.active
            .and_then(known)
            .or_else(|| self.last.and_then(known))
    }

    /// What the download loop needs now: the send halves and the return path.
    fn send_side(&self) -> SendSide {
        let (current, previous) = match self.sessions.as_ref() {
            None => (None, None),
            Some(sessions) => {
                let current = sessions.current().sealer();
                // `Rotating::sealer` is the previous session's while the current one is not
                // confirmed.
                let sending = sessions.sealer();
                let previous = (!Arc::ptr_eq(&sending, &current)).then_some(sending);
                (Some(current), previous)
            }
        };
        let (hello_current, hello_previous) = self.hellos();
        SendSide {
            current,
            previous,
            to: self.return_path(),
            features: self.features,
            hello_current,
            hello_previous,
            plan: self.plan.clone(),
            paths: self.known_paths().collect(),
        }
    }

    /// Publishes `send_side` for the download loop when it has changed. This runs for every
    /// batch, so the check makes no new `Arc` of a send half (see `is_published`).
    fn publish(&self, to: &watch::Sender<SendSide>) {
        // The read lock ends with this statement, before `send_replace` takes the write lock.
        let unchanged = self.is_published(&to.borrow());
        if !unchanged {
            to.send_replace(self.send_side());
        }
    }

    /// True when `side` equals `send_side()`: the same send halves (by pointer), the same
    /// return path, features, plan and paths. It compares without taking an `Arc` of a send
    /// half: that would write to the memory next to the send counter, which the download thread
    /// writes for every packet.
    fn is_published(&self, side: &SendSide) -> bool {
        let holds = |held: &Option<Arc<Sealer>>, session: &Session| {
            held.as_deref().is_some_and(|s| session.has_sealer(s))
        };
        let sealers = match self.sessions.as_ref() {
            None => side.current.is_none() && side.previous.is_none(),
            Some(sessions) => {
                let current = sessions.current();
                let sending = sessions.sending();
                // As in `send_side`: a previous send half only while it is the one that seals.
                let previous = if std::ptr::eq(sending, current) {
                    side.previous.is_none()
                } else {
                    holds(&side.previous, sending)
                };
                holds(&side.current, current) && previous
            }
        };
        sealers
            && side.to == self.return_path()
            && side.features == self.features
            && (side.hello_current, side.hello_previous) == self.hellos()
            && side.plan == self.plan
            && side.paths.iter().copied().eq(self.known_paths())
    }
}

/// The client's uploads in one session, once it said `Hello`: the reorder buffer for bonded
/// packets, and what each path got, for the path reports (`TimedEntry`).
struct Uploads {
    /// The session counted now. `None` before the first datagram and after `stop`.
    session: Option<u32>,
    reorder: ReorderBuffer,
    /// True until the session's first datagram was handled: then the gaps below it are given
    /// up, so nothing waits for counters from before the count started.
    fresh: bool,
    /// Per path, in the order first seen. At most `MAX_PATHS`.
    counts: Vec<PathCount>,
    /// The copies delivered last, at most `SEEN_COPIES`, oldest first.
    copies: VecDeque<SeenCopy>,
    /// When the last bonded or copied upload came.
    flagged: Option<Instant>,
    /// The last time `UPLOAD_BYTES` of plain uploads had come within `REPORT_EVERY`.
    plain: Option<Instant>,
    /// The current `REPORT_EVERY` of plain uploads: when it started, and the bytes in it.
    plain_window: Option<(Instant, u64)>,
    /// When the next path report is due. `None` while none is.
    next_report: Option<Instant>,
    /// A keep-alive came that brings a report about a plain upload.
    with_keepalive: bool,
    /// When the last report went out, or when the flow that is reported now started.
    last_report: Option<Instant>,
    /// When the flow that is reported now started. No report has a time from before it.
    started: Option<Instant>,
    /// The delay of each path that a stamped keep-alive came on. At most `MAX_PATHS`. It stays
    /// over a rekey: that changes no clock.
    delays: Vec<UploadDelay>,
}

/// How long the client's keep-alives took to come on one path: the time they came on our clock
/// minus their stamp, the time they left on the client's. The clocks' offset is in every sample,
/// so only the difference between two of them says something: a queue in the upload direction.
///
/// The client chooses the stamps. Any value is safe, and a wrong one only slows its own uploads.
/// If the client's clock jumps forward, or by more than `STAMP_BACK_US` back, there is no rise.
/// If it jumps back by less, or ours jumps forward, the rise is wrong for `DELAY_BASE` at most.
struct UploadDelay {
    path: u8,
    /// (When it came, microseconds), oldest first. At most `DELAY_SAMPLES`, none older than
    /// `DELAY_BASE` at the last one.
    samples: VecDeque<(Instant, i64)>,
    /// The highest stamp in `samples`, in microseconds.
    stamp: u64,
}

impl UploadDelay {
    /// A keep-alive that left at `sent_us` on the client's clock came at `came_us` on ours, `now`.
    fn add(&mut self, sent_us: u64, came_us: u64, now: Instant) {
        if sent_us.saturating_add(STAMP_BACK_US) < self.stamp {
            self.samples.clear();
            self.stamp = 0;
        }
        self.stamp = self.stamp.max(sent_us);
        let old = |at: Instant| now.saturating_duration_since(at) > DELAY_BASE;
        while self.samples.len() >= DELAY_SAMPLES || self.samples.front().is_some_and(|s| old(s.0)) {
            self.samples.pop_front();
        }
        let signed = |us: u64| i64::try_from(us).unwrap_or(i64::MAX);
        self.samples.push_back((now, signed(came_us).saturating_sub(signed(sent_us))));
    }

    /// The rise in microseconds: the lowest sample that came after `since`, minus the lowest one
    /// of the last `DELAY_BASE`. 0 without a sample since then.
    fn rise_us(&self, since: Instant, now: Instant) -> u32 {
        let base = |at: Instant| now.saturating_duration_since(at) <= DELAY_BASE;
        let lowest = |wanted: &dyn Fn(Instant) -> bool| {
            let samples = self.samples.iter().filter(|&&(at, _)| wanted(at));
            samples.map(|&(_, us)| us).min()
        };
        match (lowest(&|at| at > since && base(at)), lowest(&base)) {
            // The base is the lowest of all, so this is never below zero.
            (Some(recent), Some(base)) => u32::try_from(recent.saturating_sub(base)).unwrap_or(u32::MAX),
            _ => 0,
        }
    }
}

/// True for `REPORT_WHILE` after `last`.
fn still(last: Option<Instant>, now: Instant) -> bool {
    last.is_some_and(|t| now.saturating_duration_since(t) < REPORT_WHILE)
}

/// What one path got in this session.
struct PathCount {
    path: u8,
    /// Bytes since the last report.
    bytes: u64,
    /// Datagrams so far; wraps.
    packets: u32,
    /// The highest counter so far. The lowest one is the path used least recently.
    highest: u64,
    /// When the last one came.
    last: Instant,
    /// `last` at the last report. `None` before the first.
    reported: Option<Instant>,
}

/// A delivered copy: its counter, the hash of its bytes, and the paths it was counted on.
struct SeenCopy {
    counter: u64,
    hash: [u8; 32],
    counted: [Option<u8>; 2],
}

impl Uploads {
    fn new() -> Uploads {
        let mut reorder = ReorderBuffer::new(MAX_HOLD, MAX_HELD);
        reorder.set_hold(UPLOAD_HOLD);
        Uploads {
            session: None,
            reorder,
            fresh: false,
            counts: Vec::new(),
            copies: VecDeque::new(),
            flagged: None,
            plain: None,
            plain_window: None,
            next_report: None,
            with_keepalive: false,
            last_report: None,
            started: None,
            delays: Vec::new(),
        }
    }

    /// Makes `session` the one counted. A new one starts over: what the old one held goes to
    /// `out` first. Within a session counters only grow, and `Rotating` refuses the old
    /// session once the new one is used, so this happens once per rekey.
    fn enter(&mut self, session: u32, out: &mut Vec<Vec<u8>>) {
        if self.session == Some(session) {
            return;
        }
        self.reorder.flush(out);
        self.reorder.reset();
        self.counts.clear();
        self.copies.clear();
        self.session = Some(session);
        self.fresh = true;
    }

    /// After a datagram: on the session's first one, gives up the gaps below it. A bonded
    /// first packet goes out at once.
    fn settle(&mut self, out: &mut Vec<Vec<u8>>) {
        if self.fresh {
            self.fresh = false;
            self.reorder.flush(out);
        }
    }

    /// Stops counting (no session, or a new client state). What was held goes to `out`.
    fn stop(&mut self, out: &mut Vec<Vec<u8>>) {
        self.reorder.flush(out);
        self.reorder.reset();
        self.counts.clear();
        self.copies.clear();
        self.session = None;
        self.fresh = false;
        self.flagged = None;
        self.plain = None;
        self.plain_window = None;
        self.next_report = None;
        self.with_keepalive = false;
        self.last_report = None;
        self.started = None;
        self.delays.clear();
    }

    /// A bonded or copied upload came: reports go out for the next second. `holds`: the client
    /// holds its uploads by them. Call it before the datagram is counted.
    fn flagged(&mut self, holds: bool, now: Instant) {
        if self.next_report.is_none() {
            self.next_report = Some(now + REPORT_EVERY);
            if !still(self.plain, now) {
                self.start(holds, now);
            }
        }
        self.flagged = Some(now);
    }

    /// A plain upload datagram of `len` bytes came, from a client that holds its uploads by our
    /// reports. Enough of them in one `REPORT_EVERY` are an upload to report.
    fn plain(&mut self, len: usize, now: Instant) {
        let window = self.plain_window.filter(|w| now.saturating_duration_since(w.0) < REPORT_EVERY);
        let (start, bytes) = window.unwrap_or((now, 0));
        let bytes = bytes.saturating_add(len as u64);
        self.plain_window = Some((start, bytes));
        if bytes < UPLOAD_BYTES {
            return;
        }
        if !still(self.plain, now) && !still(self.flagged, now) {
            self.start(true, now);
        }
        self.plain = Some(now);
    }

    /// The reports start. With `fresh`, the bytes from before are left out of the first one: they
    /// may be those of minutes, and would look like a very fast line.
    fn start(&mut self, fresh: bool, now: Instant) {
        self.started = Some(now);
        self.last_report = Some(now);
        if fresh {
            for c in &mut self.counts {
                c.bytes = 0;
            }
        }
    }

    /// A keep-alive on `path`, which left at `sent_us` on the client's clock and came at
    /// `came_us` on ours.
    fn timed(&mut self, path: u8, sent_us: u64, came_us: u64, now: Instant) {
        let i = self.delays.iter().position(|d| d.path == path).unwrap_or_else(|| {
            if self.delays.len() >= MAX_PATHS {
                // Forget the path timed least recently.
                let last = |d: &UploadDelay| d.samples.back().map(|s| s.0);
                let oldest = (0..self.delays.len()).min_by_key(|&i| last(&self.delays[i]));
                self.delays.swap_remove(oldest.unwrap_or(0));
            }
            self.delays.push(UploadDelay { path, samples: VecDeque::new(), stamp: 0 });
            self.delays.len() - 1
        });
        self.delays[i].add(sent_us, came_us, now);
    }

    /// A keep-alive timed the path to send on. During a plain upload a report goes with it, so
    /// each has one new sample. Bonded uploads have reports of their own.
    fn report_plain(&mut self, now: Instant) {
        let early = self
            .last_report
            .is_some_and(|t| now.saturating_duration_since(t) < REPORT_GAP);
        if self.next_report.is_none() && still(self.plain, now) && !early {
            self.next_report = Some(now);
            self.with_keepalive = true;
        }
    }

    /// Counts a datagram of `len` bytes with `counter` on `path`, received at `now`.
    fn count(&mut self, path: u8, len: usize, counter: u64, now: Instant) {
        let i = match self.counts.iter().position(|c| c.path == path) {
            Some(i) => i,
            None => {
                if self.counts.len() >= MAX_PATHS {
                    // A report holds at most MAX_PATHS: forget the path used least recently.
                    let oldest = self
                        .counts
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, c)| c.highest)
                        .map(|(i, _)| i);
                    if let Some(oldest) = oldest {
                        self.counts.remove(oldest);
                    }
                }
                self.counts.push(PathCount {
                    path,
                    bytes: 0,
                    packets: 0,
                    highest: 0,
                    last: now,
                    reported: None,
                });
                self.counts.len() - 1
            }
        };
        let c = &mut self.counts[i];
        c.bytes = c.bytes.saturating_add(len as u64);
        c.packets = c.packets.wrapping_add(1);
        c.highest = c.highest.max(counter);
        c.last = now;
    }

    /// Remembers a delivered copy, counted on `arrived`, so its second copy can be counted.
    fn remember_copy(&mut self, counter: u64, datagram: &[u8], arrived: Option<u8>) {
        if self.copies.len() >= SEEN_COPIES {
            self.copies.pop_front();
        }
        self.copies.push_back(SeenCopy {
            counter,
            hash: SeenInits::hash(datagram),
            counted: [arrived, None],
        });
    }

    /// Counts the second copy of a delivered one on `path`, the path it came on: once, and
    /// only when its bytes are those of the first copy.
    fn count_second_copy(&mut self, counter: u64, datagram: &[u8], path: u8, now: Instant) {
        let Some(seen) = self.copies.iter_mut().find(|c| c.counter == counter) else {
            return;
        };
        if seen.counted.contains(&Some(path)) {
            return;
        }
        let Some(free) = seen.counted.iter_mut().find(|p| p.is_none()) else {
            return;
        };
        if seen.hash != SeenInits::hash(datagram) {
            return;
        }
        *free = Some(path);
        self.count(path, datagram.len(), counter, now);
    }

    /// The report about every counted path. Its byte counts and its times start again at 0. A
    /// path that was idle before the flow has no time in its first report about the flow. The
    /// rise is that of the keep-alives after `rise_since`; `None`: 0, the client adds its own.
    fn take_report(&mut self, rise_since: Option<Instant>, now: Instant) -> Vec<TimedEntry> {
        self.last_report = Some(now);
        let (started, delays) = (self.started, &self.delays);
        let rise = |path: u8| {
            let delay = delays.iter().find(|d| d.path == path);
            delay.zip(rise_since).map_or(0, |(d, since)| d.rise_us(since, now))
        };
        self.counts
            .iter_mut()
            .map(|c| {
                let before = c.reported.replace(c.last).filter(|&t| Some(t) >= started);
                let span = before.map_or(Duration::ZERO, |t| c.last.saturating_duration_since(t));
                TimedEntry {
                    entry: ReportEntry {
                        path: c.path,
                        bytes: std::mem::take(&mut c.bytes),
                        packets: c.packets,
                        highest: c.highest,
                        owd_rise_us: rise(c.path),
                    },
                    span_us: u32::try_from(span.as_micros()).unwrap_or(u32::MAX),
                }
            })
            .collect()
    }
}

/// What the download loop sends with, as the upload loop last published it. It holds the send
/// halves only: the receive keys and the replay windows stay with `Server`.
#[derive(Debug, Clone, Default)]
struct SendSide {
    /// The current session's send half. `None` without a session.
    current: Option<Arc<Sealer>>,
    /// The previous session's send half while it is the one that seals: the client has not
    /// used the current session yet (`Rotating::sealer`).
    previous: Option<Arc<Sealer>>,
    /// The path to send on and its address (`Server::return_path`).
    to: Option<(u8, SocketAddr)>,
    /// The client's features; `None` before its `Hello`: then nothing but flag-less data and
    /// keepalives may be sent.
    features: Option<Features>,
    /// True when a `Hello` came in the current session: only then may it carry flags and
    /// control messages (`features_now`).
    hello_current: bool,
    /// The same for the previous session.
    hello_previous: bool,
    /// The client's plan for downloads, in its order.
    plan: Vec<PlanEntry>,
    /// Every path whose address an authenticated datagram set, by path id.
    paths: Vec<(u8, SocketAddr)>,
}

/// The same send half, not just an equal one.
fn same_sealer(a: &Option<Arc<Sealer>>, b: &Option<Arc<Sealer>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

impl PartialEq for SendSide {
    fn eq(&self, other: &SendSide) -> bool {
        same_sealer(&self.current, &other.current)
            && same_sealer(&self.previous, &other.previous)
            && self.to == other.to
            && self.features == other.features
            && self.hello_current == other.hello_current
            && self.hello_previous == other.hello_previous
            && self.plan == other.plan
            && self.paths == other.paths
    }
}

impl SendSide {
    /// Lets go of expired send halves, as `Server::drop_expired` does with the sessions: the
    /// previous one once it has expired (then the current one seals), and both once the current
    /// one has expired. The download loop does this itself before each packet, so it never
    /// seals under an expired session, even before the upload loop has published the change.
    fn release_expired(&mut self, now: Instant) {
        if self.current.as_ref().is_some_and(|c| c.is_expired(now)) {
            self.current = None;
            self.previous = None;
        }
        if self.previous.as_ref().is_some_and(|p| p.is_expired(now)) {
            self.previous = None;
        }
    }

    /// The features a download may use now: the client's, when a `Hello` came in the session
    /// that seals. `None`: no flags and no control messages.
    fn features_now(&self) -> Option<Features> {
        let hello = if self.previous.is_some() {
            self.hello_previous
        } else {
            self.current.is_some() && self.hello_current
        };
        self.features.filter(|_| hello)
    }

    /// The send half that seals now, as `Rotating::sealer`.
    fn sealer(&self) -> Option<&Sealer> {
        self.previous.as_deref().or(self.current.as_deref())
    }

    /// True when a packet sealed with `self` would come out differently with `other`: another
    /// send half seals (by pointer), or the return path is another.
    fn seals_differently(&self, other: &SendSide) -> bool {
        let same_sealer = match (self.sealer(), other.sealer()) {
            (None, None) => true,
            (Some(a), Some(b)) => std::ptr::eq(a, b),
            _ => false,
        };
        !same_sealer || self.to != other.to
    }
}

/// What the upload loop tells the download loop besides `SendSide`, in order.
#[derive(Debug)]
enum Feedback {
    /// The upload loop sent a datagram with `counter`, sealed in `session`, on `path` (the
    /// answer to a keepalive or a Hello, an upload report). The client counts it in its
    /// download reports, so it counts as sent here too.
    Sent {
        session: u32,
        path: u8,
        counter: u64,
    },
    /// The client's report about the downloads on each path, from a datagram of `session`.
    Report {
        session: u32,
        entries: Vec<ReportEntry>,
    },
    /// The same with times, from a client that offered `TIMED`.
    TimedReport {
        session: u32,
        entries: Vec<TimedEntry>,
    },
}

/// The download loop's end of the links between the loops (`Server::link`). The default has
/// an empty flow table and no channel: for tests of the download loop alone.
#[derive(Debug, Default)]
struct DownloadLink {
    flows: Arc<SharedFlows>,
    feedback: Option<mpsc::Receiver<Feedback>>,
}

/// A packet that goes out in the current round.
enum Item {
    /// From the device, on the return path.
    Device(DevicePacket, Flags),
    /// From the scheduler, on the path or paths it chose.
    Scheduled(Vec<u8>, Flags, Route),
}

/// The download loop's state: the published `SendSide`, the packets that wait, the path
/// scheduler and the datagram to send.
///
/// Packets wait in two ways:
/// - In the device's own buffers, in two queues: interactive first, then bulk. No copy. Every
///   packet goes this way without the client's Hello in the sealing session, and with it while
///   no packet of a bonded or send-twice flow waits. Nothing is paced.
/// - In the scheduler, copied (the buffers are kept for the next copies). A packet of a bonded
///   or send-twice flow goes this way, and so does every packet after it while any wait there,
///   so a flow's packets keep their order.
///
/// The device queues hold at most `DEVICE_BUFFERS` packets (the reader has no more buffers);
/// the scheduler's queues are bounded too, and drop what does not fit, as a full link does.
struct Download {
    side: SendSide,
    clock: Clock,
    /// The datagram to send.
    out: Vec<u8>,
    flows: Arc<SharedFlows>,
    /// Interactive packets from the device (`scheduler::classify`).
    urgent: VecDeque<(DevicePacket, Flags)>,
    /// The other packets from the device.
    bulk: VecDeque<(DevicePacket, Flags)>,
    /// How long `bulk` has been too long, while a limit holds it (`trim_held`).
    backlog: HeldQueue,
    /// The bytes that came into `bulk` since the last `trim_held`.
    new_bulk: usize,
    sched: Scheduler,
    /// How many packets wait in the scheduler.
    scheduled: usize,
    /// True when the scheduler has the paths of a plan.
    planned: bool,
    /// The plan's paths as the scheduler sees them, kept for its room.
    views: Vec<PathView>,
    /// Empty buffers for packets that go into the scheduler. At most `SCHEDULER_SPARES`.
    spares: Vec<Vec<u8>>,
    /// The counters sent on each path, for the loss in the client's reports.
    log: SentLog,
    /// The packets of the current round.
    chunk: Vec<Item>,
    /// The session, path and counter of each datagram of the round: logged once it goes out.
    sending: Vec<(u32, u8, u64)>,
    /// The session the last round was sealed in.
    session: Option<u32>,
}

impl Download {
    fn new(clock: Clock, flows: Arc<SharedFlows>) -> Download {
        Download {
            side: SendSide::default(),
            clock,
            out: Vec::with_capacity(MAX_DATAGRAM),
            flows,
            urgent: VecDeque::with_capacity(DEVICE_BUFFERS),
            bulk: VecDeque::with_capacity(DEVICE_BUFFERS),
            backlog: HeldQueue::default(),
            new_bulk: 0,
            sched: Scheduler::new(true),
            scheduled: 0,
            planned: false,
            views: Vec::new(),
            spares: Vec::new(),
            log: SentLog::new(),
            chunk: Vec::with_capacity(BATCH),
            sending: Vec::with_capacity(BATCH),
            session: None,
        }
    }

    /// Takes a newly published state. The scheduler gets the plan's paths at once, so a path
    /// the plan left out gets nothing more. Without a session or a path to send on, what waits
    /// in the scheduler is dropped: it is for a client state that is gone.
    fn set_side(&mut self, side: SendSide) {
        self.side = side;
        if (self.side.sealer().is_none() || self.side.to.is_none())
            && (self.planned || self.scheduled > 0)
        {
            debug!(
                dropped = self.scheduled,
                "no session or path: the download scheduler starts over"
            );
            self.sched = Scheduler::new(true);
            self.scheduled = 0;
            self.planned = false;
        }
        self.update_paths();
    }

    /// Gives the scheduler the path to send on and the plan's paths, in plan order (the
    /// server has no round-trip times: `srtt` is `None`, and the order ranks them). A 0.7
    /// client never gets here.
    ///
    /// After a rekey, until the Hello in the session that seals, the paths stay but none may
    /// carry bonded packets or copies (R1'): everything goes on the return path, unpaced and
    /// without flags, and each path keeps its rate for when the Hello comes.
    ///
    /// With the client's `PRIORITY` the scheduler's delay limits are on, and the path to send
    /// on is always one of its paths, in the plan or not: its limit holds the plain downloads
    /// too (`limited`).
    ///
    /// With `TIMED` as well, each path goes at the speed that the client's reports show it
    /// delivers (`Scheduler::set_timed`). That is for the server's downloads. When the features
    /// change, every rate starts over; a rekey that keeps them keeps the rates.
    fn update_paths(&mut self) {
        let hello = self.side.features_now().is_some();
        if self.side.features.is_none() && !self.planned && self.scheduled == 0 {
            return;
        }
        self.views.clear();
        if self.side.features.is_some() {
            for entry in &self.side.plan {
                self.views.push(PathView {
                    path: entry.path,
                    alive: self.side.paths.iter().any(|&(p, _)| p == entry.path),
                    srtt: None,
                    base_rtt: None,
                    capped: entry.overflow,
                    extra_ok: hello,
                    copies: hello && entry.copies,
                    // Share 0 and no overflow: the PC wants copies there, never bonded packets.
                    copies_only: entry.share == 0 && !entry.overflow,
                });
            }
        }
        let limits = self.limits_on();
        self.sched.set_limits(limits);
        let timed = self.side.features.is_some_and(|f| f.contains(Features::TIMED));
        self.sched.set_timed(limits && timed);
        if limits
            && let Some((path, _)) = self.side.to
            && !self.views.iter().any(|v| v.path == path)
            && self.views.len() < MAX_PATHS
        {
            // Only for its limit: it carries no bonded packets or copies.
            self.views.push(PathView {
                path,
                alive: true,
                srtt: None,
                base_rtt: None,
                capped: false,
                extra_ok: false,
                copies: false,
                copies_only: true,
            });
        }
        self.planned = !self.views.is_empty();
        let now = (self.clock)();
        let active = self.side.to.map(|(path, _)| path);
        self.sched.set_paths(active, &self.views, now);
    }

    /// True when the downloads go by the delay limits: the client offered `PRIORITY` (its
    /// priority is on). Kept over a rekey until the next Hello, as the rates are.
    fn limits_on(&self) -> bool {
        self.side
            .features
            .is_some_and(|f| f.contains(Features::PRIORITY))
    }

    /// The return path, when its delay limit holds the device's packets.
    fn limited(&self) -> Option<u8> {
        self.side
            .to
            .map(|(path, _)| path)
            .filter(|_| self.limits_on())
    }

    /// When the device packet at the head of `queue` may go on `path`, as its limit allows.
    /// `None`: the queue is empty.
    fn head_ready(
        &self,
        queue: &VecDeque<(DevicePacket, Flags)>,
        class: Class,
        path: u8,
        now: Instant,
    ) -> Option<Instant> {
        let (packet, _) = queue.front()?;
        Some(self.sched.plain_ready_at(path, packet.len, class, now))
    }

    /// With a limit that holds bulk device packets back, keeps what waits short: at most
    /// `HELD_BULK` packets and `HELD_TIME` at the limit may stay (`HeldQueue`: a burst may be
    /// longer), and never so many that the reader lacks the buffers for its next read
    /// (`MAX_READ_BATCH`), or an interactive packet would wait behind them in the device. The
    /// oldest bulk goes first, as from a full queue; its buffer goes back with `give_back`. Call
    /// it after `pick`, with the time it returned: by a later one the next packet might go
    /// already, and a queue that stands would count as empty.
    fn trim_held(&mut self, picked: Option<Instant>, mut give_back: impl FnMut(Vec<u8>)) {
        let new = std::mem::take(&mut self.new_bulk);
        let limit = self.limited().and_then(|p| Some((p, self.sched.limit_bps(p)?)));
        let (Some((path, limit)), Some(now)) = (limit, picked) else {
            self.backlog = HeldQueue::default();
            return;
        };
        let mut dropped = 0usize;
        // Held interactive packets are bounded even when no bulk waits. Ones that the limit does
        // not hold go out in the next rounds: none of them is dropped.
        let urgent_held = self
            .head_ready(&self.urgent, Class::Interactive, path, now)
            .is_some_and(|at| at > now);
        while urgent_held && self.urgent.len() > HELD_MAX {
            let Some((packet, _)) = self.urgent.pop_front() else {
                break;
            };
            give_back(packet.buf);
            dropped += 1;
        }
        let head = self.head_ready(&self.bulk, Class::Bulk, path, now);
        if head.is_some_and(|at| at <= now) {
            // It may go, but the round was full. The next round shows how much the limit holds;
            // until then this is no sign that the queue emptied.
            self.new_bulk = new;
            return;
        }
        let held = head.is_some();
        let bytes: usize = if held {
            let bytes = self.bulk.iter().map(|(p, _)| p.len).sum();
            self.sched.note_held(path, bytes > new);
            bytes
        } else {
            0
        };
        let budget = (limit as f64 / 8.0 * HELD_TIME.as_secs_f64()) as usize;
        let budget = budget.min(HELD_BULK * MAX_INNER);
        let mut excess = self.backlog.excess(bytes, new, limit, budget, now);
        while held
            && ((excess > 0 && self.bulk.len() > 1)
                || self.urgent.len() + self.bulk.len() > HELD_MAX)
        {
            let Some((packet, _)) = self.bulk.pop_front() else {
                break;
            };
            excess = excess.saturating_sub(packet.len);
            give_back(packet.buf);
            dropped += 1;
        }
        if dropped > 0 {
            debug!(
                dropped,
                "dropped device packets held back by the download limit"
            );
        }
    }

    /// When the first device packet may go on the limited `path`. `None`: none waits.
    fn device_ready(&self, path: u8, now: Instant) -> Option<Instant> {
        let urgent = self.head_ready(&self.urgent, Class::Interactive, path, now);
        let bulk = self.head_ready(&self.bulk, Class::Bulk, path, now);
        urgent.into_iter().chain(bulk).min()
    }

    /// The flags for a download of `packet`: its flow's, as far as the client's `features`
    /// allow.
    fn flags_for(&self, features: Features, packet: &[u8], now: Instant) -> Flags {
        let mut flags = self.flows.treatment(packet, now);
        if !features.contains(Features::BONDING) {
            flags = Flags(flags.0 & !Flags::BONDED.0);
        }
        if !features.contains(Features::TWICE) {
            flags = Flags(flags.0 & !Flags::TWICE.0);
        }
        flags
    }

    /// Takes the packets read from the device, in order, each into its queue. A packet for
    /// the scheduler is copied: its buffer goes back at once (`give_back`), as does that of a
    /// packet that is dropped. Returns the read error if one came: nothing comes after it.
    fn take(
        &mut self,
        packets: &mut Vec<io::Result<DevicePacket>>,
        mut give_back: impl FnMut(Vec<u8>),
    ) -> Option<io::Error> {
        let features = self.side.features_now();
        // Read once: a 0.7 client never needs the time here.
        let now = (features.is_some() || self.scheduled > 0).then(|| (self.clock)());
        let mut failed = None;
        for packet in packets.drain(..) {
            let packet = match packet {
                Ok(packet) => packet,
                Err(e) => {
                    failed = Some(e);
                    continue;
                }
            };
            let bytes = packet.bytes();
            if bytes.len() > MAX_INNER || !is_ipv4(bytes) {
                debug!(
                    len = bytes.len(),
                    "dropped a device packet: too long or not IPv4"
                );
                give_back(packet.buf);
                continue;
            }
            let flags = match (features, now) {
                (Some(features), Some(now)) => self.flags_for(features, bytes, now),
                _ => Flags::NONE,
            };
            let paced = flags.0 & (Flags::BONDED.0 | Flags::TWICE.0) != 0;
            // While packets wait in the scheduler, the next ones wait there too (even without
            // a Hello now): a flow keeps its order.
            let Some(now) = now.filter(|_| paced || self.scheduled > 0) else {
                self.queue(packet, flags);
                continue;
            };
            let mut copy = self
                .spares
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(MAX_DATAGRAM));
            copy.clear();
            copy.extend_from_slice(bytes);
            give_back(packet.buf);
            if self.sched.enqueue(copy, flags, now) {
                self.scheduled += 1;
            } else {
                debug!("dropped a device packet: the scheduler's queue is full");
            }
        }
        failed
    }

    /// Queues a device packet in its own buffer: interactive ones apart, to go first.
    fn queue(&mut self, packet: DevicePacket, flags: Flags) {
        if classify(packet.bytes(), flags) == Class::Interactive {
            self.urgent.push_back((packet, flags));
        } else {
            self.new_bulk += packet.len;
            self.bulk.push_back((packet, flags));
        }
    }

    /// True when a packet may go now.
    fn ready(&self) -> bool {
        if let Some(path) = self.limited() {
            let now = (self.clock)();
            if self.device_ready(path, now).is_some_and(|at| at <= now) {
                return true;
            }
        } else if !self.urgent.is_empty() || !self.bulk.is_empty() {
            return true;
        }
        self.scheduled > 0
            && self
                .sched
                .next_ready()
                .is_some_and(|at| at <= (self.clock)())
    }

    /// When a paced packet, or a device packet held by the limit, may go. `None`: nothing
    /// waits for either.
    fn next_wake(&self) -> Option<Instant> {
        let device = self
            .limited()
            .and_then(|path| self.device_ready(path, (self.clock)()));
        let scheduled = if self.scheduled == 0 {
            None
        } else {
            self.sched.next_ready()
        };
        device.into_iter().chain(scheduled).min()
    }

    /// Chooses what goes out in this round, at most `BATCH` datagrams: the device's interactive
    /// packets, then its other packets, then what the scheduler lets go now. The device's
    /// packets came before any in the scheduler (see `Download`), so each flow keeps its order.
    /// With a limit on the return path (`limited`), a device packet goes only when the limit
    /// allows it, and counts against it. While that path has no limit in force, the packets go
    /// as without limits and the round's bytes count once, at its end.
    ///
    /// Returns the time it went by, for `trim_held`. `None`: there was no need to know it, as
    /// no limit is on and the scheduler is empty.
    fn pick(&mut self) -> Option<Instant> {
        let mut datagrams = self.chunk.len();
        let limited = self.limited();
        let now = (limited.is_some() || self.scheduled > 0).then(|| (self.clock)());
        let binding = match (limited, now) {
            (Some(path), Some(now)) => self.sched.limit_binds(path, now).then_some(path),
            _ => None,
        };
        let (mut unpaced, mut packets) = (0, 0);
        if let (Some(path), Some(now)) = (binding, now) {
            while datagrams < BATCH
                && let Some((packet, flags)) = self.next_limited(path, now)
            {
                self.chunk.push(Item::Device(packet, flags));
                datagrams += 1;
            }
        } else {
            for queue in [&mut self.urgent, &mut self.bulk] {
                let n = queue.len().min(BATCH.saturating_sub(datagrams));
                self.chunk.extend(queue.drain(..n).map(|(packet, flags)| {
                    unpaced += packet.len;
                    packets += 1;
                    Item::Device(packet, flags)
                }));
                datagrams += n;
            }
        }
        if let (Some(path), Some(now), None) = (limited, now, binding)
            && unpaced > 0
        {
            self.sched.charge_plain(path, unpaced, packets, now);
        }
        let Some(at) = now.filter(|_| self.scheduled > 0) else {
            return now;
        };
        // Room for a packet that goes twice.
        while datagrams + 2 <= BATCH {
            let Some((packet, flags, route)) = self.sched.dequeue(at) else {
                break;
            };
            self.scheduled -= 1;
            datagrams += match route {
                Route::One(_) => 1,
                Route::Twice(..) => 2,
            };
            self.chunk.push(Item::Scheduled(packet, flags, route));
        }
        now
    }

    /// The next device packet that the limit of `path` lets go at `now`, counted against it:
    /// interactive first. `None`: none may go yet.
    fn next_limited(&mut self, path: u8, now: Instant) -> Option<(DevicePacket, Flags)> {
        let ready = |q, class| {
            self.head_ready(q, class, path, now)
                .is_some_and(|at| at <= now)
        };
        let queue = if ready(&self.urgent, Class::Interactive) {
            &mut self.urgent
        } else if ready(&self.bulk, Class::Bulk) {
            &mut self.bulk
        } else {
            return None;
        };
        let (packet, flags) = queue.pop_front()?;
        self.sched.charge_plain(path, packet.len, 1, now);
        Some((packet, flags))
    }

    /// Seals the round's packets in order and hands each datagram to `send`, with where it
    /// goes. A send-twice packet is sealed once, with `COPY`, and the same datagram goes to
    /// both paths. Sealed again (after the send side changed), the packets get new counters.
    fn seal_chunk(&mut self, mut send: impl FnMut(SocketAddr, &[u8])) {
        self.sending.clear();
        let chunk = std::mem::take(&mut self.chunk);
        for item in &chunk {
            let (packet, flags, route) = match item {
                Item::Device(packet, flags) => (packet.bytes(), *flags, None),
                Item::Scheduled(packet, flags, route) => (&packet[..], *flags, Some(*route)),
            };
            match route {
                None | Some(Route::One(_)) => {
                    let path = route.map(|r| match r {
                        Route::One(path) | Route::Twice(path, _) => path,
                    });
                    if let Some((path, to)) = self.seal_on(path, flags, packet) {
                        send(to, &self.out);
                        self.sent_on(path);
                    }
                }
                Some(Route::Twice(first, second)) => {
                    let copy = flags.union(Flags::COPY);
                    if let Some((first, to)) = self.seal_on(Some(first), copy, packet) {
                        send(to, &self.out);
                        self.sent_on(first);
                        // Without a Hello in the sealing session (a rekey since it was queued)
                        // it goes once: a copy needs the flags the client then gets none of.
                        if self.side.features_now().is_some()
                            && let Some(other) = self.address(second)
                        {
                            send(other, &self.out);
                            self.sent_on(second);
                        }
                    }
                }
            }
        }
        self.chunk = chunk;
    }

    /// After the round went out: its datagrams count as sent, and the buffers go back (the
    /// device's to the reader with `give_back`, the scheduler's to the spares).
    fn finish_chunk(&mut self, mut give_back: impl FnMut(Vec<u8>)) {
        for &(session, path, counter) in &self.sending {
            self.log.on_sent(session, path, counter);
            self.session = Some(session);
        }
        self.sending.clear();
        for item in self.chunk.drain(..) {
            match item {
                Item::Device(packet, _) => give_back(packet.buf),
                Item::Scheduled(packet, ..) => {
                    if self.spares.len() < SCHEDULER_SPARES {
                        self.spares.push(packet);
                    }
                }
            }
        }
    }

    /// A message from the upload loop. A report sets the rates of the paths it is about: the
    /// loss is what was sent on the path up to its highest counter, minus what arrived.
    fn on_feedback(&mut self, note: Feedback) {
        match note {
            Feedback::Sent {
                session,
                path,
                counter,
            } => {
                // Only for the session the downloads go in: another one would start the count
                // over.
                if self.session == Some(session) {
                    self.log.on_sent(session, path, counter);
                }
            }
            Feedback::Report { session, entries } => {
                let now = (self.clock)();
                for entry in &entries {
                    let interval = self.log.on_report(session, entry);
                    self.on_interval(entry.path, interval, now);
                }
            }
            Feedback::TimedReport { session, entries } => {
                let now = (self.clock)();
                for timed in &entries {
                    let interval = self.log.on_timed_report(session, timed);
                    self.on_interval(timed.entry.path, interval, now);
                }
            }
        }
    }

    /// What a report says about `path`, if anything: for its rate, and with `PRIORITY` for its
    /// delay limit.
    fn on_interval(&mut self, path: u8, interval: Option<ReportInterval>, now: Instant) {
        if let Some(interval) = interval {
            self.sched.on_report(path, &interval, now);
        }
    }

    /// The address of `path`: the return path's, or one an authenticated datagram set.
    fn address(&self, path: u8) -> Option<SocketAddr> {
        match self.side.to {
            Some((p, to)) if p == path => Some(to),
            _ => self
                .side
                .paths
                .iter()
                .find(|&&(p, _)| p == path)
                .map(|&(_, addr)| addr),
        }
    }

    /// Notes the datagram in `out`, sent on `path`, for the round's log. Only in a session
    /// the client said Hello in: no reports come otherwise.
    fn sent_on(&mut self, path: u8) {
        if self.side.features_now().is_none() {
            return;
        }
        if let Ok((header, _)) = Header::parse_flagged(&self.out) {
            self.sending.push((header.session, path, header.counter));
        }
    }

    /// Seals a packet from the device into `out`, without flags, for the return path. Returns
    /// where to send it.
    #[cfg(test)]
    fn seal(&mut self, packet: &[u8]) -> Option<SocketAddr> {
        self.seal_on(None, Flags::NONE, packet).map(|(_, to)| to)
    }

    /// Seals a packet into `out` for `path` (the return path when `None`), with `flags` if the
    /// client said Hello in the sealing session, else without. Returns the path and where to
    /// send it. The checks and their order are those of the single loop before: the packet,
    /// the session's age, the path, then the session.
    fn seal_on(
        &mut self,
        path: Option<u8>,
        flags: Flags,
        packet: &[u8],
    ) -> Option<(u8, SocketAddr)> {
        let now = (self.clock)();
        if packet.len() > MAX_INNER || !is_ipv4(packet) {
            debug!(
                len = packet.len(),
                "dropped a device packet: too long or not IPv4"
            );
            return None;
        }
        self.side.release_expired(now);
        let (path, to) = match path {
            None => self.side.to?,
            Some(path) => (path, self.address(path)?),
        };
        let flags = if self.side.features_now().is_some() {
            flags
        } else {
            Flags::NONE
        };
        let sealer = self.side.sealer()?;
        if let Err(e) = sealer.seal_flagged(Kind::Data, path, flags, packet, &mut self.out) {
            debug!(error = %e, "could not seal a packet");
            return None;
        }
        Some((path, to))
    }
}

/// Seals `payload` into `out`. False when there is no usable session.
fn seal(
    sessions: &mut Option<Rotating>,
    now: Instant,
    kind: Kind,
    path: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let Some(sessions) = sessions.as_mut() else {
        return false;
    };
    if let Err(e) = sessions.seal(kind, path, payload, out) {
        debug!(error = %e, "could not seal a packet");
        return false;
    }
    // `Rotating` seals under the previous session until the client uses the current one.
    // Never send under a previous session that has expired.
    let used = Header::parse(out).map(|(h, _)| h.session).ok();
    if let Some(previous) = sessions.previous()
        && used == Some(previous.id())
        && previous.is_expired(now)
    {
        out.clear();
        return false;
    }
    true
}

// Destinations the server never forwards to: `linkfuse_wire::is_never_tunnelled`. The PC sends
// these ranges directly, never through the tunnel, so only a misused key or a bug could ask for
// them. On a cloud VM they reach the metadata service (169.254.169.254, with the VM's
// credentials) and the cloud's private networks. The install script's nftables rules drop the
// same list (`linkfuse_wire::NEVER_TUNNELLED`, shared with the PC's splitter).

/// The source and destination addresses of a well-formed IPv4 packet: version 4, a header of at
/// least 20 bytes that fits in the packet, and a total length equal to the packet's length.
fn ipv4_addresses(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (&first, _) = packet.split_first()?;
    let header_len = usize::from(first & 0x0F) * 4;
    if first >> 4 != 4 || header_len < 20 || header_len > packet.len() {
        return None;
    }
    let total = u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]);
    if usize::from(total) != packet.len() {
        return None;
    }
    let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
    Some((Ipv4Addr::from(src), Ipv4Addr::from(dst)))
}

/// True for a non-empty packet whose IP version is 4.
fn is_ipv4(packet: &[u8]) -> bool {
    packet.first().is_some_and(|b| b >> 4 == 4)
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
