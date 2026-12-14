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
//! whose destination is a public address (`is_blocked_destination`); anything else is dropped.
//! `Keepalive` is answered with a `Keepalive` on the same path, with the same payload, so the
//! client can time each path. `PathActive` is one byte: the path id to send on.

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use linkfuse_wire::NEVER_TUNNELLED;
use linkfuse_wire::frame::{Header, Kind, MAX_DATAGRAM};
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::session::{
    HANDSHAKE_INIT_LEN, HandshakeError, MAX_INNER, Mac1Key, Responder, Rotating, Sealer, Session,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::batch::{BATCH, BatchSocket, DatagramIo, UdpIo};

/// Handshakes answered per second at most.
pub(crate) const HANDSHAKES_PER_SECOND: u32 = 10;

/// The buffers for packets read from the device, each `MAX_DATAGRAM` bytes. A fixed number:
/// they go to the loop and back, and the reader waits while all of them are out.
pub(crate) const DEVICE_BUFFERS: usize = 512;

/// The most buffers one device read may fill (`PacketDevice::batch_size`). Half the set, so
/// the loop always has buffers too.
pub const MAX_READ_BATCH: usize = DEVICE_BUFFERS / 2;

/// The buffers for packets that wait for the device writer. When all of them are in use, a
/// packet for the device is dropped, as a full network queue does. The loop lets the writer
/// catch up (`writer_catch_up`), so that only happens while the device itself is slow.
const WRITE_BUFFERS: usize = 256;

/// How often expired sessions are dropped when there is no traffic.
const TICK: Duration = Duration::from_secs(1);

/// The warning about inits refused as old is logged at most this often.
pub(crate) const OLD_INIT_WARN_EVERY: Duration = Duration::from_secs(60);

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

    /// A constant network. The host bits must already be zero and the prefix at most 32.
    const fn from_parts(addr: [u8; 4], prefix: u8) -> Ipv4Net {
        Ipv4Net {
            addr: Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]),
            prefix,
        }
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
    let download_clock = clock.clone();
    let thread = std::thread::Builder::new()
        .name("download".to_string())
        .spawn(move || {
            let result = download.block_on(download_loop(
                download_socket,
                download_dev,
                download_clock,
                published,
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
            cfg,
            BatchSocket::new(socket),
            dev,
            clock,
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
    let mut download = AbortOnDrop(tokio::spawn(download_loop(
        download,
        dev.clone(),
        clock.clone(),
        published,
    )));
    let download_stopped = async move {
        match (&mut download.0).await {
            Ok(Err(e)) => e,
            Ok(Ok(())) => io::Error::other("the download loop stopped"),
            Err(e) => io::Error::other(e),
        }
    };
    upload_loop(cfg, upload, dev, clock, publish, download_stopped).await
}

/// The upload loop. Each wake handles a batch of up to `BATCH` datagrams from the socket. Each
/// goes through `Server` on its own, in order, exactly as one at a time; only the replies wait
/// in the queue until the batch is done, then go out in one flush. Packets for the device go to
/// the writer task, so a slow device write never holds up the socket. Returns when the socket
/// or the device writer fails, or with the error that stopped the download loop.
async fn upload_loop<I: DatagramIo, D: PacketDevice + 'static>(
    cfg: ServerConfig,
    mut socket: BatchSocket<I>,
    dev: Arc<D>,
    clock: Clock,
    publish: watch::Sender<SendSide>,
    download_stopped: impl Future<Output = io::Error>,
) -> io::Result<()> {
    // The device is written in a task of its own, so the loop below only waits on cancel-safe
    // futures (socket receive, timer, the download loop's end).
    let mut writer = DeviceWriter::spawn(dev);
    let mut catch_up = CatchUp::default();
    let mut server = Server::new(cfg, clock);
    let mut datagrams = Vec::with_capacity(BATCH);
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut download_stopped = std::pin::pin!(download_stopped);
    loop {
        // True after a full batch: more may be waiting.
        let mut full = false;
        tokio::select! {
            received = socket.recv_batch(&mut datagrams) => match received {
                Ok(()) => {
                    full = datagrams.len() >= BATCH;
                    let mut failed = None;
                    for (from, range) in datagrams.drain(..) {
                        match server.on_datagram(socket.received(range), from) {
                            Action::Nothing => {}
                            Action::Send(to) => socket.queue(to, &server.out),
                            Action::Device => {
                                if let Err(e) = writer.push(&mut server.plain) {
                                    failed = Some(e);
                                }
                            }
                        }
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
                server.publish(&publish);
            }
            e = &mut download_stopped => return Err(e),
        }
        // Let the device writer run before the next batch: after a full batch, and while it has
        // `BATCH` or more packets queued. It shares this thread, and a busy socket would
        // otherwise keep it waiting: packets for the device would be dropped.
        if full || writer.queued() >= BATCH {
            catch_up.run(&writer).await;
        }
    }
}

/// The download loop. Each wake handles a batch of up to `BATCH` packets from the device: the
/// published state is read once, then each packet is checked and sealed on its own, in order,
/// and the batch goes out in one flush. Returns `Ok` when the upload loop has stopped, and an
/// error when the device or its reader fails.
///
/// Right before the flush the published state is read again. When the upload loop has changed
/// the send half or the return path in the meantime, the batch is sealed again with the new
/// one (its packets are still in the reader's buffers). Otherwise packets sealed under the old
/// session could reach the client after a reply under the new one, and the client, which drops
/// the old session then, would lose them. A change after that check can still overtake a
/// batch, but only during the flush itself.
async fn download_loop<I: DatagramIo, D: PacketDevice + 'static>(
    mut socket: BatchSocket<I>,
    dev: Arc<D>,
    clock: Clock,
    mut published: watch::Receiver<SendSide>,
) -> io::Result<()> {
    // The device is read in a task of its own, so the loop below only waits on cancel-safe
    // futures (channel receive, the published state).
    let mut reader = DeviceReader::spawn(dev);
    let mut down = Download::new(clock);
    let mut packets = Vec::with_capacity(BATCH);
    loop {
        tokio::select! {
            // Packets first: the published state is read with each batch anyway, and the wait
            // for a change is only set up when no packets are there.
            biased;
            n = reader.packets.recv_many(&mut packets, BATCH) => {
                if n == 0 {
                    return Err(io::Error::other("the device reader stopped"));
                }
                match published.has_changed() {
                    Ok(true) => down.side = published.borrow_and_update().clone(),
                    Ok(false) => {}
                    Err(_) => return Ok(()),
                }
                down.seal_batch(&packets, &mut socket);
                match published.has_changed() {
                    Ok(true) => {
                        let side = published.borrow_and_update().clone();
                        let again = down.side.seals_differently(&side);
                        down.side = side;
                        if again {
                            debug!("the send side changed during a batch; sealing it again");
                            socket.discard_queued();
                            down.seal_batch(&packets, &mut socket);
                        }
                    }
                    Ok(false) => {}
                    Err(_) => return Ok(()),
                }
                let mut failed = None;
                for packet in packets.drain(..) {
                    match packet {
                        Ok(packet) => reader.give_back(packet.buf),
                        Err(e) => failed = Some(e),
                    }
                }
                socket.flush().await;
                if let Some(e) = failed {
                    return Err(e);
                }
            }
            // A change while no packets come: take it now, so a send key that the upload loop
            // has dropped is not kept here.
            changed = published.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                down.side = published.borrow_and_update().clone();
            }
        }
    }
}

// The bound behind `writer_catch_up`: a queue under `BATCH`, the writer's own batch, and one
// more batch from the socket always fit.
const _: () = assert!(WRITE_BUFFERS >= 3 * BATCH);

/// Yields until the writer has fewer than `BATCH` packets queued, as long as it can run. The
/// writer holds at most `BATCH` packets besides its queue, and one batch adds at most `BATCH`,
/// so the next batch always finds a free buffer.
///
/// The runtime has one thread. Two yields in a row run every task that was ready: the first
/// may wake this task before others that yielded with it, and the second lets those run. So
/// a writer that did not run during two yields is waiting for the device. Then the loop goes
/// on, and a packet is dropped only when every buffer is in use: a slow device never holds
/// up the socket.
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
/// `WRITE_BUFFERS` buffers.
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
        // Both channels hold every buffer at once, so sends to them never wait.
        let (queue, queue_rx) = mpsc::channel(WRITE_BUFFERS);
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
            // The channel has room for every buffer.
            let _ = free.try_send(packet);
        }
    }
}

/// What the loop does after a datagram.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    Nothing,
    /// Send `Server::out` to this address.
    Send(SocketAddr),
    /// Write `Server::plain` to the device.
    Device,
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

/// All server state. Its size is fixed: one client, 256 path slots.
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
}

impl Server {
    fn new(cfg: ServerConfig, clock: Clock) -> Server {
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
        }
    }

    /// Drops an expired previous session (its keys are wiped), and all sessions once the
    /// current one has expired.
    fn drop_expired(&mut self, now: Instant) {
        if self
            .sessions
            .as_mut()
            .is_some_and(|r| r.drop_expired(now))
        {
            debug!("the session expired; the client must handshake again");
            self.sessions = None;
        }
    }

    fn on_datagram(&mut self, datagram: &[u8], from: SocketAddr) -> Action {
        let now = (self.clock)();
        let header = match Header::parse(datagram) {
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
            Kind::Data | Kind::Keepalive | Kind::PathActive => {
                self.on_transport(datagram, header.session, from, now)
            }
            // Not used yet: dropped unopened, as 0.7 dropped the unknown kind.
            Kind::Control => {
                debug!(%from, "dropped a control message: not supported yet");
                Action::Nothing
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
                        // expired). Paths from before are stale: forget them.
                        self.paths = [None; 256];
                        self.active = None;
                        self.last = None;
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
        let (kind, path) = match sessions.open(datagram, &mut self.plain) {
            Ok(opened) => opened,
            Err(e) => {
                debug!(%from, error = %e, "dropped a datagram");
                return Action::Nothing;
            }
        };

        // The packet authenticated: remember where this path is.
        self.paths[usize::from(path)] = Some(from);
        self.last = Some(path);

        match kind {
            Kind::Data => match ipv4_addresses(&self.plain) {
                Some((src, _)) if !self.client_inner.contains(src) => {
                    debug!("dropped a data packet: its source is not the client's address");
                    Action::Nothing
                }
                Some((_, dst)) if is_blocked_destination(dst) => {
                    debug!("dropped a data packet: its destination is not a public address");
                    Action::Nothing
                }
                Some(_) => Action::Device,
                None => {
                    debug!("dropped a data packet: not a well-formed IPv4 packet");
                    Action::Nothing
                }
            },
            Kind::Keepalive => {
                if seal(
                    &mut self.sessions,
                    now,
                    Kind::Keepalive,
                    path,
                    &self.plain,
                    &mut self.out,
                ) {
                    Action::Send(from)
                } else {
                    Action::Nothing
                }
            }
            Kind::PathActive => {
                match self.plain[..] {
                    [p] => self.active = Some(p),
                    _ => debug!("dropped a path change: the payload is not one byte"),
                }
                Action::Nothing
            }
            // `open` never returns handshake kinds, and `on_datagram` drops control messages.
            Kind::HandshakeInit | Kind::HandshakeResp | Kind::Control => Action::Nothing,
        }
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
        SendSide {
            current,
            previous,
            to: self.return_path(),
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

    /// True when `side` equals `send_side()`: the same send halves (by pointer) and the same
    /// return path. It compares without taking an `Arc` of a send half: that would write to
    /// the memory next to the send counter, which the download thread writes for every packet.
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
        sealers && side.to == self.return_path()
    }
}

/// What the download loop sends with, as the upload loop last published it. It holds the send
/// halves only: the receive keys, the replay windows and the paths stay with `Server`.
#[derive(Debug, Clone, Default)]
struct SendSide {
    /// The current session's send half. `None` without a session.
    current: Option<Arc<Sealer>>,
    /// The previous session's send half while it is the one that seals: the client has not
    /// used the current session yet (`Rotating::sealer`).
    previous: Option<Arc<Sealer>>,
    /// The path to send on and its address (`Server::return_path`).
    to: Option<(u8, SocketAddr)>,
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

/// The download loop's state: the published `SendSide` and the datagram to send.
struct Download {
    side: SendSide,
    clock: Clock,
    /// The datagram to send.
    out: Vec<u8>,
}

impl Download {
    fn new(clock: Clock) -> Download {
        Download {
            side: SendSide::default(),
            clock,
            out: Vec::with_capacity(MAX_DATAGRAM),
        }
    }

    /// Seals a packet from the device into `out`. Returns where to send it. The checks and
    /// their order are those of the single loop before: the packet, the session's age, the
    /// return path, then the session.
    fn seal(&mut self, packet: &[u8]) -> Option<SocketAddr> {
        let now = (self.clock)();
        if packet.len() > MAX_INNER || !is_ipv4(packet) {
            debug!(len = packet.len(), "dropped a device packet: too long or not IPv4");
            return None;
        }
        self.side.release_expired(now);
        let (path, to) = self.side.to?;
        let sealer = self.side.sealer()?;
        if let Err(e) = sealer.seal(Kind::Data, path, packet, &mut self.out) {
            debug!(error = %e, "could not seal a packet");
            return None;
        }
        Some(to)
    }

    /// Seals the packets of one batch, in order, and queues them on `socket`. Stops at a read
    /// error: the reader sends nothing after one.
    fn seal_batch<I: DatagramIo>(
        &mut self,
        packets: &[io::Result<DevicePacket>],
        socket: &mut BatchSocket<I>,
    ) {
        for packet in packets {
            let Ok(packet) = packet else {
                break;
            };
            if let Some(to) = self.seal(packet.bytes()) {
                socket.queue(to, &self.out);
            }
        }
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

/// Destinations the server never forwards to. The PC sends these ranges directly, never
/// through the tunnel, so only a misused key or a bug could ask for them. On a cloud VM they
/// reach the metadata service (169.254.169.254, with the VM's credentials) and the cloud's
/// private networks. The install script's nftables rules drop the same list. The list is
/// [`linkfuse_wire::NEVER_TUNNELLED`], shared with the PC's splitter.
const BLOCKED_DESTINATIONS: [Ipv4Net; NEVER_TUNNELLED.len()] = {
    let mut out = [Ipv4Net::from_parts([0, 0, 0, 0], 0); NEVER_TUNNELLED.len()];
    let mut i = 0;
    while i < NEVER_TUNNELLED.len() {
        let (addr, prefix) = NEVER_TUNNELLED[i];
        out[i] = Ipv4Net::from_parts(addr.octets(), prefix);
        i += 1;
    }
    out
};

/// True when the server must not forward a packet to `dst`.
fn is_blocked_destination(dst: Ipv4Addr) -> bool {
    BLOCKED_DESTINATIONS.iter().any(|net| net.contains(dst))
}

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
