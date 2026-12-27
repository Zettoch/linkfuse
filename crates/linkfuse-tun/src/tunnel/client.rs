//! The client task: owns the sessions and the paths, and is the only place that seals or opens
//! datagrams. One reader task per path socket hands it what arrives, in batches.
//!
//! Each pass of the loop seals what waits to go into the tunnel first (up to a batch), then
//! opens one batch from the readers. So an upload waits behind one batch of a download at most,
//! and a heavy upload can't hold back a download either.
//!
//! 0.8: the 0.8 features are only used once the server answered `Hello`. Until then every
//! datagram is sealed and opened exactly as in 0.7.1: no flags, no control messages but the
//! `Hello`, no path scheduler and no reorder buffer (it only notes which counters came).
//!
//! 0.9: path reports with times go to a server that offered them (`TIMED`), in a session in
//! which it answered `Hello`. Uploads keep the rates of 0.8, which don't use the times.
//!
//! 0.9, priority on, with a server that offered `TIMED` and `PRIORITY`: uploads have the delay
//! limit that downloads have (`linkfuse_wire::multipath::limit`). The server reports how much the
//! upload direction's delay rose. While a limit holds an upload just under the line's speed, bulk
//! packets wait in the scheduler and small ones pass them. Without a limit, a plain packet goes
//! at once, as before.

use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use linkfuse_core::{Link, LinkTable, Treatment};
use linkfuse_wire::control::{Control, Features, PlanEntry};
use linkfuse_wire::frame::{Flags, HEADER_LEN, Header, Kind, MAX_DATAGRAM};
use linkfuse_wire::keepalive;
use linkfuse_wire::multipath::scheduler::{Class, PathView, Send as Route, classify};
use linkfuse_wire::multipath::{HeldQueue, ReportInterval, Scheduler, SentLog};
use linkfuse_wire::session::{Initiator, MAX_INNER, Rotating, SessionError, TAG_LEN};
use linkfuse_wire::{MAX_PATHS, is_never_tunnelled};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::multipath::{DownCounts, DownReorder, OneWaySamples, RttSamples, ShareMeter, plan_differs};
use super::paths::{Health, KEEPALIVE_ACTIVE, Role};
use super::{
    BACKOFF_FIRST, BACKOFF_MAX, ClientOptions, DOWN_PLAIN, Net, PathSocket, Shared, TunnelParams,
    TunnelState, UNAVAILABLE_AFTER, handshake_wait, is_out_of_buffers, is_transient,
};

/// Batches from the reader tasks that wait for the client task. With `RECV_BATCH`, at most
/// 1,536 datagrams of at most `MAX_DATAGRAM` bytes (2.3 MB). A longer queue holds a longer
/// burst while the client task is busy, but costs memory and makes a packet wait longer behind
/// the queue. 1,536 datagrams are about 60 ms of a 300 Mbit/s download. When the queue is full,
/// the readers wait. No receive buffer size is set, so Windows' small default applies: then the
/// socket's small buffer fills and more are dropped; the inner connections send them again.
const INBOUND_QUEUE: usize = 48;

/// At most this many datagrams are read from a path socket in one go, and opened by the client
/// in one pass. It is also the most packets for the tunnel sealed in one pass.
pub(super) const RECV_BATCH: usize = 32;

/// The receive buffer of a path. It holds any UDP datagram, so a big one never gives a receive
/// error (Windows reports an error instead of cutting it). Longer than `MAX_DATAGRAM` is dropped.
const RECV_BUF: usize = 65536;

/// How often the list of links is read again.
const SYNC_EVERY: Duration = Duration::from_secs(1);

/// How often the active path is chosen again (also at once when a path dies).
const CHOOSE_EVERY: Duration = Duration::from_millis(250);

/// An unconfirmed `PathActive` is sent again every 250 ms for this long, then every second.
const PATH_ACTIVE_FAST_FOR: Duration = Duration::from_secs(2);
const PATH_ACTIVE_SLOW: Duration = Duration::from_secs(1);

/// The wait before a failed path socket is opened again.
const REOPEN_AFTER: Duration = Duration::from_millis(500);

/// A path socket for which Windows has had no buffers for this long, with nothing sent in between,
/// is broken. As long as `DEAD_AFTER`: what does not leave waits for no answer, so the path would
/// never be dead.
const NO_BUFFERS_FOR: Duration = Duration::from_secs(1);
const NO_BUFFERS_SAID_EVERY: Duration = Duration::from_secs(60);

/// An unanswered `Hello` is sent again this often, `HELLO_TRIES` times in all at first.
const HELLO_EVERY: Duration = Duration::from_secs(1);
const HELLO_TRIES: u8 = 5;
/// After those tries, a server that stays silent is still asked this often: all five may have
/// been lost.
const HELLO_AGAIN: Duration = Duration::from_secs(30);

/// The size of a sealed `Hello`. Before the server answered one, only a control message of
/// this size is opened (it may be the answer); others are dropped unopened, as 0.7 did.
const HELLO_LEN: usize = HEADER_LEN + 2 + TAG_LEN;

/// Bonded or copied traffic counts as flowing for this long after its last packet, either way.
/// Plans, reports and the bonding keep-alives only go out while it flows.
const FLOW_WINDOW: Duration = Duration::from_secs(1);

/// While bonded or copied traffic flows: how often the paths are looked at again, the plan is
/// checked and a download report goes out.
const MULTIPATH_TICK: Duration = Duration::from_millis(100);

/// The plan is sent again this often while traffic flows, also when it did not change.
const PLAN_REPEAT: Duration = Duration::from_secs(5);

/// A changed plan is sent again on this many more ticks, so one lost datagram delays it by a
/// tick only.
const PLAN_AGAIN: u8 = 2;

/// The PC's own queue time of an upload path: its round-trip samples over this long. Not used
/// with a server that times the uploads itself.
const UP_RISE_WINDOW: Duration = Duration::from_millis(200);

/// With priority on: plain downloads on the active path of at least this many bytes in
/// `DOWNLOAD_WINDOW` (1 Mbit/s) are a download. While one comes, the active path gets the
/// bonding keep-alives (one each `MULTIPATH_TICK`), and a download report goes out with each
/// answer that carries the server's stamp: so each report has one fresh one-way sample of its
/// own, and the server can see the delay rise and hold the download just under the line's
/// speed. A download ends `FLOW_WINDOW` after its last such window.
const DOWNLOAD_BYTES: u64 = 12_500;
const DOWNLOAD_WINDOW: Duration = Duration::from_millis(100);

/// The same for plain uploads that the server times (`Client::holds_uploads`): with this many
/// bytes in `UPLOAD_WINDOW` the active path gets the bonding keep-alives, and the server sends a
/// report with each.
const UPLOAD_BYTES: u64 = 12_500;
const UPLOAD_WINDOW: Duration = Duration::from_millis(100);

/// While a limit holds uploads: the most plain bulk packets that may wait all the time, as time at
/// the limit. More that stay for 100 ms are dropped (`HeldQueue`), the oldest first, so TCP soon
/// sees a full line (the server's `HELD_TIME`, for its downloads). A burst that is gone before the
/// next one, as each picture of a video call is, may be up to 100 ms long. The same for bonded
/// ones when there is one path for them. When both kinds wait they take turns, so each waits up to
/// twice as long.
const UPLOAD_HELD_TIME: Duration = Duration::from_millis(10);

/// The same for bonded ones with more paths, as time at the limits of all of them. Longer: TCP
/// needs a longer queue to fill lines of different delays. Here the newest are dropped: a capped
/// path only helps when the oldest one waits for more than 5 ms all the time.
const SPREAD_HELD_TIME: Duration = Duration::from_millis(50);

/// While a limit holds uploads: how much of a late wake-up is made up for. The limit saves up
/// only 5 ms of its speed, but Windows' timers often wake the loop 10 to 20 ms late.
const CATCH_UP: Duration = Duration::from_millis(25);

/// Download reports come at most this often (two answers that came close together).
const MIN_REPORT_GAP: Duration = Duration::from_millis(50);

/// A bonded download waits for a lower counter the paths' round-trip spread plus this.
const HOLD_MARGIN: Duration = Duration::from_millis(10);

/// A measurement with no answer by then gets `None`.
const MEASURE_WAIT: Duration = Duration::from_secs(3);

/// At most this many measurements wait for their answer.
const MAX_MEASURES: usize = 4;

/// What the handle sends to the client task.
pub(crate) enum Up {
    /// One IP packet for the tunnel.
    Packet { data: Vec<u8>, t: Treatment },
    /// Ask the server to measure its round-trip time to `addr`.
    Measure {
        addr: Ipv4Addr,
        reply: oneshot::Sender<Option<Duration>>,
    },
}

impl Up {
    /// A packet with 0.7.1's treatment.
    #[cfg(test)]
    pub(crate) fn packet(data: Vec<u8>) -> Up {
        Up::Packet {
            data,
            t: Treatment::default(),
        }
    }
}

/// What a reader task hands to the client task.
enum Inbound {
    /// Datagrams of one socket, in the order they arrived (at most `RECV_BATCH`).
    Batch { link: usize, serial: u64, datagrams: Vec<Vec<u8>> },
    Failed { link: usize, serial: u64, error: io::Error },
}

/// How a send went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    Yes,
    /// Lost for now (a full socket buffer, no buffers in Windows for a moment, an ICMP error from
    /// earlier). The socket is fine.
    Lost,
    /// No socket, or it broke and was closed.
    NoSocket,
}

/// Aborts the task when dropped, so a path's reader stops with its path.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One path: a link and its socket.
struct Path<S> {
    link: Arc<Link>,
    /// The path id in every header sent on it.
    id: u8,
    local: Ipv4Addr,
    sock: Option<Arc<S>>,
    /// Tells datagrams of this socket apart from those of an earlier one.
    serial: u64,
    _reader: Option<AbortOnDrop>,
    health: Health,
    /// When to try to open the socket again, while it is closed.
    reopen_at: Instant,
    /// Since when Windows has had no buffers for its sends (0.9.2). `None`: the last one left. A new
    /// socket keeps it: only a send that leaves shows that it works. Or the client would go back to
    /// this link for a second, again and again.
    no_buffers_since: Option<Instant>,
    /// When the log last told of it, at most once in `NO_BUFFERS_SAID_EVERY`.
    no_buffers_said: Option<Instant>,
    /// Whether it was dead at the last check, to report the change once.
    was_dead: bool,
    /// Handshake attempts on this path that got no answer, since the last one that did. It
    /// sets how long the next attempt waits (`handshake_wait`).
    handshakes_failed: u32,
    /// Its keep-alive round-trip times, for the queue time in path reports (0.8).
    rtts: RttSamples,
    /// With `PRIORITY`: its download direction's one-way delays plus the clocks' offset, from
    /// the server's stamps (`linkfuse_wire::keepalive`), for the download reports.
    owds: OneWaySamples,
    /// Bytes sent and received on it, for the shares the window shows (0.8).
    carried: u64,
    /// When a bonded or copied packet last went or came on it (0.9).
    last_spread: Option<Instant>,
}

impl<S> Path<S> {
    fn usable(&self, now: Instant) -> bool {
        self.sock.is_some() && !self.health.is_dead(now)
    }

    /// A bonded or copied packet went or came on it in the last `FLOW_WINDOW`.
    fn carries(&self, now: Instant) -> bool {
        self.last_spread.is_some_and(|t| now < t + FLOW_WINDOW)
    }
}

/// A handshake attempt in progress.
struct Handshake {
    init: Initiator,
    link: usize,
    deadline: Instant,
}

/// The `Hello` of the current session, while the server has not answered it.
struct HelloTry {
    sent: u8,
    next: Instant,
    /// Every try went unanswered: from now on it is sent every `HELLO_AGAIN`.
    silent: bool,
    /// The server has it (a datagram with flags came), so its answers were lost. The features
    /// stay, but it is still asked: it may offer others now.
    heard: bool,
}

/// A measurement that waits for the server's answer.
struct Measure {
    id: u16,
    reply: oneshot::Sender<Option<Duration>>,
    deadline: Instant,
}

/// The sending end of the queue to the adapter. Packets that were held in the reorder buffer get
/// in while the queue has room: it has room for all that the buffer can hold, in however many
/// parts that comes out. Of the other packets, only `DOWN_PLAIN` may wait, so a download never
/// takes that room, and no such packet is refused because of a release.
///
/// For that it knows the kind of every packet in the queue, in order.
struct DownQueue {
    queue: mpsc::Sender<Vec<u8>>,
    /// The packets in the queue at the last look, first the next one to leave: runs of one kind,
    /// as (was held, how many).
    runs: VecDeque<(bool, usize)>,
    /// How many packets the runs have, and how many of them were not held.
    len: usize,
    plain: usize,
    /// For each packet of the next `deliver`, as far as `mark` was called: was it held?
    marks: Vec<bool>,
    /// `ReorderBuffer::waited` at the last `mark`.
    waited: u64,
}

impl DownQueue {
    fn new(queue: mpsc::Sender<Vec<u8>>) -> DownQueue {
        DownQueue { queue, runs: VecDeque::new(), len: 0, plain: 0, marks: Vec::new(), waited: 0 }
    }

    /// Notes which packets of `out` were held. For the ones the reorder buffer let out since the
    /// last call; `waited` is its count now. After one `push`, at most one was not held: the
    /// pushed one. It comes first when it fills a gap. When it comes later, the first one, a held
    /// packet, is noted as not held in its place. So when no more plain packets may wait, that held
    /// one is dropped instead of the pushed one: one packet either way.
    fn mark(&mut self, out: &[Vec<u8>], waited: u64) {
        let new = out.len() - self.marks.len();
        let held = usize::try_from(waited - self.waited).unwrap_or(usize::MAX).min(new);
        self.waited = waited;
        self.marks.extend((0..new).map(|i| i >= new - held));
    }

    /// Queues what the reorder buffer let out. `waited` as in `mark`.
    fn deliver(&mut self, out: &mut Vec<Vec<u8>>, waited: u64) {
        self.mark(out, waited);
        let mut marks = std::mem::take(&mut self.marks);
        for (packet, held) in out.drain(..).zip(marks.drain(..)) {
            self.send(packet, held);
        }
        // Put back, so it keeps its room.
        self.marks = marks;
    }

    /// Queues one packet. `false`: it was dropped, like on a full link. There was no room for it,
    /// or the queue is closed.
    fn send(&mut self, packet: Vec<u8>, held: bool) -> bool {
        self.look();
        if (!held && self.plain >= DOWN_PLAIN) || self.queue.try_send(packet).is_err() {
            debug!("dropped a packet from the tunnel: the adapter queue is full");
            return false;
        }
        self.add(held, 1);
        true
    }

    fn add(&mut self, held: bool, n: usize) {
        match self.runs.back_mut() {
            Some((kind, count)) if *kind == held => *count += n,
            _ => self.runs.push_back((held, n)),
        }
        self.len += n;
        if !held {
            self.plain += n;
        }
    }

    /// Takes out of the runs what the adapter has taken. After it, `len` is the queue's length,
    /// so a mistake can't last longer than the packets in the queue.
    fn look(&mut self) {
        let waiting = self.queue.max_capacity() - self.queue.capacity();
        while self.len > waiting {
            let Some((held, count)) = self.runs.front_mut() else {
                break;
            };
            let gone = (*count).min(self.len - waiting);
            *count -= gone;
            self.len -= gone;
            if !*held {
                self.plain -= gone;
            }
            if *count == 0 {
                self.runs.pop_front();
            }
        }
        if waiting > self.len {
            // The client before this one left them. Its kinds are not known: they take no room
            // of the packets that were not held.
            self.add(true, waiting - self.len);
        }
    }
}

struct Client<N: Net> {
    net: N,
    params: TunnelParams,
    table: Arc<LinkTable>,
    to_adapter: DownQueue,
    shared: Arc<Shared>,
    inbound: mpsc::Sender<Inbound>,
    paths: Vec<Path<N::Socket>>,
    sessions: Option<Rotating>,
    handshake: Option<Handshake>,
    /// The links tried in the current handshake round.
    tried: Vec<usize>,
    /// The current handshake round is a full handshake: there was no session, or no path
    /// answered (the server may have restarted, maybe as another version).
    full_round: bool,
    /// The link of the active path.
    active: Option<usize>,
    /// Data from the server arrived on the active path since the last `PathActive` was needed
    /// (a switch or a handshake). Until then `PathActive` is sent again and again.
    path_confirmed: bool,
    /// When `PathActive` became needed, and when it is sent next while not confirmed.
    path_active_since: Instant,
    next_path_active: Instant,
    /// No handshake round starts before this.
    next_round: Instant,
    backoff: Duration,
    /// When a valid packet last arrived on any path.
    last_valid: Option<Instant>,
    next_sync: Instant,
    next_choose: Instant,
    generation: u64,
    /// The time origin of keep-alive payloads.
    epoch: Instant,
    out: Vec<u8>,
    plain: Vec<u8>,
    /// An encoded control message, while it is sealed.
    control: Vec<u8>,

    // 0.8.
    options: ClientOptions,
    /// What the server answered to the last answered `Hello` since the last full handshake.
    /// `None` before: then everything works as in 0.7.1.
    features: Option<Features>,
    /// The current session, once the server answered `Hello` in it. After a rekey it may be
    /// another version, so path reports with times wait for its answer in the new session.
    answered: Option<u32>,
    hello: Option<HelloTry>,
    /// A Hello since the last full handshake got no answer in any of its tries, and no answer
    /// came later: the server lacks the features (0.7). With `features`, whether the features
    /// are known.
    hello_unanswered: bool,
    scheduler: Scheduler,
    /// Packets in the scheduler's queues.
    queued: usize,
    /// The bytes of the bulk packets among them: the plain ones, and the bonded or copied ones.
    held_plain: usize,
    held_spread: usize,
    /// How long each kind has waited too long, while a limit holds it (`trim_held`).
    backlog_plain: HeldQueue,
    backlog_spread: HeldQueue,
    /// The counters sent on each path, to work out loss from the server's upload reports.
    sent_log: SentLog,
    /// What each path received, for the download reports.
    down: DownCounts,
    reorder: DownReorder,
    /// Packets the reorder buffer let out, on their way to the adapter.
    delivered: Vec<Vec<u8>>,
    shares: ShareMeter,
    /// Bonded or copied traffic flows until then.
    flowing_until: Option<Instant>,
    /// With priority on, a plain download comes until then (`DOWNLOAD_BYTES`).
    downloading_until: Option<Instant>,
    /// The current `DOWNLOAD_WINDOW`: when it started and the plain download bytes in it.
    download_window: (Instant, u64),
    /// A plain upload that the server times goes until then (`UPLOAD_BYTES`).
    uploading_until: Option<Instant>,
    /// The current `UPLOAD_WINDOW`: when it started and the plain upload bytes in it.
    upload_window: (Instant, u64),
    next_tick: Instant,
    /// When the last download report went out (its queue times start there).
    last_report: Instant,
    /// The plan sent last, and when.
    plan: Option<Vec<PlanEntry>>,
    plan_sent: Instant,
    /// A changed plan is sent again on this many more ticks.
    plan_again: u8,
    /// The paths of the bonding set, and the two paths for copies.
    bonding_ids: Vec<u8>,
    copies: Vec<u8>,
    measures: Vec<Measure>,
    next_measure: u16,
}

pub(crate) async fn run<N: Net>(
    net: N,
    params: TunnelParams,
    table: Arc<LinkTable>,
    to_adapter: mpsc::Sender<Vec<u8>>,
    mut up: mpsc::Receiver<Up>,
    shared: Arc<Shared>,
    options: ClientOptions,
) {
    let (in_tx, mut in_rx) = mpsc::channel(INBOUND_QUEUE);
    let now = Instant::now();
    let mut c = Client {
        net,
        params,
        table,
        to_adapter: DownQueue::new(to_adapter),
        shared,
        inbound: in_tx,
        paths: Vec::new(),
        sessions: None,
        handshake: None,
        tried: Vec::new(),
        full_round: false,
        active: None,
        path_confirmed: true,
        path_active_since: now,
        next_path_active: now,
        next_round: now,
        backoff: BACKOFF_FIRST,
        last_valid: None,
        next_sync: now,
        next_choose: now,
        generation: 0,
        epoch: now,
        out: Vec::with_capacity(MAX_DATAGRAM),
        plain: Vec::with_capacity(MAX_DATAGRAM),
        control: Vec::new(),
        scheduler: Scheduler::new(options.priority),
        options,
        features: None,
        answered: None,
        hello: None,
        hello_unanswered: false,
        queued: 0,
        held_plain: 0,
        held_spread: 0,
        backlog_plain: HeldQueue::default(),
        backlog_spread: HeldQueue::default(),
        sent_log: SentLog::new(),
        down: DownCounts::default(),
        reorder: DownReorder::default(),
        delivered: Vec::new(),
        shares: ShareMeter::default(),
        flowing_until: None,
        downloading_until: None,
        download_window: (now, 0),
        uploading_until: None,
        upload_window: (now, 0),
        next_tick: now,
        last_report: now,
        plan: None,
        plan_sent: now,
        plan_again: 0,
        bonding_ids: Vec::new(),
        copies: Vec::new(),
        measures: Vec::new(),
        next_measure: 0,
    };
    let mut ups = Vec::with_capacity(RECV_BATCH);
    loop {
        let now = Instant::now();
        c.shared.note_wake();
        c.on_timers(now);
        let wake = c.next_wake(now);
        let pass = next_pass(&mut in_rx, &mut up, &mut ups, wake).await;
        c.catch_up();
        match pass {
            Pass::Work(msg) => {
                for item in ups.drain(..) {
                    c.on_up(item);
                }
                if let Some(msg) = msg {
                    c.on_inbound(msg);
                }
            }
            // The handle is gone.
            Pass::Closed => return,
            Pass::Timer => {}
        }
    }
}

/// What one pass of the client loop handles.
#[derive(Debug, PartialEq, Eq)]
enum Pass<I> {
    /// The packets for the tunnel put in `ups` (maybe none), then this message from the
    /// readers, if one waits.
    Work(Option<I>),
    /// The handle is gone.
    Closed,
    /// The wake-up time came.
    Timer,
}

/// Waits for the next pass. Packets for the tunnel come first: what waits of them now, up to
/// `RECV_BATCH`, goes into `ups`. Then one message from the readers (one batch), if one waits.
/// So an upload (a TCP ACK of a download among them) waits behind one batch of the download at
/// most, and a download behind one batch of uploads. The timers run at every pass.
async fn next_pass<I, U>(
    inbound: &mut mpsc::Receiver<I>,
    up: &mut mpsc::Receiver<U>,
    ups: &mut Vec<U>,
    wake: Instant,
) -> Pass<I> {
    // `try_recv` doesn't count against tokio's task budget, so a pass that only uses it never
    // gives way. Without this, while something always waits, the task would keep its thread,
    // and a reader woken on that thread (its queue had room again) would never run: the
    // download and the server's keep-alive answers would stop.
    tokio::task::coop::consume_budget().await;
    ups.clear();
    while ups.len() < RECV_BATCH {
        match up.try_recv() {
            Ok(packet) => ups.push(packet),
            Err(mpsc::error::TryRecvError::Empty) => break,
            // The next pass says so, after these packets.
            Err(mpsc::error::TryRecvError::Disconnected) if !ups.is_empty() => break,
            Err(mpsc::error::TryRecvError::Disconnected) => return Pass::Closed,
        }
    }
    if !ups.is_empty() {
        return Pass::Work(inbound.try_recv().ok());
    }
    // All three are cancel-safe: a lost race loses nothing.
    tokio::select! {
        biased;
        packet = up.recv() => match packet {
            Some(packet) => {
                ups.push(packet);
                Pass::Work(None)
            }
            None => Pass::Closed,
        },
        // The client holds a sender, so this channel never closes.
        msg = inbound.recv() => Pass::Work(msg),
        () = tokio::time::sleep_until(wake) => Pass::Timer,
    }
}

/// Counts `len` bytes in `window` (when it started, its bytes), which starts again after `time`.
/// Returns its bytes.
fn count_window(window: &mut (Instant, u64), time: Duration, len: usize, now: Instant) -> u64 {
    if now.saturating_duration_since(window.0) >= time {
        *window = (now, 0);
    }
    window.1 = window.1.saturating_add(len as u64);
    window.1
}

/// A bonded or copied packet: it may go on other paths than the active one.
fn is_spread(flags: Flags) -> bool {
    flags.contains(Flags::BONDED) || flags.contains(Flags::TWICE)
}

/// The bytes of `packet` that count against `UPLOAD_HELD_TIME`: none of a small one, which is
/// never dropped for it.
fn bulk_bytes(packet: &[u8], flags: Flags) -> usize {
    if classify(packet, flags) == Class::Interactive { 0 } else { packet.len() }
}

/// Reads a path socket: waits for one datagram, then takes what else is ready without waiting,
/// up to `RECV_BATCH` reads, and hands them over as one batch.
async fn read_path<S: PathSocket>(
    sock: Arc<S>,
    link: usize,
    serial: u64,
    tx: mpsc::Sender<Inbound>,
) {
    let mut buf = vec![0u8; RECV_BUF];
    loop {
        let mut datagrams = Vec::with_capacity(RECV_BATCH);
        let mut got = sock.recv(&mut buf).await;
        let mut reads = 1;
        loop {
            match got {
                Ok(n) => {
                    // Longer than any tunnel datagram: dropped.
                    if let Some(data) = buf.get(..n).filter(|d| d.len() <= MAX_DATAGRAM) {
                        datagrams.push(data.to_vec());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if is_transient(&e) => {}
                Err(error) => {
                    // What came before the error is still handed over.
                    if !datagrams.is_empty() {
                        let _ = tx.send(Inbound::Batch { link, serial, datagrams }).await;
                    }
                    let _ = tx.send(Inbound::Failed { link, serial, error }).await;
                    return;
                }
            }
            if reads >= RECV_BATCH {
                break;
            }
            reads += 1;
            got = sock.try_recv(&mut buf);
        }
        if !datagrams.is_empty() && tx.send(Inbound::Batch { link, serial, datagrams }).await.is_err() {
            return;
        }
    }
}

impl<N: Net> Client<N> {
    fn path_index(&self, link: usize) -> Option<usize> {
        self.paths.iter().position(|p| p.link.id == link)
    }

    fn path(&self, link: usize) -> Option<&Path<N::Socket>> {
        self.paths.iter().find(|p| p.link.id == link)
    }

    /// The index of the path with header id `id`.
    fn index_of_id(&self, id: u8) -> Option<usize> {
        self.paths.iter().position(|p| p.id == id)
    }

    fn active_index(&self) -> Option<usize> {
        self.active.and_then(|a| self.path_index(a))
    }

    // -----------------------------------------------------------------------------------------
    // Timers.
    // -----------------------------------------------------------------------------------------

    fn on_timers(&mut self, now: Instant) {
        if now >= self.next_sync {
            self.next_sync = now + SYNC_EVERY;
            self.sync_links(now);
        }
        self.reopen_sockets(now);

        if let Some(sessions) = self.sessions.as_mut()
            && sessions.drop_expired(now.into_std())
        {
            info!("the tunnel session expired");
            self.lose_session();
            self.set_unavailable(now);
        }

        if let Some(h) = self.handshake.as_ref().filter(|h| now >= h.deadline) {
            debug!("no answer to the tunnel handshake on this path");
            // The next try on this path waits longer.
            let link = h.link;
            if let Some(i) = self.path_index(link) {
                self.paths[i].handshakes_failed = self.paths[i].handshakes_failed.saturating_add(1);
            }
            self.handshake = None;
            self.next_attempt(now);
        }

        self.note_spares(now);
        let mut changed = false;
        let mut died = false;
        for p in &mut self.paths {
            let dead = p.health.is_dead(now);
            if dead != p.was_dead {
                p.was_dead = dead;
                changed = true;
                if dead {
                    died = true;
                    info!(link = %p.link.name, "the tunnel path stopped answering");
                    self.table.report_problem(&p.link);
                } else {
                    info!(link = %p.link.name, "the tunnel path answers again");
                }
            }
        }
        if died {
            self.path_lost();
        }
        if changed || now >= self.next_choose {
            self.next_choose = now + CHOOSE_EVERY;
            self.choose_active(now);
            self.update_paths(now);
        }

        if self.unconfirmed_path_active()
            && now >= self.next_path_active
            && let Some(i) = self.active_index()
        {
            self.send_path_active(i, now);
        }

        if self.hello.as_ref().is_some_and(|h| now >= h.next) {
            self.send_hello(now);
        }
        self.on_multipath_timers(now);
        self.send_due_keepalives(now);

        if self.shared.is_up()
            && self
                .last_valid
                .is_none_or(|t| now.saturating_duration_since(t) >= UNAVAILABLE_AFTER)
        {
            info!("no answer from the tunnel server for 5 s");
            self.set_unavailable(now);
        }

        if self.handshake.is_none() && now >= self.next_round && self.wants_handshake(now) {
            self.tried.clear();
            self.full_round = self.sessions.is_none() || !self.paths.iter().any(|p| p.usable(now));
            self.next_attempt(now);
        }
    }

    /// The 0.8 timers: the multipath tick, the end of a flow, held downloads, paced uploads
    /// and measurements that got no answer.
    fn on_multipath_timers(&mut self, now: Instant) {
        if self.features.is_none() {
            return;
        }
        if self.flowing(now) {
            if now >= self.next_tick {
                self.multipath_tick(now);
            }
        } else if self.flowing_until.take().is_some() {
            // The flow ended: the window shows no shares, and the paths go back to their roles.
            self.shares.clear();
            self.set_up();
        }
        if !self.downloading(now) {
            // The download's reports go with the keep-alives' answers (`on_one_way`).
            self.downloading_until = None;
        }
        if !self.uploading(now) {
            self.uploading_until = None;
        }
        self.reorder.poll(now.into_std(), &mut self.delivered);
        self.deliver();
        if self.queued > 0 {
            self.drain_scheduler(now, now);
        }
        while let Some(at) = self.measures.iter().position(|m| now >= m.deadline) {
            let m = self.measures.swap_remove(at);
            debug!("no answer to a measurement in time");
            let _ = m.reply.send(None);
        }
    }

    /// A new handshake is needed: no session, the session is due for a rekey, or no path
    /// answers any more (the server may have restarted and forgotten the session).
    fn wants_handshake(&self, now: Instant) -> bool {
        match &self.sessions {
            None => true,
            Some(s) => {
                s.current().needs_rekey(now.into_std())
                    || (!self.paths.is_empty() && !self.paths.iter().any(|p| p.usable(now)))
            }
        }
    }

    fn next_wake(&self, now: Instant) -> Instant {
        let mut wake = self.next_sync.min(self.next_choose);
        let mut at = |t: Instant| wake = wake.min(t);
        if let Some(h) = &self.handshake {
            at(h.deadline);
        } else if self.next_round > now {
            at(self.next_round);
        }
        for (i, p) in self.paths.iter().enumerate() {
            match &p.sock {
                Some(_) => {
                    if self.sessions.is_some()
                        && let Some(t) = p.health.next_keepalive(self.role(i, now))
                    {
                        at(t);
                    }
                    if let Some(t) = p.health.dead_at().filter(|_| !p.was_dead) {
                        at(t);
                    }
                }
                None => at(p.reopen_at),
            }
        }
        // Only while up, and only a deadline still to come: once passed (unavailable), it would
        // wake the loop every millisecond.
        if self.shared.is_up()
            && let Some(t) = self.last_valid.map(|t| t + UNAVAILABLE_AFTER).filter(|&t| t > now)
        {
            at(t);
        }
        if self.unconfirmed_path_active() {
            at(self.next_path_active);
        }
        if let Some(h) = &self.hello {
            at(h.next);
        }
        if self.features.is_some() {
            if let Some(until) = self.flowing_until {
                at(until);
                if until > now {
                    at(self.next_tick);
                }
            }
            for until in [self.downloading_until, self.uploading_until].into_iter().flatten() {
                at(until);
            }
            if let Some(t) = self.reorder.next_deadline() {
                at(Instant::from_std(t));
            }
            if self.queued > 0
                && let Some(t) = self.scheduler.next_ready()
            {
                at(Instant::from_std(t));
            }
            for m in &self.measures {
                at(m.deadline);
            }
        }
        // Never spin: anything due now was handled above.
        wake.max(now + Duration::from_millis(1))
    }

    fn role(&self, i: usize, now: Instant) -> Role {
        let p = &self.paths[i];
        let active = Some(p.link.id) == self.active;
        // The active path without a round-trip time is timed too while bonded or copied
        // traffic flows: as the active path it would wait for idle, which a game's steady
        // answers never give, and without a round-trip time it takes no bonded packets or
        // copies once another path has one.
        let timed = self.bonding_ids.contains(&p.id)
            || self.copies.contains(&p.id)
            || (active && p.health.srtt().is_none());
        if self.flowing(now) && timed {
            // A capped path that is not the active one only takes overflow and copies: while
            // none goes over it, it is timed once a second. Being chosen for copies is not
            // enough: with one other line it always is.
            if !active && p.link.data_cap().is_some() && !p.carries(now) {
                Role::Waiting
            } else {
                Role::Bonding
            }
        } else if active && (self.downloading(now) || self.uploading(now)) {
            // A round-trip sample for each download report, also while data comes. And one of
            // the upload's delay for each report of the server.
            Role::Bonding
        } else if active {
            Role::Active
        } else {
            Role::Standby {
                capped: p.link.data_cap().is_some(),
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Links and sockets.
    // -----------------------------------------------------------------------------------------

    /// One path per present link with an IPv4 address.
    fn sync_links(&mut self, now: Instant) {
        let links = self.table.links();
        let wanted = |p: &Path<N::Socket>| {
            links
                .iter()
                .any(|l| l.id == p.link.id && l.is_present() && l.addrs().v4 == Some(p.local))
        };
        let before = self.paths.len();
        self.paths.retain(|p| {
            let keep = wanted(p);
            if !keep {
                info!(link = %p.link.name, "the tunnel path is gone");
            }
            keep
        });
        if self.paths.len() != before {
            if self.active.is_some_and(|a| self.path(a).is_none()) {
                self.active = None;
            }
            self.next_choose = now;
            self.path_lost();
        }
        for link in links {
            let Some(local) = link.addrs().v4.filter(|_| link.is_present()) else {
                continue;
            };
            if self.path(link.id).is_some() {
                continue;
            }
            let Some(id) = (0..=u8::MAX).find(|id| self.paths.iter().all(|p| p.id != *id)) else {
                continue;
            };
            debug!(link = %link.name, "new tunnel path");
            self.paths.push(Path {
                link,
                id,
                local,
                sock: None,
                serial: 0,
                _reader: None,
                health: Health::default(),
                reopen_at: now,
                no_buffers_since: None,
                no_buffers_said: None,
                was_dead: false,
                handshakes_failed: 0,
                rtts: RttSamples::default(),
                owds: OneWaySamples::default(),
                carried: 0,
                last_spread: None,
            });
            self.next_choose = now;
        }
    }

    fn reopen_sockets(&mut self, now: Instant) {
        for i in 0..self.paths.len() {
            if self.paths[i].sock.is_none() && now >= self.paths[i].reopen_at {
                self.open_socket(i, now);
            }
        }
    }

    fn open_socket(&mut self, i: usize, now: Instant) {
        let server = self.params.server;
        let p = &mut self.paths[i];
        match self.net.open(p.local, server) {
            Ok(sock) => {
                let sock = Arc::new(sock);
                self.generation += 1;
                let serial = self.generation;
                let reader = tokio::spawn(read_path(
                    sock.clone(),
                    p.link.id,
                    serial,
                    self.inbound.clone(),
                ));
                p.sock = Some(sock);
                p.serial = serial;
                p._reader = Some(AbortOnDrop(reader));
                p.health = Health::default();
                p.was_dead = false;
            }
            Err(e) => {
                debug!(link = %p.link.name, error = %e, "cannot open a tunnel socket");
                p.reopen_at = now + REOPEN_AFTER;
            }
        }
    }

    /// Closes a broken socket. It is opened again after `REOPEN_AFTER`.
    fn fail_socket(&mut self, i: usize, now: Instant, during: &'static str, e: &io::Error) {
        let p = &mut self.paths[i];
        info!(link = %p.link.name, during, error = %e, "a tunnel socket failed; opening it again");
        p.sock = None;
        p._reader = None;
        p.reopen_at = now + REOPEN_AFTER;
        self.next_choose = now;
        self.path_lost();
    }

    /// Sends `self.out` on path `i`. A datagram lost to a full buffer counts like one lost on
    /// the way: the path is not marked broken and nothing waits for an answer to it.
    fn send_out(&mut self, i: usize, now: Instant) -> Sent {
        let Some(sock) = self.paths[i].sock.clone() else {
            return Sent::NoSocket;
        };
        match sock.try_send(&self.out) {
            Ok(()) => {
                let p = &mut self.paths[i];
                p.no_buffers_since = None;
                p.link.add_up(self.out.len() as u64);
                p.health.on_send(now);
                p.carried = p.carried.saturating_add(self.out.len() as u64);
                if self.features.is_some()
                    && let Ok((h, _)) = Header::parse_flagged(&self.out)
                    && !matches!(h.kind, Kind::HandshakeInit | Kind::HandshakeResp)
                {
                    self.sent_log.on_sent(h.session, p.id, h.counter);
                }
                Sent::Yes
            }
            Err(e) if is_transient(&e) => {
                debug!(error = %e, "a tunnel datagram was not sent");
                Sent::Lost
            }
            // Often all links at once, so closing the sockets would take the whole tunnel down.
            Err(e) if is_out_of_buffers(&e) => {
                let p = &mut self.paths[i];
                let since = *p.no_buffers_since.get_or_insert(now);
                if now < since + NO_BUFFERS_FOR {
                    if p.no_buffers_said.is_none_or(|t| now >= t + NO_BUFFERS_SAID_EVERY) {
                        p.no_buffers_said = Some(now);
                        info!(link = %p.link.name, "Windows has no buffers for a tunnel datagram: it is lost");
                    }
                    return Sent::Lost;
                }
                self.fail_socket(i, now, "send", &e);
                Sent::NoSocket
            }
            Err(e) => {
                self.fail_socket(i, now, "send", &e);
                Sent::NoSocket
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Paths.
    // -----------------------------------------------------------------------------------------

    /// Picks the active path: the link `LinkTable::tunnel_path` wants, while its path answers;
    /// else the best path that answers. With none, the active path stays.
    fn choose_active(&mut self, now: Instant) {
        let usable = |id: usize| self.path(id).is_some_and(|p| p.usable(now));
        let current = self.active.filter(|&id| usable(id));
        let wanted = self
            .table
            .tunnel_path(current)
            .map(|l| l.id)
            .filter(|&id| usable(id));
        let chosen = wanted
            .or_else(|| {
                self.paths
                    .iter()
                    .filter(|p| p.usable(now))
                    .min_by(|a, b| fallback_order(&a.link, &b.link))
                    .map(|p| p.link.id)
            })
            .or(self.active)
            .or_else(|| self.paths.iter().find(|p| p.sock.is_some()).map(|p| p.link.id));
        if chosen != self.active {
            self.switch_to(chosen, now);
        }
    }

    /// Tells each path whether it is in no use at all. Before a session no path is: the handshake
    /// tries them in turn, and one that did not answer in time comes last.
    fn note_spares(&mut self, now: Instant) {
        for i in 0..self.paths.len() {
            let spare = self.sessions.is_some() && matches!(self.role(i, now), Role::Standby { .. });
            self.paths[i].health.set_spare(spare);
        }
    }

    fn switch_to(&mut self, link: Option<usize>, now: Instant) {
        self.active = link;
        self.note_spares(now);
        let Some(i) = link.and_then(|l| self.path_index(l)) else {
            return;
        };
        info!(link = %self.paths[i].link.name, "the tunnel now uses this path");
        self.need_path_active(now);
        self.send_path_active(i, now);
        self.update_paths(now);
        if self.shared.is_up() {
            self.set_up();
        }
    }

    /// Tells the server to send on path `i`, and keeps telling it until data from the server
    /// arrives on that path: one lost `PathActive` would leave the downstream on the old path.
    fn send_path_active(&mut self, i: usize, now: Instant) {
        let id = self.paths[i].id;
        if self.seal(Kind::PathActive, id, &[id]) {
            self.send_out(i, now);
        }
        // Every 250 ms for the first 2 s, then every second. An idle tunnel (no data from the
        // server) never confirms, so it costs one small datagram a second.
        let every = if now.saturating_duration_since(self.path_active_since) < PATH_ACTIVE_FAST_FOR {
            KEEPALIVE_ACTIVE
        } else {
            PATH_ACTIVE_SLOW
        };
        self.next_path_active = now + every;
    }

    /// The server must learn of a new active path (a switch, a handshake, or its data on
    /// another path): start the repeats.
    fn need_path_active(&mut self, now: Instant) {
        self.path_confirmed = false;
        self.path_active_since = now;
        self.next_path_active = now;
    }

    fn unconfirmed_path_active(&self) -> bool {
        !self.path_confirmed && self.sessions.is_some() && self.active.is_some()
    }

    /// Sends a keep-alive on each path that is due one.
    fn send_due_keepalives(&mut self, now: Instant) {
        if self.sessions.is_none() {
            return;
        }
        for i in 0..self.paths.len() {
            let role = self.role(i, now);
            if self.paths[i].sock.is_some() && self.paths[i].health.keepalive_due(role, now) {
                self.send_keepalive(i, now);
            }
        }
    }

    fn send_keepalive(&mut self, i: usize, now: Instant) {
        // The payload is our send time; the server sends it back, which gives the RTT.
        let stamp = now.saturating_duration_since(self.epoch).as_nanos();
        let stamp = u64::try_from(stamp).unwrap_or(u64::MAX).to_be_bytes();
        let id = self.paths[i].id;
        // Only a keep-alive that left the socket waits for an answer (`send_out` tells
        // `Health::on_send`); one refused by a full buffer never makes the path dead.
        self.paths[i].health.note_keepalive(now);
        if self.seal(Kind::Keepalive, id, &stamp) {
            self.send_out(i, now);
        }
    }

    /// Seals into `self.out`. False without a session.
    fn seal(&mut self, kind: Kind, path: u8, payload: &[u8]) -> bool {
        self.seal_flagged(kind, path, Flags::NONE, payload)
    }

    /// Seals into `self.out` with header flags. Without flags the bytes are 0.7.1's. False
    /// without a session.
    fn seal_flagged(&mut self, kind: Kind, path: u8, flags: Flags, payload: &[u8]) -> bool {
        let Some(sessions) = self.sessions.as_mut() else {
            return false;
        };
        let sealed = if flags == Flags::NONE {
            sessions.seal(kind, path, payload, &mut self.out)
        } else {
            sessions.sealer().seal_flagged(kind, path, flags, payload, &mut self.out)
        };
        match sealed {
            Ok(()) => true,
            Err(e) => {
                debug!(error = %e, "could not seal a tunnel datagram");
                false
            }
        }
    }

    /// Seals `control` and sends it on path `i`. True when it left the socket.
    fn send_control(&mut self, i: usize, control: &Control, now: Instant) -> bool {
        let mut payload = std::mem::take(&mut self.control);
        payload.clear();
        control.encode(&mut payload);
        let id = self.paths[i].id;
        let sent = self.seal(Kind::Control, id, &payload) && self.send_out(i, now) == Sent::Yes;
        self.control = payload;
        sent
    }

    // -----------------------------------------------------------------------------------------
    // Handshakes.
    // -----------------------------------------------------------------------------------------

    /// Starts a handshake on the next path of this round: paths that answer first, then in
    /// the order of `fallback_order` (home before the phone). With none left, the round failed.
    fn next_attempt(&mut self, now: Instant) {
        loop {
            let mut candidates: Vec<&Path<N::Socket>> = self
                .paths
                .iter()
                .filter(|p| p.sock.is_some() && !self.tried.contains(&p.link.id))
                .collect();
            candidates.sort_by(|a, b| {
                a.usable(now)
                    .cmp(&b.usable(now))
                    .reverse()
                    .then_with(|| fallback_order(&a.link, &b.link))
            });
            let Some(link) = candidates.first().map(|p| p.link.id) else {
                self.round_failed(now);
                return;
            };
            self.tried.push(link);
            let Some(i) = self.path_index(link) else {
                continue;
            };
            // A fresh init every time: the server drops a copy of an init it has seen.
            let (init, msg) = match Initiator::new(
                &self.params.keypair,
                &self.params.server_key,
                now.into_std(),
            ) {
                Ok(started) => started,
                Err(e) => {
                    warn!(error = %e, "cannot start a tunnel handshake");
                    self.round_failed(now);
                    return;
                }
            };
            self.out.clear();
            self.out.extend_from_slice(&msg);
            // A lost init is waited for like one lost on the way; only a broken socket moves on.
            if self.send_out(i, now) != Sent::NoSocket {
                self.handshake = Some(Handshake {
                    init,
                    link,
                    deadline: now + handshake_wait(self.paths[i].handshakes_failed),
                });
                return;
            }
        }
    }

    fn round_failed(&mut self, now: Instant) {
        self.handshake = None;
        self.next_round = now + self.backoff;
        info!(
            retry_in_s = self.backoff.as_secs(),
            "the tunnel handshake failed"
        );
        self.backoff = (self.backoff * 2).min(BACKOFF_MAX);
        // A failed rekey while the session still works changes nothing yet.
        let working = self.sessions.is_some()
            && self.shared.is_up()
            && self.paths.iter().any(|p| p.usable(now));
        if !working {
            self.set_unavailable(now);
        }
    }

    fn on_handshake_resp(&mut self, i: usize, datagram: &[u8], now: Instant) {
        let link = self.paths[i].link.id;
        let Some(hs) = self.handshake.as_mut().filter(|h| h.link == link) else {
            debug!("dropped a handshake response: no handshake on this path");
            return;
        };
        // A wrong response leaves the attempt as it was: keep waiting for the real one.
        let session = match hs.init.try_finish(datagram) {
            Ok(session) => session,
            Err(e) => {
                debug!(error = %e, "dropped a handshake response");
                return;
            }
        };
        self.handshake = None;
        let mut waiting = Vec::new();
        let full = self.full_round || self.sessions.is_none();
        match self.sessions.as_mut() {
            Some(sessions) => sessions.rotate(session),
            None => self.sessions = Some(Rotating::new(session)),
        }
        if full {
            // A new client state on the server (no session, or no path answered: it may have
            // restarted as another version), so the features are asked again. Until it
            // answers, 0.7.1's behaviour.
            waiting = self.take_held();
            self.reset_multipath();
            self.features = None;
            self.hello_unanswered = false;
            self.shared.set_features(Features::default());
        }
        self.paths[i].health.on_valid();
        self.paths[i].handshakes_failed = 0;
        self.last_valid = Some(now);
        self.backoff = BACKOFF_FIRST;
        self.next_round = now;
        debug!(link = %self.paths[i].link.name, "tunnel handshake done");
        // The answering path is used unless the active one still works.
        let keep = self.active.filter(|&a| self.path(a).is_some_and(|p| p.usable(now)));
        self.active = Some(keep.unwrap_or(link));
        self.note_spares(now);
        // A new client state on the server forgets all paths, so name the active one at once.
        if let Some(a) = self.active_index() {
            self.need_path_active(now);
            self.send_path_active(a, now);
        }
        // Every new session gets a Hello: the server sends flags only in a session it has one
        // in. Features already found stay until every try of this one went unanswered.
        self.answered = None;
        self.hello = Some(HelloTry {
            sent: 0,
            next: now,
            silent: false,
            heard: false,
        });
        self.send_hello(now);
        self.update_paths(now);
        self.set_up();
        self.send_held(waiting, now);
    }

    /// Sends the `Hello` of this session on the active path. After `HELLO_TRIES` sends it gives
    /// up: the features go then, also those found in an earlier session, unless the server showed
    /// that it has the `Hello`. It still asks every `HELLO_AGAIN`.
    fn send_hello(&mut self, now: Instant) {
        let Some(h) = self.hello.as_mut() else {
            return;
        };
        if !h.silent && h.sent >= HELLO_TRIES {
            h.silent = true;
            h.next = now + HELLO_AGAIN;
            if h.heard {
                return;
            }
            let waiting = self.take_held();
            if self.features.take().is_some() {
                // Found in an earlier session, but not answered in this one: the server came
                // back as 0.7 just before the rekey. It must not get flags.
                self.reset_multipath();
                self.shared.set_features(Features::default());
            }
            self.send_held(waiting, now);
            if !self.hello_unanswered {
                info!("the tunnel server does not answer Hello: no bonding, send twice or measuring");
                // Settled: the window may now say that the server lacks the features.
                self.hello_unanswered = true;
            }
            self.set_up();
            return;
        }
        if h.silent {
            h.next = now + HELLO_AGAIN;
        } else {
            h.sent += 1;
            h.next = now + HELLO_EVERY;
        }
        if let Some(i) = self.active_index() {
            let features = self.offered();
            self.send_control(i, &Control::Hello { features }, now);
        }
    }

    /// The features this PC offers in its `Hello`: all of 0.9's, but `PRIORITY` only with
    /// priority on (the server then holds downloads by their delay, and paces bonded ones at
    /// the speed that each path delivers).
    fn offered(&self) -> Features {
        if self.options.priority {
            Features::ALL_09
        } else {
            Features::ALL_09.without(Features::PRIORITY)
        }
    }

    /// No session any more: everything of the 0.8 state that belongs to it goes.
    fn lose_session(&mut self) {
        self.sessions = None;
        self.hello = None;
        self.reset_multipath();
    }

    /// Forgets the multipath state. Held downloads go out; queued uploads are dropped, like on
    /// a link that went down (but see `take_held`); waiting measurements get `None`.
    fn reset_multipath(&mut self) {
        self.reorder.stop(&mut self.delivered);
        self.deliver();
        self.scheduler = Scheduler::new(self.options.priority);
        self.queued = 0;
        self.held_plain = 0;
        self.held_spread = 0;
        self.backlog_plain = HeldQueue::default();
        self.backlog_spread = HeldQueue::default();
        self.sent_log = SentLog::new();
        self.down = DownCounts::default();
        self.shares.clear();
        self.flowing_until = None;
        self.downloading_until = None;
        self.download_window.1 = 0;
        self.uploading_until = None;
        self.upload_window.1 = 0;
        self.plan = None;
        self.plan_again = 0;
        self.bonding_ids.clear();
        self.copies.clear();
        // The server may have restarted: its stamps count from a new start.
        for p in &mut self.paths {
            p.owds = OneWaySamples::default();
        }
        for m in self.measures.drain(..) {
            let _ = m.reply.send(None);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Datagrams.
    // -----------------------------------------------------------------------------------------

    fn on_inbound(&mut self, msg: Inbound) {
        let now = Instant::now();
        match msg {
            Inbound::Failed { link, serial, error } => {
                if let Some(i) = self.path_index(link).filter(|&i| self.paths[i].serial == serial) {
                    self.fail_socket(i, now, "receive", &error);
                }
            }
            Inbound::Batch { link, serial, datagrams } => {
                // Looked up once: only `sync_links` (in the timers) adds or removes paths, and
                // only a reopened socket gets a new serial.
                let Some(i) = self.path_index(link).filter(|&i| self.paths[i].serial == serial) else {
                    return;
                };
                // Once the session is gone (it expired in this batch, or there is none), the
                // rest of the batch is not opened. A handshake answer in it still counts.
                let mut no_session = 0usize;
                for data in &datagrams {
                    if !self.on_datagram(i, data, now) {
                        no_session += 1;
                    }
                }
                if no_session > 0 {
                    debug!(count = no_session, "dropped tunnel datagrams: no session");
                }
                self.deliver();
            }
        }
    }

    /// Handles one datagram. `false`: it was dropped because there is no session (the caller
    /// logs those once per batch).
    fn on_datagram(&mut self, i: usize, data: &[u8], now: Instant) -> bool {
        let p = &mut self.paths[i];
        p.link.add_down(data.len() as u64);
        p.carried = p.carried.saturating_add(data.len() as u64);
        // Flags only once the server answered Hello: before, a datagram with flags is refused
        // as 0.7.1 refused it.
        let flags_ok = self.features.is_some();
        let parsed = if flags_ok {
            Header::parse_flagged(data)
        } else {
            Header::parse(data)
        };
        match parsed {
            Ok((h, _)) if h.kind == Kind::HandshakeResp => {
                self.on_handshake_resp(i, data, now);
            }
            Ok((h, _)) if h.kind == Kind::HandshakeInit => {
                debug!("dropped a handshake init: the client never answers one");
            }
            // Before the answer to Hello, as 0.7 dropped the unknown kind: unopened, unless it
            // may be the answer itself.
            Ok((h, _)) if h.kind == Kind::Control && !flags_ok && data.len() != HELLO_LEN => {
                debug!("dropped a control message unopened: the server has not answered Hello");
            }
            Ok(_) => return self.on_transport(i, data, now),
            Err(e) => debug!(error = %e, "dropped a tunnel datagram"),
        }
        true
    }

    /// Opens a datagram of the session and acts on it. `false`: dropped, there is no session.
    fn on_transport(&mut self, i: usize, datagram: &[u8], now: Instant) -> bool {
        let Some(sessions) = self.sessions.as_mut() else {
            return false;
        };
        if sessions.drop_expired(now.into_std()) {
            info!("the tunnel session expired");
            self.lose_session();
            self.set_unavailable(now);
            return true;
        }
        let flags_ok = self.features.is_some();
        let opened = match sessions.open_flagged(datagram, &mut self.plain, flags_ok) {
            Ok(opened) => opened,
            Err(SessionError::Replayed) if flags_ok => {
                // The second copy of a send-twice datagram comes here too: it counts on the
                // path it came on.
                if let Ok((h, _)) = Header::parse_flagged(datagram)
                    && h.flags.contains(Flags::COPY)
                {
                    let id = self.paths[i].id;
                    // It went over this path too, but only if it is proven to be that copy: anyone
                    // can send a counter again, and the phone would be checked 10 times a second.
                    if self.down.count_second_copy(h.session, h.counter, datagram, id, now.into_std()) {
                        self.paths[i].last_spread = Some(now);
                    }
                }
                debug!("dropped a tunnel datagram: a replay or the second copy");
                return true;
            }
            Err(e) => {
                debug!(error = %e, "dropped a tunnel datagram");
                return true;
            }
        };
        let sending = sessions.sending().id();
        let id = self.paths[i].id;
        self.paths[i].health.on_valid();
        self.last_valid = Some(now);
        if opened.flags != Flags::NONE && opened.session == sending {
            // The server sends flags only in a session it has a Hello in. So it has this one,
            // also when every answer was lost. It is still asked: only its answer says which
            // features it has now (since the rekey it may be another version).
            if let Some(h) = self.hello.as_mut() {
                h.heard = true;
            }
        }
        let spread = opened.flags.contains(Flags::BONDED)
            || opened.flags.contains(Flags::COPY)
            || opened.flags.contains(Flags::TWICE);
        if flags_ok && opened.session == sending {
            self.down.count(opened.session, id, datagram.len(), opened.counter, now.into_std());
            if opened.flags.contains(Flags::COPY) {
                self.down.remember_copy(opened.counter, datagram, id);
            }
        }
        match opened.kind {
            Kind::Data => {
                self.paths[i].health.on_traffic(now);
                // Data on the active path confirms the server uses it. Data on another path
                // means it does not (a `PathActive` was lost): tell it again. Bonded data and
                // copies come on other paths by design.
                if spread {
                    self.paths[i].last_spread = Some(now);
                    self.note_flowing(now);
                } else if Some(self.paths[i].link.id) == self.active {
                    self.path_confirmed = true;
                    self.note_download(datagram.len(), now);
                } else if self.path_confirmed {
                    self.need_path_active(now);
                }
                // Counted here: these bytes crossed the wire, even if the queue below drops them.
                self.shared.bytes.add_down(self.plain.len() as u64);
                if flags_ok {
                    let packet = self.plain.clone();
                    self.reorder.push(&opened, id, packet, now.into_std(), &mut self.delivered);
                    self.to_adapter.mark(&self.delivered, self.reorder.waited());
                } else {
                    self.to_adapter.send(self.plain.clone(), false);
                    self.note_counter(opened.session, opened.counter, id, now);
                }
            }
            Kind::Keepalive => {
                self.note_counter(opened.session, opened.counter, id, now);
                if let Some((stamp, server_us)) = keepalive::read(&self.plain) {
                    let sent = self.epoch + Duration::from_nanos(stamp);
                    if sent <= now {
                        self.paths[i].health.on_rtt(now - sent);
                        self.paths[i].rtts.add(now - sent, now.into_std());
                    }
                    if let Some(server_us) = server_us {
                        self.on_one_way(i, server_us, now);
                    }
                }
            }
            Kind::Control => {
                self.note_counter(opened.session, opened.counter, id, now);
                self.on_control(opened.session, now);
            }
            Kind::PathActive | Kind::HandshakeInit | Kind::HandshakeResp => {
                self.note_counter(opened.session, opened.counter, id, now);
            }
        }
        let up = self.shared.is_up();
        if !up || (opened.kind == Kind::Keepalive && Some(self.paths[i].link.id) == self.active) {
            self.set_up();
        }
        true
    }

    /// A counter whose datagram, received on path `id`, gave the reorder buffer no packet fills its
    /// gap there. Also before the server answered Hello: what comes on a faster path than the
    /// answer must not leave a gap for bonded packets to wait for. Until then the buffer holds
    /// nothing.
    fn note_counter(&mut self, session: u32, counter: u64, id: u8, now: Instant) {
        self.reorder.note(session, counter, id, now.into_std(), &mut self.delivered);
        self.to_adapter.mark(&self.delivered, self.reorder.waited());
    }

    /// Hands what the reorder buffer let out to the adapter.
    fn deliver(&mut self) {
        self.to_adapter.deliver(&mut self.delivered, self.reorder.waited());
    }

    /// The control message in `self.plain`, of `session`.
    fn on_control(&mut self, session: u32, now: Instant) {
        let control = match Control::decode(&self.plain) {
            Ok(control) => control,
            Err(e) => {
                debug!(error = %e, "dropped a control message");
                return;
            }
        };
        match control {
            // An answer to an earlier session's Hello can still come after a new handshake. The
            // server may be another version by now, and this session's Hello still needs its
            // own answer.
            Control::Hello { .. } if self.sessions.as_ref().is_none_or(|s| s.sending().id() != session) => {
                debug!("ignored an answer to the Hello of an earlier session");
            }
            Control::Hello { features } => self.on_hello(features, session, now),
            _ if self.features.is_none() => {
                debug!("dropped a control message: the server has not answered Hello");
            }
            Control::PathReport(entries) => {
                for e in &entries {
                    let interval = self.sent_log.on_report(session, e);
                    self.on_interval(e.path, interval, false, now);
                }
            }
            Control::TimedReport(entries) if self.timed() => {
                for e in &entries {
                    let interval = self.sent_log.on_timed_report(session, e);
                    self.on_interval(e.entry.path, interval, self.holds_uploads(), now);
                }
            }
            Control::MeasureResult { id, rtt_us } => {
                match self.measures.iter().position(|m| m.id == id) {
                    Some(at) => {
                        let m = self.measures.swap_remove(at);
                        let _ = m.reply.send(rtt_us.map(|us| Duration::from_micros(u64::from(us))));
                    }
                    None => debug!("ignored a measure result: nothing waits for it"),
                }
            }
            Control::PathPlan(_) | Control::MeasureRequest { .. } => {
                debug!("ignored a control message that only the PC sends");
            }
            Control::TimedReport(_) => {
                debug!("dropped a timed path report: the server did not offer them");
            }
        }
    }

    /// What a report of the server says about our uploads on `path`, if anything: for its rate,
    /// and its limit. `rise_known`: the server timed the queue. Then our round trips are left
    /// out: a download's queue makes them longer too.
    fn on_interval(&mut self, path: u8, interval: Option<ReportInterval>, rise_known: bool, now: Instant) {
        let Some(mut interval) = interval else {
            return;
        };
        let at = now.into_std();
        if !rise_known {
            // The server cannot time the queue; our keep-alives can.
            let since = at.checked_sub(UP_RISE_WINDOW).unwrap_or(at);
            let own = self.index_of_id(path).map_or(0, |i| self.paths[i].rtts.rise_us(since, at));
            interval.owd_rise_us = interval.owd_rise_us.max(own);
        }
        self.scheduler.on_report(path, &interval, at);
    }

    /// True when the server offered reports with times (`TIMED`), and this PC did too.
    fn timed(&self) -> bool {
        self.features.is_some_and(|f| f.contains(Features::TIMED))
    }

    /// True when the server times our uploads and reports the plain ones too (0.9, priority on):
    /// then a path's delay limit holds them just under the line's speed.
    fn holds_uploads(&self) -> bool {
        let both = Features::TIMED.union(Features::PRIORITY);
        self.features.is_some_and(|f| f.contains(both))
    }

    /// The server's `Hello`, an answer in `session`, sets the features. After a rekey they are
    /// mostly the same, and nothing changes. When they are not, the server is another version
    /// now, and everything that was learned with the one before starts over.
    ///
    /// Only the first answer in a session counts. Its server stays the same version, and one that
    /// sends other features again and again must not start this over, or fill the log.
    fn on_hello(&mut self, features: Features, session: u32, now: Instant) {
        if self.answered == Some(session) {
            return;
        }
        self.hello = None;
        // Also after the tries: the server does answer.
        self.hello_unanswered = false;
        self.answered = Some(session);
        // Only what this PC offered: a server answers with all it has.
        let features = features.intersection(self.offered());
        if self.features == Some(features) {
            return;
        }
        let waiting = self.take_held();
        if self.features.is_some() {
            self.reset_multipath();
        }
        info!(features = features.0, "the tunnel server answered Hello");
        self.features = Some(features);
        self.shared.set_features(features);
        self.update_paths(now);
        self.set_up();
        self.send_held(waiting, now);
    }

    // -----------------------------------------------------------------------------------------
    // Uploads.
    // -----------------------------------------------------------------------------------------

    fn on_up(&mut self, item: Up) {
        match item {
            Up::Packet { data, t } => self.on_packet(data, t),
            Up::Measure { addr, reply } => self.on_measure(addr, reply),
        }
    }

    /// The header flags for a packet treated as `t`: none without the server's features.
    fn flags_for(&self, t: Treatment) -> Flags {
        let Some(features) = self.features else {
            return Flags::NONE;
        };
        let mut flags = Flags::NONE;
        if t.twice && features.contains(Features::TWICE) {
            flags = flags.union(Flags::TWICE);
        }
        if t.bonded && features.contains(Features::BONDING) {
            flags = flags.union(Flags::BONDED);
        }
        if t.game && self.options.priority {
            flags = flags.union(Flags::INTERACTIVE);
        }
        flags
    }

    fn on_packet(&mut self, packet: Vec<u8>, t: Treatment) {
        let now = Instant::now();
        if packet.len() > MAX_INNER {
            debug!(len = packet.len(), "dropped a packet: too long for the tunnel");
            return;
        }
        let Some(i) = self.active_index() else {
            return;
        };
        let flags = self.flags_for(t);
        let spread = is_spread(flags);
        if spread {
            self.note_flowing(now);
        } else {
            self.note_upload(packet.len(), now);
        }
        let id = self.paths[i].id;
        // While packets wait in the scheduler, the others queue there too, so a flow keeps its
        // order.
        if spread || self.queued > 0 || self.scheduler.limit_binds(id, now.into_std()) {
            let mut bytes = bulk_bytes(&packet, flags);
            // Plain bulk has a queue of its own there while a limit may hold it.
            let queued = if spread || !self.holds_uploads() {
                self.scheduler.enqueue(packet, flags, now.into_std())
            } else {
                self.scheduler.enqueue_plain(packet, flags, now.into_std())
            };
            if queued {
                self.queued += 1;
                *self.held(spread) += bytes;
            } else {
                bytes = 0;
                debug!("dropped a packet: the tunnel's queue is full");
            }
            self.drain_scheduler(now, now);
            self.trim_held((spread, bytes), now);
            return;
        }
        self.send_plain(i, flags, &packet, now);
    }

    /// Sends a plain packet on path `i`, the active one, past the scheduler's queues.
    fn send_plain(&mut self, i: usize, flags: Flags, packet: &[u8], now: Instant) {
        let id = self.paths[i].id;
        if self.seal_flagged(Kind::Data, id, flags, packet) && self.send_out(i, now) == Sent::Yes {
            self.scheduler.charge_plain(id, packet.len(), 1, now.into_std());
            self.shared.bytes.add_up(packet.len() as u64);
        }
    }

    /// The bytes that wait, of the bonded or copied bulk packets (`spread`) or of the plain ones.
    fn held(&mut self, spread: bool) -> &mut usize {
        if spread { &mut self.held_spread } else { &mut self.held_plain }
    }

    /// While limits hold uploads: drops bulk packets of each kind when more than
    /// `UPLOAD_HELD_TIME` or `SPREAD_HELD_TIME` of them stay. One may always wait, and small ones
    /// are never dropped for it. `new`: the packet that just came, if it is bulk: its kind (as in
    /// `held`) and its bytes.
    fn trim_held(&mut self, new: (bool, usize), now: Instant) {
        let at = now.into_std();
        let active = self.active_index().map(|i| self.paths[i].id);
        let plain = active.filter(|&id| self.scheduler.limit_binds(id, at));
        let plain = plain.and_then(|id| self.scheduler.limit_bps(id));
        let one_path = self.bonding_ids.len() < 2;
        let spread_time = if one_path { UPLOAD_HELD_TIME } else { SPREAD_HELD_TIME };
        let bonded = self.scheduler.bonded_limit_bps(at);
        for (spread, limit, time) in [(false, plain, UPLOAD_HELD_TIME), (true, bonded, spread_time)] {
            let waiting = *self.held(spread);
            let backlog = if spread { &mut self.backlog_spread } else { &mut self.backlog_plain };
            let Some(limit) = limit else {
                *backlog = HeldQueue::default();
                continue;
            };
            let new = if new.0 == spread { new.1 } else { 0 };
            let allowed = (limit as f64 / 8.0 * time.as_secs_f64()) as usize;
            let most = waiting - backlog.excess(waiting, new, limit, allowed, at);
            if waiting > 0 {
                let bonding = spread && !self.bonding_ids.is_empty();
                for &id in if bonding { &self.bonding_ids } else { active.as_slice() } {
                    self.scheduler.note_held(id, waiting > new);
                }
            }
            while *self.held(spread) > most.max(MAX_INNER) {
                let dropped = if spread && !one_path {
                    self.scheduler.drop_newest_bonded()
                } else {
                    self.scheduler.drop_oldest(!spread, at)
                };
                let Some((packet, flags)) = dropped else {
                    break;
                };
                debug!("dropped a packet held back by the upload limit");
                self.let_go(&packet, flags);
            }
        }
    }

    /// `packet` waits no more.
    fn let_go(&mut self, packet: &[u8], flags: Flags) {
        self.queued -= 1;
        let held = self.held(is_spread(flags));
        *held = held.saturating_sub(bulk_bytes(packet, flags));
    }

    /// With uploads that the limit holds: takes out all that waits in the scheduler, before the
    /// features change. `send_held` sends it after that, so nothing is lost or left behind.
    fn take_held(&mut self) -> Vec<Vec<u8>> {
        if !self.holds_uploads() {
            return Vec::new();
        }
        self.queued = 0;
        self.held_plain = 0;
        self.held_spread = 0;
        self.scheduler.take_waiting().into_iter().map(|(packet, _)| packet).collect()
    }

    /// Sends what `take_held` took on the active path, without flags: the server may not know
    /// them any more.
    fn send_held(&mut self, waiting: Vec<Vec<u8>>, now: Instant) {
        for packet in waiting {
            if let Some(i) = self.active_index() {
                self.send_plain(i, Flags::NONE, &packet, now);
            }
        }
    }

    /// While a limit holds uploads: sends what could have gone since the last pass, each packet
    /// counted at the time it could have. Without it a loop that wakes up late would send only
    /// what the limit has saved up for 5 ms, and the upload would be far too slow. The
    /// keep-alives go first: behind this burst they would show a queue that is gone soon, and the
    /// limit would fall. It runs in every pass, so it asks for the time only when packets wait.
    fn catch_up(&mut self) {
        if self.queued == 0 {
            return;
        }
        let now = Instant::now();
        let limited = |c: &Self| {
            let active = c.active_index().map(|i| c.paths[i].id);
            active.is_some_and(|id| c.scheduler.limit_binds(id, now.into_std()))
        };
        if !limited(self) {
            return;
        }
        self.send_due_keepalives(now);
        let mut at = now.checked_sub(CATCH_UP).unwrap_or(now);
        while self.queued > 0 && limited(self) {
            let Some(next) = self.scheduler.next_ready().map(Instant::from_std).filter(|&t| t < now) else {
                return;
            };
            let before = self.queued;
            at = at.max(next);
            self.drain_scheduler(at, now);
            if self.queued == before {
                return;
            }
        }
    }

    /// Sends what the scheduler lets go at `at`: now, or a little earlier (`catch_up`).
    fn drain_scheduler(&mut self, at: Instant, now: Instant) {
        while self.queued > 0 {
            let Some((packet, flags, route)) = self.scheduler.dequeue(at.into_std()) else {
                break;
            };
            self.let_go(&packet, flags);
            let spread = is_spread(flags);
            let targets: Vec<usize> = match route {
                Route::One(a) => self.index_of_id(a).into_iter().collect(),
                Route::Twice(a, b) => [a, b].into_iter().filter_map(|id| self.index_of_id(id)).collect(),
            };
            let Some(&first) = targets.first() else {
                continue;
            };
            // A copy is sealed once: the same datagram goes on both paths.
            let flags = if targets.len() > 1 { flags.union(Flags::COPY) } else { flags };
            let id = self.paths[first].id;
            if !self.seal_flagged(Kind::Data, id, flags, &packet) {
                continue;
            }
            let mut sent = false;
            for i in targets {
                if self.send_out(i, now) == Sent::Yes {
                    sent = true;
                    if spread {
                        self.paths[i].last_spread = Some(now);
                    }
                }
            }
            if sent {
                self.shared.bytes.add_up(packet.len() as u64);
            }
        }
    }

    fn on_measure(&mut self, addr: Ipv4Addr, reply: oneshot::Sender<Option<Duration>>) {
        let now = Instant::now();
        let offered = self.features.is_some_and(|f| f.contains(Features::MEASURE));
        let room = self.measures.len() < MAX_MEASURES;
        let Some(i) = self.active_index().filter(|_| offered && room && !is_never_tunnelled(addr)) else {
            let _ = reply.send(None);
            return;
        };
        let id = self.next_measure;
        self.next_measure = self.next_measure.wrapping_add(1);
        if self.send_control(i, &Control::MeasureRequest { id, addr }, now) {
            self.measures.push(Measure {
                id,
                reply,
                deadline: now + MEASURE_WAIT,
            });
        } else {
            let _ = reply.send(None);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Multipath (0.8).
    // -----------------------------------------------------------------------------------------

    fn flowing(&self, now: Instant) -> bool {
        self.flowing_until.is_some_and(|t| now < t)
    }

    /// Bonded or copied traffic went or came now. When it starts, the paths, the plan and the
    /// shares are looked at at once.
    fn note_flowing(&mut self, now: Instant) {
        let was = self.flowing(now);
        self.flowing_until = Some(now + FLOW_WINDOW);
        if !was {
            // The first report covers the flow only: the bytes from before are left out. A
            // download's reports already go: they carry on. But no time goes back to before
            // the flow: a path that waited may have had its last datagram seconds ago.
            if !self.downloading(now) {
                self.down.forget_bytes();
                self.last_report = now;
            }
            self.down.forget_times();
            self.multipath_tick(now);
        }
    }

    fn downloading(&self, now: Instant) -> bool {
        self.downloading_until.is_some_and(|t| now < t)
    }

    /// A plain download datagram of `len` bytes came on the active path. With `PRIORITY`,
    /// enough of them in one `DOWNLOAD_WINDOW` are a download: its reports start (with the
    /// bytes from before left out), and the active path gets the bonding keep-alives.
    fn note_download(&mut self, len: usize, now: Instant) {
        if !self.features.is_some_and(|f| f.contains(Features::PRIORITY)) {
            return;
        }
        if count_window(&mut self.download_window, DOWNLOAD_WINDOW, len, now) < DOWNLOAD_BYTES {
            return;
        }
        let was = self.downloading(now);
        self.downloading_until = Some(now + FLOW_WINDOW);
        if !was && !self.flowing(now) {
            self.down.forget_bytes();
            self.down.forget_times();
            self.last_report = now;
        }
    }

    fn uploading(&self, now: Instant) -> bool {
        self.uploading_until.is_some_and(|t| now < t)
    }

    /// A plain packet of `len` bytes goes up. Enough of them in one `UPLOAD_WINDOW` are an
    /// upload, if the server times them: the active path gets the bonding keep-alives.
    fn note_upload(&mut self, len: usize, now: Instant) {
        if self.holds_uploads()
            && count_window(&mut self.upload_window, UPLOAD_WINDOW, len, now) >= UPLOAD_BYTES
        {
            self.uploading_until = Some(now + FLOW_WINDOW);
        }
    }

    fn multipath_tick(&mut self, now: Instant) {
        self.next_tick = now + MULTIPATH_TICK;
        if self.features.is_none() {
            return;
        }
        self.update_paths(now);
        self.send_plan(now);
        self.send_report(now);
        let carried = self.paths.iter().map(|p| (p.id, p.carried)).collect();
        self.shares.record(now.into_std(), carried);
        self.set_up();
    }

    /// May path `p` carry bonded or copied packets: healthy, not degraded, and if it has a cap
    /// then listed by the user and under its cap.
    fn extra_ok(&self, p: &Path<N::Socket>) -> bool {
        let link = &p.link;
        let cap_ok = link.data_cap().is_none() || ((self.options.bonding_links)(&link.name) && !link.is_capped());
        link.is_healthy() && !link.is_degraded() && cap_ok
    }

    /// Tells the scheduler what each path looks like now. Copies go on the two paths with the
    /// lowest round-trip times that may carry them. The reorder hold follows the bonding set;
    /// when a living path leaves the set, its packets are still on the way, so the old hold
    /// stays a little (`DownReorder::set_hold`).
    fn update_paths(&mut self, now: Instant) {
        if self.features.is_none() {
            return;
        }
        let mut views: Vec<PathView> = self
            .paths
            .iter()
            .take(MAX_PATHS)
            .map(|p| PathView {
                path: p.id,
                alive: p.usable(now),
                srtt: p.health.srtt(),
                base_rtt: p.rtts.lowest(now.into_std()),
                capped: p.link.data_cap().is_some(),
                extra_ok: self.extra_ok(p),
                copies: false,
                // The leave-out rule keeps a slow copy path out of the bonding set here.
                copies_only: false,
            })
            .collect();
        let mut ranked: Vec<(Duration, u8)> = views
            .iter()
            .filter(|v| v.alive && v.extra_ok)
            .filter_map(|v| Some((v.srtt?, v.path)))
            .collect();
        ranked.sort_unstable();
        self.copies = match ranked[..] {
            [(_, a), (_, b), ..] => vec![a, b],
            _ => Vec::new(),
        };
        for v in &mut views {
            v.copies = self.copies.contains(&v.path);
        }
        let active = self.active.and_then(|a| self.path(a)).map(|p| p.id);
        self.scheduler.set_limits(self.holds_uploads());
        self.scheduler.set_paths(active, &views, now.into_std());
        let before = std::mem::take(&mut self.bonding_ids);
        self.bonding_ids = self.scheduler.bonding_set().iter().map(|&(id, _)| id).collect();
        let left = before
            .iter()
            .any(|id| !self.bonding_ids.contains(id) && views.iter().any(|v| v.path == *id && v.alive));
        let srtts = views
            .iter()
            .filter(|v| self.bonding_ids.contains(&v.path))
            .filter_map(|v| v.srtt);
        let (low, high) = srtts.fold((None, None), |(lo, hi): (Option<Duration>, Option<Duration>), s| {
            (Some(lo.map_or(s, |l| l.min(s))), Some(hi.map_or(s, |h| h.max(s))))
        });
        let spread = match (low, high) {
            (Some(low), Some(high)) => high.saturating_sub(low),
            _ => Duration::ZERO,
        };
        self.reorder.set_hold(spread + HOLD_MARGIN, left, now.into_std());
    }

    /// A path died, broke or went: what waited for its downloads goes out at once.
    fn path_lost(&mut self) {
        if self.features.is_some() {
            self.reorder.flush(&mut self.delivered);
            self.deliver();
        }
    }

    /// The plan for the server's downloads: the bonding set, and the paths for copies. A capped
    /// path takes only overflow. A copy path outside the bonding set has share 0 and no
    /// overflow: the server sends it copies only (R6). So an uncapped path of the bonding set
    /// never has share 0 (it would read as copies only): it gets at least 1 per mille.
    fn plan_now(&self) -> Vec<PlanEntry> {
        let capped = |id: u8| {
            self.index_of_id(id)
                .is_some_and(|i| self.paths[i].link.data_cap().is_some())
        };
        let mut entries: Vec<PlanEntry> = self
            .scheduler
            .bonding_set()
            .into_iter()
            .map(|(path, share)| PlanEntry {
                path,
                share,
                overflow: capped(path),
                copies: self.copies.contains(&path),
            })
            .collect();
        let raised = entries.iter().filter(|e| e.share == 0 && !e.overflow).count();
        if raised > 0 {
            for e in entries.iter_mut().filter(|e| e.share == 0 && !e.overflow) {
                e.share = 1;
            }
            if let Some(largest) = entries.iter_mut().max_by_key(|e| e.share) {
                largest.share = largest.share.saturating_sub(u16::try_from(raised).unwrap_or(u16::MAX));
            }
        }
        for &path in &self.copies {
            if !entries.iter().any(|e| e.path == path) {
                entries.push(PlanEntry {
                    path,
                    share: 0,
                    overflow: false,
                    copies: true,
                });
            }
        }
        entries
    }

    /// Sends the plan when it changed, on the next `PLAN_AGAIN` ticks after a change (a lost
    /// datagram must not keep the old plan for 5 s), and every 5 s while traffic flows. The
    /// first one always goes, also when it is empty: the server may still have the plan of the
    /// client before this one (LinkFuse was restarted), or of before a full handshake.
    fn send_plan(&mut self, now: Instant) {
        let entries = self.plan_now();
        let changed = match &self.plan {
            Some(old) => plan_differs(old, &entries),
            None => true,
        };
        let due = self.plan.is_some() && now >= self.plan_sent + PLAN_REPEAT;
        if !changed && !due && self.plan_again == 0 {
            return;
        }
        let Some(i) = self.active_index() else {
            return;
        };
        if self.send_control(i, &Control::PathPlan(entries.clone()), now) {
            #[cfg(test)]
            self.shared
                .sent_plans
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(entries.clone());
            self.plan_again = if changed { PLAN_AGAIN } else { self.plan_again.saturating_sub(1) };
            self.plan = Some(entries);
            self.plan_sent = now;
        }
    }

    /// Sends what each path received since the last report, in the session that seals now: with
    /// times once the server offered them in this session, else as 0.8 does.
    /// With `PRIORITY` each path's rise is that of its one-way samples (the download direction
    /// alone), else that of its round trips. Only samples that came since the last report
    /// count: none, no rise.
    fn send_report(&mut self, now: Instant) {
        let Some(sending) = self.sessions.as_ref().map(|s| s.sending().id()) else {
            return;
        };
        let since = self.last_report.into_std();
        self.last_report = now;
        if self.down.session() != Some(sending) {
            return;
        }
        let at = now.into_std();
        let paths = &self.paths;
        let one_way = self.features.is_some_and(|f| f.contains(Features::PRIORITY));
        let rise = |id: u8| {
            paths.iter().find(|p| p.id == id).map_or(0, |p| {
                if one_way { p.owds.rise_us(since, at) } else { p.rtts.rise_us(since, at) }
            })
        };
        let entries = self.down.take_report(rise);
        if entries.is_empty() {
            return;
        }
        let report = if self.timed() && self.answered == Some(sending) {
            Control::TimedReport(entries)
        } else {
            Control::PathReport(entries.into_iter().map(|e| e.entry).collect())
        };
        #[cfg(test)]
        self.shared.sent_reports.lock().expect("lock").push(report.clone());
        if let Some(i) = self.active_index() {
            self.send_control(i, &report, now);
        }
    }

    /// A keep-alive's answer on path `i` carried the server's send time `server_us`: a one-way
    /// sample of the download direction. During a plain download it goes in a report at once,
    /// on the active path (while bonded traffic flows, its tick sends the reports).
    fn on_one_way(&mut self, i: usize, server_us: u64, now: Instant) {
        if !self.features.is_some_and(|f| f.contains(Features::PRIORITY)) {
            return;
        }
        let ours = u64::try_from(now.saturating_duration_since(self.epoch).as_micros()).unwrap_or(u64::MAX);
        self.paths[i].owds.add(server_us, ours, now.into_std());
        let active = Some(self.paths[i].link.id) == self.active;
        if active
            && self.downloading(now)
            && !self.flowing(now)
            && now.saturating_duration_since(self.last_report) >= MIN_REPORT_GAP
        {
            self.send_report(now);
        }
    }

    // -----------------------------------------------------------------------------------------
    // State.
    // -----------------------------------------------------------------------------------------

    fn set_up(&self) {
        let Some(p) = self.active.and_then(|a| self.path(a)) else {
            return;
        };
        if self.sessions.is_none() {
            return;
        }
        let rtt_ms = p
            .health
            .srtt()
            .map_or(0, |d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX));
        let bonding = if self.flowing_until.is_some() {
            self.shares
                .shares()
                .into_iter()
                .filter_map(|(id, share)| {
                    let p = self.paths.iter().find(|p| p.id == id)?;
                    Some((p.link.name.clone(), share))
                })
                .collect()
        } else {
            Vec::new()
        };
        let state = TunnelState::Up {
            path: p.link.name.clone(),
            rtt_ms,
            features: self.features.unwrap_or_default(),
            features_known: self.features.is_some() || self.hello_unanswered,
            bonding,
        };
        let before = self.shared.get();
        if before != state {
            if !matches!(before, TunnelState::Up { .. }) {
                info!(link = %p.link.name, "the tunnel is up");
            }
            self.shared.set(state);
        }
    }

    fn set_unavailable(&self, now: Instant) {
        if !matches!(self.shared.get(), TunnelState::Unavailable { .. }) {
            warn!("the tunnel server cannot be reached; new connections go directly");
            self.shared.set(TunnelState::Unavailable {
                since: now.into_std(),
            });
        }
    }
}

/// The order of paths when the link `tunnel_path` wants does not answer: like
/// `LinkTable::tunnel_path`, healthy links first, links without a cap first, then the highest
/// weight, then the lowest latency.
fn fallback_order(a: &Link, b: &Link) -> std::cmp::Ordering {
    let class = |l: &Link| (!l.is_healthy(), l.data_cap().is_some(), l.is_capped());
    let rtt = |l: &Link| l.latency().map_or(f32::INFINITY, |x| x.srtt_ms);
    class(a)
        .cmp(&class(b))
        .then_with(|| b.weight().cmp(&a.weight()))
        .then_with(|| rtt(a).total_cmp(&rtt(b)))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::DOWN_QUEUE;
    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// `DownQueue` against a plain list of what is in the queue. A held packet is refused only
        /// when the queue is full, another one also when `DOWN_PLAIN` of its kind wait. And an
        /// empty queue starts over.
        #[test]
        fn the_adapter_queue_lets_in_what_a_plain_model_does(
            left_over in 0usize..2000,
            steps in proptest::collection::vec((0u8..5, 1usize..4000), 1..30),
        ) {
            let (tx, mut rx) = mpsc::channel(DOWN_QUEUE);
            // Packets of the client before this one count as held.
            let mut model: VecDeque<(bool, u32)> = VecDeque::new();
            for _ in 0..left_over {
                tx.try_send(u32::MAX.to_be_bytes().to_vec()).expect("room");
                model.push_back((true, u32::MAX));
            }
            let mut q = DownQueue::new(tx);
            let (mut id, mut plain) = (0u32, 0);
            for (step, n) in steps.into_iter().chain([(4, DOWN_QUEUE), (0, 2000)]) {
                for i in 0..n {
                    let held = match step {
                        0 => false,
                        1 => true,
                        // Small parts of a release: 3 held packets and one that was not.
                        2 | 3 => i % 4 != 0,
                        // The adapter takes them.
                        _ => {
                            let got = rx.try_recv().ok();
                            let want = model.pop_front();
                            prop_assert_eq!(got, want.map(|(_, id)| id.to_be_bytes().to_vec()));
                            plain -= usize::from(want.is_some_and(|(held, _)| !held));
                            continue;
                        }
                    };
                    id += 1;
                    let room = model.len() < DOWN_QUEUE && (held || plain < DOWN_PLAIN);
                    prop_assert_eq!(q.send(id.to_be_bytes().to_vec(), held), room);
                    if room {
                        model.push_back((held, id));
                        plain += usize::from(!held);
                    }
                }
            }
            prop_assert_eq!(rx.len(), DOWN_PLAIN, "the queue was empty before the last step");
        }
    }

    #[test]
    fn packets_are_marked_as_held_or_not() {
        let (tx, mut rx) = mpsc::channel(DOWN_QUEUE);
        let mut q = DownQueue::new(tx);
        // Two calls of the reorder buffer: a pushed packet with two held ones, and one alone.
        let mut out = vec![vec![1], vec![2], vec![3]];
        q.mark(&out, 2);
        out.push(vec![4]);
        q.mark(&out, 2);
        // The two after the last `mark` were held.
        out.extend([vec![5], vec![6]]);
        q.deliver(&mut out, 4);
        assert!(out.is_empty());
        assert_eq!(q.runs, [(false, 1), (true, 2), (false, 1), (true, 2)]);
        assert_eq!((q.len, q.plain), (6, 2));
        for n in 1..=6 {
            assert_eq!(rx.try_recv(), Ok(vec![n]));
        }
        q.look();
        assert_eq!((q.runs.len(), q.len, q.plain), (0, 0, 0));
        // The marks start over too.
        q.deliver(&mut vec![vec![7]], 4);
        assert_eq!(q.runs, [(false, 1)]);
    }

    fn firsts(ups: &[Vec<u8>]) -> Vec<u8> {
        ups.iter().filter_map(|p| p.first().copied()).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn uploads_go_first_while_a_download_never_lets_up() {
        let (in_tx, mut in_rx) = mpsc::channel(256);
        let (up_tx, mut up_rx) = mpsc::channel(256);
        // A download that never lets up: the inbound queue is full at every pass.
        for i in 0..200u32 {
            in_tx.try_send(i).expect("room");
        }
        for i in 0..70u8 {
            up_tx.try_send(vec![i]).expect("room");
        }
        let wake = Instant::now() + Duration::from_secs(1);
        let mut ups = Vec::new();
        // A batch of uploads, then one batch of the download, in every pass.
        assert_eq!(next_pass(&mut in_rx, &mut up_rx, &mut ups, wake).await, Pass::Work(Some(0)));
        assert_eq!(firsts(&ups), (0..32).collect::<Vec<_>>());
        assert_eq!(next_pass(&mut in_rx, &mut up_rx, &mut ups, wake).await, Pass::Work(Some(1)));
        assert_eq!(firsts(&ups), (32..64).collect::<Vec<_>>());
        assert_eq!(next_pass(&mut in_rx, &mut up_rx, &mut ups, wake).await, Pass::Work(Some(2)));
        assert_eq!(firsts(&ups), (64..70).collect::<Vec<_>>());
        // No uploads left: the download goes on without waiting.
        for i in 3..20u32 {
            assert_eq!(next_pass(&mut in_rx, &mut up_rx, &mut ups, wake).await, Pass::Work(Some(i)));
            assert!(ups.is_empty());
        }
        // An upload that comes now goes before the next batch of the download.
        up_tx.try_send(vec![99]).expect("room");
        assert_eq!(next_pass(&mut in_rx, &mut up_rx, &mut ups, wake).await, Pass::Work(Some(20)));
        assert_eq!(firsts(&ups), [99]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_heavy_upload_lets_downloads_through_and_the_timer_fires_when_both_are_idle() {
        let (in_tx, mut in_rx) = mpsc::channel(8);
        let (up_tx, mut up_rx) = mpsc::channel(256);
        for i in 0..100u8 {
            up_tx.try_send(vec![i]).expect("room");
        }
        in_tx.try_send(7u32).expect("room");
        let wake = Instant::now() + Duration::from_millis(10);
        let mut ups = Vec::new();
        assert_eq!(next_pass(&mut in_rx, &mut up_rx, &mut ups, wake).await, Pass::Work(Some(7)));
        assert_eq!(ups.len(), RECV_BATCH, "one batch of uploads, then the download");
        assert_eq!(next_pass(&mut in_rx, &mut up_rx, &mut ups, wake).await, Pass::Work(None));
        assert_eq!(firsts(&ups), (32..64).collect::<Vec<_>>());
        // Both idle: the timer.
        let (_idle_in_tx, mut idle_in) = mpsc::channel::<u32>(1);
        let (idle_up_tx, mut idle_up) = mpsc::channel(1);
        assert_eq!(next_pass(&mut idle_in, &mut idle_up, &mut ups, wake).await, Pass::Timer);
        assert!(ups.is_empty());
        // An upload while both wait: at once.
        idle_up_tx.try_send(vec![5]).expect("room");
        assert_eq!(next_pass(&mut idle_in, &mut idle_up, &mut ups, wake).await, Pass::Work(None));
        assert_eq!(firsts(&ups), [5]);
        // The handle is gone: the packets it queued still go, then it is said.
        let (gone_tx, mut gone_rx) = mpsc::channel(4);
        gone_tx.try_send(vec![1]).expect("room");
        gone_tx.try_send(vec![2]).expect("room");
        drop(gone_tx);
        assert_eq!(next_pass(&mut idle_in, &mut gone_rx, &mut ups, wake).await, Pass::Work(None));
        assert_eq!(firsts(&ups), [1, 2]);
        assert_eq!(next_pass(&mut idle_in, &mut gone_rx, &mut ups, wake).await, Pass::Closed);
    }

    #[tokio::test(start_paused = true)]
    async fn other_tasks_run_while_uploads_and_a_download_never_stop() {
        // `try_recv` never makes a task give way. A loop that only used it would keep its
        // thread while something waits, and a reader woken on that thread would wait for good.
        let (in_tx, mut in_rx) = mpsc::channel(8);
        let (up_tx, mut up_rx) = mpsc::channel(64);
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let other = Arc::clone(&ran);
        tokio::spawn(async move { other.store(true, std::sync::atomic::Ordering::SeqCst) });
        let wake = Instant::now() + Duration::from_secs(1);
        let mut ups = Vec::new();
        for pass in 0..10_000u32 {
            // Something waits on both sides at every pass.
            while up_tx.try_send(vec![0]).is_ok() {}
            let _ = in_tx.try_send(pass);
            assert!(matches!(next_pass(&mut in_rx, &mut up_rx, &mut ups, wake).await, Pass::Work(Some(_))));
            if ran.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
        }
        panic!("the other task never ran in 10,000 passes");
    }
}
