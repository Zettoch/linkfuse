//! The client task: owns the sessions and the paths, and is the only place that seals or opens
//! datagrams. One reader task per path socket hands it what arrives, in batches.
//!
//! Each pass of the loop seals what waits to go into the tunnel first (up to a batch), then
//! opens one batch from the readers. So an upload waits behind one batch of a download at most,
//! and a heavy upload can't hold back a download either.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use linkfuse_core::{Link, LinkTable};
use linkfuse_wire::frame::{Header, Kind, MAX_DATAGRAM};
use linkfuse_wire::session::{Initiator, MAX_INNER, Rotating};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::paths::{Health, KEEPALIVE_ACTIVE, Role};
use super::{
    BACKOFF_FIRST, BACKOFF_MAX, Net, PathSocket, Shared, TunnelParams, TunnelState,
    UNAVAILABLE_AFTER, handshake_wait, is_transient,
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
    /// Lost for now (a full socket buffer, an ICMP error from earlier). The socket is fine.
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
    /// Whether it was dead at the last check, to report the change once.
    was_dead: bool,
    /// Handshake attempts on this path that got no answer, since the last one that did. It
    /// sets how long the next attempt waits (`handshake_wait`).
    handshakes_failed: u32,
}

impl<S> Path<S> {
    fn usable(&self, now: Instant) -> bool {
        self.sock.is_some() && !self.health.is_dead(now)
    }
}

/// A handshake attempt in progress.
struct Handshake {
    init: Initiator,
    link: usize,
    deadline: Instant,
}

struct Client<N: Net> {
    net: N,
    params: TunnelParams,
    table: Arc<LinkTable>,
    to_adapter: mpsc::Sender<Vec<u8>>,
    shared: Arc<Shared>,
    inbound: mpsc::Sender<Inbound>,
    paths: Vec<Path<N::Socket>>,
    sessions: Option<Rotating>,
    handshake: Option<Handshake>,
    /// The links tried in the current handshake round.
    tried: Vec<usize>,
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
}

pub(crate) async fn run<N: Net>(
    net: N,
    params: TunnelParams,
    table: Arc<LinkTable>,
    to_adapter: mpsc::Sender<Vec<u8>>,
    mut up: mpsc::Receiver<Vec<u8>>,
    shared: Arc<Shared>,
) {
    let (in_tx, mut in_rx) = mpsc::channel(INBOUND_QUEUE);
    let now = Instant::now();
    let mut c = Client {
        net,
        params,
        table,
        to_adapter,
        shared,
        inbound: in_tx,
        paths: Vec::new(),
        sessions: None,
        handshake: None,
        tried: Vec::new(),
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
    };
    let mut ups = Vec::with_capacity(RECV_BATCH);
    loop {
        let now = Instant::now();
        c.shared.note_wake();
        c.on_timers(now);
        let wake = c.next_wake(now);
        match next_pass(&mut in_rx, &mut up, &mut ups, wake).await {
            Pass::Work(msg) => {
                for packet in ups.drain(..) {
                    c.on_up(&packet);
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
async fn next_pass<I>(
    inbound: &mut mpsc::Receiver<I>,
    up: &mut mpsc::Receiver<Vec<u8>>,
    ups: &mut Vec<Vec<u8>>,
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
            self.sessions = None;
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

        let mut changed = false;
        for p in &mut self.paths {
            let dead = p.health.is_dead(now);
            if dead != p.was_dead {
                p.was_dead = dead;
                changed = true;
                if dead {
                    info!(link = %p.link.name, "the tunnel path stopped answering");
                    self.table.report_problem(&p.link);
                } else {
                    info!(link = %p.link.name, "the tunnel path answers again");
                }
            }
        }
        if changed || now >= self.next_choose {
            self.next_choose = now + CHOOSE_EVERY;
            self.choose_active(now);
        }

        if self.unconfirmed_path_active()
            && now >= self.next_path_active
            && let Some(i) = self.active.and_then(|a| self.path_index(a))
        {
            self.send_path_active(i, now);
        }

        if self.sessions.is_some() {
            for i in 0..self.paths.len() {
                let role = self.role(i);
                if self.paths[i].sock.is_some() && self.paths[i].health.keepalive_due(role, now) {
                    self.send_keepalive(i, now);
                }
            }
        }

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
            self.next_attempt(now);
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
                        && let Some(t) = p.health.next_keepalive(self.role(i))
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
        // Never spin: anything due now was handled above.
        wake.max(now + Duration::from_millis(1))
    }

    fn role(&self, i: usize) -> Role {
        let p = &self.paths[i];
        if Some(p.link.id) == self.active {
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
                was_dead: false,
                handshakes_failed: 0,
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
    fn fail_socket(&mut self, i: usize, now: Instant, e: &io::Error) {
        let p = &mut self.paths[i];
        info!(link = %p.link.name, error = %e, "a tunnel socket failed; opening it again");
        p.sock = None;
        p._reader = None;
        p.reopen_at = now + REOPEN_AFTER;
        self.next_choose = now;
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
                p.link.add_up(self.out.len() as u64);
                p.health.on_send(now);
                Sent::Yes
            }
            Err(e) if is_transient(&e) => {
                debug!(error = %e, "a tunnel datagram was not sent");
                Sent::Lost
            }
            Err(e) => {
                self.fail_socket(i, now, &e);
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

    fn switch_to(&mut self, link: Option<usize>, now: Instant) {
        self.active = link;
        let Some(i) = link.and_then(|l| self.path_index(l)) else {
            return;
        };
        info!(link = %self.paths[i].link.name, "the tunnel now uses this path");
        self.need_path_active(now);
        self.send_path_active(i, now);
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
        let Some(sessions) = self.sessions.as_mut() else {
            return false;
        };
        match sessions.seal(kind, path, payload, &mut self.out) {
            Ok(()) => true,
            Err(e) => {
                debug!(error = %e, "could not seal a tunnel datagram");
                false
            }
        }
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
        match self.sessions.as_mut() {
            Some(sessions) => sessions.rotate(session),
            None => self.sessions = Some(Rotating::new(session)),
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
        // A new client state on the server forgets all paths, so name the active one at once.
        if let Some(a) = self.active.and_then(|a| self.path_index(a)) {
            self.need_path_active(now);
            self.send_path_active(a, now);
        }
        self.set_up();
    }

    // -----------------------------------------------------------------------------------------
    // Datagrams.
    // -----------------------------------------------------------------------------------------

    fn on_inbound(&mut self, msg: Inbound) {
        let now = Instant::now();
        match msg {
            Inbound::Failed { link, serial, error } => {
                if let Some(i) = self.path_index(link).filter(|&i| self.paths[i].serial == serial) {
                    self.fail_socket(i, now, &error);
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
            }
        }
    }

    /// Handles one datagram. `false`: it was dropped because there is no session (the caller
    /// logs those once per batch).
    fn on_datagram(&mut self, i: usize, data: &[u8], now: Instant) -> bool {
        self.paths[i].link.add_down(data.len() as u64);
        match Header::parse(data) {
            Ok((h, _)) if h.kind == Kind::HandshakeResp => {
                self.on_handshake_resp(i, data, now);
            }
            Ok((h, _)) if h.kind == Kind::HandshakeInit => {
                debug!("dropped a handshake init: the client never answers one");
            }
            // Not used yet: dropped unopened, as 0.7 dropped the unknown kind.
            Ok((h, _)) if h.kind == Kind::Control => {
                debug!("dropped a control message: not supported yet");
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
            self.sessions = None;
            self.set_unavailable(now);
            return true;
        }
        let kind = match sessions.open(datagram, &mut self.plain) {
            Ok((kind, _)) => kind,
            Err(e) => {
                debug!(error = %e, "dropped a tunnel datagram");
                return true;
            }
        };
        self.paths[i].health.on_valid();
        self.last_valid = Some(now);
        match kind {
            Kind::Data => {
                self.paths[i].health.on_traffic(now);
                // Data on the active path confirms the server uses it. Data on another path
                // means it does not (a `PathActive` was lost): tell it again.
                if Some(self.paths[i].link.id) == self.active {
                    self.path_confirmed = true;
                } else if self.path_confirmed {
                    self.need_path_active(now);
                }
                // Counted here: these bytes crossed the wire, even if the queue below drops them.
                self.shared.bytes.add_down(self.plain.len() as u64);
                // A full or closed adapter queue drops the packet, like a full link.
                if self.to_adapter.try_send(self.plain.clone()).is_err() {
                    debug!("dropped a packet from the tunnel: the adapter queue is full");
                }
            }
            Kind::Keepalive => {
                if let Ok(stamp) = <[u8; 8]>::try_from(&self.plain[..]) {
                    let sent = self.epoch + Duration::from_nanos(u64::from_be_bytes(stamp));
                    if sent <= now {
                        self.paths[i].health.on_rtt(now - sent);
                    }
                }
            }
            Kind::PathActive | Kind::HandshakeInit | Kind::HandshakeResp | Kind::Control => {}
        }
        let up = self.shared.is_up();
        if !up || (kind == Kind::Keepalive && Some(self.paths[i].link.id) == self.active) {
            self.set_up();
        }
        true
    }

    fn on_up(&mut self, packet: &[u8]) {
        let now = Instant::now();
        if packet.len() > MAX_INNER {
            debug!(len = packet.len(), "dropped a packet: too long for the tunnel");
            return;
        }
        let Some(i) = self.active.and_then(|a| self.path_index(a)) else {
            return;
        };
        let id = self.paths[i].id;
        if self.seal(Kind::Data, id, packet) && self.send_out(i, now) == Sent::Yes {
            self.shared.bytes.add_up(packet.len() as u64);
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
        let state = TunnelState::Up {
            path: p.link.name.clone(),
            rtt_ms,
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
    use super::*;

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
