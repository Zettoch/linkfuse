//! The client task: owns the sessions and the paths, and is the only place that seals or opens
//! datagrams. One reader task per path socket hands it what arrives.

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
    BACKOFF_FIRST, BACKOFF_MAX, HANDSHAKE_TIMEOUT, Net, PathSocket, Shared, TunnelParams,
    TunnelState, UNAVAILABLE_AFTER, is_transient,
};

/// Datagrams from the reader tasks that wait for the client task.
const INBOUND_QUEUE: usize = 1024;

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
    Datagram { link: usize, serial: u64, data: Vec<u8> },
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
    let mut turns = Turns::default();
    loop {
        let now = Instant::now();
        c.shared.note_wake();
        c.on_timers(now);
        let wake = c.next_wake(now);
        match turns.next(&mut in_rx, &mut up, wake).await {
            // The client holds a sender, so the channel never closes.
            Event::Inbound(msg) => {
                if let Some(msg) = msg {
                    c.on_inbound(msg);
                }
            }
            Event::Up(Some(packet)) => c.on_up(&packet),
            // The handle is gone.
            Event::Up(None) => return,
            Event::Timer => {}
        }
    }
}

/// What the client loop handles next.
#[derive(Debug, PartialEq, Eq)]
enum Event<I> {
    /// From the reader tasks (`None`: the channel closed).
    Inbound(Option<I>),
    /// A packet to send into the tunnel (`None`: the handle is gone).
    Up(Option<Vec<u8>>),
    /// The wake-up time came.
    Timer,
}

/// Takes turns between what comes from the server and what goes to it: when both wait, they
/// alternate. So a heavy download can't hold back the uploads (its TCP ACKs among them), nor
/// the other way round. The timers run at every pass of the loop, whichever side wins here.
#[derive(Debug, Default)]
struct Turns {
    up_first: bool,
}

impl Turns {
    async fn next<I>(&mut self, inbound: &mut mpsc::Receiver<I>, up: &mut mpsc::Receiver<Vec<u8>>, wake: Instant) -> Event<I> {
        // All three are cancel-safe: a lost race loses nothing.
        let event = if self.up_first {
            tokio::select! {
                biased;
                packet = up.recv() => Event::Up(packet),
                msg = inbound.recv() => Event::Inbound(msg),
                () = tokio::time::sleep_until(wake) => Event::Timer,
            }
        } else {
            tokio::select! {
                biased;
                msg = inbound.recv() => Event::Inbound(msg),
                packet = up.recv() => Event::Up(packet),
                () = tokio::time::sleep_until(wake) => Event::Timer,
            }
        };
        match event {
            Event::Inbound(_) => self.up_first = true,
            Event::Up(_) => self.up_first = false,
            Event::Timer => {}
        }
        event
    }
}

async fn read_path<S: PathSocket>(
    sock: Arc<S>,
    link: usize,
    serial: u64,
    tx: mpsc::Sender<Inbound>,
) {
    let mut buf = vec![0u8; RECV_BUF];
    loop {
        match sock.recv(&mut buf).await {
            Ok(n) => {
                let Some(data) = buf.get(..n).filter(|d| d.len() <= MAX_DATAGRAM) else {
                    continue;
                };
                let msg = Inbound::Datagram {
                    link,
                    serial,
                    data: data.to_vec(),
                };
                if tx.send(msg).await.is_err() {
                    return;
                }
            }
            Err(e) if is_transient(&e) => {}
            Err(error) => {
                let _ = tx.send(Inbound::Failed { link, serial, error }).await;
                return;
            }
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

        if self.handshake.as_ref().is_some_and(|h| now >= h.deadline) {
            debug!("no answer to the tunnel handshake on this path");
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
                    deadline: now + HANDSHAKE_TIMEOUT,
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
            Inbound::Datagram { link, serial, data } => {
                let Some(i) = self.path_index(link).filter(|&i| self.paths[i].serial == serial) else {
                    return;
                };
                self.paths[i].link.add_down(data.len() as u64);
                match Header::parse(&data) {
                    Ok((h, _)) if h.kind == Kind::HandshakeResp => {
                        self.on_handshake_resp(i, &data, now);
                    }
                    Ok((h, _)) if h.kind == Kind::HandshakeInit => {
                        debug!("dropped a handshake init: the client never answers one");
                    }
                    Ok(_) => self.on_transport(i, &data, now),
                    Err(e) => debug!(error = %e, "dropped a tunnel datagram"),
                }
            }
        }
    }

    fn on_transport(&mut self, i: usize, datagram: &[u8], now: Instant) {
        let Some(sessions) = self.sessions.as_mut() else {
            debug!("dropped a tunnel datagram: no session");
            return;
        };
        if sessions.drop_expired(now.into_std()) {
            info!("the tunnel session expired");
            self.sessions = None;
            self.set_unavailable(now);
            return;
        }
        let kind = match sessions.open(datagram, &mut self.plain) {
            Ok((kind, _)) => kind,
            Err(e) => {
                debug!(error = %e, "dropped a tunnel datagram");
                return;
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
            Kind::PathActive | Kind::HandshakeInit | Kind::HandshakeResp => {}
        }
        let up = self.shared.is_up();
        if !up || (kind == Kind::Keepalive && Some(self.paths[i].link.id) == self.active) {
            self.set_up();
        }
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

    fn up_packets(events: &[Event<u32>]) -> Vec<u8> {
        events.iter().filter_map(|e| if let Event::Up(Some(p)) = e { p.first().copied() } else { None }).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn uploads_take_turns_with_a_continuous_download() {
        let (in_tx, mut in_rx) = mpsc::channel(256);
        let (up_tx, mut up_rx) = mpsc::channel(256);
        // A download that never lets up: the inbound queue is full at every turn.
        for i in 0..200u32 {
            in_tx.try_send(i).expect("room");
        }
        for i in 0..5u8 {
            up_tx.try_send(vec![i]).expect("room");
        }
        let wake = Instant::now() + Duration::from_secs(1);
        let mut turns = Turns::default();
        let mut events = Vec::new();
        for _ in 0..10 {
            events.push(turns.next(&mut in_rx, &mut up_rx, wake).await);
        }
        assert_eq!(up_packets(&events), [0, 1, 2, 3, 4], "every upload within 10 turns, in order: {events:?}");
        assert_eq!(events[0], Event::Inbound(Some(0)));
        assert_eq!(events[1], Event::Up(Some(vec![0])), "an upload right after one download message");
        // No uploads left: the download goes on without waiting.
        for i in 5..20u32 {
            assert_eq!(turns.next(&mut in_rx, &mut up_rx, wake).await, Event::Inbound(Some(i)));
        }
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
        let mut turns = Turns { up_first: true };
        assert_eq!(turns.next(&mut in_rx, &mut up_rx, wake).await, Event::Up(Some(vec![0])));
        assert_eq!(turns.next(&mut in_rx, &mut up_rx, wake).await, Event::Inbound(Some(7)));
        assert_eq!(turns.next(&mut in_rx, &mut up_rx, wake).await, Event::Up(Some(vec![1])));
        // Both idle: the timer.
        let (_idle_in_tx, mut idle_in) = mpsc::channel::<u32>(1);
        let (_idle_up_tx, mut idle_up) = mpsc::channel(1);
        assert_eq!(turns.next(&mut idle_in, &mut idle_up, wake).await, Event::Timer);
        // The handle is gone: said so.
        let (gone_tx, mut gone_rx) = mpsc::channel(1);
        drop(gone_tx);
        assert_eq!(turns.next(&mut idle_in, &mut gone_rx, wake).await, Event::Up(None));
    }
}
