//! The packet path of whole-system mode with the tunnel: the parts `system::start` wires
//! together, kept here so they can be tested without the virtual adapter.
//!
//! - The adapter reader hands each captured IPv4 packet to [`Dispatch::ipv4`]: the splitter
//!   picks the stack, the tunnel, the DNS queue, a reset, or a wait for the program. While the
//!   tunnel is down, packets of its flows are dropped for a while ([`Splitter::tunnel_refused`]);
//!   then its TCP connections get a reset on their next packet, so their programs reconnect.
//!   A new direct TCP connection's SYN, on its way to the stack, waits for its dial in
//!   [`PreDial`] (also while the mode is Off).
//! - The adapter writer calls [`Dispatch::note_written`] for each packet, so the splitter sees
//!   replies (from the stack and from the tunnel) and knows when a TCP flow is closed.
//! - While the tunnel mode is Off, only UDP takes the splitter's lock, and TCP while the
//!   splitter remembers forgotten connections of the tunnel (see [`Dispatch::skips_splitter`]).
//! - [`downstream`] takes the tunnel's packets: those for 198.18.0.2 are LinkFuse's own DNS
//!   answers ([`TunnelDns`]). Of the rest, only replies on the tunnel's flows (and ICMP errors
//!   about them) go to the adapter ([`Splitter::is_tunnel_reply`]); everything else is dropped,
//!   so the server can't reach Windows with anything it did not ask for.
//! - [`run_splitter`] applies the lookup thread's answers, the splitter's timers
//!   ([`Housekeeping`], which also ends the tunnel's flows after a long outage) and logs the
//!   tunnel's state ([`StateWatch`]).
//!
//! All of them reach the tunnel client through the [`TunnelSlot`], which can be empty (tunnel
//! mode Off) and gets a new client when the server or key change. When a client stops, the
//! splitter forgets its flows at once, and the direct TCP connections too
//! ([`Splitter::forget_flows_of_stopped_client`], called by [`follow_slot`]).

mod dnsfront;
mod lookup;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use linkfuse_core::config::{SystemConfig, TunnelMode};
use linkfuse_core::Treatment;
use linkfuse_core::tunnel_rules::LiveRules;
use tokio::sync::mpsc;

use crate::dns::{ADAPTER_DNS, is_doh_address, is_doh_endpoint};
use crate::flows::in_net;
use crate::predial::PreDial;
use crate::splitter::{
    FlowKey, GameDestinations, Released, Route, Splitter, TCP, TUNNEL_DOWN_GRACE, UDP, Verdict, ipv4_packet,
    is_readable, refuse_doh,
};
use crate::tunnel::{ClientOptions, TunnelClient, TunnelDown, TunnelParams, TunnelSlot, TunnelState};
use linkfuse_core::game_routes::SharedGameRoutes;

pub(crate) use self::dnsfront::{DNS_QUEUE, DNS_WORKERS, DnsFront, TunnelDns, dns_pool, link_dns};
pub(crate) use self::lookup::{ANSWERS_QUEUE, LookupQueue, OwnerFn};

/// What whole-system mode needs to use the tunnel: how to reach the server, and the live rules
/// that pick the flows that go through it.
///
/// With a setup, the adapter's MTU is at most 1420 and LinkFuse is its DNS server for as long
/// as whole-system mode runs, even while no client runs. So the tunnel can be switched on and
/// off later without a restart, through the slot that `SystemMode::tunnel` returns.
pub struct TunnelSetup {
    /// `None`: no client at first (tunnel mode Off); one can be started later.
    pub params: Option<TunnelParams>,
    /// The configured server, also while the mode is Off: its address always goes direct.
    /// Each new client's server then takes its place.
    pub server: Option<std::net::SocketAddr>,
    pub rules: Arc<LiveRules>,
    /// Also gets the tunnel's IP bytes, both ways (the engine's count of today's bytes).
    pub day_bytes: Option<Arc<AtomicU64>>,
    /// The options of each client the slot starts, asked at every start (0.8).
    pub client_options: ClientOptionsFn,
    /// The routes learned for games set to "auto", read by the splitter for new flows (0.8).
    pub game_routes: SharedGameRoutes,
}

/// Gives the options of a new tunnel client (see [`TunnelSetup::client_options`]).
pub type ClientOptionsFn = Arc<dyn Fn() -> ClientOptions + Send + Sync>;

/// 0.7.1's client options: no capped link carries bonded traffic, priority on.
pub fn default_client_options() -> ClientOptionsFn {
    Arc::new(ClientOptions::default)
}

impl std::fmt::Debug for TunnelSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelSetup").field("params", &self.params).finish_non_exhaustive()
    }
}

/// The adapter's MTU while the tunnel is used: a tunnelled packet plus the tunnel's headers
/// must fit one datagram on a normal 1500-byte path.
pub const TUNNEL_MTU: u16 = 1420;
/// The only inner addresses the server accepts.
const TUNNEL_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 30);
/// How often the splitter's timers run (late program answers).
pub(crate) const TICK: Duration = Duration::from_millis(100);
/// How often the splitter looks at every flow for expired ones.
pub(crate) const SWEEP_EVERY: Duration = Duration::from_secs(5);

/// Whether the adapter's address can use the tunnel: the server only accepts packets from
/// 198.18.0.0/30, and 198.18.0.2 is the adapter's DNS server. `Err` says why not.
pub(crate) fn check_tunnel_address(address: Ipv4Addr, prefix_len: u8) -> Result<(), String> {
    let (net, prefix) = TUNNEL_NET;
    let host = in_net(address, net, prefix) && address != net && address != ADAPTER_DNS && address != Ipv4Addr::new(198, 18, 0, 3);
    if prefix_len >= prefix && host {
        Ok(())
    } else {
        Err(format!(
            "the tunnel needs [system] address = \"198.18.0.1\" with prefix_len = 30 (inside 198.18.0.0/30), \
             but it is {address}/{prefix_len}; running without the tunnel"
        ))
    }
}

/// What `system::start` sets up.
#[derive(Debug)]
pub(crate) struct Plan {
    /// The adapter's (and the stack's) MTU.
    pub(crate) mtu: u16,
    /// The tunnel, if it is used.
    pub(crate) tunnel: Option<TunnelSetup>,
    /// Why a tunnel that was asked for isn't used (logged as a warning).
    pub(crate) warning: Option<String>,
}

/// The plan for `sys` with or without a tunnel. Without one (or with one the adapter's address
/// can't use) everything is as before: the configured MTU, no DNS service, and the adapter's
/// DNS server is not set (a leftover one is still cleared at every start).
pub(crate) fn plan(sys: &SystemConfig, tunnel: Option<TunnelSetup>) -> Plan {
    let Some(tunnel) = tunnel else { return Plan { mtu: sys.mtu, tunnel: None, warning: None } };
    match check_tunnel_address(sys.address, sys.prefix_len) {
        Ok(()) => Plan { mtu: sys.mtu.min(TUNNEL_MTU), tunnel: Some(tunnel), warning: None },
        Err(why) => Plan { mtu: sys.mtu, tunnel: None, warning: Some(why) },
    }
}

/// Sends raw IPv4 packets into the tunnel (the real one is [`TunnelClient`]).
pub(crate) trait TunnelSend: Send + Sync {
    fn send(&self, pkt: &[u8], treatment: Treatment) -> Result<(), TunnelDown>;
}

impl TunnelSend for TunnelClient {
    fn send(&self, pkt: &[u8], treatment: Treatment) -> Result<(), TunnelDown> {
        TunnelClient::send(self, pkt, treatment)
    }
}

impl TunnelSend for TunnelSlot {
    fn send(&self, pkt: &[u8], treatment: Treatment) -> Result<(), TunnelDown> {
        TunnelSlot::send(self, pkt, treatment)
    }
}

/// The splitter, also when a panic poisoned its lock (its state is still consistent: every
/// method is short and leaves it whole).
pub(crate) fn lock(splitter: &Mutex<Splitter>) -> MutexGuard<'_, Splitter> {
    splitter.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The game destinations of `splitter` (see [`Splitter::game_destinations`]), each call under
/// its lock for a moment. Holds it weakly: it never keeps the splitter alive, and finds nothing
/// once it is gone.
pub(crate) fn game_destinations_of(splitter: &Arc<Mutex<Splitter>>) -> GameDestinations {
    let weak = Arc::downgrade(splitter);
    Arc::new(move |now| weak.upgrade().map(|s| lock(&s).game_destinations(now)).unwrap_or_default())
}

/// Where captured IPv4 packets go. The splitter's lock is never held across an `.await`.
pub(crate) struct Dispatch {
    pub(crate) splitter: Arc<Mutex<Splitter>>,
    /// The splitter's rules, read without its lock (is the mode Off?).
    pub(crate) rules: Arc<LiveRules>,
    /// How many forgotten connections of the tunnel the splitter remembers, read without its
    /// lock ([`Splitter::forgotten_tcp_count`] of `splitter`).
    pub(crate) forgotten_tcp: Arc<AtomicUsize>,
    pub(crate) tunnel: Arc<dyn TunnelSend>,
    /// To the TCP/IP stack (waits when it is behind, like before).
    pub(crate) stack: mpsc::Sender<Vec<u8>>,
    /// To the adapter writer (resets).
    pub(crate) replies: mpsc::Sender<Vec<u8>>,
    /// UDP questions to 198.18.0.2.
    pub(crate) dns: mpsc::Sender<Vec<u8>>,
    pub(crate) lookups: LookupQueue,
    /// Holds the SYN of each new direct TCP connection until its dial is done (see
    /// [`PreDial`]). `None`: the stack answers it at once.
    pub(crate) predial: Option<Arc<PreDial>>,
}

impl std::fmt::Debug for Dispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatch").finish_non_exhaustive()
    }
}

impl Dispatch {
    /// Handles one captured IPv4 packet. `false` once the stack is gone (the reader stops).
    pub(crate) async fn ipv4(&self, raw: &[u8], now: Instant) -> bool {
        // Without trailing bytes; a malformed packet is dropped by the splitter.
        let pkt = ipv4_packet(raw).unwrap_or(raw);
        if self.skips_splitter(pkt) {
            return self.to_stack(pkt, now).await;
        }
        let verdict = lock(&self.splitter).route(pkt, now);
        match verdict {
            Verdict::Stack => return self.to_stack(pkt, now).await,
            Verdict::Tunnel(treatment) => return self.to_tunnel(pkt, treatment, now).await,
            Verdict::Dns => {
                // Full: dropped; Windows asks again.
                let _ = self.dns.try_send(pkt.to_vec());
            }
            Verdict::RefuseTcp => self.reset(pkt),
            Verdict::NeedApp(key) => {
                if !self.lookups.ask_flow(key) {
                    // No room to ask: decide now without the program.
                    let released = lock(&self.splitter).resolve_app(key, None, now);
                    if let Some(released) = released {
                        return self.release(released, now).await;
                    }
                }
            }
            Verdict::Drop | Verdict::Held => {}
        }
        true
    }

    /// Whether this IPv4 packet (from the adapter or to it) goes past the splitter: while the
    /// tunnel mode is Off, everything but UDP, and only a packet the splitter can read: a
    /// well-formed IPv4 header and, for TCP, a well-formed TCP header ([`is_readable`]). The
    /// splitter would send such a packet to the stack anyway, so this saves its lock on every
    /// packet. A malformed one goes to the splitter, which drops it, as in the other modes.
    ///
    /// TCP is safe to skip: when the mode is set on later, a running connection's next packet
    /// is not a bare SYN, so the splitter keeps it direct. UDP is not skipped: it has no such
    /// mark, so a running UDP flow (a call, a game) must already be known as direct, or it
    /// would move into the tunnel mid-way. UDP to 198.18.0.2 port 53 must reach the DNS
    /// service too. TCP is not skipped either while the splitter remembers connections of the
    /// tunnel that were forgotten (the mode was just set to Off): they get a reset. The
    /// splitter stores no TCP flow in mode Off, so nothing stale is left once TCP skips it again.
    pub(crate) fn skips_splitter(&self, pkt: &[u8]) -> bool {
        pkt.first().is_some_and(|b| b >> 4 == 4)
            && pkt.get(9).is_some_and(|&proto| proto != UDP && (proto != TCP || self.forgotten_tcp.load(Ordering::Relaxed) == 0))
            && self.rules.get().mode() == TunnelMode::Off
            && is_readable(pkt)
    }

    /// Answers a TCP packet with a reset (to the adapter writer; dropped if it is full: the
    /// program's next packet gets one). Nothing for a reset or a broadcast.
    fn reset(&self, pkt: &[u8]) {
        if let Some(reset) = crate::v6block::reject_v4_tcp(pkt) {
            let _ = self.replies.try_send(reset);
        }
    }

    /// Lets the splitter see a packet the adapter writer sends to a program (see
    /// [`note_written`]), unless it goes past the splitter ([`Dispatch::skips_splitter`]).
    pub(crate) fn note_written(&self, pkt: &[u8], now: Instant) {
        if !self.skips_splitter(pkt) {
            note_written(&self.splitter, pkt, now);
        }
    }

    /// Refuses a captured IPv6 packet to a public encrypted DNS service, as the splitter does
    /// for IPv4 ([`refuse_doh`]: while the mode is not Off and the rules list domains). TCP
    /// gets a reset; UDP is dropped. `true`: refused, it goes no further.
    ///
    /// A fragment is dropped, without a reset: a first fragment to such a service on 443 or
    /// 853, and any later TCP or UDP fragment to such a service's address (it has no ports to
    /// tell which service it is for, and its first fragment was refused or never came). Other
    /// protocols' fragments (a big ping) pass. This keeps a program from slipping past the
    /// refusal by fragmenting its packets.
    pub(crate) fn refuse_v6_doh(&self, raw: &[u8]) -> bool {
        use crate::v6block::V6Target;
        let (whole, proto, dst) = match crate::v6block::target(raw) {
            Some(V6Target::Whole(proto, dst)) => (true, proto, dst),
            Some(V6Target::Fragment(Some((proto, dst)), _)) => (false, proto, dst),
            Some(V6Target::Fragment(None, ip)) => {
                // No ports: judged by the address and the rules alone.
                if !is_doh_address(ip.into()) {
                    return false;
                }
                let rules = lock(&self.splitter).rules();
                return refuse_doh(&rules, std::net::SocketAddrV6::new(ip, 443, 0, 0), TCP);
            }
            None => return false,
        };
        if !is_doh_endpoint((*dst.ip()).into(), dst.port()) {
            return false;
        }
        let rules = lock(&self.splitter).rules();
        if !refuse_doh(&rules, dst, proto) {
            return false;
        }
        if whole
            && proto == TCP
            && let Some(reset) = crate::v6block::reject(raw)
        {
            let _ = self.replies.try_send(reset);
        }
        true
    }

    /// Applies the lookup thread's answer for a waiting flow.
    pub(crate) async fn apply_answer(&self, key: FlowKey, app: Option<&str>, now: Instant) -> bool {
        let released = lock(&self.splitter).resolve_app(key, app, now);
        match released {
            Some(released) => self.release(released, now).await,
            None => true,
        }
    }

    /// Sends the held packets of a decided flow, in order.
    pub(crate) async fn release(&self, released: Released, now: Instant) -> bool {
        for pkt in &released.packets {
            let alive = match released.route {
                Route::Tunnel => self.to_tunnel(pkt, released.treatment, now).await,
                Route::Direct => self.to_stack(pkt, now).await,
            };
            if !alive {
                return false;
            }
        }
        true
    }

    /// To the stack, except the bare SYN of a new direct connection, which waits for its dial
    /// ([`PreDial::takes_syn`]).
    async fn to_stack(&self, pkt: &[u8], now: Instant) -> bool {
        if self.predial.as_ref().is_some_and(|p| p.takes_syn(pkt, now)) {
            return true;
        }
        self.stack.send(pkt.to_vec()).await.is_ok()
    }

    /// Into the tunnel. If it is down, the splitter says whether the flow waits for it (this
    /// packet is dropped), is decided again (this packet goes to the stack: fail-open), or is a
    /// TCP connection that ends (this packet gets a reset). See [`Splitter::tunnel_refused`].
    async fn to_tunnel(&self, pkt: &[u8], treatment: Treatment, now: Instant) -> bool {
        let Err(TunnelDown) = self.tunnel.send(pkt, treatment) else { return true };
        let verdict = lock(&self.splitter).tunnel_refused(pkt, now);
        match verdict {
            Verdict::Stack => self.to_stack(pkt, now).await,
            Verdict::RefuseTcp => {
                self.reset(pkt);
                true
            }
            _ => true,
        }
    }
}

/// Lets the splitter see a packet the adapter writer sends to a program (from the stack or the
/// tunnel). Only IPv4 counts. The adapter writer uses [`Dispatch::note_written`].
pub(crate) fn note_written(splitter: &Mutex<Splitter>, pkt: &[u8], now: Instant) {
    if pkt.first().is_some_and(|b| b >> 4 == 4) {
        lock(splitter).note_reply(pkt, now);
    }
}

/// The destination of an IPv4 packet (read without other checks).
fn v4_destination(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.first()? >> 4 != 4 {
        return None;
    }
    pkt.get(16..20).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(Ipv4Addr::from)
}

/// What [`downstream`] does with a packet from the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FromTunnel {
    /// For 198.18.0.2: an answer to LinkFuse's own DNS question.
    OwnDns,
    /// A reply the program asked for: to the adapter.
    Adapter,
    /// Not asked for, or malformed.
    Drop,
}

/// Sorts a packet from the tunnel. Only IPv4 without IP options (real replies carry none, and
/// Windows then never parses any from the server), with nothing after its total length, to
/// the adapter's address `adapter`, that is a reply on a live tunnel flow or an ICMP error
/// about one ([`Splitter::is_tunnel_reply`]), goes to the adapter. The header quoted in an
/// ICMP error may have options: only the outer header counts. IPv6 is dropped: no IPv6 goes
/// into the tunnel.
pub(crate) fn from_tunnel(pkt: &[u8], adapter: Ipv4Addr, splitter: &Mutex<Splitter>, now: Instant) -> FromTunnel {
    let no_options = pkt.first().is_some_and(|b| b & 0x0f == 5);
    match v4_destination(pkt) {
        Some(ADAPTER_DNS) => FromTunnel::OwnDns,
        Some(dst) if dst == adapter && no_options && ipv4_packet(pkt).is_some_and(|p| p.len() == pkt.len()) => {
            if lock(splitter).is_tunnel_reply(pkt, now) { FromTunnel::Adapter } else { FromTunnel::Drop }
        }
        _ => FromTunnel::Drop,
    }
}

/// Dropped packets from the tunnel are logged at most this often (a hostile server must not
/// fill the log).
pub(crate) const DROP_LOG_EVERY: Duration = Duration::from_secs(10);

/// Counts the tunnel's dropped packets for a rate-limited log line.
#[derive(Debug, Default)]
pub(crate) struct DropLog {
    last: Option<Instant>,
    since: u64,
}

impl DropLog {
    /// Counts one drop. `Some(n)` when a line is due: the drops since the last line, this one
    /// included. The first drop is logged at once, then at most one line per
    /// [`DROP_LOG_EVERY`].
    pub(crate) fn note(&mut self, now: Instant) -> Option<u64> {
        self.since += 1;
        if self.last.is_some_and(|last| now.saturating_duration_since(last) < DROP_LOG_EVERY) {
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.since))
    }
}

/// Takes the tunnel's packets: those for 198.18.0.2 go to the tunnel DNS waiters, replies on
/// the tunnel's flows to the adapter writer, and the rest nowhere (see [`from_tunnel`]).
/// `adapter_ip` is the adapter's address. Ends when the tunnel or the writer is gone.
pub(crate) async fn downstream(
    mut from: mpsc::Receiver<Vec<u8>>,
    dns: Arc<TunnelDns>,
    splitter: Arc<Mutex<Splitter>>,
    adapter_ip: Ipv4Addr,
    adapter: mpsc::Sender<Vec<u8>>,
) {
    let mut drops = DropLog::default();
    while let Some(pkt) = from.recv().await {
        let now = Instant::now();
        match from_tunnel(&pkt, adapter_ip, &splitter, now) {
            FromTunnel::OwnDns => {
                dns.deliver(&pkt);
            }
            FromTunnel::Adapter => {
                if adapter.send(pkt).await.is_err() {
                    return;
                }
            }
            FromTunnel::Drop => {
                if let Some(dropped) = drops.note(now) {
                    tracing::debug!(dropped, "dropped packets from the tunnel that no program asked for");
                }
            }
        }
    }
}

/// The splitter's timers: late program answers and the tunnel's state every tick, a full sweep
/// every [`SWEEP_EVERY`].
#[derive(Debug)]
pub(crate) struct Housekeeping {
    next_sweep: Instant,
}

impl Housekeeping {
    pub(crate) fn new(now: Instant) -> Housekeeping {
        Housekeeping { next_sweep: now + SWEEP_EVERY }
    }

    /// One tick: the flows that waited too long for their program, decided without it. Also
    /// ends the tunnel's flows once it has been down for [`TUNNEL_DOWN_GRACE`]
    /// ([`Splitter::watch_tunnel`]). That is logged at info only when it ended some: the tunnel
    /// also counts as down while no client runs (mode Off) or the client still connects.
    pub(crate) fn tick(&mut self, splitter: &Mutex<Splitter>, now: Instant) -> Vec<Released> {
        let mut s = lock(splitter);
        if let Some(forgotten) = s.watch_tunnel(now) {
            let grace_s = TUNNEL_DOWN_GRACE.as_secs();
            if forgotten > 0 {
                tracing::info!(forgotten, grace_s, "the tunnel is still down: its connections reconnect directly");
            } else {
                tracing::debug!(forgotten, grace_s, "the tunnel is still down: its connections reconnect directly");
            }
        }
        let late = s.expire_pending(now);
        if now >= self.next_sweep {
            s.sweep(now);
            self.next_sweep = now + SWEEP_EVERY;
        }
        late
    }
}

/// A change of the tunnel's state, logged once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Change {
    /// Up, on this path (a new one, or after being down).
    Up(String),
    /// Unavailable.
    Unavailable,
}

/// Follows the tunnel's state and logs each change once. While the tunnel is unavailable, new
/// connections go direct and the connections in it wait for it (the splitter and
/// [`Housekeeping`] see to that).
#[derive(Debug, Default)]
pub(crate) struct StateWatch {
    /// The path while up; `Some(None)` while unavailable; `None` before up or down was seen.
    last: Option<Option<String>>,
}

impl StateWatch {
    pub(crate) fn on_state(&mut self, state: &TunnelState) -> Option<Change> {
        match state {
            TunnelState::Connecting => None,
            TunnelState::Up { path, .. } => {
                if matches!(&self.last, Some(Some(p)) if p == path) {
                    return None;
                }
                self.last = Some(Some(path.clone()));
                tracing::info!(path = %path, "tunnel up: chosen connections go through it");
                Some(Change::Up(path.clone()))
            }
            TunnelState::Unavailable { .. } => {
                if matches!(self.last, Some(None)) {
                    return None;
                }
                self.last = Some(None);
                let grace_s = TUNNEL_DOWN_GRACE.as_secs();
                tracing::info!(grace_s, "tunnel unavailable: new connections go direct; connections in it wait for it");
                Some(Change::Unavailable)
            }
        }
    }

    /// No client runs (the slot is empty): start again from nothing, so the next client's
    /// first state is logged. The slot made the splitter forget the tunnel's flows already.
    pub(crate) fn forget(&mut self) {
        self.last = None;
    }
}

/// Ties the splitter to the tunnel slot. A client that stops (the mode set to Off, a new server
/// or key) ends its flows at once, as there is no tunnel to wait for: a UDP flow's next packet
/// is decided again, a tunnel TCP connection's next packet gets a reset. Direct TCP
/// connections are forgotten too, and stored again by their next packet. A new client's server
/// goes direct from then on (a new server, or the mode was Off).
pub(crate) fn follow_slot(slot: &TunnelSlot, splitter: &Arc<Mutex<Splitter>>) {
    let on_stop = Arc::clone(splitter);
    slot.set_on_stop(Box::new(move || {
        let forgotten = lock(&on_stop).forget_flows_of_stopped_client(Instant::now());
        tracing::debug!(forgotten, "tunnel client stopped: its flows end");
    }));
    let on_start = Arc::clone(splitter);
    slot.set_on_start(Box::new(move |server| lock(&on_start).set_server(v4_of(server))));
}

/// The IPv4 address of a server (an IPv6 one never reaches the splitter).
pub(crate) fn v4_of(server: std::net::SocketAddr) -> Option<Ipv4Addr> {
    match server {
        std::net::SocketAddr::V4(a) => Some(*a.ip()),
        std::net::SocketAddr::V6(_) => None,
    }
}

/// Applies the lookup thread's answers, runs the splitter's timers and follows the tunnel's
/// state (`None` while no client runs). Ends when the lookup thread or the stack is gone.
pub(crate) async fn run_splitter(
    dispatch: Arc<Dispatch>,
    mut answers: mpsc::Receiver<(FlowKey, Option<String>)>,
    state: impl Fn() -> Option<TunnelState>,
) {
    let mut timers = Housekeeping::new(Instant::now());
    let mut watch = StateWatch::default();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            answer = answers.recv() => {
                let Some((key, app)) = answer else { return };
                if !dispatch.apply_answer(key, app.as_deref(), Instant::now()).await {
                    return;
                }
            }
            _ = tick.tick() => {
                match state() {
                    Some(s) => {
                        watch.on_state(&s);
                    }
                    None => watch.forget(),
                }
                let now = Instant::now();
                let late = timers.tick(&dispatch.splitter, now);
                for released in late {
                    if !dispatch.release(released, now).await {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
