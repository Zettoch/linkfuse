//! Which way each captured IPv4 flow goes: through the tunnel, or direct (to the TCP/IP stack,
//! which dials it over a link as before).
//!
//! The adapter reader hands every captured IPv4 packet to [`Splitter::route`]. The first packet
//! of a flow (protocol + source + destination) decides its route, with [`decide`]:
//! 1. the built-in direct list ([`linkfuse_wire::NEVER_TUNNELLED`], the list the server
//!    refuses, plus the adapter's own range and the tunnel server, kept current with
//!    [`Splitter::set_server`]) always goes direct;
//! 2. while the tunnel is not up, new flows go direct (fail-open);
//! 3. otherwise the rules decide, by the program and every name its address was looked up as
//!    (a listed name wins). In All except with an app list, a flow whose program is unknown
//!    goes direct: an app the user listed as direct must not slip into the tunnel.
//!
//! A listed game (`[games]`, 0.8) takes its own route instead of step 3: direct, through the
//! server, or for "auto" the route learned for it ([`linkfuse_core::game_routes`]); with send
//! twice on, always the server. Steps 1 and 2 still come first, and in mode Off games go direct
//! too. Each tunnel flow also gets its [`Treatment`] (bonded, sent twice, a game), kept with its
//! route: a flow's route and treatment never change once decided.
//!
//! A game set to "auto" never uses two routes in the middle of a match: while it has a live
//! flow, its new flows take that flow's route ([`FlowTable::game_route`]). Once the game has
//! used UDP, only a live UDP flow counts: a TCP connection to a lobby often stays open between
//! matches. The learned route applies once none counts. Fail-open still comes first: while the
//! tunnel is down, new flows go direct.
//!
//! Only packets from the adapter's own addresses can use the tunnel (the server accepts only
//! those as the inner source); any other source goes direct.
//!
//! Later packets follow the stored route ([`FlowTable`]), so a flow never moves between the
//! tunnel and the stack. A rule change applies to new flows only. Only a bare SYN, or the first
//! packet of a UDP flow, starts a fresh decision: any other TCP packet of an unknown flow
//! (expired or forgotten) goes direct, so it can't move into the tunnel mid-stream, unless it
//! belongs to a forgotten connection of the tunnel (below).
//!
//! When the tunnel goes down, its flows wait for it ([`Splitter::tunnel_refused`]): their
//! packets are dropped, as on a link that lost them, and they go on when the tunnel is back.
//! After [`TUNNEL_DOWN_GRACE`] they are forgotten ([`Splitter::watch_tunnel`]). A UDP flow's
//! next packet is decided again (direct). A TCP connection can't move mid-way, and the stack
//! would drop its packets without a word (it doesn't know the connection), so its program's
//! next segment gets a reset ([`Verdict::RefuseTcp`]) and the program reconnects at once:
//! forgotten connections are remembered for [`FORGOTTEN_TCP_TTL`] (see [`FlowTable`]). A flow
//! that never had a reply has nothing to keep and is forgotten at once. When the tunnel client
//! is stopped (mode Off, a new server), [`Splitter::forget_flows_of_stopped_client`] forgets
//! them at once: there is no tunnel to wait for. It forgets the direct TCP connections too: in
//! mode Off their end would go unseen.
//!
//! Finding a flow's program is slow (a blocking system call). It is asked only when it can
//! change the route or the treatment: mode Only listed or All except, an app list with entries,
//! and no listed name already decided; or bonding for listed programs, on a flow not already
//! direct by the lists; or, in any mode but Off, a games list. The first packet then waits
//! ([`Verdict::NeedApp`]); the caller looks the program up on another thread and passes the
//! answer to [`Splitter::resolve_app`], which hands back the held packets with their route. The
//! wait is bounded: a few packets per flow, a cap on waiting flows and bytes, and
//! [`PENDING_WAIT`] at most ([`Splitter::expire_pending`]).
//!
//! The caller forwards [`ipv4_packet`] (the packet without trailing bytes) and calls
//! [`Splitter::sweep`] every 5 to 10 seconds. IPv6 is not handled here.
//!
//! Packets that come out of the tunnel reach the program only if [`Splitter::is_tunnel_reply`]
//! says so: a reply on a live tunnel flow, or an ICMP error about one. The server could send
//! anything; this keeps it as closed as the home router keeps the internet.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use linkfuse_core::config::{GameRouteChoice, TunnelMode};
use linkfuse_core::game_routes::{Learned, SharedGameRoutes};
use linkfuse_core::procinfo::Proto;
use linkfuse_core::tunnel_rules::{LiveRules, Treatment, TunnelRules};

use crate::dns::{ADAPTER_DNS, is_doh_endpoint};
use crate::flows::in_net;
use linkfuse_wire::NEVER_TUNNELLED;

/// The IP protocol number of ICMP.
pub const ICMP: u8 = 1;
/// The IP protocol number of TCP.
pub const TCP: u8 = 6;
/// The IP protocol number of UDP.
pub const UDP: u8 = 17;
/// The ICMP errors that can be about a flow: destination unreachable (with "fragmentation
/// needed", for the path MTU), time exceeded, and parameter problem.
const ICMP_ERRORS: [u8; 3] = [3, 11, 12];

/// Most flows remembered. The least recently seen one makes room.
pub const FLOW_TABLE_MAX: usize = 65_536;
/// A TCP flow is forgotten this long after its last packet. Far longer than Windows' first
/// keepalive (after 2 h idle), so an idle connection is still known when it arrives. The table
/// is bounded, so this costs no memory.
pub const TCP_IDLE: Duration = Duration::from_secs(24 * 3600);
/// A TCP flow closed both ways, or reset by the program, is forgotten this long after its last
/// packet.
pub const TCP_CLOSED_IDLE: Duration = Duration::from_secs(10);
/// A TCP flow that only the remote side reset (such a reset may be forged) is forgotten this
/// long after its last packet.
pub const TCP_RESET_IDLE: Duration = Duration::from_secs(120);
/// A direct TCP flow that only ever saw the program's SYNs, and no answer (its dial timed out,
/// or the program gave up), is forgotten this long after its last SYN. Windows' retries of a SYN
/// come sooner than that.
pub const TCP_UNANSWERED_IDLE: Duration = Duration::from_secs(30);
/// A flow's place in the least-recently-seen order is refreshed at most this often.
const RESEQUENCE_EVERY: Duration = Duration::from_secs(1);
/// How often at most a full flow table looks at every flow for expired ones.
const SWEEP_EVERY: Duration = Duration::from_secs(1);

/// Most flows waiting for their program at once. A new flow beyond this is decided without
/// its program (by the domain rules only).
pub const PENDING_FLOWS_MAX: usize = 1024;
/// Most packets held for one waiting flow. More are dropped (the program sends them again).
pub const PENDING_PACKETS_MAX: usize = 8;
/// Most bytes held over all waiting flows.
pub const PENDING_BYTES_MAX: usize = 4 * 1024 * 1024;
/// The longest a flow waits for its program. Then it is decided without it.
pub const PENDING_WAIT: Duration = Duration::from_secs(1);

/// How long the tunnel's flows wait for a tunnel that went down. Then they are forgotten and
/// their programs reconnect directly.
pub const TUNNEL_DOWN_GRACE: Duration = Duration::from_secs(30);

/// How long the flow of a fragmented datagram is remembered, for its later fragments.
pub const FRAGMENT_TTL: Duration = Duration::from_secs(5);
/// Most fragmented datagrams remembered.
pub const FRAGMENTS_MAX: usize = 1024;

/// How long a TCP connection of the tunnel that was forgotten while still open is remembered,
/// so that its program's next segments get a reset. A program that only waits for data may
/// send nothing for a long while: curl's keepalive comes after 60 s idle, an idle SSH session
/// or an IMAP IDLE client's after up to about 29 minutes. As many are remembered as the flow
/// table holds flows.
pub const FORGOTTEN_TCP_TTL: Duration = Duration::from_secs(30 * 60);

/// Most entries [`Splitter::game_destinations`] returns.
pub const GAME_DESTINATIONS_MAX: usize = 256;

/// [`Splitter::game_destinations`] of the running splitter, for the part that measures game
/// routes (empty once whole-system mode has stopped).
pub type GameDestinations = Arc<dyn Fn(Instant) -> Vec<GameDestination> + Send + Sync>;

/// A remote address a listed game talks to now (see [`Splitter::game_destinations`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameDestination {
    /// The game's program, by its listed name.
    pub game: Arc<str>,
    pub addr: Ipv4Addr,
    /// At least one of the game's flows to `addr` is UDP. A game's own traffic mostly is; its
    /// TCP is often a login or a shop.
    pub udp: bool,
}

/// Where a flow goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    /// The raw packets go through the tunnel.
    Tunnel,
    /// The TCP/IP stack takes them and dials the flow over a link.
    Direct,
}

/// One flow, seen from the program: its own address and port (`src`) and the remote one
/// (`dst`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    /// [`TCP`] or [`UDP`].
    pub proto: u8,
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
}

/// The TCP flags the flow table cares about. All false for UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
}

impl TcpFlags {
    /// A bare SYN (no ACK, no RST): the only TCP packet that opens a connection.
    fn opens(&self) -> bool {
        self.syn && !self.ack && !self.rst
    }
}

/// The parts of an IPv4 header that are used here.
struct V4<'a> {
    /// The header's total length: the packet without trailing bytes.
    len: usize,
    proto: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    more_fragments: bool,
    /// In 8-byte units; not 0 for every fragment but the first.
    offset: u16,
    /// The bytes after the header, up to the header's total length.
    payload: &'a [u8],
}

/// Reads an IPv4 header. `None` for anything else, or a header that doesn't fit the packet.
fn parse_v4(pkt: &[u8]) -> Option<V4<'_>> {
    let first = *pkt.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f) * 4;
    let header = pkt.get(..20)?;
    let be = |at: usize| header.get(at..at + 2).and_then(|b| <[u8; 2]>::try_from(b).ok()).map(u16::from_be_bytes);
    let addr = |at: usize| header.get(at..at + 4).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(Ipv4Addr::from);
    let total = usize::from(be(2)?);
    if ihl < 20 || total < ihl || total > pkt.len() {
        return None;
    }
    let frag = be(6)?;
    Some(V4 {
        len: total,
        proto: *header.get(9)?,
        src: addr(12)?,
        dst: addr(16)?,
        id: be(4)?,
        more_fragments: frag & 0x2000 != 0,
        offset: frag & 0x1fff,
        payload: pkt.get(ihl..total)?,
    })
}

/// A well-formed IPv4 packet without any bytes after its total length (some drivers pad short
/// packets). Forward this, not the captured buffer. `None`: not IPv4 or malformed.
pub fn ipv4_packet(pkt: &[u8]) -> Option<&[u8]> {
    pkt.get(..parse_v4(pkt)?.len)
}

/// Whether the splitter can read this IPv4 packet: a well-formed IPv4 header and, for TCP and
/// UDP (a whole datagram or a first fragment), a well-formed TCP or UDP header. The splitter
/// drops any other packet ([`Verdict::Drop`]).
pub fn is_readable(pkt: &[u8]) -> bool {
    parse(pkt).is_some()
}

/// What a well-formed IPv4 packet is to the splitter.
enum Parsed {
    /// A TCP or UDP packet with its ports (a whole datagram, or a first fragment).
    Flow(FlowKey, TcpFlags),
    /// A later fragment (no ports).
    Fragment(FragKey),
    /// Another protocol (ICMP and so on).
    Other,
}

/// Reads an IPv4 packet: what it is, its datagram if it is a first fragment, and its total
/// length. `None`: not IPv4 or malformed.
fn parse(pkt: &[u8]) -> Option<(Parsed, Option<FragKey>, usize)> {
    let v4 = parse_v4(pkt)?;
    let frag = FragKey { proto: v4.proto, src: v4.src, dst: v4.dst, id: v4.id };
    if v4.offset != 0 {
        return Some((Parsed::Fragment(frag), None, v4.len));
    }
    let first_fragment = v4.more_fragments.then_some(frag);
    let ports = |p: &[u8]| {
        let b = p.get(..4)?;
        Some((u16::from_be_bytes([*b.first()?, *b.get(1)?]), u16::from_be_bytes([*b.get(2)?, *b.get(3)?])))
    };
    let parsed = match v4.proto {
        TCP => {
            // A TCP header has at least 20 bytes, and its data offset (byte 12) says how long it
            // is: 20 bytes or more, inside the packet. The flags are in byte 13.
            let header = usize::from(*v4.payload.get(12)? >> 4) * 4;
            if v4.payload.len() < 20 || header < 20 || header > v4.payload.len() {
                return None;
            }
            let (sport, dport) = ports(v4.payload)?;
            let f = *v4.payload.get(13)?;
            let flags = TcpFlags { fin: f & 0x01 != 0, syn: f & 0x02 != 0, rst: f & 0x04 != 0, ack: f & 0x10 != 0 };
            Parsed::Flow(FlowKey { proto: TCP, src: SocketAddrV4::new(v4.src, sport), dst: SocketAddrV4::new(v4.dst, dport) }, flags)
        }
        UDP => {
            if v4.payload.len() < 8 {
                return None;
            }
            let (sport, dport) = ports(v4.payload)?;
            let key = FlowKey { proto: UDP, src: SocketAddrV4::new(v4.src, sport), dst: SocketAddrV4::new(v4.dst, dport) };
            Parsed::Flow(key, TcpFlags::default())
        }
        _ => Parsed::Other,
    };
    Some((parsed, first_fragment, v4.len))
}

/// The flow an ICMP error is about: the TCP or UDP packet it quotes (its header and first 8
/// bytes), as the program sent it. `None` for anything else: another ICMP type, a fragment, a
/// quote that is not a whole first fragment of TCP or UDP, or one not sent from the address
/// the error goes to.
fn icmp_error_flow(pkt: &[u8]) -> Option<FlowKey> {
    let outer = parse_v4(pkt)?;
    if outer.proto != ICMP || outer.more_fragments || outer.offset != 0 {
        return None;
    }
    // Type, code, checksum and 4 unused bytes, then the quote.
    if !ICMP_ERRORS.contains(outer.payload.first()?) {
        return None;
    }
    let quote = outer.payload.get(8..)?;
    let first = *quote.first()?;
    let ihl = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || ihl < 20 {
        return None;
    }
    let be = |at: usize| quote.get(at..at + 2).and_then(|b| <[u8; 2]>::try_from(b).ok()).map(u16::from_be_bytes);
    let addr = |at: usize| quote.get(at..at + 4).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(Ipv4Addr::from);
    let proto = *quote.get(9)?;
    let (src, dst) = (addr(12)?, addr(16)?);
    if (proto != TCP && proto != UDP) || be(6)? & 0x1fff != 0 || src != outer.dst {
        return None;
    }
    let (sport, dport) = (be(ihl)?, be(ihl + 2)?);
    Some(FlowKey { proto, src: SocketAddrV4::new(src, sport), dst: SocketAddrV4::new(dst, dport) })
}

impl FlowKey {
    /// The flow of an IPv4 TCP or UDP packet, and its TCP flags. `None` for anything else: not
    /// IPv4, malformed, another protocol, or a fragment other than the first (no ports).
    pub fn from_ipv4(pkt: &[u8]) -> Option<(FlowKey, TcpFlags)> {
        match parse(pkt)? {
            (Parsed::Flow(key, flags), _, _) => Some((key, flags)),
            _ => None,
        }
    }

    /// The same flow seen from the other side (source and destination swapped).
    pub fn reversed(&self) -> FlowKey {
        FlowKey { proto: self.proto, src: self.dst, dst: self.src }
    }

    /// The protocol to find the owning program with (`procinfo::owner_exe(proto, key.src)`).
    pub fn owner_proto(&self) -> Option<Proto> {
        match self.proto {
            TCP => Some(Proto::Tcp),
            UDP => Some(Proto::Udp),
            _ => None,
        }
    }
}

/// Whether `dst` always goes direct: the ranges the server never forwards to
/// ([`linkfuse_wire::NEVER_TUNNELLED`]: this network, private and carrier-grade NAT ranges,
/// loopback, link-local, IETF protocol assignments, 198.18.0.0/15 with the adapter's /30,
/// multicast, reserved and broadcast), the adapter's own subnet `own_net`, or the tunnel server.
pub fn builtin_direct(dst: Ipv4Addr, server: Option<Ipv4Addr>, own_net: (Ipv4Addr, u8)) -> bool {
    NEVER_TUNNELLED.iter().any(|(net, prefix)| in_net(dst, *net, *prefix))
        || in_net(dst, own_net.0, own_net.1)
        || server == Some(dst)
}

/// The route of a new flow to `dst`, sent by `app` (its file name, `None` if unknown), whose
/// address was looked up as `names`. In this order: the built-in direct list, fail-open while
/// the tunnel is not up, then the rules (a listed name wins). An unknown program counts as not
/// listed, except in All except with an app list: there it goes direct, the safe side (the
/// program may be one the user keeps direct).
pub fn decide(
    rules: &TunnelRules,
    dst: Ipv4Addr,
    app: Option<&str>,
    names: &[Arc<str>],
    tunnel_up: bool,
    server: Option<Ipv4Addr>,
    own_net: (Ipv4Addr, u8),
) -> Route {
    if builtin_direct(dst, server, own_net) || !tunnel_up {
        return Route::Direct;
    }
    if app.is_none() && rules.mode() == TunnelMode::AllExcept && rules.has_tunnel_apps() {
        return Route::Direct;
    }
    if rules.wants_tunnel_for(app, names) { Route::Tunnel } else { Route::Direct }
}

/// How a new flow goes: its route, its treatment in the tunnel, and the listed game it
/// belongs to (if any; kept for measuring the game's routes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub route: Route,
    /// The default (nothing special) for a direct flow.
    pub treatment: Treatment,
    pub game: Option<Arc<str>>,
}

impl Decision {
    fn direct(game: Option<Arc<str>>) -> Self {
        Self { route: Route::Direct, treatment: Treatment::default(), game }
    }
}

/// [`decide`] with the listed games and the treatment: the built-in direct list, fail-open
/// while the tunnel is not up and mode Off come first (all direct). Then a listed game takes
/// its route: through the server with send twice on, or when set to "server", or set to
/// "auto" and `learned` says so (asked only then); else direct. Any other flow is decided by [`decide`]. A flow
/// through the tunnel gets the rules' [`TunnelRules::treatment`] for `app`.
#[expect(clippy::too_many_arguments)]
pub fn decide_flow(
    rules: &TunnelRules,
    learned: impl FnOnce(&str) -> Learned,
    dst: Ipv4Addr,
    app: Option<&str>,
    names: &[Arc<str>],
    tunnel_up: bool,
    server: Option<Ipv4Addr>,
    own_net: (Ipv4Addr, u8),
) -> Decision {
    if builtin_direct(dst, server, own_net) || !tunnel_up || rules.mode() == TunnelMode::Off {
        return Decision::direct(None);
    }
    if let Some((game, choice)) = app.and_then(|a| rules.listed_game(a)) {
        let via_server = rules.send_twice()
            || match choice {
                GameRouteChoice::Server => true,
                GameRouteChoice::Direct => false,
                GameRouteChoice::Auto => learned(&game) == Learned::Server,
            };
        if !via_server {
            return Decision::direct(Some(game));
        }
        return Decision { route: Route::Tunnel, treatment: rules.treatment(app), game: Some(game) };
    }
    match decide(rules, dst, app, names, tunnel_up, server, own_net) {
        Route::Tunnel => Decision { route: Route::Tunnel, treatment: rules.treatment(app), game: None },
        Route::Direct => Decision::direct(None),
    }
}

/// Whether a new flow to `dst` must be refused because it goes to a public encrypted DNS
/// service (while the mode is not off and the rules have domains), so that the program falls
/// back to the system's DNS. TCP gets a reset, UDP (QUIC, DNS over QUIC) is dropped. The same
/// for IPv4 and IPv6.
pub fn refuse_doh(rules: &TunnelRules, dst: impl Into<SocketAddr>, proto: u8) -> bool {
    let dst = dst.into();
    (proto == TCP || proto == UDP)
        && rules.mode() != TunnelMode::Off
        && rules.has_domains()
        && is_doh_endpoint(dst.ip(), dst.port())
}

/// Whether finding the program could change a new flow's route or treatment (see the module
/// docs).
fn needs_app(rules: &TunnelRules, names: &[Arc<str>]) -> bool {
    let mode = rules.mode();
    if mode == TunnelMode::Off {
        return false;
    }
    // A listed game takes its own route, whatever the lists say.
    if rules.has_games() {
        return true;
    }
    let listed = rules.is_listed(None, names);
    let list_mode = matches!(mode, TunnelMode::OnlyListed | TunnelMode::AllExcept);
    // Direct by the lists whatever the program: then it can't matter.
    let surely_direct = match mode {
        TunnelMode::OnlyListed => !listed && !rules.has_tunnel_apps(),
        TunnelMode::AllExcept => listed,
        _ => false,
    };
    if surely_direct {
        return false;
    }
    rules.bonds_by_app() || (list_mode && rules.has_tunnel_apps() && !listed)
}

/// What the TCP flow table knows of a connection's end.
#[derive(Debug, Clone, Copy, Default)]
struct TcpEnd {
    fin_out: bool,
    fin_in: bool,
    /// The program sent a reset.
    rst_out: bool,
    /// The remote side sent a reset (it may be forged).
    rst_in: bool,
}

impl TcpEnd {
    /// Closed for sure: FIN both ways, or a reset from the program.
    fn closed(&self) -> bool {
        self.rst_out || (self.fin_out && self.fin_in)
    }

    /// Closed, or reset by the remote side: a new SYN on these ports is a new connection.
    fn ended(&self) -> bool {
        self.closed() || self.rst_in
    }

    /// Either side began to close it, or reset it.
    fn any(&self) -> bool {
        self.fin_out || self.fin_in || self.rst_out || self.rst_in
    }
}

#[derive(Debug)]
struct Flow {
    route: Route,
    /// How the tunnel treats it (the default for a direct flow).
    treatment: Treatment,
    /// The listed game it belongs to.
    game: Option<Arc<str>>,
    /// Its key in `GameFlows` while it counts as a live flow of `game`.
    game_seq: Option<u64>,
    last_seen: Instant,
    /// Its key in `FlowTable::lru`.
    seq: u64,
    /// When `seq` was last given.
    sequenced: Instant,
    end: TcpEnd,
    /// A reply came back (something runs in the flow).
    replied: bool,
    /// TCP: every packet from the program was a bare SYN.
    syn_only: bool,
}

impl Flow {
    fn idle_limit(&self, proto: u8, udp_idle: Duration) -> Duration {
        match proto {
            TCP if self.end.closed() => TCP_CLOSED_IDLE,
            TCP if self.end.rst_in => TCP_RESET_IDLE,
            TCP if self.route == Route::Direct && self.syn_only && !self.replied => TCP_UNANSWERED_IDLE,
            TCP => TCP_IDLE,
            _ => udp_idle,
        }
    }

    fn expired(&self, proto: u8, udp_idle: Duration, now: Instant) -> bool {
        now.saturating_duration_since(self.last_seen) >= self.idle_limit(proto, udp_idle)
    }

    /// Whether the flow holds its game's route: neither side closed or reset it, it has not
    /// expired, and it is not a TCP connection that never had an answer. Stricter than
    /// "known": the table keeps a TCP flow with one FIN, or an unanswered one in the tunnel,
    /// for a day, and no match runs in those.
    fn holds_game_route(&self, proto: u8, udp_idle: Duration, now: Instant) -> bool {
        let unanswered = proto == TCP
            && self.syn_only
            && !self.replied
            && now.saturating_duration_since(self.last_seen) >= TCP_UNANSWERED_IDLE;
        !self.end.any() && !unanswered && !self.expired(proto, udp_idle, now)
    }
}

/// The live flows of each listed game, so a new flow finds its game's route without a look at
/// the whole table. A flow leaves when it ends: closed or reset by either side, expired,
/// forgotten or evicted. A game without a live flow has no entry, so nothing stays behind when
/// a game is taken off the list. It holds flows of the table only, so it is bounded like it.
#[derive(Debug, Default)]
struct GameFlows {
    by_game: HashMap<Arc<str>, LiveGame>,
}

/// The counted flows of one game.
#[derive(Debug, Default)]
struct LiveGame {
    /// The flows by when they started, newest last.
    flows: BTreeMap<u64, FlowKey>,
    /// One of them was UDP: from then on only UDP flows answer for the game's route.
    used_udp: bool,
}

impl GameFlows {
    fn join(&mut self, seq: u64, key: FlowKey, flow: &mut Flow) {
        if let Some(game) = &flow.game {
            let live = self.by_game.entry(Arc::clone(game)).or_default();
            live.flows.insert(seq, key);
            live.used_udp |= key.proto == UDP;
            flow.game_seq = Some(seq);
        }
    }

    /// `flow` ended. Nothing to do for one that has left already, or has no game.
    fn leave(&mut self, flow: &mut Flow) {
        if let (Some(seq), Some(game)) = (flow.game_seq.take(), &flow.game) {
            self.drop_seq(game, seq);
        }
    }

    fn drop_seq(&mut self, game: &str, seq: u64) {
        if let Some(live) = self.by_game.get_mut(game) {
            live.flows.remove(&seq);
            if live.flows.is_empty() {
                self.by_game.remove(game);
            }
        }
    }

    /// The newest flow of `game` that has not left and started before `before`.
    fn newest_before(&self, game: &str, before: u64) -> Option<(u64, FlowKey)> {
        self.by_game.get(game)?.flows.range(..before).next_back().map(|(seq, key)| (*seq, *key))
    }

    /// Whether a flow of `proto` may answer for the route of `game`.
    fn answers(&self, game: &str, proto: u8) -> bool {
        proto == UDP || !self.by_game.get(game).is_some_and(|live| live.used_udp)
    }
}

/// The route of each known flow. Bounded ([`FLOW_TABLE_MAX`]: the least recently seen flow
/// makes room); idle flows expire: TCP [`TCP_IDLE`] after the last packet ([`TCP_CLOSED_IDLE`]
/// once closed both ways or reset by the program, [`TCP_RESET_IDLE`] when only the remote side
/// reset it, [`TCP_UNANSWERED_IDLE`] for a direct one that only saw SYNs and no answer), UDP
/// after `udp_idle`.
///
/// A flow's place in the least-recently-seen order is refreshed at most once a second, so a
/// busy flow costs one map update per second, not one per packet. Eviction may therefore be off
/// by up to a second; idle expiry is exact (it uses the last packet's time).
///
/// A TCP connection of the tunnel that is forgotten while still open (the tunnel's flows are
/// forgotten, or it makes room) is remembered for [`FORGOTTEN_TCP_TTL`], as many as the table
/// holds flows ([`FlowTable::was_forgotten`]). The stack doesn't know it, so it would drop its
/// packets without a word and the program would wait for its own timeout: it gets a reset.
#[derive(Debug)]
pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    /// Every flow by when it was last re-sequenced: least recent first.
    lru: BTreeMap<u64, FlowKey>,
    next: u64,
    max: usize,
    udp_idle: Duration,
    last_sweep: Option<Instant>,
    /// Open TCP connections of the tunnel that were forgotten.
    forgotten: Recent<FlowKey, ()>,
    /// How many `forgotten` holds, for readers without the splitter's lock.
    forgotten_count: Arc<AtomicUsize>,
    /// The live flows of each listed game.
    games: GameFlows,
}

/// Remembers `key` in `forgotten` if its flow, now forgotten, is an open TCP connection of the
/// tunnel.
fn note_forgotten(forgotten: &mut Recent<FlowKey, ()>, key: FlowKey, flow: &Flow, now: Instant) {
    if key.proto == TCP && flow.route == Route::Tunnel && !flow.end.ended() {
        forgotten.remember(key, (), now);
    }
}

/// Marks `flow` as seen now, and moves it to the back of `lru` if its place there is more than
/// [`RESEQUENCE_EVERY`] old.
fn seen(lru: &mut BTreeMap<u64, FlowKey>, next: &mut u64, key: FlowKey, flow: &mut Flow, now: Instant) {
    flow.last_seen = now;
    if now.saturating_duration_since(flow.sequenced) > RESEQUENCE_EVERY {
        lru.remove(&flow.seq);
        flow.seq = *next;
        *next += 1;
        flow.sequenced = now;
        lru.insert(flow.seq, key);
    }
}

impl FlowTable {
    pub fn new(udp_idle: Duration) -> Self {
        Self::with_max(FLOW_TABLE_MAX, udp_idle)
    }

    pub fn with_max(max: usize, udp_idle: Duration) -> Self {
        let max = max.max(1);
        Self {
            flows: HashMap::new(),
            lru: BTreeMap::new(),
            next: 0,
            max,
            udp_idle,
            last_sweep: None,
            forgotten: Recent::new(FORGOTTEN_TCP_TTL, max),
            forgotten_count: Arc::default(),
            games: GameFlows::default(),
        }
    }

    /// Publishes how many forgotten connections are remembered (see `forgotten_count`).
    fn count_forgotten(&self) {
        self.forgotten_count.store(self.forgotten.len(), Ordering::Relaxed);
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    fn remove(&mut self, key: &FlowKey) {
        if let Some(mut flow) = self.flows.remove(key) {
            self.lru.remove(&flow.seq);
            self.games.leave(&mut flow);
        }
    }

    /// The route of a known, live flow for a packet the program sent, noting the packet.
    /// `None` when the flow is unknown or has expired (it is then forgotten), and for a new
    /// connection (SYN without ACK) on the ports of an ended one: the caller decides again.
    pub fn outbound(&mut self, key: FlowKey, flags: TcpFlags, now: Instant) -> Option<Route> {
        self.outbound_treated(key, flags, now).map(|(route, _)| route)
    }

    /// [`FlowTable::outbound`] with the flow's treatment.
    pub fn outbound_treated(&mut self, key: FlowKey, flags: TcpFlags, now: Instant) -> Option<(Route, Treatment)> {
        let udp_idle = self.udp_idle;
        let flow = self.flows.get_mut(&key)?;
        let reused = key.proto == TCP && flow.end.ended() && flags.syn && !flags.ack;
        if reused || flow.expired(key.proto, udp_idle, now) {
            self.remove(&key);
            return None;
        }
        if key.proto == TCP {
            flow.end.fin_out |= flags.fin;
            flow.end.rst_out |= flags.rst;
            flow.syn_only &= flags.opens();
            if flow.end.any() {
                self.games.leave(flow);
            }
        }
        let found = (flow.route, flow.treatment);
        seen(&mut self.lru, &mut self.next, key, flow, now);
        Some(found)
    }

    /// Stores the route of a new flow, from its first packet (with `flags`), with no special
    /// treatment and no game.
    pub fn insert(&mut self, key: FlowKey, route: Route, flags: TcpFlags, now: Instant) {
        let decision = Decision { route, treatment: Treatment::default(), game: None };
        self.insert_decision(key, decision, flags, now);
    }

    /// Stores how a new flow goes, from its first packet (with `flags`).
    pub fn insert_decision(&mut self, key: FlowKey, decision: Decision, flags: TcpFlags, now: Instant) {
        let Decision { route, treatment, game } = decision;
        self.remove(&key);
        if self.flows.len() >= self.max {
            if self.last_sweep.is_none_or(|last| now.saturating_duration_since(last) >= SWEEP_EVERY) {
                self.sweep(now);
            }
            while self.flows.len() >= self.max {
                let Some((_, oldest)) = self.lru.pop_first() else { break };
                if let Some(mut flow) = self.flows.remove(&oldest) {
                    self.games.leave(&mut flow);
                    note_forgotten(&mut self.forgotten, oldest, &flow, now);
                }
            }
            self.count_forgotten();
        }
        let seq = self.next;
        self.next += 1;
        let end = TcpEnd { fin_out: flags.fin, rst_out: flags.rst, ..TcpEnd::default() };
        let syn_only = key.proto == TCP && flags.opens();
        let mut flow = Flow {
            route,
            treatment,
            game,
            game_seq: None,
            last_seen: now,
            seq,
            sequenced: now,
            end,
            replied: false,
            syn_only,
        };
        if !end.any() {
            self.games.join(seq, key, &mut flow);
        }
        self.flows.insert(key, flow);
        self.lru.insert(seq, key);
    }

    /// The route of the newest live flow of the listed game `game`; `None` when it has none.
    /// Once the game has used UDP, only its UDP flows count, until its last flow is gone. A
    /// flow that went idle is taken out here, not only at the next [`FlowTable::sweep`]: each
    /// one once. A new flow looks at the game's flows only, never at the whole table.
    pub fn game_route(&mut self, game: &str, now: Instant) -> Option<Route> {
        let mut before = u64::MAX;
        while let Some((seq, key)) = self.games.newest_before(game, before) {
            if let Some(flow) = self.flows.get_mut(&key).filter(|f| f.game_seq == Some(seq)) {
                if flow.holds_game_route(key.proto, self.udp_idle, now) {
                    if self.games.answers(game, key.proto) {
                        return Some(flow.route);
                    }
                    before = seq;
                    continue;
                }
                flow.game_seq = None;
            }
            self.games.drop_seq(game, seq);
        }
        None
    }

    /// The listed games of the live flows, with each remote address they talk to: every
    /// address once per game, at most [`GAME_DESTINATIONS_MAX`]. Sorted by game, then the
    /// addresses with UDP flows first, then by address. Changes nothing.
    pub fn game_destinations(&self, now: Instant) -> Vec<GameDestination> {
        let mut found: BTreeMap<(Arc<str>, Ipv4Addr), bool> = BTreeMap::new();
        for (key, flow) in &self.flows {
            if let Some(game) = &flow.game
                && !flow.expired(key.proto, self.udp_idle, now)
            {
                *found.entry((Arc::clone(game), *key.dst.ip())).or_default() |= key.proto == UDP;
            }
        }
        let mut list: Vec<GameDestination> =
            found.into_iter().map(|((game, addr), udp)| GameDestination { game, addr, udp }).collect();
        list.sort_by(|a, b| a.game.cmp(&b.game).then(b.udp.cmp(&a.udp)).then(a.addr.cmp(&b.addr)));
        list.truncate(GAME_DESTINATIONS_MAX);
        list
    }

    /// Notes a packet that the remote side sent back to the program (its addresses swapped):
    /// keeps the flow alive and sees its FIN or RST. Unknown or expired flows are ignored.
    pub fn note_reply(&mut self, key: FlowKey, flags: TcpFlags, now: Instant) {
        let key = key.reversed();
        let udp_idle = self.udp_idle;
        let Some(flow) = self.flows.get_mut(&key) else { return };
        if flow.expired(key.proto, udp_idle, now) {
            return;
        }
        if key.proto == TCP {
            flow.end.fin_in |= flags.fin;
            flow.end.rst_in |= flags.rst;
            if flow.end.any() {
                self.games.leave(flow);
            }
        }
        flow.replied = true;
        seen(&mut self.lru, &mut self.next, key, flow, now);
    }

    /// Whether `key` (as the program sent it) is a live flow that goes through the tunnel.
    /// Changes nothing.
    pub fn is_tunnel(&self, key: FlowKey, now: Instant) -> bool {
        self.flows.get(&key).is_some_and(|f| f.route == Route::Tunnel && !f.expired(key.proto, self.udp_idle, now))
    }

    /// Whether `key` is a live tunnel flow that had a reply: worth keeping while the tunnel is
    /// down. Changes nothing.
    fn is_answered_tunnel(&self, key: FlowKey, now: Instant) -> bool {
        self.flows.get(&key).is_some_and(|f| f.replied) && self.is_tunnel(key, now)
    }

    /// How many open TCP connections of the tunnel that were forgotten are remembered.
    pub fn forgotten_len(&self) -> usize {
        self.forgotten.len()
    }

    /// The shared count of [`FlowTable::forgotten_len`], readable without the splitter's lock.
    pub fn forgotten_count(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.forgotten_count)
    }

    /// Whether `key` is an open TCP connection of the tunnel that was forgotten less than
    /// [`FORGOTTEN_TCP_TTL`] ago. An expired one is forgotten for good.
    pub fn was_forgotten(&mut self, key: FlowKey, now: Instant) -> bool {
        if key.proto != TCP || self.forgotten.is_empty() {
            return false;
        }
        let found = self.forgotten.get(key, now).is_some();
        self.count_forgotten();
        found
    }

    /// Forgets that `key` was an open connection of the tunnel (it ended, or a new one starts on
    /// its ports).
    pub fn clear_forgotten(&mut self, key: FlowKey) {
        if !self.forgotten.is_empty() {
            self.forgotten.remove(&key);
            self.count_forgotten();
        }
    }

    /// Forgets the flow `key`, remembering it if it is an open TCP connection of the tunnel.
    fn forget(&mut self, key: FlowKey, now: Instant) {
        if let Some(mut flow) = self.flows.remove(&key) {
            self.lru.remove(&flow.seq);
            self.games.leave(&mut flow);
            note_forgotten(&mut self.forgotten, key, &flow, now);
            self.count_forgotten();
        }
    }

    /// Forgets every flow that goes through the tunnel, remembering its open TCP connections;
    /// returns how many flows.
    pub fn forget_tunnel_flows(&mut self, now: Instant) -> usize {
        self.forget_flows(false, now)
    }

    /// [`FlowTable::forget_tunnel_flows`] when the tunnel client stops: direct TCP connections
    /// are forgotten too (not remembered, and not counted). In mode Off, TCP goes past the
    /// splitter, so their end would go unseen: a stale entry would keep a later connection on
    /// the same ports direct once the mode is on again. A running one's next packet stores it
    /// again, direct, so nothing moves.
    pub fn forget_tunnel_and_direct_tcp_flows(&mut self, now: Instant) -> usize {
        self.forget_flows(true, now)
    }

    fn forget_flows(&mut self, direct_tcp: bool, now: Instant) -> usize {
        let mut tunnel = 0;
        let (lru, forgotten, games) = (&mut self.lru, &mut self.forgotten, &mut self.games);
        self.flows.retain(|key, flow| {
            let is_tunnel = flow.route == Route::Tunnel;
            let keep = !is_tunnel && !(direct_tcp && key.proto == TCP);
            if !keep {
                lru.remove(&flow.seq);
                games.leave(flow);
            }
            if is_tunnel {
                note_forgotten(forgotten, *key, flow, now);
                tunnel += 1;
            }
            keep
        });
        self.count_forgotten();
        tunnel
    }

    /// Forgets every expired flow and forgotten connection (looks at all of them).
    pub fn sweep(&mut self, now: Instant) {
        let udp_idle = self.udp_idle;
        let (lru, games) = (&mut self.lru, &mut self.games);
        self.flows.retain(|key, flow| {
            let keep = !flow.expired(key.proto, udp_idle, now);
            if !keep {
                lru.remove(&flow.seq);
                games.leave(flow);
            }
            keep
        });
        self.last_sweep = Some(now);
        self.forgotten.sweep(now);
        self.count_forgotten();
    }
}

/// A fragmented datagram: its protocol, addresses and IP id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FragKey {
    proto: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
}

/// Keys remembered for a while, each with a value: each for `ttl` after it was remembered, at
/// most `max` (the oldest makes room, and expired ones are the oldest). O(log n) per new key.
#[derive(Debug)]
struct Recent<K, V> {
    /// The value, when it was remembered, and its key in `order`.
    by_key: HashMap<K, (V, Instant, u64)>,
    /// The remembered keys, oldest first.
    order: BTreeMap<u64, K>,
    next: u64,
    ttl: Duration,
    max: usize,
}

impl<K: Copy + Eq + Hash, V: Copy> Recent<K, V> {
    fn new(ttl: Duration, max: usize) -> Self {
        Self { by_key: HashMap::new(), order: BTreeMap::new(), next: 0, ttl, max: max.max(1) }
    }

    fn remember(&mut self, key: K, value: V, now: Instant) {
        self.remove(&key);
        while self.by_key.len() >= self.max {
            let Some((_, oldest)) = self.order.pop_first() else { break };
            self.by_key.remove(&oldest);
        }
        let seq = self.next;
        self.next += 1;
        self.by_key.insert(key, (value, now, seq));
        self.order.insert(seq, key);
    }

    /// The value of a key remembered less than `ttl` ago. An expired one is forgotten.
    fn get(&mut self, key: K, now: Instant) -> Option<V> {
        let &(value, seen, _) = self.by_key.get(&key)?;
        if now.saturating_duration_since(seen) >= self.ttl {
            self.remove(&key);
            return None;
        }
        Some(value)
    }

    fn remove(&mut self, key: &K) {
        if let Some((_, _, seq)) = self.by_key.remove(key) {
            self.order.remove(&seq);
        }
    }

    /// Forgets the expired keys.
    fn sweep(&mut self, now: Instant) {
        let (order, ttl) = (&mut self.order, self.ttl);
        self.by_key.retain(|_, (_, seen, seq)| {
            let keep = now.saturating_duration_since(*seen) < ttl;
            if !keep {
                order.remove(seq);
            }
            keep
        });
    }

    fn len(&self) -> usize {
        self.by_key.len()
    }

    fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

/// Fragmented datagrams and the flow of each, for their later fragments (which carry no
/// ports). Each is remembered for [`FRAGMENT_TTL`]; at most [`FRAGMENTS_MAX`].
type FragmentTable = Recent<FragKey, FlowKey>;

fn fragment_table() -> FragmentTable {
    Recent::new(FRAGMENT_TTL, FRAGMENTS_MAX)
}

/// What the splitter tells the adapter reader to do with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Hand it to the TCP/IP stack (direct, or not a flow the splitter decides).
    Stack,
    /// Send it through the tunnel, treated as its flow is.
    Tunnel(Treatment),
    /// A question to the adapter's DNS server (UDP to [`ADAPTER_DNS`] port 53).
    Dns,
    /// Answer this TCP packet with a reset, and drop it: a connection to an encrypted DNS
    /// service, or a connection of the tunnel that was forgotten while open.
    RefuseTcp,
    /// Drop it (malformed, refused UDP, or more than a waiting flow may hold).
    Drop,
    /// The first packet of a flow whose program is needed. The splitter holds the packet. Find
    /// the program (`owner_exe(key.owner_proto(), key.src)`) and pass it to
    /// [`Splitter::resolve_app`].
    NeedApp(FlowKey),
    /// A later packet of a flow that waits for its program. The splitter holds it.
    Held,
}

/// The held packets of a flow whose route is now known. Send them in order: through the
/// tunnel, or to the stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    pub key: FlowKey,
    pub route: Route,
    /// How the tunnel treats them (the default when they go direct).
    pub treatment: Treatment,
    pub packets: Vec<Vec<u8>>,
}

/// A flow that waits for its program.
#[derive(Debug)]
struct Pending {
    since: Instant,
    packets: Vec<Vec<u8>>,
    bytes: usize,
}

/// The names a destination address was looked up as (the DNS resolver's domain table).
pub type NamesOf = Box<dyn Fn(Ipv4Addr) -> Vec<Arc<str>> + Send + Sync>;
/// Whether the tunnel is up now.
pub type TunnelIsUp = Box<dyn Fn() -> bool + Send + Sync>;

/// The settings of a [`Splitter`].
#[derive(Debug, Clone, Copy)]
pub struct SplitterConfig {
    /// The tunnel server's address: always direct. It can change later
    /// ([`Splitter::set_server`]).
    pub server: Option<Ipv4Addr>,
    /// The adapter's own subnet: always direct.
    pub own_net: (Ipv4Addr, u8),
    /// UDP flows are forgotten after this long without a packet.
    pub udp_idle: Duration,
}

/// Decides each captured IPv4 packet's way. Every call is short and synchronous and takes the
/// current time (so tests can drive it); the caller may share it behind a `std::sync::Mutex`,
/// never held across an `.await`.
pub struct Splitter {
    rules: Arc<LiveRules>,
    names_of: NamesOf,
    tunnel_up: TunnelIsUp,
    config: SplitterConfig,
    flows: FlowTable,
    pending: HashMap<FlowKey, Pending>,
    pending_bytes: usize,
    /// Fragmented datagrams the programs sent.
    fragments: FragmentTable,
    /// Fragmented replies that came out of the tunnel, with the tunnel flow (as the program
    /// sent it) each belongs to.
    reply_fragments: FragmentTable,
    /// While the tunnel is down: since when (first seen), and whether its flows were forgotten
    /// after the grace.
    down: Option<Outage>,
    /// The routes learned for games set to "auto".
    game_routes: SharedGameRoutes,
}

/// The tunnel is down (see [`Splitter::watch_tunnel`]).
#[derive(Debug, Clone, Copy)]
struct Outage {
    since: Instant,
    flows_forgotten: bool,
}

impl std::fmt::Debug for Splitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Splitter")
            .field("flows", &self.flows.len())
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl Splitter {
    pub fn new(rules: Arc<LiveRules>, names_of: NamesOf, tunnel_up: TunnelIsUp, config: SplitterConfig) -> Self {
        Self {
            rules,
            names_of,
            tunnel_up,
            config,
            flows: FlowTable::new(config.udp_idle),
            pending: HashMap::new(),
            pending_bytes: 0,
            fragments: fragment_table(),
            reply_fragments: fragment_table(),
            down: None,
            game_routes: SharedGameRoutes::default(),
        }
    }

    /// Reads the routes learned for games set to "auto" from `routes` (without it, such a game
    /// goes direct). Whoever measures them records them there; a game's new flows see them once
    /// it has no live flow.
    pub fn with_game_routes(mut self, routes: SharedGameRoutes) -> Self {
        self.game_routes = routes;
        self
    }

    /// The listed games of the live flows, with each remote address they talk to (see
    /// [`FlowTable::game_destinations`]).
    pub fn game_destinations(&self, now: Instant) -> Vec<GameDestination> {
        self.flows.game_destinations(now)
    }

    /// Whether the tunnel is up now. Notes when it was first seen down.
    fn tunnel_is_up(&mut self, now: Instant) -> bool {
        let up = (self.tunnel_up)();
        self.note_tunnel(up, now);
        up
    }

    fn note_tunnel(&mut self, up: bool, now: Instant) {
        if up {
            self.down = None;
        } else if self.down.is_none() {
            self.down = Some(Outage { since: now, flows_forgotten: false });
        }
    }

    /// Whether the tunnel has been down for [`TUNNEL_DOWN_GRACE`] or longer.
    fn grace_over(&self, now: Instant) -> bool {
        self.down.is_some_and(|d| now.saturating_duration_since(d.since) >= TUNNEL_DOWN_GRACE)
    }

    /// The tunnel server's address, which always goes direct, is now `server` (a new server,
    /// or the first one: the mode was Off at start). New flows to the old one follow the rules;
    /// flows already decided keep their route.
    pub fn set_server(&mut self, server: Option<Ipv4Addr>) {
        self.config.server = server;
    }

    /// The tunnel server's address that goes direct.
    pub fn server(&self) -> Option<Ipv4Addr> {
        self.config.server
    }

    /// The rules in force now.
    pub fn rules(&self) -> Arc<TunnelRules> {
        self.rules.get()
    }

    /// The way of one packet that a program sent (captured on the adapter).
    pub fn route(&mut self, pkt: &[u8], now: Instant) -> Verdict {
        if pkt.first().is_some_and(|b| b >> 4 == 6) {
            return Verdict::Stack;
        }
        let Some((parsed, first_fragment, len)) = parse(pkt) else { return Verdict::Drop };
        // Held packets are kept without trailing bytes.
        let pkt = pkt.get(..len).unwrap_or(pkt);
        let (key, flags) = match parsed {
            Parsed::Flow(key, flags) => (key, flags),
            Parsed::Fragment(frag) => return self.route_fragment(frag, pkt, now),
            Parsed::Other => return Verdict::Stack,
        };
        if key.proto == UDP && key.dst == SocketAddrV4::new(ADAPTER_DNS, 53) {
            return Verdict::Dns;
        }
        if let Some(frag) = first_fragment {
            self.fragments.remember(frag, key, now);
        }
        if self.pending.contains_key(&key) {
            return self.hold(key, pkt);
        }
        if let Some((route, treatment)) = self.flows.outbound_treated(key, flags, now) {
            return verdict(route, treatment);
        }
        self.new_flow(key, flags, pkt, now)
    }

    /// How `key` goes by the current state: direct for a source outside the adapter's own
    /// subnet, else [`decide_flow`]. A game set to "auto" stays on the route of its live flows;
    /// without one it takes the learned route.
    fn choose(
        &mut self,
        rules: &TunnelRules,
        key: FlowKey,
        app: Option<&str>,
        names: &[Arc<str>],
        up: bool,
        now: Instant,
    ) -> Decision {
        let SplitterConfig { server, own_net, .. } = self.config;
        if !in_net(*key.src.ip(), own_net.0, own_net.1) {
            return Decision::direct(None);
        }
        let (flows, routes) = (&mut self.flows, &self.game_routes);
        let learned = |game: &str| match flows.game_route(game, now) {
            Some(Route::Tunnel) => Learned::Server,
            Some(Route::Direct) => Learned::Direct,
            None => match routes.read() {
                Ok(routes) => routes.route(game),
                Err(poisoned) => poisoned.into_inner().route(game),
            },
        };
        decide_flow(rules, learned, *key.dst.ip(), app, names, up, server, own_net)
    }

    fn new_flow(&mut self, key: FlowKey, flags: TcpFlags, pkt: &[u8], now: Instant) -> Verdict {
        let rules = self.rules.get();
        if refuse_doh(&rules, key.dst, key.proto) {
            return if key.proto == TCP { Verdict::RefuseTcp } else { Verdict::Drop };
        }
        // Only a bare SYN opens a TCP connection. Any other TCP packet without a flow belongs
        // to one we don't know (expired or forgotten): it goes to the stack and stays direct,
        // so a running connection never moves into the tunnel mid-stream. A reset is passed on
        // but not stored. A connection of the tunnel that was forgotten while open gets a reset
        // instead: the stack would drop its packets without a word.
        //
        // In mode Off, TCP reaches the splitter only while such connections are remembered
        // (see `Dispatch::skips_splitter`). Nothing is stored then: once TCP goes past the
        // splitter again, a stored connection's end would go unseen, and the stale entry would
        // hold a later connection on the same ports direct.
        if key.proto == TCP && rules.mode() == TunnelMode::Off {
            if flags.opens() || flags.rst {
                self.flows.clear_forgotten(key);
            } else if self.flows.was_forgotten(key, now) {
                return Verdict::RefuseTcp;
            }
            return Verdict::Stack;
        }
        if key.proto == TCP && !flags.opens() {
            if self.flows.was_forgotten(key, now) {
                if !flags.rst {
                    return Verdict::RefuseTcp;
                }
                self.flows.clear_forgotten(key);
            } else if !flags.rst {
                self.flows.insert(key, Route::Direct, flags, now);
            }
            return Verdict::Stack;
        }
        if key.proto == TCP {
            // A new connection on the ports of a forgotten one.
            self.flows.clear_forgotten(key);
        }
        let SplitterConfig { server, own_net, .. } = self.config;
        let dst = *key.dst.ip();
        let up = self.tunnel_is_up(now);
        // Already direct without names or program: no slow lookups.
        let settled = builtin_direct(dst, server, own_net) || !up || !in_net(*key.src.ip(), own_net.0, own_net.1);
        let names = if settled { Vec::new() } else { (self.names_of)(dst) };
        let can_wait = self.pending.len() < PENDING_FLOWS_MAX
            && self.pending_bytes.saturating_add(pkt.len()) <= PENDING_BYTES_MAX;
        if !settled && can_wait && needs_app(&rules, &names) {
            self.pending_bytes += pkt.len();
            self.pending.insert(key, Pending { since: now, packets: vec![pkt.to_vec()], bytes: pkt.len() });
            return Verdict::NeedApp(key);
        }
        let decision = self.choose(&rules, key, None, &names, up, now);
        let (route, treatment) = (decision.route, decision.treatment);
        self.flows.insert_decision(key, decision, flags, now);
        verdict(route, treatment)
    }

    /// Holds one more packet of a waiting flow, if it may.
    fn hold(&mut self, key: FlowKey, pkt: &[u8]) -> Verdict {
        let room = self.pending_bytes.saturating_add(pkt.len()) <= PENDING_BYTES_MAX;
        match self.pending.get_mut(&key) {
            Some(p) if room && p.packets.len() < PENDING_PACKETS_MAX => {
                p.packets.push(pkt.to_vec());
                p.bytes += pkt.len();
                self.pending_bytes += pkt.len();
                Verdict::Held
            }
            _ => Verdict::Drop,
        }
    }

    fn route_fragment(&mut self, frag: FragKey, pkt: &[u8], now: Instant) -> Verdict {
        let Some(key) = self.fragments.get(frag, now) else { return Verdict::Stack };
        if self.pending.contains_key(&key) {
            return self.hold(key, pkt);
        }
        match self.flows.outbound_treated(key, TcpFlags::default(), now) {
            Some((route, treatment)) => verdict(route, treatment),
            // A forgotten connection of the tunnel: a later fragment has no TCP header to answer
            // with a reset, so it is only dropped.
            None if self.flows.was_forgotten(key, now) => Verdict::Drop,
            None => Verdict::Stack,
        }
    }

    /// The program of a waiting flow is known (`app`: its file name, `None` if it couldn't be
    /// found, or the lookup couldn't be asked). Decides the flow by the current rules and
    /// tunnel state and returns its held packets. `None` if the flow isn't waiting (already
    /// decided, or never asked).
    pub fn resolve_app(&mut self, key: FlowKey, app: Option<&str>, now: Instant) -> Option<Released> {
        let pending = self.pending.remove(&key)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(pending.bytes);
        let rules = self.rules.get();
        let up = self.tunnel_is_up(now);
        let names = if up { (self.names_of)(*key.dst.ip()) } else { Vec::new() };
        let decision = self.choose(&rules, key, app, &names, up, now);
        let (route, treatment) = (decision.route, decision.treatment);
        let mut decision = Some(decision);
        for pkt in &pending.packets {
            if let Some((Parsed::Flow(k, flags), _, _)) = parse(pkt)
                && k == key
            {
                match decision.take() {
                    Some(d) => self.flows.insert_decision(key, d, flags, now),
                    None => {
                        self.flows.outbound(key, flags, now);
                    }
                }
            }
        }
        if let Some(d) = decision {
            self.flows.insert_decision(key, d, TcpFlags::default(), now);
        }
        Some(Released { key, route, treatment, packets: pending.packets })
    }

    /// Decides, without their program, the flows that waited [`PENDING_WAIT`] or longer, and
    /// returns their held packets. Call it often (every 100 ms or so).
    pub fn expire_pending(&mut self, now: Instant) -> Vec<Released> {
        let late: Vec<FlowKey> = self
            .pending
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.since) >= PENDING_WAIT)
            .map(|(k, _)| *k)
            .collect();
        late.into_iter().filter_map(|key| self.resolve_app(key, None, now)).collect()
    }

    /// Notes a packet sent back to a program (from the tunnel or the stack), so the flow
    /// table sees both ends of a TCP connection close.
    pub fn note_reply(&mut self, pkt: &[u8], now: Instant) {
        if let Some((key, flags)) = FlowKey::from_ipv4(pkt) {
            self.flows.note_reply(key, flags, now);
        }
    }

    /// Whether a well-formed IPv4 packet that came out of the tunnel may go on to the program:
    /// - a TCP or UDP reply on a live flow that goes through the tunnel (its addresses and
    ///   ports swapped);
    /// - a later fragment of such a reply, when its first fragment passed less than
    ///   [`FRAGMENT_TTL`] ago (a later fragment that comes before the first is dropped);
    /// - an ICMP error (destination unreachable, time exceeded, parameter problem) about a
    ///   packet of such a flow.
    ///
    /// Anything else was not asked for (a new connection from outside, another protocol, a
    /// reply for a direct flow), and the caller drops it. Changes only the reply fragments.
    pub fn is_tunnel_reply(&mut self, pkt: &[u8], now: Instant) -> bool {
        let Some((parsed, first_fragment, _)) = parse(pkt) else { return false };
        match parsed {
            Parsed::Flow(key, _) => {
                let flow = key.reversed();
                if !self.flows.is_tunnel(flow, now) {
                    return false;
                }
                if let Some(frag) = first_fragment {
                    self.reply_fragments.remember(frag, flow, now);
                }
                true
            }
            Parsed::Fragment(frag) => {
                self.reply_fragments.get(frag, now).is_some_and(|flow| self.flows.is_tunnel(flow, now))
            }
            Parsed::Other => icmp_error_flow(pkt).is_some_and(|flow| self.flows.is_tunnel(flow, now)),
        }
    }

    /// Call it when the tunnel client stops (mode Off, a new server): it forgets every flow that
    /// goes through the tunnel, and the direct TCP connections too. Returns how many tunnel
    /// flows were forgotten (the direct TCP connections are not counted). A UDP flow's next
    /// packet is decided again; a tunnel TCP connection's next packet gets a reset
    /// ([`Verdict::RefuseTcp`]), so its program reconnects (see [`FlowTable`]). A direct TCP
    /// connection that goes on is stored again, direct, by its next packet (see
    /// [`FlowTable::forget_tunnel_and_direct_tcp_flows`]). Waiting flows are left alone: they
    /// are decided with the tunnel state at their answer.
    pub fn forget_flows_of_stopped_client(&mut self, now: Instant) -> usize {
        self.flows.forget_tunnel_and_direct_tcp_flows(now)
    }

    /// How many open TCP connections of the tunnel that were forgotten are remembered.
    pub fn forgotten_tcp_len(&self) -> usize {
        self.flows.forgotten_len()
    }

    /// The same count, readable without the splitter's lock (it may lag a little). While it is
    /// 0, no TCP packet needs the splitter for a reset.
    pub fn forgotten_tcp_count(&self) -> Arc<AtomicUsize> {
        self.flows.forgotten_count()
    }

    /// The tunnel refused this packet, which the splitter had sent there: the tunnel is down.
    /// - [`Verdict::Drop`]: the flow had a reply and the tunnel has been down for less than
    ///   [`TUNNEL_DOWN_GRACE`]. The flow is kept and this packet is lost, as on a link that
    ///   lost it; the program sends it again.
    /// - Otherwise the flow is forgotten (the grace is over, or nothing ran in it yet):
    ///   - [`Verdict::Stack`] for UDP, a bare SYN (no connection yet) or the program's own
    ///     reset: fail-open, the stack takes it (and dials a SYN directly);
    ///   - [`Verdict::RefuseTcp`] for any other TCP packet: the connection gets a reset and its
    ///     program reconnects (directly while the tunnel is down). The stack doesn't know the
    ///     connection and would drop the packet without a word. A later fragment of it is
    ///     dropped ([`Verdict::Drop`]): it has no TCP header to answer.
    pub fn tunnel_refused(&mut self, pkt: &[u8], now: Instant) -> Verdict {
        self.note_tunnel(false, now);
        let (key, flags, whole) = match parse(pkt) {
            Some((Parsed::Flow(key, flags), _, _)) => (key, flags, true),
            Some((Parsed::Fragment(frag), _, _)) => match self.fragments.get(frag, now) {
                Some(key) => (key, TcpFlags::default(), false),
                None => return Verdict::Stack,
            },
            _ => return Verdict::Stack,
        };
        if self.flows.is_answered_tunnel(key, now) && !self.grace_over(now) {
            return Verdict::Drop;
        }
        if key.proto == TCP && whole && (flags.opens() || flags.rst) {
            self.flows.remove(&key);
            self.flows.clear_forgotten(key);
            return Verdict::Stack;
        }
        self.flows.forget(key, now);
        if !self.flows.was_forgotten(key, now) {
            Verdict::Stack
        } else if whole {
            Verdict::RefuseTcp
        } else {
            Verdict::Drop
        }
    }

    /// Follows the tunnel's state; call it every tick (100 ms or so). Once the tunnel has been
    /// down for [`TUNNEL_DOWN_GRACE`], its flows are forgotten, once per outage, as with
    /// [`Splitter::forget_flows_of_stopped_client`] (but the direct TCP connections stay).
    /// Returns how many were forgotten then.
    pub fn watch_tunnel(&mut self, now: Instant) -> Option<usize> {
        self.tunnel_is_up(now);
        if !self.grace_over(now) {
            return None;
        }
        match &mut self.down {
            Some(d) if !d.flows_forgotten => {
                d.flows_forgotten = true;
                Some(self.flows.forget_tunnel_flows(now))
            }
            _ => None,
        }
    }

    /// Forgets expired flows, fragments and forgotten connections (looks at all of them). Call
    /// it every 5 to 10 seconds so idle flows don't hold memory until the table is full.
    pub fn sweep(&mut self, now: Instant) {
        self.flows.sweep(now);
        self.fragments.sweep(now);
        self.reply_fragments.sweep(now);
    }

    pub fn flows(&self) -> &FlowTable {
        &self.flows
    }

    /// How many flows wait for their program.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// How many bytes are held for waiting flows.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// How many fragmented datagrams are remembered.
    pub fn fragments_len(&self) -> usize {
        self.fragments.len()
    }

    /// How many fragmented replies from the tunnel are remembered.
    pub fn reply_fragments_len(&self) -> usize {
        self.reply_fragments.len()
    }
}

fn verdict(route: Route, treatment: Treatment) -> Verdict {
    match route {
        Route::Tunnel => Verdict::Tunnel(treatment),
        Route::Direct => Verdict::Stack,
    }
}

#[cfg(test)]
mod tests;
