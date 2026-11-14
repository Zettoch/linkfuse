//! Which way each captured IPv4 flow goes: through the tunnel, or direct (to the TCP/IP stack,
//! which dials it over a link as before).
//!
//! The adapter reader hands every captured IPv4 packet to [`Splitter::route`]. The first packet
//! of a flow (protocol + source + destination) decides its route, with [`decide`]:
//! 1. the built-in direct list (private and LAN ranges, loopback, link-local, multicast and
//!    broadcast, the adapter's own range, the tunnel server) always goes direct;
//! 2. while the tunnel is not up, new flows go direct (fail-open);
//! 3. otherwise the rules decide, by the program and every name its address was looked up as
//!    (a listed name wins).
//!
//! Later packets follow the stored route ([`FlowTable`]), so a flow never moves between the
//! tunnel and the stack. A rule change applies to new flows only. When the tunnel becomes
//! unavailable, [`Splitter::forget_tunnel_flows`] makes its flows decide again (direct): for
//! TCP the stack then resets the connection and the program reconnects at once. Only a bare
//! SYN, or the first packet of a UDP flow, starts a fresh decision: any other TCP packet of an
//! unknown flow (expired or forgotten) goes direct, so it can't move into the tunnel mid-stream.
//!
//! Finding a flow's program is slow (a blocking system call). It is asked only when it can
//! change the route: mode Only listed or All except, an app list with entries, and no listed
//! name already decided. The first packet then waits ([`Verdict::NeedApp`]); the caller looks
//! the program up on another thread and passes the answer to [`Splitter::resolve_app`], which
//! hands back the held packets with their route. The wait is bounded: a few packets per flow,
//! a cap on waiting flows and bytes, and [`PENDING_WAIT`] at most ([`Splitter::expire_pending`]).
//!
//! IPv6 is not handled here.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use linkfuse_core::config::TunnelMode;
use linkfuse_core::procinfo::Proto;
use linkfuse_core::tunnel_rules::{LiveRules, TunnelRules};

use crate::dns::{ADAPTER_DNS, is_doh_endpoint};
use crate::flows::in_net;

/// The IP protocol number of TCP.
pub const TCP: u8 = 6;
/// The IP protocol number of UDP.
pub const UDP: u8 = 17;

/// Most flows remembered. The least recently seen one makes room.
pub const FLOW_TABLE_MAX: usize = 65_536;
/// A TCP flow is forgotten this long after its last packet.
pub const TCP_IDLE: Duration = Duration::from_secs(2 * 3600);
/// A TCP flow closed both ways, or reset, is forgotten this long after its last packet.
pub const TCP_CLOSED_IDLE: Duration = Duration::from_secs(10);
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

/// How long the flow of a fragmented datagram is remembered, for its later fragments.
pub const FRAGMENT_TTL: Duration = Duration::from_secs(5);
/// Most fragmented datagrams remembered.
pub const FRAGMENTS_MAX: usize = 1024;

/// Always direct, whatever the rules: this network, private ranges, carrier-grade NAT,
/// loopback, link-local, LinkFuse's own and the benchmark range (198.18.0.0/15, which holds the
/// adapter's /30), multicast, and reserved and broadcast.
const BUILTIN_DIRECT: [(Ipv4Addr, u8); 10] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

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

/// The parts of an IPv4 header that are used here.
struct V4<'a> {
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
        proto: *header.get(9)?,
        src: addr(12)?,
        dst: addr(16)?,
        id: be(4)?,
        more_fragments: frag & 0x2000 != 0,
        offset: frag & 0x1fff,
        payload: pkt.get(ihl..total)?,
    })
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

/// Reads an IPv4 packet. `None`: not IPv4 or malformed.
fn parse(pkt: &[u8]) -> Option<(Parsed, Option<FragKey>)> {
    let v4 = parse_v4(pkt)?;
    let frag = FragKey { proto: v4.proto, src: v4.src, dst: v4.dst, id: v4.id };
    if v4.offset != 0 {
        return Some((Parsed::Fragment(frag), None));
    }
    let first_fragment = v4.more_fragments.then_some(frag);
    let ports = |p: &[u8]| {
        let b = p.get(..4)?;
        Some((u16::from_be_bytes([*b.first()?, *b.get(1)?]), u16::from_be_bytes([*b.get(2)?, *b.get(3)?])))
    };
    let parsed = match v4.proto {
        TCP => {
            // A TCP header has at least 20 bytes; the flags are in byte 13.
            if v4.payload.len() < 20 {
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
    Some((parsed, first_fragment))
}

impl FlowKey {
    /// The flow of an IPv4 TCP or UDP packet, and its TCP flags. `None` for anything else: not
    /// IPv4, malformed, another protocol, or a fragment other than the first (no ports).
    pub fn from_ipv4(pkt: &[u8]) -> Option<(FlowKey, TcpFlags)> {
        match parse(pkt)? {
            (Parsed::Flow(key, flags), _) => Some((key, flags)),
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

/// Whether `dst` always goes direct: the built-in ranges, the adapter's own subnet `own_net`,
/// or the tunnel server.
pub fn builtin_direct(dst: Ipv4Addr, server: Option<Ipv4Addr>, own_net: (Ipv4Addr, u8)) -> bool {
    BUILTIN_DIRECT.iter().any(|(net, prefix)| in_net(dst, *net, *prefix))
        || in_net(dst, own_net.0, own_net.1)
        || server == Some(dst)
}

/// The route of a new flow to `dst`, sent by `app` (its file name, if known), whose address
/// was looked up as `names`. In this order: the built-in direct list, fail-open while the
/// tunnel is not up, then the rules (a listed name wins).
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
    if rules.wants_tunnel_for(app, names) { Route::Tunnel } else { Route::Direct }
}

/// Whether a new flow to `dst` must be refused because it goes to a public encrypted DNS
/// service (while the mode is not off and the rules have domains), so that the program falls
/// back to the system's DNS. TCP gets a reset, UDP (QUIC, DNS over QUIC) is dropped.
pub fn refuse_doh(rules: &TunnelRules, dst: SocketAddrV4, proto: u8) -> bool {
    (proto == TCP || proto == UDP)
        && rules.mode() != TunnelMode::Off
        && rules.has_domains()
        && is_doh_endpoint((*dst.ip()).into(), dst.port())
}

/// Whether finding the program could change a new flow's route (see the module docs).
fn needs_app(rules: &TunnelRules, names: &[Arc<str>]) -> bool {
    matches!(rules.mode(), TunnelMode::OnlyListed | TunnelMode::AllExcept)
        && rules.has_apps()
        && !rules.is_listed(None, names)
}

/// What the TCP flow table knows of a connection's end.
#[derive(Debug, Clone, Copy, Default)]
struct TcpEnd {
    fin_out: bool,
    fin_in: bool,
    rst: bool,
}

impl TcpEnd {
    fn closed(&self) -> bool {
        self.rst || (self.fin_out && self.fin_in)
    }
}

#[derive(Debug)]
struct Flow {
    route: Route,
    last_seen: Instant,
    /// Its key in `FlowTable::lru`.
    seq: u64,
    end: TcpEnd,
}

/// The route of each known flow. Bounded ([`FLOW_TABLE_MAX`]: the least recently seen flow
/// makes room); idle flows expire: TCP [`TCP_IDLE`] after the last packet ([`TCP_CLOSED_IDLE`]
/// once closed both ways or reset), UDP after `udp_idle`.
#[derive(Debug)]
pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    /// Every flow by when it was last seen: least recent first.
    lru: BTreeMap<u64, FlowKey>,
    next: u64,
    max: usize,
    udp_idle: Duration,
    last_sweep: Option<Instant>,
}

impl FlowTable {
    pub fn new(udp_idle: Duration) -> Self {
        Self::with_max(FLOW_TABLE_MAX, udp_idle)
    }

    pub fn with_max(max: usize, udp_idle: Duration) -> Self {
        Self { flows: HashMap::new(), lru: BTreeMap::new(), next: 0, max: max.max(1), udp_idle, last_sweep: None }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    fn idle_limit(&self, key: &FlowKey, flow: &Flow) -> Duration {
        match key.proto {
            TCP if flow.end.closed() => TCP_CLOSED_IDLE,
            TCP => TCP_IDLE,
            _ => self.udp_idle,
        }
    }

    fn expired(&self, key: &FlowKey, flow: &Flow, now: Instant) -> bool {
        now.saturating_duration_since(flow.last_seen) >= self.idle_limit(key, flow)
    }

    fn remove(&mut self, key: &FlowKey) {
        if let Some(flow) = self.flows.remove(key) {
            self.lru.remove(&flow.seq);
        }
    }

    /// Marks `key` as seen now and applies `apply` to its TCP end. `false` if unknown.
    fn touch(&mut self, key: &FlowKey, now: Instant, apply: impl FnOnce(&mut TcpEnd)) -> bool {
        let seq = self.next;
        let Some(flow) = self.flows.get_mut(key) else { return false };
        self.next += 1;
        self.lru.remove(&flow.seq);
        self.lru.insert(seq, *key);
        flow.seq = seq;
        flow.last_seen = now;
        if key.proto == TCP {
            apply(&mut flow.end);
        }
        true
    }

    /// The route of a known, live flow for a packet the program sent, noting the packet.
    /// `None` when the flow is unknown or has expired (it is then forgotten), and for a new
    /// connection (SYN without ACK) on the ports of a closed one: the caller decides again.
    pub fn outbound(&mut self, key: FlowKey, flags: TcpFlags, now: Instant) -> Option<Route> {
        let flow = self.flows.get(&key)?;
        let reused = key.proto == TCP && flow.end.closed() && flags.syn && !flags.ack;
        if reused || self.expired(&key, flow, now) {
            self.remove(&key);
            return None;
        }
        let route = flow.route;
        self.touch(&key, now, |end| {
            end.fin_out |= flags.fin;
            end.rst |= flags.rst;
        });
        Some(route)
    }

    /// Stores the route of a new flow, from its first packet (with `flags`).
    pub fn insert(&mut self, key: FlowKey, route: Route, flags: TcpFlags, now: Instant) {
        self.remove(&key);
        if self.flows.len() >= self.max {
            if self.last_sweep.is_none_or(|last| now.saturating_duration_since(last) >= SWEEP_EVERY) {
                self.sweep(now);
            }
            while self.flows.len() >= self.max {
                let Some((_, oldest)) = self.lru.pop_first() else { break };
                self.flows.remove(&oldest);
            }
        }
        let seq = self.next;
        self.next += 1;
        let end = TcpEnd { fin_out: flags.fin, fin_in: false, rst: flags.rst };
        self.flows.insert(key, Flow { route, last_seen: now, seq, end });
        self.lru.insert(seq, key);
    }

    /// Notes a packet that the remote side sent back to the program (its addresses swapped):
    /// keeps the flow alive and sees its FIN or RST. Unknown flows are ignored.
    pub fn note_reply(&mut self, key: FlowKey, flags: TcpFlags, now: Instant) {
        let key = key.reversed();
        if self.flows.get(&key).is_none_or(|flow| self.expired(&key, flow, now)) {
            return;
        }
        self.touch(&key, now, |end| {
            end.fin_in |= flags.fin;
            end.rst |= flags.rst;
        });
    }

    /// Forgets every flow that goes through the tunnel; returns how many.
    pub fn forget_tunnel_flows(&mut self) -> usize {
        let before = self.flows.len();
        let lru = &mut self.lru;
        self.flows.retain(|_, flow| {
            let keep = flow.route != Route::Tunnel;
            if !keep {
                lru.remove(&flow.seq);
            }
            keep
        });
        before - self.flows.len()
    }

    /// Forgets every expired flow (looks at all of them).
    pub fn sweep(&mut self, now: Instant) {
        let expired: Vec<FlowKey> =
            self.flows.iter().filter(|(key, flow)| self.expired(key, flow, now)).map(|(key, _)| *key).collect();
        for key in &expired {
            self.remove(key);
        }
        self.last_sweep = Some(now);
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

/// What the splitter tells the adapter reader to do with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Hand it to the TCP/IP stack (direct, or not a flow the splitter decides).
    Stack,
    /// Send it through the tunnel.
    Tunnel,
    /// A question to the adapter's DNS server (UDP to [`ADAPTER_DNS`] port 53).
    Dns,
    /// A TCP connection to an encrypted DNS service: answer with a reset.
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

/// The fixed settings of a [`Splitter`].
#[derive(Debug, Clone, Copy)]
pub struct SplitterConfig {
    /// The tunnel server's address: always direct.
    pub server: Option<Ipv4Addr>,
    /// The adapter's own subnet: always direct.
    pub own_net: (Ipv4Addr, u8),
    /// UDP flows are forgotten after this long without a packet.
    pub udp_idle: Duration,
}

/// Decides each captured IPv4 packet's way. Owned by the adapter reader; every call takes the
/// current time, so tests can drive it.
pub struct Splitter {
    rules: Arc<LiveRules>,
    names_of: NamesOf,
    tunnel_up: TunnelIsUp,
    config: SplitterConfig,
    flows: FlowTable,
    pending: HashMap<FlowKey, Pending>,
    pending_bytes: usize,
    /// Fragmented datagrams: their flow and when the first fragment was seen.
    fragments: HashMap<FragKey, (FlowKey, Instant)>,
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
            fragments: HashMap::new(),
        }
    }

    /// The way of one packet that a program sent (captured on the adapter).
    pub fn route(&mut self, pkt: &[u8], now: Instant) -> Verdict {
        if pkt.first().is_some_and(|b| b >> 4 == 6) {
            return Verdict::Stack;
        }
        let Some((parsed, first_fragment)) = parse(pkt) else { return Verdict::Drop };
        let (key, flags) = match parsed {
            Parsed::Flow(key, flags) => (key, flags),
            Parsed::Fragment(frag) => return self.route_fragment(frag, pkt, now),
            Parsed::Other => return Verdict::Stack,
        };
        if key.proto == UDP && key.dst == SocketAddrV4::new(ADAPTER_DNS, 53) {
            return Verdict::Dns;
        }
        if let Some(frag) = first_fragment {
            self.remember_fragment(frag, key, now);
        }
        if self.pending.contains_key(&key) {
            return self.hold(key, pkt);
        }
        if let Some(route) = self.flows.outbound(key, flags, now) {
            return verdict(route);
        }
        self.new_flow(key, flags, pkt, now)
    }

    fn new_flow(&mut self, key: FlowKey, flags: TcpFlags, pkt: &[u8], now: Instant) -> Verdict {
        let rules = self.rules.get();
        if refuse_doh(&rules, key.dst, key.proto) {
            return if key.proto == TCP { Verdict::RefuseTcp } else { Verdict::Drop };
        }
        // A TCP packet that doesn't open a connection (no SYN, or SYN+ACK) belongs to one we
        // don't know: an expired or forgotten flow. It goes to the stack and stays direct, so a
        // running connection never moves into the tunnel mid-stream. A lone reset is not stored.
        if key.proto == TCP && !(flags.syn && !flags.ack) {
            if !flags.rst {
                self.flows.insert(key, Route::Direct, flags, now);
            }
            return Verdict::Stack;
        }
        let SplitterConfig { server, own_net, .. } = self.config;
        let dst = *key.dst.ip();
        let up = (self.tunnel_up)();
        // Already decided without names or program: no slow lookups.
        let settled = builtin_direct(dst, server, own_net) || !up;
        let names = if settled { Vec::new() } else { (self.names_of)(dst) };
        // A lone reset of an unknown flow is passed on, not remembered and not held.
        let lone_rst = key.proto == TCP && flags.rst;
        let can_wait = self.pending.len() < PENDING_FLOWS_MAX
            && self.pending_bytes.saturating_add(pkt.len()) <= PENDING_BYTES_MAX;
        if !settled && !lone_rst && can_wait && needs_app(&rules, &names) {
            self.pending_bytes += pkt.len();
            self.pending.insert(key, Pending { since: now, packets: vec![pkt.to_vec()], bytes: pkt.len() });
            return Verdict::NeedApp(key);
        }
        let route = decide(&rules, dst, None, &names, up, server, own_net);
        if !lone_rst {
            self.flows.insert(key, route, flags, now);
        }
        verdict(route)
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
        let Some(&(key, seen)) = self.fragments.get(&frag) else { return Verdict::Stack };
        if now.saturating_duration_since(seen) >= FRAGMENT_TTL {
            self.fragments.remove(&frag);
            return Verdict::Stack;
        }
        if self.pending.contains_key(&key) {
            return self.hold(key, pkt);
        }
        match self.flows.outbound(key, TcpFlags::default(), now) {
            Some(route) => verdict(route),
            None => Verdict::Stack,
        }
    }

    fn remember_fragment(&mut self, frag: FragKey, key: FlowKey, now: Instant) {
        if self.fragments.len() >= FRAGMENTS_MAX && !self.fragments.contains_key(&frag) {
            self.fragments.retain(|_, (_, seen)| now.saturating_duration_since(*seen) < FRAGMENT_TTL);
            if self.fragments.len() >= FRAGMENTS_MAX
                && let Some(oldest) = self.fragments.iter().min_by_key(|(_, (_, seen))| *seen).map(|(k, _)| *k)
            {
                self.fragments.remove(&oldest);
            }
        }
        self.fragments.insert(frag, (key, now));
    }

    /// The program of a waiting flow is known (`app`: its file name, `None` if it couldn't be
    /// found). Decides the flow by the current rules and tunnel state and returns its held
    /// packets. `None` if the flow isn't waiting (already decided, or never asked).
    pub fn resolve_app(&mut self, key: FlowKey, app: Option<&str>, now: Instant) -> Option<Released> {
        let pending = self.pending.remove(&key)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(pending.bytes);
        let rules = self.rules.get();
        let SplitterConfig { server, own_net, .. } = self.config;
        let dst = *key.dst.ip();
        let up = (self.tunnel_up)();
        let names = if up { (self.names_of)(dst) } else { Vec::new() };
        let route = decide(&rules, dst, app, &names, up, server, own_net);
        let mut first = true;
        for pkt in &pending.packets {
            if let Some((Parsed::Flow(k, flags), _)) = parse(pkt)
                && k == key
            {
                if first {
                    self.flows.insert(key, route, flags, now);
                    first = false;
                } else {
                    self.flows.outbound(key, flags, now);
                }
            }
        }
        if first {
            self.flows.insert(key, route, TcpFlags::default(), now);
        }
        Some(Released { key, route, packets: pending.packets })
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

    /// Forgets every flow that goes through the tunnel (call it when the tunnel becomes
    /// unavailable): their next packet is decided again. Returns how many. Waiting flows are
    /// left alone: they are decided with the tunnel state at their answer.
    pub fn forget_tunnel_flows(&mut self) -> usize {
        self.flows.forget_tunnel_flows()
    }

    /// Forgets expired flows and fragments. Call it now and then (every few seconds) so idle
    /// flows don't hold memory until the table is full.
    pub fn sweep(&mut self, now: Instant) {
        self.flows.sweep(now);
        self.fragments.retain(|_, (_, seen)| now.saturating_duration_since(*seen) < FRAGMENT_TTL);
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
}

fn verdict(route: Route) -> Verdict {
    match route {
        Route::Tunnel => Verdict::Tunnel,
        Route::Direct => Verdict::Stack,
    }
}

#[cfg(test)]
mod tests;
