use super::dnsfront::*;
use super::lookup::*;
use super::*;
use crate::dns::wire::{self, FLAG_QR, FLAG_TC, rcode};
use crate::dns::{DirectUpstream, DnsService, DomainTable, LinkDns, TunnelUpstream, UpstreamFuture};
use crate::tunnel::Features;
use crate::splitter::{FORGOTTEN_TCP_TTL, FlowKey, PENDING_WAIT, SplitterConfig, TCP_CLOSED_IDLE, TUNNEL_DOWN_GRACE};
use etherparse::{NetSlice, PacketBuilder, PacketBuilderStep, SlicedPacket, TcpHeader, TransportSlice};
use linkfuse_core::config::{
    BondingConfig, BondingScope, GameEntry, GameRouteChoice, GamesConfig, SystemConfig, TunnelConfig, TunnelMode,
};
use linkfuse_core::procinfo::Proto;
use linkfuse_core::{LinkKind, LinkTable, TunnelRules};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const APP_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const SITE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const OWN_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 30);

// ---- packets ----

fn tcp(sport: u16, dst: Ipv4Addr, dport: u16, flags: impl FnOnce(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>) -> Vec<u8> {
    let mut v = Vec::new();
    flags(PacketBuilder::ipv4(APP_IP.octets(), dst.octets(), 64).tcp(sport, dport, 1_000, 64_240)).write(&mut v, &[1, 2]).expect("build");
    v
}

fn syn(sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
    tcp(sport, dst, dport, |b| b.syn())
}

fn udp_from(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ipv4(src.ip().octets(), dst.ip().octets(), 64).udp(src.port(), dst.port()).write(&mut v, payload).expect("build");
    v
}

fn udp(sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
    udp_from(SocketAddrV4::new(APP_IP, sport), SocketAddrV4::new(dst, dport), &[7; 20])
}

/// The same flow sent back by the remote side, with `flags`.
fn reply_to(pkt: &[u8], flags: impl FnOnce(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>) -> Vec<u8> {
    let (key, _) = FlowKey::from_ipv4(pkt).expect("flow");
    let mut v = Vec::new();
    flags(PacketBuilder::ipv4(key.dst.ip().octets(), key.src.ip().octets(), 64).tcp(key.dst.port(), key.src.port(), 5, 100))
        .write(&mut v, &[])
        .expect("build");
    v
}

fn key_of(pkt: &[u8]) -> FlowKey {
    FlowKey::from_ipv4(pkt).expect("flow").0
}

// ---- DNS messages ----

fn dns_query(id: u16, name: &str, edns: Option<u16>) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 0]);
    q.extend_from_slice(&u16::from(edns.is_some()).to_be_bytes());
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]); // A, IN
    if let Some(size) = edns {
        q.push(0); // root name
        q.extend_from_slice(&41u16.to_be_bytes()); // OPT
        q.extend_from_slice(&size.to_be_bytes());
        q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    }
    q
}

/// An answer to `query` (without its OPT) with `count` A records.
fn dns_answer(query: &[u8], count: usize) -> Vec<u8> {
    let q = wire::question(query).expect("question");
    let mut a = query[..q.end].to_vec();
    a[2] |= 0x80; // QR
    a[3] |= 0x80; // RA
    a[6..8].copy_from_slice(&(count as u16).to_be_bytes());
    a[10..12].copy_from_slice(&[0, 0]);
    for i in 0..count {
        a.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        a.extend_from_slice(&[93, 184, (i / 256) as u8, (i % 256) as u8]);
    }
    a
}

// ---- fakes ----

/// Through the tunnel, as in 0.7.1 (no bonding, not a game).
const TUNNEL: Verdict = Verdict::Tunnel(Treatment { bonded: false, twice: false, game: false });

/// A tunnel that records what it is sent (and each packet's treatment), and can be down.
#[derive(Default)]
struct FakeTunnel {
    down: AtomicBool,
    sent: Mutex<Vec<(Vec<u8>, Treatment)>>,
    tx: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
}

impl FakeTunnel {
    fn sent(&self) -> Vec<Vec<u8>> {
        self.sent.lock().expect("lock").iter().map(|(p, _)| p.clone()).collect()
    }

    fn sent_treated(&self) -> Vec<(Vec<u8>, Treatment)> {
        self.sent.lock().expect("lock").clone()
    }
}

impl TunnelSend for FakeTunnel {
    fn send(&self, pkt: &[u8], treatment: Treatment) -> Result<(), TunnelDown> {
        if self.down.load(Ordering::Relaxed) {
            return Err(TunnelDown);
        }
        self.sent.lock().expect("lock").push((pkt.to_vec(), treatment));
        if let Some(tx) = &*self.tx.lock().expect("lock") {
            let _ = tx.send(pkt.to_vec());
        }
        Ok(())
    }
}

fn rules(mode: TunnelMode, apps: &[&str], domains: &[&str]) -> TunnelRules {
    let cfg = TunnelConfig {
        mode,
        apps: apps.iter().map(|a| a.to_string()).collect(),
        domains: domains.iter().map(|d| d.to_string()).collect(),
        ..TunnelConfig::default()
    };
    TunnelRules::new(&cfg, &BondingConfig::default(), &GamesConfig::default())
}

fn splitter(rules: Arc<LiveRules>, up: Arc<AtomicBool>) -> Splitter {
    Splitter::new(
        rules,
        Box::new(|_| Vec::new()),
        Box::new(move || up.load(Ordering::Relaxed)),
        SplitterConfig { server: Some(SERVER), own_net: OWN_NET, udp_idle: Duration::from_secs(60) },
    )
}

/// A shared splitter in mode All with the tunnel up: every new flow from the adapter's address
/// to a public address goes through the tunnel.
fn tunnel_splitter() -> Arc<Mutex<Splitter>> {
    let r = Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[])));
    Arc::new(Mutex::new(splitter(r, Arc::new(AtomicBool::new(true)))))
}

/// A dispatcher with fake ends.
struct Rig {
    dispatch: Dispatch,
    tunnel: Arc<FakeTunnel>,
    up: Arc<AtomicBool>,
    rules: Arc<LiveRules>,
    stack: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Receiver<Vec<u8>>,
    dns: mpsc::Receiver<Vec<u8>>,
    /// Kept so an unanswered lookup queue stays full rather than closed.
    _lookup_rx: Option<std::sync::mpsc::Receiver<Ask>>,
}

impl Rig {
    fn new(r: TunnelRules, lookups: LookupQueue, lookup_rx: Option<std::sync::mpsc::Receiver<Ask>>) -> Rig {
        let up = Arc::new(AtomicBool::new(true));
        let tunnel = Arc::new(FakeTunnel::default());
        let (stack_tx, stack) = mpsc::channel(64);
        let (replies_tx, replies) = mpsc::channel(64);
        let (dns_tx, dns) = mpsc::channel(64);
        let rules = Arc::new(LiveRules::new(r));
        let s = splitter(rules.clone(), up.clone());
        let dispatch = Dispatch {
            forgotten_tcp: s.forgotten_tcp_count(),
            splitter: Arc::new(Mutex::new(s)),
            rules: rules.clone(),
            tunnel: tunnel.clone(),
            stack: stack_tx,
            replies: replies_tx,
            dns: dns_tx,
            lookups,
            predial: None,
        };
        Rig { dispatch, tunnel, up, rules, stack, replies, dns, _lookup_rx: lookup_rx }
    }

    /// The tunnel goes down (`false`) or comes back (`true`): the splitter's view and the
    /// tunnel's sends together, as with the real slot.
    fn tunnel_up(&self, up: bool) {
        self.up.store(up, Ordering::Relaxed);
        self.tunnel.down.store(!up, Ordering::Relaxed);
    }

    /// The packets that reached the stack since the last call.
    fn stack_got(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.stack.try_recv().ok()).collect()
    }

    /// The packets sent back to the adapter (resets) since the last call.
    fn resets(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.replies.try_recv().ok()).collect()
    }

    /// With a lookup queue that is always full.
    fn full_lookups(r: TunnelRules) -> Rig {
        let (lookups, rx) = LookupQueue::unanswered();
        Rig::new(r, lookups, Some(rx))
    }
}

// ---- plan ----

fn sys(address: [u8; 4], prefix_len: u8, mtu: u16) -> SystemConfig {
    SystemConfig { address: Ipv4Addr::from(address), prefix_len, mtu, ..SystemConfig::default() }
}

fn setup() -> TunnelSetup {
    TunnelSetup {
        params: Some(TunnelParams {
            server: SocketAddr::from((SERVER, 443)),
            server_key: linkfuse_wire::keys::PublicKey([7; 32]),
            keypair: linkfuse_wire::keys::StaticKeypair::generate(),
        }),
        server: Some(SocketAddr::from((SERVER, 443))),
        rules: Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[]))),
        day_bytes: None,
        client_options: default_client_options(),
        game_routes: Default::default(),
    }
}

#[test]
fn the_tunnel_needs_the_adapter_inside_198_18_0_0_30() {
    assert!(check_tunnel_address(Ipv4Addr::new(198, 18, 0, 1), 30).is_ok());
    for (addr, prefix) in [
        ([198, 18, 0, 5], 30), // another /30
        ([198, 18, 1, 1], 30),
        ([10, 9, 0, 1], 30),
        ([198, 18, 0, 1], 24), // a wider subnet than the server accepts
        ([198, 18, 0, 2], 30), // the adapter's DNS server address
        ([198, 18, 0, 0], 30), // the /30's own address
        ([198, 18, 0, 3], 30), // its broadcast
    ] {
        let why = check_tunnel_address(Ipv4Addr::from(addr), prefix).expect_err("refused");
        assert!(why.contains("198.18.0.0/30"), "{why}");
    }
}

#[test]
fn without_a_tunnel_the_plan_is_as_before() {
    let p = plan(&sys([198, 18, 0, 1], 30, 1500), None);
    assert_eq!(p.mtu, 1500, "same MTU as before");
    assert!(p.tunnel.is_none() && p.warning.is_none());
    let p = plan(&sys([10, 77, 0, 1], 24, 9000), None);
    assert_eq!(p.mtu, 9000);
    assert!(p.tunnel.is_none() && p.warning.is_none());
}

#[test]
fn with_a_tunnel_the_mtu_is_at_most_1420() {
    let p = plan(&sys([198, 18, 0, 1], 30, 1500), Some(setup()));
    assert_eq!(p.mtu, TUNNEL_MTU);
    assert_eq!(TUNNEL_MTU, 1420);
    assert!(p.tunnel.is_some() && p.warning.is_none());
    let p = plan(&sys([198, 18, 0, 1], 30, 1300), Some(setup()));
    assert_eq!(p.mtu, 1300, "a smaller MTU is kept");
}

#[test]
fn an_adapter_outside_the_tunnel_range_runs_without_the_tunnel() {
    let p = plan(&sys([10, 77, 0, 1], 30, 1500), Some(setup()));
    assert!(p.tunnel.is_none());
    assert_eq!(p.mtu, 1500, "as without a tunnel");
    assert!(p.warning.expect("a warning to log").contains("198.18.0.0/30"));
}

// ---- reader ----

#[tokio::test]
async fn direct_flows_go_to_the_stack_without_trailing_bytes() {
    let mut rig = Rig::full_lookups(rules(TunnelMode::Off, &[], &[]));
    let mut pkt = syn(40_000, SITE, 443);
    let clean = pkt.clone();
    pkt.extend_from_slice(&[0; 6]); // driver padding
    assert!(rig.dispatch.ipv4(&pkt, Instant::now()).await);
    assert_eq!(rig.stack.try_recv().expect("to the stack"), clean);
    assert!(rig.tunnel.sent().is_empty());
}

#[tokio::test]
async fn tunnel_flows_go_to_the_tunnel_without_trailing_bytes() {
    let mut rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    let mut pkt = syn(40_001, SITE, 443);
    let clean = pkt.clone();
    pkt.extend_from_slice(&[0; 3]);
    assert!(rig.dispatch.ipv4(&pkt, Instant::now()).await);
    assert_eq!(rig.tunnel.sent(), vec![clean]);
    assert!(rig.stack.try_recv().is_err());
}

#[tokio::test]
async fn a_packet_that_meets_a_tunnel_gone_down_goes_to_the_stack_and_its_flow_is_forgotten() {
    let mut rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    let first = udp(40_002, SITE, 443);
    assert!(rig.dispatch.ipv4(&first, now).await);
    assert_eq!(rig.tunnel.sent().len(), 1, "decided: tunnel");

    // The tunnel went down between the decision and this packet (the splitter still says
    // Tunnel). No reply came yet: nothing to keep, so it is decided again at once.
    rig.tunnel.down.store(true, Ordering::Relaxed);
    assert!(rig.dispatch.ipv4(&first, now).await);
    assert_eq!(rig.stack.try_recv().expect("fail-open"), first);
    assert!(lock(&rig.dispatch.splitter).flows().is_empty(), "the flow's route is forgotten");

    // The next packet is a new flow: decided again, direct while the tunnel is down.
    rig.up.store(false, Ordering::Relaxed);
    assert!(rig.dispatch.ipv4(&first, now).await);
    assert_eq!(rig.stack.try_recv().expect("direct"), first);
    assert_eq!(rig.tunnel.sent().len(), 1);
}

// ---- the tunnel down for a while ----

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A rig in mode All with a TCP connection through the tunnel that the site has answered.
/// Returns the rig, the connection's SYN and a data packet of it (acknowledging the site's
/// SYN, sequence number 5: ACK 6).
async fn rig_with_tunnel_connection(t0: Instant) -> (Rig, Vec<u8>, Vec<u8>) {
    let rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    let open = syn(40_100, SITE, 443);
    assert!(rig.dispatch.ipv4(&open, t0).await);
    rig.dispatch.note_written(&reply_to(&open, |b| b.syn().ack(1_001)), t0);
    assert_eq!(rig.tunnel.sent(), vec![open.clone()]);
    let data = tcp(40_100, SITE, 443, |b| b.ack(6).psh());
    (rig, open, data)
}

/// Checks that `reply` is a bare TCP reset that answers `pkt` (addresses and ports swapped).
/// Returns its sequence number, and its acknowledgment number if it has the ACK flag.
fn reset_for(pkt: &[u8], reply: &[u8]) -> (u32, Option<u32>) {
    let s = SlicedPacket::from_ip(reply).expect("parse");
    let Some(NetSlice::Ipv4(ip)) = &s.net else { panic!("IPv4") };
    let Some(TransportSlice::Tcp(t)) = &s.transport else { panic!("TCP") };
    let key = key_of(pkt);
    assert_eq!((ip.header().source_addr(), ip.header().destination_addr()), (*key.dst.ip(), *key.src.ip()));
    assert_eq!((t.source_port(), t.destination_port()), (key.dst.port(), key.src.port()));
    assert!(t.rst() && !t.syn() && !t.fin() && !t.psh(), "a bare reset");
    assert!(t.payload().is_empty());
    (t.sequence_number(), t.ack().then(|| t.acknowledgment_number()))
}

#[tokio::test]
async fn a_short_outage_keeps_a_tunnel_connection_and_it_goes_on_after() {
    let t0 = Instant::now();
    let (mut rig, open, data) = rig_with_tunnel_connection(t0).await;
    let mut timers = Housekeeping::new(t0);
    rig.tunnel_up(false);
    for at in [secs(1), secs(5), secs(20), secs(29)] {
        assert!(timers.tick(&rig.dispatch.splitter, t0 + at).is_empty());
        assert!(rig.dispatch.ipv4(&data, t0 + at).await);
    }
    assert!(rig.stack_got().is_empty(), "dropped while down: the stack never saw it, so no reset");
    assert!(rig.resets().is_empty());
    assert_eq!(rig.tunnel.sent(), vec![open.clone()]);
    // A late reply from the server still reaches the program.
    let late = reply_to(&open, |b| b.ack(1));
    assert_eq!(from_tunnel(&late, APP_IP, &rig.dispatch.splitter, t0 + secs(29)), FromTunnel::Adapter);

    // Back within the grace: the same connection goes on through the tunnel.
    rig.tunnel_up(true);
    let back = t0 + Duration::from_millis(29_500);
    timers.tick(&rig.dispatch.splitter, back);
    assert!(rig.dispatch.ipv4(&data, back).await);
    assert_eq!(rig.tunnel.sent(), vec![open, data]);
    assert!(rig.stack_got().is_empty());
}

#[tokio::test]
async fn a_long_outage_ends_a_tunnel_connection_with_a_reset_on_its_next_packet() {
    let t0 = Instant::now();
    let (mut rig, open, data) = rig_with_tunnel_connection(t0).await;
    let mut timers = Housekeeping::new(t0);
    rig.tunnel_up(false);
    timers.tick(&rig.dispatch.splitter, t0);
    assert!(rig.dispatch.ipv4(&data, t0 + secs(10)).await);
    assert!(rig.stack_got().is_empty(), "still waiting");
    assert!(rig.resets().is_empty());
    timers.tick(&rig.dispatch.splitter, t0 + TUNNEL_DOWN_GRACE);
    assert!(lock(&rig.dispatch.splitter).flows().is_empty(), "forgotten after 30 s");
    // Its next packet gets a reset (RFC 793: its ACK as our sequence number); the program
    // reconnects. The stack, which would drop it silently, never sees it.
    assert!(rig.dispatch.ipv4(&data, t0 + secs(31)).await);
    let resets = rig.resets();
    assert_eq!(resets.len(), 1);
    assert_eq!(reset_for(&data, &resets[0]), (6, None));
    assert!(rig.stack_got().is_empty());
    // Also once the tunnel is back: never into the tunnel, never to the stack.
    rig.tunnel_up(true);
    assert!(rig.dispatch.ipv4(&data, t0 + secs(40)).await);
    assert_eq!(rig.resets().len(), 1);
    assert!(rig.stack_got().is_empty());
    assert_eq!(rig.tunnel.sent(), vec![open]);
}

#[tokio::test]
async fn a_long_outage_ends_a_tunnel_connection_even_between_timer_ticks() {
    let t0 = Instant::now();
    let (mut rig, _, data) = rig_with_tunnel_connection(t0).await;
    rig.tunnel_up(false);
    assert!(rig.dispatch.ipv4(&data, t0).await);
    assert!(rig.stack_got().is_empty() && rig.resets().is_empty());
    assert!(rig.dispatch.ipv4(&data, t0 + TUNNEL_DOWN_GRACE).await);
    let resets = rig.resets();
    assert_eq!(resets.len(), 1);
    assert_eq!(reset_for(&data, &resets[0]), (6, None));
    assert!(rig.stack_got().is_empty());
}

#[tokio::test]
async fn a_segment_without_ack_gets_a_reset_that_acknowledges_it() {
    let t0 = Instant::now();
    let (mut rig, _, _) = rig_with_tunnel_connection(t0).await;
    let mut timers = Housekeeping::new(t0);
    rig.tunnel_up(false);
    timers.tick(&rig.dispatch.splitter, t0);
    timers.tick(&rig.dispatch.splitter, t0 + TUNNEL_DOWN_GRACE);
    // Sequence 1000 with 2 bytes of data: RST+ACK, sequence 0, ACK 1002. A FIN counts 1 more.
    let bare = tcp(40_100, SITE, 443, |b| b.psh());
    let fin = tcp(40_100, SITE, 443, |b| b.fin());
    for (pkt, ack) in [(&bare, 1_002), (&fin, 1_003)] {
        assert!(rig.dispatch.ipv4(pkt, t0 + secs(31)).await);
        let resets = rig.resets();
        assert_eq!(resets.len(), 1);
        assert_eq!(reset_for(pkt, &resets[0]), (0, Some(ack)));
    }
    assert!(rig.stack_got().is_empty() && rig.tunnel.sent().len() == 1);
}

#[tokio::test]
async fn after_the_reset_a_new_syn_on_the_same_ports_goes_direct_while_the_tunnel_is_down() {
    let t0 = Instant::now();
    let (mut rig, open, data) = rig_with_tunnel_connection(t0).await;
    let mut timers = Housekeeping::new(t0);
    rig.tunnel_up(false);
    timers.tick(&rig.dispatch.splitter, t0);
    timers.tick(&rig.dispatch.splitter, t0 + TUNNEL_DOWN_GRACE);
    assert!(rig.dispatch.ipv4(&data, t0 + secs(31)).await);
    assert_eq!(rig.resets().len(), 1);
    // The program reconnects from the same port.
    assert!(rig.dispatch.ipv4(&open, t0 + secs(32)).await);
    assert_eq!(rig.stack_got(), vec![open.clone()]);
    assert!(rig.dispatch.ipv4(&data, t0 + secs(32)).await);
    assert_eq!(rig.stack_got(), vec![data.clone()], "the new connection's packets: direct");
    assert!(rig.resets().is_empty());
    // It stays direct when the tunnel is back.
    rig.tunnel_up(true);
    assert!(rig.dispatch.ipv4(&data, t0 + secs(40)).await);
    assert_eq!(rig.stack_got(), vec![data]);
    assert_eq!(rig.tunnel.sent(), vec![open]);
}

#[tokio::test]
async fn tcp_that_never_went_through_the_tunnel_still_goes_to_the_stack() {
    let t0 = Instant::now();
    let (mut rig, _, _) = rig_with_tunnel_connection(t0).await;
    let mut timers = Housekeeping::new(t0);
    rig.tunnel_up(false);
    timers.tick(&rig.dispatch.splitter, t0);
    timers.tick(&rig.dispatch.splitter, t0 + TUNNEL_DOWN_GRACE);
    let other = tcp(40_101, SITE, 443, |b| b.ack(6).psh());
    assert!(rig.dispatch.ipv4(&other, t0 + secs(31)).await);
    assert_eq!(rig.stack_got(), vec![other]);
    assert!(rig.resets().is_empty());
}

#[tokio::test]
async fn a_new_connection_while_the_tunnel_is_down_goes_direct_at_once() {
    let t0 = Instant::now();
    let (mut rig, open, _) = rig_with_tunnel_connection(t0).await;
    rig.tunnel_up(false);
    let new = syn(40_120, SITE, 443);
    assert!(rig.dispatch.ipv4(&new, t0 + secs(1)).await);
    assert_eq!(rig.stack_got(), vec![new.clone()]);
    // It stays direct when the tunnel is back.
    rig.tunnel_up(true);
    let more = tcp(40_120, SITE, 443, |b| b.ack(1));
    assert!(rig.dispatch.ipv4(&more, t0 + secs(2)).await);
    assert_eq!(rig.stack_got(), vec![more]);
    assert_eq!(rig.tunnel.sent(), vec![open]);
}

/// The tunnel up on `path`, without the 0.8 features.
fn up_on(path: &str, rtt_ms: u32) -> TunnelState {
    TunnelState::Up { path: path.into(), rtt_ms, features: Features(0), features_known: false, bonding: Vec::new() }
}

/// A tunnel client that is always up and records what it is sent.
struct UpClient(Arc<Mutex<Vec<Vec<u8>>>>);

impl crate::tunnel::SlotClient for UpClient {
    fn send(&self, pkt: &[u8], _: Treatment) -> Result<(), TunnelDown> {
        self.0.lock().expect("lock").push(pkt.to_vec());
        Ok(())
    }
    fn is_up(&self) -> bool {
        true
    }
    fn state(&self) -> TunnelState {
        up_on("Ethernet", 5)
    }
    fn is_running(&self) -> bool {
        true
    }
    fn shutdown(self: Box<Self>) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async {})
    }
}

/// A dispatcher on a real tunnel slot (with fake clients that are up at once), tied to the
/// splitter as whole-system mode ties them ([`follow_slot`]).
struct SlotRig {
    dispatch: Dispatch,
    slot: Arc<TunnelSlot>,
    rules: Arc<LiveRules>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    stack: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Receiver<Vec<u8>>,
    _dns: mpsc::Receiver<Vec<u8>>,
    _lookup_rx: std::sync::mpsc::Receiver<Ask>,
}

impl SlotRig {
    async fn new(mode: TunnelMode) -> SlotRig {
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let client_sent = sent.clone();
        let start: crate::tunnel::StartClient = Box::new(move |_, _| Box::new(UpClient(client_sent.clone())));
        let slot = Arc::new(TunnelSlot::new(start, Arc::default()));
        let rules = Arc::new(LiveRules::new(rules(mode, &[], &[])));
        let up = slot.clone();
        let s = Splitter::new(
            rules.clone(),
            Box::new(|_| Vec::new()),
            Box::new(move || up.is_up()),
            SplitterConfig { server: Some(SERVER), own_net: OWN_NET, udp_idle: secs(60) },
        );
        let forgotten_tcp = s.forgotten_tcp_count();
        let splitter = Arc::new(Mutex::new(s));
        follow_slot(&slot, &splitter);
        let (stack_tx, stack) = mpsc::channel(64);
        let (replies_tx, replies) = mpsc::channel(64);
        let (dns_tx, _dns) = mpsc::channel(64);
        let (lookups, _lookup_rx) = LookupQueue::unanswered();
        let dispatch = Dispatch {
            splitter,
            rules: rules.clone(),
            forgotten_tcp,
            tunnel: slot.clone(),
            stack: stack_tx,
            replies: replies_tx,
            dns: dns_tx,
            lookups,
            predial: None,
        };
        slot.set(Some(params(SERVER))).await;
        SlotRig { dispatch, slot, rules, sent, stack, replies, _dns, _lookup_rx }
    }

    fn stack_got(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.stack.try_recv().ok()).collect()
    }

    /// The packets sent back to the adapter (resets) since the last call.
    fn resets(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.replies.try_recv().ok()).collect()
    }

    fn sent(&self) -> Vec<Vec<u8>> {
        self.sent.lock().expect("lock").clone()
    }
}

fn params(server: Ipv4Addr) -> TunnelParams {
    TunnelParams {
        server: SocketAddr::from((server, 443)),
        server_key: linkfuse_wire::keys::PublicKey([7; 32]),
        keypair: linkfuse_wire::keys::StaticKeypair::generate(),
    }
}

/// A TCP connection and a UDP flow through the tunnel, both answered. Returns their next
/// packets.
async fn answered_tunnel_flows(rig: &mut SlotRig, t0: Instant) -> (Vec<u8>, Vec<u8>) {
    let open = syn(40_200, SITE, 443);
    let quic = udp(40_201, SITE, 443);
    for p in [&open, &quic] {
        assert!(rig.dispatch.ipv4(p, t0).await);
    }
    rig.dispatch.note_written(&reply_to(&open, |b| b.syn().ack(1_001)), t0);
    rig.dispatch.note_written(&udp_back(SocketAddrV4::new(SITE, 443), 40_201), t0);
    assert_eq!(rig.sent(), vec![open, quic.clone()]);
    (tcp(40_200, SITE, 443, |b| b.ack(6).psh()), quic)
}

#[tokio::test]
async fn mode_off_ends_the_tunnel_flows_at_once() {
    let t0 = Instant::now();
    let mut rig = SlotRig::new(TunnelMode::All).await;
    let (data, quic) = answered_tunnel_flows(&mut rig, t0).await;
    // The engine swaps the rules, then stops the client.
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    rig.slot.set(None).await;
    // In mode Off TCP usually goes past the splitter; not while a forgotten connection may
    // still send.
    assert!(!rig.dispatch.skips_splitter(&data));
    for p in [&data, &quic] {
        assert!(rig.dispatch.ipv4(p, t0 + secs(1)).await);
    }
    // No wait: there is no tunnel to come back. The connection gets a reset, the UDP flow goes
    // direct.
    let resets = rig.resets();
    assert_eq!(resets.len(), 1);
    assert_eq!(reset_for(&data, &resets[0]), (6, None));
    assert_eq!(rig.stack_got(), vec![quic]);
    assert_eq!(rig.sent().len(), 2);
    // Once the record expired (the slot forgot the flows on the real clock), TCP goes past the
    // splitter again.
    lock(&rig.dispatch.splitter).sweep(Instant::now() + FORGOTTEN_TCP_TTL - secs(10));
    assert!(!rig.dispatch.skips_splitter(&data));
    lock(&rig.dispatch.splitter).sweep(Instant::now() + FORGOTTEN_TCP_TTL);
    assert!(rig.dispatch.skips_splitter(&data));
}

#[tokio::test]
async fn a_new_server_ends_the_tunnel_flows_at_once() {
    let t0 = Instant::now();
    let mut rig = SlotRig::new(TunnelMode::All).await;
    let (data, quic) = answered_tunnel_flows(&mut rig, t0).await;
    rig.slot.set(Some(params(Ipv4Addr::new(198, 51, 100, 20)))).await;
    assert!(rig.slot.is_up(), "the new client is up");
    for p in [&data, &quic] {
        assert!(rig.dispatch.ipv4(p, t0 + secs(1)).await);
    }
    // The connection's next packet is not a SYN: a reset, and the program reconnects. The UDP
    // flow is decided again: through the new server.
    let resets = rig.resets();
    assert_eq!(resets.len(), 1);
    assert_eq!(reset_for(&data, &resets[0]), (6, None));
    assert!(rig.stack_got().is_empty());
    assert_eq!(rig.sent().last(), Some(&quic));
    assert_eq!(rig.sent().len(), 3);
}

// ---- mode Off: past the splitter ----

#[tokio::test]
async fn mode_off_sends_tcp_past_the_splitter_and_on_later_keeps_it_direct() {
    let t0 = Instant::now();
    let mut rig = Rig::full_lookups(rules(TunnelMode::Off, &[], &[]));
    let open = syn(40_300, SITE, 443);
    let data = tcp(40_300, SITE, 443, |b| b.ack(1).psh());
    assert!(rig.dispatch.ipv4(&open, t0).await);
    rig.dispatch.note_written(&reply_to(&open, |b| b.syn().ack(1)), t0);
    assert!(rig.dispatch.ipv4(&data, t0).await);
    assert_eq!(rig.stack_got(), vec![open, data.clone()]);
    assert!(lock(&rig.dispatch.splitter).flows().is_empty(), "the splitter never saw them");

    // Mode on with the connection still running: it stays direct.
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    for _ in 0..2 {
        assert!(rig.dispatch.ipv4(&data, t0 + secs(1)).await);
        assert_eq!(rig.stack_got(), vec![data.clone()]);
    }
    assert!(rig.tunnel.sent().is_empty());
    // A new connection uses the tunnel.
    let new = syn(40_301, SITE, 443);
    assert!(rig.dispatch.ipv4(&new, t0 + secs(1)).await);
    assert_eq!(rig.tunnel.sent(), vec![new]);
}

#[tokio::test]
async fn mode_off_keeps_udp_in_the_splitter_so_a_running_flow_stays_direct() {
    let t0 = Instant::now();
    let mut rig = Rig::full_lookups(rules(TunnelMode::Off, &[], &[]));
    let call = udp(40_310, SITE, 3478);
    assert!(rig.dispatch.ipv4(&call, t0).await);
    assert_eq!(rig.stack_got(), vec![call.clone()]);
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    assert!(rig.dispatch.ipv4(&call, t0 + secs(1)).await);
    assert_eq!(rig.stack_got(), vec![call], "a call running before stays direct");
    assert!(rig.tunnel.sent().is_empty());
    // DNS questions to the adapter still reach the DNS service in mode Off.
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    let q = udp_from(SocketAddrV4::new(APP_IP, 5353), SocketAddrV4::new(ADAPTER_DNS, 53), &dns_query(1, "example.com", None));
    assert!(rig.dispatch.ipv4(&q, t0).await);
    assert_eq!(rig.dns.try_recv().expect("queued"), q);
}

#[tokio::test]
async fn mode_off_with_forgotten_connections_stores_no_direct_tcp() {
    let t0 = Instant::now();
    let mut rig = Rig::full_lookups(rules(TunnelMode::Off, &[], &[]));
    // A direct connection opened in mode Off (past the splitter).
    let direct_open = syn(40_320, SITE, 443);
    let direct_data = tcp(40_320, SITE, 443, |b| b.ack(1).psh());
    let direct_fin = tcp(40_320, SITE, 443, |b| b.fin().ack(1));
    assert!(rig.dispatch.ipv4(&direct_open, t0).await);
    assert_eq!(rig.stack_got(), vec![direct_open.clone()]);
    // Mode on: a tunnel connection. Then mode Off again: the client stops and forgets it.
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    let tunnel_open = syn(40_321, SITE, 443);
    assert!(rig.dispatch.ipv4(&tunnel_open, t0).await);
    rig.dispatch.note_written(&reply_to(&tunnel_open, |b| b.syn().ack(1_001)), t0);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    lock(&rig.dispatch.splitter).forget_flows_of_stopped_client(t0);
    // The direct connection's packets now pass the splitter: to the stack, nothing stored.
    assert!(!rig.dispatch.skips_splitter(&direct_data));
    for p in [&direct_data, &direct_fin] {
        assert!(rig.dispatch.ipv4(p, t0 + secs(1)).await);
    }
    assert_eq!(rig.stack_got(), vec![direct_data, direct_fin]);
    assert!(lock(&rig.dispatch.splitter).flows().is_empty(), "no stale direct entry");
    // The tunnel connection gets its reset.
    let tunnel_data = tcp(40_321, SITE, 443, |b| b.ack(6).psh());
    assert!(rig.dispatch.ipv4(&tunnel_data, t0 + secs(1)).await);
    assert_eq!(reset_for(&tunnel_data, &rig.resets()[0]), (6, None));
    // Mode back on after the record expired: a SYN on the direct connection's ports is decided
    // as usual (through the tunnel), not held direct by a stale entry.
    lock(&rig.dispatch.splitter).sweep(t0 + FORGOTTEN_TCP_TTL);
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    assert!(rig.dispatch.ipv4(&direct_open, t0 + FORGOTTEN_TCP_TTL).await);
    assert_eq!(rig.tunnel.sent(), vec![tunnel_open, direct_open]);
    assert!(rig.stack_got().is_empty());
}

#[test]
fn only_non_udp_ipv4_in_mode_off_skips_the_splitter() {
    let rig = Rig::full_lookups(rules(TunnelMode::Off, &[], &[]));
    let mut ping = Vec::new();
    PacketBuilder::ipv4(APP_IP.octets(), SITE.octets(), 64).icmpv4_echo_request(1, 1).write(&mut ping, &[0; 8]).expect("build");
    let mut v6 = Vec::new();
    PacketBuilder::ipv6([0x20; 16], [0x20; 16], 64).tcp(1, 2, 3, 4).write(&mut v6, &[]).expect("build");
    assert!(rig.dispatch.skips_splitter(&syn(1, SITE, 443)));
    assert!(rig.dispatch.skips_splitter(&reply_to(&syn(1, SITE, 443), |b| b.ack(1))));
    assert!(rig.dispatch.skips_splitter(&ping));
    assert!(!rig.dispatch.skips_splitter(&udp(1, SITE, 443)));
    assert!(!rig.dispatch.skips_splitter(&v6));
    assert!(!rig.dispatch.skips_splitter(&[0x45, 0, 0]), "too short: the splitter drops it");
    for bad in malformed_tcp() {
        assert!(!rig.dispatch.skips_splitter(&bad), "malformed: the splitter drops it");
    }
    for mode in [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        rig.rules.replace(rules(mode, &[], &[]));
        assert!(!rig.dispatch.skips_splitter(&syn(1, SITE, 443)), "{mode:?}");
    }
    // While a forgotten tunnel connection may still send, TCP goes through the splitter (for
    // its reset); other protocols still go past it.
    let t0 = Instant::now();
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    assert_eq!(lock(&rig.dispatch.splitter).route(&syn(2, SITE, 443), t0), TUNNEL);
    lock(&rig.dispatch.splitter).forget_flows_of_stopped_client(t0);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert!(!rig.dispatch.skips_splitter(&syn(1, SITE, 443)));
    assert!(!rig.dispatch.skips_splitter(&reply_to(&syn(1, SITE, 443), |b| b.ack(1))));
    assert!(rig.dispatch.skips_splitter(&ping));
    lock(&rig.dispatch.splitter).sweep(t0 + FORGOTTEN_TCP_TTL);
    assert!(rig.dispatch.skips_splitter(&syn(1, SITE, 443)));
}

/// TCP packets with a broken IPv4 header (a total length past the end, a header length under
/// 20 bytes, a total length shorter than the header) or a broken TCP header behind a good IPv4
/// one (12 bytes only, a data offset under 5, a data offset past the end).
fn malformed_tcp() -> Vec<Vec<u8>> {
    let good = syn(40_330, SITE, 443);
    assert_eq!(good[0], 0x45, "a 20-byte IPv4 header");
    let mut too_long = good.clone();
    let len = u16::try_from(good.len() + 10).expect("short");
    too_long[2..4].copy_from_slice(&len.to_be_bytes());
    let mut short_header = good.clone();
    short_header[0] = 0x44;
    let mut short_total = good.clone();
    short_total[2..4].copy_from_slice(&12u16.to_be_bytes());
    let mut short_tcp = good[..32].to_vec();
    short_tcp[2..4].copy_from_slice(&32u16.to_be_bytes());
    let mut small_offset = good.clone();
    small_offset[32] = 0x40;
    let mut big_offset = good;
    big_offset[32] = 0xf0;
    vec![too_long, short_header, short_total, short_tcp, small_offset, big_offset]
}

#[test]
fn the_broken_tcp_headers_are_unreadable_and_a_good_one_is_readable() {
    for (i, bad) in malformed_tcp().iter().enumerate() {
        assert!(!crate::splitter::is_readable(bad), "case {i}");
    }
    assert!(crate::splitter::is_readable(&syn(40_330, SITE, 443)));
    // A TCP header with options (data offset 6) is fine.
    let mut opts = Vec::new();
    PacketBuilder::ipv4(APP_IP.octets(), SITE.octets(), 64)
        .tcp(40_332, 443, 1, 64_240)
        .options(&[etherparse::TcpOptionElement::MaximumSegmentSize(1460)])
        .expect("option")
        .syn()
        .write(&mut opts, &[])
        .expect("build");
    assert_eq!(opts[32] >> 4, 6);
    assert!(crate::splitter::is_readable(&opts));
}

#[tokio::test]
async fn mode_off_drops_a_malformed_tcp_packet_as_the_other_modes_do() {
    let t0 = Instant::now();
    for mode in [TunnelMode::Off, TunnelMode::All] {
        let mut rig = Rig::full_lookups(rules(mode, &[], &[]));
        for bad in malformed_tcp() {
            assert!(rig.dispatch.ipv4(&bad, t0).await, "the reader goes on");
        }
        assert!(rig.stack_got().is_empty(), "{mode:?}: nothing reaches the stack");
        assert!(rig.resets().is_empty(), "{mode:?}");
        assert!(rig.tunnel.sent().is_empty(), "{mode:?}");
        // A well-formed one still goes past the splitter in mode Off.
        let good = syn(40_331, SITE, 443);
        assert!(rig.dispatch.ipv4(&good, t0).await);
        if mode == TunnelMode::Off {
            assert_eq!(rig.stack_got(), vec![good]);
        }
    }
}

// ---- tester additions (release polish: B10) ----

#[tokio::test]
async fn mode_off_still_skips_the_splitter_for_padded_fragmented_and_icmp_packets_that_parse() {
    let t0 = Instant::now();
    let mut rig = Rig::full_lookups(rules(TunnelMode::Off, &[], &[]));
    // A driver's padding after the total length: the stack gets the packet without it.
    let good = syn(40_350, SITE, 443);
    let mut padded = good.clone();
    padded.extend_from_slice(&[0; 6]);
    assert!(rig.dispatch.skips_splitter(&padded));
    assert!(rig.dispatch.ipv4(&padded, t0).await);
    assert_eq!(rig.stack_got(), vec![good.clone()], "trimmed, and not dropped");
    // A later fragment of a TCP segment: the IPv4 header is fine, so it passes.
    let mut frag = good.clone();
    frag[6..8].copy_from_slice(&0x0008u16.to_be_bytes());
    assert!(rig.dispatch.skips_splitter(&frag));
    assert!(rig.dispatch.ipv4(&frag, t0).await);
    assert_eq!(rig.stack_got(), vec![frag]);
    // ICMP (protocol 1) with a well-formed header.
    let mut icmp = good;
    icmp[9] = 1;
    assert!(rig.dispatch.skips_splitter(&icmp));
    // An empty buffer and one byte: the splitter's drop, no panic.
    for tiny in [&[][..], &[0x45][..], &[0x45, 0, 0, 20][..]] {
        assert!(!rig.dispatch.skips_splitter(tiny));
        assert!(rig.dispatch.ipv4(tiny, t0).await);
    }
    assert!(rig.stack_got().is_empty() && rig.resets().is_empty());
}

#[tokio::test]
async fn skips_splitter_refuses_malformed_packets_for_the_adapter_writer_too() {
    // The adapter writer asks the same question for the stack's packets: a malformed packet
    // from the stack (never made by ipstack) is noted by the splitter, not skipped, in mode Off.
    let rig = Rig::full_lookups(rules(TunnelMode::Off, &[], &[]));
    for bad in malformed_tcp() {
        assert!(!rig.dispatch.skips_splitter(&bad));
    }
    assert!(rig.dispatch.skips_splitter(&syn(40_351, SITE, 443)));
}

#[tokio::test]
async fn a_direct_connection_from_before_mode_off_does_not_hold_its_ports_direct_after() {
    let t0 = Instant::now();
    // Only listed, with empty lists: a new connection goes direct and is stored so.
    let mut rig = SlotRig::new(TunnelMode::OnlyListed).await;
    let open = syn(40_340, SITE, 443);
    assert!(rig.dispatch.ipv4(&open, t0).await);
    assert_eq!(rig.stack_got(), vec![open.clone()]);
    // Mode Off: the client stops (its flows end). The connection then ends past the splitter:
    // the splitter never sees its FIN.
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    rig.slot.set(None).await;
    let fin = tcp(40_340, SITE, 443, |b| b.fin().ack(1));
    assert!(rig.dispatch.skips_splitter(&fin));
    assert!(rig.dispatch.ipv4(&fin, t0 + secs(1)).await);
    assert_eq!(rig.stack_got(), vec![fin]);
    // Mode All again: a new connection on the same ports goes through the tunnel.
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    rig.slot.set(Some(params(SERVER))).await;
    assert!(rig.dispatch.ipv4(&open, t0 + secs(2)).await);
    assert_eq!(rig.sent(), vec![open], "decided again, not held direct by a stale entry");
    assert!(rig.stack_got().is_empty());
}

#[tokio::test]
async fn questions_to_the_adapters_dns_go_to_the_dns_queue() {
    let mut rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    let q = udp_from(SocketAddrV4::new(APP_IP, 5353), SocketAddrV4::new(ADAPTER_DNS, 53), &dns_query(1, "example.com", None));
    assert!(rig.dispatch.ipv4(&q, Instant::now()).await);
    assert_eq!(rig.dns.try_recv().expect("queued"), q);
    assert!(rig.stack.try_recv().is_err() && rig.tunnel.sent().is_empty());
}

#[tokio::test]
async fn a_full_dns_queue_drops_the_question() {
    let mut rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    let (dns_tx, mut dns_rx) = mpsc::channel(1);
    rig.dispatch.dns = dns_tx;
    let q = udp_from(SocketAddrV4::new(APP_IP, 5353), SocketAddrV4::new(ADAPTER_DNS, 53), &dns_query(1, "example.com", None));
    assert!(rig.dispatch.ipv4(&q, Instant::now()).await);
    assert!(rig.dispatch.ipv4(&q, Instant::now()).await, "never waits");
    assert!(dns_rx.try_recv().is_ok());
    assert!(dns_rx.try_recv().is_err(), "the second was dropped (Windows asks again)");
}

#[tokio::test]
async fn encrypted_dns_connections_get_a_reset() {
    let mut rig = Rig::full_lookups(rules(TunnelMode::AllExcept, &[], &["klikbca.com"]));
    let pkt = syn(40_003, Ipv4Addr::new(1, 1, 1, 1), 443);
    assert!(rig.dispatch.ipv4(&pkt, Instant::now()).await);
    let reset = rig.replies.try_recv().expect("a reset back to the app");
    let s = SlicedPacket::from_ip(&reset).expect("parse");
    let Some(TransportSlice::Tcp(t)) = s.transport else { panic!("tcp") };
    assert!(t.rst());
    assert!(rig.stack.try_recv().is_err() && rig.tunnel.sent().is_empty());

    // QUIC to the same service is dropped.
    assert!(rig.dispatch.ipv4(&udp(40_004, Ipv4Addr::new(1, 1, 1, 1), 443), Instant::now()).await);
    assert!(rig.replies.try_recv().is_err() && rig.stack.try_recv().is_err() && rig.tunnel.sent().is_empty());
}

#[tokio::test]
async fn malformed_packets_go_nowhere() {
    let mut rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    assert!(rig.dispatch.ipv4(&[0x45, 0, 0, 99, 1, 2], Instant::now()).await);
    assert!(rig.stack.try_recv().is_err() && rig.replies.try_recv().is_err() && rig.tunnel.sent().is_empty());
}

#[tokio::test]
async fn the_reader_stops_once_the_stack_is_gone() {
    let rig = Rig::full_lookups(rules(TunnelMode::Off, &[], &[]));
    let Rig { dispatch, stack, .. } = rig;
    drop(stack);
    assert!(!dispatch.ipv4(&syn(40_005, SITE, 443), Instant::now()).await);
}

#[tokio::test]
async fn a_full_lookup_queue_decides_the_flow_at_once_without_its_program() {
    // All except with an app list: an unknown program goes direct (ruling M2).
    let mut rig = Rig::full_lookups(rules(TunnelMode::AllExcept, &["bank.exe"], &[]));
    let pkt = syn(40_006, SITE, 443);
    assert!(rig.dispatch.ipv4(&pkt, Instant::now()).await);
    assert_eq!(rig.stack.try_recv().expect("released at once"), pkt);
    assert_eq!(lock(&rig.dispatch.splitter).pending_len(), 0, "nothing left waiting");
    assert!(rig.tunnel.sent().is_empty());
}

#[tokio::test]
async fn the_programs_answer_releases_the_held_packets_by_its_route() {
    let gate = Gate::open();
    let (answers_tx, mut answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("game.exe"), answers_tx).expect("thread");
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]), lookups, None);
    let first = udp(40_007, SITE, 3478);
    let now = Instant::now();
    assert!(rig.dispatch.ipv4(&first, now).await);
    assert!(rig.dispatch.ipv4(&first, now).await, "a second packet is held too");
    assert!(rig.stack.try_recv().is_err() && rig.tunnel.sent().is_empty(), "held");

    let (key, app) = answers.recv().await.expect("an answer");
    assert_eq!((key, app.as_deref()), (key_of(&first), Some("game.exe")));
    assert!(rig.dispatch.apply_answer(key, app.as_deref(), now).await);
    assert_eq!(rig.tunnel.sent(), vec![first.clone(), first.clone()], "both, in order, into the tunnel");
    assert!(rig.stack.try_recv().is_err());
}

#[tokio::test]
async fn each_flows_treatment_reaches_the_tunnel() {
    // Bonding for all tunnel traffic, and a listed game sent twice.
    let r = TunnelRules::new(
        &TunnelConfig { mode: TunnelMode::All, ..TunnelConfig::default() },
        &BondingConfig { enabled: true, scope: BondingScope::All, ..BondingConfig::default() },
        &GamesConfig {
            send_twice: true,
            apps: vec![GameEntry { name: "game.exe".into(), route: GameRouteChoice::Auto }],
        },
    );
    let gate = Gate::open();
    let (answers_tx, mut answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("Game.exe"), answers_tx).expect("thread");
    let rig = Rig::new(r, lookups, None);
    let now = Instant::now();
    let twice = Treatment { bonded: false, twice: true, game: true };

    // The game's first packets wait for the program, then go with the game's treatment.
    let first = udp(40_020, SITE, 27015);
    assert!(rig.dispatch.ipv4(&first, now).await);
    assert!(rig.dispatch.ipv4(&first, now).await);
    let (key, app) = answers.recv().await.expect("an answer");
    assert!(rig.dispatch.apply_answer(key, app.as_deref(), now).await);
    // A later packet follows the stored treatment.
    assert!(rig.dispatch.ipv4(&first, now).await);
    assert_eq!(rig.tunnel.sent_treated(), vec![(first.clone(), twice); 3]);

    // A flow decided at once (a full queue, so no program): bonded.
    let rig = Rig::full_lookups(TunnelRules::new(
        &TunnelConfig { mode: TunnelMode::All, ..TunnelConfig::default() },
        &BondingConfig { enabled: true, scope: BondingScope::All, ..BondingConfig::default() },
        &GamesConfig::default(),
    ));
    let web = syn(40_021, SITE, 443);
    assert!(rig.dispatch.ipv4(&web, now).await);
    assert_eq!(rig.tunnel.sent_treated(), vec![(web, Treatment { bonded: true, twice: false, game: false })]);
}

// ---- lookup thread ----

/// A fake `owner_exe` that can be held shut, and counts its calls.
struct Gate {
    open: Mutex<bool>,
    changed: std::sync::Condvar,
    calls: AtomicUsize,
    entered: AtomicUsize,
}

impl Gate {
    fn open() -> Arc<Gate> {
        Arc::new(Gate { open: Mutex::new(true), changed: std::sync::Condvar::new(), calls: AtomicUsize::new(0), entered: AtomicUsize::new(0) })
    }

    fn shut() -> Arc<Gate> {
        let g = Gate::open();
        *g.open.lock().expect("lock") = false;
        g
    }

    fn release(&self) {
        *self.open.lock().expect("lock") = true;
        self.changed.notify_all();
    }

    fn owner(self: &Arc<Self>, name: &'static str) -> OwnerFn {
        let g = self.clone();
        Arc::new(move |_proto: Proto, _local: SocketAddrV4| {
            g.entered.fetch_add(1, Ordering::SeqCst);
            let mut open = g.open.lock().expect("lock");
            while !*open {
                open = g.changed.wait(open).expect("wait");
            }
            g.calls.fetch_add(1, Ordering::SeqCst);
            Some(name.to_string())
        })
    }

    async fn wait_entered(&self, n: usize) {
        for _ in 0..500 {
            if self.entered.load(Ordering::SeqCst) >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the lookup thread never asked");
    }
}

fn flow(sport: u16) -> FlowKey {
    key_of(&udp(sport, SITE, 443))
}

#[tokio::test]
async fn the_lookup_thread_answers_each_flow_once_per_batch() {
    let gate = Gate::shut();
    let (answers_tx, mut answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("a.exe"), answers_tx).expect("thread");
    assert!(lookups.ask_flow(flow(1)));
    gate.wait_entered(1).await; // the thread holds flow 1
    for _ in 0..3 {
        assert!(lookups.ask_flow(flow(2)));
    }
    gate.release();
    assert_eq!(answers.recv().await.expect("answer").0, flow(1));
    assert_eq!(answers.recv().await.expect("answer"), (flow(2), Some("a.exe".to_string())));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(answers.try_recv().is_err(), "flow 2 was answered once");
    assert_eq!(gate.calls.load(Ordering::SeqCst), 2, "one table read per flow");
}

#[tokio::test]
async fn a_full_lookup_queue_refuses_more() {
    let gate = Gate::shut();
    let (answers_tx, _answers) = mpsc::channel(8);
    let lookups = LookupQueue::start_with(gate.owner("a.exe"), answers_tx, 2).expect("thread");
    assert!(lookups.ask_flow(flow(1)));
    gate.wait_entered(1).await;
    assert!(lookups.ask_flow(flow(2)));
    assert!(lookups.ask_flow(flow(3)));
    assert!(!lookups.ask_flow(flow(4)), "full: the caller decides without the program");
    gate.release();
}

#[tokio::test]
async fn a_dns_questions_program_is_asked_but_not_waited_for_long() {
    let gate = Gate::open();
    let (answers_tx, _answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("browser.exe"), answers_tx).expect("thread");
    let local = SocketAddrV4::new(APP_IP, 5353);
    assert_eq!(lookups.app_of(Proto::Udp, local, APP_WAIT).await.as_deref(), Some("browser.exe"));

    let shut = Gate::shut();
    let (answers_tx, _answers) = mpsc::channel(8);
    let slow = LookupQueue::start(shut.owner("browser.exe"), answers_tx).expect("thread");
    let started = std::time::Instant::now();
    assert_eq!(slow.app_of(Proto::Udp, local, APP_WAIT).await, None, "too slow: unknown");
    assert!(started.elapsed() < Duration::from_secs(1));
    shut.release();

    let (full, _rx) = LookupQueue::unanswered();
    assert_eq!(full.app_of(Proto::Udp, local, APP_WAIT).await, None, "queue full: unknown at once");
}

#[tokio::test]
async fn the_lookup_thread_ends_when_its_queue_is_dropped() {
    let gate = Gate::open();
    let (answers_tx, mut answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("a.exe"), answers_tx).expect("thread");
    drop(lookups);
    // The thread held the only other sender of `answers`.
    assert!(tokio::time::timeout(Duration::from_secs(5), answers.recv()).await.expect("ended").is_none());
}

// ---- writer, timers, tunnel state ----

#[test]
fn writing_to_the_adapter_lets_the_splitter_see_both_ends_close() {
    let up = Arc::new(AtomicBool::new(true));
    let s = Mutex::new(splitter(Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[]))), up));
    let t0 = Instant::now();
    let open = syn(40_010, SITE, 443);
    assert_eq!(lock(&s).route(&open, t0), TUNNEL);
    // The program's FIN, then the site's FIN coming back through the adapter writer.
    let fin = tcp(40_010, SITE, 443, |b| b.fin().ack(1));
    assert_eq!(lock(&s).route(&fin, t0), TUNNEL);
    note_written(&s, &reply_to(&open, |b| b.fin().ack(2)), t0);
    note_written(&s, &[0x60, 0, 0], t0); // IPv6 or junk: ignored
    lock(&s).sweep(t0 + TCP_CLOSED_IDLE);
    assert!(lock(&s).flows().is_empty(), "closed both ways: gone after 10 s");
}

#[test]
fn timers_release_late_flows_and_sweep_every_few_seconds() {
    let up = Arc::new(AtomicBool::new(true));
    let s = Mutex::new(splitter(Arc::new(LiveRules::new(rules(TunnelMode::OnlyListed, &["a.exe"], &[]))), up));
    let t0 = Instant::now();
    let waiting = udp(40_011, SITE, 443);
    assert!(matches!(lock(&s).route(&waiting, t0), crate::splitter::Verdict::NeedApp(_)));
    let mut timers = Housekeeping::new(t0);
    assert!(timers.tick(&s, t0 + Duration::from_millis(100)).is_empty());
    let released = timers.tick(&s, t0 + PENDING_WAIT);
    assert_eq!(released.len(), 1, "decided without its program after the wait");
    assert_eq!(released[0].packets, vec![waiting]);

    // A short-lived flow expires; only the periodic sweep finds it without new packets.
    lock(&s).route(&udp(40_012, Ipv4Addr::new(10, 0, 0, 9), 53), t0);
    let later = t0 + Duration::from_secs(61);
    assert!(!lock(&s).flows().is_empty());
    timers.tick(&s, later);
    assert!(lock(&s).flows().is_empty(), "swept");
    assert!(SWEEP_EVERY >= Duration::from_secs(5) && SWEEP_EVERY <= Duration::from_secs(10));
}

#[test]
fn an_unavailable_tunnel_is_logged_once_and_its_flows_wait() {
    let up = Arc::new(AtomicBool::new(true));
    let s = Mutex::new(splitter(Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[]))), up.clone()));
    let t0 = Instant::now();
    let mut watch = StateWatch::default();
    let tunnel_up = up_on("Ethernet", 20);
    assert_eq!(watch.on_state(&TunnelState::Connecting), None);
    assert_eq!(watch.on_state(&tunnel_up), Some(Change::Up("Ethernet".into())));
    assert_eq!(watch.on_state(&tunnel_up), None, "logged once");

    lock(&s).route(&syn(40_013, SITE, 443), t0);
    assert_eq!(lock(&s).flows().len(), 1);
    let down = TunnelState::Unavailable { since: t0 };
    up.store(false, Ordering::Relaxed);
    assert_eq!(watch.on_state(&down), Some(Change::Unavailable));
    assert_eq!(lock(&s).flows().len(), 1, "the tunnel flow waits for the tunnel");

    // Still unavailable: logged once.
    lock(&s).route(&syn(40_014, SITE, 443), t0);
    assert_eq!(watch.on_state(&down), None);
    assert_eq!(lock(&s).flows().len(), 2);

    // Back up on another path, then down again: logged again.
    assert_eq!(watch.on_state(&up_on("Phone", 80)), Some(Change::Up("Phone".into())));
    assert_eq!(watch.on_state(&down), Some(Change::Unavailable));

    // The client was replaced (no client for a moment): the new one's first state is logged,
    // even on the same path as before.
    assert_eq!(watch.on_state(&up_on("Phone", 80)), Some(Change::Up("Phone".into())));
    watch.forget();
    assert_eq!(watch.on_state(&up_on("Phone", 80)), Some(Change::Up("Phone".into())));
}

// ---- downstream ----

#[tokio::test]
async fn downstream_sends_own_dns_replies_to_the_waiters_and_the_rest_to_the_adapter() {
    let fake = Arc::new(FakeTunnel::default());
    let (sent_tx, mut sent) = mpsc::unbounded_channel();
    *fake.tx.lock().expect("lock") = Some(sent_tx);
    let dns = Arc::new(TunnelDns::new(fake.clone()));
    let (down_tx, down_rx) = mpsc::channel(8);
    let (adapter_tx, mut adapter) = mpsc::channel(8);
    let s = tunnel_splitter();
    let to_site = syn(40_020, SITE, 443);
    assert_eq!(lock(&s).route(&to_site, Instant::now()), TUNNEL);
    let task = tokio::spawn(downstream(down_rx, dns.clone(), s, APP_IP, adapter_tx));

    let q = dns_query(9, "example.com", None);
    let asking = {
        let dns = dns.clone();
        let q = q.clone();
        tokio::spawn(async move { dns.query(Ipv4Addr::new(1, 1, 1, 1), &q, Duration::from_secs(5)).await })
    };
    let out = sent.recv().await.expect("question sent");
    let (to, _) = udp_question_to(&out, Ipv4Addr::new(1, 1, 1, 1)).expect("a question from 198.18.0.2");
    let answer = dns_answer(&q, 1);
    down_tx.send(udp_from(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53), to, &answer)).await.expect("send");
    let site = reply_to(&to_site, |b| b.syn().ack(1));
    down_tx.send(site.clone()).await.expect("send");

    assert_eq!(asking.await.expect("task").expect("answer"), answer);
    assert_eq!(adapter.recv().await.expect("to the adapter"), site);
    assert!(adapter.try_recv().is_err(), "the DNS reply did not go to the adapter");
    drop(down_tx);
    task.await.expect("ends with its input");
}

/// The source of a question the tunnel DNS sent to `server`, and its payload.
fn udp_question_to(pkt: &[u8], server: Ipv4Addr) -> Option<(SocketAddrV4, Vec<u8>)> {
    let s = SlicedPacket::from_ip(pkt).ok()?;
    let Some(NetSlice::Ipv4(ip)) = &s.net else { return None };
    let Some(TransportSlice::Udp(u)) = &s.transport else { return None };
    let h = ip.header();
    (h.destination_addr() == server && u.destination_port() == 53 && h.source_addr() == ADAPTER_DNS)
        .then(|| (SocketAddrV4::new(h.source_addr(), u.source_port()), u.payload().to_vec()))
}

// ---- tunnel DNS upstream ----

struct TunnelDnsRig {
    dns: Arc<TunnelDns>,
    fake: Arc<FakeTunnel>,
    sent: mpsc::UnboundedReceiver<Vec<u8>>,
}

fn tunnel_dns() -> TunnelDnsRig {
    let fake = Arc::new(FakeTunnel::default());
    let (tx, sent) = mpsc::unbounded_channel();
    *fake.tx.lock().expect("lock") = Some(tx);
    TunnelDnsRig { dns: Arc::new(TunnelDns::new(fake.clone())), fake, sent }
}

#[tokio::test]
async fn tunnel_dns_accepts_only_the_servers_reply_to_its_port() {
    let mut rig = tunnel_dns();
    let server = Ipv4Addr::new(1, 1, 1, 1);
    let q = dns_query(3, "example.com", None);
    let asking = {
        let dns = rig.dns.clone();
        let q = q.clone();
        tokio::spawn(async move { dns.query(server, &q, Duration::from_secs(5)).await })
    };
    let out = rig.sent.recv().await.expect("sent");
    let (me, payload) = udp_question_to(&out, server).expect("from 198.18.0.2 to the server port 53");
    assert_eq!(payload, q);
    assert!(me.port() >= 49_152, "a random high port");
    assert_eq!(rig.dns.waiting(), 1);

    let answer = dns_answer(&q, 1);
    let from = |ip: Ipv4Addr, port: u16| SocketAddrV4::new(ip, port);
    // Wrong source address, wrong source port, wrong destination port or address: ignored.
    assert!(!rig.dns.deliver(&udp_from(from(Ipv4Addr::new(8, 8, 8, 8), 53), me, &answer)));
    assert!(!rig.dns.deliver(&udp_from(from(server, 5353), me, &answer)));
    assert!(!rig.dns.deliver(&udp_from(from(server, 53), SocketAddrV4::new(ADAPTER_DNS, me.port().wrapping_add(1)), &answer)));
    assert!(!rig.dns.deliver(&udp_from(from(server, 53), SocketAddrV4::new(APP_IP, me.port()), &answer)));
    assert!(!rig.dns.deliver(&tcp(1, SITE, 2, |b| b.syn())));
    assert_eq!(rig.dns.waiting(), 1, "still waiting");
    // The right one.
    assert!(rig.dns.deliver(&udp_from(from(server, 53), me, &answer)));
    assert_eq!(asking.await.expect("task").expect("answer"), answer);
    assert_eq!(rig.dns.waiting(), 0);
    assert!(!rig.dns.deliver(&udp_from(from(server, 53), me, &answer)), "a repeat finds nobody");
}

#[tokio::test]
async fn a_late_reply_with_another_id_on_a_reused_port_is_ignored() {
    let mut rig = tunnel_dns();
    let server = Ipv4Addr::new(1, 1, 1, 1);
    let q = dns_query(31, "example.com", None);
    let asking = {
        let (dns, q) = (rig.dns.clone(), q.clone());
        tokio::spawn(async move { dns.query(server, &q, Duration::from_secs(5)).await })
    };
    let out = rig.sent.recv().await.expect("sent");
    let (me, _) = udp_question_to(&out, server).expect("question");
    // The answer to an older question that used the same port (another id) arrives late.
    let old = dns_answer(&dns_query(30, "example.com", None), 1);
    assert!(!rig.dns.deliver(&udp_from(SocketAddrV4::new(server, 53), me, &old)));
    assert!(!rig.dns.deliver(&udp_from(SocketAddrV4::new(server, 53), me, &[0x00])), "too short for an id");
    assert_eq!(rig.dns.waiting(), 1, "the question still waits");
    let answer = dns_answer(&q, 1);
    assert!(rig.dns.deliver(&udp_from(SocketAddrV4::new(server, 53), me, &answer)));
    assert_eq!(asking.await.expect("task").expect("answer"), answer);
}

#[tokio::test]
async fn tunnel_dns_uses_a_new_port_per_question() {
    let mut rig = tunnel_dns();
    let q = dns_query(4, "example.com", None);
    let mut ports = std::collections::HashSet::new();
    for _ in 0..8 {
        let _ = rig.dns.query(Ipv4Addr::new(1, 1, 1, 1), &q, Duration::from_millis(1)).await;
        let out = rig.sent.recv().await.expect("sent");
        ports.insert(udp_question_to(&out, Ipv4Addr::new(1, 1, 1, 1)).expect("question").0.port());
    }
    assert!(ports.len() >= 6, "ports: {ports:?}");
}

#[tokio::test]
async fn a_tunnel_dns_timeout_or_a_down_tunnel_leaves_no_waiter() {
    let rig = tunnel_dns();
    let q = dns_query(5, "example.com", None);
    let e = rig.dns.query(Ipv4Addr::new(1, 1, 1, 1), &q, Duration::from_millis(30)).await.expect_err("no answer");
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    assert_eq!(rig.dns.waiting(), 0, "removed on timeout");

    rig.fake.down.store(true, Ordering::Relaxed);
    assert!(rig.dns.query(Ipv4Addr::new(1, 1, 1, 1), &q, Duration::from_secs(5)).await.is_err());
    assert_eq!(rig.dns.waiting(), 0, "removed when the tunnel refused it");

    // A dropped question (the service gave up) leaves no waiter either.
    rig.fake.down.store(false, Ordering::Relaxed);
    let asked = rig.dns.query(Ipv4Addr::new(1, 1, 1, 1), &q, Duration::from_secs(5));
    let _ = tokio::time::timeout(Duration::from_millis(10), asked).await;
    assert_eq!(rig.dns.waiting(), 0);
}

#[tokio::test]
async fn tunnel_dns_waiters_are_bounded() {
    let rig = tunnel_dns();
    let q = Arc::new(dns_query(6, "example.com", None));
    let mut asking = Vec::new();
    for _ in 0..TUNNEL_DNS_WAITERS_MAX {
        let (dns, q) = (rig.dns.clone(), q.clone());
        asking.push(tokio::spawn(async move { dns.query(Ipv4Addr::new(1, 1, 1, 1), &q, Duration::from_secs(5)).await }));
    }
    for _ in 0..200 {
        if rig.dns.waiting() == TUNNEL_DNS_WAITERS_MAX {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(rig.dns.waiting(), TUNNEL_DNS_WAITERS_MAX);
    assert!(rig.dns.query(Ipv4Addr::new(1, 1, 1, 1), &q, Duration::from_secs(5)).await.is_err(), "one more is refused");
    for a in asking {
        a.abort();
    }
}

// ---- DNS replies over UDP ----

#[test]
fn a_dns_reply_goes_back_from_198_18_0_2_port_53() {
    let to = SocketAddrV4::new(APP_IP, 5353);
    let q = dns_query(7, "example.com", None);
    let answer = dns_answer(&q, 1);
    let pkt = dns_reply_packet(to, &q, &answer, 1420).expect("packet");
    let s = SlicedPacket::from_ip(&pkt).expect("parse");
    let Some(NetSlice::Ipv4(ip)) = &s.net else { panic!("ipv4") };
    let h = ip.header().to_header();
    assert_eq!(h.calc_header_checksum(), h.header_checksum);
    assert_eq!((Ipv4Addr::from(h.source), Ipv4Addr::from(h.destination)), (ADAPTER_DNS, APP_IP));
    let Some(TransportSlice::Udp(u)) = &s.transport else { panic!("udp") };
    assert_eq!((u.source_port(), u.destination_port()), (53, 5353));
    assert_eq!(u.to_header().calc_checksum_ipv4_raw(h.source, h.destination, u.payload()).expect("sum"), u.checksum());
    assert_eq!(u.payload(), &answer[..]);
}

fn reply_payload(pkt: &[u8]) -> Vec<u8> {
    let s = SlicedPacket::from_ip(pkt).expect("parse");
    let Some(TransportSlice::Udp(u)) = &s.transport else { panic!("udp") };
    u.payload().to_vec()
}

#[test]
fn a_reply_too_big_for_the_mtu_is_cut_to_the_question_with_tc_set() {
    let to = SocketAddrV4::new(APP_IP, 5353);
    let q = dns_query(8, "example.com", Some(4096));
    let big = dns_answer(&q, 100); // 100 A records: > 1,392 bytes
    assert!(big.len() + 28 > 1420);
    let pkt = dns_reply_packet(to, &q, &big, 1420).expect("packet");
    assert!(pkt.len() <= 1420);
    let cut = reply_payload(&pkt);
    let h = wire::header(&cut).expect("header");
    assert_eq!(h.id, 8);
    assert!(h.flags & FLAG_TC != 0 && h.flags & FLAG_QR != 0, "truncated reply");
    assert_eq!(h.rcode(), rcode::NOERROR);
    assert_eq!((h.qd, h.an, h.ns, h.ar), (1, 0, 0, 0));
    let wq = wire::question(&cut).expect("question kept");
    assert_eq!(wq.end, cut.len(), "header and question only");
    assert_eq!(&cut[12..], &q[12..wq.end]);

    // Just fits: kept whole.
    let fits = dns_answer(&q, 10);
    assert_eq!(reply_payload(&dns_reply_packet(to, &q, &fits, 1420).expect("packet")), fits);
}

#[test]
fn a_reply_bigger_than_the_asker_can_take_is_cut_too() {
    let to = SocketAddrV4::new(APP_IP, 5353);
    // No EDNS: at most 512 bytes over UDP.
    let plain = dns_query(9, "example.com", None);
    assert_eq!(client_udp_limit(&plain), 512);
    let medium = dns_answer(&plain, 40); // ~670 bytes
    assert!(medium.len() > 512);
    let cut = reply_payload(&dns_reply_packet(to, &plain, &medium, 1420).expect("packet"));
    assert!(wire::header(&cut).expect("header").flags & FLAG_TC != 0);
    // With EDNS 1232 it fits.
    let edns = dns_query(9, "example.com", Some(1232));
    assert_eq!(client_udp_limit(&edns), 1232);
    assert_eq!(reply_payload(&dns_reply_packet(to, &edns, &medium, 1420).expect("packet")), medium);
    // An EDNS size below 512 counts as 512.
    assert_eq!(client_udp_limit(&dns_query(9, "example.com", Some(100))), 512);
}

#[test]
fn a_question_packet_to_the_adapter_dns_is_read() {
    let src = SocketAddrV4::new(APP_IP, 5353);
    let q = dns_query(10, "example.com", None);
    let pkt = udp_from(src, SocketAddrV4::new(ADAPTER_DNS, 53), &q);
    assert_eq!(udp_question(&pkt), Some((src, &q[..])));
    assert_eq!(udp_question(&udp_from(src, SocketAddrV4::new(ADAPTER_DNS, 54), &q)), None);
    assert_eq!(udp_question(&udp_from(src, SocketAddrV4::new(SITE, 53), &q)), None);
    assert_eq!(udp_question(&syn(1, ADAPTER_DNS, 53)), None);
    assert_eq!(udp_question(&[0x45]), None);
}

// ---- the DNS front ----

/// Answers every question with one A record; records the local address it was asked from.
#[derive(Default)]
struct FakeDirect {
    asked: Mutex<Vec<(Ipv4Addr, Ipv4Addr)>>,
}

impl DirectUpstream for FakeDirect {
    fn query<'a>(&'a self, local: Ipv4Addr, server: Ipv4Addr, query: &'a [u8], _timeout: Duration) -> UpstreamFuture<'a> {
        self.asked.lock().expect("lock").push((local, server));
        let reply = dns_answer(query, 1);
        Box::pin(async move { Ok(reply) })
    }
}

struct NoTunnel;

impl TunnelUpstream for NoTunnel {
    fn query<'a>(&'a self, _server: Ipv4Addr, _query: &'a [u8], _timeout: Duration) -> UpstreamFuture<'a> {
        Box::pin(async { Err(io::Error::from(io::ErrorKind::NotConnected)) })
    }
}

fn front(link: Option<LinkDns>, direct: Arc<FakeDirect>) -> DnsFront {
    let service = DnsService::new(
        Arc::new(LiveRules::new(rules(TunnelMode::Off, &[], &[]))),
        Arc::new(DomainTable::new()),
        direct,
        Arc::new(NoTunnel),
        Arc::new(|| false),
    );
    let (lookups, _rx) = LookupQueue::unanswered();
    DnsFront { service, link: Box::new(move || link.clone()), lookups, mtu: 1420 }
}

/// A DNS front with `r` and a lookup thread whose fake owner answers `owner`.
fn front_asking(r: TunnelRules, gate: &Arc<Gate>, owner: &'static str) -> DnsFront {
    let service = DnsService::new(
        Arc::new(LiveRules::new(r)),
        Arc::new(DomainTable::new()),
        Arc::new(FakeDirect::default()),
        Arc::new(NoTunnel),
        Arc::new(|| true),
    );
    let (answers_tx, _answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner(owner), answers_tx).expect("thread");
    DnsFront { service, link: Box::new(|| None), lookups, mtu: 1420 }
}

#[tokio::test]
async fn the_asker_is_not_looked_up_without_an_app_list() {
    let from = SocketAddrV4::new(APP_IP, 5353);
    for r in [rules(TunnelMode::All, &[], &["bank.example"]), rules(TunnelMode::Off, &["game.exe"], &[])] {
        let gate = Gate::open();
        let f = front_asking(r, &gate, "browser.exe");
        assert_eq!(f.asker(Proto::Udp, from).await, None);
        assert_eq!(gate.entered.load(Ordering::SeqCst), 0, "no table read, no wait");
    }
    // With an app list it is asked.
    let gate = Gate::open();
    let f = front_asking(rules(TunnelMode::OnlyListed, &["game.exe"], &[]), &gate, "browser.exe");
    assert_eq!(f.asker(Proto::Udp, from).await.as_deref(), Some("browser.exe"));
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_windows_dns_client_counts_as_an_unknown_asker() {
    // Almost every lookup comes from svchost.exe (the DNS Client service), not the program
    // that wants the name: listing it must not send everyone's lookups through the tunnel.
    let gate = Gate::open();
    let f = front_asking(rules(TunnelMode::OnlyListed, &["svchost.exe"], &[]), &gate, "svchost.exe");
    let from = SocketAddrV4::new(APP_IP, 5353);
    assert_eq!(f.asker(Proto::Udp, from).await, None);
    assert_eq!(f.asker(Proto::Tcp, from).await, None);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 2, "asked, then treated as unknown");
}

#[tokio::test]
async fn the_dns_front_answers_a_udp_question_over_the_chosen_link() {
    let direct = Arc::new(FakeDirect::default());
    let link = LinkDns { local: Ipv4Addr::new(192, 168, 1, 20), servers: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))] };
    let f = front(Some(link), direct.clone());
    let src = SocketAddrV4::new(APP_IP, 5353);
    let q = dns_query(11, "example.com", None);
    let reply = f.udp(&udp_from(src, SocketAddrV4::new(ADAPTER_DNS, 53), &q)).await.expect("a reply packet");
    let payload = reply_payload(&reply);
    assert_eq!(wire::header(&payload).expect("header").id, 11);
    assert_eq!(wire::header(&payload).expect("header").an, 1);
    assert_eq!(*direct.asked.lock().expect("lock"), vec![(Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(192, 168, 1, 1))]);
}

#[tokio::test]
async fn without_a_link_the_dns_front_says_servfail() {
    let f = front(None, Arc::new(FakeDirect::default()));
    let q = dns_query(12, "example.com", None);
    let reply = f.answer(&q, None).await;
    let h = wire::header(&reply).expect("header");
    assert_eq!((h.id, h.rcode()), (12, rcode::SERVFAIL));
    assert!(h.flags & FLAG_QR != 0);
    // Not a question at all: nothing.
    assert!(f.answer(&[1, 2, 3], None).await.is_empty());
}

#[tokio::test]
async fn the_dns_pool_answers_queued_questions() {
    let direct = Arc::new(FakeDirect::default());
    let link = LinkDns { local: Ipv4Addr::new(192, 168, 1, 20), servers: Vec::new() };
    let f = Arc::new(front(Some(link), direct));
    let (q_tx, q_rx) = mpsc::channel(DNS_QUEUE);
    let (r_tx, mut r_rx) = mpsc::channel(DNS_QUEUE);
    let pool = tokio::spawn(dns_pool(f, q_rx, r_tx, 4));
    for id in 0..10u16 {
        let src = SocketAddrV4::new(APP_IP, 6000 + id);
        q_tx.send(udp_from(src, SocketAddrV4::new(ADAPTER_DNS, 53), &dns_query(id, "example.com", None))).await.expect("send");
    }
    let mut ids = Vec::new();
    for _ in 0..10 {
        let pkt = r_rx.recv().await.expect("reply");
        ids.push(wire::header(&reply_payload(&pkt)).expect("header").id);
    }
    ids.sort_unstable();
    assert_eq!(ids, (0..10).collect::<Vec<_>>());
    drop(q_tx);
    tokio::time::timeout(Duration::from_secs(5), pool).await.expect("ends").expect("task");
}

#[test]
fn the_link_for_a_direct_question_is_the_one_the_scheduler_picks() {
    let table = LinkTable::new(linkfuse_core::Config::default());
    assert_eq!(link_dns(&table), None, "no link");
    table.add_static("Wi-Fi", LinkKind::Wifi, linkfuse_core::link::LinkAddrs { v4: Some(Ipv4Addr::new(192, 168, 1, 20)), v6: None }, 1);
    let l = link_dns(&table).expect("a link");
    assert_eq!(l.local, Ipv4Addr::new(192, 168, 1, 20));
    assert!(l.servers.is_empty(), "a link added by hand has no DNS servers: 1.1.1.1 is used");
}

// ---- DNS over TCP ----

fn framed(msg: &[u8]) -> Vec<u8> {
    let mut v = (msg.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(msg);
    v
}

async fn read_framed(s: &mut tokio::io::DuplexStream) -> Option<Vec<u8>> {
    let n = s.read_u16().await.ok()?;
    let mut buf = vec![0; usize::from(n)];
    s.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

fn echo_answer(q: Vec<u8>) -> std::future::Ready<Vec<u8>> {
    std::future::ready(dns_answer(&q, 1))
}

#[tokio::test]
async fn dns_over_tcp_answers_framed_questions_in_turn() {
    let (mut app, ours) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(serve_dns_tcp(ours, echo_answer));
    let (q1, q2) = (dns_query(21, "a.example", None), dns_query(22, "b.example", None));
    // Two questions in one write, the second split over two writes.
    let mut both = framed(&q1);
    both.extend_from_slice(&framed(&q2)[..5]);
    app.write_all(&both).await.expect("write");
    app.write_all(&framed(&q2)[5..]).await.expect("write");
    assert_eq!(read_framed(&mut app).await.expect("reply 1"), dns_answer(&q1, 1));
    assert_eq!(read_framed(&mut app).await.expect("reply 2"), dns_answer(&q2, 1));
    drop(app);
    task.await.expect("ends when the app closes");
}

#[tokio::test]
async fn dns_over_tcp_answers_a_big_reply_whole() {
    let (mut app, ours) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(serve_dns_tcp(ours, |q: Vec<u8>| std::future::ready(dns_answer(&q, 150))));
    let q = dns_query(23, "big.example", None);
    app.write_all(&framed(&q)).await.expect("write");
    let reply = read_framed(&mut app).await.expect("reply");
    assert!(reply.len() > 1420, "more than one UDP reply could carry");
    assert_eq!(wire::header(&reply).expect("header").flags & FLAG_TC, 0);
    drop(app);
    task.await.expect("task");
}

#[tokio::test]
async fn dns_over_tcp_closes_on_a_bad_length() {
    for len in [0u16, (TCP_DNS_MESSAGE_MAX + 1) as u16] {
        let (mut app, ours) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_dns_tcp(ours, echo_answer));
        app.write_all(&len.to_be_bytes()).await.expect("write");
        tokio::time::timeout(Duration::from_secs(5), task).await.expect("closed at once").expect("task");
        let mut rest = Vec::new();
        assert_eq!(app.read_to_end(&mut rest).await.expect("eof"), 0, "nothing answered");
    }
}

#[tokio::test]
async fn dns_over_tcp_takes_at_most_16_questions() {
    let (mut app, ours) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(serve_dns_tcp(ours, echo_answer));
    let q = dns_query(24, "a.example", None);
    for _ in 0..TCP_DNS_QUERIES_MAX + 1 {
        app.write_all(&framed(&q)).await.expect("write");
    }
    let mut answered = 0;
    while read_framed(&mut app).await.is_some() {
        answered += 1;
    }
    assert_eq!(answered, TCP_DNS_QUERIES_MAX);
    assert_eq!(TCP_DNS_QUERIES_MAX, 16);
    task.await.expect("task");
}

#[tokio::test(start_paused = true)]
async fn dns_over_tcp_closes_after_10_idle_seconds() {
    let (mut app, ours) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(serve_dns_tcp(ours, echo_answer));
    let q = dns_query(25, "a.example", None);
    app.write_all(&framed(&q)).await.expect("write");
    assert!(read_framed(&mut app).await.is_some());
    // Half a question, then silence.
    app.write_all(&framed(&q)[..3]).await.expect("write");
    tokio::time::sleep(TCP_DNS_IDLE - Duration::from_millis(100)).await;
    assert!(!task.is_finished());
    tokio::time::sleep(Duration::from_millis(200)).await;
    tokio::time::timeout(Duration::from_secs(1), task).await.expect("closed").expect("task");
    assert_eq!(TCP_DNS_IDLE, Duration::from_secs(10));
}

#[tokio::test]
async fn dns_over_tcp_skips_messages_with_nothing_to_answer() {
    let (mut app, ours) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(serve_dns_tcp(ours, |q: Vec<u8>| std::future::ready(if q.len() < 12 { Vec::new() } else { dns_answer(&q, 1) })));
    let q = dns_query(26, "a.example", None);
    app.write_all(&framed(&[1, 2, 3])).await.expect("write");
    app.write_all(&framed(&q)).await.expect("write");
    assert_eq!(read_framed(&mut app).await.expect("reply"), dns_answer(&q, 1), "the junk got no reply");
    drop(app);
    task.await.expect("task");
}

// ================= Tester additions =================

/// RFC 1071 checksum written separately from etherparse's: 0 when `parts` hold a right one.
fn ones_complement(parts: &[&[u8]]) -> u16 {
    let mut bytes: Vec<u8> = parts.concat();
    if bytes.len() % 2 == 1 {
        bytes.push(0);
    }
    let mut sum: u32 = bytes.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn assert_v4_udp_checksums(pkt: &[u8]) {
    assert_eq!(pkt[0], 0x45);
    assert_eq!(usize::from(u16::from_be_bytes([pkt[2], pkt[3]])), pkt.len(), "IPv4 total length");
    assert_eq!(ones_complement(&[&pkt[..20]]), 0, "IPv4 header checksum");
    let seg = &pkt[20..];
    assert_eq!(usize::from(u16::from_be_bytes([seg[4], seg[5]])), seg.len(), "UDP length");
    let pseudo = [&pkt[12..16], &pkt[16..20], &[0, 17], &(seg.len() as u16).to_be_bytes()].concat();
    assert_eq!(ones_complement(&[&pseudo, seg]), 0, "UDP checksum");
}

/// A reply of exactly `len` bytes: the answer to `q`, padded with junk after its records.
fn reply_of_len(q: &[u8], len: usize) -> Vec<u8> {
    let mut a = dns_answer(q, 1);
    assert!(a.len() <= len);
    a.resize(len, 0xAA);
    a
}

fn has_tc(pkt: &[u8]) -> bool {
    wire::header(&reply_payload(pkt)).expect("header").flags & FLAG_TC != 0
}

// ---- dispatch per verdict ----

#[tokio::test]
async fn every_verdict_goes_where_it_should_and_forwarded_packets_are_cut() {
    let gate = Gate::shut();
    let (answers_tx, _answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("x.exe"), answers_tx).expect("thread");
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["x.exe"], &["bank.example"]), lookups, None);
    let now = Instant::now();
    let pad = |mut p: Vec<u8>| {
        p.extend_from_slice(&[0xEE; 4]);
        p
    };

    // NeedApp (AllExcept with a program list): nothing forwarded, one flow waits. Held: the next
    // packet of that flow.
    let waiting = udp(41_000, SITE, 443);
    assert!(rig.dispatch.ipv4(&pad(waiting.clone()), now).await);
    assert!(rig.dispatch.ipv4(&pad(waiting.clone()), now).await);
    assert_eq!(lock(&rig.dispatch.splitter).pending_len(), 1);
    assert!(rig.stack.try_recv().is_err() && rig.tunnel.sent().is_empty() && rig.replies.try_recv().is_err());

    // Dns: cut, to the DNS queue only.
    let q = udp_from(SocketAddrV4::new(APP_IP, 5000), SocketAddrV4::new(ADAPTER_DNS, 53), &dns_query(1, "a.example", None));
    assert!(rig.dispatch.ipv4(&pad(q.clone()), now).await);
    assert_eq!(rig.dns.try_recv().expect("dns queue"), q);

    // RefuseTcp: a reset to the replies, nothing else.
    assert!(rig.dispatch.ipv4(&pad(syn(41_001, Ipv4Addr::new(1, 1, 1, 1), 443)), now).await);
    assert!(rig.replies.try_recv().is_ok());
    // Drop: QUIC to the same service.
    assert!(rig.dispatch.ipv4(&pad(udp(41_002, Ipv4Addr::new(1, 1, 1, 1), 443)), now).await);
    assert!(rig.replies.try_recv().is_err());
    assert!(rig.stack.try_recv().is_err() && rig.tunnel.sent().is_empty() && rig.dns.try_recv().is_err());

    // The program answers: the held packets are released, cut, by the route.
    assert!(rig.dispatch.apply_answer(key_of(&waiting), Some("x.exe"), now).await);
    assert_eq!(rig.stack.try_recv().expect("direct (listed as an exception)"), waiting);
    assert_eq!(rig.stack.try_recv().expect("second"), waiting);
    assert!(rig.stack.try_recv().is_err());

    // Another program (unknown): the tunnel, cut.
    assert!(rig.dispatch.apply_answer(key_of(&udp(41_003, SITE, 443)), None, now).await);
    gate.release();
}

#[tokio::test]
async fn a_tcp_packet_meeting_a_down_tunnel_gets_a_reset_and_a_new_syn_is_decided_again() {
    let mut rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    let open = syn(41_010, SITE, 443);
    assert!(rig.dispatch.ipv4(&open, now).await);
    assert_eq!(rig.tunnel.sent().len(), 1);
    rig.tunnel.down.store(true, Ordering::Relaxed);
    // No reply was seen: nothing to wait for. The connection can't move to the stack mid-way.
    let data = tcp(41_010, SITE, 443, |b| b.ack(77_777));
    assert!(rig.dispatch.ipv4(&data, now).await);
    assert_eq!(reset_for(&data, &rig.replies.try_recv().expect("a reset")), (77_777, None));
    assert!(rig.stack.try_recv().is_err());
    assert!(lock(&rig.dispatch.splitter).flows().is_empty());
    // Tunnel back: a mid-connection packet of a forgotten TCP flow is not tunnelled again (only
    // a SYN starts a tunnel flow); a new SYN is decided afresh.
    rig.tunnel.down.store(false, Ordering::Relaxed);
    assert!(rig.dispatch.ipv4(&data, now).await);
    assert_eq!(rig.tunnel.sent().len(), 1);
    assert!(rig.replies.try_recv().is_ok(), "another reset");
    assert!(rig.dispatch.ipv4(&syn(41_011, SITE, 443), now).await);
    assert_eq!(rig.tunnel.sent().len(), 2);
    // The SYN that meets a down tunnel still goes to the stack (fail-open), without a reset.
    let retry = syn(41_012, SITE, 443);
    assert!(rig.dispatch.ipv4(&retry, now).await);
    rig.tunnel.down.store(true, Ordering::Relaxed);
    assert!(rig.dispatch.ipv4(&retry, now).await);
    assert_eq!(rig.stack.try_recv().expect("fail-open"), retry);
    assert!(rig.replies.try_recv().is_err());
}

#[tokio::test]
async fn held_packets_released_into_a_down_tunnel_all_go_to_the_stack_in_order() {
    let gate = Gate::open();
    let (answers_tx, _answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("game.exe"), answers_tx).expect("thread");
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]), lookups, None);
    let now = Instant::now();
    let a = udp_from(SocketAddrV4::new(APP_IP, 41_011), SocketAddrV4::new(SITE, 3478), &[1]);
    let b = udp_from(SocketAddrV4::new(APP_IP, 41_011), SocketAddrV4::new(SITE, 3478), &[2]);
    assert!(rig.dispatch.ipv4(&a, now).await);
    assert!(rig.dispatch.ipv4(&b, now).await);
    rig.tunnel.down.store(true, Ordering::Relaxed);
    assert!(rig.dispatch.apply_answer(key_of(&a), Some("game.exe"), now).await);
    assert_eq!(rig.stack.try_recv().expect("first"), a);
    assert_eq!(rig.stack.try_recv().expect("second"), b);
    assert!(rig.tunnel.sent().is_empty());
}

#[tokio::test]
async fn an_answer_for_a_flow_nobody_waits_for_does_nothing() {
    let mut rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    assert!(rig.dispatch.apply_answer(flow(41_020), Some("x.exe"), Instant::now()).await);
    assert!(rig.stack.try_recv().is_err() && rig.tunnel.sent().is_empty());
    assert!(lock(&rig.dispatch.splitter).flows().is_empty());
}

#[tokio::test]
async fn releasing_stops_when_the_stack_is_gone() {
    let gate = Gate::open();
    let (answers_tx, _answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("x.exe"), answers_tx).expect("thread");
    let rig = Rig::new(rules(TunnelMode::AllExcept, &["x.exe"], &[]), lookups, None);
    let now = Instant::now();
    let p = udp(41_021, SITE, 443);
    assert!(rig.dispatch.ipv4(&p, now).await);
    let Rig { dispatch, stack, .. } = rig;
    drop(stack);
    assert!(!dispatch.apply_answer(key_of(&p), Some("x.exe"), now).await, "the task must stop");
}

// ---- plan ----

#[test]
fn the_plan_mtu_boundaries() {
    assert_eq!(plan(&sys([198, 18, 0, 1], 30, 1420), Some(setup())).mtu, 1420);
    assert_eq!(plan(&sys([198, 18, 0, 1], 30, 1421), Some(setup())).mtu, 1420);
    assert_eq!(plan(&sys([198, 18, 0, 1], 30, 576), Some(setup())).mtu, 576);
    assert_eq!(plan(&sys([198, 18, 0, 1], 30, 1500), None).mtu, 1500);
    // A wider prefix than /30 with the right address is refused (the server takes a /30).
    let p = plan(&sys([198, 18, 0, 1], 16, 1500), Some(setup()));
    assert!(p.tunnel.is_none() && p.warning.is_some() && p.mtu == 1500);
}

// ---- IPv4/UDP reply builder ----

#[test]
fn udp_reply_checksums_hold_by_an_independent_calculation() {
    let to = SocketAddrV4::new(APP_IP, 5353);
    let q = dns_query(30, "example.com", Some(4096));
    for count in [0usize, 1, 2, 7, 50] {
        let a = dns_answer(&q, count);
        let pkt = dns_reply_packet(to, &q, &a, 1420).expect("packet");
        assert_v4_udp_checksums(&pkt);
        assert_eq!(&pkt[12..16], &ADAPTER_DNS.octets());
        assert_eq!(&pkt[16..20], &APP_IP.octets());
        assert_eq!(&pkt[20..22], &53u16.to_be_bytes());
        assert_eq!(&pkt[22..24], &5353u16.to_be_bytes());
    }
    // Odd and even payload lengths (the checksum pads a zero byte).
    let base = dns_answer(&q, 1).len();
    for len in [base, base + 1] {
        assert_v4_udp_checksums(&dns_reply_packet(to, &q, &reply_of_len(&q, len), 1420).expect("packet"));
    }
    let big = dns_answer(&q, 100);
    assert_v4_udp_checksums(&dns_reply_packet(to, &q, &big, 1420).expect("packet"));
}

#[test]
fn the_reply_size_limit_is_min_of_the_askers_size_and_the_mtu() {
    let to = SocketAddrV4::new(APP_IP, 5353);
    let plain = dns_query(31, "example.com", None);
    let pk = |q: &[u8], len: usize, mtu: u16| dns_reply_packet(to, q, &reply_of_len(q, len), mtu).expect("packet");
    // No EDNS: 512 kept, 513 cut.
    assert!(!has_tc(&pk(&plain, 512, 1420)));
    assert!(has_tc(&pk(&plain, 513, 1420)));
    // EDNS 4096, MTU 1420: 1392 kept, 1393 cut.
    let edns = dns_query(31, "example.com", Some(4096));
    assert_eq!(reply_payload(&pk(&edns, 1392, 1420)).len(), 1392);
    let cut = pk(&edns, 1393, 1420);
    assert!(has_tc(&cut) && reply_payload(&cut).len() < 100);
    // EDNS 700 with a big MTU: 700 kept, 701 cut (the asker's size wins).
    let e700 = dns_query(31, "example.com", Some(700));
    assert_eq!(reply_payload(&pk(&e700, 700, 9000)).len(), 700);
    assert!(has_tc(&pk(&e700, 701, 9000)));
    // A small MTU wins over a big EDNS size: 600 - 28 = 572.
    assert_eq!(reply_payload(&pk(&edns, 572, 600)).len(), 572);
    assert!(has_tc(&pk(&edns, 573, 600)));
    // The reply packet never exceeds the MTU, whatever the sizes.
    for mtu in [576u16, 1280, 1420] {
        let pkt = dns_reply_packet(to, &edns, &dns_answer(&edns, 200), mtu).expect("packet");
        assert!(pkt.len() <= usize::from(mtu));
    }
    assert_eq!(client_udp_limit(&dns_query(1, "a.example", Some(65_535))), 65_535);
    assert_eq!(client_udp_limit(&dns_query(1, "a.example", Some(0))), 512);
}

#[test]
fn truncation_keeps_the_id_rcode_and_question_and_handles_junk() {
    let q = dns_query(32, "example.com", Some(512));
    let mut nx = dns_answer(&q, 80);
    nx[3] = (nx[3] & 0xf0) | rcode::NXDOMAIN;
    let cut = truncated(&nx);
    let h = wire::header(&cut).expect("header");
    assert_eq!((h.id, h.rcode()), (32, rcode::NXDOMAIN));
    assert!(h.flags & FLAG_TC != 0 && h.flags & FLAG_QR != 0);
    assert_eq!((h.qd, h.an, h.ns, h.ar), (1, 0, 0, 0));
    // A header-only reply (no question): kept as a header with TC.
    let mut head = vec![0u8; 12];
    head[2] = 0x80;
    let c = truncated(&head);
    assert_eq!(c.len(), 12);
    assert!(wire::header(&c).expect("header").flags & FLAG_TC != 0);
    // Junk: no panic, nothing to send.
    assert!(truncated(&[]).is_empty());
    assert!(truncated(&[1, 2, 3]).is_empty());
    let mut broken = vec![0u8; 20];
    broken[5] = 1; // qd = 1 but a garbage question
    broken[12] = 63;
    let _ = truncated(&broken);
}

#[test]
fn malformed_queries_count_as_512_and_a_huge_payload_makes_no_packet() {
    for junk in [&[][..], &[1][..], &[0; 11][..], &[0xff; 40][..]] {
        assert_eq!(client_udp_limit(junk), 512);
    }
    let mut q = dns_query(33, "example.com", Some(4096));
    q.truncate(q.len() - 5); // an OPT record cut short
    assert_eq!(client_udp_limit(&q), 512);
    let to = SocketAddrV4::new(APP_IP, 1);
    assert!(udp_packet(SocketAddrV4::new(ADAPTER_DNS, 53), to, &vec![0; 70_000]).is_none());
    assert!(udp_packet(SocketAddrV4::new(ADAPTER_DNS, 53), to, &[]).is_some());
}

#[test]
fn a_fragmented_question_packet_is_refused() {
    let src = SocketAddrV4::new(APP_IP, 5353);
    let q = dns_query(34, "example.com", None);
    let mut pkt = udp_from(src, SocketAddrV4::new(ADAPTER_DNS, 53), &q);
    pkt[6] |= 0x20; // more fragments
    assert_eq!(udp_question(&pkt), None);
}

#[tokio::test]
async fn the_front_gives_nothing_for_non_questions_over_udp() {
    let f = front(Some(LinkDns { local: Ipv4Addr::new(192, 168, 1, 20), servers: Vec::new() }), Arc::new(FakeDirect::default()));
    let src = SocketAddrV4::new(APP_IP, 5353);
    let to_dns = |payload: &[u8]| udp_from(src, SocketAddrV4::new(ADAPTER_DNS, 53), payload);
    assert!(f.udp(&to_dns(&[1, 2, 3])).await.is_none(), "junk");
    assert!(f.udp(&to_dns(&[])).await.is_none(), "empty");
    let mut response = dns_query(35, "a.example", None);
    response[2] |= 0x80; // QR: an answer, not a question
    assert!(f.udp(&to_dns(&response)).await.is_none(), "a response is not answered");
    // A header claiming a question that is not there: no panic, and at most an error reply.
    let mut broken = vec![0u8; 12];
    broken[5] = 1;
    if let Some(r) = f.udp(&to_dns(&broken)).await {
        assert_v4_udp_checksums(&r);
    }
}

// ---- DNS over TCP ----

#[tokio::test]
async fn dns_over_tcp_message_sizes_one_and_4096_are_taken_4097_is_not() {
    for (len, taken) in [(1usize, true), (4096, true), (4097, false)] {
        let seen = Arc::new(AtomicUsize::new(0));
        let (mut app, ours) = tokio::io::duplex(64 * 1024);
        let s2 = seen.clone();
        let task = tokio::spawn(serve_dns_tcp(ours, move |q: Vec<u8>| {
            s2.store(q.len(), Ordering::SeqCst);
            std::future::ready(vec![9; 3])
        }));
        app.write_all(&(len as u16).to_be_bytes()).await.expect("write");
        if taken {
            app.write_all(&vec![1u8; len]).await.expect("write");
            assert_eq!(read_framed(&mut app).await.expect("reply"), vec![9; 3]);
            assert_eq!(seen.load(Ordering::SeqCst), len);
            drop(app);
        } else {
            let _ = app.write_all(&vec![1u8; len]).await;
            let mut rest = Vec::new();
            let _ = app.read_to_end(&mut rest).await;
            assert!(rest.is_empty());
            assert_eq!(seen.load(Ordering::SeqCst), 0, "never answered");
        }
        tokio::time::timeout(Duration::from_secs(5), task).await.expect("ends").expect("task");
    }
}

#[tokio::test]
async fn dns_over_tcp_client_closing_mid_frame_ends_without_an_answer() {
    for cut in [1usize, 2, 12] {
        let calls = Arc::new(AtomicUsize::new(0));
        let (mut app, ours) = tokio::io::duplex(64 * 1024);
        let c2 = calls.clone();
        let task = tokio::spawn(serve_dns_tcp(ours, move |_q: Vec<u8>| {
            c2.fetch_add(1, Ordering::SeqCst);
            std::future::ready(vec![1; 2])
        }));
        // 1 byte of the length; the length only; the length and part of the message.
        let frame = framed(&[7u8; 100]);
        app.write_all(&frame[..cut]).await.expect("write");
        drop(app);
        tokio::time::timeout(Duration::from_secs(5), task).await.expect("ends").expect("task");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn dns_over_tcp_a_reply_too_long_for_the_frame_closes_without_writing() {
    let (mut app, ours) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(serve_dns_tcp(ours, |_q: Vec<u8>| std::future::ready(vec![0u8; 70_000])));
    app.write_all(&framed(&[1; 12])).await.expect("write");
    tokio::time::timeout(Duration::from_secs(5), task).await.expect("ends").expect("task");
    let mut rest = Vec::new();
    app.read_to_end(&mut rest).await.expect("eof");
    assert!(rest.is_empty());
}

#[tokio::test(start_paused = true)]
async fn dns_over_tcp_idle_closes_after_10_s_and_each_question_restarts_the_clock() {
    let (mut app, ours) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(serve_dns_tcp(ours, echo_answer));
    let q = dns_query(40, "a.example", None);
    // Questions 9 s apart keep it open far beyond 10 s in all.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(9)).await;
        app.write_all(&framed(&q)).await.expect("write");
        assert!(read_framed(&mut app).await.is_some());
    }
    assert!(!task.is_finished());
    tokio::time::sleep(TCP_DNS_IDLE + Duration::from_millis(50)).await;
    tokio::time::timeout(Duration::from_secs(1), task).await.expect("closed").expect("task");

    // Nothing at all: closed at 10 s, not before.
    let (_app, ours) = tokio::io::duplex(1024);
    let task = tokio::spawn(serve_dns_tcp(ours, echo_answer));
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert!(!task.is_finished());
    tokio::time::sleep(Duration::from_secs(2)).await;
    tokio::time::timeout(Duration::from_secs(1), task).await.expect("closed").expect("task");
}

#[tokio::test]
async fn the_front_serves_a_tcp_connection_over_its_link() {
    let link = LinkDns { local: Ipv4Addr::new(192, 168, 1, 20), servers: Vec::new() };
    let f = Arc::new(front(Some(link), Arc::new(FakeDirect::default())));
    let (mut app, ours) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(f.clone().serve_tcp(ours, Some(SocketAddrV4::new(APP_IP, 6000))));
    let q = dns_query(41, "example.com", None);
    app.write_all(&framed(&q)).await.expect("write");
    let reply = read_framed(&mut app).await.expect("reply");
    assert_eq!(wire::header(&reply).expect("header").id, 41);
    drop(app);
    task.await.expect("task");
    // Without a link: SERVFAIL over TCP too.
    let f = Arc::new(front(None, Arc::new(FakeDirect::default())));
    let (mut app, ours) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(f.serve_tcp(ours, None));
    app.write_all(&framed(&q)).await.expect("write");
    assert_eq!(wire::header(&read_framed(&mut app).await.expect("reply")).expect("header").rcode(), rcode::SERVFAIL);
    drop(app);
    task.await.expect("task");
}

// ---- TunnelDns ----

#[tokio::test]
async fn tunnel_dns_concurrent_questions_each_get_their_own_answer() {
    let mut rig = tunnel_dns();
    let servers = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
    let mut asking = Vec::new();
    for (i, server) in servers.into_iter().enumerate() {
        let (dns, q) = (rig.dns.clone(), dns_query(50 + i as u16, "example.com", None));
        asking.push((q.clone(), tokio::spawn(async move { dns.query(server, &q, Duration::from_secs(5)).await })));
    }
    let mut out = Vec::new();
    for _ in 0..3 {
        out.push(rig.sent.recv().await.expect("sent"));
    }
    assert_eq!(rig.dns.waiting(), 3);
    // Answer in reverse order of arrival; each answer carries its question's id.
    for pkt in out.iter().rev() {
        let s = SlicedPacket::from_ip(pkt).expect("parse");
        let Some(NetSlice::Ipv4(ip)) = &s.net else { panic!("ipv4") };
        let Some(TransportSlice::Udp(u)) = &s.transport else { panic!("udp") };
        let (server, me) = (ip.header().destination_addr(), SocketAddrV4::new(ADAPTER_DNS, u.source_port()));
        let answer = dns_answer(u.payload(), 1);
        assert!(rig.dns.deliver(&udp_from(SocketAddrV4::new(server, 53), me, &answer)));
    }
    for (q, task) in asking {
        let got = task.await.expect("task").expect("answer");
        assert_eq!(wire::header(&got).expect("header").id, wire::header(&q).expect("header").id);
    }
    assert_eq!(rig.dns.waiting(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_dns_question_times_out_exactly_at_its_timeout_and_frees_its_waiter() {
    let rig = tunnel_dns();
    let q = dns_query(51, "example.com", None);
    let dns = rig.dns.clone();
    let task = tokio::spawn(async move { dns.query(Ipv4Addr::new(1, 1, 1, 1), &q, Duration::from_secs(5)).await });
    tokio::time::sleep(Duration::from_millis(4_900)).await;
    assert_eq!(rig.dns.waiting(), 1);
    assert!(!task.is_finished());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let e = task.await.expect("task").expect_err("timed out");
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    assert_eq!(rig.dns.waiting(), 0);
}

#[tokio::test]
async fn tunnel_dns_ignores_fragments_ipv6_and_junk_and_an_aborted_question_frees_its_waiter() {
    let mut rig = tunnel_dns();
    let server = Ipv4Addr::new(1, 1, 1, 1);
    let q = dns_query(52, "example.com", None);
    let dns = rig.dns.clone();
    let q2 = q.clone();
    let task = tokio::spawn(async move { dns.query(server, &q2, Duration::from_secs(5)).await });
    let out = rig.sent.recv().await.expect("sent");
    let (me, _) = udp_question_to(&out, server).expect("question");
    let mut frag = udp_from(SocketAddrV4::new(server, 53), me, &dns_answer(&q, 1));
    frag[6] |= 0x20;
    assert!(!rig.dns.deliver(&frag));
    let mut v6 = Vec::new();
    PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(53, me.port()).write(&mut v6, &[1, 2]).expect("build");
    assert!(!rig.dns.deliver(&v6));
    for junk in [&[][..], &[0x45][..], &[0x45; 30][..], &[0x60; 50][..]] {
        assert!(!rig.dns.deliver(junk));
    }
    assert_eq!(rig.dns.waiting(), 1);
    task.abort();
    let _ = task.await;
    assert_eq!(rig.dns.waiting(), 0, "an aborted question frees its waiter");
}

// ---- downstream ----

/// Runs `packets` through [`downstream`] with `s` and returns what reached the adapter.
async fn through_downstream(s: Arc<Mutex<Splitter>>, packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let dns = Arc::new(TunnelDns::new(Arc::new(FakeTunnel::default())));
    let (down_tx, down_rx) = mpsc::channel(packets.len().max(1));
    let (adapter_tx, mut adapter) = mpsc::channel(packets.len().max(1));
    let task = tokio::spawn(downstream(down_rx, dns, s, APP_IP, adapter_tx));
    for p in packets {
        down_tx.send(p.clone()).await.expect("send");
    }
    drop(down_tx);
    task.await.expect("ends with its input");
    let mut got = Vec::new();
    while let Ok(p) = adapter.try_recv() {
        got.push(p);
    }
    got
}

/// A UDP packet from `src` to the adapter's address port `port`.
fn udp_back(src: SocketAddrV4, port: u16) -> Vec<u8> {
    udp_from(src, SocketAddrV4::new(APP_IP, port), &[1, 2])
}

#[tokio::test]
async fn downstream_passes_only_replies_on_tunnel_flows() {
    let s = tunnel_splitter();
    let now = Instant::now();
    let out_udp = udp(4000, SITE, 443);
    let out_tcp = syn(4001, SITE, 443);
    for p in [&out_udp, &out_tcp] {
        assert_eq!(lock(&s).route(p, now), TUNNEL);
    }
    let replies = [udp_back(SocketAddrV4::new(SITE, 443), 4000), reply_to(&out_tcp, |b| b.syn().ack(1))];
    let src = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53);
    let mut dropped = vec![
        // Not replies: other ports or addresses than the flows'.
        udp_back(src, 4000),
        udp_back(SocketAddrV4::new(SITE, 444), 4000),
        udp_back(SocketAddrV4::new(SITE, 443), 4999),
        // To another address than the adapter's.
        udp_from(SocketAddrV4::new(SITE, 443), SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 3), 4000), &[1]),
        // Junk and IPv6.
        vec![0x45, 0, 0],
        vec![0x45; 19],
        vec![0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        Vec::new(),
    ];
    // A reply with bytes after its total length.
    let mut padded = replies[0].clone();
    padded.extend_from_slice(&[0; 4]);
    dropped.push(padded);
    let mut packets = replies.to_vec();
    packets.extend(dropped);
    // For 198.18.0.2 with nobody waiting (UDP, TCP, junk with that address): not the adapter's.
    packets.push(udp_from(src, SocketAddrV4::new(ADAPTER_DNS, 4000), &[1, 2]));
    let mut tcp_to_dns = tcp(1, ADAPTER_DNS, 2, |b| b.syn());
    tcp_to_dns[12..16].copy_from_slice(&[1, 1, 1, 1]);
    packets.push(tcp_to_dns);
    let mut short = vec![0x45u8; 20];
    short[16..20].copy_from_slice(&ADAPTER_DNS.octets());
    packets.push(short);
    assert_eq!(through_downstream(s, &packets).await, replies.to_vec(), "only the replies, in order");
}

#[tokio::test]
async fn unsolicited_syn_from_the_tunnel_is_dropped() {
    let s = tunnel_splitter();
    // A new connection from outside to any port of the adapter's address, with or without
    // a tunnel flow of the program to the same site.
    assert_eq!(lock(&s).route(&syn(4010, SITE, 443), Instant::now()), TUNNEL);
    let mut from_outside = Vec::new();
    for port in [445u16, 3389, 4011] {
        let mut v = Vec::new();
        PacketBuilder::ipv4(SITE.octets(), APP_IP.octets(), 64).tcp(443, port, 1, 64_240).syn().write(&mut v, &[]).expect("build");
        from_outside.push(v);
    }
    assert!(through_downstream(s, &from_outside).await.is_empty());
}

#[tokio::test]
async fn ipv6_from_the_tunnel_is_dropped() {
    let s = tunnel_splitter();
    let ula = [0xfd, 0x4c, 0x69, 0x6e, 0x6b, 0x46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut tcp6 = Vec::new();
    PacketBuilder::ipv6([0x20; 16], ula, 64).tcp(443, 50_000, 1, 64_240).syn().write(&mut tcp6, &[]).expect("build");
    let mut udp6 = Vec::new();
    PacketBuilder::ipv6([0x20; 16], ula, 64).udp(443, 50_000).write(&mut udp6, &[1, 2]).expect("build");
    assert!(through_downstream(s, &[tcp6, udp6]).await.is_empty());
}

#[tokio::test]
async fn reply_on_a_tunnel_flow_passes() {
    let s = tunnel_splitter();
    let now = Instant::now();
    let out = syn(4020, SITE, 443);
    assert_eq!(lock(&s).route(&out, now), TUNNEL);
    let replies = [reply_to(&out, |b| b.syn().ack(1)), reply_to(&out, |b| b.ack(1)), reply_to(&out, |b| b.ack(1).fin())];
    assert_eq!(through_downstream(s.clone(), &replies).await, replies.to_vec());
    // Once the tunnel's flows are forgotten (it went down), their replies are dropped too.
    lock(&s).forget_flows_of_stopped_client(now);
    assert!(through_downstream(s, &replies).await.is_empty());
}

#[tokio::test]
async fn reply_for_a_direct_flow_from_the_tunnel_is_dropped() {
    let s = tunnel_splitter();
    let now = Instant::now();
    // To the server, and to a private address: direct.
    let to_server = syn(4030, SERVER, 443);
    let to_lan = udp(4031, Ipv4Addr::new(192, 168, 1, 10), 53);
    for p in [&to_server, &to_lan] {
        assert_eq!(lock(&s).route(p, now), crate::splitter::Verdict::Stack);
    }
    let replies = [reply_to(&to_server, |b| b.syn().ack(1)), udp_back(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 53), 4031)];
    assert!(through_downstream(s, &replies).await.is_empty());
}

/// An ICMP error of `icmp_type`/`code` from `router` to the adapter's address, quoting `pkt`
/// (its header and first 8 bytes, as routers do).
fn icmp_error(router: Ipv4Addr, icmp_type: u8, code: u8, pkt: &[u8]) -> Vec<u8> {
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let mut v = Vec::new();
    PacketBuilder::ipv4(router.octets(), APP_IP.octets(), 64)
        .icmpv4_raw(icmp_type, code, [0, 0, 5, 0x78])
        .write(&mut v, &pkt[..ihl + 8])
        .expect("build");
    v
}

#[tokio::test]
async fn icmp_errors_about_a_tunnel_flow_pass_and_others_are_dropped() {
    let s = tunnel_splitter();
    let now = Instant::now();
    let out = udp(4040, SITE, 443);
    let direct = udp(4041, Ipv4Addr::new(192, 168, 1, 10), 443);
    assert_eq!(lock(&s).route(&out, now), TUNNEL);
    assert_eq!(lock(&s).route(&direct, now), crate::splitter::Verdict::Stack);
    let router = Ipv4Addr::new(203, 0, 113, 1);
    // Fragmentation needed (the path MTU), port unreachable, time exceeded, parameter problem.
    let errors = [icmp_error(router, 3, 4, &out), icmp_error(SITE, 3, 3, &out), icmp_error(router, 11, 0, &out), icmp_error(router, 12, 0, &out)];
    let unknown = udp(4042, SITE, 443);
    let mut ping = Vec::new();
    PacketBuilder::ipv4(SITE.octets(), APP_IP.octets(), 64).icmpv4_echo_reply(1, 1).write(&mut ping, &[0; 8]).expect("build");
    let dropped = [
        icmp_error(router, 3, 4, &direct),
        icmp_error(router, 3, 4, &unknown),
        // A redirect is not an error about the flow.
        icmp_error(router, 5, 1, &out),
        ping,
        // A quote cut short (no ports).
        {
            let mut v = Vec::new();
            PacketBuilder::ipv4(router.octets(), APP_IP.octets(), 64).icmpv4_raw(3, 4, [0; 4]).write(&mut v, &out[..22]).expect("build");
            v
        },
    ];
    let mut packets = errors.to_vec();
    packets.extend(dropped);
    assert_eq!(through_downstream(s, &packets).await, errors.to_vec());
}

/// `pkt` as a fragment: `more` sets the more-fragments flag, `offset` is in 8-byte units.
fn as_fragment(pkt: &[u8], id: u16, more: bool, offset: u16) -> Vec<u8> {
    let mut p = pkt.to_vec();
    let len = p.len() as u16;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[4..6].copy_from_slice(&id.to_be_bytes());
    let v = (if more { 0x2000 } else { 0 }) | offset;
    p[6..8].copy_from_slice(&v.to_be_bytes());
    p
}

#[tokio::test]
async fn fragments_of_a_reply_pass_after_their_first_fragment() {
    let s = tunnel_splitter();
    let now = Instant::now();
    let out = udp(4050, SITE, 4500);
    assert_eq!(lock(&s).route(&out, now), TUNNEL);
    let whole = udp_from(SocketAddrV4::new(SITE, 4500), SocketAddrV4::new(APP_IP, 4050), &[9; 40]);
    let first = as_fragment(&whole, 7, true, 0);
    let rest = as_fragment(&whole[..28], 7, false, 6);
    let other_id = as_fragment(&whole[..28], 8, false, 6);
    // A later fragment before (or without) its first one is dropped.
    assert_eq!(through_downstream(s.clone(), &[rest.clone(), other_id.clone()]).await, Vec::<Vec<u8>>::new());
    assert_eq!(through_downstream(s.clone(), &[first.clone(), rest.clone(), other_id]).await, vec![first.clone(), rest.clone()]);
    // A fragment of a datagram for a direct flow, or of a flow that was forgotten, is dropped.
    lock(&s).forget_flows_of_stopped_client(now);
    assert!(through_downstream(s.clone(), std::slice::from_ref(&rest)).await.is_empty());
    assert!(through_downstream(s.clone(), &[first, rest]).await.is_empty());
    assert!(lock(&s).reply_fragments_len() <= crate::splitter::FRAGMENTS_MAX);
}

#[tokio::test]
async fn downstream_ends_when_the_adapter_writer_is_gone() {
    let dns = Arc::new(TunnelDns::new(Arc::new(FakeTunnel::default())));
    let (down_tx, down_rx) = mpsc::channel(16);
    let (adapter_tx, adapter) = mpsc::channel(16);
    let s = tunnel_splitter();
    let out = udp(4002, SITE, 443);
    assert_eq!(lock(&s).route(&out, Instant::now()), TUNNEL);
    let task = tokio::spawn(downstream(down_rx, dns, s, APP_IP, adapter_tx));
    drop(adapter);
    down_tx.send(udp_back(SocketAddrV4::new(SITE, 443), 4002)).await.expect("send");
    tokio::time::timeout(Duration::from_secs(5), task).await.expect("ends").expect("task");
}

#[test]
fn dropped_packets_from_the_tunnel_are_logged_at_most_every_ten_seconds() {
    let mut log = DropLog::default();
    let t0 = Instant::now();
    assert_eq!(log.note(t0), Some(1), "the first at once");
    for i in 1..1000u64 {
        assert_eq!(log.note(t0 + Duration::from_millis(i)), None);
    }
    assert_eq!(log.note(t0 + DROP_LOG_EVERY - Duration::from_millis(1)), None);
    assert_eq!(log.note(t0 + DROP_LOG_EVERY), Some(1001), "every drop counted");
    assert_eq!(log.note(t0 + DROP_LOG_EVERY + Duration::from_secs(1)), None);
    assert_eq!(log.note(t0 + DROP_LOG_EVERY * 2), Some(2));
}

#[test]
fn from_tunnel_sorts_by_address_before_looking_at_flows() {
    let s = tunnel_splitter();
    let now = Instant::now();
    let to_dns = udp_from(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53), SocketAddrV4::new(ADAPTER_DNS, 4000), &[1]);
    assert_eq!(from_tunnel(&to_dns, APP_IP, &s, now), FromTunnel::OwnDns);
    assert_eq!(from_tunnel(&udp_back(SocketAddrV4::new(SITE, 443), 4000), APP_IP, &s, now), FromTunnel::Drop);
    assert_eq!(lock(&s).route(&udp(4000, SITE, 443), now), TUNNEL);
    assert_eq!(from_tunnel(&udp_back(SocketAddrV4::new(SITE, 443), 4000), APP_IP, &s, now), FromTunnel::Adapter);
    // The same reply, but the adapter has another address.
    assert_eq!(from_tunnel(&udp_back(SocketAddrV4::new(SITE, 443), 4000), Ipv4Addr::new(198, 18, 0, 5), &s, now), FromTunnel::Drop);
}

// ---- writer note ----

#[test]
fn a_written_reply_keeps_a_udp_flow_alive_and_junk_is_ignored() {
    let up = Arc::new(AtomicBool::new(true));
    let s = Mutex::new(splitter(Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[]))), up));
    let t0 = Instant::now();
    let out = udp(42_000, SITE, 443);
    assert_eq!(lock(&s).route(&out, t0), TUNNEL);
    let back = udp_from(SocketAddrV4::new(SITE, 443), SocketAddrV4::new(APP_IP, 42_000), &[1]);
    note_written(&s, &back, t0 + Duration::from_secs(50));
    lock(&s).sweep(t0 + Duration::from_secs(61));
    assert_eq!(lock(&s).flows().len(), 1, "idle counts from the reply (60 s limit)");
    lock(&s).sweep(t0 + Duration::from_secs(111));
    assert!(lock(&s).flows().is_empty());
    note_written(&s, &[], t0);
    note_written(&s, &[0x45], t0);
    note_written(&s, &udp_from(SocketAddrV4::new(SITE, 1), SocketAddrV4::new(APP_IP, 2), &[1]), t0);
    assert!(lock(&s).flows().is_empty());
}

// ---- housekeeping ----

#[test]
fn housekeeping_sweeps_only_when_due_and_expires_pending_every_tick() {
    let up = Arc::new(AtomicBool::new(true));
    let s = Mutex::new(splitter(Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[]))), up));
    let t0 = Instant::now();
    assert_eq!(lock(&s).route(&udp(42_001, SITE, 443), t0), TUNNEL);
    // The first sweep is due 5 s after creation; the flow expires after 60 s.
    let mut timers = Housekeeping::new(t0 + Duration::from_secs(58));
    timers.tick(&s, t0 + Duration::from_secs(62));
    assert_eq!(lock(&s).flows().len(), 1, "expired but no sweep due yet");
    timers.tick(&s, t0 + Duration::from_secs(63));
    assert!(lock(&s).flows().is_empty(), "swept at 5 s");
    // The next sweep is 5 s after the last one, not sooner.
    assert_eq!(lock(&s).route(&udp(42_002, SITE, 443), t0 + Duration::from_secs(63)), TUNNEL);
    timers.tick(&s, t0 + Duration::from_secs(67));
    timers.tick(&s, t0 + Duration::from_secs(100)); // sweep due, flow not expired
    assert_eq!(lock(&s).flows().len(), 1);
    timers.tick(&s, t0 + Duration::from_secs(124));
    assert!(lock(&s).flows().is_empty());

    // A waiting flow is released once, at the first tick after PENDING_WAIT.
    let rules2 = Arc::new(LiveRules::new(rules(TunnelMode::OnlyListed, &["a.exe"], &[])));
    let s2 = Mutex::new(splitter(rules2, Arc::new(AtomicBool::new(true))));
    assert!(matches!(lock(&s2).route(&udp(42_003, SITE, 443), t0), crate::splitter::Verdict::NeedApp(_)));
    let mut timers = Housekeeping::new(t0);
    assert!(timers.tick(&s2, t0 + PENDING_WAIT - Duration::from_millis(1)).is_empty());
    assert_eq!(timers.tick(&s2, t0 + PENDING_WAIT).len(), 1);
    assert!(timers.tick(&s2, t0 + PENDING_WAIT + Duration::from_millis(100)).is_empty(), "not twice");
}

#[test]
fn a_long_outage_logs_at_info_only_when_it_ended_connections() {
    // The tunnel is down (or the slot is empty, or the client still connects) with no tunnel
    // flows: the line after the grace is at debug, not info.
    let log = capture_logs(|| {
        let rules1 = Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[])));
        let s = Mutex::new(splitter(rules1, Arc::new(AtomicBool::new(false))));
        let t0 = Instant::now();
        let mut timers = Housekeeping::new(t0);
        timers.tick(&s, t0);
        timers.tick(&s, t0 + TUNNEL_DOWN_GRACE);
    });
    assert!(log.iter().any(|m| m.starts_with("DEBUG ") && m.contains("still down")), "{log:?}");
    assert!(!log.iter().any(|m| m.starts_with("INFO ")), "{log:?}");

    // With a tunnel flow to end: at info.
    let log = capture_logs(|| {
        let up = Arc::new(AtomicBool::new(true));
        let s = Mutex::new(splitter(Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[]))), up.clone()));
        let t0 = Instant::now();
        assert_eq!(lock(&s).route(&syn(42_100, SITE, 443), t0), TUNNEL);
        up.store(false, Ordering::Relaxed);
        let mut timers = Housekeeping::new(t0);
        timers.tick(&s, t0);
        timers.tick(&s, t0 + TUNNEL_DOWN_GRACE);
        assert!(lock(&s).flows().is_empty());
    });
    assert_eq!(log.iter().filter(|m| m.starts_with("INFO ") && m.contains("still down")).count(), 1, "{log:?}");
}

// ---- state watch ----

/// A tracing subscriber that records each event's level and message ("INFO the message").
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

struct Msg<'a>(&'a mut String);

impl tracing::field::Visit for Msg<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            *self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut m = String::new();
        e.record(&mut Msg(&mut m));
        self.0.lock().expect("lock").push(format!("{} {m}", e.metadata().level()));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Runs `f` with a [`Capture`] as this thread's subscriber and returns the lines it got.
///
/// Tests run in parallel, and tracing keeps one interest per log line for all threads. While a
/// single subscriber is registered, tracing works out the interest of a line first hit on
/// another thread from that thread's default (none): the line is then switched off for every
/// thread, ours too, and its events are lost. A second registered subscriber, alive for as
/// long as `f` runs, makes tracing ask all registered subscribers (ours included) instead.
fn capture_logs(f: impl FnOnce()) -> Vec<String> {
    let cap = Capture::default();
    let _second = tracing::Dispatch::new(Capture::default());
    let ours = tracing::Dispatch::new(cap.clone());
    tracing::dispatcher::with_default(&ours, f);
    cap.0.lock().expect("lock").clone()
}

#[test]
fn the_state_watch_logs_each_change_once() {
    let log = capture_logs(|| {
        let rules1 = Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[])));
        let s = Mutex::new(splitter(rules1, Arc::new(AtomicBool::new(true))));
        let t0 = Instant::now();
        let mut watch = StateWatch::default();
        let up = up_on("Ethernet", 5);
        let down = TunnelState::Unavailable { since: t0 };
        // Unavailable straight away (never up): logged once.
        lock(&s).route(&syn(43_000, SITE, 443), t0);
        assert_eq!(watch.on_state(&down), Some(Change::Unavailable));
        assert_eq!(watch.on_state(&down), None);
        assert_eq!(watch.on_state(&TunnelState::Connecting), None);
        assert_eq!(watch.on_state(&down), None);
        // Up logs once; the same path again is silent; Connecting then Up on the same path too.
        assert_eq!(watch.on_state(&up), Some(Change::Up("Ethernet".into())));
        let slower = up_on("Ethernet", 90);
        assert_eq!(watch.on_state(&slower), None, "rtt alone is not a change");
        assert_eq!(watch.on_state(&TunnelState::Connecting), None);
        assert_eq!(watch.on_state(&up), None);
        // Up -> Connecting -> Unavailable is logged; the watch forgets no flow.
        lock(&s).route(&syn(43_001, SITE, 443), t0);
        assert_eq!(watch.on_state(&TunnelState::Connecting), None);
        assert_eq!(watch.on_state(&down), Some(Change::Unavailable));
        assert_eq!(lock(&s).flows().len(), 2, "the flows wait for the tunnel");
    });
    assert_eq!(log.iter().filter(|m| m.contains("tunnel up")).count(), 1, "{log:?}");
    assert_eq!(log.iter().filter(|m| m.contains("tunnel unavailable")).count(), 2, "{log:?}");
}

// ---- run_splitter (real time: the splitter's clock is std::time::Instant) ----

#[tokio::test]
async fn run_splitter_decides_a_waiting_flow_after_the_wait() {
    let gate = Gate::shut();
    let (answers_tx, answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("a.exe"), answers_tx).expect("thread");
    let rig = Rig::new(rules(TunnelMode::OnlyListed, &["a.exe"], &[]), lookups, None);
    let Rig { dispatch, mut stack, .. } = rig;
    let dispatch = Arc::new(dispatch);
    let task = tokio::spawn(run_splitter(dispatch.clone(), answers, || Some(TunnelState::Connecting)));
    let p = udp(44_000, SITE, 443);
    let started = std::time::Instant::now();
    assert!(dispatch.ipv4(&p, Instant::now()).await);
    // The program never answers: released after PENDING_WAIT (direct: not listed).
    let got = tokio::time::timeout(Duration::from_secs(4), stack.recv()).await.expect("released").expect("packet");
    assert_eq!(got, p);
    assert!(started.elapsed() >= PENDING_WAIT - Duration::from_millis(50), "{:?}", started.elapsed());
    assert!(started.elapsed() < PENDING_WAIT + Duration::from_millis(600), "{:?}", started.elapsed());
    gate.release();
    task.abort();
}

#[tokio::test]
async fn run_splitter_keeps_tunnel_flows_when_the_state_turns_unavailable() {
    // They wait for the tunnel; only a down time of TUNNEL_DOWN_GRACE ends them (the timer
    // tests above cover that with a test clock).
    let rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    let Rig { dispatch, up, .. } = rig;
    let dispatch = Arc::new(dispatch);
    let (_answers_tx, answers) = mpsc::channel(1);
    let unavailable = Arc::new(AtomicBool::new(false));
    let u2 = unavailable.clone();
    let task = tokio::spawn(run_splitter(dispatch.clone(), answers, move || {
        Some(if u2.load(Ordering::Relaxed) { TunnelState::Unavailable { since: Instant::now() } } else { TunnelState::Connecting })
    }));
    assert!(dispatch.ipv4(&syn(44_001, SITE, 443), Instant::now()).await);
    assert_eq!(lock(&dispatch.splitter).flows().len(), 1);
    unavailable.store(true, Ordering::Relaxed);
    up.store(false, Ordering::Relaxed);
    tokio::time::sleep(TICK * 5).await;
    assert_eq!(lock(&dispatch.splitter).flows().len(), 1, "still there after a few ticks");
    task.abort();
}

#[tokio::test]
async fn run_splitter_ends_when_the_lookup_thread_is_gone() {
    let rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    let Rig { dispatch, .. } = rig;
    let (answers_tx, answers) = mpsc::channel(1);
    let task = tokio::spawn(run_splitter(Arc::new(dispatch), answers, || Some(TunnelState::Connecting)));
    drop(answers_tx);
    tokio::time::timeout(Duration::from_secs(3), task).await.expect("ends").expect("task");
}

// ---- lookup thread ----

#[tokio::test]
async fn the_lookup_thread_stops_when_nobody_takes_its_answers() {
    let gate = Gate::open();
    let (answers_tx, answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("a.exe"), answers_tx).expect("thread");
    drop(answers);
    let _ = lookups.ask_flow(flow(1));
    let mut refused = false;
    for _ in 0..200 {
        if !lookups.ask_flow(flow(2)) {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(refused, "the thread should have ended and the queue refuse");
    assert_eq!(lookups.app_of(Proto::Udp, SocketAddrV4::new(APP_IP, 1), APP_WAIT).await, None);
}

#[tokio::test]
async fn a_socket_question_nobody_waits_for_any_more_is_not_looked_up() {
    let gate = Gate::shut();
    let (answers_tx, mut answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("a.exe"), answers_tx).expect("thread");
    assert!(lookups.ask_flow(flow(1)));
    gate.wait_entered(1).await;
    // The asker gives up while the thread is busy.
    assert_eq!(lookups.app_of(Proto::Udp, SocketAddrV4::new(APP_IP, 2), Duration::from_millis(5)).await, None);
    gate.release();
    assert_eq!(answers.recv().await.expect("answer").0, flow(1));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(gate.entered.load(Ordering::SeqCst), 1, "no table read for the abandoned question");
}

#[tokio::test]
async fn a_flow_and_a_socket_question_for_the_same_socket_share_one_table_read() {
    let gate = Gate::shut();
    let (answers_tx, mut answers) = mpsc::channel(8);
    let lookups = LookupQueue::start(gate.owner("a.exe"), answers_tx).expect("thread");
    assert!(lookups.ask_flow(flow(1)));
    gate.wait_entered(1).await;
    assert!(lookups.ask_flow(flow(2)));
    let l2 = lookups.clone();
    let sock = tokio::spawn(async move { l2.app_of(Proto::Udp, SocketAddrV4::new(APP_IP, 2), Duration::from_secs(5)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    gate.release();
    assert_eq!(sock.await.expect("task").as_deref(), Some("a.exe"));
    let _ = answers.recv().await;
    let _ = answers.recv().await;
    assert_eq!(gate.entered.load(Ordering::SeqCst), 2, "flow 1 once, socket 2 once for both questions");
}

// ---- audit 2, tester: what a hostile server can send to the adapter ----

/// `pkt` with `extra` bytes of IP options added (a multiple of 4), the header length and the
/// total length changed to match.
fn with_ip_options(pkt: &[u8], extra: usize) -> Vec<u8> {
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let mut p = pkt[..ihl].to_vec();
    p.extend(std::iter::repeat_n(1u8, extra)); // NOP options
    p.extend_from_slice(&pkt[ihl..]);
    p[0] = 0x40 | ((ihl + extra) / 4) as u8;
    let len = p.len() as u16;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p
}

#[tokio::test]
async fn replies_with_ip_options_or_lying_lengths_are_dropped() {
    let s = tunnel_splitter();
    let out = udp(4100, SITE, 443);
    assert_eq!(lock(&s).route(&out, Instant::now()), TUNNEL);
    let back = udp_back(SocketAddrV4::new(SITE, 443), 4100);
    // Real replies carry no IP options; Windows never needs to parse them.
    let with_options = with_ip_options(&back, 8);
    let most_options = with_ip_options(&back, 40);
    assert_eq!(most_options[0], 0x4f);
    // Total length shorter than the buffer (trailing bytes), longer than the buffer, and
    // cut to less than the header.
    let mut trailing = back.clone();
    trailing.push(0);
    let mut longer = back.clone();
    let l = (back.len() as u16 + 1).to_be_bytes();
    longer[2..4].copy_from_slice(&l);
    let mut tiny = back.clone();
    tiny[2..4].copy_from_slice(&19u16.to_be_bytes());
    let mut ihl_too_big = back.clone();
    ihl_too_big[0] = 0x4f;
    let mut ttl0 = back.clone();
    ttl0[8] = 0;
    ttl0[10..12].copy_from_slice(&[0xff, 0xff]);
    let got = through_downstream(s, &[with_options, most_options, trailing, longer, tiny, ihl_too_big, ttl0.clone()]).await;
    assert_eq!(got, vec![ttl0], "only well-formed packets without options; TTL and checksum are Windows' job");
}

#[tokio::test]
async fn an_icmp_error_with_outer_ip_options_is_dropped_but_a_quote_with_options_passes() {
    let s = tunnel_splitter();
    let out = udp(4110, SITE, 443);
    assert_eq!(lock(&s).route(&out, Instant::now()), TUNNEL);
    let router = Ipv4Addr::new(203, 0, 113, 1);
    let plain = icmp_error(router, 3, 4, &out);
    let outer_options = with_ip_options(&plain, 4);
    // The quoted header with 4 bytes of options (the ports come after them).
    let quoted = with_ip_options(&out, 4);
    let mut quote_options = Vec::new();
    PacketBuilder::ipv4(router.octets(), APP_IP.octets(), 64)
        .icmpv4_raw(3, 4, [0, 0, 5, 0x78])
        .write(&mut quote_options, &quoted[..32])
        .expect("build");
    let got = through_downstream(s, &[plain.clone(), outer_options, quote_options.clone()]).await;
    assert_eq!(got, vec![plain, quote_options]);
}

#[tokio::test]
async fn other_addresses_in_the_tunnels_range_and_broadcast_never_reach_the_adapter() {
    let s = tunnel_splitter();
    assert_eq!(lock(&s).route(&udp(4110, SITE, 443), Instant::now()), TUNNEL);
    // Same source and ports as a real reply, but another destination address.
    let mut packets = Vec::new();
    for dst in [
        Ipv4Addr::new(198, 18, 0, 0),
        Ipv4Addr::new(198, 18, 0, 3),
        Ipv4Addr::new(198, 18, 0, 255),
        Ipv4Addr::new(198, 19, 255, 255),
        Ipv4Addr::new(255, 255, 255, 255),
        Ipv4Addr::new(224, 0, 0, 251),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 1),
        SITE,
    ] {
        packets.push(udp_from(SocketAddrV4::new(SITE, 443), SocketAddrV4::new(dst, 4110), &[1, 2]));
    }
    assert!(through_downstream(s, &packets).await.is_empty());
}

#[tokio::test]
async fn a_packet_that_looks_like_a_program_s_own_send_does_not_come_back_from_the_tunnel() {
    // Swapped direction and a Direct flow's tuple, and a ping to the adapter.
    let s = tunnel_splitter();
    let now = Instant::now();
    let out = udp(4120, SITE, 443);
    let direct = tcp(4121, Ipv4Addr::new(192, 168, 1, 10), 80, |b| b.syn());
    assert_eq!(lock(&s).route(&out, now), TUNNEL);
    assert_eq!(lock(&s).route(&direct, now), crate::splitter::Verdict::Stack);
    let mut echo_request = Vec::new();
    PacketBuilder::ipv4(SITE.octets(), APP_IP.octets(), 64).icmpv4_echo_request(1, 1).write(&mut echo_request, &[0; 8]).expect("build");
    let mut echo_reply = Vec::new();
    PacketBuilder::ipv4(SITE.octets(), APP_IP.octets(), 64).icmpv4_echo_reply(1, 1).write(&mut echo_reply, &[0; 8]).expect("build");
    let dropped = [
        // The program's own packet as sent (source = the adapter's address).
        out.clone(),
        direct.clone(),
        // The reply to a direct flow.
        reply_to(&direct, |b| b.syn().ack(1)),
        echo_request,
        echo_reply,
    ];
    assert!(through_downstream(s, &dropped).await.is_empty());
}

#[tokio::test]
async fn replies_pass_while_the_tunnel_flows_wait_and_stop_once_the_grace_is_over() {
    let up = Arc::new(AtomicBool::new(true));
    let s = Arc::new(Mutex::new(splitter(Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[]))), up.clone())));
    let now = Instant::now();
    let out = syn(4130, SITE, 443);
    assert_eq!(lock(&s).route(&out, now), TUNNEL);
    let reply = reply_to(&out, |b| b.syn().ack(1));
    assert_eq!(through_downstream(s.clone(), std::slice::from_ref(&reply)).await, vec![reply.clone()]);
    let mut watch = StateWatch::default();
    let mut timers = Housekeeping::new(now);
    watch.on_state(&up_on("Ethernet", 5));
    up.store(false, Ordering::Relaxed);
    assert_eq!(watch.on_state(&TunnelState::Unavailable { since: now }), Some(Change::Unavailable));
    timers.tick(&s, now);
    // A late reply that was on its way still reaches the program while the flow waits.
    assert_eq!(through_downstream(s.clone(), std::slice::from_ref(&reply)).await, vec![reply.clone()]);
    timers.tick(&s, now + TUNNEL_DOWN_GRACE);
    assert!(through_downstream(s.clone(), std::slice::from_ref(&reply)).await.is_empty(), "forgotten: no replies");
    // The tunnel is back and the program connects again: the same reply is valid again.
    up.store(true, Ordering::Relaxed);
    assert_eq!(lock(&s).route(&out, now), TUNNEL);
    assert_eq!(through_downstream(s, std::slice::from_ref(&reply)).await, vec![reply]);
}

#[tokio::test]
async fn a_flood_of_replies_and_junk_in_one_stream_keeps_the_order_of_the_replies() {
    let s = tunnel_splitter();
    let now = Instant::now();
    let out = udp(4140, SITE, 443);
    assert_eq!(lock(&s).route(&out, now), TUNNEL);
    let mut packets = Vec::new();
    let mut expected = Vec::new();
    for i in 0..300u16 {
        let good = udp_from(SocketAddrV4::new(SITE, 443), SocketAddrV4::new(APP_IP, 4140), &i.to_be_bytes());
        packets.push(udp_back(SocketAddrV4::new(SITE, 443), 5000 + i));
        packets.push(good.clone());
        expected.push(good);
    }
    assert_eq!(through_downstream(s, &packets).await, expected);
}

// ---- forgotten tunnel connections: adversarial checks (tester) ----

/// RST packets built by LinkFuse must be complete, valid packets (RFC 793 rules, valid IPv4 and
/// TCP checksums) or the program's TCP stack ignores them.
fn assert_valid_reset(reply: &[u8], want_seq: u32, want_ack: Option<u32>) {
    assert_eq!(reply.len(), 40, "IPv4 + TCP headers only: {reply:?}");
    assert_eq!(reply[0], 0x45, "IPv4, no options");
    assert_eq!(usize::from(u16::from_be_bytes([reply[2], reply[3]])), reply.len(), "total length");
    assert_eq!(ones_complement(&[&reply[..20]]), 0, "IPv4 header checksum");
    assert_eq!(reply[9], 6, "TCP");
    assert!(reply[8] > 0, "TTL");
    let seg = &reply[20..];
    let pseudo = [&reply[12..16], &reply[16..20], &[0, 6], &(seg.len() as u16).to_be_bytes()].concat();
    assert_eq!(ones_complement(&[&pseudo, seg]), 0, "TCP checksum");
    assert_eq!(seg[12] >> 4, 5, "no TCP options");
    let flags = seg[13];
    assert_eq!(flags, if want_ack.is_some() { 0x14 } else { 0x04 }, "RST (+ACK), no other flag");
    assert_eq!(u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]), want_seq, "SEQ");
    assert_eq!(u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]), want_ack.unwrap_or(0), "ACK");
    assert_eq!(u16::from_be_bytes([seg[14], seg[15]]), 0, "window");
    assert_eq!(&seg[18..20], &[0, 0], "urgent pointer");
}

/// A segment of the connection that `rig_with_tunnel_connection` opens (port 40100), with
/// `payload`.
fn seg_with(payload: &[u8], seq: u32, flags: impl FnOnce(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>) -> Vec<u8> {
    let mut v = Vec::new();
    flags(PacketBuilder::ipv4(APP_IP.octets(), SITE.octets(), 64).tcp(40_100, 443, seq, 64_240)).write(&mut v, payload).expect("build");
    v
}

#[tokio::test]
async fn every_reset_is_a_valid_packet_with_the_right_sequence_and_ack_numbers() {
    let t0 = Instant::now();
    let (mut rig, _, _) = rig_with_tunnel_connection(t0).await;
    lock(&rig.dispatch.splitter).forget_flows_of_stopped_client(t0);
    let big = [9u8; 1400];
    let mut with_trailing = seg_with(&[1, 2], 7_000, |b| b.psh());
    with_trailing.extend_from_slice(&[0xee; 6]);
    let with_tcp_options = {
        let mut v = Vec::new();
        PacketBuilder::ipv4(APP_IP.octets(), SITE.octets(), 64)
            .tcp(40_100, 443, 9_000, 64_240)
            .options_raw(&[1, 1, 1, 1, 1, 1, 1, 1])
            .expect("options")
            .write(&mut v, &[5; 5])
            .expect("build");
        v
    };
    let cases: Vec<(&str, Vec<u8>, u32, Option<u32>)> = vec![
        ("ACK set, big payload, ACK max", seg_with(&big, 1, |b| b.ack(u32::MAX)), u32::MAX, None),
        ("ACK set to 0", seg_with(&[1], 1, |b| b.ack(0)), 0, None),
        ("FIN+ACK", seg_with(&[], 1, |b| b.fin().ack(4_242)), 4_242, None),
        ("URG PSH ECE CWR with ACK: still a bare reset", seg_with(&[1], 5, |b| b.ack(77).urg(1).psh().ece().cwr()), 77, None),
        ("no ACK, nothing", seg_with(&[], 1_000, |b| b), 0, Some(1_000)),
        ("no ACK, 1400 bytes", seg_with(&big, 1_000, |b| b), 0, Some(2_400)),
        ("no ACK, FIN with 3 bytes, sequence wraps", seg_with(&[1, 2, 3], u32::MAX - 1, |b| b.fin()), 0, Some(2)),
        ("no ACK, TCP options do not count as data", with_tcp_options, 0, Some(9_005)),
        ("no ACK, trailing bytes outside the IP length do not count", with_trailing, 0, Some(7_002)),
        ("ACK set, IP options", with_ip_options(&seg_with(&[1, 2, 3], 5, |b| b.ack(31_337)), 4), 31_337, None),
        ("no ACK, IP options", with_ip_options(&seg_with(&[1, 2, 3], 5, |b| b), 8), 0, Some(8)),
    ];
    for (name, pkt, seq, ack) in &cases {
        assert!(rig.dispatch.ipv4(pkt, t0 + secs(1)).await, "{name}");
        let resets = rig.resets();
        assert_eq!(resets.len(), 1, "{name}: exactly one reset per segment");
        assert_valid_reset(&resets[0], *seq, *ack);
        // Addresses and ports swapped.
        assert_eq!(&resets[0][12..16], &SITE.octets(), "{name}");
        assert_eq!(&resets[0][16..20], &APP_IP.octets(), "{name}");
        assert_eq!(u16::from_be_bytes([resets[0][20], resets[0][21]]), 443, "{name}");
        assert_eq!(u16::from_be_bytes([resets[0][22], resets[0][23]]), 40_100, "{name}");
        assert!(rig.stack_got().is_empty(), "{name}: the segment is dropped, not given to the stack");
    }
    assert_eq!(rig.tunnel.sent().len(), 1, "only the SYN went to the tunnel");
}

#[tokio::test]
async fn the_program_gets_one_reset_per_segment_and_a_remote_party_gets_none() {
    let t0 = Instant::now();
    let (mut rig, open, data) = rig_with_tunnel_connection(t0).await;
    lock(&rig.dispatch.splitter).forget_flows_of_stopped_client(t0);
    // Ten segments, ten resets: never more per segment.
    for _ in 0..10 {
        assert!(rig.dispatch.ipv4(&data, t0 + secs(1)).await);
    }
    let resets = rig.resets();
    assert_eq!(resets.len(), 10);
    // Feeding LinkFuse's own reset back as if the adapter had captured it (it never does) gets
    // no answer: a reset is never answered with a reset, so two resets can't ping-pong.
    for r in &resets {
        assert!(rig.dispatch.ipv4(r, t0 + secs(1)).await);
    }
    assert!(rig.resets().is_empty(), "no reset for a reset");
    rig.stack_got();
    // Packets from the remote side (what a remote party controls) never make a reset: through
    // the tunnel's downstream path, and as written to the adapter.
    let remote = [
        reply_to(&open, |b| b.ack(1_003)),
        reply_to(&open, |b| b.syn().ack(1_001)),
        reply_to(&open, |b| b.fin().ack(1_003)),
        reply_to(&open, |b| b.psh().ack(1_003)),
    ];
    assert!(through_downstream(rig.dispatch.splitter.clone(), &remote).await.is_empty(), "replies on a forgotten connection are dropped");
    for p in &remote {
        rig.dispatch.note_written(p, t0 + secs(2));
    }
    assert!(rig.resets().is_empty(), "nothing the remote side sends makes a reset");
    assert_eq!(lock(&rig.dispatch.splitter).forgotten_tcp_len(), 1, "and it doesn't revive or clear the record");
    // The program's own reset makes none either, and ends the record.
    let rst = seg_with(&[], 1_001, |b| b.rst().ack(6));
    assert!(rig.dispatch.ipv4(&rst, t0 + secs(3)).await);
    assert_eq!(rig.stack_got(), vec![rst], "the program's reset goes to the stack");
    assert!(rig.resets().is_empty());
    assert_eq!(lock(&rig.dispatch.splitter).forgotten_tcp_len(), 0);
}

#[tokio::test]
async fn a_full_reset_queue_never_blocks_the_reader_and_the_next_segment_gets_one() {
    let t0 = Instant::now();
    let (mut rig, _, data) = rig_with_tunnel_connection(t0).await;
    lock(&rig.dispatch.splitter).forget_flows_of_stopped_client(t0);
    let (tx, mut rx) = mpsc::channel(1);
    rig.dispatch.replies = tx;
    for _ in 0..5 {
        let done = tokio::time::timeout(Duration::from_secs(5), rig.dispatch.ipv4(&data, t0 + secs(1))).await;
        assert_eq!(done, Ok(true), "the reader must not wait for the adapter writer");
    }
    assert!(rx.try_recv().is_ok(), "one reset queued");
    assert!(rx.try_recv().is_err(), "the rest were dropped (full queue)");
    assert!(rig.dispatch.ipv4(&data, t0 + secs(2)).await);
    assert!(rx.try_recv().is_ok(), "a later segment gets a reset again");
    assert!(rig.stack_got().is_empty());
    // A writer that is gone is not an error either.
    drop(rx);
    assert!(rig.dispatch.ipv4(&data, t0 + secs(3)).await);
}

#[tokio::test]
async fn ipv6_is_untouched_by_the_record() {
    let t0 = Instant::now();
    let (mut rig, _, _) = rig_with_tunnel_connection(t0).await;
    lock(&rig.dispatch.splitter).forget_flows_of_stopped_client(t0);
    let mut v6 = Vec::new();
    PacketBuilder::ipv6([0x20; 16], [0x30; 16], 64).tcp(40_100, 443, 1, 100).ack(6).write(&mut v6, &[1]).expect("build");
    assert_eq!(lock(&rig.dispatch.splitter).route(&v6, t0), crate::splitter::Verdict::Stack);
    assert!(rig.dispatch.ipv4(&v6, t0).await);
    assert!(rig.resets().is_empty(), "no IPv4 reset for IPv6");
    assert_eq!(rig.stack_got(), vec![v6]);
    assert_eq!(lock(&rig.dispatch.splitter).forgotten_tcp_len(), 1, "the record is not touched");
}

#[tokio::test]
async fn no_false_resets_for_live_tunnel_flows_direct_flows_and_flows_decided_again() {
    let t0 = Instant::now();
    let mut rig = Rig::full_lookups(rules(TunnelMode::All, &[], &[]));
    // A: a tunnel connection that will be forgotten. B: a tunnel connection that reconnects.
    // C: a direct connection (the server's address is direct).
    let a = syn(40_400, SITE, 443);
    let b = syn(40_401, SITE, 443);
    let c = syn(40_402, SERVER, 443);
    for p in [&a, &b, &c] {
        assert!(rig.dispatch.ipv4(p, t0).await);
    }
    assert_eq!(rig.tunnel.sent(), vec![a.clone(), b.clone()]);
    assert_eq!(rig.stack_got(), vec![c.clone()]);
    for p in [&a, &b, &c] {
        rig.dispatch.note_written(&reply_to(p, |x| x.syn().ack(1_001)), t0);
    }
    let data = |sport: u16, dst: Ipv4Addr| tcp(sport, dst, 443, |x| x.ack(6).psh());
    lock(&rig.dispatch.splitter).forget_flows_of_stopped_client(t0);
    // B reconnects with a bare SYN: a new flow, decided again (the tunnel is up).
    assert!(rig.dispatch.ipv4(&b, t0 + secs(1)).await);
    assert_eq!(rig.tunnel.sent().len(), 3);
    // A gets a reset; B (decided again) and C (direct) get none, in any order.
    for (sport, dst) in [(40_400, SITE), (40_401, SITE), (40_402, SERVER), (40_401, SITE), (40_400, SITE)] {
        assert!(rig.dispatch.ipv4(&data(sport, dst), t0 + secs(2)).await);
    }
    let resets = rig.resets();
    assert_eq!(resets.len(), 2, "only A's two segments");
    for r in &resets {
        assert_eq!(u16::from_be_bytes([r[22], r[23]]), 40_400, "a reset for A only");
    }
    assert_eq!(rig.stack_got(), vec![data(40_402, SERVER)], "C's segment goes to the stack");
    assert_eq!(rig.tunnel.sent().len(), 5, "B's two segments went to the tunnel");
    // A second outage cycle: B is forgotten now, and gets its reset; C still gets none.
    rig.tunnel_up(false);
    let mut timers = Housekeeping::new(t0 + secs(10));
    timers.tick(&rig.dispatch.splitter, t0 + secs(10));
    timers.tick(&rig.dispatch.splitter, t0 + secs(10) + TUNNEL_DOWN_GRACE);
    for (sport, dst) in [(40_401, SITE), (40_402, SERVER)] {
        assert!(rig.dispatch.ipv4(&data(sport, dst), t0 + secs(50)).await);
    }
    let resets = rig.resets();
    assert_eq!(resets.len(), 1);
    assert_eq!(u16::from_be_bytes([resets[0][22], resets[0][23]]), 40_401);
    assert_eq!(rig.stack_got(), vec![data(40_402, SERVER)]);
}

#[tokio::test]
async fn a_forgotten_connection_is_reset_until_30_min_after_it_was_forgotten_not_after_its_last_packet() {
    let t0 = Instant::now();
    let (mut rig, _, data) = rig_with_tunnel_connection(t0).await;
    // The connection idles for 100 s, then is forgotten.
    lock(&rig.dispatch.splitter).forget_flows_of_stopped_client(t0 + secs(100));
    // An idle SSH or IMAP IDLE keepalive about 29 minutes later still gets its reset.
    for at in [100, 100 + 29 * 60, 100 + 30 * 60 - 1] {
        assert!(rig.dispatch.ipv4(&data, t0 + secs(at)).await);
        assert_eq!(rig.resets().len(), 1, "at {at} s");
        assert!(rig.stack_got().is_empty(), "at {at} s");
    }
    assert!(rig.dispatch.ipv4(&data, t0 + secs(100 + 30 * 60)).await);
    assert!(rig.resets().is_empty(), "30 min after it was forgotten: no more resets");
    assert_eq!(rig.stack_got(), vec![data], "as before the fix: to the stack");
}

#[tokio::test]
async fn a_first_fragment_of_a_forgotten_connection_is_dropped_quietly_and_so_is_the_rest() {
    let t0 = Instant::now();
    let (mut rig, _, _) = rig_with_tunnel_connection(t0).await;
    let whole = seg_with(&[1, 2], 1_000, |b| b.ack(6));
    let first = as_fragment(&whole, 21, true, 0);
    let rest = as_fragment(&whole[..28], 21, false, 3);
    lock(&rig.dispatch.splitter).forget_flows_of_stopped_client(t0);
    assert!(rig.dispatch.ipv4(&first, t0).await);
    assert!(rig.dispatch.ipv4(&rest, t0).await);
    assert!(rig.stack_got().is_empty(), "neither fragment reaches the stack (it would drop the connection silently anyway)");
    let resets = rig.resets();
    assert!(resets.len() <= 1, "at most one reset, and only for a fragment that carries a TCP header");
    for r in resets {
        assert_valid_reset(&r, 6, None);
    }
    assert_eq!(rig.tunnel.sent().len(), 1);
}

#[tokio::test]
async fn mode_off_resets_each_tunnel_connection_once_per_segment_and_then_skips_the_splitter_again() {
    let t0 = Instant::now();
    let mut rig = SlotRig::new(TunnelMode::All).await;
    // Three answered tunnel connections.
    let ports = [40_500u16, 40_501, 40_502];
    for p in ports {
        let open = syn(p, SITE, 443);
        assert!(rig.dispatch.ipv4(&open, t0).await);
        rig.dispatch.note_written(&reply_to(&open, |b| b.syn().ack(1_001)), t0);
    }
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    rig.slot.set(None).await;
    let data = |p: u16| tcp(p, SITE, 443, |b| b.ack(6).psh());
    // A direct TCP connection that was never tunnelled: its segment goes through the splitter
    // while the record is not empty, goes to the stack (nothing is stored in mode Off), no reset.
    let direct = tcp(40_599, SITE, 443, |b| b.ack(9).psh());
    assert!(!rig.dispatch.skips_splitter(&direct));
    assert!(rig.dispatch.ipv4(&direct, t0 + secs(1)).await);
    assert_eq!(rig.stack_got(), vec![direct.clone()]);
    assert!(rig.resets().is_empty());
    // Each tunnel connection gets a reset for its next segment; reconnecting (a bare SYN) ends
    // the record entry. TCP skips the splitter again only when the last one is gone.
    for (i, p) in ports.iter().enumerate() {
        assert!(!rig.dispatch.skips_splitter(&data(*p)), "{i}: still remembered");
        assert!(rig.dispatch.ipv4(&data(*p), t0 + secs(2)).await);
        assert_eq!(rig.resets().len(), 1, "{i}");
        let open = syn(*p, SITE, 443);
        assert!(rig.dispatch.ipv4(&open, t0 + secs(3)).await);
        assert_eq!(rig.stack_got(), vec![open], "{i}: Off: direct");
    }
    assert!(rig.dispatch.skips_splitter(&data(ports[0])), "the record is empty: TCP skips the splitter again");
    assert!(rig.dispatch.ipv4(&data(ports[0]), t0 + secs(4)).await);
    assert_eq!(rig.stack_got(), vec![data(ports[0])]);
    assert!(rig.resets().is_empty());
    assert_eq!(rig.sent().len(), 3, "nothing but the three SYNs went through the tunnel");
}

#[test]
fn the_game_destinations_follow_the_splitter_and_never_keep_it_alive() {
    let cs2 = GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Auto };
    let games = GamesConfig { send_twice: false, apps: vec![cs2] };
    let cfg = TunnelConfig { mode: TunnelMode::All, ..TunnelConfig::default() };
    let r = TunnelRules::new(&cfg, &BondingConfig::default(), &games);
    let s = Arc::new(Mutex::new(splitter(Arc::new(LiveRules::new(r)), Arc::new(AtomicBool::new(true)))));
    let destinations = game_destinations_of(&s);
    let now = Instant::now();
    assert!(destinations(now).is_empty(), "no flows yet");
    let game = Ipv4Addr::new(155, 133, 248, 10);
    let pkt = udp_from(SocketAddrV4::new(APP_IP, 51_000), SocketAddrV4::new(game, 27015), &[1]);
    let Verdict::NeedApp(key) = lock(&s).route(&pkt, now) else { panic!("a listed game needs its program") };
    assert!(lock(&s).resolve_app(key, Some("cs2.exe"), now).is_some());
    let want = crate::splitter::GameDestination { game: Arc::from("cs2.exe"), addr: game, udp: true };
    assert_eq!(destinations(now), vec![want]);
    // Whole-system mode stopped: the splitter is gone, and the measuring finds nothing.
    drop(s);
    assert!(destinations(now).is_empty());
}
