use super::*;
use etherparse::{PacketBuilder, PacketBuilderStep, TcpHeader};
use linkfuse_core::config::{
    BondingConfig, BondingScope, GameEntry, GameRouteChoice, GamesConfig, TunnelConfig, TunnelMode,
};
use linkfuse_core::game_routes::GameRoutes;
use proptest::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};

const APP_IP: [u8; 4] = [198, 18, 0, 1];
const SITE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const BANK: Ipv4Addr = Ipv4Addr::new(103, 28, 0, 7);
const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const OWN_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 30);
const UDP_IDLE: Duration = Duration::from_secs(60);

/// Through the tunnel, as in 0.7.1 (no bonding, not a game).
const TUNNEL: Verdict = Verdict::Tunnel(Treatment { bonded: false, twice: false, game: false });

fn rules(mode: TunnelMode, apps: &[&str], domains: &[&str]) -> TunnelRules {
    let cfg = TunnelConfig {
        mode,
        apps: apps.iter().map(|a| a.to_string()).collect(),
        domains: domains.iter().map(|d| d.to_string()).collect(),
        ..TunnelConfig::default()
    };
    TunnelRules::new(&cfg, &BondingConfig::default(), &GamesConfig::default())
}

fn tcp_with(
    sport: u16,
    dst: Ipv4Addr,
    dport: u16,
    flags: impl FnOnce(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>,
) -> Vec<u8> {
    let mut v = Vec::new();
    flags(PacketBuilder::ipv4(APP_IP, dst.octets(), 64).tcp(sport, dport, 1_000, 64_240)).write(&mut v, &[1, 2, 3]).expect("build");
    v
}

fn syn(sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
    tcp_with(sport, dst, dport, |b| b.syn())
}

fn ack(sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
    tcp_with(sport, dst, dport, |b| b.ack(1))
}

fn udp(sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ipv4(APP_IP, dst.octets(), 64).udp(sport, dport).write(&mut v, &[7; 20]).expect("build");
    v
}

/// The same packet as sent back by the remote side (addresses and ports swapped).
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

/// Fake domain table: address → names.
type FakeNames = Arc<Mutex<Vec<(Ipv4Addr, Vec<Arc<str>>)>>>;

/// A splitter with switchable rules, tunnel state and domain names.
struct Rig {
    splitter: Splitter,
    rules: Arc<LiveRules>,
    up: Arc<AtomicBool>,
    names: FakeNames,
    asked: Arc<Mutex<Vec<Ipv4Addr>>>,
    /// The learned game routes the splitter reads.
    routes: SharedGameRoutes,
}

impl Rig {
    fn new(r: TunnelRules) -> Rig {
        let rules = Arc::new(LiveRules::new(r));
        let up = Arc::new(AtomicBool::new(true));
        let names: FakeNames = Arc::default();
        let asked: Arc<Mutex<Vec<Ipv4Addr>>> = Arc::default();
        let routes: SharedGameRoutes = Arc::new(RwLock::new(GameRoutes::default()));
        let (n, a, u) = (names.clone(), asked.clone(), up.clone());
        let splitter = Splitter::new(
            rules.clone(),
            Box::new(move |ip| {
                a.lock().expect("lock").push(ip);
                n.lock().expect("lock").iter().find(|(i, _)| *i == ip).map(|(_, v)| v.clone()).unwrap_or_default()
            }),
            Box::new(move || u.load(Ordering::Relaxed)),
            SplitterConfig { server: Some(SERVER), own_net: OWN_NET, udp_idle: UDP_IDLE },
        )
        .with_game_routes(Arc::clone(&routes));
        Rig { splitter, rules, up, names, asked, routes }
    }

    fn name(&self, ip: Ipv4Addr, names: &[&str]) {
        self.names.lock().expect("lock").push((ip, names.iter().map(|n| Arc::from(*n)).collect()));
    }

    fn route(&mut self, pkt: &[u8], now: Instant) -> Verdict {
        self.splitter.route(pkt, now)
    }
}

// ---- decide ----

#[test]
fn builtin_direct_list_always_wins() {
    let builtin = [
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "127.0.0.1",
        "169.254.1.1",
        "0.1.2.3",
        "224.0.0.251",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "198.18.0.1",
        "198.18.0.2",
        "198.19.255.255",
        "203.0.113.9", // the server
    ];
    for mode in [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let r = rules(mode, &["discord.exe"], &["example.com"]);
        for ip in builtin {
            let ip: Ipv4Addr = ip.parse().expect("ip");
            let names = [Arc::<str>::from("example.com")];
            assert_eq!(decide(&r, ip, Some("discord.exe"), &names, true, Some(SERVER), OWN_NET), Route::Direct, "{mode:?} {ip}");
        }
    }
    // Just outside the ranges.
    let all = rules(TunnelMode::All, &[], &[]);
    for ip in ["172.32.0.1", "100.128.0.1", "198.20.0.1", "11.0.0.1", "223.255.255.255", "203.0.113.10"] {
        let ip: Ipv4Addr = ip.parse().expect("ip");
        assert_eq!(decide(&all, ip, None, &[] as &[Arc<str>], true, Some(SERVER), OWN_NET), Route::Tunnel, "{ip}");
    }
    // An adapter subnet configured elsewhere is direct too.
    let other_net = (Ipv4Addr::new(10, 99, 0, 0), 30);
    let moved: Ipv4Addr = "198.51.100.44".parse().expect("ip");
    assert_eq!(decide(&all, moved, None, &[] as &[Arc<str>], true, None, (Ipv4Addr::new(198, 51, 100, 44), 30)), Route::Direct);
    assert_eq!(decide(&all, moved, None, &[] as &[Arc<str>], true, None, other_net), Route::Tunnel);
}

#[test]
fn decision_per_mode() {
    use TunnelMode::*;
    let none: &[Arc<str>] = &[];
    let unlisted: Vec<Arc<str>> = vec![Arc::from("example.com")];
    let listed: Vec<Arc<str>> = vec![Arc::from("www.klikbca.com")];
    let mixed: Vec<Arc<str>> = vec![Arc::from("example.com"), Arc::from("www.klikbca.com")];
    let sets: [&[Arc<str>]; 4] = [none, &unlisted, &listed, &mixed];
    // Per mode: an unlisted app, a listed app, an unknown app; per name set above. An unknown
    // app in All except (with an app list) goes direct, to be safe.
    let table = [
        (Off, [false; 4], [false; 4], [false; 4]),
        (All, [true; 4], [true; 4], [true; 4]),
        (OnlyListed, [false, false, true, true], [true; 4], [false, false, true, true]),
        (AllExcept, [true, true, false, false], [false; 4], [false; 4]),
    ];
    for (mode, other_app, listed_app, unknown_app) in table {
        let r = rules(mode, &["discord.exe"], &["*.klikbca.com"]);
        for (i, names) in sets.iter().enumerate() {
            for (app, want) in [(Some("chrome.exe"), other_app[i]), (Some("discord.exe"), listed_app[i]), (None, unknown_app[i])] {
                let got = decide(&r, SITE, app, names, true, Some(SERVER), OWN_NET);
                assert_eq!(got == Route::Tunnel, want, "{mode:?} app={app:?} names={names:?}");
            }
        }
    }
}

#[test]
fn fail_open_sends_new_flows_direct() {
    for mode in [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let r = rules(mode, &["discord.exe"], &["example.com"]);
        let names = [Arc::<str>::from("example.com")];
        assert_eq!(decide(&r, SITE, Some("discord.exe"), &names, false, Some(SERVER), OWN_NET), Route::Direct, "{mode:?}");
    }
    // Through the splitter: a new flow goes to the stack while the tunnel is down, and once it
    // is up again new flows use the tunnel; the direct flow stays direct.
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.route(&syn(40_000, SITE, 443), now), Verdict::Stack);
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&ack(40_000, SITE, 443), now), Verdict::Stack, "a flow keeps its route");
    assert_eq!(rig.route(&syn(40_001, SITE, 443), now), TUNNEL);
}

#[test]
fn refuse_doh_only_with_domain_rules_and_an_active_mode() {
    let doh = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443);
    let dot = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 853);
    let dns = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53);
    let other = SocketAddrV4::new(SITE, 443);
    for mode in [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let with = rules(mode, &[], &["klikbca.com"]);
        for proto in [TCP, UDP] {
            assert!(refuse_doh(&with, doh, proto) && refuse_doh(&with, dot, proto), "{mode:?} {proto}");
            assert!(!refuse_doh(&with, dns, proto) && !refuse_doh(&with, other, proto));
        }
        assert!(!refuse_doh(&with, doh, 1), "only TCP and UDP");
        assert!(!refuse_doh(&rules(mode, &["discord.exe"], &[]), doh, TCP), "apps alone: no refusal");
    }
    assert!(!refuse_doh(&rules(TunnelMode::Off, &[], &["klikbca.com"]), doh, TCP));
}

// ---- the splitter, packet by packet ----

#[test]
fn doh_is_refused_with_a_reset_or_dropped() {
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["klikbca.com"]));
    let now = Instant::now();
    let dns_google = Ipv4Addr::new(8, 8, 8, 8);
    assert_eq!(rig.route(&syn(40_000, dns_google, 443), now), Verdict::RefuseTcp);
    assert_eq!(rig.route(&ack(40_000, dns_google, 443), now), Verdict::RefuseTcp, "not stored: refused again");
    assert_eq!(rig.route(&udp(40_001, dns_google, 443), now), Verdict::Drop, "QUIC");
    assert_eq!(rig.route(&udp(40_002, dns_google, 853), now), Verdict::Drop);
    assert!(rig.splitter.flows().is_empty());
    // Plain DNS to it is fine, and without domain rules nothing is refused.
    assert_eq!(rig.route(&udp(40_003, dns_google, 53), now), TUNNEL);
    rig.rules.replace(rules(TunnelMode::AllExcept, &[], &[]));
    assert_eq!(rig.route(&syn(40_004, dns_google, 443), now), TUNNEL);
}

#[test]
fn dns_to_the_adapter_goes_to_the_resolver() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    assert_eq!(rig.route(&udp(50_000, ADAPTER_DNS, 53), now), Verdict::Dns);
    assert_eq!(rig.route(&udp(50_000, ADAPTER_DNS, 53), now), Verdict::Dns);
    // DNS over TCP to the adapter goes to the stack (12b serves it there).
    assert_eq!(rig.route(&syn(50_001, ADAPTER_DNS, 53), now), Verdict::Stack);
    // Other ports of that address are just the own subnet.
    assert_eq!(rig.route(&udp(50_002, ADAPTER_DNS, 54), now), Verdict::Stack);
    assert!(rig.splitter.flows().len() <= 2, "DNS questions are not flows");
    rig.up.store(false, Ordering::Relaxed);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&udp(50_003, ADAPTER_DNS, 53), now), Verdict::Dns);
}

#[test]
fn flows_keep_their_route_after_rules_change() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    rig.name(BANK, &["www.klikbca.com"]);
    assert_eq!(rig.route(&syn(41_000, BANK, 443), now), TUNNEL);
    assert_eq!(rig.route(&udp(41_001, SITE, 443), now), TUNNEL);
    rig.rules.replace(rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"]));
    assert_eq!(rig.route(&ack(41_000, BANK, 443), now), TUNNEL, "running flows keep their decision");
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&ack(41_000, BANK, 443), now), TUNNEL);
    assert_eq!(rig.route(&udp(41_001, SITE, 443), now), TUNNEL);
}

#[test]
fn new_flows_use_the_new_rules_immediately() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    rig.name(BANK, &["www.klikbca.com"]);
    assert_eq!(rig.route(&syn(42_000, BANK, 443), now), TUNNEL);
    rig.rules.replace(rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"]));
    assert_eq!(rig.route(&syn(42_001, BANK, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&syn(42_002, SITE, 443), now), TUNNEL);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&syn(42_003, SITE, 443), now), Verdict::Stack);
}

#[test]
fn a_listed_name_wins_for_a_shared_address() {
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"]));
    let now = Instant::now();
    // A page looked up a name of its own that points at the bank's address.
    rig.name(BANK, &["evil.example", "www.klikbca.com"]);
    assert_eq!(rig.route(&syn(43_000, BANK, 443), now), Verdict::Stack);
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &[], &["*.netflix.com"]));
    rig.name(SITE, &["other.example", "www.netflix.com"]);
    assert_eq!(rig.route(&syn(43_001, SITE, 443), now), TUNNEL);
}

#[test]
fn flow_table_is_bounded_and_expires() {
    let t0 = Instant::now();
    let mut table = FlowTable::new(UDP_IDLE);
    let key = |i: u32, proto: u8| FlowKey {
        proto,
        src: SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), (i % 60_000) as u16 + 1),
        dst: SocketAddrV4::new(Ipv4Addr::from(0x0b00_0000 + i), 443),
    };
    let none = TcpFlags::default();
    for i in 0..FLOW_TABLE_MAX as u32 + 100 {
        table.insert(key(i, TCP), Route::Tunnel, none, t0 + Duration::from_millis(u64::from(i)));
        assert!(table.len() <= FLOW_TABLE_MAX);
    }
    assert_eq!(table.len(), FLOW_TABLE_MAX);
    let late = t0 + Duration::from_secs(100);
    // The least recently seen went first.
    assert_eq!(table.outbound(key(0, TCP), none, late), None);
    assert_eq!(table.outbound(key(99, TCP), none, late), None);
    assert_eq!(table.outbound(key(100, TCP), none, late), Some(Route::Tunnel));
    // A packet makes a flow recently seen: it is not the next to go.
    table.insert(key(1_000_000, TCP), Route::Direct, none, late);
    assert_eq!(table.outbound(key(100, TCP), none, late), Some(Route::Tunnel), "seen just now");
    assert_eq!(table.outbound(key(101, TCP), none, late), None, "the oldest went");

    // Idle expiry: TCP 2 h after the last packet, UDP after udp_idle.
    let mut table = FlowTable::new(UDP_IDLE);
    table.insert(key(1, TCP), Route::Tunnel, none, t0);
    table.insert(key(2, UDP), Route::Tunnel, none, t0);
    let t = t0 + UDP_IDLE - Duration::from_secs(1);
    assert_eq!(table.outbound(key(2, UDP), none, t), Some(Route::Tunnel));
    assert_eq!(table.outbound(key(2, UDP), none, t + UDP_IDLE), None, "idle UDP flow expired");
    assert_eq!(table.outbound(key(1, TCP), none, t0 + TCP_IDLE - Duration::from_secs(1)), Some(Route::Tunnel));
    let t = t0 + TCP_IDLE - Duration::from_secs(1);
    assert_eq!(table.outbound(key(1, TCP), none, t + TCP_IDLE - Duration::from_secs(1)), Some(Route::Tunnel), "refreshed");
    assert_eq!(table.outbound(key(1, TCP), none, t + TCP_IDLE * 3), None);
    assert!(table.is_empty());

    // A sweep frees expired flows without a packet for them.
    table.insert(key(3, UDP), Route::Direct, none, t0);
    table.insert(key(4, TCP), Route::Direct, none, t0);
    table.sweep(t0 + UDP_IDLE);
    assert_eq!(table.len(), 1);
    // A full table drops expired flows before live ones.
    let mut small = FlowTable::with_max(4, UDP_IDLE);
    for i in 0..3 {
        small.insert(key(i, UDP), Route::Tunnel, none, t0);
    }
    small.insert(key(10, TCP), Route::Tunnel, none, t0);
    let later = t0 + UDP_IDLE + Duration::from_secs(1);
    small.insert(key(11, TCP), Route::Tunnel, none, later);
    assert_eq!(small.len(), 2);
    assert_eq!(small.outbound(key(10, TCP), none, later), Some(Route::Tunnel), "the live one stayed");
}

#[test]
fn closed_tcp_flows_expire_after_10_seconds() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let t0 = Instant::now();
    let open = syn(44_000, SITE, 443);
    assert_eq!(rig.route(&open, t0), TUNNEL);
    // FIN out only: still open (half close) for long.
    assert_eq!(rig.route(&tcp_with(44_000, SITE, 443, |b| b.fin().ack(1)), t0), TUNNEL);
    let t1 = t0 + TCP_CLOSED_IDLE * 2;
    assert_eq!(rig.route(&ack(44_000, SITE, 443), t1), TUNNEL, "half closed: kept");
    // FIN back too: closed; gone 10 s after the last packet.
    rig.splitter.note_reply(&reply_to(&open, |b| b.fin().ack(1)), t1);
    assert_eq!(rig.route(&ack(44_000, SITE, 443), t1), TUNNEL);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&ack(44_000, SITE, 443), t1 + TCP_CLOSED_IDLE - Duration::from_secs(1)), TUNNEL);
    assert_eq!(rig.route(&ack(44_000, SITE, 443), t1 + TCP_CLOSED_IDLE * 2), Verdict::Stack, "forgotten, decided again");

    // An RST from the remote side only: forgotten after TCP_RESET_IDLE.
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    let open = syn(44_001, SITE, 443);
    assert_eq!(rig.route(&open, t0), TUNNEL);
    rig.splitter.note_reply(&reply_to(&open, |b| b.rst()), t0);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&ack(44_001, SITE, 443), t0 + TCP_RESET_IDLE + Duration::from_secs(1)), Verdict::Stack);
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&syn(44_002, SITE, 443), t0), TUNNEL);
    assert_eq!(rig.route(&tcp_with(44_002, SITE, 443, |b| b.rst()), t0), TUNNEL);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&ack(44_002, SITE, 443), t0 + TCP_CLOSED_IDLE * 2), Verdict::Stack);
    // A reply for an unknown flow changes nothing.
    rig.splitter.note_reply(&reply_to(&syn(44_999, SITE, 443), |b| b.rst()), t0);
    rig.splitter.note_reply(&[0x45, 0, 0], t0);
}

#[test]
fn a_direct_tcp_flow_that_only_saw_syns_is_forgotten_30_s_after_the_last() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let t0 = Instant::now();
    let after = |d: Duration| t0 + Duration::from_secs(3) + d;
    let hour = Duration::from_secs(3600);
    // Direct (the tunnel is down), never answered (its dial timed out): SYNs only.
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.route(&syn(57_000, SITE, 443), t0), Verdict::Stack);
    // Windows' retry keeps it.
    assert_eq!(rig.route(&syn(57_000, SITE, 443), after(Duration::ZERO)), Verdict::Stack);
    // Answered by the stack: an open connection, kept like any other.
    let answered = syn(57_001, SITE, 443);
    assert_eq!(rig.route(&answered, t0), Verdict::Stack);
    rig.splitter.note_reply(&reply_to(&answered, |b| b.syn().ack(1)), t0);
    // More than a SYN from the program (a connection from before mode Off ended): kept too.
    assert_eq!(rig.route(&ack(57_002, SITE, 443), t0), Verdict::Stack);
    // A tunnel flow without an answer yet: kept (the tunnel's answer may come late).
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&syn(57_003, SITE, 443), t0), TUNNEL);
    assert_eq!(rig.splitter.flows().len(), 4);

    rig.splitter.sweep(after(TCP_UNANSWERED_IDLE - Duration::from_millis(1)));
    assert_eq!(rig.splitter.flows().len(), 4);
    rig.splitter.sweep(after(TCP_UNANSWERED_IDLE));
    assert_eq!(rig.splitter.flows().len(), 3, "the unanswered direct flow is gone");
    rig.splitter.sweep(t0 + hour);
    assert_eq!(rig.splitter.flows().len(), 3);
    assert_eq!(rig.route(&ack(57_001, SITE, 443), t0 + hour), Verdict::Stack);
    assert_eq!(rig.route(&ack(57_003, SITE, 443), t0 + hour), TUNNEL);
}

#[test]
fn a_new_syn_on_a_closed_flows_ports_is_decided_again() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let t0 = Instant::now();
    let open = syn(45_000, SITE, 443);
    assert_eq!(rig.route(&open, t0), TUNNEL);
    assert_eq!(rig.route(&tcp_with(45_000, SITE, 443, |b| b.rst()), t0), TUNNEL);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&syn(45_000, SITE, 443), t0 + Duration::from_secs(1)), Verdict::Stack);
    // But a SYN of an open flow (a retry) keeps its route.
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&syn(45_001, SITE, 443), t0), TUNNEL);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&syn(45_001, SITE, 443), t0), TUNNEL);
}

#[test]
fn forgetting_a_stopped_clients_flows_resets_their_connections_and_decides_udp_again() {
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"]));
    let now = Instant::now();
    rig.name(BANK, &["www.klikbca.com"]);
    assert_eq!(rig.route(&syn(46_000, SITE, 443), now), TUNNEL);
    assert_eq!(rig.route(&udp(46_001, SITE, 443), now), TUNNEL);
    assert_eq!(rig.route(&syn(46_002, BANK, 443), now), Verdict::Stack);
    // The tunnel client stops (mode Off, a new server).
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(now), 2);
    assert_eq!(rig.splitter.flows().len(), 0, "the direct TCP connection goes too (not counted)");
    assert_eq!(rig.splitter.forgotten_tcp_len(), 1, "only the TCP connection is remembered");
    assert_eq!(rig.route(&ack(46_000, SITE, 443), now), Verdict::RefuseTcp, "a reset: the app reconnects");
    assert_eq!(rig.route(&udp(46_001, SITE, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&ack(46_002, BANK, 443), now), Verdict::Stack, "stored again, direct: it doesn't move");
    // Back up: the old connection still gets a reset, new ones use the tunnel.
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&ack(46_000, SITE, 443), now), Verdict::RefuseTcp);
    assert_eq!(rig.route(&syn(46_003, SITE, 443), now), TUNNEL);
    assert_eq!(rig.splitter.flows().len(), 3, "the reset connection is not stored");
}

#[test]
fn a_tcp_packet_without_a_flow_never_starts_a_tunnel_flow_mid_stream() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let t0 = Instant::now();
    // A direct flow (made while the tunnel was down) idles past the TCP limit.
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.route(&syn(56_000, SITE, 443), t0), Verdict::Stack);
    rig.up.store(true, Ordering::Relaxed);
    let late = t0 + TCP_IDLE + Duration::from_secs(1);
    assert_eq!(rig.route(&ack(56_000, SITE, 443), late), Verdict::Stack, "expired direct flow stays direct");
    assert_eq!(rig.route(&ack(56_000, SITE, 443), late), Verdict::Stack, "recorded as direct");
    assert_eq!(rig.splitter.flows().len(), 1);
    // A SYN+ACK, a FIN or a data packet without a flow: direct as well.
    for (i, pkt) in [
        tcp_with(56_001, SITE, 443, |b| b.syn().ack(1)),
        tcp_with(56_002, SITE, 443, |b| b.fin().ack(1)),
        tcp_with(56_003, SITE, 443, |b| b.ack(1).psh()),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(rig.route(pkt, late), Verdict::Stack, "case {i}");
    }
    // After forget_flows_of_stopped_client, even with the tunnel back up at once: a reset, never the tunnel.
    assert_eq!(rig.route(&syn(56_010, SITE, 443), late), TUNNEL);
    rig.splitter.forget_flows_of_stopped_client(late);
    assert_eq!(rig.route(&ack(56_010, SITE, 443), late), Verdict::RefuseTcp);
    assert_eq!(rig.route(&ack(56_010, SITE, 443), late), Verdict::RefuseTcp);
    // No app lookup for them either.
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]));
    assert_eq!(rig.route(&ack(56_020, SITE, 443), t0), Verdict::Stack);
    assert_eq!(rig.splitter.pending_len(), 0);
    // A bare SYN and a UDP first packet still decide freshly.
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&syn(56_030, SITE, 443), t0), TUNNEL);
    assert_eq!(rig.route(&udp(56_031, SITE, 443), t0), TUNNEL);
}

// ---- finding the app ----

#[test]
fn the_app_is_asked_only_when_it_can_change_the_route() {
    let now = Instant::now();
    // No app list, mode All or Off, a listed name, the built-in list, the tunnel down: no lookup.
    let cases: [(TunnelRules, Ipv4Addr, bool); 5] = [
        (rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"]), SITE, true),
        (rules(TunnelMode::All, &["discord.exe"], &[]), SITE, true),
        (rules(TunnelMode::AllExcept, &["discord.exe"], &["*.klikbca.com"]), BANK, true),
        (rules(TunnelMode::OnlyListed, &["discord.exe"], &["*.klikbca.com"]), Ipv4Addr::new(192, 168, 1, 5), true),
        (rules(TunnelMode::OnlyListed, &["discord.exe"], &[]), SITE, false),
    ];
    for (i, (r, dst, up)) in cases.into_iter().enumerate() {
        let mut rig = Rig::new(r);
        rig.name(BANK, &["www.klikbca.com"]);
        rig.up.store(up, Ordering::Relaxed);
        let v = rig.route(&syn(47_000, dst, 443), now);
        assert!(matches!(v, Verdict::Stack | TUNNEL), "case {i}: {v:?}");
        assert_eq!(rig.splitter.pending_len(), 0, "case {i}");
    }
    // Otherwise the first packet waits for the app.
    for mode in [TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let mut rig = Rig::new(rules(mode, &["discord.exe"], &["*.klikbca.com"]));
        let pkt = syn(47_001, SITE, 443);
        assert_eq!(rig.route(&pkt, now), Verdict::NeedApp(key_of(&pkt)), "{mode:?}");
        assert_eq!(key_of(&pkt).owner_proto(), Some(Proto::Tcp));
        assert_eq!(rig.splitter.pending_len(), 1);
    }
}

#[test]
fn the_apps_answer_releases_the_held_packets_with_its_route() {
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["discord.exe"], &[]));
    let now = Instant::now();
    let first = syn(48_000, SITE, 443);
    let key = key_of(&first);
    assert_eq!(rig.route(&first, now), Verdict::NeedApp(key));
    let second = syn(48_000, SITE, 443);
    assert_eq!(rig.route(&second, now), Verdict::Held);
    let released = rig.splitter.resolve_app(key, Some("Discord.exe"), now).expect("pending");
    assert_eq!(released.key, key);
    assert_eq!(released.route, Route::Tunnel);
    assert_eq!(released.packets, vec![first.clone(), second]);
    assert_eq!(rig.splitter.pending_len(), 0);
    assert_eq!(rig.route(&ack(48_000, SITE, 443), now), TUNNEL, "later packets follow");
    assert!(rig.splitter.resolve_app(key, None, now).is_none(), "answered once");

    // Another app: direct.
    let pkt = udp(48_001, SITE, 3478);
    let key = key_of(&pkt);
    assert_eq!(key.owner_proto(), Some(Proto::Udp));
    assert_eq!(rig.route(&pkt, now), Verdict::NeedApp(key));
    let released = rig.splitter.resolve_app(key, Some("chrome.exe"), now).expect("pending");
    assert_eq!(released.route, Route::Direct);
    assert_eq!(rig.route(&pkt, now), Verdict::Stack);

    // All except: a listed app goes direct, and an unknown one too (to be safe).
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["game.exe"], &[]));
    let a = syn(48_002, SITE, 443);
    let b = syn(48_003, SITE, 443);
    assert_eq!(rig.route(&a, now), Verdict::NeedApp(key_of(&a)));
    assert_eq!(rig.route(&b, now), Verdict::NeedApp(key_of(&b)));
    assert_eq!(rig.splitter.resolve_app(key_of(&a), Some("game.exe"), now).expect("a").route, Route::Direct);
    assert_eq!(rig.splitter.resolve_app(key_of(&b), None, now).expect("b").route, Route::Direct, "unknown: direct");
    // Unknown keys are ignored.
    assert!(rig.splitter.resolve_app(key_of(&syn(1, SITE, 1)), Some("x.exe"), now).is_none());
}

#[test]
fn the_tunnel_state_and_rules_at_the_answer_decide() {
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["discord.exe"], &[]));
    let now = Instant::now();
    let pkt = syn(49_000, SITE, 443);
    assert_eq!(rig.route(&pkt, now), Verdict::NeedApp(key_of(&pkt)));
    rig.up.store(false, Ordering::Relaxed);
    let released = rig.splitter.resolve_app(key_of(&pkt), Some("discord.exe"), now).expect("pending");
    assert_eq!(released.route, Route::Direct, "fail-open");
}

#[test]
fn pending_flows_hold_a_few_packets_and_drop_the_rest() {
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["game.exe"], &[]));
    let now = Instant::now();
    let pkt = udp(50_000, SITE, 27_015);
    let key = key_of(&pkt);
    assert_eq!(rig.route(&pkt, now), Verdict::NeedApp(key));
    for _ in 1..PENDING_PACKETS_MAX {
        assert_eq!(rig.route(&pkt, now), Verdict::Held);
    }
    for _ in 0..5 {
        assert_eq!(rig.route(&pkt, now), Verdict::Drop, "over {PENDING_PACKETS_MAX} packets");
    }
    let released = rig.splitter.resolve_app(key, Some("game.exe"), now).expect("pending");
    assert_eq!(released.packets.len(), PENDING_PACKETS_MAX);
    assert_eq!(released.route, Route::Direct);
}

#[test]
fn pending_flows_are_bounded_in_number_and_bytes() {
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["game.exe"], &[]));
    let now = Instant::now();
    for i in 0..PENDING_FLOWS_MAX as u16 {
        let pkt = syn(1 + i, SITE, 443);
        assert_eq!(rig.route(&pkt, now), Verdict::NeedApp(key_of(&pkt)));
    }
    assert_eq!(rig.splitter.pending_len(), PENDING_FLOWS_MAX);
    // One more: decided at once, without the app (direct in All except).
    let pkt = syn(60_000, SITE, 443);
    assert_eq!(rig.route(&pkt, now), Verdict::Stack);
    assert_eq!(rig.splitter.pending_len(), PENDING_FLOWS_MAX);
    assert!(rig.splitter.pending_bytes() <= PENDING_BYTES_MAX);

    // Big packets: the byte bound holds.
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["game.exe"], &[]));
    let mut big = Vec::new();
    PacketBuilder::ipv4(APP_IP, SITE.octets(), 64).udp(1, 9).write(&mut big, &vec![0u8; 60_000]).expect("build");
    let mut held = 0usize;
    for i in 0..200u16 {
        let mut pkt = big.clone();
        pkt[20..22].copy_from_slice(&(1000 + i).to_be_bytes());
        match rig.route(&pkt, now) {
            Verdict::NeedApp(_) => held += pkt.len(),
            Verdict::Stack => {}
            v => panic!("{v:?}"),
        }
        assert!(rig.splitter.pending_bytes() <= PENDING_BYTES_MAX);
    }
    assert_eq!(rig.splitter.pending_bytes(), held);
}

#[test]
fn flows_without_an_answer_are_decided_without_the_app_after_the_wait() {
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["game.exe"], &["*.klikbca.com"]));
    let t0 = Instant::now();
    let a = syn(51_000, SITE, 443);
    let b = syn(51_001, SITE, 443);
    assert_eq!(rig.route(&a, t0), Verdict::NeedApp(key_of(&a)));
    assert_eq!(rig.route(&b, t0 + PENDING_WAIT / 2), Verdict::NeedApp(key_of(&b)));
    assert!(rig.splitter.expire_pending(t0 + PENDING_WAIT / 2).is_empty());
    let released = rig.splitter.expire_pending(t0 + PENDING_WAIT);
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].key, key_of(&a));
    assert_eq!(released[0].route, Route::Direct, "unknown app in All except: direct");
    assert_eq!(released[0].packets, vec![a]);
    assert_eq!(rig.splitter.pending_len(), 1);
    // A late answer for it is ignored.
    assert!(rig.splitter.resolve_app(key_of(&released[0].packets[0]), Some("game.exe"), t0 + PENDING_WAIT).is_none());
}

#[test]
fn forgetting_a_stopped_clients_flows_leaves_pending_flows_alone() {
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["discord.exe"], &[]));
    let now = Instant::now();
    let pkt = syn(52_000, SITE, 443);
    assert_eq!(rig.route(&pkt, now), Verdict::NeedApp(key_of(&pkt)));
    rig.up.store(false, Ordering::Relaxed);
    rig.splitter.forget_flows_of_stopped_client(now);
    assert_eq!(rig.splitter.resolve_app(key_of(&pkt), Some("discord.exe"), now).expect("pending").route, Route::Direct);
}

#[test]
fn domain_names_are_looked_up_once_per_new_flow() {
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"]));
    let now = Instant::now();
    for _ in 0..5 {
        rig.route(&syn(53_000, SITE, 443), now);
    }
    assert_eq!(rig.asked.lock().expect("lock").as_slice(), [SITE]);
    // Not at all for the built-in list or while the tunnel is down.
    rig.route(&syn(53_001, Ipv4Addr::new(10, 0, 0, 1), 443), now);
    rig.up.store(false, Ordering::Relaxed);
    rig.route(&syn(53_002, SITE, 443), now);
    assert_eq!(rig.asked.lock().expect("lock").len(), 1);
}

#[test]
fn works_with_the_real_domain_table() {
    let table = Arc::new(crate::dns::DomainTable::new());
    let rules = Arc::new(LiveRules::new(rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"])));
    let t = table.clone();
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().expect("runtime");
    let _guard = rt.enter();
    let mut splitter = Splitter::new(
        rules,
        Box::new(move |ip| t.lookup(ip)),
        Box::new(|| true),
        SplitterConfig { server: None, own_net: OWN_NET, udp_idle: UDP_IDLE },
    );
    table.record(BANK, "www.klikbca.com", Duration::from_secs(60));
    table.record(BANK, "evil.example", Duration::from_secs(60));
    let now = Instant::now();
    assert_eq!(splitter.route(&syn(54_000, BANK, 443), now), Verdict::Stack);
    assert_eq!(splitter.route(&syn(54_001, SITE, 443), now), TUNNEL);
}

// ---- parsing ----

#[test]
fn from_ipv4_reads_tcp_and_udp_flows() {
    let (key, flags) = FlowKey::from_ipv4(&syn(1234, SITE, 443)).expect("tcp");
    assert_eq!(key, FlowKey { proto: TCP, src: SocketAddrV4::new(APP_IP.into(), 1234), dst: SocketAddrV4::new(SITE, 443) });
    assert!(flags.syn && !flags.ack && !flags.fin && !flags.rst);
    let (_, flags) = FlowKey::from_ipv4(&tcp_with(1, SITE, 2, |b| b.fin().ack(5))).expect("tcp");
    assert!(flags.fin && flags.ack && !flags.syn);
    let (_, flags) = FlowKey::from_ipv4(&tcp_with(1, SITE, 2, |b| b.rst())).expect("tcp");
    assert!(flags.rst);
    let (key, flags) = FlowKey::from_ipv4(&udp(5353, SITE, 53)).expect("udp");
    assert_eq!(key.proto, UDP);
    assert_eq!(key.dst, SocketAddrV4::new(SITE, 53));
    assert_eq!(flags, TcpFlags::default());
    assert_eq!(key.reversed().src, key.dst);
    assert_eq!(key.reversed().reversed(), key);
    assert_eq!(FlowKey { proto: 1, ..key }.owner_proto(), None);

    // Not a TCP or UDP flow.
    let mut icmp = Vec::new();
    PacketBuilder::ipv4(APP_IP, SITE.octets(), 64).icmpv4_echo_request(1, 1).write(&mut icmp, &[0; 8]).expect("build");
    assert!(FlowKey::from_ipv4(&icmp).is_none());
    let mut v6 = Vec::new();
    PacketBuilder::ipv6([0xfd; 16], [0x20; 16], 64).udp(1, 2).write(&mut v6, &[]).expect("build");
    assert!(FlowKey::from_ipv4(&v6).is_none());
    // Cut short, or a length that doesn't fit.
    let pkt = syn(1, SITE, 2);
    for n in 0..pkt.len() {
        assert!(FlowKey::from_ipv4(&pkt[..n]).is_none(), "{n} bytes");
    }
    let mut long_len = pkt.clone();
    long_len[2..4].copy_from_slice(&(pkt.len() as u16 + 1).to_be_bytes());
    assert!(FlowKey::from_ipv4(&long_len).is_none());
    let mut bad_ihl = pkt.clone();
    bad_ihl[0] = 0x44;
    assert!(FlowKey::from_ipv4(&bad_ihl).is_none());
    // Trailing bytes past the IP length are ignored.
    let mut padded = pkt.clone();
    padded.extend_from_slice(&[0; 6]);
    assert_eq!(FlowKey::from_ipv4(&padded), FlowKey::from_ipv4(&pkt));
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

#[test]
fn fragments_follow_their_flow() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    let whole = udp(55_000, SITE, 4500);
    let first = as_fragment(&whole, 77, true, 0);
    // A later fragment has no ports: it is not a flow by itself.
    let rest = as_fragment(&whole[..28], 77, false, 185);
    assert!(FlowKey::from_ipv4(&rest).is_none());
    assert_eq!(rig.route(&first, now), TUNNEL);
    assert_eq!(rig.route(&rest, now), TUNNEL, "follows the first fragment");
    // A fragment with another id, or of an unknown datagram, goes to the stack.
    assert_eq!(rig.route(&as_fragment(&whole[..28], 78, false, 185), now), Verdict::Stack);
    // Direct flows' fragments go to the stack too.
    let mut rig = Rig::new(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&first, now), Verdict::Stack);
    assert_eq!(rig.route(&rest, now), Verdict::Stack);
    // Fragments of a flow that waits for its app wait with it.
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]));
    assert_eq!(rig.route(&first, now), Verdict::NeedApp(key_of(&whole)));
    assert_eq!(rig.route(&rest, now), Verdict::Held);
    let released = rig.splitter.resolve_app(key_of(&whole), Some("game.exe"), now).expect("pending");
    assert_eq!(released.packets, vec![first.clone(), rest.clone()]);
    assert_eq!(released.route, Route::Tunnel);
    // Fragment memory expires and is bounded.
    assert_eq!(rig.route(&rest, now + FRAGMENT_TTL * 2), Verdict::Stack);
    for id in 0..FRAGMENTS_MAX as u32 + 50 {
        rig.route(&as_fragment(&whole, id as u16 ^ 0x5555, true, 0), now);
        assert!(rig.splitter.fragments_len() <= FRAGMENTS_MAX);
    }
}

#[test]
fn other_packets() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    let mut icmp = Vec::new();
    PacketBuilder::ipv4(APP_IP, SITE.octets(), 64).icmpv4_echo_request(1, 1).write(&mut icmp, &[0; 8]).expect("build");
    assert_eq!(rig.route(&icmp, now), Verdict::Stack, "ICMP: as before");
    let mut v6 = Vec::new();
    PacketBuilder::ipv6([0xfd; 16], [0x20; 16], 64).udp(1, 2).write(&mut v6, &[]).expect("build");
    assert_eq!(rig.route(&v6, now), Verdict::Stack, "IPv6 is system.rs's business");
    assert_eq!(rig.route(&[], now), Verdict::Drop);
    assert_eq!(rig.route(&[0x45, 0, 0, 10], now), Verdict::Drop);
    // A TCP or UDP header cut short.
    let pkt = syn(1, SITE, 2);
    let mut cut = pkt[..30].to_vec();
    cut[2..4].copy_from_slice(&30u16.to_be_bytes());
    assert_eq!(rig.route(&cut, now), Verdict::Drop);
}

fn run_everything(rig: &mut Rig, pkt: &[u8], now: Instant) {
    let v = rig.route(pkt, now);
    if let Verdict::NeedApp(key) = v {
        rig.splitter.resolve_app(key, Some("x.exe"), now);
    }
    rig.splitter.note_reply(pkt, now);
    rig.splitter.expire_pending(now + PENDING_WAIT);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, rng_seed: proptest::test_runner::RngSeed::Fixed(12), ..ProptestConfig::default() })]

    #[test]
    fn malformed_packets_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..120)) {
        let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["game.exe"], &["*.klikbca.com"]));
        let now = Instant::now();
        run_everything(&mut rig, &bytes, now);
        let _ = FlowKey::from_ipv4(&bytes);
    }

    #[test]
    fn mangled_real_packets_never_panic(which in 0usize..3, at in 0usize..48, val in any::<u8>(), cut in 0usize..60) {
        let base = [syn(1, SITE, 443), udp(2, SITE, 53), as_fragment(&udp(3, SITE, 9), 5, false, 3)];
        let mut pkt = base[which].clone();
        if let Some(b) = pkt.get_mut(at) {
            *b = val;
        }
        pkt.truncate(pkt.len().saturating_sub(cut));
        let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]));
        run_everything(&mut rig, &pkt, Instant::now());
    }
}

// ---- tester additions (task 12a) ----

fn ip(s: &str) -> Ipv4Addr {
    s.parse().expect("ip")
}

#[test]
fn builtin_ranges_at_their_edges() {
    // (address, goes direct)
    let cases = [
        ("9.255.255.255", false),
        ("10.0.0.0", true),
        ("10.255.255.255", true),
        ("11.0.0.0", false),
        ("172.15.255.255", false),
        ("172.16.0.0", true),
        ("172.31.255.255", true),
        ("172.32.0.0", false),
        ("192.167.255.255", false),
        ("192.168.0.0", true),
        ("192.168.255.255", true),
        ("192.169.0.0", false),
        ("100.63.255.255", false),
        ("100.64.0.0", true),
        ("100.127.255.255", true),
        ("100.128.0.0", false),
        ("126.255.255.255", false),
        ("127.0.0.0", true),
        ("127.255.255.255", true),
        ("128.0.0.0", false),
        ("169.253.255.255", false),
        ("169.254.0.0", true),
        ("169.254.255.255", true),
        ("169.255.0.0", false),
        ("198.17.255.255", false),
        ("198.18.0.0", true),
        ("198.19.255.255", true),
        ("198.20.0.0", false),
        ("0.0.0.0", true),
        ("0.255.255.255", true),
        ("1.0.0.0", false),
        ("223.255.255.255", false),
        ("224.0.0.0", true),
        ("239.255.255.255", true),
        ("240.0.0.0", true),
        ("255.255.255.254", true),
        ("255.255.255.255", true),
    ];
    for mode in [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let r = rules(mode, &["discord.exe"], &["x.example"]);
        for (addr, direct) in cases {
            let (app, names): (_, Vec<Arc<str>>) = match mode {
                TunnelMode::AllExcept => (Some("chrome.exe"), vec![Arc::from("other.example")]),
                _ => (Some("discord.exe"), vec![Arc::from("x.example")]),
            };
            let got = decide(&r, ip(addr), app, &names, true, Some(SERVER), OWN_NET);
            assert_eq!(got == Route::Direct, direct, "{mode:?} {addr}");
            assert_eq!(decide(&r, ip(addr), app, &names, false, Some(SERVER), OWN_NET), Route::Direct);
        }
    }
}

#[test]
fn the_servers_address_is_direct_in_every_mode_even_with_a_listed_name() {
    for mode in [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let r = rules(mode, &["discord.exe"], &["server.example"]);
        let names = [Arc::<str>::from("server.example")];
        for app in [None, Some("discord.exe")] {
            assert_eq!(decide(&r, SERVER, app, &names, true, Some(SERVER), OWN_NET), Route::Direct, "{mode:?}");
        }
    }
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    assert_eq!(rig.route(&syn(41_000, SERVER, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&udp(41_001, SERVER, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&udp(41_002, Ipv4Addr::new(203, 0, 113, 8), 443), now), TUNNEL);
}

#[test]
fn a_listed_name_wins_in_both_list_modes_for_several_names() {
    let now = Instant::now();
    for order in [
        ["a.example", "www.klikbca.com", "b.example"],
        ["www.klikbca.com", "a.example", "b.example"],
        ["a.example", "b.example", "www.klikbca.com"],
    ] {
        let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"]));
        rig.name(BANK, &order);
        assert_eq!(rig.route(&syn(42_000, BANK, 443), now), Verdict::Stack, "{order:?}");
        let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &[], &["*.klikbca.com"]));
        rig.name(BANK, &order);
        assert_eq!(rig.route(&syn(42_001, BANK, 443), now), TUNNEL, "{order:?}");
    }
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"]));
    rig.name(SITE, &["a.example", "b.example"]);
    assert_eq!(rig.route(&syn(42_002, SITE, 443), now), TUNNEL);
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &[], &["*.klikbca.com"]));
    rig.name(SITE, &["a.example", "b.example"]);
    assert_eq!(rig.route(&syn(42_003, SITE, 443), now), Verdict::Stack);
}

#[test]
fn app_listed_and_name_listed_conflicts() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["game.exe"], &["*.klikbca.com"]));
    rig.name(BANK, &["www.klikbca.com"]);
    let p = syn(43_000, SITE, 443);
    assert_eq!(rig.route(&p, now), Verdict::NeedApp(key_of(&p)));
    assert_eq!(rig.splitter.resolve_app(key_of(&p), Some("game.exe"), now).expect("pending").route, Route::Direct);
    assert_eq!(rig.route(&syn(43_001, BANK, 443), now), Verdict::Stack);
    let p = syn(43_002, SITE, 443);
    assert!(matches!(rig.route(&p, now), Verdict::NeedApp(_)));
    assert_eq!(rig.splitter.resolve_app(key_of(&p), Some("chrome.exe"), now).expect("pending").route, Route::Tunnel);
    let p = syn(43_003, SITE, 443);
    assert!(matches!(rig.route(&p, now), Verdict::NeedApp(_)));
    assert_eq!(rig.splitter.resolve_app(key_of(&p), None, now).expect("pending").route, Route::Direct);

    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &["*.klikbca.com"]));
    rig.name(BANK, &["www.klikbca.com"]);
    assert_eq!(rig.route(&syn(43_100, BANK, 443), now), TUNNEL, "listed name, no app lookup");
    let p = syn(43_101, SITE, 443);
    assert!(matches!(rig.route(&p, now), Verdict::NeedApp(_)));
    assert_eq!(rig.splitter.resolve_app(key_of(&p), Some("game.exe"), now).expect("pending").route, Route::Tunnel);
    let p = syn(43_102, SITE, 443);
    assert!(matches!(rig.route(&p, now), Verdict::NeedApp(_)));
    assert_eq!(rig.splitter.resolve_app(key_of(&p), Some("chrome.exe"), now).expect("pending").route, Route::Direct);
}

#[test]
fn the_app_is_asked_only_in_list_modes_with_apps_and_a_tunnel() {
    let now = Instant::now();
    for mode in [TunnelMode::All, TunnelMode::Off] {
        let mut rig = Rig::new(rules(mode, &["game.exe"], &[]));
        assert!(!matches!(rig.route(&syn(44_000, SITE, 443), now), Verdict::NeedApp(_)), "{mode:?}");
    }
    for mode in [TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let mut rig = Rig::new(rules(mode, &[], &["x.example"]));
        assert!(!matches!(rig.route(&syn(44_001, SITE, 443), now), Verdict::NeedApp(_)), "{mode:?}");
    }
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]));
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.route(&syn(44_002, SITE, 443), now), Verdict::Stack);
    rig.up.store(true, Ordering::Relaxed);
    let u = udp(44_003, SITE, 9999);
    assert_eq!(rig.route(&u, now), Verdict::NeedApp(key_of(&u)));
    assert_eq!(rig.route(&udp(44_004, ip("192.168.1.1"), 9999), now), Verdict::Stack);
}

#[test]
fn dns_verdicts_by_port_protocol_and_address() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &["x.example"]));
    let now = Instant::now();
    assert_eq!(rig.route(&udp(45_000, ADAPTER_DNS, 53), now), Verdict::Dns);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.route(&udp(45_000, ADAPTER_DNS, 53), now), Verdict::Dns);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&udp(45_001, ADAPTER_DNS, 53), now), Verdict::Dns);
    assert_eq!(rig.route(&syn(45_002, ADAPTER_DNS, 53), now), Verdict::Stack);
    assert_eq!(rig.route(&ack(45_002, ADAPTER_DNS, 53), now), Verdict::Stack);
    assert_eq!(rig.route(&udp(45_003, ADAPTER_DNS, 5353), now), Verdict::Stack);
    assert_eq!(rig.route(&udp(45_004, Ipv4Addr::new(198, 18, 0, 3), 53), now), Verdict::Stack);
    rig.up.store(true, Ordering::Relaxed);
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&udp(45_005, ip("8.8.4.4"), 53), now), TUNNEL);
}

#[test]
fn refused_doh_flows_are_not_stored_and_midstream_packets_are_refused_too() {
    let now = Instant::now();
    let doh = Ipv4Addr::new(8, 8, 8, 8);
    let mut rig = Rig::new(rules(TunnelMode::All, &["x.exe"], &[]));
    assert_eq!(rig.route(&syn(46_000, doh, 443), now), TUNNEL);
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["klikbca.com"]));
    assert_eq!(rig.route(&syn(46_001, doh, 443), now), Verdict::RefuseTcp);
    assert_eq!(rig.route(&ack(46_001, doh, 443), now), Verdict::RefuseTcp);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.route(&syn(46_002, doh, 443), now), Verdict::RefuseTcp);
    assert_eq!(rig.route(&udp(46_003, doh, 443), now), Verdict::Drop);
    assert_eq!(rig.splitter.flows().len(), 0);
    rig.rules.replace(rules(TunnelMode::Off, &[], &["klikbca.com"]));
    assert_eq!(rig.route(&syn(46_004, doh, 443), now), Verdict::Stack);
    rig.rules.replace(rules(TunnelMode::All, &[], &["klikbca.com"]));
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&udp(46_005, doh, 53), now), TUNNEL);
}

#[test]
fn the_first_packet_decision_is_sticky_through_udp_and_tcp() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let (t, u) = (syn(47_000, SITE, 443), udp(47_001, SITE, 443));
    assert_eq!(rig.route(&t, now), TUNNEL);
    assert_eq!(rig.route(&u, now), TUNNEL);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    rig.up.store(false, Ordering::Relaxed);
    rig.name(SITE, &["x.example"]);
    for later in [now + Duration::from_secs(5), now + Duration::from_secs(50)] {
        assert_eq!(rig.route(&ack(47_000, SITE, 443), later), TUNNEL);
        assert_eq!(rig.route(&u, later), TUNNEL);
        assert_eq!(rig.route(&t, later), TUNNEL, "a SYN retry on an open flow keeps its route");
    }
    let d = udp(47_002, SITE, 443);
    assert_eq!(rig.route(&d, now), Verdict::Stack);
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&d, now), Verdict::Stack);
    assert_eq!(rig.route(&udp(47_002, BANK, 443), now), TUNNEL);
}

#[test]
fn forgetting_a_stopped_clients_flows_decides_udp_again_and_keeps_direct_udp_flows() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let tun = udp(48_000, SITE, 443);
    assert_eq!(rig.route(&tun, now), TUNNEL);
    rig.up.store(false, Ordering::Relaxed);
    let direct = udp(48_001, SITE, 443);
    assert_eq!(rig.route(&direct, now), Verdict::Stack);
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(now), 1);
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(now), 0);
    assert_eq!(rig.route(&tun, now), Verdict::Stack, "decided again: tunnel is down");
    assert_eq!(rig.route(&direct, now), Verdict::Stack);
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&tun, now), Verdict::Stack);
    assert_eq!(rig.splitter.flows().len(), 2);
}

#[test]
fn a_direct_tcp_connection_from_before_mode_off_does_not_hold_its_ports_direct() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["bank.example"]));
    rig.name(BANK, &["bank.example"]);
    let tun = syn(50_200, SITE, 443);
    assert_eq!(rig.route(&syn(50_100, BANK, 443), now), Verdict::Stack, "listed: direct");
    assert_eq!(rig.route(&syn(50_101, BANK, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&tun, now), TUNNEL);
    assert_eq!(rig.route(&udp(50_102, BANK, 443), now), Verdict::Stack);
    // Mode Off: the client stops, and the slot's on_stop forgets the flows. Only the tunnel's
    // are counted; the direct TCP ones go too, the direct UDP one stays.
    rig.rules.replace(rules(TunnelMode::Off, &[], &["bank.example"]));
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(now), 1);
    assert_eq!(rig.splitter.flows().len(), 1, "the UDP flow");
    assert_eq!(rig.splitter.forgotten_tcp_len(), 1, "only the tunnel's connection is remembered for a reset");
    // While Off, TCP goes past the splitter: 50_100's end is never seen. Back to All: a new
    // connection on its ports is decided again (the tunnel), not held direct by a stale entry.
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&syn(50_100, BANK, 443), now), TUNNEL);
    // A connection that still runs (50_101) is stored again by its next packet, direct: it
    // doesn't move.
    assert_eq!(rig.route(&ack(50_101, BANK, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&ack(50_101, BANK, 443), now), Verdict::Stack);
    assert_eq!(rig.splitter.flows().len(), 3);
}

// ---- tester additions (release polish: B9) ----

#[test]
fn stopping_the_client_forgets_many_direct_tcp_flows_and_keeps_the_table_consistent() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["bank.example"]));
    rig.name(BANK, &["bank.example"]);
    // 50 direct TCP flows, 5 tunnel TCP flows (one with a reply), 3 UDP.
    for p in 0..50u16 {
        assert_eq!(rig.route(&syn(51_000 + p, BANK, 443), now), Verdict::Stack);
    }
    let answered = syn(52_000, SITE, 443);
    assert_eq!(rig.route(&answered, now), TUNNEL);
    rig.splitter.note_reply(&reply_to(&answered, |b| b.syn().ack(1)), now);
    for p in 1..5u16 {
        assert_eq!(rig.route(&syn(52_000 + p, SITE, 443), now), TUNNEL);
    }
    for p in 0..3u16 {
        assert_eq!(rig.route(&udp(53_000 + p, BANK, 443), now), Verdict::Stack);
    }
    assert_eq!(rig.splitter.flows().len(), 58);
    // The count is the tunnel's flows only; the direct TCP ones go quietly, UDP stays.
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(now), 5);
    assert_eq!(rig.splitter.flows().len(), 3);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 5, "the tunnel's open connections, not the 50 direct ones");
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(now), 0, "nothing more to forget");
    // The answered connection gets a reset; a direct one that still runs stays direct.
    assert_eq!(rig.route(&ack(52_000, SITE, 443), now), Verdict::RefuseTcp);
    assert_eq!(rig.route(&ack(51_007, BANK, 443), now), Verdict::Stack);
    assert_eq!(rig.splitter.flows().len(), 4);
    // The table still works: sweeping and adding after the forget (its order list is intact).
    rig.splitter.sweep(now + Duration::from_secs(60 * 60 * 24));
    assert_eq!(rig.splitter.flows().len(), 0, "all idle flows expire");
    assert_eq!(rig.route(&syn(54_000, SITE, 443), now + Duration::from_secs(60 * 60 * 24)), TUNNEL);
    assert_eq!(rig.splitter.flows().len(), 1);
}

#[test]
fn a_stale_direct_tuple_is_not_left_when_the_mode_goes_off_and_on_in_each_mode() {
    // The tuple of a direct TCP connection whose end the splitter never saw (mode Off): every
    // mode that tunnels decides the next SYN on it afresh.
    for on in [TunnelMode::All, TunnelMode::AllExcept] {
        let now = Instant::now();
        let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &[], &[]));
        assert_eq!(rig.route(&syn(55_000, SITE, 443), now), Verdict::Stack, "unlisted: direct");
        rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
        assert_eq!(rig.splitter.forget_flows_of_stopped_client(now), 0);
        assert!(rig.splitter.flows().is_empty(), "{on:?}: the direct entry is gone");
        rig.rules.replace(rules(on, &[], &[]));
        assert_eq!(rig.route(&syn(55_000, SITE, 443), now), TUNNEL, "{on:?}");
    }
}

#[test]
fn the_grace_timers_still_keep_direct_tcp_flows() {
    // `watch_tunnel` (the tunnel down for the grace) is not the client stopping: direct TCP
    // flows stay, as before.
    let t0 = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &[], &["bank.example"]));
    rig.name(BANK, &["bank.example"]);
    assert_eq!(rig.route(&syn(56_000, BANK, 443), t0), Verdict::Stack);
    assert_eq!(rig.route(&syn(56_001, SITE, 443), t0), TUNNEL);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.splitter.watch_tunnel(t0), None);
    assert_eq!(rig.splitter.watch_tunnel(t0 + TUNNEL_DOWN_GRACE), Some(1));
    assert_eq!(rig.splitter.flows().len(), 1, "the direct TCP flow stays");
}

#[test]
fn rules_changes_while_a_flow_waits_use_the_rules_at_the_answer() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]));
    let p = udp(49_000, SITE, 9000);
    assert!(matches!(rig.route(&p, now), Verdict::NeedApp(_)));
    rig.rules.replace(rules(TunnelMode::Off, &["game.exe"], &[]));
    assert_eq!(rig.splitter.resolve_app(key_of(&p), Some("game.exe"), now).expect("pending").route, Route::Direct);
    assert_eq!(rig.route(&p, now), Verdict::Stack);
    assert!(rig.splitter.resolve_app(key_of(&p), Some("game.exe"), now).is_none());
}

#[test]
fn pending_order_is_kept_and_the_bound_is_exactly_eight_packets() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["game.exe"], &[]));
    let first = syn(50_000, SITE, 443);
    let key = key_of(&first);
    assert_eq!(rig.route(&first, now), Verdict::NeedApp(key));
    let mut sent = vec![first.clone()];
    for i in 1..PENDING_PACKETS_MAX {
        let p = tcp_with(50_000, SITE, 443, |b| b.ack(i as u32));
        assert_eq!(rig.route(&p, now), Verdict::Held, "packet {i}");
        sent.push(p);
    }
    assert_eq!(rig.route(&ack(50_000, SITE, 443), now), Verdict::Drop, "the ninth");
    assert_eq!(rig.route(&ack(50_000, SITE, 443), now), Verdict::Drop);
    let held: usize = sent.iter().map(Vec::len).sum();
    assert_eq!(rig.splitter.pending_bytes(), held);
    let released = rig.splitter.resolve_app(key, Some("chrome.exe"), now).expect("pending");
    assert_eq!(released.packets, sent, "in order");
    assert_eq!(released.route, Route::Tunnel);
    assert_eq!(rig.splitter.pending_bytes(), 0);
    assert_eq!(rig.splitter.pending_len(), 0);
}

#[test]
fn pending_wait_is_exactly_one_second_and_accounting_returns_to_zero() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]));
    for port in 51_000..51_010 {
        let p = syn(port, SITE, 443);
        assert!(matches!(rig.route(&p, now), Verdict::NeedApp(_)));
        rig.route(&ack(port, SITE, 443), now);
    }
    assert!(rig.splitter.expire_pending(now + PENDING_WAIT - Duration::from_millis(1)).is_empty());
    assert_eq!(rig.splitter.pending_len(), 10);
    let late = rig.splitter.expire_pending(now + PENDING_WAIT);
    assert_eq!(late.len(), 10);
    for r in &late {
        assert_eq!(r.route, Route::Direct, "OnlyListed, no app, no names");
        assert_eq!(r.packets.len(), 2);
    }
    assert_eq!(rig.splitter.pending_len(), 0);
    assert_eq!(rig.splitter.pending_bytes(), 0);
    assert_eq!(rig.route(&ack(51_000, SITE, 443), now + PENDING_WAIT), Verdict::Stack);
}

#[test]
fn an_overflow_flow_is_decided_by_domain_rules_at_once_not_dropped() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::AllExcept, &["game.exe"], &["*.klikbca.com"]));
    for port in 0..PENDING_FLOWS_MAX as u16 {
        assert!(matches!(rig.route(&syn(10_000 + port, SITE, 443), now), Verdict::NeedApp(_)));
    }
    assert_eq!(rig.splitter.pending_len(), PENDING_FLOWS_MAX);
    assert_eq!(rig.route(&syn(30_000, SITE, 443), now), Verdict::Stack, "unknown app in All except: direct");
    rig.name(BANK, &["www.klikbca.com"]);
    assert_eq!(rig.route(&syn(30_001, BANK, 443), now), Verdict::Stack);
    assert_eq!(rig.splitter.pending_len(), PENDING_FLOWS_MAX);
    let first = syn(10_000, SITE, 443);
    rig.splitter.resolve_app(key_of(&first), None, now).expect("pending");
    assert!(matches!(rig.route(&syn(30_002, SITE, 443), now), Verdict::NeedApp(_)));
}

#[test]
fn the_byte_bound_holds_for_big_packets() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]));
    let big = |port: u16| {
        let mut v = Vec::new();
        PacketBuilder::ipv4(APP_IP, SITE.octets(), 64).udp(port, 9000).write(&mut v, &vec![0u8; 1400]).expect("build");
        v
    };
    // 1,024 flows x 8 packets of ~1.4 KB would be about 11 MB: the 4 MiB bound must cut in.
    let mut dropped = 0;
    for port in 0..PENDING_FLOWS_MAX as u16 {
        for _ in 0..PENDING_PACKETS_MAX {
            match rig.route(&big(20_000 + port), now) {
                Verdict::NeedApp(_) | Verdict::Held => {}
                Verdict::Drop => dropped += 1,
                Verdict::Stack => {}
                v => panic!("unexpected {v:?}"),
            }
            assert!(rig.splitter.pending_bytes() <= PENDING_BYTES_MAX);
        }
    }
    assert!(dropped > 0, "the byte bound never cut in");
    assert!(rig.splitter.pending_bytes() > PENDING_BYTES_MAX - 2000);
    // Everything held comes back and the count returns to zero.
    let released = rig.splitter.expire_pending(now + PENDING_WAIT);
    assert!(released.iter().map(|r| r.packets.len()).sum::<usize>() > 0);
    assert_eq!(rig.splitter.pending_bytes(), 0);
    assert_eq!(rig.splitter.pending_len(), 0);
}

#[test]
fn flow_table_evicts_the_least_recently_seen_and_touching_saves_a_flow() {
    let now = Instant::now();
    // The order is refreshed at most once a second per flow, so the touch comes 2 s later.
    let later = now + Duration::from_secs(2);
    let mut t = FlowTable::with_max(3, UDP_IDLE);
    let k = |n: u16| key_of(&udp(n, SITE, 9));
    let f = TcpFlags::default();
    t.insert(k(1), Route::Tunnel, f, now);
    t.insert(k(2), Route::Tunnel, f, now);
    t.insert(k(3), Route::Tunnel, f, now);
    assert_eq!(t.outbound(k(1), f, later), Some(Route::Tunnel));
    t.insert(k(4), Route::Direct, f, later);
    assert_eq!(t.len(), 3);
    assert_eq!(t.outbound(k(2), f, now), None, "2 was the least recently seen");
    assert_eq!(t.outbound(k(1), f, now), Some(Route::Tunnel));
    assert_eq!(t.outbound(k(3), f, now), Some(Route::Tunnel));
    assert_eq!(t.outbound(k(4), f, now), Some(Route::Direct));
    let mut t = FlowTable::with_max(2, UDP_IDLE);
    t.insert(k(1), Route::Tunnel, f, now);
    t.insert(k(2), Route::Tunnel, f, now);
    t.note_reply(k(1).reversed(), f, later);
    t.insert(k(3), Route::Tunnel, f, later);
    assert_eq!(t.outbound(k(2), f, now), None);
    assert_eq!(t.outbound(k(1), f, now), Some(Route::Tunnel));
    let mut t = FlowTable::with_max(2, UDP_IDLE);
    t.insert(k(1), Route::Tunnel, f, now);
    t.insert(k(2), Route::Tunnel, f, now);
    t.insert(k(2), Route::Direct, f, now);
    assert_eq!(t.len(), 2);
    assert_eq!(t.outbound(k(1), f, now), Some(Route::Tunnel));
    assert_eq!(t.outbound(k(2), f, now), Some(Route::Direct));
}

#[test]
fn full_flow_table_prefers_expired_flows_and_stays_bounded() {
    let now = Instant::now();
    let mut t = FlowTable::with_max(100, UDP_IDLE);
    let f = TcpFlags::default();
    for n in 0..100 {
        t.insert(key_of(&udp(n, SITE, 9)), Route::Tunnel, f, now);
    }
    let later = now + UDP_IDLE;
    let live = key_of(&udp(1000, SITE, 9));
    t.insert(live, Route::Direct, f, later);
    assert_eq!(t.len(), 1, "expired flows were swept");
    for n in 0..10_000u16 {
        t.insert(key_of(&udp(2000 + n, SITE, 9)), Route::Tunnel, f, later);
        assert!(t.len() <= 100);
    }
}

#[test]
fn tcp_and_udp_expiry_edges() {
    let now = Instant::now();
    let f = TcpFlags::default();
    let s = TcpFlags { syn: true, ..f };
    let tcp = key_of(&syn(1, SITE, 443));
    let u = key_of(&udp(2, SITE, 443));
    let one = Duration::from_secs(1);
    let mut t = FlowTable::new(UDP_IDLE);
    t.insert(u, Route::Tunnel, f, now);
    assert_eq!(t.outbound(u, f, now + UDP_IDLE - one), Some(Route::Tunnel));
    let mut t = FlowTable::new(UDP_IDLE);
    t.insert(u, Route::Tunnel, f, now);
    assert_eq!(t.outbound(u, f, now + UDP_IDLE), None);
    let mut t = FlowTable::new(UDP_IDLE);
    t.insert(tcp, Route::Tunnel, s, now);
    assert_eq!(t.outbound(tcp, f, now + TCP_IDLE - one), Some(Route::Tunnel));
    let mut t = FlowTable::new(UDP_IDLE);
    t.insert(tcp, Route::Tunnel, s, now);
    assert_eq!(t.outbound(tcp, f, now + TCP_IDLE), None);
}

#[test]
fn tcp_closing_rules() {
    let now = Instant::now();
    let f = TcpFlags::default();
    let fin = TcpFlags { fin: true, ack: true, ..f };
    let rst = TcpFlags { rst: true, ..f };
    let s = TcpFlags { syn: true, ..f };
    let k = key_of(&syn(7, SITE, 443));
    let ten = TCP_CLOSED_IDLE;
    let new = || {
        let mut t = FlowTable::new(UDP_IDLE);
        t.insert(k, Route::Tunnel, s, now);
        t
    };

    let mut t = new();
    assert_eq!(t.outbound(k, fin, now), Some(Route::Tunnel));
    assert_eq!(t.outbound(k, f, now + ten * 6), Some(Route::Tunnel), "FIN one way only");

    let mut t = new();
    t.outbound(k, fin, now);
    t.note_reply(k.reversed(), fin, now);
    assert_eq!(t.outbound(k, f, now + ten - Duration::from_millis(1)), Some(Route::Tunnel));
    let mut t = new();
    t.outbound(k, fin, now);
    t.note_reply(k.reversed(), fin, now);
    assert_eq!(t.outbound(k, f, now + ten), None, "FIN both ways: 10 s");

    let mut t = new();
    t.note_reply(k.reversed(), fin, now);
    t.outbound(k, fin, now);
    assert_eq!(t.outbound(k, f, now + ten), None, "remote FIN first");

    let mut t = new();
    t.outbound(k, rst, now);
    assert_eq!(t.outbound(k, f, now + ten), None, "RST from the program");
    let mut t = new();
    t.note_reply(k.reversed(), rst, now);
    assert_eq!(t.outbound(k, f, now + TCP_RESET_IDLE), None, "RST from the remote: 2 min");

    // SYN on a closed flow is decided again, on an open one it is not.
    let mut t = new();
    t.outbound(k, rst, now);
    assert_eq!(t.outbound(k, s, now + Duration::from_secs(1)), None);
    let mut t = new();
    assert_eq!(t.outbound(k, s, now), Some(Route::Tunnel));
    // SYN+ACK on a closed flow is not a new connection.
    let mut t = new();
    t.outbound(k, rst, now);
    assert_eq!(t.outbound(k, TcpFlags { syn: true, ack: true, ..f }, now + Duration::from_secs(1)), Some(Route::Tunnel));
    // A UDP flow ignores FIN/RST flags.
    let u = key_of(&udp(8, SITE, 443));
    let mut t = FlowTable::new(UDP_IDLE);
    t.insert(u, Route::Tunnel, f, now);
    t.outbound(u, rst, now);
    assert_eq!(t.outbound(u, f, now + ten * 2), Some(Route::Tunnel));
}

#[test]
fn a_reused_port_after_rst_goes_through_the_decision_again() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let s = syn(52_500, SITE, 443);
    assert_eq!(rig.route(&s, now), TUNNEL);
    rig.splitter.note_reply(&reply_to(&s, |b| b.rst()), now);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&s, now + Duration::from_secs(1)), Verdict::Stack);
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&s, now), TUNNEL);
    rig.splitter.note_reply(&reply_to(&s, |b| b.rst()), now);
    assert_eq!(rig.route(&ack(52_500, SITE, 443), now + Duration::from_secs(2)), TUNNEL);
    let n = rig.splitter.flows().len();
    assert_eq!(rig.route(&tcp_with(60_000, SITE, 443, |b| b.rst()), now), Verdict::Stack);
    assert_eq!(rig.splitter.flows().len(), n);
}

#[test]
fn non_syn_tcp_without_a_flow_never_reaches_the_tunnel_in_any_mode() {
    let now = Instant::now();
    for mode in [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let mut rig = Rig::new(rules(mode, &["game.exe"], &["*.klikbca.com"]));
        rig.name(SITE, &["www.klikbca.com"]);
        rig.name(BANK, &["other.example"]);
        for dst in [SITE, BANK] {
            let pkts = [
                tcp_with(1, dst, 443, |b| b.ack(1)),
                tcp_with(2, dst, 443, |b| b.fin().ack(1)),
                tcp_with(3, dst, 443, |b| b.syn().ack(1)),
                tcp_with(4, dst, 443, |b| b.psh().ack(1)),
                tcp_with(5, dst, 443, |b| b),
            ];
            for (i, p) in pkts.iter().enumerate() {
                assert_eq!(rig.route(p, now), Verdict::Stack, "{mode:?} {dst} #{i}");
            }
        }
        assert!(rig.asked.lock().expect("lock").is_empty());
        assert_eq!(rig.splitter.pending_len(), 0);
    }
}

#[test]
fn a_syn_with_extra_flags_still_decides() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&tcp_with(70, SITE, 443, |b| b.syn().psh()), now), TUNNEL);
}

// ---- parser ----

/// An IPv4 packet with a given IHL (in words), zeroed options, protocol and payload.
fn raw_v4(ihl: u8, proto: u8, total: Option<u16>, payload: &[u8]) -> Vec<u8> {
    let hlen = usize::from(ihl).max(5) * 4;
    let mut p = vec![0u8; hlen];
    p[0] = 0x40 | ihl;
    let len = total.unwrap_or((hlen + payload.len()) as u16);
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&APP_IP);
    p[16..20].copy_from_slice(&SITE.octets());
    p.extend_from_slice(payload);
    p
}

fn tcp_header(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let mut h = vec![0u8; 20];
    h[0..2].copy_from_slice(&sport.to_be_bytes());
    h[2..4].copy_from_slice(&dport.to_be_bytes());
    h[12] = 5 << 4;
    h[13] = flags;
    h
}

#[test]
fn ip_options_are_skipped_and_bad_header_lengths_are_refused() {
    for ihl in 6..=15u8 {
        let p = raw_v4(ihl, TCP, None, &tcp_header(1111, 443, 0x02));
        let (key, flags) = FlowKey::from_ipv4(&p).unwrap_or_else(|| panic!("ihl {ihl}"));
        assert_eq!((key.src.port(), key.dst.port(), flags.syn), (1111, 443, true), "ihl {ihl}");
    }
    for ihl in 0..5u8 {
        let mut p = raw_v4(5, TCP, None, &tcp_header(1, 2, 2));
        p[0] = 0x40 | ihl;
        assert!(FlowKey::from_ipv4(&p).is_none(), "ihl {ihl}");
    }
    let mut p = raw_v4(5, TCP, None, &tcp_header(1, 2, 2));
    p[0] = 0x4f;
    assert!(FlowKey::from_ipv4(&p).is_none());
    assert!(FlowKey::from_ipv4(&raw_v4(5, UDP, Some(20), &[])).is_none(), "no UDP header");
    for total in [0u16, 19, 20, 27, 39] {
        let p = raw_v4(5, TCP, Some(total), &tcp_header(1, 2, 2));
        assert!(FlowKey::from_ipv4(&p).is_none(), "total {total}");
    }
    assert!(FlowKey::from_ipv4(&raw_v4(5, TCP, Some(41), &tcp_header(1, 2, 2))).is_none());
    assert!(FlowKey::from_ipv4(&raw_v4(5, TCP, Some(u16::MAX), &tcp_header(1, 2, 2))).is_none());
    assert!(FlowKey::from_ipv4(&raw_v4(5, UDP, None, &[0, 1, 0, 2, 0, 8, 0])).is_none());
    assert!(FlowKey::from_ipv4(&raw_v4(5, UDP, None, &[0, 1, 0, 2, 0, 8, 0, 0])).is_some());
    assert!(FlowKey::from_ipv4(&raw_v4(5, TCP, None, &tcp_header(1, 2, 2)[..19])).is_none());
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    for total in [0u16, 19, 27, 41, u16::MAX] {
        let p = raw_v4(5, TCP, Some(total), &tcp_header(1, 2, 2));
        assert_eq!(rig.route(&p, now), Verdict::Drop, "total {total}");
    }
    assert_eq!(rig.route(&[], now), Verdict::Drop);
    assert_eq!(rig.route(&[0x45], now), Verdict::Drop);
    assert_eq!(rig.route(&[0x60; 40], now), Verdict::Stack, "IPv6 is the caller's");
    assert_eq!(rig.route(&[0x10; 40], now), Verdict::Drop, "version 1");
    assert_eq!(rig.splitter.flows().len(), 0);
}

#[test]
fn a_packet_with_options_is_the_same_flow_as_one_without() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let with = raw_v4(8, TCP, None, &tcp_header(5000, 443, 0x02));
    let without = raw_v4(5, TCP, None, &tcp_header(5000, 443, 0x10));
    assert_eq!(rig.route(&with, now), TUNNEL);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&without, now), TUNNEL);
}

#[test]
fn fragment_edges() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let whole = udp(56_000, SITE, 4500);
    let first = as_fragment(&whole, 9, true, 0);
    let rest = as_fragment(&whole[..28], 9, false, 100);
    assert_eq!(rig.route(&rest, now), Verdict::Stack, "no first fragment seen");
    assert_eq!(rig.route(&first, now), TUNNEL);
    assert_eq!(rig.route(&rest, now + FRAGMENT_TTL - Duration::from_millis(1)), TUNNEL);
    assert_eq!(rig.route(&rest, now + FRAGMENT_TTL), Verdict::Stack, "forgotten after the TTL");
    assert_eq!(rig.route(&first, now), TUNNEL);
    let mut other = rest.clone();
    other[12] ^= 1;
    assert_eq!(rig.route(&other, now), Verdict::Stack, "other source");
    let mut other = rest.clone();
    other[9] = TCP;
    assert_eq!(rig.route(&other, now), Verdict::Stack, "other protocol");
    for i in 0..(FRAGMENTS_MAX as u16 * 3) {
        rig.route(&as_fragment(&udp(1000 + (i % 500), SITE, 4500), i, true, 0), now);
        assert!(rig.splitter.fragments_len() <= FRAGMENTS_MAX);
    }
    rig.splitter.sweep(now + FRAGMENT_TTL);
    assert_eq!(rig.splitter.fragments_len(), 0);
    // After the tunnel flows are forgotten and the tunnel is down, the tail goes to the stack.
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&first, now), TUNNEL);
    rig.splitter.forget_flows_of_stopped_client(now);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.route(&rest, now), Verdict::Stack);
}

#[test]
fn a_fragmented_dns_question_is_not_sent_to_the_tunnel() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let whole = udp(57_000, ADAPTER_DNS, 53);
    let first = as_fragment(&whole, 3, true, 0);
    let rest = as_fragment(&whole[..28], 3, false, 100);
    assert_eq!(rig.route(&first, now), Verdict::Dns);
    assert_ne!(rig.route(&rest, now), TUNNEL);
}

#[test]
fn a_fragmented_refused_doh_datagram_does_not_leak_its_tail_to_the_tunnel() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &["klikbca.com"]));
    let whole = udp(57_100, Ipv4Addr::new(8, 8, 8, 8), 443);
    let first = as_fragment(&whole, 4, true, 0);
    let rest = as_fragment(&whole[..28], 4, false, 100);
    assert_eq!(rig.route(&first, now), Verdict::Drop);
    assert_ne!(rig.route(&rest, now), TUNNEL);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4000, rng_seed: proptest::test_runner::RngSeed::Fixed(34), ..ProptestConfig::default() })]

    #[test]
    fn random_header_fields_never_panic_or_misroute(
        ihl in 0u8..16,
        proto in prop_oneof![Just(TCP), Just(UDP), Just(1u8), any::<u8>()],
        total in any::<u16>(),
        frag in any::<u16>(),
        extra in proptest::collection::vec(any::<u8>(), 0..80),
        mode in 0usize..3,
    ) {
        let mut p = raw_v4(ihl, proto, Some(total), &extra);
        p[0] = 0x40 | ihl;
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        let mode = [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept][mode];
        let mut rig = Rig::new(rules(mode, &["game.exe"], &["x.example"]));
        let now = Instant::now();
        let v = rig.route(&p, now);
        let wellformed = ihl >= 5 && usize::from(total) >= usize::from(ihl) * 4 && usize::from(total) <= p.len();
        if !wellformed {
            prop_assert_eq!(v, Verdict::Drop);
        }
        run_everything(&mut rig, &p, now);
        if FlowKey::from_ipv4(&p).is_none() {
            prop_assert_eq!(rig.splitter.flows().len() + rig.splitter.pending_len(), 0);
        }
    }
}

// ---- fix round 1 ----

#[test]
fn every_range_the_server_blocks_is_direct_on_the_client() {
    for (net, prefix) in linkfuse_wire::NEVER_TUNNELLED {
        let first = u32::from(net);
        let last = first | u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
        for addr in [first, last, first + (last - first) / 2] {
            let addr = Ipv4Addr::from(addr);
            assert!(builtin_direct(addr, None, (Ipv4Addr::new(10, 99, 0, 0), 30)), "{addr} of {net}/{prefix}");
        }
    }
    // The IETF protocol range: the server blocks it, so flows there would be lost in the tunnel.
    let all = rules(TunnelMode::All, &[], &[]);
    let names: &[Arc<str>] = &[];
    assert_eq!(decide(&all, ip("192.0.0.9"), None, names, true, None, OWN_NET), Route::Direct);
    let mut rig = Rig::new(all);
    assert_eq!(rig.route(&syn(58_000, ip("192.0.0.170"), 443), Instant::now()), Verdict::Stack);
}

#[test]
fn an_idle_tunnel_tcp_flow_survives_the_first_keepalive() {
    // Windows sends the first TCP keepalive after 2 h idle.
    assert!(TCP_IDLE >= Duration::from_secs(24 * 3600));
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let t0 = Instant::now();
    let two_hours = Duration::from_secs(2 * 3600);
    for (port, idle) in [(58_100, two_hours), (58_101, two_hours + Duration::from_secs(1))] {
        assert_eq!(rig.route(&syn(port, SITE, 443), t0), TUNNEL);
        assert_eq!(rig.route(&ack(port, SITE, 443), t0 + idle), TUNNEL, "idle {idle:?}");
    }
}

#[test]
fn an_unknown_program_in_all_except_with_apps_goes_direct() {
    let now = Instant::now();
    let r = rules(TunnelMode::AllExcept, &["game.exe"], &["*.klikbca.com"]);
    let none: &[Arc<str>] = &[];
    let other: Vec<Arc<str>> = vec![Arc::from("example.com")];
    // decide(): an unknown program goes direct; a known other program goes through the tunnel.
    assert_eq!(decide(&r, SITE, None, none, true, None, OWN_NET), Route::Direct);
    assert_eq!(decide(&r, SITE, None, &other, true, None, OWN_NET), Route::Direct);
    assert_eq!(decide(&r, SITE, Some("chrome.exe"), &other, true, None, OWN_NET), Route::Tunnel);
    // Without an app list, an unknown program changes nothing.
    let no_apps = rules(TunnelMode::AllExcept, &[], &["*.klikbca.com"]);
    assert_eq!(decide(&no_apps, SITE, None, &other, true, None, OWN_NET), Route::Tunnel);
    // Only listed: unknown means not listed.
    let only = rules(TunnelMode::OnlyListed, &["game.exe"], &["*.klikbca.com"]);
    assert_eq!(decide(&only, SITE, None, &other, true, None, OWN_NET), Route::Direct);
    let listed: Vec<Arc<str>> = vec![Arc::from("www.klikbca.com")];
    assert_eq!(decide(&only, SITE, None, &listed, true, None, OWN_NET), Route::Tunnel, "a listed name decides");

    // The lookup found nothing (or the lookup channel was full and 12b passed None).
    let mut rig = Rig::new(r.clone());
    let p = syn(58_200, SITE, 443);
    assert_eq!(rig.route(&p, now), Verdict::NeedApp(key_of(&p)));
    assert_eq!(rig.splitter.resolve_app(key_of(&p), None, now).expect("pending").route, Route::Direct);
    // No answer within the wait.
    let p = syn(58_201, SITE, 443);
    assert_eq!(rig.route(&p, now), Verdict::NeedApp(key_of(&p)));
    let late = rig.splitter.expire_pending(now + PENDING_WAIT);
    assert_eq!(late.len(), 1);
    assert_eq!(late[0].route, Route::Direct);
    // Too many waiting flows: decided at once, direct.
    for port in 0..PENDING_FLOWS_MAX as u16 {
        assert!(matches!(rig.route(&syn(1 + port, SITE, 443), now), Verdict::NeedApp(_)));
    }
    assert_eq!(rig.route(&syn(58_202, SITE, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&udp(58_203, SITE, 443), now), Verdict::Stack);
}

#[test]
fn only_a_reset_from_the_program_closes_a_flow_in_10_seconds() {
    let now = Instant::now();
    let f = TcpFlags::default();
    let rst = TcpFlags { rst: true, ..f };
    let k = key_of(&syn(9, SITE, 443));
    let fresh = || {
        let mut t = FlowTable::new(UDP_IDLE);
        t.insert(k, Route::Tunnel, TcpFlags { syn: true, ..f }, now);
        t
    };
    // A reset seen only from the remote side (it may be forged): two minutes.
    assert_eq!(TCP_RESET_IDLE, Duration::from_secs(120));
    let mut t = fresh();
    t.note_reply(k.reversed(), rst, now);
    assert_eq!(t.outbound(k, f, now + TCP_CLOSED_IDLE), Some(Route::Tunnel));
    let last = now + TCP_CLOSED_IDLE;
    assert_eq!(t.outbound(k, f, last + TCP_RESET_IDLE - Duration::from_millis(1)), Some(Route::Tunnel));
    let mut t = fresh();
    t.note_reply(k.reversed(), rst, now);
    assert_eq!(t.outbound(k, f, now + TCP_RESET_IDLE), None);
    // From the program: ten seconds.
    let mut t = fresh();
    t.outbound(k, rst, now);
    assert_eq!(t.outbound(k, f, now + TCP_CLOSED_IDLE), None);
    // Through the splitter.
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let s = syn(58_300, SITE, 443);
    assert_eq!(rig.route(&s, now), TUNNEL);
    rig.splitter.note_reply(&reply_to(&s, |b| b.rst()), now);
    assert_eq!(rig.route(&ack(58_300, SITE, 443), now + Duration::from_secs(30)), TUNNEL);
}

#[test]
fn the_lru_order_is_refreshed_at_most_once_a_second() {
    let t0 = Instant::now();
    let f = TcpFlags::default();
    let k = |n: u16| key_of(&udp(n, SITE, 9));
    let mut t = FlowTable::with_max(2, UDP_IDLE);
    t.insert(k(1), Route::Tunnel, f, t0);
    t.insert(k(2), Route::Tunnel, f, t0 + Duration::from_millis(10));
    // A packet of flow 1 within a second of its last re-sequence: the order stays.
    assert_eq!(t.outbound(k(1), f, t0 + Duration::from_millis(500)), Some(Route::Tunnel));
    t.insert(k(3), Route::Tunnel, f, t0 + Duration::from_millis(600));
    assert_eq!(t.outbound(k(1), f, t0 + Duration::from_millis(700)), None, "approximate by up to 1 s");
    // After more than a second it moves to the back.
    let mut t = FlowTable::with_max(2, UDP_IDLE);
    t.insert(k(1), Route::Tunnel, f, t0);
    t.insert(k(2), Route::Tunnel, f, t0 + Duration::from_millis(10));
    assert_eq!(t.outbound(k(1), f, t0 + Duration::from_millis(1500)), Some(Route::Tunnel));
    t.insert(k(3), Route::Tunnel, f, t0 + Duration::from_millis(1600));
    assert_eq!(t.outbound(k(1), f, t0 + Duration::from_millis(1700)), Some(Route::Tunnel));
    assert_eq!(t.outbound(k(2), f, t0 + Duration::from_millis(1700)), None);
    // last_seen stays exact: idle expiry counts from the last packet.
    let mut t = FlowTable::with_max(4, UDP_IDLE);
    t.insert(k(1), Route::Tunnel, f, t0);
    let touched = t0 + Duration::from_millis(900);
    assert_eq!(t.outbound(k(1), f, touched), Some(Route::Tunnel));
    assert_eq!(t.outbound(k(1), f, touched + UDP_IDLE - Duration::from_millis(1)), Some(Route::Tunnel));
}

#[test]
fn only_the_adapters_own_source_addresses_can_use_the_tunnel() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let mut p = Vec::new();
    PacketBuilder::ipv4([10, 0, 0, 5], SITE.octets(), 64).tcp(5, 443, 1, 100).syn().write(&mut p, &[]).expect("build");
    assert_eq!(rig.route(&p, now), Verdict::Stack);
    let mut u = Vec::new();
    PacketBuilder::ipv4([198, 18, 0, 9], SITE.octets(), 64).udp(5, 443).write(&mut u, &[1]).expect("build");
    assert_eq!(rig.route(&u, now), Verdict::Stack);
    assert_eq!(rig.route(&syn(58_400, SITE, 443), now), TUNNEL, "198.18.0.1 is inside");
    // No app lookup for them either.
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]));
    assert_eq!(rig.route(&p, now), Verdict::Stack);
    assert_eq!(rig.splitter.pending_len(), 0);
}

#[test]
fn trailing_bytes_are_cut_from_what_is_forwarded() {
    let now = Instant::now();
    let pkt = syn(58_500, SITE, 443);
    let mut padded = pkt.clone();
    padded.extend_from_slice(&[0xee; 9]);
    assert_eq!(ipv4_packet(&padded), Some(&pkt[..]));
    assert_eq!(ipv4_packet(&pkt), Some(&pkt[..]));
    assert_eq!(ipv4_packet(&pkt[..pkt.len() - 1]), None);
    assert_eq!(ipv4_packet(&[0x60; 40]), None);
    // Held packets are kept without them.
    let mut rig = Rig::new(rules(TunnelMode::OnlyListed, &["game.exe"], &[]));
    assert_eq!(rig.route(&padded, now), Verdict::NeedApp(key_of(&pkt)));
    assert_eq!(rig.splitter.pending_bytes(), pkt.len());
    let released = rig.splitter.resolve_app(key_of(&pkt), Some("game.exe"), now).expect("pending");
    assert_eq!(released.packets, vec![pkt]);
}

// ---- audit 2 ----

#[test]
fn a_new_server_goes_direct_and_the_old_one_follows_the_rules() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    // Mode Off at start: no server known yet.
    rig.splitter.set_server(None);
    assert_eq!(rig.route(&syn(45_000, SERVER, 443), now), TUNNEL, "not known as the server");
    // A client starts for SERVER.
    rig.splitter.set_server(Some(SERVER));
    assert_eq!(rig.splitter.server(), Some(SERVER));
    assert_eq!(rig.route(&syn(45_001, SERVER, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&udp(45_002, SERVER, 443), now), Verdict::Stack);
    // A new server: it goes direct, the old one follows the rules (All: the tunnel).
    let moved = Ipv4Addr::new(198, 51, 100, 20);
    rig.splitter.set_server(Some(moved));
    assert_eq!(rig.route(&syn(45_003, moved, 8443), now), Verdict::Stack);
    assert_eq!(rig.route(&syn(45_004, SERVER, 443), now), TUNNEL);
    // Flows already decided keep their route.
    assert_eq!(rig.route(&ack(45_001, SERVER, 443), now), Verdict::Stack);
}

#[test]
fn only_live_tunnel_flows_have_replies() {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let now = Instant::now();
    let out = udp(46_000, SITE, 443);
    assert_eq!(rig.route(&out, now), TUNNEL);
    let mut back = Vec::new();
    PacketBuilder::ipv4(SITE.octets(), APP_IP, 64).udp(443, 46_000).write(&mut back, &[1]).expect("build");
    assert!(rig.splitter.is_tunnel_reply(&back, now));
    // Replies keep nothing alive by themselves (the adapter writer notes them): after the
    // idle time without a packet of the program, the flow is gone.
    assert!(!rig.splitter.is_tunnel_reply(&back, now + UDP_IDLE));
    // A TCP reply on a direct flow, and the program's own packet sent back: no.
    let direct = syn(46_001, SERVER, 443);
    assert_eq!(rig.route(&direct, now), Verdict::Stack);
    assert!(!rig.splitter.is_tunnel_reply(&reply_to(&direct, |b| b.syn().ack(1)), now));
    assert!(!rig.splitter.is_tunnel_reply(&out, now), "not reversed");
    for junk in [&[][..], &[0x45][..], &[0x60; 40][..]] {
        assert!(!rig.splitter.is_tunnel_reply(junk, now));
    }
    // Reply fragments are bounded and swept.
    for id in 0..FRAGMENTS_MAX as u32 + 50 {
        assert!(rig.splitter.is_tunnel_reply(&as_fragment(&back, id as u16, true, 0), now));
        assert!(rig.splitter.reply_fragments_len() <= FRAGMENTS_MAX);
    }
    rig.splitter.sweep(now + FRAGMENT_TTL);
    assert_eq!(rig.splitter.reply_fragments_len(), 0);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, rng_seed: proptest::test_runner::RngSeed::Fixed(13), ..ProptestConfig::default() })]

    #[test]
    fn hostile_packets_from_the_tunnel_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..120), at in 0usize..60, val in any::<u8>()) {
        let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
        let now = Instant::now();
        let out = udp(47_000, SITE, 443);
        rig.route(&out, now);
        let _ = rig.splitter.is_tunnel_reply(&bytes, now);
        // A real ICMP error about the flow, with one byte changed.
        let mut icmp = Vec::new();
        PacketBuilder::ipv4([203, 0, 113, 1], APP_IP, 64).icmpv4_raw(3, 4, [0; 4]).write(&mut icmp, &out[..28]).expect("build");
        if let Some(b) = icmp.get_mut(at) {
            *b = val;
        }
        let _ = rig.splitter.is_tunnel_reply(&icmp, now);
    }
}

// ======================================================================================
// Audit 2, tester: the downstream filter against a hostile server.
// ======================================================================================

/// A raw IPv4 packet from `src` to `dst` (header with `ihl` words) carrying `payload`.
fn raw_between(ihl: u8, proto: u8, src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut p = raw_v4(ihl, proto, None, payload);
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p
}

fn app_ip() -> Ipv4Addr {
    Ipv4Addr::from(APP_IP)
}

fn udp_header(sport: u16, dport: u16, len: u16) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&sport.to_be_bytes());
    h.extend_from_slice(&dport.to_be_bytes());
    h.extend_from_slice(&len.to_be_bytes());
    h.extend_from_slice(&[0, 0]);
    h
}

/// A rig in mode All whose program has two tunnel flows: UDP 50000 -> SITE:443 and TCP
/// 50001 -> SITE:443.
fn rig_with_tunnel_flows(now: Instant) -> Rig {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&udp(50_000, SITE, 443), now), TUNNEL);
    assert_eq!(rig.route(&syn(50_001, SITE, 443), now), TUNNEL);
    rig
}

#[test]
fn a_reply_must_match_protocol_both_addresses_and_both_ports() {
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    let other = Ipv4Addr::new(93, 184, 216, 35);
    let udp_reply = |src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16| raw_between(5, UDP, src, dst, &udp_header(sport, dport, 8));
    assert!(rig.splitter.is_tunnel_reply(&udp_reply(SITE, 443, app_ip(), 50_000), now));
    // One thing wrong at a time.
    for (name, p) in [
        ("source address", udp_reply(other, 443, app_ip(), 50_000)),
        ("source port", udp_reply(SITE, 444, app_ip(), 50_000)),
        ("destination port", udp_reply(SITE, 443, app_ip(), 50_002)),
        ("destination address", udp_reply(SITE, 443, Ipv4Addr::new(198, 18, 0, 3), 50_000)),
        ("same direction as the program sent", udp_reply(app_ip(), 50_000, SITE, 443)),
        ("reflected to the adapter itself", udp_reply(app_ip(), 443, app_ip(), 50_000)),
        // The UDP flow's tuple, but as TCP; and the TCP flow's, but as UDP.
        ("TCP on a UDP flow", raw_between(5, TCP, SITE, app_ip(), &tcp_header(443, 50_000, 0x10))),
        ("UDP on a TCP flow", udp_reply(SITE, 443, app_ip(), 50_001)),
    ] {
        assert!(!rig.splitter.is_tunnel_reply(&p, now), "{name}");
    }
    assert!(rig.splitter.is_tunnel_reply(&raw_between(5, TCP, SITE, app_ip(), &tcp_header(443, 50_001, 0x12)), now));
}

#[test]
fn replies_with_ip_options_pass_but_lying_headers_do_not() {
    // The flow match itself copes with options; `datapath::from_tunnel` drops packets with
    // options before they get here.
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    let payload = udp_header(443, 50_000, 8);
    for ihl in 5..=15u8 {
        assert!(rig.splitter.is_tunnel_reply(&raw_between(ihl, UDP, SITE, app_ip(), &payload), now), "ihl {ihl}");
    }
    // The ports sit after the options, not at byte 20: junk in the options must not count.
    let mut p = raw_between(8, UDP, SITE, app_ip(), &udp_header(1, 2, 8));
    p[20..24].copy_from_slice(&[0x01, 0xbb, 0xc3, 0x50]); // 443 -> 50000 where the options are
    assert!(!rig.splitter.is_tunnel_reply(&p, now), "ports in the options");
    // IHL says 60 bytes, the packet has 28.
    let mut p = raw_between(5, UDP, SITE, app_ip(), &payload);
    p[0] = 0x4f;
    assert!(!rig.splitter.is_tunnel_reply(&p, now));
    // IHL below 5.
    for ihl in 0..5u8 {
        let mut p = raw_between(5, UDP, SITE, app_ip(), &payload);
        p[0] = 0x40 | ihl;
        assert!(!rig.splitter.is_tunnel_reply(&p, now), "ihl {ihl}");
    }
    // Total length longer than the buffer.
    let mut p = raw_between(5, UDP, SITE, app_ip(), &payload);
    let longer = (p.len() as u16 + 1).to_be_bytes();
    p[2..4].copy_from_slice(&longer);
    assert!(!rig.splitter.is_tunnel_reply(&p, now));
    // A UDP header too short, and a TCP one too short.
    assert!(!rig.splitter.is_tunnel_reply(&raw_between(5, UDP, SITE, app_ip(), &payload[..7]), now));
    assert!(!rig.splitter.is_tunnel_reply(&raw_between(5, TCP, SITE, app_ip(), &tcp_header(443, 50_001, 0x10)[..19]), now));
    // Version 6 in the first nibble, and version 5.
    let mut p = raw_between(5, UDP, SITE, app_ip(), &payload);
    p[0] = 0x65;
    assert!(!rig.splitter.is_tunnel_reply(&p, now));
    p[0] = 0x55;
    assert!(!rig.splitter.is_tunnel_reply(&p, now));
}

#[test]
fn ttl_and_checksum_are_not_the_splitters_business() {
    // Windows checks them. The filter must not panic or change its answer on odd values.
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    for ttl in [0u8, 1, 255] {
        let mut p = raw_between(5, UDP, SITE, app_ip(), &udp_header(443, 50_000, 8));
        p[8] = ttl;
        p[10..12].copy_from_slice(&[0xde, 0xad]);
        assert!(rig.splitter.is_tunnel_reply(&p, now), "ttl {ttl}");
    }
}

#[test]
fn a_reply_is_dropped_once_its_flow_expired_or_the_tunnel_flows_are_forgotten() {
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    let back = raw_between(5, UDP, SITE, app_ip(), &udp_header(443, 50_000, 8));
    let tcp_back = raw_between(5, TCP, SITE, app_ip(), &tcp_header(443, 50_001, 0x10));
    assert!(rig.splitter.is_tunnel_reply(&back, now + UDP_IDLE - Duration::from_millis(1)));
    assert!(!rig.splitter.is_tunnel_reply(&back, now + UDP_IDLE));
    // A sweep forgets it for good, even with an earlier clock afterwards.
    rig.splitter.sweep(now + UDP_IDLE);
    assert!(!rig.splitter.is_tunnel_reply(&back, now));
    // The tunnel went unavailable: every tunnel flow is gone, TCP too.
    assert!(rig.splitter.is_tunnel_reply(&tcp_back, now));
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(now), 1);
    assert!(!rig.splitter.is_tunnel_reply(&tcp_back, now));
    // And a new decision (the tunnel is up again) makes the reply valid again.
    assert_eq!(rig.route(&syn(50_001, SITE, 443), now), TUNNEL);
    assert!(rig.splitter.is_tunnel_reply(&tcp_back, now));
}

#[test]
fn a_reply_for_a_flow_that_went_direct_stays_dropped() {
    // The server's own address and a LAN host are never tunnel flows.
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &["example.com"]));
    let lan = Ipv4Addr::new(192, 168, 1, 10);
    for dst in [SERVER, lan] {
        assert_eq!(rig.route(&udp(51_000, dst, 53), now), Verdict::Stack);
        let back = raw_between(5, UDP, dst, app_ip(), &udp_header(53, 51_000, 8));
        assert!(!rig.splitter.is_tunnel_reply(&back, now), "{dst}");
    }
    // A reply from the server to a port the program never used.
    let back = raw_between(5, UDP, SERVER, app_ip(), &udp_header(443, 51_001, 8));
    assert!(!rig.splitter.is_tunnel_reply(&back, now));
}

#[test]
fn a_later_fragment_needs_a_passed_first_fragment_with_the_same_protocol_addresses_and_id() {
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    let other = Ipv4Addr::new(93, 184, 216, 35);
    let whole = raw_between(5, UDP, SITE, app_ip(), &[udp_header(443, 50_000, 40), vec![9; 32]].concat());
    let first = as_fragment(&whole, 7, true, 0);
    let later = |src: Ipv4Addr, dst: Ipv4Addr, id: u16, proto: u8| {
        let mut p = as_fragment(&whole[..28], id, false, 6);
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[9] = proto;
        p
    };
    // Nothing passed yet.
    assert!(!rig.splitter.is_tunnel_reply(&later(SITE, app_ip(), 7, UDP), now));
    assert!(rig.splitter.is_tunnel_reply(&first, now));
    assert!(rig.splitter.is_tunnel_reply(&later(SITE, app_ip(), 7, UDP), now));
    // A change in any part of the datagram's key is another datagram.
    assert!(!rig.splitter.is_tunnel_reply(&later(SITE, app_ip(), 8, UDP), now), "id");
    assert!(!rig.splitter.is_tunnel_reply(&later(other, app_ip(), 7, UDP), now), "source");
    assert!(!rig.splitter.is_tunnel_reply(&later(SITE, Ipv4Addr::new(198, 18, 0, 3), 7, UDP), now), "destination");
    assert!(!rig.splitter.is_tunnel_reply(&later(SITE, app_ip(), 7, TCP), now), "protocol");
    assert!(!rig.splitter.is_tunnel_reply(&later(SITE, app_ip(), 7, ICMP), now), "icmp");
    // Past FRAGMENT_TTL it is forgotten, with or without a sweep.
    assert!(rig.splitter.is_tunnel_reply(&later(SITE, app_ip(), 7, UDP), now + FRAGMENT_TTL - Duration::from_millis(1)));
    assert!(!rig.splitter.is_tunnel_reply(&later(SITE, app_ip(), 7, UDP), now + FRAGMENT_TTL));
}

#[test]
fn a_whole_datagram_or_a_refused_first_fragment_opens_nothing_for_later_fragments() {
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    let whole = raw_between(5, UDP, SITE, app_ip(), &[udp_header(443, 50_000, 40), vec![9; 32]].concat());
    let rest = as_fragment(&whole[..28], 9, false, 6);
    // An unfragmented datagram with the same id: not a first fragment.
    assert!(rig.splitter.is_tunnel_reply(&as_fragment(&whole, 9, false, 0), now));
    assert!(!rig.splitter.is_tunnel_reply(&rest, now));
    // A "first fragment" of a flow the program never opened.
    let stray = raw_between(5, UDP, SITE, app_ip(), &[udp_header(443, 50_999, 40), vec![9; 32]].concat());
    assert!(!rig.splitter.is_tunnel_reply(&as_fragment(&stray, 9, true, 0), now));
    assert!(!rig.splitter.is_tunnel_reply(&rest, now));
    assert_eq!(rig.splitter.reply_fragments_len(), 0, "nothing remembered for a refused packet");
    // An ICMP packet that claims to be a first fragment is not remembered either.
    let icmp = raw_between(5, ICMP, SITE, app_ip(), &[8, 0, 0, 0, 0, 1, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(!rig.splitter.is_tunnel_reply(&as_fragment(&icmp, 9, true, 0), now));
    assert_eq!(rig.splitter.reply_fragments_len(), 0);
}

#[test]
fn the_reply_fragment_table_stays_bounded_and_the_oldest_make_room() {
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    let whole = raw_between(5, UDP, SITE, app_ip(), &[udp_header(443, 50_000, 40), vec![9; 32]].concat());
    let rest = |id: u16| as_fragment(&whole[..28], id, false, 6);
    let n = FRAGMENTS_MAX as u16 * 3;
    for id in 0..n {
        assert!(rig.splitter.is_tunnel_reply(&as_fragment(&whole, id, true, 0), now + Duration::from_micros(u64::from(id))));
    }
    assert_eq!(rig.splitter.reply_fragments_len(), FRAGMENTS_MAX);
    let t = now + Duration::from_secs(1);
    assert!(!rig.splitter.is_tunnel_reply(&rest(0), t), "the oldest was pushed out");
    assert!(rig.splitter.is_tunnel_reply(&rest(n - 1), t), "the newest is there");
    assert!(rig.splitter.is_tunnel_reply(&rest(n - FRAGMENTS_MAX as u16), t), "the last one that fits");
    assert!(!rig.splitter.is_tunnel_reply(&rest(n - FRAGMENTS_MAX as u16 - 1), t), "one more than fits");
    // The same id again: refreshed, not duplicated.
    for _ in 0..10 {
        assert!(rig.splitter.is_tunnel_reply(&as_fragment(&whole, n - 1, true, 0), t));
    }
    assert_eq!(rig.splitter.reply_fragments_len(), FRAGMENTS_MAX);
    // Old entries are dead without a sweep, and gone with one.
    assert!(!rig.splitter.is_tunnel_reply(&rest(n - 1), now + FRAGMENT_TTL + Duration::from_secs(1)));
    rig.splitter.sweep(now + FRAGMENT_TTL + Duration::from_secs(1));
    assert_eq!(rig.splitter.reply_fragments_len(), 0);
}

#[test]
fn the_programs_own_fragments_and_the_tunnels_reply_fragments_are_separate() {
    // A fragment the program sent must not open a reply fragment for the server.
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    let out = udp(50_000, SITE, 443);
    assert_eq!(rig.route(&as_fragment(&out, 11, true, 0), now), TUNNEL);
    assert_eq!(rig.splitter.fragments_len(), 1);
    let whole = raw_between(5, UDP, SITE, app_ip(), &[udp_header(443, 50_000, 40), vec![9; 32]].concat());
    assert!(!rig.splitter.is_tunnel_reply(&as_fragment(&whole[..28], 11, false, 6), now));
    // And a reply fragment is kept apart from the program's.
    assert!(rig.splitter.is_tunnel_reply(&as_fragment(&whole, 12, true, 0), now));
    assert_eq!(rig.splitter.reply_fragments_len(), 1);
    assert_eq!(rig.splitter.fragments_len(), 1);
}

/// An ICMP error `ty`/`code` from `from` to `to`, quoting `quote`.
fn icmp_error_pkt(ihl: u8, from: Ipv4Addr, to: Ipv4Addr, ty: u8, code: u8, quote: &[u8]) -> Vec<u8> {
    let mut payload = vec![ty, code, 0, 0, 0, 0, 5, 0x78];
    payload.extend_from_slice(quote);
    raw_between(ihl, ICMP, from, to, &payload)
}

#[test]
fn icmp_errors_pass_only_for_a_tunnel_flow_the_program_sent_from_the_adapter_address() {
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    let router = Ipv4Addr::new(203, 0, 113, 1);
    let out_udp = udp(50_000, SITE, 443);
    let out_tcp = syn(50_001, SITE, 443);
    // The quote of a minimal router: header and 8 bytes, or just the 4 bytes of ports.
    for (name, quote) in [("udp", out_udp[..28].to_vec()), ("tcp", out_tcp[..28].to_vec()), ("ports only", out_tcp[..24].to_vec())] {
        for (ty, code) in [(3, 0), (3, 3), (3, 4), (11, 0), (12, 0)] {
            assert!(rig.splitter.is_tunnel_reply(&icmp_error_pkt(5, router, app_ip(), ty, code, &quote), now), "{name} {ty}/{code}");
        }
    }
    // The outer header may carry options.
    assert!(rig.splitter.is_tunnel_reply(&icmp_error_pkt(8, router, app_ip(), 3, 4, &out_udp[..28]), now));
    // The quote may carry options too (the ports come after them).
    let mut quoted = out_udp[..20].to_vec();
    quoted[0] = 0x46;
    quoted.extend_from_slice(&[0; 4]);
    quoted.extend_from_slice(&out_udp[20..28]);
    assert!(rig.splitter.is_tunnel_reply(&icmp_error_pkt(5, router, app_ip(), 3, 4, &quoted), now));
    // Other ICMP types, with a good quote.
    for ty in [0u8, 4, 5, 8, 9, 10, 13, 14, 17, 18, 40, 255] {
        assert!(!rig.splitter.is_tunnel_reply(&icmp_error_pkt(5, router, app_ip(), ty, 0, &out_udp[..28]), now), "type {ty}");
    }
}

#[test]
fn icmp_errors_about_the_wrong_thing_are_dropped() {
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    let router = Ipv4Addr::new(203, 0, 113, 1);
    let out_udp = udp(50_000, SITE, 443);
    let unknown = udp(50_010, SITE, 443);
    let direct = udp(50_011, Ipv4Addr::new(192, 168, 1, 10), 443);
    assert_eq!(rig.route(&direct, now), Verdict::Stack);
    // The server's own reply (the reverse direction): the program never sent it.
    let reply = raw_between(5, UDP, SITE, app_ip(), &udp_header(443, 50_000, 8));
    // A quote with another source than the address the error goes to.
    let mut foreign = out_udp.clone();
    foreign[12..16].copy_from_slice(&[198, 18, 0, 3]);
    // The quote of an ICMP packet (an error about a ping, or about an error).
    let ping = raw_between(5, ICMP, app_ip(), SITE, &[8, 0, 0, 0, 0, 1, 0, 1]);
    let nested = icmp_error_pkt(5, SITE, app_ip(), 3, 4, &out_udp[..28]);
    // The quote of a later fragment (no ports there).
    let mut later = out_udp.clone();
    later[6..8].copy_from_slice(&0x0006u16.to_be_bytes());
    // A quote with version 6 or a short IHL.
    let mut v6 = out_udp.clone();
    v6[0] = 0x65;
    let mut ihl4 = out_udp.clone();
    ihl4[0] = 0x44;
    for (name, quote) in [
        ("unknown flow", unknown[..28].to_vec()),
        ("direct flow", direct[..28].to_vec()),
        ("the server's reply", reply[..28].to_vec()),
        ("another source", foreign[..28].to_vec()),
        ("a ping", ping.clone()),
        ("an ICMP error", nested[..28].to_vec()),
        ("a later fragment", later[..28].to_vec()),
        ("ip version 6", v6[..28].to_vec()),
        ("ihl 4", ihl4[..28].to_vec()),
        ("only the header", out_udp[..20].to_vec()),
        ("one port byte missing", out_udp[..23].to_vec()),
        ("nothing", Vec::new()),
    ] {
        assert!(!rig.splitter.is_tunnel_reply(&icmp_error_pkt(5, router, app_ip(), 3, 4, &quote), now), "{name}");
    }
    // The error itself as a fragment (first or later), or with a truncated ICMP header.
    let err = icmp_error_pkt(5, router, app_ip(), 3, 4, &out_udp[..28]);
    assert!(rig.splitter.is_tunnel_reply(&err, now));
    assert!(!rig.splitter.is_tunnel_reply(&as_fragment(&err, 3, true, 0), now));
    assert!(!rig.splitter.is_tunnel_reply(&as_fragment(&err, 3, false, 2), now));
    for cut in [20usize, 21, 27] {
        let mut short = err[..cut].to_vec();
        let len = cut as u16;
        short[2..4].copy_from_slice(&len.to_be_bytes());
        assert!(!rig.splitter.is_tunnel_reply(&short, now), "cut {cut}");
    }
    // Once the flow is forgotten, its errors are dropped too.
    rig.splitter.forget_flows_of_stopped_client(now);
    assert!(!rig.splitter.is_tunnel_reply(&err, now));
}

#[test]
fn nothing_but_replies_and_errors_passes_whatever_the_protocol() {
    let now = Instant::now();
    let mut rig = rig_with_tunnel_flows(now);
    for proto in [0u8, 2, 4, 41, 47, 50, 51, 89, 103, 132, 136, 255] {
        for payload in [&[0u8; 0][..], &[0u8; 40][..], &udp_header(443, 50_000, 8)[..]] {
            assert!(!rig.splitter.is_tunnel_reply(&raw_between(5, proto, SITE, app_ip(), payload), now), "proto {proto}");
        }
    }
    // An ICMP echo request and echo reply to the adapter.
    for ty in [0u8, 8] {
        assert!(!rig.splitter.is_tunnel_reply(&raw_between(5, ICMP, SITE, app_ip(), &[ty, 0, 0, 0, 0, 1, 0, 1, 9, 9, 9, 9]), now), "echo {ty}");
    }
}

#[test]
fn an_address_that_becomes_the_server_keeps_its_existing_flows() {
    // Flows decided before the address became the server's stay where they are (sticky); only
    // new flows go direct. This pins down that behaviour.
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let next = Ipv4Addr::new(198, 51, 100, 20);
    assert_eq!(rig.route(&syn(52_000, next, 443), now), TUNNEL);
    rig.splitter.set_server(Some(next));
    assert_eq!(rig.route(&ack(52_000, next, 443), now), TUNNEL, "an old flow keeps its route");
    assert_eq!(rig.route(&syn(52_001, next, 443), now), Verdict::Stack, "a new one goes direct");
}

#[test]
fn the_server_is_direct_after_the_mode_goes_from_off_to_all() {
    let now = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(rig.route(&syn(53_000, SERVER, 443), now), Verdict::Stack);
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&syn(53_001, SERVER, 443), now), Verdict::Stack, "the server never goes through the tunnel");
    assert_eq!(rig.route(&udp(53_002, SERVER, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&syn(53_003, SITE, 443), now), TUNNEL);
    // A server change, mode All -> Off -> All: the new one is direct, the old one follows the rules.
    let new_server = Ipv4Addr::new(198, 51, 100, 20);
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    rig.splitter.set_server(Some(new_server));
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    assert_eq!(rig.route(&syn(53_004, new_server, 443), now), Verdict::Stack);
    assert_eq!(rig.route(&syn(53_005, SERVER, 443), now), TUNNEL);
}

// ---- the tunnel down for a while ----

/// A rig in mode All with a TCP tunnel flow 60000 -> SITE:443 that the site has answered.
fn rig_with_answered_tunnel_flow(now: Instant) -> (Rig, Vec<u8>) {
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let open = syn(60_000, SITE, 443);
    assert_eq!(rig.route(&open, now), TUNNEL);
    rig.splitter.note_reply(&reply_to(&open, |b| b.syn().ack(1)), now);
    (rig, ack(60_000, SITE, 443))
}

#[test]
fn a_tunnel_flow_waits_for_a_tunnel_that_comes_back_within_the_grace() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    let back = reply_to(&data, |b| b.ack(1));
    rig.up.store(false, Ordering::Relaxed);
    for secs in [0, 1, 10, 29] {
        let at = t0 + Duration::from_secs(secs);
        assert_eq!(rig.route(&data, at), TUNNEL, "the route stays");
        assert_eq!(rig.splitter.tunnel_refused(&data, at), Verdict::Drop, "{secs} s: dropped, kept");
        assert_eq!(rig.splitter.watch_tunnel(at), None, "{secs} s");
    }
    assert!(rig.splitter.flows().is_tunnel(key_of(&data), t0 + Duration::from_secs(29)));
    assert_eq!(rig.splitter.forgotten_tcp_len(), 0, "nothing to reset");
    assert!(rig.splitter.is_tunnel_reply(&back, t0 + Duration::from_secs(29)), "its replies still pass");
    // Back up: the flow goes on through the tunnel, and a later outage gets a fresh grace.
    rig.up.store(true, Ordering::Relaxed);
    let up_at = t0 + Duration::from_millis(29_500);
    assert_eq!(rig.splitter.watch_tunnel(up_at), None);
    assert_eq!(rig.route(&data, up_at), TUNNEL);
    rig.up.store(false, Ordering::Relaxed);
    let t1 = t0 + Duration::from_secs(100);
    assert_eq!(rig.splitter.tunnel_refused(&data, t1), Verdict::Drop);
    assert_eq!(rig.splitter.tunnel_refused(&data, t1 + Duration::from_secs(29)), Verdict::Drop);
}

#[test]
fn a_tunnel_flow_down_for_the_whole_grace_is_forgotten_and_reset() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.splitter.tunnel_refused(&data, t0), Verdict::Drop);
    let late = t0 + TUNNEL_DOWN_GRACE;
    assert_eq!(rig.splitter.tunnel_refused(&data, late), Verdict::RefuseTcp, "a reset, not the stack");
    assert!(!rig.splitter.flows().is_tunnel(key_of(&data), late), "forgotten");
    // Its next packets get a reset too, also when the tunnel is back; none is stored as direct.
    assert_eq!(rig.route(&data, late), Verdict::RefuseTcp);
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&data, late), Verdict::RefuseTcp);
    assert!(rig.splitter.flows().is_empty());
    assert_eq!(TUNNEL_DOWN_GRACE, Duration::from_secs(30));
}

#[test]
fn the_grace_counts_from_when_the_tunnel_was_first_seen_down() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    rig.up.store(false, Ordering::Relaxed);
    // The timers see it down first; the flow's first packet comes 25 s later.
    assert_eq!(rig.splitter.watch_tunnel(t0), None);
    assert_eq!(rig.splitter.tunnel_refused(&data, t0 + Duration::from_secs(25)), Verdict::Drop);
    assert_eq!(rig.splitter.tunnel_refused(&data, t0 + Duration::from_secs(30)), Verdict::RefuseTcp);
}

#[test]
fn the_timers_forget_the_tunnel_flows_once_when_the_grace_is_over() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    assert_eq!(rig.route(&udp(60_001, SITE, 443), t0), TUNNEL);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.route(&syn(60_002, SITE, 443), t0), Verdict::Stack, "new flows go direct at once");
    assert_eq!(rig.splitter.watch_tunnel(t0), None);
    assert_eq!(rig.splitter.watch_tunnel(t0 + TUNNEL_DOWN_GRACE - Duration::from_millis(1)), None);
    assert_eq!(rig.splitter.flows().len(), 3);
    assert_eq!(rig.splitter.watch_tunnel(t0 + TUNNEL_DOWN_GRACE), Some(2), "both tunnel flows");
    assert_eq!(rig.splitter.flows().len(), 1, "the direct flow stays");
    assert_eq!(rig.splitter.watch_tunnel(t0 + TUNNEL_DOWN_GRACE * 2), None, "once per outage");
    assert!(!rig.splitter.is_tunnel_reply(&reply_to(&data, |b| b.ack(1)), t0 + TUNNEL_DOWN_GRACE));
    // Up, then down again: a new outage, a new grace.
    rig.up.store(true, Ordering::Relaxed);
    let t1 = t0 + Duration::from_secs(120);
    assert_eq!(rig.splitter.watch_tunnel(t1), None);
    assert_eq!(rig.route(&syn(60_003, SITE, 443), t1), TUNNEL);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.splitter.watch_tunnel(t1), None);
    assert_eq!(rig.splitter.watch_tunnel(t1 + TUNNEL_DOWN_GRACE), Some(1));
}

#[test]
fn a_tunnel_flow_that_never_had_a_reply_is_decided_again_at_once() {
    // Nothing runs in it yet: its program's next try (a SYN again) goes direct, not 30 s later.
    let t0 = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let open = syn(60_010, SITE, 443);
    let quic = udp(60_011, SITE, 443);
    assert_eq!(rig.route(&open, t0), TUNNEL);
    assert_eq!(rig.route(&quic, t0), TUNNEL);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.splitter.tunnel_refused(&open, t0), Verdict::Stack);
    assert_eq!(rig.splitter.tunnel_refused(&quic, t0), Verdict::Stack);
    assert!(rig.splitter.flows().is_empty());
    assert_eq!(rig.splitter.forgotten_tcp_len(), 0, "a SYN is not a connection to reset");
    assert_eq!(rig.route(&open, t0 + Duration::from_secs(1)), Verdict::Stack, "the SYN again: direct");
    // A later segment of a connection that never had a reply (as the splitter saw it) can't go
    // direct mid-way either: it gets a reset.
    let open = syn(60_012, SITE, 443);
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&open, t0), TUNNEL);
    rig.up.store(false, Ordering::Relaxed);
    let data = ack(60_012, SITE, 443);
    assert_eq!(rig.route(&data, t0), TUNNEL);
    assert_eq!(rig.splitter.tunnel_refused(&data, t0), Verdict::RefuseTcp);
    assert_eq!(rig.route(&data, t0), Verdict::RefuseTcp);
}

#[test]
fn a_udp_tunnel_flow_with_replies_waits_too() {
    let t0 = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let out = udp(60_020, SITE, 443);
    assert_eq!(rig.route(&out, t0), TUNNEL);
    rig.splitter.note_reply(&raw_between(5, UDP, SITE, app_ip(), &udp_header(443, 60_020, 8)), t0);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.splitter.tunnel_refused(&out, t0 + Duration::from_secs(5)), Verdict::Drop);
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&out, t0 + Duration::from_secs(6)), TUNNEL);
}

#[test]
fn a_later_fragment_of_a_waiting_tunnel_flow_is_dropped_too() {
    let t0 = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let whole = udp(60_030, SITE, 4500);
    let first = as_fragment(&whole, 9, true, 0);
    let rest = as_fragment(&whole[..28], 9, false, 6);
    assert_eq!(rig.route(&first, t0), TUNNEL);
    rig.splitter.note_reply(&raw_between(5, UDP, SITE, app_ip(), &udp_header(4500, 60_030, 8)), t0);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.route(&rest, t0), TUNNEL);
    assert_eq!(rig.splitter.tunnel_refused(&rest, t0), Verdict::Drop);
    assert_eq!(rig.splitter.tunnel_refused(&rest, t0 + TUNNEL_DOWN_GRACE), Verdict::Stack);
    // A packet the splitter knows nothing about goes to the stack, as before.
    assert_eq!(rig.splitter.tunnel_refused(&[0x45, 0, 0], t0), Verdict::Stack);
}

// ---- connections of the tunnel that were forgotten ----

#[test]
fn a_connection_forgotten_after_the_grace_is_reset_on_its_next_segment() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.splitter.watch_tunnel(t0), None);
    assert_eq!(rig.splitter.watch_tunnel(t0 + TUNNEL_DOWN_GRACE), Some(1));
    assert_eq!(rig.splitter.forgotten_tcp_len(), 1);
    let later = t0 + Duration::from_secs(31);
    assert_eq!(rig.route(&data, later), Verdict::RefuseTcp);
    assert!(rig.splitter.flows().is_empty(), "not stored as a direct flow");
    // Every segment of it gets one (a lost reset is sent again), also with the tunnel back.
    assert_eq!(rig.route(&data, later), Verdict::RefuseTcp);
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&data, t0 + Duration::from_secs(60)), Verdict::RefuseTcp);
    assert_eq!(rig.route(&tcp_with(60_000, SITE, 443, |b| b.fin().ack(1)), later), Verdict::RefuseTcp);
    assert_eq!(rig.route(&tcp_with(60_000, SITE, 443, |b| b.psh()), later), Verdict::RefuseTcp, "no ACK flag");
}

#[test]
fn a_new_syn_on_a_reset_connections_ports_is_a_new_flow() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    rig.up.store(false, Ordering::Relaxed);
    rig.splitter.forget_flows_of_stopped_client(t0);
    assert_eq!(rig.route(&data, t0), Verdict::RefuseTcp);
    // The program reconnects from the same port: decided as usual, direct while the tunnel is down.
    assert_eq!(rig.route(&syn(60_000, SITE, 443), t0), Verdict::Stack);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 0, "the record is gone");
    assert_eq!(rig.route(&data, t0), Verdict::Stack, "the new connection's own segments");
    // A SYN with the tunnel up goes through it.
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    rig.splitter.forget_flows_of_stopped_client(t0);
    assert_eq!(rig.route(&syn(60_000, SITE, 443), t0), TUNNEL);
    assert_eq!(rig.route(&data, t0), TUNNEL);
}

#[test]
fn tcp_that_never_went_through_the_tunnel_still_goes_to_the_stack() {
    let t0 = Instant::now();
    let (mut rig, _) = rig_with_answered_tunnel_flow(t0);
    rig.up.store(false, Ordering::Relaxed);
    rig.splitter.forget_flows_of_stopped_client(t0);
    // Another port, another site, a direct flow: as before.
    assert_eq!(rig.route(&ack(60_001, SITE, 443), t0), Verdict::Stack);
    assert_eq!(rig.route(&ack(60_000, BANK, 443), t0), Verdict::Stack);
    assert_eq!(rig.route(&ack(60_000, SITE, 80), t0), Verdict::Stack);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 1);
    // A UDP flow on the same ports is decided again: there is nothing to reset.
    assert_eq!(rig.route(&udp(60_000, SITE, 443), t0), Verdict::Stack);
}

#[test]
fn the_programs_own_reset_ends_the_record_and_goes_to_the_stack() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    rig.splitter.forget_flows_of_stopped_client(t0);
    assert_eq!(rig.route(&tcp_with(60_000, SITE, 443, |b| b.rst()), t0), Verdict::Stack);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 0);
    assert!(rig.splitter.flows().is_empty(), "a reset is not stored");
    assert_eq!(rig.route(&data, t0), Verdict::Stack);
}

#[test]
fn a_later_fragment_of_a_forgotten_connection_is_dropped() {
    let t0 = Instant::now();
    let (mut rig, _) = rig_with_answered_tunnel_flow(t0);
    let whole = tcp_with(60_000, SITE, 443, |b| b.ack(1));
    let first = as_fragment(&whole, 11, true, 0);
    let rest = as_fragment(&whole[..28], 11, false, 3);
    assert_eq!(rig.route(&first, t0), TUNNEL);
    rig.splitter.forget_flows_of_stopped_client(t0);
    assert_eq!(rig.route(&rest, t0), Verdict::Drop, "no reset (no TCP header), not the stack");
    // Through the tunnel's refusal after the grace, too.
    let (mut rig, _) = rig_with_answered_tunnel_flow(t0);
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.splitter.watch_tunnel(t0), None);
    let late = t0 + TUNNEL_DOWN_GRACE;
    assert_eq!(rig.route(&first, late), TUNNEL);
    assert_eq!(rig.splitter.tunnel_refused(&rest, late), Verdict::Drop);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 1);
    assert_eq!(rig.route(&rest, late), Verdict::Drop);
}

#[test]
fn closed_or_reset_connections_are_not_remembered() {
    let t0 = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    // Closed both ways.
    let a = syn(60_040, SITE, 443);
    assert_eq!(rig.route(&a, t0), TUNNEL);
    assert_eq!(rig.route(&tcp_with(60_040, SITE, 443, |b| b.fin().ack(1)), t0), TUNNEL);
    rig.splitter.note_reply(&reply_to(&a, |b| b.fin().ack(1)), t0);
    // Reset by the program, and by the remote side.
    assert_eq!(rig.route(&syn(60_041, SITE, 443), t0), TUNNEL);
    assert_eq!(rig.route(&tcp_with(60_041, SITE, 443, |b| b.rst()), t0), TUNNEL);
    let c = syn(60_042, SITE, 443);
    assert_eq!(rig.route(&c, t0), TUNNEL);
    rig.splitter.note_reply(&reply_to(&c, |b| b.rst()), t0);
    // Still open.
    assert_eq!(rig.route(&syn(60_043, SITE, 443), t0), TUNNEL);
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(t0), 4);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 1);
    assert_eq!(rig.route(&ack(60_040, SITE, 443), t0), Verdict::Stack);
    assert_eq!(rig.route(&ack(60_043, SITE, 443), t0), Verdict::RefuseTcp);
}

#[test]
fn the_record_of_forgotten_connections_is_bounded_and_expires() {
    let t0 = Instant::now();
    let tcp_key = |port: u16| key_of(&syn(port, SITE, 443));
    let opening = TcpFlags { syn: true, ..TcpFlags::default() };
    let mut t = FlowTable::with_max(4, UDP_IDLE);
    for round in 0..3u16 {
        for i in 0..4 {
            t.insert(tcp_key(62_000 + round * 10 + i), Route::Tunnel, opening, t0);
        }
        assert_eq!(t.forget_tunnel_flows(t0 + Duration::from_secs(u64::from(round))), 4);
        assert!(t.forgotten_len() <= 4, "bounded like the flow table");
    }
    // The newest are kept, the oldest made room.
    assert!(t.was_forgotten(tcp_key(62_020), t0));
    assert!(!t.was_forgotten(tcp_key(62_000), t0));
    assert!(!t.was_forgotten(tcp_key(62_013), t0));
    // Each expires FORGOTTEN_TCP_TTL after it was forgotten, with or without a sweep.
    let forgotten_at = t0 + Duration::from_secs(2);
    assert!(t.was_forgotten(tcp_key(62_021), forgotten_at + FORGOTTEN_TCP_TTL - Duration::from_millis(1)));
    assert!(!t.was_forgotten(tcp_key(62_021), forgotten_at + FORGOTTEN_TCP_TTL));
    assert_eq!(t.forgotten_len(), 3);
    t.sweep(forgotten_at + FORGOTTEN_TCP_TTL);
    assert_eq!(t.forgotten_len(), 0);
    assert_eq!(FORGOTTEN_TCP_TTL, Duration::from_secs(30 * 60), "an IMAP IDLE or SSH keepalive (about 29 min) still gets its reset");
    // The real table keeps as many as it holds flows.
    let mut big = FlowTable::new(UDP_IDLE);
    for i in 0..(FLOW_TABLE_MAX as u32 + 100) {
        let key = FlowKey {
            proto: TCP,
            src: SocketAddrV4::new(Ipv4Addr::from(APP_IP), (i % 60_000) as u16),
            dst: SocketAddrV4::new(Ipv4Addr::from(0x5d00_0000 + i / 60_000), 443),
        };
        big.insert(key, Route::Tunnel, opening, t0);
    }
    assert_eq!(big.forgotten_len(), 100, "the evicted tunnel connections");
    assert_eq!(big.forget_tunnel_flows(t0), FLOW_TABLE_MAX);
    assert_eq!(big.forgotten_len(), FLOW_TABLE_MAX);
}

#[test]
fn a_tunnel_connection_pushed_out_of_a_full_table_is_reset_too() {
    let t0 = Instant::now();
    let opening = TcpFlags { syn: true, ..TcpFlags::default() };
    let mut t = FlowTable::with_max(2, UDP_IDLE);
    let tunnel = key_of(&syn(63_000, SITE, 443));
    let direct = key_of(&syn(63_001, SITE, 443));
    t.insert(tunnel, Route::Tunnel, opening, t0);
    t.insert(direct, Route::Direct, opening, t0);
    t.insert(key_of(&udp(63_002, SITE, 443)), Route::Tunnel, TcpFlags::default(), t0);
    t.insert(key_of(&udp(63_003, SITE, 443)), Route::Tunnel, TcpFlags::default(), t0);
    assert_eq!(t.len(), 2);
    assert!(t.was_forgotten(tunnel, t0));
    assert!(!t.was_forgotten(direct, t0));
    assert_eq!(t.forgotten_len(), 1, "UDP and direct flows are not remembered");
}

#[test]
fn the_count_of_forgotten_connections_can_be_read_without_the_splitter() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    let count = rig.splitter.forgotten_tcp_count();
    assert_eq!(count.load(Ordering::Relaxed), 0);
    rig.splitter.forget_flows_of_stopped_client(t0);
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert_eq!(rig.route(&data, t0), Verdict::RefuseTcp);
    rig.splitter.sweep(t0 + FORGOTTEN_TCP_TTL);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    assert_eq!(rig.route(&data, t0 + FORGOTTEN_TCP_TTL), Verdict::Stack, "expired: as before");
    // A new SYN clears it too.
    let (mut rig, _) = rig_with_answered_tunnel_flow(t0);
    let count = rig.splitter.forgotten_tcp_count();
    rig.splitter.forget_flows_of_stopped_client(t0);
    rig.route(&syn(60_000, SITE, 443), t0);
    assert_eq!(count.load(Ordering::Relaxed), 0);
}

#[test]
fn the_waiting_flows_stay_within_the_flow_table_bound() {
    // Kept flows are ordinary entries: the least recently seen one still makes room.
    let t0 = Instant::now();
    let mut table = FlowTable::with_max(4, UDP_IDLE);
    for port in 0..10u16 {
        let key = key_of(&udp(61_000 + port, SITE, 443));
        table.insert(key, Route::Tunnel, TcpFlags::default(), t0);
        table.note_reply(key.reversed(), TcpFlags::default(), t0);
        assert!(table.len() <= 4);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 3000, rng_seed: proptest::test_runner::RngSeed::Fixed(29), ..ProptestConfig::default() })]

    /// A mangled reply or ICMP error passes only if it still is one: its flow is a live tunnel
    /// flow (checked against the flow table by hand).
    #[test]
    fn a_mangled_packet_passes_only_if_it_still_belongs_to_a_tunnel_flow(at in 0usize..48, val in any::<u8>(), icmp in any::<bool>()) {
        let now = Instant::now();
        let mut rig = rig_with_tunnel_flows(now);
        let out = udp(50_000, SITE, 443);
        let mut p = if icmp {
            icmp_error_pkt(5, Ipv4Addr::new(203, 0, 113, 1), app_ip(), 3, 4, &out[..28])
        } else {
            raw_between(5, UDP, SITE, app_ip(), &[udp_header(443, 50_000, 12), vec![1, 2, 3, 4]].concat())
        };
        if let Some(b) = p.get_mut(at) { *b = val; }
        if rig.splitter.is_tunnel_reply(&p, now) {
            let ok = match FlowKey::from_ipv4(&p) {
                Some((key, _)) => rig.splitter.flows().is_tunnel(key.reversed(), now),
                None => icmp_error_flow(&p).is_some_and(|f| rig.splitter.flows().is_tunnel(f, now)),
            };
            prop_assert!(ok, "{p:?}");
        }
    }
}

// ---- forgotten tunnel connections: adversarial checks (tester) ----

#[test]
fn the_oldest_forgotten_connection_makes_room_and_each_ages_from_its_own_forgetting() {
    let t0 = Instant::now();
    let opening = TcpFlags { syn: true, ..TcpFlags::default() };
    let tcp_key = |port: u16| key_of(&syn(port, SITE, 443));
    let mut t = FlowTable::with_max(3, UDP_IDLE);
    // Four connections, all opened at 0 s, forgotten one after the other 10 s apart (100 s,
    // 110 s, ...). The record holds 3: the oldest entry is pushed out by the fourth. (Flows
    // forgotten in one round have no order among themselves, so each gets its own round.)
    let keys = [tcp_key(64_000), tcp_key(64_001), tcp_key(64_002), tcp_key(64_003)];
    let forgotten_at = |n: u64| t0 + Duration::from_secs(100 + 10 * n);
    for (n, key) in keys.iter().enumerate() {
        t.insert(*key, Route::Tunnel, opening, t0);
        assert_eq!(t.forget_tunnel_flows(forgotten_at(n as u64)), 1);
    }
    assert_eq!(t.forgotten_len(), 3, "bounded: one pushed out");
    assert!(!t.was_forgotten(keys[0], forgotten_at(3)), "the oldest entry made room");
    // Each ends FORGOTTEN_TCP_TTL after it was forgotten, not after its last packet (0 s).
    let end = |n: u64| forgotten_at(n) + FORGOTTEN_TCP_TTL;
    for n in 1..4 {
        assert!(t.was_forgotten(keys[n as usize], end(n) - Duration::from_millis(1)), "{n}");
        assert!(!t.was_forgotten(keys[n as usize], end(n)), "{n}");
    }
    assert_eq!(t.forgotten_len(), 0);
}

#[test]
fn a_reset_does_not_extend_the_record_and_a_second_forget_does_not_refresh_it() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    rig.splitter.forget_flows_of_stopped_client(t0);
    // A later round that finds no flows doesn't refresh the entry.
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(t0 + Duration::from_secs(200)), 0);
    // Resets sent late don't refresh it either.
    assert_eq!(rig.route(&data, t0 + FORGOTTEN_TCP_TTL - Duration::from_millis(1)), Verdict::RefuseTcp);
    assert_eq!(rig.route(&data, t0 + FORGOTTEN_TCP_TTL), Verdict::Stack, "FORGOTTEN_TCP_TTL after it was forgotten: expired");
    assert_eq!(rig.splitter.forgotten_tcp_len(), 0, "and removed");
}

#[test]
fn a_connection_half_closed_by_one_side_is_still_remembered_and_a_closed_one_is_not() {
    let t0 = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    // The program sent its FIN, the site hasn't: still open.
    let a = syn(64_100, SITE, 443);
    assert_eq!(rig.route(&a, t0), TUNNEL);
    assert_eq!(rig.route(&tcp_with(64_100, SITE, 443, |b| b.fin().ack(1)), t0), TUNNEL);
    // The site sent its FIN, the program hasn't: still open.
    let b = syn(64_101, SITE, 443);
    assert_eq!(rig.route(&b, t0), TUNNEL);
    rig.splitter.note_reply(&reply_to(&b, |x| x.fin().ack(1)), t0);
    // Both ways closed (and a reset by the program is handled elsewhere).
    let c = syn(64_102, SITE, 443);
    assert_eq!(rig.route(&c, t0), TUNNEL);
    rig.splitter.note_reply(&reply_to(&c, |x| x.fin().ack(1)), t0);
    assert_eq!(rig.route(&tcp_with(64_102, SITE, 443, |b| b.fin().ack(1)), t0), TUNNEL);
    assert_eq!(rig.splitter.forget_flows_of_stopped_client(t0), 3);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 2);
    assert_eq!(rig.route(&ack(64_100, SITE, 443), t0), Verdict::RefuseTcp);
    assert_eq!(rig.route(&ack(64_101, SITE, 443), t0), Verdict::RefuseTcp);
    assert_eq!(rig.route(&ack(64_102, SITE, 443), t0), Verdict::Stack, "closed both ways: as before");
}

#[test]
fn replies_do_not_touch_the_record_and_a_forgotten_connections_replies_are_dropped() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    rig.splitter.forget_flows_of_stopped_client(t0);
    let count = rig.splitter.forgotten_tcp_count();
    for flags in 0..4 {
        let r = reply_to(&data, |b| match flags {
            0 => b.ack(1),
            1 => b.syn().ack(1),
            2 => b.fin().ack(1),
            _ => b.rst(),
        });
        rig.splitter.note_reply(&r, t0);
        assert!(!rig.splitter.is_tunnel_reply(&r, t0), "no live flow: dropped");
    }
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert!(rig.splitter.flows().is_empty(), "replies never create a flow");
    assert_eq!(rig.route(&data, t0), Verdict::RefuseTcp, "and the record still answers");
}

#[test]
fn a_syn_with_ack_does_not_end_the_record_but_an_ecn_syn_does() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    rig.splitter.forget_flows_of_stopped_client(t0);
    // SYN+ACK is not a new connection from the program.
    assert_eq!(rig.route(&tcp_with(60_000, SITE, 443, |b| b.syn().ack(1)), t0), Verdict::RefuseTcp);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 1);
    // A SYN with ECE and CWR (ECN setup) is a bare SYN: a new connection.
    assert_eq!(rig.route(&tcp_with(60_000, SITE, 443, |b| b.syn().ece().cwr()), t0), TUNNEL);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 0);
    assert_eq!(rig.route(&data, t0), TUNNEL);
}

#[test]
fn a_reconnected_connection_is_forgotten_and_reset_again_in_every_cycle() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    let mut now = t0;
    for cycle in 0..5u64 {
        rig.splitter.forget_flows_of_stopped_client(now);
        assert_eq!(rig.route(&data, now), Verdict::RefuseTcp, "cycle {cycle}");
        // Reconnect while the tunnel is up: the new connection is a tunnel connection again.
        now += Duration::from_secs(5);
        assert_eq!(rig.route(&syn(60_000, SITE, 443), now), TUNNEL, "cycle {cycle}");
        assert_eq!(rig.route(&data, now), TUNNEL, "cycle {cycle}: no false reset");
        assert_eq!(rig.splitter.forgotten_tcp_len(), 0, "cycle {cycle}");
    }
}

#[test]
fn a_first_fragment_of_a_forgotten_connection_is_refused_and_later_ones_are_dropped() {
    let t0 = Instant::now();
    let (mut rig, _) = rig_with_answered_tunnel_flow(t0);
    let whole = tcp_with(60_000, SITE, 443, |b| b.ack(1));
    let first = as_fragment(&whole, 31, true, 0);
    let rest = as_fragment(&whole[..28], 31, false, 3);
    rig.splitter.forget_flows_of_stopped_client(t0);
    // A first fragment has the TCP header: refused (the datapath may find nothing to answer).
    assert_eq!(rig.route(&first, t0), Verdict::RefuseTcp);
    assert_eq!(rig.route(&rest, t0), Verdict::Drop);
    // A later fragment of a datagram whose first fragment came before the record expired.
    assert_eq!(rig.route(&rest, t0 + FORGOTTEN_TCP_TTL), Verdict::Stack, "expired: as before");
    // Never stored.
    assert!(rig.splitter.flows().is_empty());
}

#[test]
fn a_record_of_other_connections_never_touches_live_tunnel_flows_direct_flows_or_udp() {
    let t0 = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let gone = syn(64_200, SITE, 443);
    assert_eq!(rig.route(&gone, t0), TUNNEL);
    rig.up.store(false, Ordering::Relaxed);
    let direct = syn(64_201, SITE, 443);
    assert_eq!(rig.route(&direct, t0), Verdict::Stack, "new flow while down: direct");
    rig.up.store(true, Ordering::Relaxed);
    let live = syn(64_202, SITE, 443);
    assert_eq!(rig.route(&live, t0), TUNNEL);
    let quic = udp(64_200, SITE, 443);
    assert_eq!(rig.route(&quic, t0), TUNNEL);
    // Forget only `gone` (and `live` with it: everything in the tunnel), then `live` reconnects.
    rig.splitter.forget_flows_of_stopped_client(t0);
    assert_eq!(rig.route(&live, t0), TUNNEL);
    assert_eq!(rig.route(&ack(64_201, SITE, 443), t0), Verdict::Stack, "a direct flow's segment");
    assert_eq!(rig.route(&ack(64_202, SITE, 443), t0), TUNNEL, "a live tunnel flow's segment");
    assert_eq!(rig.route(&ack(64_200, SITE, 443), t0), Verdict::RefuseTcp, "only the forgotten one");
    // The UDP flow on the same ports is decided again: no reset, never recorded.
    assert_eq!(rig.route(&quic, t0), TUNNEL);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 1);
}

#[test]
fn the_tunnel_refusing_a_packet_of_an_unknown_or_direct_connection_remembers_nothing() {
    let t0 = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    rig.up.store(false, Ordering::Relaxed);
    let direct = syn(64_300, SITE, 443);
    assert_eq!(rig.route(&direct, t0), Verdict::Stack);
    // (The datapath asks only about packets it sent to the tunnel; this is for unknown ones.)
    for pkt in [ack(64_301, SITE, 443), udp(64_302, SITE, 443)] {
        assert_eq!(rig.splitter.tunnel_refused(&pkt, t0 + TUNNEL_DOWN_GRACE), Verdict::Stack);
    }
    assert_eq!(rig.splitter.forgotten_tcp_len(), 0);
}

#[test]
fn a_remote_reset_forgotten_connection_is_not_remembered() {
    // Only the remote side reset it (such a reset may be forged): it is not an open connection
    // for the record, as `ended()` says.
    let t0 = Instant::now();
    let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
    let open = syn(64_400, SITE, 443);
    assert_eq!(rig.route(&open, t0), TUNNEL);
    rig.splitter.note_reply(&reply_to(&open, |b| b.rst()), t0);
    rig.splitter.forget_flows_of_stopped_client(t0);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 0);
    assert_eq!(rig.route(&ack(64_400, SITE, 443), t0), Verdict::Stack);
}

// A model of what a reset may follow: a reset (RefuseTcp) is only ever the answer to a TCP
// segment that is not a SYN or a reset, of a connection whose last SYN went into the tunnel; a
// record never holds a key with a live flow, never a non-TCP key; the count matches.
proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, rng_seed: proptest::test_runner::RngSeed::Fixed(41), ..ProptestConfig::default() })]

    #[test]
    fn resets_only_follow_forgotten_tunnel_connections(ops in proptest::collection::vec((0u8..14, 0u8..4, 0u16..400), 1..80)) {
        let t0 = Instant::now();
        let mut rig = Rig::new(rules(TunnelMode::All, &[], &[]));
        let mut now = t0;
        // The port's connection: did its last SYN go into the tunnel?
        let mut tunnelled = [false; 4];
        let count = rig.splitter.forgotten_tcp_count();
        for (kind, port, secs) in ops {
            let sport = 65_000 + u16::from(port);
            let p = usize::from(port);
            match kind {
                // The program's packets.
                0..=5 => {
                    let pkt = match kind {
                        0 => syn(sport, SITE, 443),
                        1 | 2 => ack(sport, SITE, 443),
                        3 => tcp_with(sport, SITE, 443, |b| b.fin().ack(1)),
                        4 => tcp_with(sport, SITE, 443, |b| b.rst()),
                        _ => tcp_with(sport, SITE, 443, |b| b.psh()),
                    };
                    let up = rig.up.load(Ordering::Relaxed);
                    let mut v = rig.route(&pkt, now);
                    if v == TUNNEL && !up {
                        v = rig.splitter.tunnel_refused(&pkt, now);
                    }
                    let (_, flags) = FlowKey::from_ipv4(&pkt).expect("flow");
                    if kind == 0 {
                        prop_assert_ne!(v, Verdict::RefuseTcp, "a SYN is never reset");
                        match v {
                            TUNNEL => tunnelled[p] = true,
                            Verdict::Stack => tunnelled[p] = false,
                            _ => {}
                        }
                    } else if flags.rst {
                        prop_assert_ne!(v, Verdict::RefuseTcp, "a reset is never reset");
                    } else if v == Verdict::RefuseTcp {
                        prop_assert!(tunnelled[p], "a reset for a connection that never was a tunnel connection");
                    } else if v == TUNNEL {
                        prop_assert!(tunnelled[p], "a segment goes into the tunnel without a SYN that did");
                    }
                }
                6 => {
                    let pkt = udp(sport, SITE, 443);
                    prop_assert_ne!(rig.route(&pkt, now), Verdict::RefuseTcp);
                }
                // The remote side.
                7 => rig.splitter.note_reply(&reply_to(&syn(sport, SITE, 443), |b| b.syn().ack(1)), now),
                8 => rig.splitter.note_reply(&reply_to(&syn(sport, SITE, 443), |b| b.fin().ack(1)), now),
                9 => rig.splitter.note_reply(&reply_to(&syn(sport, SITE, 443), |b| b.rst()), now),
                // The tunnel and the timers.
                10 => rig.up.store(!rig.up.load(Ordering::Relaxed), Ordering::Relaxed),
                11 => {
                    let _ = rig.splitter.watch_tunnel(now);
                }
                12 => {
                    rig.splitter.forget_flows_of_stopped_client(now);
                }
                _ => rig.splitter.sweep(now),
            }
            now += Duration::from_secs(u64::from(secs));
            // Invariants.
            let s = &rig.splitter;
            prop_assert_eq!(count.load(Ordering::Relaxed), s.flows.forgotten.len());
            prop_assert!(s.flows.forgotten.len() <= FLOW_TABLE_MAX);
            for key in s.flows.forgotten.by_key.keys() {
                prop_assert_eq!(key.proto, TCP, "only TCP");
                prop_assert!(!s.flows.flows.contains_key(key), "a key with a live flow is not in the record");
            }
            prop_assert_eq!(s.flows.forgotten.by_key.len(), s.flows.forgotten.order.len());
        }
    }
}

#[test]
fn in_mode_off_tcp_without_a_flow_is_never_stored() {
    let t0 = Instant::now();
    let (mut rig, data) = rig_with_answered_tunnel_flow(t0);
    // The mode goes Off: the client stops and its connection is remembered.
    rig.rules.replace(rules(TunnelMode::Off, &[], &[]));
    rig.splitter.forget_flows_of_stopped_client(t0);
    // A direct connection opened while TCP went past the splitter, and a new one: to the stack,
    // nothing stored (their ends would go unseen once TCP skips the splitter again).
    assert_eq!(rig.route(&ack(60_100, SITE, 443), t0), Verdict::Stack);
    assert_eq!(rig.route(&tcp_with(60_100, SITE, 443, |b| b.fin().ack(1)), t0), Verdict::Stack);
    assert_eq!(rig.route(&syn(60_101, SITE, 443), t0), Verdict::Stack);
    assert_eq!(rig.route(&ack(60_101, SITE, 443), t0), Verdict::Stack);
    assert!(rig.splitter.flows().is_empty());
    // The forgotten tunnel connection still gets its reset; a SYN on its ports ends the record.
    assert_eq!(rig.route(&data, t0), Verdict::RefuseTcp);
    assert_eq!(rig.route(&syn(60_000, SITE, 443), t0), Verdict::Stack);
    assert_eq!(rig.splitter.forgotten_tcp_len(), 0);
    assert!(rig.splitter.flows().is_empty());
    // UDP is still stored in mode Off (it has no SYN to tell a running flow).
    assert_eq!(rig.route(&udp(60_102, SITE, 443), t0), Verdict::Stack);
    assert_eq!(rig.splitter.flows().len(), 1);
    // Mode back on: a SYN on those ports is decided as usual.
    rig.rules.replace(rules(TunnelMode::All, &[], &[]));
    let later = t0 + Duration::from_secs(60);
    for port in [60_000, 60_100, 60_101] {
        assert_eq!(rig.route(&syn(port, SITE, 443), later), TUNNEL, "{port}");
    }
}

// ---- 0.8: bonding and listed games ----

const GAME: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);

fn full(mode: TunnelMode, bonding: BondingConfig, games: GamesConfig) -> TunnelRules {
    TunnelRules::new(&TunnelConfig { mode, ..TunnelConfig::default() }, &bonding, &games)
}

fn bonded(enabled: bool, scope: BondingScope, apps: &[&str]) -> BondingConfig {
    BondingConfig { enabled, scope, apps: apps.iter().map(|a| a.to_string()).collect(), capped_links: Vec::new() }
}

fn games(send_twice: bool, list: &[(&str, GameRouteChoice)]) -> GamesConfig {
    GamesConfig { send_twice, apps: list.iter().map(|(n, r)| GameEntry { name: n.to_string(), route: *r }).collect() }
}

/// A direct flow (no treatment), a plain tunnel flow, and a bonded one.
const DIRECT: (Route, Treatment) = (Route::Direct, Treatment { bonded: false, twice: false, game: false });
const PLAIN_TUNNEL: (Route, Treatment) = (Route::Tunnel, Treatment { bonded: false, twice: false, game: false });
const BONDED_TUNNEL: (Route, Treatment) = (Route::Tunnel, Treatment { bonded: true, twice: false, game: false });

fn treated(bonded: bool, twice: bool, game: bool) -> Treatment {
    Treatment { bonded, twice, game }
}

/// A game's UDP flow: its first packet waits for the program, which is `app`. Returns the
/// released route and treatment, and checks the held packet came back.
fn start_as(rig: &mut Rig, pkt: &[u8], app: Option<&str>, now: Instant) -> (Route, Treatment) {
    assert_eq!(rig.route(pkt, now), Verdict::NeedApp(key_of(pkt)), "{app:?}: the program is asked");
    let released = rig.splitter.resolve_app(key_of(pkt), app, now).expect("pending");
    assert_eq!(released.packets, vec![pkt.to_vec()]);
    (released.route, released.treatment)
}

#[test]
fn listed_game_follows_its_route() {
    use GameRouteChoice::*;
    let list = [("cs2.exe", Auto), ("valorant.exe", Server), ("dota2.exe", Direct), ("apex.exe", Auto)];
    // Only listed with empty lists: other programs go direct, so the games' routes show.
    let mut rig = Rig::new(full(TunnelMode::OnlyListed, BondingConfig::default(), games(false, &list)));
    rig.routes.write().expect("lock").record("cs2.exe", Duration::from_millis(60), Duration::from_millis(30));
    let now = Instant::now();
    let game = treated(false, false, true);

    let val = udp(50_001, GAME, 7000);
    assert_eq!(start_as(&mut rig, &val, Some(r"C:\Riot Games\VALORANT\Valorant.exe"), now), (Route::Tunnel, game));
    assert_eq!(rig.route(&val, now), Verdict::Tunnel(game), "later packets keep the treatment");
    let dota = udp(50_002, GAME, 27015);
    assert_eq!(start_as(&mut rig, &dota, Some("dota2.exe"), now), DIRECT);
    assert_eq!(rig.route(&dota, now), Verdict::Stack);
    let cs2 = udp(50_003, GAME, 27016);
    assert_eq!(start_as(&mut rig, &cs2, Some("cs2.exe"), now), (Route::Tunnel, game), "auto: learned the server");
    let apex = udp(50_004, GAME, 37015);
    assert_eq!(start_as(&mut rig, &apex, Some("apex.exe"), now), DIRECT, "auto: direct until measured");
    let chrome = udp(50_005, SITE, 443);
    assert_eq!(start_as(&mut rig, &chrome, Some("chrome.exe"), now), DIRECT);
    // TCP of a game follows the same route (a SYN waits for the program like a UDP packet).
    let login = syn(50_006, GAME, 443);
    assert_eq!(start_as(&mut rig, &login, Some("valorant.exe"), now), (Route::Tunnel, game));

    // A game's route wins over the mode's lists: "direct" also in mode All.
    let mut rig = Rig::new(full(TunnelMode::All, BondingConfig::default(), games(false, &list)));
    assert_eq!(start_as(&mut rig, &udp(50_010, GAME, 27015), Some("dota2.exe"), now), DIRECT);
    assert_eq!(start_as(&mut rig, &udp(50_011, SITE, 443), Some("chrome.exe"), now), PLAIN_TUNNEL);
    // A program the lookup can't find is no game: it follows the mode.
    assert_eq!(start_as(&mut rig, &udp(50_012, SITE, 443), None, now), PLAIN_TUNNEL);
    // Fragments of a game's datagram keep its treatment.
    let whole = udp(50_013, GAME, 7000);
    let first = as_fragment(&whole, 99, true, 0);
    let rest = as_fragment(&whole[..28], 99, false, 185);
    assert_eq!(rig.route(&first, now), Verdict::NeedApp(key_of(&whole)));
    let released = rig.splitter.resolve_app(key_of(&whole), Some("valorant.exe"), now).expect("pending");
    assert_eq!((released.route, released.treatment), (Route::Tunnel, game));
    assert_eq!(rig.route(&rest, now), Verdict::Tunnel(game));
}

#[test]
fn game_destinations_lists_live_game_flows() {
    use GameRouteChoice::*;
    let list = [("cs2.exe", Auto), ("valorant.exe", Server)];
    let mut rig = Rig::new(full(TunnelMode::AllExcept, BondingConfig::default(), games(false, &list)));
    let now = Instant::now();
    let other = Ipv4Addr::new(203, 0, 113, 21);
    start_as(&mut rig, &udp(51_001, GAME, 27015), Some("cs2.exe"), now);
    start_as(&mut rig, &udp(51_002, GAME, 27016), Some("cs2.exe"), now); // same address: once
    start_as(&mut rig, &udp(51_003, other, 27015), Some("cs2.exe"), now);
    start_as(&mut rig, &udp(51_004, other, 7000), Some("valorant.exe"), now);
    start_as(&mut rig, &udp(51_005, SITE, 443), Some("chrome.exe"), now);
    let dest = |game: &str, addr, udp| GameDestination { game: Arc::from(game), addr, udp };
    let got = rig.splitter.game_destinations(now);
    let want = vec![dest("cs2.exe", GAME, true), dest("cs2.exe", other, true), dest("valorant.exe", other, true)];
    assert_eq!(got, want, "direct and tunnelled game flows, each address once per game");
    // Ended flows drop out.
    assert!(rig.splitter.game_destinations(now + UDP_IDLE).is_empty());

    // An address with only TCP flows (a login, a shop) comes after the ones with UDP flows.
    let mut rig = Rig::new(full(TunnelMode::AllExcept, BondingConfig::default(), games(false, &list)));
    let login = Ipv4Addr::new(198, 51, 100, 1);
    start_as(&mut rig, &syn(52_001, login, 443), Some("cs2.exe"), now);
    start_as(&mut rig, &udp(52_002, other, 27015), Some("cs2.exe"), now);
    start_as(&mut rig, &syn(52_003, other, 443), Some("cs2.exe"), now); // UDP too: still UDP
    let got = rig.splitter.game_destinations(now);
    assert_eq!(got, vec![dest("cs2.exe", other, true), dest("cs2.exe", login, false)]);
}

#[test]
fn send_twice_forces_the_tunnel() {
    use GameRouteChoice::*;
    let list = [("cs2.exe", Auto), ("dota2.exe", Direct), ("valorant.exe", Server)];
    let twice = treated(false, true, true);
    for mode in [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let mut rig = Rig::new(full(mode, bonded(true, BondingScope::All, &[]), games(true, &list)));
        let now = Instant::now();
        for (port, app) in [(52_001, "dota2.exe"), (52_002, "cs2.exe"), (52_003, "valorant.exe")] {
            let pkt = udp(port, GAME, 27015);
            assert_eq!(start_as(&mut rig, &pkt, Some(app), now), (Route::Tunnel, twice), "{mode:?} {app}");
            assert_eq!(rig.route(&pkt, now), Verdict::Tunnel(twice));
        }
        // Other programs: bonded when they go through the tunnel (bonding on for all of it).
        let (route, t) = start_as(&mut rig, &udp(52_010, SITE, 443), Some("chrome.exe"), now);
        let want = if mode == TunnelMode::OnlyListed { DIRECT } else { BONDED_TUNNEL };
        assert_eq!((route, t), want, "{mode:?}");
    }
}

#[test]
fn bonding_by_program_asks_for_the_program_only_where_it_matters() {
    let now = Instant::now();
    let idman = || bonded(true, BondingScope::Listed, &["idman.exe"]);
    let mut rig = Rig::new(full(TunnelMode::All, idman(), GamesConfig::default()));
    assert_eq!(start_as(&mut rig, &syn(53_001, SITE, 443), Some("IDMan.exe"), now), BONDED_TUNNEL);
    assert_eq!(start_as(&mut rig, &syn(53_002, SITE, 443), Some("chrome.exe"), now), PLAIN_TUNNEL);
    // All except: a listed name already sends the flow direct, so its program can't matter.
    let mut rig = Rig::new(TunnelRules::new(
        &TunnelConfig { mode: TunnelMode::AllExcept, domains: vec!["klikbca.com".into()], ..TunnelConfig::default() },
        &bonded(true, BondingScope::Listed, &["idman.exe"]),
        &GamesConfig::default(),
    ));
    rig.name(BANK, &["klikbca.com"]);
    assert_eq!(rig.route(&syn(53_003, BANK, 443), now), Verdict::Stack);
    assert_eq!(start_as(&mut rig, &syn(53_004, SITE, 443), Some("idman.exe"), now), BONDED_TUNNEL);
    // Only listed without a listed name or app: direct anyway, nothing to ask.
    let mut rig = Rig::new(full(TunnelMode::OnlyListed, idman(), GamesConfig::default()));
    assert_eq!(rig.route(&syn(53_005, SITE, 443), now), Verdict::Stack);
    // Bonding off, or for all tunnel traffic: the program doesn't matter, nothing waits.
    for b in [bonded(false, BondingScope::Listed, &["idman.exe"]), bonded(true, BondingScope::All, &["idman.exe"])] {
        let all = b.scope == BondingScope::All && b.enabled;
        let mut rig = Rig::new(full(TunnelMode::All, b, GamesConfig::default()));
        assert_eq!(rig.route(&syn(53_006, SITE, 443), now), Verdict::Tunnel(treated(all, false, false)));
    }
}

#[test]
fn unknown_program_stays_in_the_tunnel_when_only_games_are_listed() {
    // In All except, an unknown program goes direct only when the tunnel's own app list has
    // entries (a program kept direct must not slip in); a games list doesn't count for that.
    let list = [("cs2.exe", GameRouteChoice::Auto)];
    let mut rig = Rig::new(full(TunnelMode::AllExcept, BondingConfig::default(), games(false, &list)));
    let now = Instant::now();
    let pkt = udp(54_001, SITE, 443);
    assert_eq!(rig.route(&pkt, now), Verdict::NeedApp(key_of(&pkt)));
    let late = rig.splitter.expire_pending(now + PENDING_WAIT);
    assert_eq!(late.len(), 1);
    assert_eq!((late[0].route, late[0].treatment), PLAIN_TUNNEL);
}

#[test]
fn game_goes_direct_when_tunnel_off_or_down() {
    use GameRouteChoice::*;
    let list = [("cs2.exe", Server), ("dota2.exe", Auto)];
    let now = Instant::now();
    // Mode Off: games go direct, even with send twice, and nobody asks for the program.
    let mut rig = Rig::new(full(TunnelMode::Off, bonded(true, BondingScope::All, &[]), games(true, &list)));
    rig.routes.write().expect("lock").record("dota2.exe", Duration::from_millis(80), Duration::from_millis(20));
    for port in [55_001, 55_002] {
        assert_eq!(rig.route(&udp(port, GAME, 27015), now), Verdict::Stack);
    }

    // The tunnel is down (unavailable, or it failed open): a new game flow goes direct at once.
    for send_twice in [false, true] {
        let mut rig = Rig::new(full(TunnelMode::All, BondingConfig::default(), games(send_twice, &list)));
        rig.up.store(false, Ordering::Relaxed);
        let first = udp(55_010, GAME, 27015);
        assert_eq!(rig.route(&first, now), Verdict::Stack, "no wait for the program while down");
        // A game flow that waited for its program while the tunnel went down: direct too.
        rig.up.store(true, Ordering::Relaxed);
        let waiting = udp(55_011, GAME, 27015);
        assert_eq!(rig.route(&waiting, now), Verdict::NeedApp(key_of(&waiting)));
        rig.up.store(false, Ordering::Relaxed);
        let r = rig.splitter.resolve_app(key_of(&waiting), Some("cs2.exe"), now).expect("pending");
        assert_eq!((r.route, r.treatment), DIRECT, "send_twice={send_twice}");
        // The tunnel is back: the running flows stay direct; only new flows use the server.
        rig.up.store(true, Ordering::Relaxed);
        let later = now + Duration::from_secs(5);
        assert_eq!(rig.route(&first, later), Verdict::Stack);
        assert_eq!(rig.route(&waiting, later), Verdict::Stack);
        let new = udp(55_012, GAME, 27015);
        assert_eq!(start_as(&mut rig, &new, Some("cs2.exe"), later), (Route::Tunnel, treated(false, send_twice, true)));
    }

    // Sent twice, but the tunnel refuses the first packet (it fails open before any reply):
    // the flow goes direct and stays direct when the tunnel is back.
    let mut rig = Rig::new(full(TunnelMode::All, BondingConfig::default(), games(true, &list)));
    let pkt = udp(55_020, GAME, 27015);
    assert_eq!(start_as(&mut rig, &pkt, Some("cs2.exe"), now), (Route::Tunnel, treated(false, true, true)));
    rig.up.store(false, Ordering::Relaxed);
    assert_eq!(rig.splitter.tunnel_refused(&pkt, now), Verdict::Stack, "fail-open");
    assert_eq!(rig.route(&pkt, now), Verdict::Stack);
    rig.up.store(true, Ordering::Relaxed);
    assert_eq!(rig.route(&pkt, now + Duration::from_secs(1)), Verdict::Stack, "never moves back mid-flow");
    let new = udp(55_021, GAME, 27015);
    let later = now + Duration::from_secs(1);
    assert_eq!(start_as(&mut rig, &new, Some("cs2.exe"), later), (Route::Tunnel, treated(false, true, true)));
}

#[test]
fn route_never_changes_mid_flow() {
    use GameRouteChoice::*;
    let list = [("cs2.exe", Auto), ("dota2.exe", Direct)];
    let mut rig = Rig::new(full(TunnelMode::All, BondingConfig::default(), games(false, &list)));
    let now = Instant::now();
    // Auto, never measured: direct.
    let running = udp(56_001, GAME, 27015);
    assert_eq!(start_as(&mut rig, &running, Some("cs2.exe"), now), DIRECT);
    // A measurement finds the server faster: the running flow stays direct. Once it has ended,
    // a new one uses the server.
    rig.routes.write().expect("lock").record("cs2.exe", Duration::from_millis(70), Duration::from_millis(30));
    assert_eq!(rig.route(&running, now), Verdict::Stack);
    let now = now + UDP_IDLE;
    let next = udp(56_002, GAME, 27015);
    assert_eq!(start_as(&mut rig, &next, Some("cs2.exe"), now), (Route::Tunnel, treated(false, false, true)));
    // And back: the flow through the server stays there.
    rig.routes.write().expect("lock").record("cs2.exe", Duration::from_millis(20), Duration::from_millis(30));
    assert_eq!(rig.route(&next, now), Verdict::Tunnel(treated(false, false, true)));
    let running = udp(56_005, GAME, 27015);
    assert_eq!(start_as(&mut rig, &running, Some("dota2.exe"), now), DIRECT);
    // A settings change (send twice on, bonding on) changes new flows only.
    rig.rules.replace(full(TunnelMode::All, bonded(true, BondingScope::All, &[]), games(true, &list)));
    assert_eq!(rig.route(&next, now), Verdict::Tunnel(treated(false, false, true)), "not sent twice mid-flow");
    assert_eq!(rig.route(&running, now), Verdict::Stack, "not moved into the tunnel mid-flow");
    let third = udp(56_003, GAME, 27015);
    assert_eq!(start_as(&mut rig, &third, Some("cs2.exe"), now), (Route::Tunnel, treated(false, true, true)));
    let web = syn(56_004, SITE, 443);
    assert_eq!(start_as(&mut rig, &web, Some("chrome.exe"), now), BONDED_TUNNEL);
    // Bonding off again: the bonded connection stays bonded.
    rig.rules.replace(full(TunnelMode::All, BondingConfig::default(), games(true, &list)));
    assert_eq!(rig.route(&ack(56_004, SITE, 443), now), Verdict::Tunnel(treated(true, false, false)));
}

// ---- 0.8: a game set to Automatic keeps one route during a match (R17) ----

const CS2: Option<&str> = Some("cs2.exe");
const GAME_TUNNEL: (Route, Treatment) = (Route::Tunnel, Treatment { bonded: false, twice: false, game: true });

/// cs2.exe set to `choice`, in mode All.
fn cs2_rules(choice: GameRouteChoice) -> TunnelRules {
    full(TunnelMode::All, BondingConfig::default(), games(false, &[("cs2.exe", choice)]))
}

impl Rig {
    /// A measurement for cs2.exe that makes `route` the learned one.
    fn learn_cs2(&self, route: Learned) {
        let (direct, via) = match route {
            Learned::Server => (70, 30),
            Learned::Direct => (30, 70),
        };
        let ms = Duration::from_millis;
        self.routes.write().expect("lock").record("cs2.exe", ms(direct), ms(via));
        assert_eq!(self.routes.read().expect("lock").route("cs2.exe"), route);
    }

    /// How many live flows the table counts for `game`.
    fn counted(&self, game: &str) -> usize {
        self.splitter.flows.games.by_game.get(game).map_or(0, |live| live.flows.len())
    }
}

#[test]
fn a_route_flip_during_a_match_waits_until_the_match_is_over() {
    for (first, second) in [(Learned::Direct, Learned::Server), (Learned::Server, Learned::Direct)] {
        let way = |l| if l == Learned::Server { GAME_TUNNEL } else { DIRECT };
        let mut rig = Rig::new(cs2_rules(GameRouteChoice::Auto));
        rig.learn_cs2(first);
        let t0 = Instant::now();
        let play = udp(57_001, GAME, 27015);
        assert_eq!(start_as(&mut rig, &play, CS2, t0), way(first));
        // The other route is faster now. The match goes on: its new flows keep its route, to
        // whatever address, over UDP and TCP.
        rig.learn_cs2(second);
        for i in 1..40u16 {
            let now = t0 + Duration::from_secs(u64::from(i));
            assert_ne!(rig.route(&play, now), Verdict::Drop);
            assert_eq!(start_as(&mut rig, &udp(57_100 + i, SITE, 27015), CS2, now), way(first), "{first:?} {i}");
        }
        let mid = t0 + Duration::from_secs(40);
        let voice = syn(57_002, GAME, 443);
        assert_eq!(start_as(&mut rig, &voice, CS2, mid), way(first));
        rig.splitter.note_reply(&reply_to(&voice, |b| b.syn().ack(1)), mid);
        // The UDP flows end, the TCP connection still runs. The game has used UDP, so the
        // connection holds nothing: the learned route applies.
        let late = mid + 2 * UDP_IDLE;
        assert_eq!(start_as(&mut rig, &udp(57_003, GAME, 27015), CS2, late), way(second), "the next match");
        // The connection closes. No sweep ran since that UDP flow: it holds the route until it
        // is idle, and the learned route applies right then.
        let _ = rig.route(&tcp_with(57_002, GAME, 443, |b| b.fin().ack(1)), late);
        rig.learn_cs2(first);
        let almost = late + UDP_IDLE - Duration::from_millis(1);
        assert_eq!(rig.splitter.flows.game_route("cs2.exe", almost), Some(way(second).0));
        let over = late + UDP_IDLE;
        assert_eq!(start_as(&mut rig, &udp(57_004, GAME, 27015), CS2, over), way(first), "the match after");
        assert_eq!(rig.counted("cs2.exe"), 1);
    }
}

#[test]
fn a_tunnel_that_fails_during_a_match_still_fails_open() {
    let mut rig = Rig::new(cs2_rules(GameRouteChoice::Auto));
    rig.learn_cs2(Learned::Server);
    let t0 = Instant::now();
    let play = udp(57_201, GAME, 27015);
    assert_eq!(start_as(&mut rig, &play, CS2, t0), GAME_TUNNEL);
    rig.splitter.note_reply(&reply_to_udp(&play), t0);
    // The tunnel goes down: the running flow waits for it, new flows go direct at once.
    rig.up.store(false, Ordering::Relaxed);
    let down = t0 + Duration::from_secs(5);
    assert_eq!(rig.splitter.tunnel_refused(&play, down), Verdict::Drop);
    assert_eq!(rig.route(&udp(57_202, GAME, 27015), down), Verdict::Stack);
    // Back within the grace: the match goes on through the server, its new flows too.
    rig.up.store(true, Ordering::Relaxed);
    rig.learn_cs2(Learned::Direct);
    let back = down + Duration::from_secs(5);
    assert_eq!(rig.route(&play, back), Verdict::Tunnel(GAME_TUNNEL.1));
    assert_eq!(start_as(&mut rig, &udp(57_203, GAME, 27015), CS2, back), GAME_TUNNEL);
    // Down past the grace: the tunnel's flows are forgotten, and none is counted any more.
    rig.up.store(false, Ordering::Relaxed);
    let gone = back + Duration::from_secs(1);
    rig.splitter.watch_tunnel(gone);
    assert_eq!(rig.splitter.watch_tunnel(gone + TUNNEL_DOWN_GRACE), Some(2));
    assert_eq!(rig.counted("cs2.exe"), 0);
    assert_eq!(rig.route(&play, gone + TUNNEL_DOWN_GRACE), Verdict::Stack);
    rig.up.store(true, Ordering::Relaxed);
    let after = gone + TUNNEL_DOWN_GRACE + Duration::from_secs(1);
    assert_eq!(start_as(&mut rig, &udp(57_204, GAME, 27015), CS2, after), DIRECT, "the learned route");
}

#[test]
fn a_fixed_route_does_not_follow_the_live_flows() {
    use GameRouteChoice::*;
    let now = Instant::now();
    for (choice, want) in [(Server, GAME_TUNNEL), (Direct, DIRECT)] {
        // A match runs the other way when the route is fixed: new flows take the fixed one.
        let mut rig = Rig::new(cs2_rules(Auto));
        rig.learn_cs2(if choice == Server { Learned::Direct } else { Learned::Server });
        assert_ne!(start_as(&mut rig, &udp(57_301, GAME, 27015), CS2, now), want);
        rig.rules.replace(cs2_rules(choice));
        assert_eq!(start_as(&mut rig, &udp(57_302, GAME, 27015), CS2, now), want, "{choice:?}");
        // Automatic again: the newest live flow's route holds.
        rig.rules.replace(cs2_rules(Auto));
        assert_eq!(start_as(&mut rig, &udp(57_303, GAME, 27015), CS2, now), want);
    }
}

/// The reply to a UDP packet.
fn reply_to_udp(pkt: &[u8]) -> Vec<u8> {
    let key = key_of(pkt);
    let mut v = Vec::new();
    PacketBuilder::ipv4(key.dst.ip().octets(), key.src.ip().octets(), 64)
        .udp(key.dst.port(), key.src.port())
        .write(&mut v, &[7; 20])
        .expect("build");
    v
}

#[test]
fn every_way_a_flow_ends_lets_go_of_the_games_route() {
    let t0 = Instant::now();
    let secs = Duration::from_secs;
    // A TCP connection of the game through the server, answered; then the learned route flips.
    let start = || {
        let mut rig = Rig::new(cs2_rules(GameRouteChoice::Auto));
        rig.learn_cs2(Learned::Server);
        let open = syn(57_401, GAME, 443);
        assert_eq!(start_as(&mut rig, &open, CS2, t0), GAME_TUNNEL);
        rig.splitter.note_reply(&reply_to(&open, |b| b.syn().ack(1)), t0);
        rig.learn_cs2(Learned::Direct);
        assert_eq!(rig.counted("cs2.exe"), 1);
        rig
    };
    type End = fn(&mut Rig, Instant);
    let ends: [(&str, End, Duration); 10] = [
        (
            "the program closes",
            |r, t| {
                let _ = r.route(&tcp_with(57_401, GAME, 443, |b| b.fin().ack(1)), t);
            },
            secs(1),
        ),
        (
            "the program resets",
            |r, t| {
                let _ = r.route(&tcp_with(57_401, GAME, 443, |b| b.rst()), t);
            },
            secs(1),
        ),
        (
            "the game's server closes",
            |r, t| r.splitter.note_reply(&reply_to(&syn(57_401, GAME, 443), |b| b.fin().ack(1)), t),
            secs(1),
        ),
        (
            "the game's server resets",
            |r, t| r.splitter.note_reply(&reply_to(&syn(57_401, GAME, 443), |b| b.rst()), t),
            secs(1),
        ),
        ("idle for a day, seen by a sweep", |r, t| r.splitter.sweep(t), TCP_IDLE),
        (
            "idle for a day, seen by its next packet",
            |r, t| {
                let _ = r.route(&ack(57_401, GAME, 443), t);
            },
            TCP_IDLE,
        ),
        (
            "the tunnel client stops",
            |r, t| {
                r.splitter.forget_flows_of_stopped_client(t);
            },
            secs(1),
        ),
        ("the program dials again on its ports", |r, _| r.splitter.flows.remove(&key_of(&syn(57_401, GAME, 443))), secs(1)),
        (
            "evicted from a full table",
            |r, t| {
                r.splitter.flows.max = 1;
                r.splitter.flows.insert(key_of(&udp(57_499, SITE, 9)), Route::Direct, TcpFlags::default(), t);
            },
            secs(1),
        ),
        (
            "refused by the tunnel after the grace",
            |r, t| {
                r.splitter.note_tunnel(false, t);
                r.splitter.tunnel_refused(&ack(57_401, GAME, 443), t + TUNNEL_DOWN_GRACE);
                r.splitter.note_tunnel(true, t);
            },
            secs(1),
        ),
    ];
    for (what, end, after) in ends {
        let mut rig = start();
        end(&mut rig, t0 + after);
        assert_eq!(rig.counted("cs2.exe"), 0, "{what}");
        assert!(rig.splitter.flows.games.by_game.is_empty(), "{what}: nothing stays behind");
        // The learned route applies to the next flow.
        assert_eq!(start_as(&mut rig, &udp(57_402, GAME, 27015), CS2, t0 + after + secs(40)), DIRECT, "{what}");
    }

    // A connection through the tunnel that never had an answer stays in the table for a day,
    // but lets go of the route after 30 s.
    let mut rig = Rig::new(cs2_rules(GameRouteChoice::Auto));
    rig.learn_cs2(Learned::Server);
    assert_eq!(start_as(&mut rig, &syn(57_403, GAME, 443), CS2, t0), GAME_TUNNEL);
    rig.learn_cs2(Learned::Direct);
    assert_eq!(start_as(&mut rig, &udp(57_404, GAME, 27015), CS2, t0 + TCP_UNANSWERED_IDLE), DIRECT);
}

#[test]
fn a_game_taken_off_the_list_or_renamed_leaves_no_count_behind() {
    let t0 = Instant::now();
    let mut rig = Rig::new(cs2_rules(GameRouteChoice::Auto));
    rig.learn_cs2(Learned::Server);
    let play = udp(57_501, GAME, 27015);
    assert_eq!(start_as(&mut rig, &play, CS2, t0), GAME_TUNNEL);
    // Another game takes its place in the list: cs2.exe is an ordinary program now.
    let other = games(false, &[("cs2_beta.exe", GameRouteChoice::Auto)]);
    rig.rules.replace(full(TunnelMode::All, BondingConfig::default(), other));
    assert_eq!(rig.route(&play, t0), Verdict::Tunnel(GAME_TUNNEL.1), "the running flow stays as it is");
    assert_eq!(start_as(&mut rig, &udp(57_502, GAME, 27015), CS2, t0), PLAIN_TUNNEL);
    assert_eq!(start_as(&mut rig, &udp(57_503, GAME, 27015), Some("cs2_beta.exe"), t0), DIRECT, "its own route");
    assert_eq!((rig.counted("cs2.exe"), rig.counted("cs2_beta.exe")), (1, 1));
    // Back on the list in the middle of the match: the match's route still holds.
    rig.learn_cs2(Learned::Direct);
    rig.rules.replace(cs2_rules(GameRouteChoice::Auto));
    assert_eq!(start_as(&mut rig, &udp(57_504, GAME, 27015), CS2, t0), GAME_TUNNEL);
    // Off the list for good, and the flows end: no count stays.
    rig.rules.replace(full(TunnelMode::All, BondingConfig::default(), GamesConfig::default()));
    rig.splitter.sweep(t0 + UDP_IDLE);
    assert!(rig.splitter.flows.games.by_game.is_empty());
    assert!(rig.splitter.flows.is_empty());
}

// ---- 0.9: an old TCP connection no longer holds a game's route ----

/// Stores a flow of cs2.exe on `route`, opened by `pkt`. A TCP connection is answered at once.
fn add_cs2(t: &mut FlowTable, pkt: &[u8], route: Route, now: Instant) {
    let key = key_of(pkt);
    let syn = TcpFlags { syn: key.proto == TCP, ..TcpFlags::default() };
    let decision = Decision { route, treatment: Treatment::default(), game: Some(Arc::from("cs2.exe")) };
    t.insert_decision(key, decision, syn, now);
    if key.proto == TCP {
        t.note_reply(key.reversed(), TcpFlags { ack: true, ..syn }, now);
    }
}

#[test]
fn a_game_with_only_tcp_keeps_its_newest_tcp_route() {
    let mut t = FlowTable::new(UDP_IDLE);
    let now = Instant::now();
    add_cs2(&mut t, &syn(58_001, GAME, 443), Route::Tunnel, now);
    assert_eq!(t.game_route("cs2.exe", now), Some(Route::Tunnel));
    add_cs2(&mut t, &syn(58_002, GAME, 443), Route::Direct, now);
    assert_eq!(t.game_route("cs2.exe", now), Some(Route::Direct));
}

#[test]
fn a_game_that_used_udp_takes_its_route_from_udp_only() {
    let mut t = FlowTable::new(UDP_IDLE);
    let t0 = Instant::now();
    // The lobby, then a match.
    add_cs2(&mut t, &syn(58_101, GAME, 443), Route::Tunnel, t0);
    add_cs2(&mut t, &udp(58_102, GAME, 27015), Route::Direct, t0);
    assert_eq!(t.game_route("cs2.exe", t0), Some(Route::Direct));
    // A newer TCP connection does not answer while the UDP flow lives.
    add_cs2(&mut t, &syn(58_103, GAME, 443), Route::Tunnel, t0);
    assert_eq!(t.game_route("cs2.exe", t0), Some(Route::Direct));
}

#[test]
fn an_old_tcp_connection_does_not_hold_the_route_after_a_match() {
    let mut t = FlowTable::new(UDP_IDLE);
    let t0 = Instant::now();
    add_cs2(&mut t, &syn(58_101, GAME, 443), Route::Tunnel, t0);
    add_cs2(&mut t, &udp(58_102, GAME, 27015), Route::Direct, t0);
    add_cs2(&mut t, &syn(58_103, GAME, 443), Route::Tunnel, t0);
    // The match is over, the lobby is not.
    let over = t0 + UDP_IDLE;
    assert_eq!(t.game_route("cs2.exe", over), None);
    assert_eq!(t.len(), 3, "the connections stay known");
    // All flows gone: TCP counts again.
    for port in [58_101, 58_103] {
        t.outbound(key_of(&syn(port, GAME, 443)), TcpFlags { rst: true, ..TcpFlags::default() }, over);
    }
    add_cs2(&mut t, &syn(58_104, GAME, 443), Route::Tunnel, over);
    assert_eq!(t.game_route("cs2.exe", over), Some(Route::Tunnel));
}

#[test]
fn a_connection_that_no_longer_holds_the_route_does_not_keep_the_udp_mark() {
    let mut t = FlowTable::new(UDP_IDLE);
    let t0 = Instant::now();
    add_cs2(&mut t, &udp(58_201, GAME, 27015), Route::Direct, t0);
    // Never answered: in the table for a day, but it holds nothing after a while.
    let decision = Decision { route: Route::Tunnel, treatment: Treatment::default(), game: Some(Arc::from("cs2.exe")) };
    t.insert_decision(key_of(&syn(58_202, GAME, 443)), decision, TcpFlags { syn: true, ..TcpFlags::default() }, t0);
    let later = t0 + UDP_IDLE.max(TCP_UNANSWERED_IDLE);
    assert_eq!(t.game_route("cs2.exe", later), None);
    add_cs2(&mut t, &syn(58_203, GAME, 443), Route::Tunnel, later);
    assert_eq!(t.game_route("cs2.exe", later), Some(Route::Tunnel));
}

// The counted flows against the table itself: whatever happens, `game_route` is the route of the
// newest live flow of the game (of its UDP ones once it used UDP), and exactly the flows that say
// so are counted.
proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, rng_seed: proptest::test_runner::RngSeed::Fixed(43), ..ProptestConfig::default() })]

    #[test]
    fn the_games_route_matches_a_look_at_the_whole_table(ops in proptest::collection::vec((0u8..14, 0u16..12, 0u16..70), 1..120)) {
        let names: [Option<Arc<str>>; 3] = [Some(Arc::from("a.exe")), Some(Arc::from("b.exe")), None];
        let mut t = FlowTable::with_max(8, UDP_IDLE);
        let mut now = Instant::now();
        for (kind, port, secs) in ops {
            let tcp = port % 2 == 0;
            let open = if tcp { syn(port, SITE, 443) } else { udp(port, SITE, 443) };
            let key = key_of(&open);
            let flags = |f: TcpFlags| if tcp { f } else { TcpFlags::default() };
            let none = TcpFlags::default();
            match kind {
                0..=3 => {
                    let game = names[usize::from(port) % 3].clone();
                    let route = if kind % 2 == 0 { Route::Tunnel } else { Route::Direct };
                    let decision = Decision { route, treatment: Treatment::default(), game };
                    t.insert_decision(key, decision, flags(TcpFlags { syn: true, ..none }), now);
                }
                4 | 5 => drop(t.outbound(key, flags(TcpFlags { ack: true, ..none }), now)),
                6 => drop(t.outbound(key, flags(TcpFlags { fin: true, ack: true, ..none }), now)),
                7 => drop(t.outbound(key, flags(TcpFlags { rst: true, ..none }), now)),
                8 | 9 => t.note_reply(key.reversed(), flags(TcpFlags { ack: true, ..none }), now),
                10 => t.note_reply(key.reversed(), flags(TcpFlags { fin: true, ..none }), now),
                11 => t.forget(key, now),
                12 => drop(t.forget_flows(port % 3 == 0, now)),
                _ => t.sweep(now),
            }
            now += Duration::from_secs(u64::from(secs));
            for game in ["a.exe", "b.exe"] {
                let used_udp = t.games.by_game.get(game).is_some_and(|live| live.used_udp);
                let want = t
                    .flows
                    .iter()
                    .filter(|(k, f)| f.game.as_deref() == Some(game) && f.holds_game_route(k.proto, UDP_IDLE, now))
                    .filter(|(k, f)| f.game_seq.is_some() && (k.proto == UDP || !used_udp))
                    .max_by_key(|(_, f)| f.game_seq)
                    .map(|(_, f)| f.route);
                prop_assert_eq!(t.game_route(game, now), want);
            }
            // Every counted flow is in the table and says so, and the other way round.
            let counted: usize = t.games.by_game.values().map(|live| live.flows.len()).sum();
            prop_assert_eq!(counted, t.flows.values().filter(|f| f.game_seq.is_some()).count());
            prop_assert!(t.games.by_game.values().all(|live| !live.flows.is_empty()));
            for (game, live) in &t.games.by_game {
                for (seq, key) in &live.flows {
                    prop_assert!(live.used_udp || key.proto != UDP);
                    let f = t.flows.get(key);
                    prop_assert!(f.is_some_and(|f| f.game_seq == Some(*seq) && f.game.as_ref() == Some(game)));
                }
            }
            // A flow of a game that would hold its route is counted, but for a connection
            // answered only after it was given up.
            for (key, f) in &t.flows {
                if f.game.is_some() && f.game_seq.is_none() && f.holds_game_route(key.proto, UDP_IDLE, now) {
                    prop_assert!(key.proto == TCP && (f.replied || !f.syn_only));
                }
            }
        }
    }
}
