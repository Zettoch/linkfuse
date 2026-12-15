use super::wire::{self, CLASS_IN, TYPE_A, TYPE_AAAA, TYPE_CNAME, rcode};
use super::*;
use linkfuse_core::config::{TunnelConfig, TunnelMode};
use linkfuse_core::tunnel_rules::TunnelRules;
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---- message builders (tests only; uncompressed names unless said otherwise) ----

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        out.push(u8::try_from(label.len()).expect("short label"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    q.extend_from_slice(&encode_name(name));
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    q
}

#[derive(Clone)]
enum Rec {
    A(&'static str, Ipv4Addr, u32),
    Aaaa(&'static str, Ipv6Addr, u32),
    Cname(&'static str, &'static str, u32),
}

/// An answer to `q` with `rc` and the answer records `recs`; `soa_ttl` adds one SOA record to
/// the authority section.
fn reply_full(q: &[u8], rc: u8, recs: &[Rec], soa_ttl: Option<u32>) -> Vec<u8> {
    let qend = question_end(q);
    let mut r = Vec::new();
    r.extend_from_slice(&q[..2]);
    r.extend_from_slice(&(0x8180u16 | u16::from(rc)).to_be_bytes()); // QR RD RA
    r.extend_from_slice(&[0, 1]);
    r.extend_from_slice(&u16::try_from(recs.len()).expect("few").to_be_bytes());
    r.extend_from_slice(&u16::from(soa_ttl.is_some()).to_be_bytes());
    r.extend_from_slice(&[0, 0]);
    r.extend_from_slice(&q[12..qend]);
    for rec in recs {
        let (name, rtype, ttl, rdata) = match rec {
            Rec::A(n, ip, ttl) => (*n, TYPE_A, *ttl, ip.octets().to_vec()),
            Rec::Aaaa(n, ip, ttl) => (*n, TYPE_AAAA, *ttl, ip.octets().to_vec()),
            Rec::Cname(n, target, ttl) => (*n, TYPE_CNAME, *ttl, encode_name(target)),
        };
        push_record(&mut r, &encode_name(name), rtype, ttl, &rdata);
    }
    if let Some(ttl) = soa_ttl {
        let mut soa = encode_name("ns.example");
        soa.extend_from_slice(&encode_name("admin.example"));
        soa.extend_from_slice(&[0; 20]);
        push_record(&mut r, &encode_name("example"), 6, ttl, &soa);
    }
    r
}

fn reply(q: &[u8], recs: &[Rec]) -> Vec<u8> {
    reply_full(q, rcode::NOERROR, recs, None)
}

fn push_record(r: &mut Vec<u8>, name: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) {
    r.extend_from_slice(name);
    r.extend_from_slice(&rtype.to_be_bytes());
    r.extend_from_slice(&CLASS_IN.to_be_bytes());
    r.extend_from_slice(&ttl.to_be_bytes());
    r.extend_from_slice(&u16::try_from(rdata.len()).expect("short").to_be_bytes());
    r.extend_from_slice(rdata);
}

fn question_end(q: &[u8]) -> usize {
    let mut p = 12;
    while q[p] != 0 {
        p += 1 + usize::from(q[p]);
    }
    p + 5
}

fn id_of(m: &[u8]) -> u16 {
    u16::from_be_bytes([m[0], m[1]])
}

fn rcode_of(m: &[u8]) -> u8 {
    m[3] & 0x0f
}

/// The A addresses in the answer section, in order.
fn a_records(m: &[u8]) -> Vec<Ipv4Addr> {
    let parsed = wire::parse_message(m).expect("parses");
    parsed
        .records
        .iter()
        .filter(|r| r.section == wire::Section::Answer && r.rtype == TYPE_A)
        .map(|r| {
            let d = &m[r.rdata.clone()];
            Ipv4Addr::new(d[0], d[1], d[2], d[3])
        })
        .collect()
}

fn ttls(m: &[u8]) -> Vec<u32> {
    wire::parse_message(m).expect("parses").records.iter().map(|r| r.ttl).collect()
}

// ---- fake upstreams ----

#[derive(Clone)]
enum Behaviour {
    /// Answer with these records (the reply copies the upstream query's id and question).
    Answer(Vec<Rec>),
    /// Answer with a fixed rcode and no records.
    Rcode(u8),
    Fail,
    /// Never answer (the service's timeout must end the wait).
    Hang,
    /// Exactly these bytes as the "answer".
    Raw(Vec<u8>),
    /// A good answer, but with another id.
    WrongId,
}

struct Fake {
    behaviour: Mutex<Behaviour>,
    /// (local address for direct, server) per query.
    calls: Mutex<Vec<(Option<Ipv4Addr>, Ipv4Addr)>>,
    /// Per server: a behaviour that overrides the default.
    per_server: Mutex<Vec<(Ipv4Addr, Behaviour)>>,
}

impl Fake {
    fn new(b: Behaviour) -> Arc<Fake> {
        Arc::new(Fake { behaviour: Mutex::new(b), calls: Mutex::new(Vec::new()), per_server: Mutex::new(Vec::new()) })
    }

    fn set(&self, b: Behaviour) {
        *self.behaviour.lock().expect("lock") = b;
    }

    fn for_server(&self, server: Ipv4Addr, b: Behaviour) {
        self.per_server.lock().expect("lock").push((server, b));
    }

    fn calls(&self) -> Vec<(Option<Ipv4Addr>, Ipv4Addr)> {
        self.calls.lock().expect("lock").clone()
    }

    async fn run(&self, local: Option<Ipv4Addr>, server: Ipv4Addr, q: &[u8]) -> io::Result<Vec<u8>> {
        self.calls.lock().expect("lock").push((local, server));
        let special = self.per_server.lock().expect("lock").iter().find(|(s, _)| *s == server).map(|(_, b)| b.clone());
        let b = special.unwrap_or_else(|| self.behaviour.lock().expect("lock").clone());
        match b {
            Behaviour::Answer(recs) => Ok(reply(q, &recs)),
            Behaviour::Rcode(rc) => Ok(reply_full(q, rc, &[], None)),
            Behaviour::Fail => Err(io::Error::other("no answer")),
            Behaviour::Hang => std::future::pending().await,
            Behaviour::Raw(bytes) => Ok(bytes),
            Behaviour::WrongId => {
                let mut r = reply(q, &[Rec::A("x.test", Ipv4Addr::new(9, 9, 9, 9), 60)]);
                r[0] ^= 0xff;
                Ok(r)
            }
        }
    }
}

struct FakeDirect(Arc<Fake>);
impl DirectUpstream for FakeDirect {
    fn query<'a>(&'a self, local: Ipv4Addr, server: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
        Box::pin(self.0.run(Some(local), server, q))
    }
}

struct FakeTunnel(Arc<Fake>);
impl TunnelUpstream for FakeTunnel {
    fn query<'a>(&'a self, server: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
        Box::pin(self.0.run(None, server, q))
    }
}

const LINK_LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const CDN_ID: Ipv4Addr = Ipv4Addr::new(103, 10, 0, 1);
const CDN_SG: Ipv4Addr = Ipv4Addr::new(104, 16, 0, 1);

fn link() -> LinkDns {
    LinkDns { local: LINK_LOCAL, servers: vec![IpAddr::V4(ROUTER)] }
}

struct Setup {
    service: DnsService,
    direct: Arc<Fake>,
    tunnel: Arc<Fake>,
    table: Arc<DomainTable>,
    up: Arc<AtomicBool>,
    rules: Arc<LiveRules>,
}

fn rules_for(mode: TunnelMode, domains: &[&str]) -> TunnelRules {
    TunnelRules::new(&TunnelConfig {
        mode,
        domains: domains.iter().map(|d| d.to_string()).collect(),
        ..TunnelConfig::default()
    }, &Default::default(), &Default::default())
}

fn setup(mode: TunnelMode, domains: &[&str]) -> Setup {
    let direct = Fake::new(Behaviour::Answer(vec![Rec::A("example.com", CDN_ID, 300)]));
    let tunnel = Fake::new(Behaviour::Answer(vec![Rec::A("example.com", CDN_SG, 300)]));
    let table = Arc::new(DomainTable::new());
    let up = Arc::new(AtomicBool::new(true));
    let rules = Arc::new(LiveRules::new(rules_for(mode, domains)));
    let up_flag = up.clone();
    let service = DnsService::new(
        rules.clone(),
        table.clone(),
        Arc::new(FakeDirect(direct.clone())),
        Arc::new(FakeTunnel(tunnel.clone())),
        Arc::new(move || up_flag.load(Ordering::Relaxed)),
    );
    Setup { service, direct, tunnel, table, up, rules }
}

fn bank_setup() -> Setup {
    setup(TunnelMode::AllExcept, &["klikbca.com", "*.klikbca.com"])
}

// ---- the service ----

#[tokio::test(start_paused = true)]
async fn answers_are_recorded_ip_to_domain() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Answer(vec![
        Rec::A("www.example.com", CDN_SG, 300),
        Rec::A("www.example.com", Ipv4Addr::new(104, 16, 0, 2), 300),
    ]));
    let out = s.service.answer(&query(7, "WWW.Example.com", TYPE_A), &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::NOERROR);
    assert_eq!(a_records(&out), [CDN_SG, Ipv4Addr::new(104, 16, 0, 2)]);
    assert_eq!(names_of(&s.table, CDN_SG), ["www.example.com"], "stored lower-case");
    assert_eq!(names_of(&s.table, Ipv4Addr::new(104, 16, 0, 2)), ["www.example.com"]);
    assert_eq!(names_of(&s.table, CDN_ID), Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn aaaa_answers_are_not_recorded() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Answer(vec![Rec::Aaaa("example.com", "2001:db8::1".parse().expect("ip"), 300)]));
    let out = s.service.answer(&query(8, "example.com", TYPE_AAAA), &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::NOERROR);
    assert_eq!(s.tunnel.calls().len(), 1, "AAAA goes the same way as A");
    assert!(s.table.is_empty());
}

#[tokio::test(start_paused = true)]
async fn listed_direct_domain_uses_link_dns() {
    let s = bank_setup();
    s.direct.set(Behaviour::Answer(vec![Rec::A("ibank.klikbca.com", CDN_ID, 60)]));
    let out = s.service.answer(&query(1, "ibank.klikbca.com", TYPE_A), &link(), None).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    assert_eq!(s.direct.calls(), [(Some(LINK_LOCAL), ROUTER)], "asked the link's own DNS, from the link");
    assert!(s.tunnel.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_link_without_dns_servers_asks_1111_over_the_link() {
    let s = bank_setup();
    let no_dns = LinkDns {
        local: LINK_LOCAL,
        // Only addresses that can't be used from the link's IPv4 address.
        servers: vec!["fe80::1".parse().expect("ip"), IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V4(ADAPTER_DNS)],
    };
    s.service.answer(&query(1, "klikbca.com", TYPE_A), &no_dns, None).await;
    assert_eq!(s.direct.calls(), [(Some(LINK_LOCAL), Ipv4Addr::new(1, 1, 1, 1))]);
}

#[tokio::test(start_paused = true)]
async fn other_names_use_tunnel_upstream() {
    let s = bank_setup();
    let out = s.service.answer(&query(2, "example.com", TYPE_A), &link(), None).await;
    assert_eq!(a_records(&out), [CDN_SG]);
    assert_eq!(s.tunnel.calls(), [(None, TUNNEL_UPSTREAMS[0])]);
    assert!(s.direct.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn second_tunnel_upstream_is_tried_when_the_first_fails() {
    let s = bank_setup();
    s.tunnel.for_server(TUNNEL_UPSTREAMS[0], Behaviour::Hang);
    let out = s.service.answer(&query(2, "example.com", TYPE_A), &link(), None).await;
    assert_eq!(a_records(&out), [CDN_SG]);
    assert_eq!(s.tunnel.calls(), [(None, TUNNEL_UPSTREAMS[0]), (None, TUNNEL_UPSTREAMS[1])]);
    assert!(s.direct.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn mode_off_and_only_listed_send_unlisted_names_direct() {
    let off = setup(TunnelMode::Off, &[]);
    off.service.answer(&query(3, "example.com", TYPE_A), &link(), None).await;
    assert_eq!(off.direct.calls().len(), 1);
    assert!(off.tunnel.calls().is_empty());

    let only = setup(TunnelMode::OnlyListed, &["*.netflix.com"]);
    only.service.answer(&query(3, "example.com", TYPE_A), &link(), None).await;
    only.service.answer(&query(4, "www.netflix.com", TYPE_A), &link(), None).await;
    assert_eq!(only.direct.calls().len(), 1);
    assert_eq!(only.tunnel.calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn direct_upstream_used_when_tunnel_unavailable() {
    // Review Focus 5: a listed-direct name (and any other name) while the tunnel is down.
    let s = bank_setup();
    s.up.store(false, Ordering::Relaxed);
    s.tunnel.set(Behaviour::Hang); // must never be asked
    let start = tokio::time::Instant::now();
    let out = s.service.answer(&query(5, "klikbca.com", TYPE_A), &link(), None).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    let out = s.service.answer(&query(6, "example.com", TYPE_A), &link(), None).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    assert!(start.elapsed() < Duration::from_secs(1), "no tunnel timeout waited: {:?}", start.elapsed());
    assert!(s.tunnel.calls().is_empty());
    assert_eq!(s.direct.calls().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn tunnel_upstream_failure_falls_back_to_direct() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Hang);
    let start = tokio::time::Instant::now();
    let out = s.service.answer(&query(9, "example.com", TYPE_A), &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::NOERROR);
    assert_eq!(a_records(&out), [CDN_ID], "answered by the link's DNS");
    assert_eq!(s.tunnel.calls().len(), 2, "both tunnel upstreams tried first");
    assert_eq!(s.direct.calls(), [(Some(LINK_LOCAL), ROUTER)]);
    assert!(start.elapsed() <= Duration::from_secs(3), "bounded: {:?}", start.elapsed());

    // Upstreams that answer with an error: the same.
    let s = bank_setup();
    s.tunnel.set(Behaviour::Rcode(rcode::SERVFAIL));
    let out = s.service.answer(&query(10, "example.com", TYPE_A), &link(), None).await;
    assert_eq!(a_records(&out), [CDN_ID]);
}

#[tokio::test(start_paused = true)]
async fn everything_failing_gives_servfail_in_bounded_time() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Hang);
    s.direct.set(Behaviour::Hang);
    let start = tokio::time::Instant::now();
    let q = query(0x4242, "example.com", TYPE_A);
    let out = s.service.answer(&q, &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::SERVFAIL);
    assert_eq!(id_of(&out), 0x4242);
    assert_eq!(&out[12..], &q[12..], "the question is echoed");
    assert!(start.elapsed() <= Duration::from_millis(3100), "{:?}", start.elapsed());
    // A failure is not cached.
    s.direct.set(Behaviour::Answer(vec![Rec::A("example.com", CDN_ID, 60)]));
    s.up.store(false, Ordering::Relaxed);
    let out = s.service.answer(&q, &link(), None).await;
    assert_eq!(a_records(&out), [CDN_ID]);
}

#[tokio::test(start_paused = true)]
async fn upstream_answers_that_do_not_match_are_refused() {
    let s = bank_setup();
    s.up.store(false, Ordering::Relaxed);
    let other_question = reply(&query(1, "other.test", TYPE_A), &[Rec::A("other.test", CDN_SG, 60)]);
    for bad in [Behaviour::WrongId, Behaviour::Raw(other_question), Behaviour::Raw(vec![1, 2, 3]), Behaviour::Raw(Vec::new())] {
        s.direct.set(bad);
        let out = s.service.answer(&query(77, "example.com", TYPE_A), &link(), None).await;
        assert_eq!(rcode_of(&out), rcode::SERVFAIL);
        assert_eq!(id_of(&out), 77);
    }
    assert!(s.table.is_empty(), "nothing recorded from a bad answer");
}

#[tokio::test(start_paused = true)]
async fn reply_id_matches_query() {
    let s = bank_setup();
    for id in [0u16, 1, 0x8000, 0xffff] {
        let q = query(id, "example.com", TYPE_A);
        let out = s.service.answer(&q, &link(), None).await;
        assert_eq!(id_of(&out), id, "fresh answer");
        assert_eq!(&out[12..question_end(&out)], &q[12..question_end(&q)]);
    }
    // All but the first came from the cache, still with the asker's id.
    assert_eq!(s.tunnel.calls().len(), 1);
    // The question comes back as the asker wrote it, even when the cache holds another case.
    let q = query(0x1234, "EXAMPLE.COM", TYPE_A);
    let out = s.service.answer(&q, &link(), None).await;
    assert_eq!(id_of(&out), 0x1234);
    assert_eq!(&out[12..question_end(&out)], &q[12..question_end(&q)]);
    // Error replies too.
    let mut bad_class = query(0xabcd, "example.com", TYPE_A);
    let n = bad_class.len();
    bad_class[n - 1] = 3; // class CH
    let out = s.service.answer(&bad_class, &link(), None).await;
    assert_eq!((id_of(&out), rcode_of(&out)), (0xabcd, rcode::NOTIMP));
}

#[tokio::test(start_paused = true)]
async fn only_one_question_of_class_in_is_forwarded() {
    let s = bank_setup();
    let mut two = query(5, "example.com", TYPE_A);
    two[5] = 2; // QDCOUNT 2
    let mut with_answer = query(6, "example.com", TYPE_A);
    with_answer[7] = 1; // ANCOUNT 1
    let mut none = query(7, "example.com", TYPE_A);
    none[5] = 0;
    for q in [two, with_answer, none] {
        let out = s.service.answer(&q, &link(), None).await;
        assert_eq!(rcode_of(&out), rcode::FORMERR, "{q:?}");
        assert_eq!(id_of(&out), id_of(&q));
        assert_ne!(out[2] & 0x80, 0, "QR set");
    }
    let mut notify = query(8, "example.com", TYPE_A);
    notify[2] |= 4 << 3; // opcode NOTIFY
    assert_eq!(rcode_of(&s.service.answer(&notify, &link(), None).await), rcode::NOTIMP);
    let mut too_long = query(9, "example.com", TYPE_A);
    too_long.resize(wire::MAX_QUERY + 1, 0);
    assert_eq!(rcode_of(&s.service.answer(&too_long, &link(), None).await), rcode::FORMERR);
    // Too short for an id, or a reply: nothing to answer.
    assert!(s.service.answer(&[1], &link(), None).await.is_empty());
    assert!(s.service.answer(&reply(&query(1, "a.test", TYPE_A), &[]), &link(), None).await.is_empty());
    // A header alone (an id but no question): FORMERR with that id.
    let out = s.service.answer(&query(0x0102, "x.test", TYPE_A)[..12], &link(), None).await;
    assert_eq!((id_of(&out), rcode_of(&out)), (0x0102, rcode::FORMERR));
    assert!(s.tunnel.calls().is_empty() && s.direct.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn cname_answers_record_the_asked_name() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Answer(vec![
        Rec::Cname("www.example.com", "www.example.com.cdn.net", 300),
        Rec::Cname("www.example.com.cdn.net", "edge7.cdn.net", 300),
        Rec::A("edge7.cdn.net", CDN_SG, 20),
        // Not part of the chain: not recorded.
        Rec::A("unrelated.net", Ipv4Addr::new(5, 5, 5, 5), 300),
    ]));
    s.service.answer(&query(1, "www.example.com", TYPE_A), &link(), None).await;
    assert_eq!(names_of(&s.table, CDN_SG), ["www.example.com"]);
    assert_eq!(names_of(&s.table, Ipv4Addr::new(5, 5, 5, 5)), Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn compressed_cname_chain_is_followed() {
    // Hand-made answer with compression pointers, as real servers send it.
    let s = bank_setup();
    let q = query(0, "a.example.com", TYPE_A);
    let mut r = reply_full(&q, 0, &[], None);
    r[7] = 2; // ANCOUNT 2
    // CNAME a.example.com (ptr to 12) -> b.(ptr to "example.com" at 14)
    let cname_rdata = [1, b'b', 0xc0, 14];
    push_record(&mut r, &[0xc0, 12], TYPE_CNAME, 60, &cname_rdata);
    let target_at = r.len() - cname_rdata.len();
    push_record(&mut r, &[0xc0, u8::try_from(target_at).expect("small")], TYPE_A, 60, &CDN_SG.octets());
    // Answer through a fake that only patches in the id the service used.
    struct Patch(Vec<u8>);
    impl TunnelUpstream for Patch {
        fn query<'a>(&'a self, _s: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
            let mut r = self.0.clone();
            r[..2].copy_from_slice(&q[..2]);
            Box::pin(async move { Ok(r) })
        }
    }
    let service = DnsService::new(
        s.rules.clone(),
        s.table.clone(),
        Arc::new(FakeDirect(s.direct.clone())),
        Arc::new(Patch(r)),
        Arc::new(|| true),
    );
    let out = service.answer(&q, &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::NOERROR);
    assert_eq!(names_of(&s.table, CDN_SG), ["a.example.com"]);
}

#[tokio::test(start_paused = true)]
async fn cache_answers_count_down_and_expire() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Answer(vec![Rec::A("example.com", CDN_SG, 100)]));
    let q = query(1, "example.com", TYPE_A);
    s.service.answer(&q, &link(), None).await;
    tokio::time::advance(Duration::from_secs(40)).await;
    let out = s.service.answer(&q, &link(), None).await;
    assert_eq!(ttls(&out), [60], "the TTL counts down in cached answers");
    assert_eq!(s.tunnel.calls().len(), 1);
    tokio::time::advance(Duration::from_secs(61)).await;
    s.service.answer(&q, &link(), None).await;
    assert_eq!(s.tunnel.calls().len(), 2, "expired: asked again");
    // Direct and tunnel answers are kept apart.
    s.up.store(false, Ordering::Relaxed);
    let out = s.service.answer(&q, &link(), None).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    assert_eq!(s.direct.calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn cache_ttl_is_capped_and_negative_answers_kept_briefly() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Answer(vec![Rec::A("example.com", CDN_SG, 86_400)]));
    let q = query(1, "example.com", TYPE_A);
    s.service.answer(&q, &link(), None).await;
    tokio::time::advance(CACHE_TTL_MAX + Duration::from_secs(1)).await;
    s.service.answer(&q, &link(), None).await;
    assert_eq!(s.tunnel.calls().len(), 2, "kept at most an hour");

    let s = bank_setup();
    let q = query(1, "nothing.example.com", TYPE_A);
    struct Nx;
    impl TunnelUpstream for Nx {
        fn query<'a>(&'a self, _s: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
            let r = reply_full(q, rcode::NXDOMAIN, &[], Some(3600));
            Box::pin(async move { Ok(r) })
        }
    }
    let service = DnsService::new(s.rules.clone(), s.table.clone(), Arc::new(FakeDirect(s.direct.clone())), Arc::new(Nx), Arc::new(|| true));
    let out = service.answer(&q, &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::NXDOMAIN);
    assert_eq!(service.cache_len(), 1, "negative answer cached");
    tokio::time::advance(NEGATIVE_TTL_MAX + Duration::from_secs(1)).await;
    assert!(service.cached(&q).is_none(), "but for at most {NEGATIVE_TTL_MAX:?}");
}

#[tokio::test(start_paused = true)]
async fn cache_is_bounded() {
    let s = bank_setup();
    s.up.store(false, Ordering::Relaxed);
    s.direct.set(Behaviour::Answer(vec![Rec::A("x.test", CDN_ID, 600)]));
    for i in 0..CACHE_MAX + 100 {
        let q = query(1, &format!("n{i}.example.com"), TYPE_A);
        s.service.answer(&q, &link(), None).await;
        if i == 10 {
            tokio::time::advance(Duration::from_secs(1)).await;
        }
    }
    assert_eq!(s.service.cache_len(), CACHE_MAX);
    // The newest is kept; one of the oldest went.
    assert!(s.service.cached(&query(1, &format!("n{}.example.com", CACHE_MAX + 99), TYPE_A)).is_some());
    assert!(s.service.cached(&query(1, "n0.example.com", TYPE_A)).is_none());
}

#[tokio::test(start_paused = true)]
async fn big_answers_are_not_cached_and_huge_ones_refused() {
    let s = bank_setup();
    // 70 A records: more than the service looks at.
    let many: Vec<Rec> = (0..70u8).map(|i| Rec::A("example.com", Ipv4Addr::new(10, 0, 0, i), 60)).collect();
    s.tunnel.set(Behaviour::Answer(many));
    let q = query(1, "example.com", TYPE_A);
    let out = s.service.answer(&q, &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::NOERROR, "passed on");
    assert_eq!(s.service.cache_len(), 0, "not cached");
    let mut huge = reply(&q, &[]);
    huge.resize(wire::MAX_ANSWER + 1, 0);
    s.tunnel.set(Behaviour::Raw(huge));
    s.up.store(true, Ordering::Relaxed);
    s.direct.set(Behaviour::Fail);
    let out = s.service.answer(&query(2, "big.example.com", TYPE_A), &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::SERVFAIL);
}

#[tokio::test(start_paused = true)]
async fn doh_endpoints_refused_only_with_domain_rules() {
    let names = [
        "dns.google",
        "DNS.Google.",
        "cloudflare-dns.com",
        "chrome.cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "one.one.one.one",
        "dns.quad9.net",
        "doh.opendns.com",
        "use-application-dns.net",
    ];
    let with_rules = bank_setup();
    for name in names {
        let out = with_rules.service.answer(&query(3, name, TYPE_A), &link(), None).await;
        assert_eq!(rcode_of(&out), rcode::NXDOMAIN, "{name}");
        assert_eq!(id_of(&out), 3);
    }
    assert!(with_rules.tunnel.calls().is_empty() && with_rules.direct.calls().is_empty());
    // Look-alikes are not refused.
    for name in ["notdns.google.com", "xcloudflare-dns.com", "google.com"] {
        let out = with_rules.service.answer(&query(3, name, TYPE_A), &link(), None).await;
        assert_eq!(rcode_of(&out), rcode::NOERROR, "{name}");
    }
    // No domain rules (only apps, or mode off): answered normally.
    for s in [setup(TunnelMode::AllExcept, &[]), setup(TunnelMode::Off, &["klikbca.com"])] {
        for name in names {
            let out = s.service.answer(&query(4, name, TYPE_A), &link(), None).await;
            assert_eq!(rcode_of(&out), rcode::NOERROR, "{name}");
        }
    }
    // Rules change live.
    let s = setup(TunnelMode::AllExcept, &[]);
    assert_eq!(rcode_of(&s.service.answer(&query(5, "dns.google", TYPE_A), &link(), None).await), rcode::NOERROR);
    s.rules.replace(rules_for(TunnelMode::AllExcept, &["klikbca.com"]));
    assert_eq!(rcode_of(&s.service.answer(&query(5, "dns.google", TYPE_A), &link(), None).await), rcode::NXDOMAIN);
}

#[test]
fn doh_endpoint_addresses() {
    for ip in [
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
        "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe",
        "2620:fe::9", "2620:119:35::35", "2620:119:53::53",
    ] {
        let ip: IpAddr = ip.parse().expect("ip");
        assert!(is_doh_endpoint(ip, 443) && is_doh_endpoint(ip, 853), "{ip}");
        assert!(!is_doh_endpoint(ip, 53) && !is_doh_endpoint(ip, 80), "{ip}");
    }
    assert!(!is_doh_endpoint("8.8.8.9".parse().expect("ip"), 443));
    assert!(!is_doh_endpoint("192.168.1.1".parse().expect("ip"), 443));
}

#[test]
fn domain_table_ttl_is_clamped_and_bounded() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().expect("runtime");
    rt.block_on(async {
        let t = DomainTable::new();
        let a = Ipv4Addr::new(203, 0, 113, 4);
        let b = Ipv4Addr::new(203, 0, 113, 5);
        t.record(a, "Short.Example.", Duration::from_secs(1));
        t.record(b, "long.example", Duration::from_secs(86_400));
        assert_eq!(names_of(&t, a), ["short.example"]);
        tokio::time::advance(DOMAIN_TTL_MIN - Duration::from_secs(1)).await;
        assert!(!t.lookup(a).is_empty(), "kept at least {DOMAIN_TTL_MIN:?}");
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(t.lookup(a).is_empty());
        tokio::time::advance(DOMAIN_TTL_MAX - DOMAIN_TTL_MIN).await;
        assert!(t.lookup(b).is_empty(), "kept at most {DOMAIN_TTL_MAX:?}");

        // Bounded: the oldest go first.
        let t = DomainTable::new();
        for i in 0..DOMAIN_TABLE_MAX as u32 + 50 {
            t.record(Ipv4Addr::from(0x0a00_0000 + i), "n.example", Duration::from_secs(60 + u64::from(i)));
        }
        assert_eq!(t.len(), DOMAIN_TABLE_MAX);
        assert!(t.lookup(Ipv4Addr::from(0x0a00_0000)).is_empty());
        assert!(!t.lookup(Ipv4Addr::from(0x0a00_0000 + DOMAIN_TABLE_MAX as u32 + 49)).is_empty());
        // An address that was dropped can be recorded again.
        t.record(Ipv4Addr::from(0x0a00_0005), "other.example", Duration::from_secs(60));
        assert_eq!(names_of(&t, Ipv4Addr::from(0x0a00_0005)), ["other.example"]);
        assert_eq!(t.len(), DOMAIN_TABLE_MAX);
        // Expired entries make room before anything live is dropped.
        tokio::time::advance(Duration::from_secs(3600)).await;
        t.record(Ipv4Addr::new(9, 9, 9, 9), "new.example", Duration::from_secs(60));
        assert_eq!(t.len(), 1);
        // Empty names are ignored.
        t.record(Ipv4Addr::new(9, 9, 9, 8), ".", Duration::from_secs(60));
        assert!(t.lookup(Ipv4Addr::new(9, 9, 9, 8)).is_empty());
    });
}

// ---- untrusted bytes ----

fn run_answer(service: &DnsService, q: &[u8]) -> Vec<u8> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().expect("runtime");
    rt.block_on(service.answer(q, &link(), None))
}

fn check_reply(q: &[u8], out: &[u8]) {
    if q.len() < 12 || q[2] & 0x80 != 0 {
        assert!(out.is_empty());
        return;
    }
    assert!(out.len() >= 12, "always a reply");
    assert!(out.len() <= wire::MAX_ANSWER);
    assert_eq!(&out[..2], &q[..2], "with the query's id");
    assert_ne!(out[2] & 0x80, 0, "QR set");
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, ..ProptestConfig::default() })]

    #[test]
    fn malformed_queries_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let s = bank_setup();
        let out = run_answer(&s.service, &bytes);
        check_reply(&bytes, &out);
        // Also as a corrupted real query.
        let mut q = query(1, "www.example.com", TYPE_A);
        for (i, b) in bytes.iter().take(8).enumerate() {
            let at = usize::from(*b) % q.len();
            q[at] = bytes.get(i + 8).copied().unwrap_or(*b);
        }
        let out = run_answer(&s.service, &q);
        check_reply(&q, &out);
    }

    #[test]
    fn malformed_upstream_answers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..700), keep in 0usize..40) {
        let s = bank_setup();
        // A real answer whose tail is replaced by random bytes, with the right id.
        let q = query(1, "www.example.com", TYPE_A);
        struct Mangled(Vec<u8>, usize);
        impl TunnelUpstream for Mangled {
            fn query<'a>(&'a self, _s: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
                let mut r = reply(q, &[Rec::Cname("www.example.com", "e.cdn.net", 60), Rec::A("e.cdn.net", CDN_SG, 60)]);
                let cut = (question_end(q) + self.1).min(r.len());
                r.truncate(cut);
                r.extend_from_slice(&self.0);
                Box::pin(async move { Ok(r) })
            }
        }
        let service = DnsService::new(s.rules.clone(), s.table.clone(), Arc::new(FakeDirect(s.direct.clone())), Arc::new(Mangled(bytes.clone(), keep)), Arc::new(|| true));
        let out = run_answer(&service, &q);
        check_reply(&q, &out);
        // And the parser on its own.
        let _ = wire::parse_message(&bytes);
    }
}

#[test]
fn name_compression_loops_are_refused() {
    // A pointer to itself, and two pointers to each other.
    let mut m = query(1, "a.test", TYPE_A);
    m.truncate(12);
    m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    assert!(wire::parse_message(&m).is_err());
    let mut m = query(1, "a.test", TYPE_A);
    m.truncate(12);
    m.extend_from_slice(&[1, b'a', 0xc0, 12, 0, 1, 0, 1]);
    assert!(wire::parse_message(&m).is_err());
    // A name longer than 255 bytes.
    let long = ["a"; 130].join(".");
    let m = query(1, &long, TYPE_A);
    assert!(wire::parse_message(&m).is_err());
}

// ---- the real direct upstream, against local servers on the loopback ----

#[tokio::test]
async fn udp_direct_asks_from_the_link_address_and_checks_the_id() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = server.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 600];
        let (n, from) = server.recv_from(&mut buf).await.expect("recv");
        let q = buf[..n].to_vec();
        // First a reply with the wrong id (ignored), then the right one.
        let mut wrong = reply(&q, &[Rec::A("example.com", CDN_SG, 60)]);
        wrong[0] ^= 1;
        server.send_to(&wrong, from).await.expect("send");
        server.send_to(&reply(&q, &[Rec::A("example.com", CDN_ID, 60)]), from).await.expect("send");
        from
    });
    let up = UdpDirect::with_port(port);
    let q = query(0x5151, "example.com", TYPE_A);
    let answer = up.query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &q, Duration::from_secs(5)).await.expect("answer");
    assert_eq!(id_of(&answer), 0x5151);
    assert_eq!(a_records(&answer), [CDN_ID]);
    let from = task.await.expect("server");
    assert_eq!(from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST), "sent from the given address");
}

#[tokio::test]
async fn udp_direct_times_out() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let up = UdpDirect::with_port(silent.local_addr().expect("addr").port());
    let q = query(1, "example.com", TYPE_A);
    let start = std::time::Instant::now();
    let r = up.query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &q, Duration::from_millis(200)).await;
    assert!(r.is_err());
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn udp_direct_retries_over_tcp_when_truncated() {
    // The same port number for UDP and TCP on the loopback.
    let (udp, tcp) = loop {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let port = udp.local_addr().expect("addr").port();
        if let Ok(tcp) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            break (udp, tcp);
        }
    };
    let port = udp.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let mut buf = [0u8; 600];
        let (n, from) = udp.recv_from(&mut buf).await.expect("recv");
        let mut tc = reply(&buf[..n], &[]);
        tc[2] |= 0x02; // TC
        udp.send_to(&tc, from).await.expect("send");
    });
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut conn, _) = tcp.accept().await.expect("accept");
        let len = conn.read_u16().await.expect("len");
        let mut q = vec![0; usize::from(len)];
        conn.read_exact(&mut q).await.expect("query");
        let full = reply(&q, &[Rec::A("example.com", CDN_ID, 60), Rec::A("example.com", CDN_SG, 60)]);
        conn.write_u16(u16::try_from(full.len()).expect("short")).await.expect("write");
        conn.write_all(&full).await.expect("write");
    });
    let up = UdpDirect::with_port(port);
    let q = query(9, "example.com", TYPE_A);
    let answer = up.query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &q, Duration::from_secs(5)).await.expect("answer");
    assert_eq!(a_records(&answer), [CDN_ID, CDN_SG]);
    assert_eq!(answer[2] & 0x02, 0, "the full answer");
}

// ======================================================================================
// Tester additions: hostile input, mismatched answers, routing, cache, table, DoH.
// ======================================================================================

fn raw_msg(id: u16, flags: u16, counts: [u16; 4], body: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&flags.to_be_bytes());
    for c in counts {
        m.extend_from_slice(&c.to_be_bytes());
    }
    m.extend_from_slice(body);
    m
}

/// A setup where any upstream question fails, so a hostile query that slips through to the
/// upstreams shows up as SERVFAIL (not FORMERR) and as a recorded call.
fn failing_setup() -> Setup {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Fail);
    s.direct.set(Behaviour::Fail);
    s
}

#[tokio::test(start_paused = true)]
async fn hostile_queries_get_formerr_with_the_id_and_reach_no_upstream() {
    let a_in = [0, 1, 0, 1]; // qtype A, class IN
    let long_label = |n: usize| {
        let mut v = vec![u8::try_from(n).expect("short")];
        v.extend(std::iter::repeat_n(b'a', n));
        v
    };
    let mut over_255 = Vec::new();
    for _ in 0..4 {
        over_255.extend(long_label(63)); // 4 * 64 = 256 bytes, plus the zero
    }
    over_255.push(0);
    over_255.extend_from_slice(&a_in);
    let mut many_labels = Vec::new();
    for _ in 0..130 {
        many_labels.extend_from_slice(&[1, b'a']);
    }
    many_labels.push(0);
    many_labels.extend_from_slice(&a_in);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("pointer to itself", raw_msg(0x1111, 0x0100, [1, 0, 0, 0], &[[0xc0, 12].as_slice(), &a_in].concat())),
        ("forward pointer", raw_msg(0x1112, 0x0100, [1, 0, 0, 0], &[[0xc0, 0x30].as_slice(), &a_in].concat())),
        ("pointer past the message", raw_msg(0x1113, 0x0100, [1, 0, 0, 0], &[[0xff, 0xff].as_slice(), &a_in].concat())),
        ("pointer cut short", raw_msg(0x1114, 0x0100, [1, 0, 0, 0], &[0xc0])),
        ("label runs past the end", raw_msg(0x1115, 0x0100, [1, 0, 0, 0], &[63, b'a', b'b'])),
        ("name without the final zero", raw_msg(0x1116, 0x0100, [1, 0, 0, 0], &[1, b'a'])),
        ("name over 255 bytes (4 long labels)", raw_msg(0x1117, 0x0100, [1, 0, 0, 0], &over_255)),
        ("name over 255 bytes (130 labels)", raw_msg(0x1118, 0x0100, [1, 0, 0, 0], &many_labels)),
        ("old label type 01", raw_msg(0x1119, 0x0100, [1, 0, 0, 0], &[0x41, b'a', 0, 0, 1, 0, 1])),
        ("old label type 10", raw_msg(0x111a, 0x0100, [1, 0, 0, 0], &[0x81, b'a', 0, 0, 1, 0, 1])),
        ("no qtype and class", raw_msg(0x111b, 0x0100, [1, 0, 0, 0], &[1, b'a', 0])),
        ("half a qclass", raw_msg(0x111c, 0x0100, [1, 0, 0, 0], &[1, b'a', 0, 0, 1, 0])),
        ("qdcount 0", raw_msg(0x111d, 0x0100, [0, 0, 0, 0], &[1, b'a', 0, 0, 1, 0, 1])),
        ("qdcount 2", raw_msg(0x111e, 0x0100, [2, 0, 0, 0], &[1, b'a', 0, 0, 1, 0, 1])),
        ("qdcount 65535", raw_msg(0x111f, 0x0100, [0xffff, 0, 0, 0], &[1, b'a', 0, 0, 1, 0, 1])),
        ("ancount 65535 with a short body", raw_msg(0x1120, 0x0100, [1, 0xffff, 0, 0], &[1, b'a', 0, 0, 1, 0, 1])),
        ("nscount set", raw_msg(0x1121, 0x0100, [1, 0, 1, 0], &[1, b'a', 0, 0, 1, 0, 1])),
        ("header only, qdcount 1", raw_msg(0x1122, 0x0100, [1, 0, 0, 0], &[])),
        ("header only, all counts 0", raw_msg(0x1123, 0x0100, [0, 0, 0, 0], &[])),
        ("all counts 65535", raw_msg(0x1124, 0x0100, [0xffff; 4], &[])),
    ];
    let s = failing_setup();
    for (what, q) in &cases {
        let out = s.service.answer(q, &link(), None).await;
        assert!(out.len() >= 12, "{what}: a reply");
        assert_eq!(id_of(&out), id_of(q), "{what}: id");
        assert_eq!(rcode_of(&out), rcode::FORMERR, "{what}");
        assert_ne!(out[2] & 0x80, 0, "{what}: QR set");
    }
    assert!(s.tunnel.calls().is_empty() && s.direct.calls().is_empty(), "nothing forwarded");

    // More than 512 bytes: FORMERR with the id, however it is padded.
    for len in [513, 600, 4096, 65_000] {
        let mut big = query(0x2222, "example.com", TYPE_A);
        big.resize(len, 0xff);
        let out = s.service.answer(&big, &link(), None).await;
        assert_eq!((id_of(&out), rcode_of(&out)), (0x2222, rcode::FORMERR), "len {len}");
    }
    // Exactly 512 bytes of a valid query plus padding is still a query and is forwarded.
    let mut exact = query(0x2223, "example.com", TYPE_A);
    exact.resize(wire::MAX_QUERY, 0);
    let out = s.service.answer(&exact, &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::SERVFAIL, "forwarded (the fakes fail)");
    assert!(!s.tunnel.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn tiny_and_empty_inputs_never_panic() {
    let s = failing_setup();
    assert!(s.service.answer(&[], &link(), None).await.is_empty());
    for len in 1..12usize {
        let m: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
        // No full header: nothing is answered (documented in `answer`).
        assert!(s.service.answer(&m, &link(), None).await.is_empty(), "{len} bytes");
    }
    // A reply (QR set) gets no answer.
    assert!(s.service.answer(&raw_msg(1, 0x8000, [1, 0, 0, 0], &[]), &link(), None).await.is_empty());
    assert!(s.tunnel.calls().is_empty() && s.direct.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn pointer_into_the_header_does_not_panic() {
    // The name is a pointer to a byte of the header: whatever that parses to, the answer is a
    // reply with the id and nothing panics.
    let s = failing_setup();
    for target in 0..12u8 {
        for first in [0u8, 1, 3, 5, 0x40, 0xc0, 0xff] {
            let q = raw_msg(u16::from_be_bytes([first, first ^ 0x55]), 0x0100, [1, 0, 0, 0], &[0xc0, target, 0, 1, 0, 1]);
            let out = s.service.answer(&q, &link(), None).await;
            check_reply(&q, &out);
            assert!(matches!(rcode_of(&out), rcode::FORMERR | rcode::SERVFAIL), "target {target} first {first}");
        }
    }
}

/// An upstream whose answer is made from the upstream query by a function.
type MakeAnswer = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;
struct MadeUp(MakeAnswer);
impl TunnelUpstream for MadeUp {
    fn query<'a>(&'a self, _s: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
        let r = (self.0)(q);
        Box::pin(async move { Ok(r) })
    }
}

fn made_up_setup(f: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Setup {
    let s = bank_setup();
    s.direct.set(Behaviour::Fail);
    let service = DnsService::new(
        s.rules.clone(),
        s.table.clone(),
        Arc::new(FakeDirect(s.direct.clone())),
        Arc::new(MadeUp(Box::new(f))),
        Arc::new(|| true),
    );
    Setup { service, ..s }
}

#[tokio::test(start_paused = true)]
async fn hostile_upstream_answers_are_refused_and_record_nothing() {
    // Each answer has the right id and question, then something nasty.
    type Mangle = fn(Vec<u8>, &[u8]) -> Vec<u8>;
    let base = |q: &[u8]| reply(q, &[Rec::A("www.example.com", CDN_SG, 60)]);
    let cases: Vec<(&str, Mangle)> = vec![
        ("ancount 65535 on a short body", |mut r, _| {
            r[6] = 0xff;
            r[7] = 0xff;
            r
        }),
        ("rdlength past the end", |mut r, _| {
            let n = r.len();
            r[n - 5] = 0xff;
            r[n - 6] = 0xff;
            r
        }),
        ("record cut short", |mut r, _| {
            r.truncate(r.len() - 3);
            r
        }),
        ("qdcount 0", |mut r, _| {
            r[5] = 0;
            r
        }),
        ("qdcount 2", |mut r, _| {
            r[5] = 2;
            r
        }),
        ("record name is a pointer loop", |mut r, q| {
            let at = question_end(q);
            r[at] = 0xc0;
            r[at + 1] = u8::try_from(at).expect("small");
            r
        }),
        ("record name is a forward pointer", |mut r, q| {
            let at = question_end(q);
            r[at] = 0xc0;
            r[at + 1] = 0xf0;
            r
        }),
        ("QR clear (a query echoed back)", |mut r, _| {
            r[2] &= 0x7f;
            r
        }),
        ("another opcode", |mut r, _| {
            r[2] |= 4 << 3;
            r
        }),
        ("another qtype in the question", |mut r, q| {
            let e = question_end(q);
            r[e - 3] = 28;
            r
        }),
        ("another qclass in the question", |mut r, q| {
            let e = question_end(q);
            r[e - 1] = 3;
            r
        }),
        ("another name in the question", |mut r, _| {
            r[13] ^= 1; // first letter of "www"
            r
        }),
        ("only a header", |r, _| r[..12].to_vec()),
        ("empty", |_, _| Vec::new()),
    ];
    for (what, mangle) in cases {
        let s = made_up_setup(move |q| mangle(base(q), q));
        let out = s.service.answer(&query(0x3333, "www.example.com", TYPE_A), &link(), None).await;
        assert_eq!((id_of(&out), rcode_of(&out)), (0x3333, rcode::SERVFAIL), "{what}");
        assert!(s.table.is_empty(), "{what}: nothing recorded");
        assert_eq!(s.service.cache_len(), 0, "{what}: nothing cached");
    }
}

#[tokio::test(start_paused = true)]
async fn an_a_record_that_is_not_four_bytes_records_nothing() {
    for rdata in [&[1u8, 2][..], &[1, 2, 3, 4, 5][..], &[][..], &[0u8; 16][..]] {
        let s = made_up_setup(move |q| {
            let mut r = reply_full(q, 0, &[], None);
            r[7] = 1;
            push_record(&mut r, &encode_name("www.example.com"), TYPE_A, 60, rdata);
            r
        });
        let out = s.service.answer(&query(1, "www.example.com", TYPE_A), &link(), None).await;
        assert_eq!(id_of(&out), 1);
        assert!(s.table.is_empty(), "rdata {rdata:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_truncated_answer_is_passed_on_but_not_cached() {
    let s = made_up_setup(|q| {
        let mut r = reply(q, &[Rec::A("www.example.com", CDN_SG, 60)]);
        r[2] |= 0x02; // TC
        r
    });
    let out = s.service.answer(&query(1, "www.example.com", TYPE_A), &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::NOERROR);
    assert_eq!(s.service.cache_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn only_a_questions_record_and_odd_names_are_not_recorded() {
    // An A record in the answer to an AAAA question is not recorded.
    let s = bank_setup();
    s.tunnel.set(Behaviour::Answer(vec![Rec::A("example.com", CDN_SG, 300)]));
    s.service.answer(&query(1, "example.com", TYPE_AAAA), &link(), None).await;
    assert!(s.table.is_empty());

    // A name with a byte outside a-z 0-9 - _ can't match a rule and is not recorded.
    let s = made_up_setup(|q| {
        let mut r = reply_full(q, 0, &[], None);
        r[7] = 1;
        push_record(&mut r, &q[12..question_end(q) - 4], TYPE_A, 60, &CDN_SG.octets());
        r
    });
    let q = raw_msg(3, 0x0100, [1, 0, 0, 0], &[3, b'a', 0xe9, b'b', 0, 0, 1, 0, 1]);
    let out = s.service.answer(&q, &link(), None).await;
    assert_eq!((id_of(&out), rcode_of(&out)), (3, rcode::NOERROR));
    assert!(s.table.is_empty(), "a name with an odd byte is not recorded");
}

#[tokio::test(start_paused = true)]
async fn a_cname_loop_does_not_hang_and_is_recorded_under_the_asked_name() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Answer(vec![
        Rec::Cname("a.example.com", "b.example.com", 60),
        Rec::Cname("b.example.com", "a.example.com", 60),
        Rec::A("b.example.com", CDN_SG, 60),
    ]));
    let out = s.service.answer(&query(1, "A.Example.com", TYPE_A), &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::NOERROR);
    assert_eq!(names_of(&s.table, CDN_SG), ["a.example.com"]);
}

#[tokio::test(start_paused = true)]
async fn domain_table_ttl_from_answers_is_clamped_through_the_service() {
    for (ttl, kept_secs, gone_secs) in [(0u32, 29u64, 31u64), (5, 29, 31), (0xffff_ffff, 29, 31), (7200, 3599, 3601), (120, 119, 121)] {
        let s = bank_setup();
        s.tunnel.set(Behaviour::Answer(vec![Rec::A("example.com", CDN_SG, ttl)]));
        s.service.answer(&query(1, "example.com", TYPE_A), &link(), None).await;
        tokio::time::advance(Duration::from_secs(kept_secs)).await;
        assert!(!s.table.lookup(CDN_SG).is_empty(), "ttl {ttl}: still there after {kept_secs} s");
        tokio::time::advance(Duration::from_secs(gone_secs - kept_secs)).await;
        assert!(s.table.lookup(CDN_SG).is_empty(), "ttl {ttl}: gone after {gone_secs} s");
    }
}

#[tokio::test(start_paused = true)]
async fn domain_table_stays_bounded_and_drops_expired_entries_first() {
    let t = DomainTable::new();
    for i in 0..DOMAIN_TABLE_MAX as u32 {
        t.record(Ipv4Addr::from(0x0a00_0000 + i), "old.example", DOMAIN_TTL_MIN);
    }
    tokio::time::advance(DOMAIN_TTL_MIN + Duration::from_secs(1)).await;
    // The old ones are expired: new entries make room by dropping them, and the table never grows.
    for i in 0..DOMAIN_TABLE_MAX as u32 * 2 {
        t.record(Ipv4Addr::from(0x0b00_0000 + i), "new.example", Duration::from_secs(60));
        assert!(t.len() <= DOMAIN_TABLE_MAX);
    }
    assert!(t.lookup(Ipv4Addr::from(0x0a00_0000)).is_empty());
    assert!(!t.lookup(Ipv4Addr::from(0x0b00_0000 + DOMAIN_TABLE_MAX as u32 * 2 - 1)).is_empty());
    // A name of 254 or more bytes is not stored.
    t.record(Ipv4Addr::new(2, 2, 2, 2), &"a".repeat(254), Duration::from_secs(60));
    assert!(t.lookup(Ipv4Addr::new(2, 2, 2, 2)).is_empty());
}

// ---- answers that don't belong to the question ----

/// A tunnel upstream that answers well, but only after `delay`.
struct Late(Duration);
impl TunnelUpstream for Late {
    fn query<'a>(&'a self, _s: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
        let (d, r) = (self.0, reply(q, &[Rec::A("example.com", CDN_SG, 60)]));
        Box::pin(async move {
            tokio::time::sleep(d).await;
            Ok(r)
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_tunnel_answer_is_not_used_and_the_link_dns_answers_within_the_cap() {
    let s = bank_setup();
    let service = DnsService::new(
        s.rules.clone(),
        s.table.clone(),
        Arc::new(FakeDirect(s.direct.clone())),
        Arc::new(Late(Duration::from_millis(1500))), // later than TUNNEL_TRY
        Arc::new(|| true),
    );
    let start = tokio::time::Instant::now();
    let out = service.answer(&query(4, "example.com", TYPE_A), &link(), None).await;
    assert_eq!((id_of(&out), rcode_of(&out)), (4, rcode::NOERROR));
    assert_eq!(a_records(&out), [CDN_ID], "the link's answer, not the late tunnel one");
    assert!(start.elapsed() <= ANSWER_BUDGET, "{:?}", start.elapsed());
    assert!(s.table.lookup(CDN_SG).is_empty(), "the late answer left no trace");
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_that_hangs_forever_still_answers_from_the_link_in_time_for_every_mode() {
    use TunnelMode::*;
    // (mode, name, goes through the tunnel when it is up)
    let cases = [
        (All, "example.com", true),
        (All, "klikbca.com", true),
        (OnlyListed, "klikbca.com", true),
        (OnlyListed, "example.com", false),
        (AllExcept, "example.com", true),
        (AllExcept, "klikbca.com", false),
        (Off, "example.com", false),
        (Off, "klikbca.com", false),
    ];
    for up in [true, false] {
        for (mode, name, via_tunnel) in cases {
            let s = setup(mode, &["klikbca.com"]);
            s.up.store(up, Ordering::Relaxed);
            s.tunnel.set(Behaviour::Hang);
            let start = tokio::time::Instant::now();
            let out = s.service.answer(&query(9, name, TYPE_A), &link(), None).await;
            let took = start.elapsed();
            let ctx = format!("{mode:?} {name} up={up}");
            assert_eq!((id_of(&out), rcode_of(&out)), (9, rcode::NOERROR), "{ctx}");
            assert_eq!(a_records(&out), [CDN_ID], "{ctx}: answered over the link");
            assert_eq!(s.direct.calls(), [(Some(LINK_LOCAL), ROUTER)], "{ctx}");
            if up && via_tunnel {
                assert_eq!(s.tunnel.calls().len(), 2, "{ctx}");
                assert!(took <= ANSWER_BUDGET, "{ctx}: {took:?}");
            } else {
                assert!(s.tunnel.calls().is_empty(), "{ctx}: the tunnel is not asked");
                assert!(took < Duration::from_millis(100), "{ctx}: no waiting for the tunnel: {took:?}");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn routing_matrix_picks_the_tunnel_only_when_it_is_up_and_the_rules_say_so() {
    use TunnelMode::*;
    for up in [true, false] {
        for mode in [Off, All, OnlyListed, AllExcept] {
            for (name, listed) in [("klikbca.com", true), ("example.com", false), ("WWW.Example.COM", false), ("a.b.klikbca.com", false)] {
                let s = setup(mode, &["klikbca.com"]);
                s.up.store(up, Ordering::Relaxed);
                let out = s.service.answer(&query(1, name, TYPE_A), &link(), None).await;
                let wants = match mode {
                    Off => false,
                    All => true,
                    OnlyListed => listed,
                    AllExcept => !listed,
                };
                let ctx = format!("{mode:?} {name} up={up}");
                if up && wants {
                    assert_eq!((s.tunnel.calls().len(), s.direct.calls().len()), (1, 0), "{ctx}");
                    assert_eq!(a_records(&out), [CDN_SG], "{ctx}");
                } else {
                    assert_eq!((s.tunnel.calls().len(), s.direct.calls().len()), (0, 1), "{ctx}");
                    assert_eq!(a_records(&out), [CDN_ID], "{ctx}");
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_tunnel_state_is_read_for_every_question() {
    let s = bank_setup();
    for (i, up) in [true, false, true, false].into_iter().enumerate() {
        s.up.store(up, Ordering::Relaxed);
        // A different name each time so the cache can't hide the route.
        let out = s.service.answer(&query(1, &format!("n{i}.example.com"), TYPE_A), &link(), None).await;
        assert_eq!(a_records(&out), [if up { CDN_SG } else { CDN_ID }], "round {i}");
    }
}

#[tokio::test(start_paused = true)]
async fn all_upstreams_failing_gives_servfail_with_the_id_for_every_route() {
    for up in [true, false] {
        for how in [Behaviour::Hang, Behaviour::Fail, Behaviour::Rcode(rcode::SERVFAIL), Behaviour::Rcode(rcode::REFUSED)] {
            let s = bank_setup();
            s.up.store(up, Ordering::Relaxed);
            s.tunnel.set(how.clone());
            s.direct.set(how);
            let start = tokio::time::Instant::now();
            let q = query(0xbeef, "example.com", TYPE_A);
            let out = s.service.answer(&q, &link(), None).await;
            assert_eq!((id_of(&out), rcode_of(&out)), (0xbeef, rcode::SERVFAIL), "up={up}");
            assert_eq!(&out[12..], &q[12..], "question echoed");
            assert!(start.elapsed() <= Duration::from_millis(3100), "{:?}", start.elapsed());
            assert_eq!(s.service.cache_len(), 0, "failures are not cached");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_links_dns_servers_are_filtered_capped_and_asked_in_order() {
    let ip = |s: &str| -> IpAddr { s.parse().expect("ip") };
    // Only unusable servers: 1.1.1.1 over the link.
    let unusable = LinkDns {
        local: LINK_LOCAL,
        servers: vec![ip("::1"), ip("fe80::1"), ip("0.0.0.0"), ip("127.0.0.1"), ip("224.0.0.1"), ip("255.255.255.255"), ip("198.18.0.2")],
    };
    let s = bank_setup();
    s.up.store(false, Ordering::Relaxed);
    s.service.answer(&query(1, "example.com", TYPE_A), &unusable, None).await;
    assert_eq!(s.direct.calls(), [(Some(LINK_LOCAL), LINK_FALLBACK_DNS)]);

    // The adapter's own address is skipped (no loop), IPv6 skipped, at most three tried.
    let many = LinkDns {
        local: LINK_LOCAL,
        servers: vec![ip("198.18.0.2"), ip("2001:db8::1"), ip("10.0.0.1"), ip("10.0.0.2"), ip("10.0.0.3"), ip("10.0.0.4"), ip("10.0.0.5")],
    };
    let s = bank_setup();
    s.up.store(false, Ordering::Relaxed);
    s.direct.set(Behaviour::Fail);
    let out = s.service.answer(&query(1, "example.com", TYPE_A), &many, None).await;
    assert_eq!(rcode_of(&out), rcode::SERVFAIL);
    let asked: Vec<Ipv4Addr> = s.direct.calls().iter().map(|c| c.1).collect();
    assert_eq!(asked, [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)]);

    // Three servers that hang: the 3 s cap ends it (the third gets no time).
    let three = LinkDns { local: LINK_LOCAL, servers: vec![ip("10.0.0.1"), ip("10.0.0.2"), ip("10.0.0.3")] };
    let s = bank_setup();
    s.up.store(false, Ordering::Relaxed);
    s.direct.set(Behaviour::Hang);
    let start = tokio::time::Instant::now();
    let out = s.service.answer(&query(1, "example.com", TYPE_A), &three, None).await;
    assert_eq!(rcode_of(&out), rcode::SERVFAIL);
    assert!(start.elapsed() <= ANSWER_BUDGET + Duration::from_millis(50), "{:?}", start.elapsed());
    // Second server answers after the first hangs.
    let s = bank_setup();
    s.up.store(false, Ordering::Relaxed);
    s.direct.for_server(Ipv4Addr::new(10, 0, 0, 1), Behaviour::Hang);
    let out = s.service.answer(&query(1, "example.com", TYPE_A), &three, None).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    assert_eq!(s.direct.calls().len(), 2);
}

// ---- cache ----

#[tokio::test(start_paused = true)]
async fn the_cache_is_per_route_when_the_rules_change() {
    let s = bank_setup(); // AllExcept [klikbca.com, *.klikbca.com]
    let q = query(1, "klikbca.com", TYPE_A);
    let out = s.service.answer(&q, &link(), None).await;
    assert_eq!(a_records(&out), [CDN_ID], "direct, and cached as direct");
    // The rules change: the name now goes through the tunnel. The direct answer must not serve it.
    s.rules.replace(rules_for(TunnelMode::AllExcept, &["other.example"]));
    let out = s.service.answer(&query(2, "klikbca.com", TYPE_A), &link(), None).await;
    assert_eq!(a_records(&out), [CDN_SG], "asked through the tunnel, not served from the direct cache");
    assert_eq!((s.tunnel.calls().len(), s.direct.calls().len()), (1, 1));
    // Back again: served from the direct entry that is still cached, no new question.
    s.rules.replace(rules_for(TunnelMode::AllExcept, &["klikbca.com"]));
    let out = s.service.answer(&query(3, "klikbca.com", TYPE_A), &link(), None).await;
    assert_eq!((id_of(&out), a_records(&out)), (3, vec![CDN_ID]));
    assert_eq!((s.tunnel.calls().len(), s.direct.calls().len()), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn the_cache_uses_the_smallest_ttl_of_the_answer() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Answer(vec![
        Rec::Cname("example.com", "e.cdn.net", 3000),
        Rec::A("e.cdn.net", CDN_SG, 10),
    ]));
    let q = query(1, "example.com", TYPE_A);
    s.service.answer(&q, &link(), None).await;
    tokio::time::advance(Duration::from_secs(5)).await;
    let out = s.service.answer(&q, &link(), None).await;
    assert_eq!(ttls(&out), [2995, 5]);
    assert_eq!(s.tunnel.calls().len(), 1);
    tokio::time::advance(Duration::from_secs(6)).await;
    s.service.answer(&q, &link(), None).await;
    assert_eq!(s.tunnel.calls().len(), 2, "expired with the shortest TTL");
    // TTL 0: not cached at all.
    let s = bank_setup();
    s.tunnel.set(Behaviour::Answer(vec![Rec::A("example.com", CDN_SG, 0)]));
    s.service.answer(&q, &link(), None).await;
    s.service.answer(&q, &link(), None).await;
    assert_eq!(s.tunnel.calls().len(), 2);
    assert_eq!(s.service.cache_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn negative_answers_are_cached_only_with_an_soa_and_for_at_most_30_seconds() {
    // (rcode, soa ttl, expected cached life in seconds or None)
    let cases = [
        (rcode::NXDOMAIN, None, None),
        (rcode::NOERROR, None, None),
        (rcode::NXDOMAIN, Some(0), None),
        (rcode::NXDOMAIN, Some(10), Some(10u64)),
        (rcode::NOERROR, Some(10), Some(10)),
        (rcode::NXDOMAIN, Some(3600), Some(30)),
        (rcode::NOERROR, Some(86_400), Some(30)),
        (rcode::REFUSED, Some(60), None),
        (rcode::FORMERR, Some(60), None),
        (rcode::NOTIMP, Some(60), None),
    ];
    for (rc, soa, life) in cases {
        let s = made_up_setup(move |q| reply_full(q, rc, &[], soa));
        let q = query(1, "nothing.example.com", TYPE_A);
        s.service.answer(&q, &link(), None).await;
        let ctx = format!("rcode {rc} soa {soa:?}");
        match life {
            None => assert_eq!(s.service.cache_len(), 0, "{ctx}: not cached"),
            Some(secs) => {
                assert_eq!(s.service.cache_len(), 1, "{ctx}");
                tokio::time::advance(Duration::from_secs(secs - 1)).await;
                let out = s.service.answer(&query(0x7777, "nothing.example.com", TYPE_A), &link(), None).await;
                assert_eq!((id_of(&out), rcode_of(&out)), (0x7777, rc), "{ctx}: served from the cache with the new id");
                tokio::time::advance(Duration::from_secs(2)).await;
                assert!(s.service.cached(&q).is_none(), "{ctx}: gone after {secs} s");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_cache_key_ignores_letter_case_and_keeps_types_apart() {
    let s = bank_setup();
    s.service.answer(&query(1, "Example.COM", TYPE_A), &link(), None).await;
    s.service.answer(&query(2, "example.com", TYPE_A), &link(), None).await;
    assert_eq!(s.tunnel.calls().len(), 1, "same name in another case: one question");
    s.service.answer(&query(3, "example.com", TYPE_AAAA), &link(), None).await;
    assert_eq!(s.tunnel.calls().len(), 2, "another type: asked again");
}

// ---- encrypted-DNS names ----

#[tokio::test(start_paused = true)]
async fn doh_names_are_refused_for_every_type_subdomain_and_active_mode() {
    use TunnelMode::*;
    for mode in [All, OnlyListed, AllExcept] {
        let s = setup(mode, &["klikbca.com"]);
        for name in [
            "dns.google",
            "a.b.dns.google",
            "DnS.GoOgLe",
            "mozilla.cloudflare-dns.com",
            "x.y.one.one.one.one",
            "a.dns.quad9.net",
            "doh.opendns.com",
            "x.doh.opendns.com",
            "use-application-dns.net",
            "foo.use-application-dns.net",
        ] {
            for qtype in [TYPE_A, TYPE_AAAA, 16, 65] {
                let out = s.service.answer(&query(5, name, qtype), &link(), None).await;
                assert_eq!((id_of(&out), rcode_of(&out)), (5, rcode::NXDOMAIN), "{mode:?} {name} {qtype}");
            }
        }
        assert!(s.tunnel.calls().is_empty() && s.direct.calls().is_empty());
    }
    // Not refused: look-alikes and parents.
    let s = bank_setup();
    for name in ["google", "opendns.com", "quad9.net", "net", "dns.google.evil.com", "adns.google", "one.one.one", "xuse-application-dns.net", "use-application-dns.net.evil.com"] {
        let out = s.service.answer(&query(6, name, TYPE_A), &link(), None).await;
        assert_eq!(rcode_of(&out), rcode::NOERROR, "{name}");
    }
    // An empty domain list, or mode off: answered.
    let s = setup(TunnelMode::All, &[]);
    assert_eq!(rcode_of(&s.service.answer(&query(7, "dns.google", TYPE_A), &link(), None).await), rcode::NOERROR);
    let s = setup(TunnelMode::Off, &["klikbca.com"]);
    assert_eq!(rcode_of(&s.service.answer(&query(7, "use-application-dns.net", TYPE_A), &link(), None).await), rcode::NOERROR);
}

#[test]
fn doh_endpoint_ports_and_address_families() {
    let ip = |s: &str| -> IpAddr { s.parse().expect("ip") };
    for port in [0u16, 22, 53, 80, 442, 444, 784, 852, 854, 8443, 5353, 65535] {
        assert!(!is_doh_endpoint(ip("1.1.1.1"), port), "port {port}");
        assert!(!is_doh_endpoint(ip("2606:4700:4700::1111"), port), "port {port}");
    }
    // An IPv4 address carried inside IPv6 counts as the IPv4 address.
    assert!(is_doh_endpoint(ip("::ffff:8.8.8.8"), 443));
    assert!(is_doh_endpoint(ip("::ffff:9.9.9.9"), 853));
    assert!(!is_doh_endpoint(ip("::ffff:8.8.8.9"), 443));
    // Neighbours of listed addresses, and the unspecified and loopback addresses.
    for other in ["8.8.8.7", "1.1.1.4", "1.0.0.4", "9.9.9.12", "149.112.112.113", "208.67.222.221", "2001:4860:4860::8887", "2606:4700:4700::1114", "2620:fe::fd", "::", "::1", "0.0.0.0"] {
        assert!(!is_doh_endpoint(ip(other), 443), "{other}");
    }
}

// ---- the real direct upstream: forged and late answers ----

#[tokio::test]
async fn udp_direct_ignores_an_answer_from_another_source_port() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let spoofer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = server.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 600];
        let (n, from) = server.recv_from(&mut buf).await.expect("recv");
        let q = buf[..n].to_vec();
        // A perfect forgery (right id, right question) from another port, first.
        spoofer.send_to(&reply(&q, &[Rec::A("example.com", CDN_SG, 60)]), from).await.expect("send");
        tokio::time::sleep(Duration::from_millis(150)).await;
        server.send_to(&reply(&q, &[Rec::A("example.com", CDN_ID, 60)]), from).await.expect("send");
    });
    let up = UdpDirect::with_port(port);
    let q = query(0x6161, "example.com", TYPE_A);
    let answer = up.query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &q, Duration::from_secs(5)).await.expect("answer");
    assert_eq!(a_records(&answer), [CDN_ID], "the forged answer from another port was ignored");
    task.await.expect("server");
}

#[tokio::test]
async fn udp_direct_given_only_a_forgery_times_out() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let spoofer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = server.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let mut buf = [0u8; 600];
        let (n, from) = server.recv_from(&mut buf).await.expect("recv");
        let q = buf[..n].to_vec();
        spoofer.send_to(&reply(&q, &[Rec::A("example.com", CDN_SG, 60)]), from).await.expect("send");
        // The real server stays silent for the rest of the test.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let up = UdpDirect::with_port(port);
    let q = query(0x6162, "example.com", TYPE_A);
    let r = up.query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &q, Duration::from_millis(400)).await;
    assert!(r.is_err(), "a forged answer from another source must not be accepted: {r:?}");
}

#[tokio::test]
async fn udp_direct_ignores_echoes_and_oversize_datagrams_from_the_server() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = server.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let mut buf = [0u8; 600];
        let (n, from) = server.recv_from(&mut buf).await.expect("recv");
        let q = buf[..n].to_vec();
        server.send_to(&q, from).await.expect("send"); // the query itself: QR clear
        server.send_to(&q[..5], from).await.expect("send"); // shorter than a header
        server.send_to(&[], from).await.expect("send");
        server.send_to(&reply(&q, &[Rec::A("example.com", CDN_ID, 60)]), from).await.expect("send");
    });
    let up = UdpDirect::with_port(port);
    let q = query(0x6163, "example.com", TYPE_A);
    let answer = up.query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &q, Duration::from_secs(5)).await.expect("answer");
    assert_eq!(a_records(&answer), [CDN_ID]);
}

#[tokio::test]
async fn udp_direct_late_answer_after_the_timeout_is_not_returned_and_does_not_leak_into_the_next_try() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = server.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let mut buf = [0u8; 600];
        // First question: answered too late (the client has given up and closed its socket).
        let (n, from) = server.recv_from(&mut buf).await.expect("recv");
        let q1 = buf[..n].to_vec();
        tokio::time::sleep(Duration::from_millis(400)).await;
        let _ = server.send_to(&reply(&q1, &[Rec::A("example.com", CDN_SG, 60)]), from).await;
        // Second question: answered at once.
        // Windows reports the ICMP "port unreachable" for the late answer on the next receive.
        let (n, from) = loop {
            if let Ok(got) = server.recv_from(&mut buf).await {
                break got;
            }
        };
        let q2 = buf[..n].to_vec();
        server.send_to(&reply(&q2, &[Rec::A("example.com", CDN_ID, 60)]), from).await.expect("send");
    });
    let up = UdpDirect::with_port(port);
    let q = query(0x6164, "example.com", TYPE_A);
    let r = up.query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &q, Duration::from_millis(150)).await;
    assert!(r.is_err(), "timed out");
    tokio::time::sleep(Duration::from_millis(400)).await; // the late answer arrives (nobody listens)
    let answer = up.query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &q, Duration::from_secs(5)).await.expect("answer");
    assert_eq!(a_records(&answer), [CDN_ID]);
}

// ======================================================================================
// Fix round 1: several names per address, a limit on answers in flight, EDNS size, DoH list.
// ======================================================================================

fn names_of(t: &DomainTable, ip: Ipv4Addr) -> Vec<String> {
    let mut v: Vec<String> = t.lookup(ip).iter().map(|n| n.to_string()).collect();
    v.sort();
    v
}

const BANK_IP: Ipv4Addr = Ipv4Addr::new(103, 28, 0, 7);

#[tokio::test(start_paused = true)]
async fn domain_table_keeps_every_live_name_of_an_address() {
    let t = DomainTable::new();
    t.record(BANK_IP, "klikbca.com", Duration::from_secs(30));
    t.record(BANK_IP, "evil.example", Duration::from_secs(600));
    assert_eq!(names_of(&t, BANK_IP), ["evil.example", "klikbca.com"], "a later name does not hide an earlier one");
    assert_eq!(t.len(), 2, "counted per name");
    // Each name expires on its own.
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_eq!(names_of(&t, BANK_IP), ["evil.example"]);
    // A fresh answer for a name already there refreshes it.
    t.record(BANK_IP, "evil.example", Duration::from_secs(30));
    t.record(BANK_IP, "evil.example", Duration::from_secs(600));
    assert_eq!(t.len(), 1, "not stored twice");
    tokio::time::advance(Duration::from_secs(590)).await;
    assert_eq!(names_of(&t, BANK_IP), ["evil.example"], "refreshed to 600 s");
}

#[tokio::test(start_paused = true)]
async fn a_direct_name_survives_a_flood_of_names_for_its_address() {
    let keep = |n: &str| n == "klikbca.com";
    let t = DomainTable::new();
    t.record_with(BANK_IP, "klikbca.com", Duration::from_secs(600), &keep);
    for i in 0..NAMES_PER_IP + 4 {
        t.record_with(BANK_IP, &format!("evil{i}.example"), Duration::from_secs(600), &keep);
    }
    let names = names_of(&t, BANK_IP);
    assert_eq!(names.len(), NAMES_PER_IP);
    assert!(names.contains(&"klikbca.com".to_string()), "kept: {names:?}");
    assert!(names.contains(&format!("evil{}.example", NAMES_PER_IP + 3)), "the newest got in: {names:?}");
    assert!(!names.contains(&"evil0.example".to_string()), "the oldest unkept went: {names:?}");

    // Without a keep rule, the oldest goes.
    let t = DomainTable::new();
    t.record(BANK_IP, "klikbca.com", Duration::from_secs(600));
    for i in 0..NAMES_PER_IP {
        t.record(BANK_IP, &format!("evil{i}.example"), Duration::from_secs(600));
    }
    assert!(!names_of(&t, BANK_IP).contains(&"klikbca.com".to_string()));

    // Every name kept: the oldest goes, and the new name still gets in.
    let t = DomainTable::new();
    for i in 0..NAMES_PER_IP {
        t.record_with(BANK_IP, &format!("bank{i}.example"), Duration::from_secs(600), &|_| true);
    }
    t.record_with(BANK_IP, "new.example", Duration::from_secs(600), &|_| true);
    let names = names_of(&t, BANK_IP);
    assert!(names.contains(&"new.example".to_string()) && !names.contains(&"bank0.example".to_string()), "{names:?}");

    // Expired names make room first.
    let t = DomainTable::new();
    t.record_with(BANK_IP, "short.example", Duration::from_secs(30), &keep);
    for i in 0..NAMES_PER_IP - 1 {
        t.record_with(BANK_IP, &format!("keep{i}.example"), Duration::from_secs(600), &|_| true);
    }
    tokio::time::advance(Duration::from_secs(31)).await;
    t.record_with(BANK_IP, "new.example", Duration::from_secs(600), &|_| true);
    let names = names_of(&t, BANK_IP);
    assert_eq!(names.len(), NAMES_PER_IP);
    assert!(names.contains(&"keep0.example".to_string()) && !names.contains(&"short.example".to_string()));
}

#[tokio::test(start_paused = true)]
async fn a_bank_name_asked_after_a_flood_gets_in() {
    let keep = |n: &str| n == "klikbca.com";
    let t = DomainTable::new();
    for i in 0..NAMES_PER_IP {
        t.record_with(BANK_IP, &format!("evil{i}.example"), Duration::from_secs(600), &keep);
    }
    t.record_with(BANK_IP, "klikbca.com", Duration::from_secs(600), &keep);
    assert!(names_of(&t, BANK_IP).contains(&"klikbca.com".to_string()));
    // And later floods don't push it out.
    for i in 0..3 * NAMES_PER_IP {
        t.record_with(BANK_IP, &format!("more{i}.example"), Duration::from_secs(600), &keep);
    }
    assert!(names_of(&t, BANK_IP).contains(&"klikbca.com".to_string()));
}

#[tokio::test(start_paused = true)]
async fn domain_table_total_is_bounded_per_name() {
    let t = DomainTable::new();
    for ip in 0..(DOMAIN_TABLE_MAX / NAMES_PER_IP + 100) as u32 {
        for n in 0..NAMES_PER_IP {
            t.record(Ipv4Addr::from(0x0a00_0000 + ip), &format!("n{n}.example"), Duration::from_secs(600));
            assert!(t.len() <= DOMAIN_TABLE_MAX);
        }
    }
    assert_eq!(t.len(), DOMAIN_TABLE_MAX);
    // The newest are there.
    let last = Ipv4Addr::from(0x0a00_0000 + (DOMAIN_TABLE_MAX / NAMES_PER_IP + 99) as u32);
    assert_eq!(names_of(&t, last).len(), NAMES_PER_IP);
}

/// Answers every A question with one address, under the asked name, by either way.
struct SameIp(Ipv4Addr);
impl SameIp {
    fn answer(&self, q: &[u8]) -> Vec<u8> {
        let mut r = reply_full(q, rcode::NOERROR, &[], None);
        r[7] = 1;
        push_record(&mut r, &[0xc0, 12], TYPE_A, 600, &self.0.octets());
        r
    }
}
impl TunnelUpstream for SameIp {
    fn query<'a>(&'a self, _s: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
        let r = self.answer(q);
        Box::pin(async move { Ok(r) })
    }
}
impl DirectUpstream for SameIp {
    fn query<'a>(&'a self, _l: Ipv4Addr, _s: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
        let r = self.answer(q);
        Box::pin(async move { Ok(r) })
    }
}

#[tokio::test(start_paused = true)]
async fn the_service_keeps_names_that_the_rules_send_direct() {
    let s = bank_setup();
    let service = DnsService::new(
        s.rules.clone(),
        s.table.clone(),
        Arc::new(SameIp(BANK_IP)),
        Arc::new(SameIp(BANK_IP)),
        Arc::new(|| true),
    );
    service.answer(&query(1, "ibank.klikbca.com", TYPE_A), &link(), None).await;
    // A page looks up names of its own that point at the bank's address.
    for i in 0..NAMES_PER_IP + 2 {
        service.answer(&query(2, &format!("evil{i}.example"), TYPE_A), &link(), None).await;
    }
    let names = names_of(&s.table, BANK_IP);
    assert_eq!(names.len(), NAMES_PER_IP);
    assert!(names.contains(&"ibank.klikbca.com".to_string()), "{names:?}");
}

#[tokio::test]
async fn answers_in_flight_are_limited() {
    let s = bank_setup();
    s.tunnel.set(Behaviour::Hang);
    s.direct.set(Behaviour::Hang);
    let service = Arc::new(s.service);
    let mut running = Vec::new();
    for i in 0..MAX_IN_FLIGHT {
        let service = service.clone();
        let q = query(u16::try_from(i).expect("small"), &format!("n{i}.example.com"), TYPE_A);
        running.push(tokio::spawn(async move { service.answer(&q, &link(), None).await }));
    }
    // Wait until each of them is asking upstream.
    let start = std::time::Instant::now();
    while s.tunnel.calls().len() < MAX_IN_FLIGHT {
        assert!(start.elapsed() < Duration::from_secs(2), "tasks did not start");
        tokio::task::yield_now().await;
    }
    let q = query(0x7777, "one-more.example.com", TYPE_A);
    let started = std::time::Instant::now();
    let out = service.answer(&q, &link(), None).await;
    assert!(started.elapsed() < Duration::from_millis(100));
    assert_eq!((id_of(&out), rcode_of(&out)), (0x7777, rcode::REFUSED));
    assert_eq!(&out[12..], &q[12..], "the question is echoed");
    assert_eq!(s.tunnel.calls().len(), MAX_IN_FLIGHT, "no upstream question for the refused one");
    for task in &running {
        task.abort();
    }
    for task in running {
        let _ = task.await;
    }
    // Once they are gone, answers work again.
    s.tunnel.set(Behaviour::Answer(vec![Rec::A("one-more.example.com", CDN_SG, 60)]));
    let out = service.answer(&q, &link(), None).await;
    assert_eq!(rcode_of(&out), rcode::NOERROR);
}

/// Keeps the questions it is sent.
struct Keeps(Mutex<Vec<Vec<u8>>>);
impl TunnelUpstream for Keeps {
    fn query<'a>(&'a self, _s: Ipv4Addr, q: &'a [u8], _t: Duration) -> UpstreamFuture<'a> {
        self.0.lock().expect("lock").push(q.to_vec());
        let r = reply(q, &[]);
        Box::pin(async move { Ok(r) })
    }
}

fn with_opt(id: u16, name: &str, size: u16) -> Vec<u8> {
    let mut q = query(id, name, TYPE_A);
    q[11] = 1; // ARCOUNT 1
    q.extend_from_slice(&[0, 0, 41]); // root name, type OPT
    q.extend_from_slice(&size.to_be_bytes()); // UDP payload size in the class field
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // extended rcode and flags, no options
    q
}

#[tokio::test(start_paused = true)]
async fn the_edns_size_asked_upstream_is_at_most_1232() {
    let s = bank_setup();
    let keeps = Arc::new(Keeps(Mutex::new(Vec::new())));
    struct Shared(Arc<Keeps>);
    impl TunnelUpstream for Shared {
        fn query<'a>(&'a self, s: Ipv4Addr, q: &'a [u8], t: Duration) -> UpstreamFuture<'a> {
            self.0.query(s, q, t)
        }
    }
    let service = DnsService::new(
        s.rules.clone(),
        s.table.clone(),
        Arc::new(FakeDirect(s.direct.clone())),
        Arc::new(Shared(keeps.clone())),
        Arc::new(|| true),
    );
    let opt_size = |m: &[u8]| u16::from_be_bytes([m[m.len() - 8], m[m.len() - 7]]);
    for (asked, sent) in [(4096u16, 1232u16), (1232, 1232), (1400, 1232), (512, 512)] {
        let q = with_opt(1, &format!("s{asked}.example.com"), asked);
        let out = service.answer(&q, &link(), None).await;
        assert_eq!(rcode_of(&out), rcode::NOERROR);
        let up = keeps.0.lock().expect("lock").last().cloned().expect("asked");
        assert_eq!(up.len(), q.len(), "nothing added or removed");
        assert_eq!(opt_size(&up), sent, "asked {asked}");
        assert_eq!(opt_size(&q), asked, "the program's own query is not changed");
    }
    // No OPT: none is added.
    let q = query(2, "plain.example.com", TYPE_A);
    service.answer(&q, &link(), None).await;
    let up = keeps.0.lock().expect("lock").last().cloned().expect("asked");
    assert_eq!(up.len(), q.len());
}

#[tokio::test(start_paused = true)]
async fn more_doh_names_are_refused() {
    let s = bank_setup();
    for name in [
        "dns9.quad9.net",
        "dns10.quad9.net",
        "dns11.quad9.net",
        "dns.nextdns.io",
        "abc123.dns.nextdns.io",
        "dns.adguard-dns.com",
        "family.dns.adguard-dns.com",
    ] {
        let out = s.service.answer(&query(3, name, TYPE_A), &link(), None).await;
        assert_eq!(rcode_of(&out), rcode::NXDOMAIN, "{name}");
    }
    for name in ["nextdns.io", "adguard-dns.com", "dns12.quad9.net"] {
        let out = s.service.answer(&query(3, name, TYPE_A), &link(), None).await;
        assert_eq!(rcode_of(&out), rcode::NOERROR, "{name}");
    }
}

#[test]
fn more_doh_addresses() {
    for ip in [
        "1.1.1.2",
        "1.1.1.3",
        "1.0.0.2",
        "1.0.0.3",
        "9.9.9.10",
        "9.9.9.11",
        "149.112.112.10",
        "149.112.112.11",
        "94.140.14.14",
        "94.140.15.15",
        "2606:4700:4700::1112",
        "2606:4700:4700::1002",
        "2606:4700:4700::1113",
        "2606:4700:4700::1003",
        "2620:fe::10",
        "2620:fe::fe:10",
        "2620:fe::11",
        "2620:fe::fe:11",
        "2a10:50c0::ad1:ff",
        "2a10:50c0::ad2:ff",
    ] {
        let ip: IpAddr = ip.parse().expect("ip");
        assert!(is_doh_endpoint(ip, 443) && is_doh_endpoint(ip, 853), "{ip}");
        assert!(!is_doh_endpoint(ip, 53), "{ip}");
    }
}

// ---- exact eviction, listed names kept, the asking app ----

#[tokio::test(start_paused = true)]
async fn table_wide_eviction_never_drops_a_kept_name_while_unkept_names_exist() {
    let keep = |n: &str| n.ends_with(".bank.example");
    let t = DomainTable::new();
    // Many kept names, recorded first, so they are older than every other name.
    let kept = 200u32;
    for i in 0..kept {
        t.record_with(Ipv4Addr::from(0x0a00_0000 + i), &format!("n{i}.bank.example"), Duration::from_secs(600), &keep);
    }
    // A flood of names that are not kept, three times the table's size.
    let flood = DOMAIN_TABLE_MAX as u32 * 3;
    for i in 0..flood {
        t.record_with(Ipv4Addr::from(0x0b00_0000 + i), "evil.example", Duration::from_secs(600), &keep);
        assert!(t.len() <= DOMAIN_TABLE_MAX);
    }
    assert_eq!(t.len(), DOMAIN_TABLE_MAX);
    for i in 0..kept {
        assert_eq!(names_of(&t, Ipv4Addr::from(0x0a00_0000 + i)), [format!("n{i}.bank.example")]);
    }
    // The newest flood names got in; the oldest went.
    assert!(!t.lookup(Ipv4Addr::from(0x0b00_0000 + flood - 1)).is_empty());
    assert!(t.lookup(Ipv4Addr::from(0x0b00_0000)).is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_name_kept_by_the_current_rules_is_not_evicted_though_it_was_not_kept_when_recorded() {
    let t = DomainTable::new();
    let late = Ipv4Addr::new(10, 9, 9, 9);
    // Recorded while the rules did not keep it (say the user added the domain later).
    t.record_with(late, "late.bank.example", Duration::from_secs(600), &|_| false);
    let keep = |n: &str| n.ends_with(".bank.example");
    for i in 0..DOMAIN_TABLE_MAX as u32 * 2 {
        t.record_with(Ipv4Addr::from(0x0b00_0000 + i), "evil.example", Duration::from_secs(600), &keep);
    }
    assert_eq!(t.len(), DOMAIN_TABLE_MAX);
    assert_eq!(names_of(&t, late), ["late.bank.example"]);
}

#[tokio::test(start_paused = true)]
async fn with_every_name_kept_the_oldest_goes_and_the_new_one_gets_in() {
    let t = DomainTable::new();
    for i in 0..DOMAIN_TABLE_MAX as u32 {
        t.record_with(Ipv4Addr::from(0x0a00_0000 + i), "n.bank.example", Duration::from_secs(600), &|_| true);
    }
    let newest = Ipv4Addr::new(10, 200, 0, 1);
    t.record_with(newest, "new.bank.example", Duration::from_secs(600), &|_| true);
    assert_eq!(t.len(), DOMAIN_TABLE_MAX);
    assert!(t.lookup(Ipv4Addr::from(0x0a00_0000)).is_empty(), "the oldest went");
    assert!(!t.lookup(Ipv4Addr::from(0x0a00_0001)).is_empty());
    assert_eq!(names_of(&t, newest), ["new.bank.example"]);
    // A refreshed name is no longer the oldest.
    t.record_with(Ipv4Addr::from(0x0a00_0001), "n.bank.example", Duration::from_secs(600), &|_| true);
    t.record_with(Ipv4Addr::new(10, 200, 0, 2), "new2.bank.example", Duration::from_secs(600), &|_| true);
    assert!(!t.lookup(Ipv4Addr::from(0x0a00_0001)).is_empty());
    assert!(t.lookup(Ipv4Addr::from(0x0a00_0002)).is_empty());
}

#[tokio::test(start_paused = true)]
async fn listed_names_are_kept_in_both_list_modes() {
    for mode in [TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let s = setup(mode, &["klikbca.com", "*.klikbca.com"]);
        let service = DnsService::new(
            s.rules.clone(),
            s.table.clone(),
            Arc::new(SameIp(BANK_IP)),
            Arc::new(SameIp(BANK_IP)),
            Arc::new(|| true),
        );
        service.answer(&query(1, "ibank.klikbca.com", TYPE_A), &link(), None).await;
        for i in 0..NAMES_PER_IP + 2 {
            service.answer(&query(2, &format!("evil{i}.example"), TYPE_A), &link(), None).await;
        }
        let names = names_of(&s.table, BANK_IP);
        assert_eq!(names.len(), NAMES_PER_IP);
        assert!(names.contains(&"ibank.klikbca.com".to_string()), "{mode:?}: {names:?}");
    }
}

fn rules_with_apps(mode: TunnelMode, apps: &[&str], domains: &[&str]) -> TunnelRules {
    TunnelRules::new(&TunnelConfig {
        mode,
        apps: apps.iter().map(|a| a.to_string()).collect(),
        domains: domains.iter().map(|d| d.to_string()).collect(),
        ..TunnelConfig::default()
    }, &Default::default(), &Default::default())
}

#[tokio::test]
async fn a_direct_listed_apps_lookup_of_an_unlisted_name_goes_direct_in_all_except() {
    let s = bank_setup();
    s.rules.replace(rules_with_apps(TunnelMode::AllExcept, &["game.exe"], &["klikbca.com"]));
    let out = s.service.answer(&query(1, "example.com", TYPE_A), &link(), Some("game.exe")).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    assert!(s.tunnel.calls().is_empty());
    // A full path works, in any case.
    let out = s.service.answer(&query(2, "example.com", TYPE_A), &link(), Some(r"C:\Games\GAME.exe")).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    assert!(s.tunnel.calls().is_empty());
    // Another program, or an unknown one, asks through the tunnel.
    let out = s.service.answer(&query(3, "example.com", TYPE_A), &link(), Some("chrome.exe")).await;
    assert_eq!(a_records(&out), [CDN_SG]);
    let out = s.service.answer(&query(4, "example.com", TYPE_A), &link(), None).await;
    assert_eq!(a_records(&out), [CDN_SG]);
}

#[tokio::test]
async fn a_tunnel_listed_apps_lookup_goes_via_the_tunnel_in_only_listed() {
    let s = bank_setup();
    s.rules.replace(rules_with_apps(TunnelMode::OnlyListed, &["discord.exe"], &["netflix.com"]));
    let out = s.service.answer(&query(1, "example.com", TYPE_A), &link(), Some("discord.exe")).await;
    assert_eq!(a_records(&out), [CDN_SG]);
    assert_eq!(s.tunnel.calls().len(), 1);
    // Other programs ask directly.
    let out = s.service.answer(&query(2, "example.com", TYPE_A), &link(), Some("chrome.exe")).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    let out = s.service.answer(&query(3, "example.com", TYPE_A), &link(), None).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    assert_eq!(s.tunnel.calls().len(), 1);
    // The tunnel not up, or mode off: direct even for the listed app.
    s.up.store(false, Ordering::Relaxed);
    let out = s.service.answer(&query(4, "other.example", TYPE_A), &link(), Some("discord.exe")).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    s.up.store(true, Ordering::Relaxed);
    s.rules.replace(rules_with_apps(TunnelMode::Off, &["discord.exe"], &[]));
    let out = s.service.answer(&query(5, "third.example", TYPE_A), &link(), Some("discord.exe")).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    assert_eq!(s.tunnel.calls().len(), 1);
}

// ---- tester additions (task 12a) ----

#[tokio::test(start_paused = true)]
async fn the_cache_never_hands_one_apps_route_answer_to_another_app() {
    let s = bank_setup();
    s.rules.replace(rules_with_apps(TunnelMode::AllExcept, &["game.exe"], &["klikbca.com"]));
    let out = s.service.answer(&query(1, "example.com", TYPE_A), &link(), Some("game.exe")).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    let out = s.service.answer(&query(2, "example.com", TYPE_A), &link(), Some("chrome.exe")).await;
    assert_eq!(a_records(&out), [CDN_SG]);
    assert_eq!(s.tunnel.calls().len(), 1);
    let out = s.service.answer(&query(3, "example.com", TYPE_A), &link(), Some("game.exe")).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    assert_eq!(s.tunnel.calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_listed_name_asked_by_any_app_goes_direct_in_all_except_and_via_tunnel_in_only_listed() {
    let s = bank_setup();
    s.rules.replace(rules_with_apps(TunnelMode::AllExcept, &["game.exe"], &["klikbca.com"]));
    s.direct.set(Behaviour::Answer(vec![Rec::A("klikbca.com", BANK_IP, 300)]));
    let out = s.service.answer(&query(1, "klikbca.com", TYPE_A), &link(), Some("chrome.exe")).await;
    assert_eq!(a_records(&out), [BANK_IP]);
    assert!(s.tunnel.calls().is_empty());
    let s = bank_setup();
    s.rules.replace(rules_with_apps(TunnelMode::OnlyListed, &["game.exe"], &["netflix.com"]));
    s.tunnel.set(Behaviour::Answer(vec![Rec::A("netflix.com", CDN_SG, 300)]));
    let out = s.service.answer(&query(1, "netflix.com", TYPE_A), &link(), Some("chrome.exe")).await;
    assert_eq!(a_records(&out), [CDN_SG]);
    assert_eq!(s.tunnel.calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn mode_all_sends_every_app_via_the_tunnel_and_off_or_down_goes_direct() {
    let s = bank_setup();
    s.rules.replace(rules_with_apps(TunnelMode::All, &["game.exe"], &[]));
    for (i, app) in [None, Some("game.exe"), Some("chrome.exe")].into_iter().enumerate() {
        let out = s.service.answer(&query(1, &format!("n{i}.example"), TYPE_A), &link(), app).await;
        assert_eq!(a_records(&out), [CDN_SG], "{app:?}");
    }
    s.up.store(false, Ordering::Relaxed);
    let out = s.service.answer(&query(2, "down.example", TYPE_A), &link(), Some("chrome.exe")).await;
    assert_eq!(a_records(&out), [CDN_ID]);
    s.up.store(true, Ordering::Relaxed);
    s.rules.replace(rules_with_apps(TunnelMode::Off, &[], &[]));
    let out = s.service.answer(&query(3, "off.example", TYPE_A), &link(), Some("chrome.exe")).await;
    assert_eq!(a_records(&out), [CDN_ID]);
}

#[tokio::test(start_paused = true)]
async fn a_direct_apps_answer_is_recorded_in_the_table_too() {
    let s = bank_setup();
    s.rules.replace(rules_with_apps(TunnelMode::AllExcept, &["game.exe"], &["klikbca.com"]));
    s.service.answer(&query(1, "example.com", TYPE_A), &link(), Some("game.exe")).await;
    assert_eq!(names_of(&s.table, CDN_ID), ["example.com"]);
}

#[tokio::test(start_paused = true)]
async fn a_kept_name_survives_per_address_floods_and_expired_names_go_first() {
    let keep = |n: &str| n.ends_with(".bank.example");
    let t = DomainTable::new();
    let ip = Ipv4Addr::new(10, 1, 1, 1);
    t.record_with(ip, "a.bank.example", Duration::from_secs(600), &keep);
    for i in 0..NAMES_PER_IP * 3 {
        t.record_with(ip, &format!("evil{i}.example"), Duration::from_secs(600), &keep);
    }
    let names = names_of(&t, ip);
    assert_eq!(names.len(), NAMES_PER_IP);
    assert!(names.contains(&"a.bank.example".to_string()));
    let t = DomainTable::new();
    for i in 0..DOMAIN_TABLE_MAX as u32 {
        let (name, ttl) = if i % 2 == 0 { ("k.bank.example", 600) } else { ("x.example", 30) };
        t.record_with(Ipv4Addr::from(0x0a00_0000 + i), name, Duration::from_secs(ttl), &keep);
    }
    tokio::time::advance(Duration::from_secs(40)).await;
    for i in 0..DOMAIN_TABLE_MAX as u32 / 2 {
        t.record_with(Ipv4Addr::from(0x0c00_0000 + i), "y.example", Duration::from_secs(600), &keep);
    }
    for i in (0..DOMAIN_TABLE_MAX as u32).step_by(2) {
        assert!(!t.lookup(Ipv4Addr::from(0x0a00_0000 + i)).is_empty(), "kept name {i} was evicted");
    }
}

#[tokio::test(start_paused = true)]
async fn many_old_kept_names_survive_a_mixed_flood_with_refreshes() {
    let keep = |n: &str| n.ends_with(".bank.example");
    let t = DomainTable::new();
    let kept = 100u32;
    for i in 0..kept {
        t.record_with(Ipv4Addr::from(0x0a00_0000 + i), "k.bank.example", Duration::from_secs(600), &keep);
    }
    for round in 0..3u32 {
        for i in 0..DOMAIN_TABLE_MAX as u32 {
            t.record_with(Ipv4Addr::from(0x0b00_0000 + (i + round * 7) % 5000), "u.example", Duration::from_secs(600), &keep);
        }
    }
    assert!(t.len() <= DOMAIN_TABLE_MAX);
    for i in 0..kept {
        assert!(!t.lookup(Ipv4Addr::from(0x0a00_0000 + i)).is_empty(), "kept name {i} was evicted");
    }
}

// ======================================================================================
// Audit 2: listed names live an hour (L5), local names stay direct (I1).
// ======================================================================================

#[tokio::test(start_paused = true)]
async fn a_listed_name_with_a_short_ttl_still_maps_after_ten_minutes() {
    let s = bank_setup();
    s.direct.set(Behaviour::Answer(vec![Rec::A("ibank.klikbca.com", BANK_IP, 60)]));
    s.service.answer(&query(1, "ibank.klikbca.com", TYPE_A), &link(), None).await;
    s.tunnel.set(Behaviour::Answer(vec![Rec::A("example.com", CDN_SG, 60)]));
    s.service.answer(&query(2, "example.com", TYPE_A), &link(), None).await;
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(names_of(&s.table, BANK_IP), ["ibank.klikbca.com"], "listed: kept past its TTL");
    assert!(s.table.lookup(CDN_SG).is_empty(), "not listed: gone after its TTL");
    // Kept for DOMAIN_TTL_MAX in all.
    tokio::time::advance(DOMAIN_TTL_MAX - Duration::from_secs(601)).await;
    assert!(!s.table.lookup(BANK_IP).is_empty());
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(s.table.lookup(BANK_IP).is_empty(), "at most DOMAIN_TTL_MAX");
}

#[tokio::test(start_paused = true)]
async fn kept_names_live_domain_ttl_max_whatever_their_ttl_and_eviction_still_protects_them() {
    let keep = |n: &str| n == "klikbca.com";
    let t = DomainTable::new();
    t.record_with(BANK_IP, "klikbca.com", Duration::from_secs(1), &keep);
    t.record_with(BANK_IP, "other.example", Duration::from_secs(1), &keep);
    tokio::time::advance(DOMAIN_TTL_MIN + Duration::from_secs(1)).await;
    assert_eq!(names_of(&t, BANK_IP), ["klikbca.com"]);
    // A flood of other names for the same address doesn't push it out.
    for i in 0..3 * NAMES_PER_IP {
        t.record_with(BANK_IP, &format!("evil{i}.example"), Duration::from_secs(600), &keep);
    }
    assert!(names_of(&t, BANK_IP).contains(&"klikbca.com".to_string()));
    tokio::time::advance(DOMAIN_TTL_MAX).await;
    assert!(t.lookup(BANK_IP).is_empty());
}

const TYPE_PTR: u16 = 12;

#[tokio::test(start_paused = true)]
async fn local_network_names_always_go_to_the_links_dns() {
    let local = [
        ("printer", TYPE_A),
        ("nas.local", TYPE_A),
        ("router.lan", TYPE_A),
        ("hub.home.arpa", TYPE_A),
        ("app.corp.internal", TYPE_A),
        ("lan", TYPE_A),
        ("5.0.0.10.in-addr.arpa", TYPE_PTR),
        ("10.in-addr.arpa", TYPE_PTR),
        ("1.0.16.172.in-addr.arpa", TYPE_PTR),
        ("1.0.31.172.in-addr.arpa", TYPE_PTR),
        ("1.1.168.192.in-addr.arpa", TYPE_PTR),
        ("1.1.254.169.in-addr.arpa", TYPE_PTR),
        ("1.0.64.100.in-addr.arpa", TYPE_PTR),
        ("1.0.127.100.in-addr.arpa", TYPE_PTR),
    ];
    let public = [
        ("example.com", TYPE_A),
        ("local.example.com", TYPE_A),
        ("mylan.example", TYPE_A),
        ("1.0.15.172.in-addr.arpa", TYPE_PTR),
        ("1.0.32.172.in-addr.arpa", TYPE_PTR),
        ("1.1.169.192.in-addr.arpa", TYPE_PTR),
        ("1.0.128.100.in-addr.arpa", TYPE_PTR),
        ("1.0.63.100.in-addr.arpa", TYPE_PTR),
        ("1.1.1.1.in-addr.arpa", TYPE_PTR),
        ("172.in-addr.arpa", TYPE_PTR),
    ];
    for mode in [TunnelMode::All, TunnelMode::AllExcept, TunnelMode::OnlyListed] {
        // Even when listed for the tunnel (Only listed with *.local).
        let s = setup(mode, &["*.local", "example.com", "*.example.com"]);
        for (i, (name, qtype)) in local.iter().enumerate() {
            s.service.answer(&query(i as u16, name, *qtype), &link(), None).await;
            assert!(s.tunnel.calls().is_empty(), "{mode:?} {name}: never through the tunnel");
            assert_eq!(s.direct.calls().len(), i + 1, "{mode:?} {name}: the link's DNS");
        }
    }
    // The other names still go through the tunnel in mode All.
    let s = setup(TunnelMode::All, &[]);
    for (i, (name, qtype)) in public.iter().enumerate() {
        s.service.answer(&query(i as u16, name, *qtype), &link(), None).await;
        assert_eq!(s.tunnel.calls().len(), i + 1, "{name}: through the tunnel");
    }
    assert!(s.direct.calls().is_empty());
}

#[test]
fn local_names_by_kind() {
    for name in ["printer", "nas.local", "local", "a.b.lan", "home.arpa", "x.home.arpa", "svc.internal", "4.3.2.10.in-addr.arpa"] {
        assert!(is_local_name(name), "{name}");
    }
    for name in ["", "example.com", "notlocal", "xlocal.com", "local.com", "home.arpa.example", "x.in-addr.arpa", "in-addr.arpa", "1.2.3.4.ip6.arpa"] {
        // "notlocal" is one label: local.
        assert_eq!(is_local_name(name), name == "notlocal", "{name}");
    }
}

// ---- audit 2, tester ----

#[tokio::test(start_paused = true)]
async fn local_names_go_to_the_links_dns_whatever_the_case_the_tunnel_state_or_the_query_type() {
    // Case is folded before the check (the wire has no trailing dot, only labels).
    let names = ["PRINTER", "Nas.Local", "Router.LAN", "HUB.HOME.ARPA", "Svc.Internal", "5.0.0.10.IN-ADDR.ARPA", "1.0.17.172.in-addr.arpa", "9.9.168.192.in-addr.arpa"];
    for up in [true, false] {
        for mode in [TunnelMode::All, TunnelMode::AllExcept, TunnelMode::OnlyListed, TunnelMode::Off] {
            let s = setup(mode, &["*.local", "*.lan"]);
            s.up.store(up, Ordering::Relaxed);
            for (i, name) in names.iter().enumerate() {
                for qtype in [TYPE_A, TYPE_AAAA, TYPE_PTR] {
                    s.service.answer(&query(i as u16, name, qtype), &link(), None).await;
                }
            }
            assert!(s.tunnel.calls().is_empty(), "{mode:?} up={up}: a local name reached the tunnel");
            assert!(!s.direct.calls().is_empty(), "{mode:?} up={up}");
        }
    }
}

#[test]
fn local_name_boundaries() {
    // Inside.
    for name in [
        "a",
        "x",
        "a.local",
        "a.b.c.local",
        "a.lan",
        "a.home.arpa",
        "a.internal",
        "10.in-addr.arpa",
        "0.10.in-addr.arpa",
        "255.255.255.10.in-addr.arpa",
        "16.172.in-addr.arpa",
        "31.172.in-addr.arpa",
        "1.31.172.in-addr.arpa",
        "168.192.in-addr.arpa",
        "254.169.in-addr.arpa",
        "64.100.in-addr.arpa",
        "127.100.in-addr.arpa",
    ] {
        assert!(is_local_name(name), "{name} is local");
    }
    // Just outside, or only look-alikes. None of these are the local network.
    for name in [
        "internal.example",
        "local.example.com",
        "lan.example.com",
        "home.arpa.example.com",
        "a.xlocal.com",
        "a.local.com",
        "a.localx",
        "a.lan2",
        "a.arpa",
        "arpa.home",
        "15.172.in-addr.arpa",
        "32.172.in-addr.arpa",
        "0.172.in-addr.arpa",
        "172.in-addr.arpa",
        "192.in-addr.arpa",
        "167.192.in-addr.arpa",
        "169.192.in-addr.arpa",
        "168.169.in-addr.arpa",
        "253.169.in-addr.arpa",
        "255.169.in-addr.arpa",
        "63.100.in-addr.arpa",
        "128.100.in-addr.arpa",
        "100.in-addr.arpa",
        "1.in-addr.arpa",
        "11.in-addr.arpa",
        "9.in-addr.arpa",
        "in-addr.arpa",
        "10.in-addr.arpa.example.com",
        "10.in-addr.arpa.x",
        "10.ip6.arpa",
        "a.b.ip6.arpa",
        "..",
        "a..b",
        ".",
    ] {
        assert!(!is_local_name(name), "{name} is not local");
    }
}

#[tokio::test(start_paused = true)]
async fn near_miss_names_follow_the_normal_rules() {
    let s = setup(TunnelMode::All, &[]);
    let names = ["internal.example", "local.example.com", "lan.example.com", "32.172.in-addr.arpa", "15.172.in-addr.arpa", "128.100.in-addr.arpa", "63.100.in-addr.arpa"];
    for (i, name) in names.iter().enumerate() {
        let qtype = if name.ends_with("arpa") { TYPE_PTR } else { TYPE_A };
        s.service.answer(&query(i as u16, name, qtype), &link(), None).await;
        assert_eq!(s.tunnel.calls().len(), i + 1, "{name}: through the tunnel in mode All");
    }
    assert!(s.direct.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_listed_name_is_kept_until_just_before_an_hour_and_an_unlisted_one_goes_with_its_ttl() {
    let s = bank_setup();
    // TTL below the minimum, at the minimum, and above the maximum.
    let listed = ["h0.klikbca.com", "h1.klikbca.com", "h2.klikbca.com"];
    let unlisted = ["h0.example.org", "h1.example.org", "h2.example.org"];
    for (i, ttl) in [1u32, 30, 99_999].into_iter().enumerate() {
        s.direct.set(Behaviour::Answer(vec![Rec::A(listed[i], Ipv4Addr::new(103, 28, 0, 20 + i as u8), ttl)]));
        s.service.answer(&query(i as u16, listed[i], TYPE_A), &link(), None).await;
    }
    for (i, ttl) in [1u32, 30, 99_999].into_iter().enumerate() {
        s.tunnel.set(Behaviour::Answer(vec![Rec::A(unlisted[i], Ipv4Addr::new(104, 16, 0, 20 + i as u8), ttl)]));
        s.service.answer(&query(10 + i as u16, unlisted[i], TYPE_A), &link(), None).await;
    }
    tokio::time::advance(DOMAIN_TTL_MAX - Duration::from_secs(1)).await;
    for i in 0..3u8 {
        assert!(!s.table.lookup(Ipv4Addr::new(103, 28, 0, 20 + i)).is_empty(), "listed {i} after 3599 s");
    }
    // Unlisted: 1 and 30 s are lifted to 30 s; 99999 is cut to an hour, so it is still there.
    assert!(s.table.lookup(Ipv4Addr::new(104, 16, 0, 20)).is_empty());
    assert!(s.table.lookup(Ipv4Addr::new(104, 16, 0, 21)).is_empty());
    assert!(!s.table.lookup(Ipv4Addr::new(104, 16, 0, 22)).is_empty());
    tokio::time::advance(Duration::from_secs(1)).await;
    for i in 0..3u8 {
        assert!(s.table.lookup(Ipv4Addr::new(103, 28, 0, 20 + i)).is_empty(), "listed {i} after an hour");
    }
}

#[tokio::test(start_paused = true)]
async fn listed_names_outlive_a_flood_of_unlisted_names_that_fills_the_table() {
    let s = bank_setup();
    s.direct.set(Behaviour::Answer(vec![Rec::A("a.klikbca.com", BANK_IP, 60)]));
    s.service.answer(&query(1, "a.klikbca.com", TYPE_A), &link(), None).await;
    // More unlisted answers than the table holds, each for another address.
    let keep = |n: &str| n.ends_with("klikbca.com");
    for i in 0..(DOMAIN_TABLE_MAX as u32 * 2) {
        s.table.record_with(Ipv4Addr::from(0x6800_0000 + i), "x.example.org", Duration::from_secs(3600), &keep);
    }
    assert!(s.table.len() <= DOMAIN_TABLE_MAX);
    assert_eq!(names_of(&s.table, BANK_IP), ["a.klikbca.com"], "still there under pressure");
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(names_of(&s.table, BANK_IP), ["a.klikbca.com"], "and after ten minutes");
}

// ---- fix round 0: loopback and IPv6 local reverse zones ----

/// The `ip6.arpa` name of `ip` (32 hex digits, backwards).
fn ip6_arpa(ip: &str) -> String {
    let ip: Ipv6Addr = ip.parse().expect("ip");
    let hex: String = ip.octets().iter().map(|b| format!("{b:02x}")).collect();
    let mut labels: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
    labels.push("ip6.arpa".into());
    labels.join(".")
}

#[test]
fn loopback_and_ipv6_local_reverse_zones_are_local() {
    let local = [
        "1.0.0.127.in-addr.arpa".to_string(),
        "127.in-addr.arpa".into(),
        "9.9.255.127.in-addr.arpa".into(),
        ip6_arpa("::1"),
        ip6_arpa("fe80::1"),
        ip6_arpa("febf:ffff::1"),
        ip6_arpa("fc00::1"),
        ip6_arpa("fd12:3456::1"),
        // Zones given by just enough digits.
        "8.e.f.ip6.arpa".into(),
        "b.e.f.ip6.arpa".into(),
        "c.f.ip6.arpa".into(),
        "d.f.ip6.arpa".into(),
        "0.0.c.f.ip6.arpa".into(),
    ];
    for name in &local {
        assert!(is_local_name(name), "{name}");
    }
    // Next to them, but not local.
    let mut not_one = ip6_arpa("::1");
    not_one.replace_range(0..1, "2"); // ::2
    let near = [
        "1.0.0.126.in-addr.arpa".to_string(),
        "1.0.0.128.in-addr.arpa".into(),
        not_one,
        ip6_arpa("::"),
        ip6_arpa("::1:0"),
        ip6_arpa("2001:db8::1"),
        ip6_arpa("fec0::1"),
        ip6_arpa("fe7f::1"),
        ip6_arpa("fb00::1"),
        ip6_arpa("fe00::1"),
        // ::1 with a digit missing, or one too many.
        ip6_arpa("::1").replacen("1.0.", "1.", 1),
        format!("0.{}", ip6_arpa("::1")),
        // Not enough digits to tell, or not digits.
        "e.f.ip6.arpa".into(),
        "f.ip6.arpa".into(),
        "1.ip6.arpa".into(),
        "x.c.f.ip6.arpa".into(),
        "10.c.f.ip6.arpa".into(),
        "c.f.ip6.arpa.example".into(),
        "ip6.arpa".into(),
    ];
    for name in &near {
        assert!(!is_local_name(name), "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn loopback_and_ipv6_local_reverse_lookups_go_to_the_links_dns() {
    let s = setup(TunnelMode::All, &[]);
    let names = ["1.0.0.127.in-addr.arpa".to_string(), ip6_arpa("::1"), ip6_arpa("fe80::1"), ip6_arpa("fd00::5")];
    for (i, name) in names.iter().enumerate() {
        s.service.answer(&query(i as u16, name, TYPE_PTR), &link(), None).await;
    }
    assert!(s.tunnel.calls().is_empty());
    assert_eq!(s.direct.calls().len(), names.len());
    s.service.answer(&query(9, &ip6_arpa("2001:db8::1"), TYPE_PTR), &link(), None).await;
    assert_eq!(s.tunnel.calls().len(), 1, "a public address's reverse lookup goes through the tunnel");
}
