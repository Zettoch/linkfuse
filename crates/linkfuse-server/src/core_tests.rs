//! Server tests: loopback UDP and the fake device. Nothing touches the real system.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use linkfuse_wire::frame::{HEADER_LEN, Header, Kind, MAX_DATAGRAM};
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::session::{HANDSHAKE_INIT_LEN, Initiator, MAX_INNER, Session};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::*;
use crate::testing::{FakeDeviceHandle, fake_device};

/// How long a test waits to be sure nothing comes.
const SILENCE: Duration = Duration::from_millis(500);
/// How long a test waits for something that should come.
const ARRIVE: Duration = Duration::from_secs(5);

struct Harness {
    addr: SocketAddr,
    server: PublicKey,
    client: StaticKeypair,
    dev: FakeDeviceHandle,
    /// Seconds added to the server's clock.
    offset: Arc<AtomicU64>,
    task: JoinHandle<io::Result<()>>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Harness {
    async fn start() -> Harness {
        test_log();
        let keypair = StaticKeypair::generate();
        let server = keypair.public;
        let client = StaticKeypair::generate();
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = socket.local_addr().expect("local addr");
        let (device, dev) = fake_device();
        let offset = Arc::new(AtomicU64::new(0));
        let off = offset.clone();
        let clock: Clock =
            Arc::new(move || Instant::now() + Duration::from_secs(off.load(Ordering::SeqCst)));
        let cfg = ServerConfig {
            listen: addr,
            keypair,
            client: client.public,
        };
        let task = tokio::spawn(run_with_clock(cfg, socket, device, clock));
        Harness {
            addr,
            server,
            client,
            dev,
            offset,
            task,
        }
    }

    fn advance(&self, secs: u64) {
        self.offset.fetch_add(secs, Ordering::SeqCst);
    }

    /// The server's clock, for the client's own session times.
    fn now(&self) -> Instant {
        Instant::now() + Duration::from_secs(self.offset.load(Ordering::SeqCst))
    }

    async fn socket(&self) -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.expect("bind client")
    }

    /// A full handshake from `sock` with the allowed client key.
    async fn handshake(&self, sock: &UdpSocket) -> Session {
        let (init, msg) = Initiator::new(&self.client, &self.server, self.now()).expect("init");
        sock.send_to(&msg, self.addr).await.expect("send init");
        let resp = recv_within(sock, ARRIVE).await.expect("a handshake response");
        init.finish(&resp).expect("the response finishes the handshake")
    }

    async fn send(&self, sock: &UdpSocket, s: &mut Session, kind: Kind, path: u8, data: &[u8]) {
        let mut out = Vec::new();
        s.seal(kind, path, data, &mut out).expect("seal");
        sock.send_to(&out, self.addr).await.expect("send");
    }
}

/// The log of all tests, at debug level. One global subscriber: tracing caches per log line
/// whether anyone listens, so a subscriber for one test only is unreliable when tests run in
/// parallel. Tests find their own lines by their client's address.
fn test_log() -> &'static Arc<Mutex<Vec<u8>>> {
    static LOG: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOG.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || LogBuf(writer.clone()))
            .finish();
        // Fails only if a subscriber was already set; then this log stays empty.
        let _ = tracing::subscriber::set_global_default(subscriber);
        buf
    })
}

#[derive(Clone)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn recv_within(sock: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 65536];
    match tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

/// Receives one datagram and opens it. Returns the kind, path and payload.
async fn recv_open(sock: &UdpSocket, s: &mut Session) -> (Kind, u8, Vec<u8>) {
    let datagram = recv_within(sock, ARRIVE).await.expect("a datagram");
    let mut out = Vec::new();
    let (kind, path) = s.open(&datagram, &mut out).expect("it opens");
    (kind, path, out)
}

/// A small IPv4-looking packet.
fn ipv4(tag: u8) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[27] = tag;
    p
}

/// Waits until the server handled everything sent before on `sock`: a keepalive comes back.
/// Datagrams and device packets reach the server by different ways, so their order is not
/// fixed without this.
async fn barrier(h: &Harness, sock: &UdpSocket, s: &mut Session, path: u8) {
    h.send(sock, s, Kind::Keepalive, path, b"barrier").await;
    let (kind, _, payload) = recv_open(sock, s).await;
    assert_eq!((kind, &payload[..]), (Kind::Keepalive, &b"barrier"[..]));
}

fn session_of(datagram: &[u8]) -> u32 {
    Header::parse(datagram).expect("header").0.session
}

#[tokio::test]
async fn authorised_client_gets_traffic_both_ways() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;

    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));

    h.dev.inject(&ipv4(2)).await.expect("inject");
    let (kind, path, payload) = recv_open(&sock, &mut s).await;
    assert_eq!((kind, path, payload), (Kind::Data, 0, ipv4(2)));
}

#[tokio::test]
async fn keepalive_is_answered_on_the_same_path() {
    let h = Harness::start().await;
    let a = h.socket().await;
    let b = h.socket().await;
    let mut s = h.handshake(&a).await;

    h.send(&b, &mut s, Kind::Keepalive, 3, b"probe-7").await;
    let (kind, path, payload) = recv_open(&b, &mut s).await;
    assert_eq!((kind, path, &payload[..]), (Kind::Keepalive, 3, &b"probe-7"[..]));
    assert_eq!(recv_within(&a, SILENCE).await, None);
}

#[tokio::test]
async fn unauthorised_client_gets_no_answer() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let stranger = StaticKeypair::generate();
    let (_init, msg) = Initiator::new(&stranger, &h.server, h.now()).expect("init");
    sock.send_to(&msg, h.addr).await.expect("send");
    assert_eq!(recv_within(&sock, SILENCE).await, None);
    assert_eq!(h.dev.next_written(Duration::from_millis(10)).await, None);
}

#[tokio::test]
async fn garbage_datagrams_get_no_answer() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;

    let mut data_header = Vec::new();
    Header::new(Kind::Data, 1, 0, 0).write(&mut data_header);
    let mut forged = data_header.clone();
    forged.extend_from_slice(&[0xAB; 40]);
    let mut short_init = Vec::new();
    Header::new(Kind::HandshakeInit, 1, 0, 0).write(&mut short_init);
    let mut random_init = short_init.clone();
    random_init.resize(HANDSHAKE_INIT_LEN, 0x5A);
    let mut resp = Vec::new();
    Header::new(Kind::HandshakeResp, 1, 0, 0).write(&mut resp);
    resp.resize(64, 1);

    let garbage: Vec<Vec<u8>> = vec![
        vec![],
        vec![1],
        vec![0xFF; HEADER_LEN - 1],
        vec![0; HEADER_LEN],
        data_header,
        forged,
        short_init,
        random_init,
        resp,
        vec![0x42; MAX_DATAGRAM + 1],
        // Bigger than the server's datagram limit. On Windows a too-small receive buffer
        // gives an error here, which must not stop the server.
        vec![0x42; 4000],
    ];
    for g in &garbage {
        sock.send_to(g, h.addr).await.expect("send");
    }
    assert_eq!(recv_within(&sock, SILENCE).await, None);

    // The server still works, and refuses forged and replayed transport datagrams.
    let mut s = h.handshake(&sock).await;
    let mut good = Vec::new();
    s.seal(Kind::Data, 0, &ipv4(9), &mut good).expect("seal");
    let mut bad_tag = good.clone();
    if let Some(last) = bad_tag.last_mut() {
        *last ^= 1;
    }
    sock.send_to(&bad_tag, h.addr).await.expect("send");
    sock.send_to(&good, h.addr).await.expect("send");
    sock.send_to(&good, h.addr).await.expect("send");
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(9)));
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    assert_eq!(recv_within(&sock, Duration::from_millis(50)).await, None);

    // A non-IPv4 payload is not written to the device.
    h.send(&sock, &mut s, Kind::Data, 0, &[0x60; 40]).await;
    h.send(&sock, &mut s, Kind::Data, 0, &[]).await;
    assert_eq!(h.dev.next_written(SILENCE).await, None);
}

#[tokio::test]
async fn version_mismatch_is_silent_on_server_and_logged() {
    let h = Harness::start().await;
    let sock = h.socket().await;
    let me = sock.local_addr().expect("local addr").to_string();
    let (_init, mut msg) = Initiator::new(&h.client, &h.server, h.now()).expect("init");
    msg[0] = 2;
    sock.send_to(&msg, h.addr).await.expect("send");
    assert_eq!(recv_within(&sock, SILENCE).await, None);

    let text = String::from_utf8_lossy(&test_log().lock().expect("log")).into_owned();
    let line = text
        .lines()
        .find(|l| l.contains(&me))
        .unwrap_or_else(|| panic!("no log line for {me} in:\n{text}"));
    assert!(line.contains("version 2"), "{line}");
    assert!(line.contains("DEBUG"), "{line}");
}

#[tokio::test]
async fn path_active_moves_the_return_path() {
    let mut h = Harness::start().await;
    let a = h.socket().await;
    let b = h.socket().await;
    let mut s = h.handshake(&a).await;

    // Path 0 from socket a, then path 1 from socket b: the last packet's path wins.
    h.send(&a, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());
    h.send(&b, &mut s, Kind::Data, 1, &ipv4(2)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());
    h.dev.inject(&ipv4(3)).await.expect("inject");
    assert_eq!(recv_open(&b, &mut s).await, (Kind::Data, 1, ipv4(3)));

    // PathActive (sent on path 1) makes path 0 the return path.
    h.send(&b, &mut s, Kind::PathActive, 1, &[0]).await;
    // A later packet on path 1 does not change it.
    h.send(&b, &mut s, Kind::Data, 1, &ipv4(4)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());
    h.dev.inject(&ipv4(5)).await.expect("inject");
    assert_eq!(recv_open(&a, &mut s).await, (Kind::Data, 0, ipv4(5)));
    assert_eq!(recv_within(&b, Duration::from_millis(100)).await, None);

    // A bad PathActive payload changes nothing.
    h.send(&b, &mut s, Kind::PathActive, 1, &[1, 1]).await;
    barrier(&h, &b, &mut s, 1).await;
    h.dev.inject(&ipv4(6)).await.expect("inject");
    assert_eq!(recv_open(&a, &mut s).await, (Kind::Data, 0, ipv4(6)));

    // Back to path 1.
    h.send(&a, &mut s, Kind::PathActive, 0, &[1]).await;
    barrier(&h, &a, &mut s, 0).await;
    h.dev.inject(&ipv4(7)).await.expect("inject");
    assert_eq!(recv_open(&b, &mut s).await, (Kind::Data, 1, ipv4(7)));
}

#[tokio::test]
async fn expired_session_is_not_used_and_client_must_handshake_again() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));

    h.advance(181);
    // The old session works in neither direction.
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(2)).await;
    h.send(&sock, &mut s, Kind::Keepalive, 0, &[]).await;
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    h.dev.inject(&ipv4(3)).await.expect("inject");
    assert_eq!(recv_within(&sock, SILENCE).await, None);

    // A new handshake brings traffic back.
    let mut s2 = h.handshake(&sock).await;
    h.send(&sock, &mut s2, Kind::Data, 0, &ipv4(4)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(4)));
    h.dev.inject(&ipv4(5)).await.expect("inject");
    assert_eq!(recv_open(&sock, &mut s2).await, (Kind::Data, 0, ipv4(5)));
}

#[tokio::test]
async fn expired_previous_session_is_not_used() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s1 = h.handshake(&sock).await;
    h.send(&sock, &mut s1, Kind::Data, 0, &ipv4(1)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());

    // A rekey at 100 s. Until the client uses the new session, the server keeps the old one.
    h.advance(100);
    let mut s2 = h.handshake(&sock).await;
    h.dev.inject(&ipv4(2)).await.expect("inject");
    let datagram = recv_within(&sock, ARRIVE).await.expect("a datagram");
    assert_eq!(session_of(&datagram), s1.id());

    // At 181 s the old session has expired: it is used in neither direction.
    h.advance(81);
    h.dev.inject(&ipv4(3)).await.expect("inject");
    assert_eq!(recv_within(&sock, SILENCE).await, None);
    h.send(&sock, &mut s1, Kind::Data, 0, &ipv4(4)).await;
    assert_eq!(h.dev.next_written(SILENCE).await, None);

    // The new session still works.
    h.send(&sock, &mut s2, Kind::Data, 0, &ipv4(5)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(5)));
    h.dev.inject(&ipv4(6)).await.expect("inject");
    let datagram = recv_within(&sock, ARRIVE).await.expect("a datagram");
    assert_eq!(session_of(&datagram), s2.id());
    let mut out = Vec::new();
    assert_eq!(s2.open(&datagram, &mut out), Ok((Kind::Data, 0)));
    assert_eq!(out, ipv4(6));
}

#[tokio::test]
async fn rekey_keeps_traffic_flowing() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s1 = h.handshake(&sock).await;
    h.send(&sock, &mut s1, Kind::Data, 0, &ipv4(1)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());

    h.advance(120);
    let mut s2 = h.handshake(&sock).await;
    // Packets still in flight under the old session are delivered.
    h.send(&sock, &mut s1, Kind::Data, 0, &ipv4(2)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(2)));
    // The first packet under the new session confirms it.
    h.send(&sock, &mut s2, Kind::Data, 0, &ipv4(3)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(3)));
    h.dev.inject(&ipv4(4)).await.expect("inject");
    assert_eq!(recv_open(&sock, &mut s2).await, (Kind::Data, 0, ipv4(4)));
    // From now on the old session is refused.
    h.send(&sock, &mut s1, Kind::Data, 0, &ipv4(5)).await;
    assert_eq!(h.dev.next_written(SILENCE).await, None);
}

#[tokio::test]
async fn handshake_flood_is_rate_limited() {
    let h = Harness::start().await;
    let sock = h.socket().await;
    for _ in 0..30 {
        let (_init, msg) = Initiator::new(&h.client, &h.server, h.now()).expect("init");
        sock.send_to(&msg, h.addr).await.expect("send");
    }
    let mut answers = 0;
    while recv_within(&sock, SILENCE).await.is_some() {
        answers += 1;
    }
    assert!((1..=10).contains(&answers), "{answers} answers");
}

#[test]
fn rate_limit_allows_ten_per_second() {
    let t0 = Instant::now();
    let mut limit = RateLimit::new();
    for i in 0..10 {
        assert!(limit.allow(t0 + Duration::from_millis(i)), "handshake {i}");
    }
    assert!(!limit.allow(t0 + Duration::from_millis(500)));
    assert!(!limit.allow(t0 + Duration::from_millis(999)));
    assert!(limit.allow(t0 + Duration::from_millis(1000)));
    // A clock that goes back does not open the gate again.
    let mut limit = RateLimit::new();
    for _ in 0..10 {
        assert!(limit.allow(t0 + Duration::from_secs(5)));
    }
    assert!(!limit.allow(t0));
}

#[tokio::test]
async fn device_packets_without_a_session_or_path_are_dropped() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    h.dev.inject(&ipv4(1)).await.expect("inject");
    assert_eq!(recv_within(&sock, SILENCE).await, None);
    // A session but no authenticated transport packet yet: no path, nothing is sent.
    let mut s = h.handshake(&sock).await;
    h.dev.inject(&ipv4(2)).await.expect("inject");
    assert_eq!(recv_within(&sock, SILENCE).await, None);
    // Oversized and non-IPv4 device packets are dropped too.
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(3)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());
    h.dev.inject(&vec![0x45; 1421]).await.expect("inject");
    h.dev.inject(&[0x60; 40]).await.expect("inject");
    h.dev.inject(&ipv4(4)).await.expect("inject");
    assert_eq!(recv_open(&sock, &mut s).await, (Kind::Data, 0, ipv4(4)));
    assert_eq!(recv_within(&sock, Duration::from_millis(100)).await, None);
}

// ---- Tester additions (Task 4) ----

#[tokio::test]
async fn replayed_datagrams_get_no_reply_and_are_not_delivered_twice() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;

    let mut data = Vec::new();
    s.seal(Kind::Data, 0, &ipv4(1), &mut data).expect("seal");
    let mut probe = Vec::new();
    s.seal(Kind::Keepalive, 0, b"once", &mut probe).expect("seal");
    sock.send_to(&data, h.addr).await.expect("send");
    sock.send_to(&probe, h.addr).await.expect("send");
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
    let (kind, _, payload) = recv_open(&sock, &mut s).await;
    assert_eq!((kind, &payload[..]), (Kind::Keepalive, &b"once"[..]));

    // Much newer traffic, then the old datagrams again, later and from another address.
    for i in 0..50u8 {
        h.send(&sock, &mut s, Kind::Data, 0, &ipv4(100 + i)).await;
    }
    for _ in 0..50 {
        assert!(h.dev.next_written(ARRIVE).await.is_some());
    }
    let other = h.socket().await;
    for from in [&sock, &other] {
        from.send_to(&data, h.addr).await.expect("replay");
        from.send_to(&probe, h.addr).await.expect("replay");
    }
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    assert_eq!(recv_within(&sock, Duration::from_millis(100)).await, None);
    assert_eq!(recv_within(&other, Duration::from_millis(100)).await, None);

    // The replay from `other` must not have moved the return path either.
    h.dev.inject(&ipv4(7)).await.expect("inject");
    assert_eq!(recv_open(&sock, &mut s).await, (Kind::Data, 0, ipv4(7)));
    assert_eq!(recv_within(&other, Duration::from_millis(100)).await, None);
}

#[tokio::test]
async fn replayed_handshake_init_gets_no_answer() {
    let h = Harness::start().await;
    let sock = h.socket().await;
    let (_init, msg) = Initiator::new(&h.client, &h.server, h.now()).expect("init");
    sock.send_to(&msg, h.addr).await.expect("send");
    assert!(recv_within(&sock, ARRIVE).await.is_some());
    // Same init again, also from another address: no answer.
    let other = h.socket().await;
    sock.send_to(&msg, h.addr).await.expect("send");
    other.send_to(&msg, h.addr).await.expect("send");
    assert_eq!(recv_within(&sock, SILENCE).await, None);
    assert_eq!(recv_within(&other, Duration::from_millis(100)).await, None);
}

#[tokio::test]
async fn data_at_max_inner_is_delivered_and_oversized_datagrams_are_dropped() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;

    let mut big = vec![0x45u8; MAX_INNER];
    big[1] = 7;
    h.send(&sock, &mut s, Kind::Data, 0, &big).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(big.clone()));

    // The client side refuses to seal more than MAX_INNER.
    let mut out = Vec::new();
    assert!(s.seal(Kind::Data, 0, &vec![0x45; MAX_INNER + 1], &mut out).is_err());

    // An oversized datagram with a valid header of this session. It cannot authenticate, so
    // it is silent and harmless.
    for extra in [1usize, 100, 2000, 60000] {
        let mut d = Vec::new();
        Header::new(Kind::Data, s.id(), 0, 999).write(&mut d);
        d.resize(HEADER_LEN + MAX_INNER + 16 + extra, 0x45);
        sock.send_to(&d, h.addr).await.expect("send");
    }
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    assert_eq!(recv_within(&sock, Duration::from_millis(100)).await, None);

    // Still alive in both directions.
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(5)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(5)));
    h.dev.inject(&big).await.expect("inject");
    assert_eq!(recv_open(&sock, &mut s).await, (Kind::Data, 0, big));
}

#[tokio::test]
async fn path_active_for_an_unknown_path_is_ignored() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    h.send(&sock, &mut s, Kind::Data, 2, &ipv4(1)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());

    // Path ids that were never seen, including the highest, and an empty payload.
    for p in [0u8, 1, 9, 200, 255] {
        h.send(&sock, &mut s, Kind::PathActive, 2, &[p]).await;
    }
    h.send(&sock, &mut s, Kind::PathActive, 2, &[]).await;
    barrier(&h, &sock, &mut s, 2).await;
    // Traffic still goes to the last known path.
    h.dev.inject(&ipv4(2)).await.expect("inject");
    assert_eq!(recv_open(&sock, &mut s).await, (Kind::Data, 2, ipv4(2)));
}

#[tokio::test]
async fn path_active_as_first_packet_does_not_panic() {
    let h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    h.send(&sock, &mut s, Kind::PathActive, 255, &[255]).await;
    barrier(&h, &sock, &mut s, 255).await;
    h.dev.inject(&ipv4(1)).await.expect("inject");
    assert_eq!(recv_open(&sock, &mut s).await, (Kind::Data, 255, ipv4(1)));
}

#[tokio::test]
async fn many_garbage_sources_get_no_answer_and_server_stays_healthy() {
    let mut h = Harness::start().await;
    let mut socks = Vec::new();
    for i in 0..300u32 {
        let sock = h.socket().await;
        let kinds = [Kind::Data, Kind::Keepalive, Kind::PathActive, Kind::HandshakeInit];
        let kind = kinds[i as usize % 4];
        let mut d = Vec::new();
        Header::new(kind, i, (i % 256) as u8, u64::from(i)).write(&mut d);
        let len = if kind == Kind::HandshakeInit { HANDSHAKE_INIT_LEN } else { 60 };
        d.resize(len, i as u8);
        sock.send_to(&d, h.addr).await.expect("send");
        socks.push(sock);
    }
    for sock in &socks {
        assert_eq!(recv_within(sock, Duration::from_millis(5)).await, None);
    }
    assert_eq!(h.dev.next_written(Duration::from_millis(100)).await, None);

    // Wait out the rate-limit window, then the real client works, and traffic goes only
    // to it.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let real = h.socket().await;
    let mut s = h.handshake(&real).await;
    h.send(&real, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
    h.dev.inject(&ipv4(2)).await.expect("inject");
    assert_eq!(recv_open(&real, &mut s).await, (Kind::Data, 0, ipv4(2)));
    for sock in &socks {
        assert_eq!(recv_within(sock, Duration::from_millis(2)).await, None);
    }
}

#[test]
fn server_path_table_is_a_fixed_array() {
    // The one table keyed by something the peer chooses is a fixed 256-slot array indexed by
    // the path id; nothing is keyed by source address.
    fn len_of<T, const N: usize>(_: &[T; N]) -> usize {
        N
    }
    let cfg = ServerConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        keypair: StaticKeypair::generate(),
        client: StaticKeypair::generate().public,
    };
    let server = Server::new(cfg, Arc::new(Instant::now));
    assert_eq!(len_of(&server.paths), 256);
}

#[tokio::test]
async fn device_packets_before_any_client_session_are_dropped_quietly() {
    let mut h = Harness::start().await;
    // More than the device queue holds; the reader must keep draining.
    for i in 0..600u32 {
        h.dev.inject(&ipv4(i as u8)).await.expect("inject");
    }
    h.dev.inject(&[]).await.expect("inject");
    h.dev.inject(&vec![0x45; 5000]).await.expect("inject");
    assert_eq!(h.dev.next_written(Duration::from_millis(200)).await, None);
    assert!(!h.task.is_finished(), "the server must still be running");
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
    // Nothing queued earlier comes out late.
    assert_eq!(recv_within(&sock, Duration::from_millis(200)).await, None);
}

#[tokio::test]
async fn rekeys_while_traffic_flows_in_both_directions() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(0)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());

    for round in 1..=4u8 {
        h.advance(120);
        let (init, msg) = Initiator::new(&h.client, &h.server, h.now()).expect("init");
        sock.send_to(&msg, h.addr).await.expect("send");
        // A device packet flows to the client while the handshake happens. The response and
        // the data datagram may arrive in either order.
        h.dev.inject(&ipv4(round)).await.expect("inject");
        let mut resp = None;
        let mut data = None;
        while resp.is_none() || data.is_none() {
            let d = recv_within(&sock, ARRIVE).await.expect("a datagram");
            match Header::parse(&d).map(|(hd, _)| hd.kind) {
                Ok(Kind::HandshakeResp) => resp = Some(d),
                _ => data = Some(d),
            }
        }
        let mut s_new = init.finish(&resp.expect("resp")).expect("finish");
        let d = data.expect("data");
        let mut out = Vec::new();
        // Sealed under the old session until the new one is confirmed (or the new one if the
        // handshake was processed first).
        let opened = if session_of(&d) == s.id() {
            s.open(&d, &mut out)
        } else {
            s_new.open(&d, &mut out)
        };
        assert_eq!(opened, Ok((Kind::Data, 0)), "round {round}");
        assert_eq!(out, ipv4(round));

        h.send(&sock, &mut s, Kind::Data, 0, &ipv4(50 + round)).await;
        assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(50 + round)));
        h.send(&sock, &mut s_new, Kind::Data, 0, &ipv4(100 + round)).await;
        assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(100 + round)));
        h.dev.inject(&ipv4(150 + round)).await.expect("inject");
        assert_eq!(
            recv_open(&sock, &mut s_new).await,
            (Kind::Data, 0, ipv4(150 + round))
        );
        s = s_new;
    }
}
