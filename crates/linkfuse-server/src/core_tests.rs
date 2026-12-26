//! Server tests: loopback UDP and the fake device. Nothing touches the real system.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use linkfuse_wire::frame::{HEADER_LEN, Header, Kind, MAX_DATAGRAM};
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::session::{
    HANDSHAKE_INIT_LEN, Initiator, MAC_LEN, MAX_INNER, Session, tai64n,
};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::*;
use crate::measure::FakePinger;
use crate::testing::{FakeDeviceHandle, fake_device, fake_device_batched};

/// How long a test waits to be sure nothing comes.
const SILENCE: Duration = Duration::from_millis(500);
/// How long a test waits for something that should come.
const ARRIVE: Duration = Duration::from_secs(5);

struct Harness {
    addr: SocketAddr,
    server: PublicKey,
    client: StaticKeypair,
    dev: FakeDeviceHandle,
    /// Milliseconds added to the server's clock.
    offset: Arc<AtomicU64>,
    /// With a frozen clock, time moves only by `advance`.
    frozen: Option<Instant>,
    task: JoinHandle<io::Result<()>>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Harness {
    async fn start() -> Harness {
        Harness::start_with(None, None, 1).await
    }

    /// A server whose clock stands still unless the test moves it.
    async fn start_frozen() -> Harness {
        Harness::start_with(Some(Instant::now()), None, 1).await
    }

    /// A server that measures with `pinger`.
    async fn start_measuring(pinger: FakePinger) -> Harness {
        Harness::start_with(None, Some(SharedPinger::new(pinger)), 1).await
    }

    /// A server whose device reads up to `batch` packets at once (TUN offload).
    async fn start_batched(batch: usize) -> Harness {
        Harness::start_with(None, None, batch).await
    }

    async fn start_with(
        frozen: Option<Instant>,
        pinger: Option<SharedPinger>,
        batch: usize,
    ) -> Harness {
        test_log();
        let keypair = StaticKeypair::generate();
        let server = keypair.public;
        let client = StaticKeypair::generate();
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = socket.local_addr().expect("local addr");
        let (device, dev) = fake_device_batched(batch);
        let offset = Arc::new(AtomicU64::new(0));
        let off = offset.clone();
        let clock: Clock = Arc::new(move || {
            frozen.unwrap_or_else(Instant::now) + Duration::from_millis(off.load(Ordering::SeqCst))
        });
        let cfg = ServerConfig {
            listen: addr,
            keypair,
            client: client.public,
            client_inner: DEFAULT_CLIENT_INNER,
            pinger,
        };
        let task = tokio::spawn(run_with_clock(cfg, socket, device, clock));
        Harness {
            addr,
            server,
            client,
            dev,
            offset,
            frozen,
            task,
        }
    }

    fn advance(&self, secs: u64) {
        self.advance_ms(secs * 1000);
    }

    fn advance_ms(&self, ms: u64) {
        self.offset.fetch_add(ms, Ordering::SeqCst);
    }

    /// The server's clock, for the client's own session times.
    fn now(&self) -> Instant {
        self.frozen.unwrap_or_else(Instant::now)
            + Duration::from_millis(self.offset.load(Ordering::SeqCst))
    }

    /// A valid init from the allowed client, not sent.
    fn init(&self) -> (Initiator, Vec<u8>) {
        Initiator::new(&self.client, &self.server, self.now()).expect("init")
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

/// The client's inner address in the tests (inside `DEFAULT_CLIENT_INNER`).
const CLIENT_IP: [u8; 4] = [198, 18, 0, 2];

/// A well-formed IPv4 packet of `len` bytes from `src` (header checksum not set).
fn ipv4_from(src: [u8; 4], len: usize, tag: u8) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(len).expect("len").to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&[203, 0, 113, 9]);
    p[len - 1] = tag;
    p
}

/// `ipv4_from` with the destination `dst`.
fn ipv4_to(src: [u8; 4], dst: [u8; 4], len: usize, tag: u8) -> Vec<u8> {
    let mut p = ipv4_from(src, len, tag);
    p[16..20].copy_from_slice(&dst);
    p
}

/// The source address of a well-formed IPv4 packet.
fn ipv4_source(packet: &[u8]) -> Option<std::net::Ipv4Addr> {
    ipv4_addresses(packet).map(|(src, _)| src)
}

/// A small IPv4 packet from the client's inner address.
fn ipv4(tag: u8) -> Vec<u8> {
    ipv4_from(CLIENT_IP, 28, tag)
}

/// A packet from the client's inner address, too big to be interactive: it may wait in the
/// reorder buffer.
fn big(tag: u8) -> Vec<u8> {
    ipv4_from(CLIENT_IP, 200, tag)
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

/// Waits until `done` is true, at most `ARRIVE`.
async fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + ARRIVE;
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting: {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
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

    // At 181 s the old session has expired and is dropped: it is used in neither direction.
    // A packet from the device now goes under the new session, the only one left.
    h.advance(81);
    h.dev.inject(&ipv4(3)).await.expect("inject");
    let datagram = recv_within(&sock, ARRIVE).await.expect("a datagram");
    assert_eq!(session_of(&datagram), s2.id());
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

/// Counts the datagrams that come back on `sock` until it is quiet.
async fn count_answers(sock: &UdpSocket) -> usize {
    let mut answers = 0;
    while recv_within(sock, SILENCE).await.is_some() {
        answers += 1;
    }
    answers
}

/// Sends `datagrams` to the server over and over from a socket of its own, until aborted.
/// About 20 per millisecond at most, so the loopback socket buffer never fills up.
fn spawn_flood(h: &Harness, datagrams: Vec<Vec<u8>>) -> JoinHandle<()> {
    let addr = h.addr;
    tokio::spawn(async move {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind flood");
        loop {
            for chunk in datagrams.chunks(20) {
                for d in chunk {
                    let _ = sock.send_to(d, addr).await;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    })
}

/// A valid init from the allowed client with its mac1 broken.
fn bad_mac1(h: &Harness) -> Vec<u8> {
    let (_, mut msg) = h.init();
    msg[HANDSHAKE_INIT_LEN - 1] ^= 0x01;
    msg
}

#[tokio::test]
async fn handshake_flood_is_rate_limited() {
    // The server's clock stands still: all 100 inits come within its first second.
    let h = Harness::start_frozen().await;
    let sock = h.socket().await;
    let inits: Vec<Vec<u8>> = (0..100).map(|_| h.init().1).collect();
    for msg in &inits {
        sock.send_to(msg, h.addr).await.expect("send");
    }
    // Each init has a newer timestamp than the one before, so only the bucket refuses them.
    let answers = count_answers(&sock).await;
    assert_eq!(answers, 10, "a full bucket: 10 answers in the first second");

    // The bucket refills at 10 per second: after 100 ms, one more.
    h.advance_ms(100);
    let inits: Vec<Vec<u8>> = (0..20).map(|_| h.init().1).collect();
    for msg in &inits {
        sock.send_to(msg, h.addr).await.expect("send");
    }
    assert_eq!(count_answers(&sock).await, 1);
}

#[test]
fn rate_limit_is_a_token_bucket_of_ten_per_second() {
    let t0 = Instant::now();
    let ms = |n: u64| t0 + Duration::from_millis(n);
    let mut limit = RateLimit::new(t0);
    // A full bucket: a burst of 10.
    for i in 0..10 {
        assert!(limit.allow(ms(i)), "handshake {i}");
    }
    assert!(!limit.allow(ms(10)));
    assert!(!limit.allow(ms(99)));
    // Then one token every 100 ms.
    assert!(limit.allow(ms(100)));
    assert!(!limit.allow(ms(150)));
    assert!(limit.allow(ms(200)));
    assert!(!limit.allow(ms(200)));
    // A steady stream for one second: the burst of 10, then one per 100 ms.
    let mut limit = RateLimit::new(t0);
    let allowed = (900..1900u64).filter(|&i| limit.allow(ms(i))).count();
    assert_eq!(allowed, 10 + 9);
    // A long quiet time fills the bucket to 10, not more.
    let mut limit = RateLimit::new(t0);
    let later = t0 + Duration::from_secs(3600);
    for i in 0..10 {
        assert!(limit.allow(later), "handshake {i}");
    }
    assert!(!limit.allow(later));
    // A clock that goes back does not open the gate again.
    let mut limit = RateLimit::new(t0);
    for _ in 0..10 {
        assert!(limit.allow(t0 + Duration::from_secs(5)));
    }
    assert!(!limit.allow(t0));
    assert!(!limit.allow(t0 + Duration::from_secs(5)));
}

#[tokio::test]
async fn handshake_without_valid_mac1_is_dropped_before_the_budget() {
    // A frozen clock: the budget never refills during the test.
    let h = Harness::start_frozen().await;
    let sock = h.socket().await;
    let other_server = StaticKeypair::generate();
    let mut bad = Vec::new();
    for _ in 0..30 {
        bad.push(bad_mac1(&h));
        // A mac1 made for another server's key.
        let (_, msg) = Initiator::new(&h.client, &other_server.public, h.now()).expect("init");
        bad.push(msg);
        // A valid body with the mac1 zeroed.
        let (_, mut msg) = h.init();
        msg[HANDSHAKE_INIT_LEN - MAC_LEN..].fill(0);
        bad.push(msg);
    }
    for d in &bad {
        sock.send_to(d, h.addr).await.expect("send");
    }
    assert_eq!(count_answers(&sock).await, 0);

    // The whole burst of 10 is still there.
    let mut answered = 0;
    for _ in 0..10 {
        let (init, msg) = h.init();
        sock.send_to(&msg, h.addr).await.expect("send");
        let resp = recv_within(&sock, ARRIVE).await.expect("a handshake response");
        init.finish(&resp).expect("the response finishes the handshake");
        answered += 1;
    }
    assert_eq!(answered, 10);
}

#[tokio::test]
async fn flood_of_bad_mac1_does_not_block_the_real_client() {
    let mut h = Harness::start().await;
    let flood = spawn_flood(&h, (0..200).map(|_| bad_mac1(&h)).collect());
    // Let the flood run for well over a second's budget first.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
    flood.abort();
}

#[tokio::test]
async fn replayed_valid_init_does_not_use_the_budget() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    // An attacker captures the client's valid init (and its handshake is done).
    let (init, captured) = h.init();
    sock.send_to(&captured, h.addr).await.expect("send");
    let resp = recv_within(&sock, ARRIVE).await.expect("a handshake response");
    init.finish(&resp).expect("finish");

    // Then replays it, without pause, while the real client handshakes again.
    let flood = spawn_flood(&h, vec![captured; 20]);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let mut s = h.handshake(&sock).await;
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
    // And once more, a full second's budget later: still fine.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut s = h.handshake(&sock).await;
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(2)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(2)));
    flood.abort();
}

#[test]
fn seen_inits_is_a_bounded_lru() {
    let mut seen = SeenInits::new();
    let d = |i: u32| SeenInits::hash(&i.to_le_bytes());
    // Checks and inserts like the server: a miss is remembered.
    let mut check = |i: u32| {
        let hit = seen.seen(&d(i));
        if !hit {
            seen.insert(d(i));
        }
        hit
    };
    for i in 0..SEEN_INITS as u32 {
        assert!(!check(i), "{i}");
    }
    // All are remembered; a repeat refreshes its place.
    for i in 0..SEEN_INITS as u32 {
        assert!(check(i), "{i}");
    }
    assert!(check(0));
    // One new entry pushes out the least recently seen (1), not the refreshed 0.
    assert!(!check(1000));
    assert!(check(0));
    assert!(!check(1));
    // Any number of new entries never grows it.
    for i in 2000..3000u32 {
        check(i);
    }
    assert_eq!(seen.len(), SEEN_INITS);
    assert_ne!(d(1), d(2));
}

#[tokio::test]
async fn path_address_change_is_followed() {
    let mut h = Harness::start().await;
    let a = h.socket().await;
    let mut s = h.handshake(&a).await;
    h.send(&a, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
    h.send(&a, &mut s, Kind::PathActive, 0, &[0]).await;
    barrier(&h, &a, &mut s, 0).await;
    h.dev.inject(&ipv4(2)).await.expect("inject");
    assert_eq!(recv_open(&a, &mut s).await, (Kind::Data, 0, ipv4(2)));

    // The NAT gives path 0 a new source port: no new handshake, same session.
    let b = h.socket().await;
    h.send(&b, &mut s, Kind::Data, 0, &ipv4(3)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(3)));
    h.dev.inject(&ipv4(4)).await.expect("inject");
    assert_eq!(recv_open(&b, &mut s).await, (Kind::Data, 0, ipv4(4)));
    assert_eq!(recv_within(&a, Duration::from_millis(100)).await, None);
    // Keepalives are answered at the new address too.
    barrier(&h, &b, &mut s, 0).await;
    assert_eq!(recv_within(&a, Duration::from_millis(100)).await, None);
}

#[tokio::test]
async fn old_timestamps_are_refused_after_restart_of_client() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let now = std::time::SystemTime::now();
    let (init, msg) =
        Initiator::with_timestamp(&h.client, &h.server, h.now(), tai64n(now)).expect("init");
    sock.send_to(&msg, h.addr).await.expect("send");
    let resp = recv_within(&sock, ARRIVE).await.expect("a handshake response");
    init.finish(&resp).expect("finish");

    // The client restarts with a clock that is behind, or the same time: refused, silently.
    for ts in [now - Duration::from_secs(60), now] {
        let (_, msg) =
            Initiator::with_timestamp(&h.client, &h.server, h.now(), tai64n(ts)).expect("init");
        sock.send_to(&msg, h.addr).await.expect("send");
    }
    assert_eq!(recv_within(&sock, SILENCE).await, None);

    // A newer timestamp is accepted and works.
    let later = now + Duration::from_secs(1);
    let (init, msg) =
        Initiator::with_timestamp(&h.client, &h.server, h.now(), tai64n(later)).expect("init");
    sock.send_to(&msg, h.addr).await.expect("send");
    let resp = recv_within(&sock, ARRIVE).await.expect("a handshake response");
    let mut s = init.finish(&resp).expect("finish");
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
}

#[tokio::test]
async fn handshake_after_expiry_forgets_old_paths() {
    let mut h = Harness::start().await;
    let a = h.socket().await;
    let mut s1 = h.handshake(&a).await;
    h.send(&a, &mut s1, Kind::Data, 0, &ipv4(1)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());
    h.send(&a, &mut s1, Kind::PathActive, 0, &[0]).await;
    barrier(&h, &a, &mut s1, 0).await;

    // The client restarts much later, from another address. Its new state has no paths yet.
    h.advance(181);
    let b = h.socket().await;
    let mut s2 = h.handshake(&b).await;
    h.dev.inject(&ipv4(2)).await.expect("inject");
    assert_eq!(recv_within(&a, SILENCE).await, None);
    assert_eq!(recv_within(&b, Duration::from_millis(100)).await, None);

    // Its first packet sets the return path; the old PathActive is gone.
    h.send(&b, &mut s2, Kind::Data, 1, &ipv4(3)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(3)));
    h.dev.inject(&ipv4(4)).await.expect("inject");
    assert_eq!(recv_open(&b, &mut s2).await, (Kind::Data, 1, ipv4(4)));
    assert_eq!(recv_within(&a, Duration::from_millis(100)).await, None);
}

#[tokio::test]
async fn data_with_foreign_source_address_is_dropped() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;

    let mut short_total = ipv4(1);
    short_total[2..4].copy_from_slice(&27u16.to_be_bytes());
    let mut long_total = ipv4(1);
    long_total[2..4].copy_from_slice(&29u16.to_be_bytes());
    let mut ihl_4 = ipv4(1);
    ihl_4[0] = 0x44;
    let mut ihl_too_long = ipv4(1);
    ihl_too_long[0] = 0x48;
    let mut v6 = ipv4(1);
    v6[0] = 0x65;
    let bad: Vec<Vec<u8>> = vec![
        ipv4_from([198, 18, 0, 4], 28, 1),
        ipv4_from([198, 17, 255, 255], 28, 1),
        ipv4_from([10, 0, 0, 2], 28, 1),
        ipv4_from([0, 0, 0, 0], 28, 1),
        ipv4_from([255, 255, 255, 255], 28, 1),
        short_total,
        long_total,
        ihl_4,
        ihl_too_long,
        v6,
        ipv4(1)[..19].to_vec(),
        vec![0x45],
        vec![],
    ];
    for p in &bad {
        h.send(&sock, &mut s, Kind::Data, 0, p).await;
    }
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    assert_eq!(recv_within(&sock, Duration::from_millis(50)).await, None);

    // Every address inside 198.18.0.0/30 is the client's.
    for last in 0..4u8 {
        let p = ipv4_from([198, 18, 0, last], 40, last);
        h.send(&sock, &mut s, Kind::Data, 0, &p).await;
        assert_eq!(h.dev.next_written(ARRIVE).await, Some(p));
    }
}

#[tokio::test]
async fn data_to_private_or_link_local_destination_is_dropped() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;

    let blocked: [[u8; 4]; 14] = [
        [169, 254, 169, 254], // the cloud metadata service
        [169, 254, 0, 1],
        [10, 0, 0, 1],
        [172, 16, 0, 1],
        [192, 168, 1, 1],
        [100, 64, 0, 1],
        [127, 0, 0, 1],
        [0, 0, 0, 0],
        [224, 0, 0, 251],
        [239, 255, 255, 250],
        [255, 255, 255, 255],
        [192, 0, 0, 170],
        [198, 18, 0, 1],
        [10, 66, 0, 1], // the server's own tunnel address
    ];
    for dst in blocked {
        let p = ipv4_to(CLIENT_IP, dst, 28, 1);
        h.send(&sock, &mut s, Kind::Data, 0, &p).await;
    }
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    // Silently: no answer of any kind.
    assert_eq!(recv_within(&sock, Duration::from_millis(50)).await, None);

    // The session still works, and a public destination passes.
    let p = ipv4_to(CLIENT_IP, [8, 8, 8, 8], 28, 2);
    h.send(&sock, &mut s, Kind::Data, 0, &p).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(p));
}

#[test]
fn blocked_destinations_are_the_local_and_special_ranges() {
    use std::net::Ipv4Addr;
    // Each range: its first and last address are blocked.
    let ranges: [([u8; 4], [u8; 4]); 10] = [
        ([0, 0, 0, 0], [0, 255, 255, 255]),           // "this network"
        ([10, 0, 0, 0], [10, 255, 255, 255]),         // RFC 1918
        ([100, 64, 0, 0], [100, 127, 255, 255]),      // CGNAT
        ([127, 0, 0, 0], [127, 255, 255, 255]),       // loopback
        ([169, 254, 0, 0], [169, 254, 255, 255]),     // link-local, metadata
        ([172, 16, 0, 0], [172, 31, 255, 255]),       // RFC 1918
        ([192, 0, 0, 0], [192, 0, 0, 255]),           // IETF protocol assignments
        ([192, 168, 0, 0], [192, 168, 255, 255]),     // RFC 1918
        ([198, 18, 0, 0], [198, 19, 255, 255]),       // benchmarking, the tunnel
        ([224, 0, 0, 0], [255, 255, 255, 255]),       // multicast, reserved, broadcast
    ];
    for (first, last) in ranges {
        assert!(is_never_tunnelled(Ipv4Addr::from(first)), "{first:?}");
        assert!(is_never_tunnelled(Ipv4Addr::from(last)), "{last:?}");
    }
    assert!(is_never_tunnelled(Ipv4Addr::new(169, 254, 169, 254)));
    // The shared list has no host bits set.
    for (addr, prefix) in linkfuse_wire::NEVER_TUNNELLED {
        let net = Ipv4Net::new(addr, prefix).expect("a prefix of at most 32");
        assert_eq!((net.addr(), net.prefix()), (addr, prefix));
    }
    // Public addresses, including the neighbours of each range, pass.
    for ip in [
        [8, 8, 8, 8],
        [1, 1, 1, 1],
        [203, 0, 113, 9],
        [1, 0, 0, 0],
        [9, 255, 255, 255],
        [11, 0, 0, 0],
        [100, 63, 255, 255],
        [100, 128, 0, 0],
        [126, 255, 255, 255],
        [128, 0, 0, 0],
        [169, 253, 255, 255],
        [169, 255, 0, 0],
        [172, 15, 255, 255],
        [172, 32, 0, 0],
        [191, 255, 255, 255],
        [192, 0, 1, 0],
        [192, 167, 255, 255],
        [192, 169, 0, 0],
        [198, 17, 255, 255],
        [198, 20, 0, 0],
        [223, 255, 255, 255],
    ] {
        assert!(!is_never_tunnelled(Ipv4Addr::from(ip)), "{ip:?}");
    }
}

#[test]
fn ipv4_addresses_reads_source_and_destination() {
    use std::net::Ipv4Addr;
    let p = ipv4_to([198, 18, 0, 2], [93, 184, 216, 34], 28, 0);
    assert_eq!(
        ipv4_addresses(&p),
        Some((Ipv4Addr::new(198, 18, 0, 2), Ipv4Addr::new(93, 184, 216, 34)))
    );
}

#[test]
fn ipv4_net_contains_only_its_addresses() {
    use std::net::Ipv4Addr;
    let net = DEFAULT_CLIENT_INNER;
    assert_eq!((net.addr(), net.prefix()), (Ipv4Addr::new(198, 18, 0, 0), 30));
    assert!(net.contains(Ipv4Addr::new(198, 18, 0, 0)));
    assert!(net.contains(Ipv4Addr::new(198, 18, 0, 3)));
    assert!(!net.contains(Ipv4Addr::new(198, 18, 0, 4)));
    assert!(!net.contains(Ipv4Addr::new(199, 18, 0, 1)));
    // Host bits in the address are cleared; prefixes over 32 are refused.
    let n = Ipv4Net::new(Ipv4Addr::new(10, 1, 2, 3), 8).expect("net");
    assert_eq!(n.addr(), Ipv4Addr::new(10, 0, 0, 0));
    assert!(n.contains(Ipv4Addr::new(10, 255, 0, 1)));
    assert!(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 33).is_none());
    let all = Ipv4Net::new(Ipv4Addr::new(1, 2, 3, 4), 0).expect("net");
    assert!(all.contains(Ipv4Addr::new(255, 255, 255, 255)));
    let one = Ipv4Net::new(Ipv4Addr::new(1, 2, 3, 4), 32).expect("net");
    assert!(one.contains(Ipv4Addr::new(1, 2, 3, 4)));
    assert!(!one.contains(Ipv4Addr::new(1, 2, 3, 5)));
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

    let big = ipv4_from(CLIENT_IP, MAX_INNER, 7);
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

// ---- Tester additions (Task 5) ----

/// A valid init whose timestamp is `base + ms`, so a test can make many in a known order.
fn init_at(h: &Harness, base: std::time::SystemTime, ms: u64) -> (Initiator, Vec<u8>) {
    Initiator::with_timestamp(
        &h.client,
        &h.server,
        h.now(),
        tai64n(base + Duration::from_millis(ms)),
    )
    .expect("init")
}

/// Sends `msg` and returns whether a datagram came back.
async fn answered(h: &Harness, sock: &UdpSocket, msg: &[u8]) -> bool {
    sock.send_to(msg, h.addr).await.expect("send");
    recv_within(sock, SILENCE).await.is_some()
}

/// Ten fresh handshakes in a row: the whole burst must still be available.
async fn assert_full_burst(h: &Harness, sock: &UdpSocket) {
    for i in 0..10 {
        let (init, msg) = h.init();
        sock.send_to(&msg, h.addr).await.expect("send");
        let resp = recv_within(sock, ARRIVE).await.unwrap_or_else(|| panic!("answer {i}"));
        init.finish(&resp).expect("finish");
    }
}

#[tokio::test]
async fn init_with_mac1_for_a_different_server_key_is_dropped_before_the_budget() {
    let h = Harness::start_frozen().await;
    let sock = h.socket().await;
    // Real bodies for this server, but the mac1 is computed with another server's key.
    let other = StaticKeypair::generate();
    let wrong = Mac1Key::new(&other.public);
    for _ in 0..40 {
        let (_, mut msg) = h.init();
        let body = HANDSHAKE_INIT_LEN - MAC_LEN;
        let mac = wrong.mac(&msg[..body]);
        msg[body..].copy_from_slice(&mac);
        sock.send_to(&msg, h.addr).await.expect("send");
    }
    assert_eq!(count_answers(&sock).await, 0);
    assert_full_burst(&h, &sock).await;
}

#[tokio::test]
async fn truncated_init_is_dropped_before_the_budget() {
    let h = Harness::start_frozen().await;
    let sock = h.socket().await;
    for cut in [1usize, 8, MAC_LEN - 1, MAC_LEN, MAC_LEN + 1, HEADER_LEN] {
        for _ in 0..8 {
            let (_, msg) = h.init();
            sock.send_to(&msg[..HANDSHAKE_INIT_LEN - cut], h.addr).await.expect("send");
        }
    }
    // One byte too long (an extra trailing byte after a valid mac1) is refused as well.
    let (_, mut long) = h.init();
    long.push(0);
    sock.send_to(&long, h.addr).await.expect("send");
    assert_eq!(count_answers(&sock).await, 0);
    assert_full_burst(&h, &sock).await;
}

/// Sends 65 distinct valid inits (answered one by one, the bucket refilled between them) and
/// leaves the bucket empty. Returns the inits in order.
async fn fill_seen_set(h: &Harness, sock: &UdpSocket, base: std::time::SystemTime) -> Vec<Vec<u8>> {
    let mut inits = Vec::new();
    for i in 0..(SEEN_INITS as u64 + 1) {
        if i >= 10 {
            h.advance_ms(100);
        }
        let (init, msg) = init_at(h, base, i);
        sock.send_to(&msg, h.addr).await.expect("send");
        let resp = recv_within(sock, ARRIVE).await.unwrap_or_else(|| panic!("answer {i}"));
        init.finish(&resp).expect("finish");
        inits.push(msg);
    }
    inits
}

#[tokio::test]
async fn the_65th_distinct_init_makes_the_server_forget_the_first() {
    let h = Harness::start_frozen().await;
    let sock = h.socket().await;
    let base = std::time::SystemTime::now();
    let inits = fill_seen_set(&h, &sock, base).await;

    // One token. A replay of init 0 is no longer remembered: it takes the token (and is then
    // refused by the timestamp check), so a fresh init right after finds the bucket empty.
    h.advance_ms(100);
    sock.send_to(&inits[0], h.addr).await.expect("send");
    assert_eq!(recv_within(&sock, SILENCE).await, None);
    let (_, fresh) = init_at(&h, base, 1000);
    assert!(!answered(&h, &sock, &fresh).await, "the token was used by the forgotten init");
}

#[tokio::test]
async fn an_init_still_in_the_set_does_not_take_a_token() {
    let h = Harness::start_frozen().await;
    let sock = h.socket().await;
    let base = std::time::SystemTime::now();
    let inits = fill_seen_set(&h, &sock, base).await;

    // Init 1 and init 64 are still remembered (only init 0 was pushed out): dropped before the
    // budget, so the one token is still there for a fresh init.
    h.advance_ms(100);
    sock.send_to(&inits[1], h.addr).await.expect("send");
    sock.send_to(&inits[SEEN_INITS], h.addr).await.expect("send");
    assert_eq!(recv_within(&sock, SILENCE).await, None);
    let (_, fresh) = init_at(&h, base, 1000);
    assert!(answered(&h, &sock, &fresh).await, "the token must be unused");
}

/// Sends `count` fresh inits at once and returns how many were answered.
async fn burst(
    h: &Harness,
    sock: &UdpSocket,
    base: std::time::SystemTime,
    n: &mut u64,
    count: u64,
) -> usize {
    for _ in 0..count {
        *n += 1;
        let (_, msg) = init_at(h, base, *n);
        sock.send_to(&msg, h.addr).await.expect("send");
    }
    count_answers(sock).await
}

#[tokio::test]
async fn token_bucket_refills_at_ten_per_second_on_the_server() {
    let h = Harness::start_frozen().await;
    let sock = h.socket().await;
    let base = std::time::SystemTime::now();
    let mut n = 0u64;
    assert_eq!(burst(&h, &sock, base, &mut n, 15).await, 10);
    // 500 ms: exactly 5 tokens.
    h.advance_ms(500);
    assert_eq!(burst(&h, &sock, base, &mut n, 15).await, 5);
    // 99 ms: still none. 1 ms more: one.
    h.advance_ms(99);
    assert_eq!(burst(&h, &sock, base, &mut n, 3).await, 0);
    h.advance_ms(1);
    assert_eq!(burst(&h, &sock, base, &mut n, 3).await, 1);
    // A long quiet time fills the bucket to 10 and no further.
    h.advance(60);
    assert_eq!(burst(&h, &sock, base, &mut n, 30).await, 10);
}

#[test]
fn token_bucket_keeps_the_partial_refill() {
    let t0 = Instant::now();
    let ms = |n: u64| t0 + Duration::from_millis(n);
    let mut limit = RateLimit::new(t0);
    for _ in 0..10 {
        assert!(limit.allow(t0));
    }
    // 150 ms: one token; the other 50 ms are not lost: the next comes at 200 ms.
    assert!(!limit.allow(ms(99)));
    assert!(limit.allow(ms(150)));
    assert!(!limit.allow(ms(199)));
    assert!(limit.allow(ms(200)));
    assert!(!limit.allow(ms(299)));
    assert!(limit.allow(ms(300)));
    // A partly drained bucket refills to 10 and no more.
    let mut limit = RateLimit::new(t0);
    for _ in 0..4 {
        assert!(limit.allow(t0));
    }
    let later = ms(10_000);
    for i in 0..10 {
        assert!(limit.allow(later), "{i}");
    }
    assert!(!limit.allow(later));
}

#[test]
fn ipv4_source_accepts_only_well_formed_packets() {
    use std::net::Ipv4Addr;
    let good = ipv4_from([198, 18, 0, 1], 28, 0);
    assert_eq!(ipv4_source(&good), Some(Ipv4Addr::new(198, 18, 0, 1)));
    // IHL 6 (24-byte header) is fine when it fits and the total length matches.
    let mut opts = ipv4_from([198, 18, 0, 1], 28, 0);
    opts[0] = 0x46;
    assert_eq!(ipv4_source(&opts), Some(Ipv4Addr::new(198, 18, 0, 1)));
    // Bad version nibble, IHL below 5, header longer than the packet.
    for v in [0u8, 1, 5, 6, 7, 15] {
        let mut p = good.clone();
        p[0] = (v << 4) | 5;
        assert_eq!(ipv4_source(&p), None, "version {v}");
    }
    for ihl in 0..5u8 {
        let mut p = good.clone();
        p[0] = 0x40 | ihl;
        assert_eq!(ipv4_source(&p), None, "ihl {ihl}");
    }
    let mut p = ipv4_from([198, 18, 0, 1], 24, 0);
    p[0] = 0x4F; // a 60-byte header in a 24-byte packet
    assert_eq!(ipv4_source(&p), None);
    // Claimed total length longer or shorter than the packet, or zero.
    for total in [0u16, 1, 27, 29, 0xFFFF] {
        let mut p = good.clone();
        p[2..4].copy_from_slice(&total.to_be_bytes());
        assert_eq!(ipv4_source(&p), None, "total {total}");
    }
    // Truncated below 20 bytes never panics and is refused.
    for len in 0..20 {
        assert_eq!(ipv4_source(&good[..len]), None, "len {len}");
    }
    assert_eq!(ipv4_source(&[0x60; 40]), None);
}

#[test]
fn client_inner_edges_of_a_slash_30() {
    use std::net::Ipv4Addr;
    let net = DEFAULT_CLIENT_INNER;
    // Network (.0) and broadcast (.3) addresses are inside: the check is the prefix only.
    for last in 0..=3u8 {
        assert!(net.contains(Ipv4Addr::new(198, 18, 0, last)), ".{last}");
    }
    for ip in [
        Ipv4Addr::new(198, 18, 0, 4),
        Ipv4Addr::new(198, 17, 255, 255),
        Ipv4Addr::new(198, 18, 1, 0),
        Ipv4Addr::new(198, 19, 0, 0),
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(255, 255, 255, 255),
    ] {
        assert!(!net.contains(ip), "{ip}");
    }
    let n31 = Ipv4Net::new(Ipv4Addr::new(198, 18, 0, 3), 31).expect("net");
    assert_eq!(n31.addr(), Ipv4Addr::new(198, 18, 0, 2));
    assert!(n31.contains(Ipv4Addr::new(198, 18, 0, 3)));
    assert!(!n31.contains(Ipv4Addr::new(198, 18, 0, 1)));
    assert!(!n31.contains(Ipv4Addr::new(198, 18, 0, 4)));
}

#[tokio::test]
async fn each_malformed_data_packet_is_dropped_alone_and_the_session_survives() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut p = ipv4(1);
    p[2..4].copy_from_slice(&1000u16.to_be_bytes());
    cases.push(("length longer than payload", p));
    let mut p = ipv4(1);
    p[2..4].copy_from_slice(&20u16.to_be_bytes());
    cases.push(("length shorter than payload", p));
    for v in [0x05u8, 0x15, 0x55, 0x65, 0xF5] {
        let mut p = ipv4(1);
        p[0] = v;
        cases.push(("bad version nibble", p));
    }
    for ihl in 0..5u8 {
        let mut p = ipv4(1);
        p[0] = 0x40 | ihl;
        cases.push(("IHL below 5", p));
    }
    let mut p = ipv4(1);
    p[0] = 0x4F;
    cases.push(("IHL longer than packet", p));
    let mut v6 = vec![0u8; 48];
    v6[0] = 0x60;
    v6[4..6].copy_from_slice(&8u16.to_be_bytes());
    v6[6] = 17;
    v6[7] = 64;
    v6[8..24].copy_from_slice(&[0xFD; 16]);
    cases.push(("IPv6", v6));
    for (name, p) in &cases {
        h.send(&sock, &mut s, Kind::Data, 0, p).await;
        assert_eq!(h.dev.next_written(Duration::from_millis(150)).await, None, "{name}");
    }
    assert_eq!(recv_within(&sock, Duration::from_millis(50)).await, None);
    // The session is intact: a good packet passes, and so does an IHL 6 packet.
    let mut opts = ipv4(2);
    opts[0] = 0x46;
    for p in [ipv4(3), opts] {
        h.send(&sock, &mut s, Kind::Data, 0, &p).await;
        assert_eq!(h.dev.next_written(ARRIVE).await, Some(p));
    }
}

#[tokio::test]
async fn dropped_inner_packet_still_moves_the_path_because_it_authenticated() {
    // Documented in the task 5 report: the path/last update happens before the inner check.
    let mut h = Harness::start().await;
    let a = h.socket().await;
    let b = h.socket().await;
    let mut s = h.handshake(&a).await;
    h.send(&a, &mut s, Kind::Data, 0, &ipv4(1)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());
    h.send(&b, &mut s, Kind::Data, 1, &ipv4_from([10, 0, 0, 1], 28, 2)).await;
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    h.dev.inject(&ipv4(3)).await.expect("inject");
    assert_eq!(recv_open(&b, &mut s).await, (Kind::Data, 1, ipv4(3)));
}

#[tokio::test]
async fn client_restart_within_the_session_replies_follow_the_first_new_packet() {
    let mut h = Harness::start().await;
    let a = h.socket().await;
    let mut s1 = h.handshake(&a).await;
    h.send(&a, &mut s1, Kind::Data, 0, &ipv4(1)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());

    // The client restarts: new socket, new handshake (newer timestamp), session still alive.
    let b = h.socket().await;
    let mut s2 = h.handshake(&b).await;
    // The handshake alone does not set a path (paths survive a rotation).
    h.dev.inject(&ipv4(2)).await.expect("inject");
    assert_eq!(recv_open(&a, &mut s1).await, (Kind::Data, 0, ipv4(2)));
    assert_eq!(recv_within(&b, Duration::from_millis(100)).await, None);
    // The first packet from the new port on the same path id moves it, and replies are
    // sealed under the new session.
    h.send(&b, &mut s2, Kind::Data, 0, &ipv4(3)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(3)));
    h.dev.inject(&ipv4(4)).await.expect("inject");
    assert_eq!(recv_open(&b, &mut s2).await, (Kind::Data, 0, ipv4(4)));
    assert_eq!(recv_within(&a, Duration::from_millis(100)).await, None);
}

#[tokio::test]
async fn client_restart_after_expiry_replies_go_to_the_new_port_on_the_same_path_id() {
    let mut h = Harness::start().await;
    let a = h.socket().await;
    let mut s1 = h.handshake(&a).await;
    h.send(&a, &mut s1, Kind::Data, 0, &ipv4(1)).await;
    assert!(h.dev.next_written(ARRIVE).await.is_some());
    h.send(&a, &mut s1, Kind::PathActive, 0, &[0]).await;
    barrier(&h, &a, &mut s1, 0).await;

    h.advance(200);
    let b = h.socket().await;
    let mut s2 = h.handshake(&b).await;
    // Fresh state: nothing to send to until the new client speaks (not even to old path 0).
    h.dev.inject(&ipv4(2)).await.expect("inject");
    assert_eq!(recv_within(&a, SILENCE).await, None);
    assert_eq!(recv_within(&b, Duration::from_millis(100)).await, None);
    // Same path id 0, new port: replies go there and never to the old address.
    h.send(&b, &mut s2, Kind::Data, 0, &ipv4(3)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(3)));
    for i in 4..8u8 {
        h.dev.inject(&ipv4(i)).await.expect("inject");
        assert_eq!(recv_open(&b, &mut s2).await, (Kind::Data, 0, ipv4(i)));
    }
    barrier(&h, &b, &mut s2, 0).await;
    assert_eq!(recv_within(&a, Duration::from_millis(100)).await, None);
    // The old session and its old address are dead.
    h.send(&a, &mut s1, Kind::Data, 0, &ipv4(9)).await;
    assert_eq!(h.dev.next_written(SILENCE).await, None);
}

#[test]
fn blocked_range_edges_and_public_neighbours_by_test_addresses() {
    use std::net::Ipv4Addr;
    // First and last address of each range, and the address just outside both ends.
    for (before, first, last, after) in [
        ([255, 255, 255, 255], [0, 0, 0, 0], [0, 255, 255, 255], [1, 0, 0, 0]),
        ([9, 255, 255, 255], [10, 0, 0, 0], [10, 255, 255, 255], [11, 0, 0, 0]),
        ([100, 63, 255, 255], [100, 64, 0, 0], [100, 127, 255, 255], [100, 128, 0, 0]),
        ([126, 255, 255, 255], [127, 0, 0, 0], [127, 255, 255, 255], [128, 0, 0, 0]),
        ([169, 253, 255, 255], [169, 254, 0, 0], [169, 254, 255, 255], [169, 255, 0, 0]),
        ([172, 15, 255, 255], [172, 16, 0, 0], [172, 31, 255, 255], [172, 32, 0, 0]),
        ([191, 255, 255, 255], [192, 0, 0, 0], [192, 0, 0, 255], [192, 0, 1, 0]),
        ([192, 167, 255, 255], [192, 168, 0, 0], [192, 168, 255, 255], [192, 169, 0, 0]),
        ([198, 17, 255, 255], [198, 18, 0, 0], [198, 19, 255, 255], [198, 20, 0, 0]),
        ([223, 255, 255, 255], [224, 0, 0, 0], [255, 255, 255, 255], [0, 0, 0, 0]),
    ] {
        assert!(is_never_tunnelled(Ipv4Addr::from(first)), "first {first:?}");
        assert!(is_never_tunnelled(Ipv4Addr::from(last)), "last {last:?}");
        // 255.255.255.255 and 0.0.0.0 are the wrap-around neighbours of the first and last
        // ranges and are blocked themselves; every other neighbour is public.
        for outside in [before, after] {
            let wraps = outside == [255, 255, 255, 255] || outside == [0, 0, 0, 0];
            assert_eq!(is_never_tunnelled(Ipv4Addr::from(outside)), wraps, "{outside:?}");
        }
    }
    assert!(is_never_tunnelled(Ipv4Addr::BROADCAST));
    assert!(!is_never_tunnelled(Ipv4Addr::new(1, 1, 1, 1)));
    // The documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24) are not blocked on
    // purpose: the other tests use 203.0.113.9 as a public destination.
    assert!(!is_never_tunnelled(Ipv4Addr::new(203, 0, 113, 10)));
    assert!(!is_never_tunnelled(Ipv4Addr::new(192, 0, 2, 1)));
    assert!(!is_never_tunnelled(Ipv4Addr::new(198, 51, 100, 1)));
}

#[tokio::test]
async fn blocked_range_edges_end_to_end_get_no_reply_and_public_neighbours_pass() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;

    let blocked: [[u8; 4]; 20] = [
        [0, 0, 0, 0],
        [0, 255, 255, 255],
        [10, 0, 0, 0],
        [10, 255, 255, 255],
        [100, 64, 0, 0],
        [100, 127, 255, 255],
        [127, 0, 0, 0],
        [127, 255, 255, 255],
        [169, 254, 0, 0],
        [169, 254, 255, 255],
        [172, 16, 0, 0],
        [172, 31, 255, 255],
        [192, 0, 0, 0],
        [192, 0, 0, 255],
        [192, 168, 0, 0],
        [192, 168, 255, 255],
        [198, 18, 0, 0],
        [198, 19, 255, 255],
        [224, 0, 0, 0],
        [255, 255, 255, 255],
    ];
    for dst in blocked {
        h.send(&sock, &mut s, Kind::Data, 0, &ipv4_to(CLIENT_IP, dst, 28, 1)).await;
    }
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    assert_eq!(recv_within(&sock, Duration::from_millis(50)).await, None);

    // Just outside each range, and a really public address, all pass.
    let public: [[u8; 4]; 11] = [
        [1, 1, 1, 1],
        [1, 0, 0, 0],
        [11, 0, 0, 0],
        [100, 63, 255, 255],
        [100, 128, 0, 0],
        [128, 0, 0, 0],
        [172, 15, 255, 255],
        [172, 32, 0, 0],
        [192, 169, 0, 0],
        [198, 20, 0, 0],
        [223, 255, 255, 255],
    ];
    for (i, dst) in public.into_iter().enumerate() {
        let p = ipv4_to(CLIENT_IP, dst, 28, u8::try_from(i).expect("small"));
        h.send(&sock, &mut s, Kind::Data, 0, &p).await;
        assert_eq!(h.dev.next_written(ARRIVE).await, Some(p), "{dst:?}");
    }
    // The dropped packets did not break the session: a keepalive is still answered, and
    // nothing else reached the device.
    barrier(&h, &sock, &mut s, 0).await;
    assert_eq!(h.dev.next_written(SILENCE).await, None);
}

#[tokio::test]
async fn blocked_destination_from_a_foreign_source_and_malformed_packets_stay_silent() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    // Both checks fail; still silent. Also a total-length mismatch to a blocked address.
    h.send(&sock, &mut s, Kind::Data, 0, &ipv4_to([8, 8, 8, 8], [10, 0, 0, 1], 28, 1)).await;
    let mut bad_len = ipv4_to(CLIENT_IP, [10, 0, 0, 1], 28, 1);
    bad_len[2..4].copy_from_slice(&40u16.to_be_bytes());
    h.send(&sock, &mut s, Kind::Data, 0, &bad_len).await;
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    assert_eq!(recv_within(&sock, Duration::from_millis(50)).await, None);
    barrier(&h, &sock, &mut s, 0).await;
}

/// Lines of the shared test log that came after `start` bytes.
fn log_since(start: usize) -> String {
    let log = test_log().lock().expect("log");
    String::from_utf8_lossy(&log[start.min(log.len())..]).into_owned()
}

#[tokio::test]
async fn old_init_from_the_paired_pc_is_warned_once_a_minute() {
    const WARNING: &str = "an init from the paired PC was refused as old (clock?)";
    let h = Harness::start_frozen().await;
    let sock = h.socket().await;
    let now = std::time::SystemTime::now();
    let (init, msg) =
        Initiator::with_timestamp(&h.client, &h.server, h.now(), tai64n(now)).expect("init");
    sock.send_to(&msg, h.addr).await.expect("send");
    let resp = recv_within(&sock, ARRIVE).await.expect("a handshake response");
    let mut s = init.finish(&resp).expect("finish");

    // Old inits from the paired key. Each is new bytes, so the copy check does not drop it.
    let old = |secs: u64| {
        let at = tai64n(now - Duration::from_secs(secs));
        Initiator::with_timestamp(&h.client, &h.server, h.now(), at)
            .expect("init")
            .1
    };
    // Other tests share the log, so count only the lines with this client's address.
    let me = sock.local_addr().expect("local addr").to_string();
    let count = |text: &str| {
        text.lines()
            .filter(|l| l.contains(&me) && l.contains(WARNING))
            .count()
    };

    let start = test_log().lock().expect("log").len();
    for i in 0..3 {
        sock.send_to(&old(10 + i), h.addr).await.expect("send");
        // A barrier: the server answers a keep-alive after the init above.
        h.send(&sock, &mut s, Kind::Keepalive, 0, b"b").await;
        recv_within(&sock, ARRIVE).await.expect("keep-alive answer");
    }
    let text = log_since(start);
    assert_eq!(count(&text), 1, "one warning for three refusals:\n{text}");

    h.advance(61);
    let start = test_log().lock().expect("log").len();
    sock.send_to(&old(20), h.addr).await.expect("send");
    h.send(&sock, &mut s, Kind::Keepalive, 0, b"b").await;
    recv_within(&sock, ARRIVE).await.expect("keep-alive answer");
    let text = log_since(start);
    assert_eq!(count(&text), 1, "warned again after a minute:\n{text}");
    let line = text.lines().find(|l| l.contains(WARNING)).expect("line");
    assert!(line.contains("WARN"), "{line}");
}

#[test]
fn blocked_destinations_are_the_shared_never_tunnelled_list() {
    // One list for both sides: what the server refuses, the PC always sends directly. Data to
    // the first and last address of each range is dropped; the neighbours pass.
    let now = Instant::now();
    let from = SocketAddr::from(([192, 0, 2, 7], 4000));
    let (mut server, client, server_key) = bare_server(Arc::new(move || now));
    let mut s = bare_handshake(&mut server, &client, &server_key, from, now);
    let mut send = |dst: u32| {
        let mut out = Vec::new();
        let packet = ipv4_to(CLIENT_IP, dst.to_be_bytes(), 28, 1);
        s.seal(Kind::Data, 0, &packet, &mut out).expect("seal");
        server.on_datagram(&out, from)
    };
    for (addr, prefix) in linkfuse_wire::NEVER_TUNNELLED {
        let first = u32::from(addr);
        let last = first | (u32::MAX >> prefix);
        assert_eq!(send(first), Action::Nothing, "{addr}/{prefix}");
        assert_eq!(send(last), Action::Nothing, "{addr}/{prefix}");
        for outside in [first.wrapping_sub(1), last.wrapping_add(1)] {
            let blocked = linkfuse_wire::is_never_tunnelled(outside.into());
            let want = if blocked { Action::Nothing } else { Action::Device };
            assert_eq!(send(outside), want, "{outside:#x}");
        }
    }
}

// ---- Batches (0.7) ----

mod batches {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::batch::fake::{FakeIo, FakeMsg, FakeNet, FakeSend};

    /// The PC's first path, its second path, and someone else. Test addresses: the socket is
    /// in memory, nothing is sent anywhere.
    const A: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 4000);
    const B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 4001);
    const STRANGER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 5000);

    /// A server on the in-memory socket.
    struct FakeHarness {
        net: Arc<FakeNet>,
        server: PublicKey,
        client: StaticKeypair,
        dev: FakeDeviceHandle,
        task: JoinHandle<io::Result<()>>,
    }

    impl Drop for FakeHarness {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl FakeHarness {
        fn start(max_segments: usize, one_per_recv: bool) -> FakeHarness {
            test_log();
            let keypair = StaticKeypair::generate();
            let server = keypair.public;
            let client = StaticKeypair::generate();
            let net = FakeNet::new(max_segments);
            net.one_per_recv.store(one_per_recv, Ordering::SeqCst);
            let (device, dev) = fake_device();
            let cfg = ServerConfig {
                listen: A,
                keypair,
                client: client.public,
                client_inner: DEFAULT_CLIENT_INNER,
                pinger: None,
            };
            let (socket, sender) = fake_sockets(&net);
            let task = tokio::spawn(run_on(cfg, socket, sender, device, Arc::new(Instant::now)));
            FakeHarness {
                net,
                server,
                client,
                dev,
                task,
            }
        }

        fn init(&self, keys: &StaticKeypair) -> (Initiator, Vec<u8>) {
            Initiator::new(keys, &self.server, Instant::now()).expect("init")
        }

        /// A full handshake from `from`, before the test's batch.
        async fn handshake(&self, from: SocketAddr) -> Session {
            let before = self.net.sent().len();
            let (init, msg) = self.init(&self.client);
            self.net.push_one(from, &msg);
            let sent = self.net.wait_sent(before + 1, ARRIVE).await;
            let (to, resp) = sent.get(before).expect("a handshake response");
            assert_eq!(*to, from);
            init.finish(resp).expect("the response finishes the handshake")
        }

        /// Waits until the server handled everything before: a keepalive comes back.
        async fn barrier(&self, s: &mut Session, from: SocketAddr) {
            let before = self.net.sent().len();
            self.net.push_one(from, &sealed(s, Kind::Keepalive, 0, b"end"));
            let sent = self.net.wait_sent(before + 1, ARRIVE).await;
            assert!(sent.len() > before, "the barrier keepalive was answered");
        }

        /// The packets the server wrote to the device, until it is quiet.
        async fn written(&mut self) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            while let Some(p) = self.dev.next_written(Duration::from_millis(50)).await {
                out.push(p);
            }
            out
        }
    }

    /// The upload loop's socket and the download loop's, both on the one in-memory network.
    fn fake_sockets(net: &Arc<FakeNet>) -> (BatchSocket<FakeIo>, BatchSocket<FakeIo>) {
        (
            BatchSocket::new(FakeIo(net.clone())),
            BatchSocket::send_only(FakeIo(net.clone())),
        )
    }

    fn sealed(s: &mut Session, kind: Kind, path: u8, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        s.seal(kind, path, data, &mut out).expect("seal");
        out
    }

    fn msg(from: SocketAddr, data: Vec<u8>) -> FakeMsg {
        FakeMsg {
            from,
            data,
            stride: 0,
        }
    }

    /// A reply as the test sees it: where it went, its kind, and for transport kinds the path
    /// and payload (opened with `s`).
    type Reply = (SocketAddr, Kind, Option<(u8, Vec<u8>)>);

    fn read_replies(sent: &[(SocketAddr, Vec<u8>)], s: &mut Session) -> Vec<Reply> {
        sent.iter()
            .map(|(to, d)| {
                let kind = Header::parse(d).expect("header").0.kind;
                if kind == Kind::HandshakeResp {
                    return (*to, kind, None);
                }
                let mut out = Vec::new();
                let (kind, path) = s.open(d, &mut out).expect("the reply opens");
                (*to, kind, Some((path, out)))
            })
            .collect()
    }

    /// Runs the mixed batch through a server and returns what it wrote to the device and what
    /// it replied after the two setup handshakes. `one_by_one` gives the server one datagram
    /// per receive; else the whole batch comes in one receive.
    async fn mixed_batch(one_by_one: bool) -> (Vec<Vec<u8>>, Vec<Reply>) {
        let mut h = FakeHarness::start(64, one_by_one);
        let mut s1 = h.handshake(A).await;
        let mut s2 = h.handshake(A).await;
        let setup = h.net.sent().len();

        let current = sealed(&mut s2, Kind::Data, 0, &ipv4(2));
        let stranger = StaticKeypair::generate();
        let (_init, stranger_init) = h.init(&stranger);
        let (_init3, new_init) = h.init(&h.client);
        let batch = vec![
            // The old session works until the new one is used.
            msg(A, sealed(&mut s1, Kind::Data, 0, &ipv4(1))),
            // The first packet under the new session confirms it and drops the old one.
            msg(A, current.clone()),
            // A replay.
            msg(A, current),
            // The old session is gone now.
            msg(A, sealed(&mut s1, Kind::Data, 0, &ipv4(9))),
            // Junk and a stranger's valid-looking init.
            msg(STRANGER, vec![0xAB; 40]),
            msg(STRANGER, stranger_init),
            // A keepalive on a second path.
            msg(B, sealed(&mut s2, Kind::Keepalive, 1, b"k1")),
            // A new handshake: s2 becomes the previous session.
            msg(A, new_init),
            // s2 still works as the previous session, and replies use it until the client
            // uses the new one.
            msg(A, sealed(&mut s2, Kind::Data, 0, &ipv4(3))),
            msg(A, sealed(&mut s2, Kind::Keepalive, 0, b"k2")),
        ];
        let count = batch.len();
        h.net.push(batch);
        h.barrier(&mut s2, A).await;

        let calls = h.net.recv_calls();
        if one_by_one {
            assert!(calls.iter().all(|&n| n == 1), "{calls:?}");
        } else {
            // The barrier may come in the same receive.
            assert!(
                calls.iter().any(|&n| n >= count),
                "the batch came in one receive: {calls:?}"
            );
        }
        let written = h.written().await;
        let sent = h.net.sent();
        let replies = read_replies(&sent[setup..], &mut s2);
        (written, replies)
    }

    #[tokio::test]
    async fn a_mixed_batch_gives_the_same_results_as_one_by_one() {
        let batched = mixed_batch(false).await;
        let single = mixed_batch(true).await;
        assert_eq!(batched, single);

        let (written, replies) = batched;
        assert_eq!(written, vec![ipv4(1), ipv4(2), ipv4(3)]);
        assert_eq!(
            replies,
            vec![
                (B, Kind::Keepalive, Some((1, b"k1".to_vec()))),
                (A, Kind::HandshakeResp, None),
                (A, Kind::Keepalive, Some((0, b"k2".to_vec()))),
                (A, Kind::Keepalive, Some((0, b"end".to_vec()))),
            ]
        );
    }

    #[tokio::test]
    async fn a_failed_send_in_a_batch_drops_only_that_datagram() {
        let h = FakeHarness::start(64, false);
        let mut s = h.handshake(A).await;
        let setup = h.net.sent().len();
        let paths: Vec<SocketAddr> = (0..4u16)
            .map(|i| SocketAddr::from(([192, 0, 2, 10], 6000 + i)))
            .collect();

        // Four replies to four addresses, so four sends. The 2nd is refused once as "would
        // block" (it waits and goes again), then the 3rd fails for good.
        h.net.script([
            None,
            Some(io::Error::from(io::ErrorKind::WouldBlock)),
            None,
            Some(io::Error::from(io::ErrorKind::ConnectionRefused)),
            None,
        ]);
        let batch: Vec<FakeMsg> = paths
            .iter()
            .zip(0u8..)
            .map(|(&from, i)| msg(from, sealed(&mut s, Kind::Keepalive, i, &[b'p', i])))
            .collect();
        h.net.push(batch);
        let sent = h.net.wait_sent(setup + 3, ARRIVE).await;
        // Give a wrong extra send the time to show.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let sent_after = h.net.sent();
        assert_eq!(sent_after.len(), sent.len(), "nothing more came");
        let replies = read_replies(&sent_after[setup..], &mut s);
        assert_eq!(
            replies,
            vec![
                (paths[0], Kind::Keepalive, Some((0, vec![b'p', 0]))),
                (paths[1], Kind::Keepalive, Some((1, vec![b'p', 1]))),
                (paths[3], Kind::Keepalive, Some((3, vec![b'p', 3]))),
            ]
        );
        assert_eq!(h.net.writable_waits(), 1);

        // The loop goes on: the address whose send failed is answered next time.
        h.net.push_one(paths[2], &sealed(&mut s, Kind::Keepalive, 2, b"again"));
        let sent = h.net.wait_sent(setup + 4, ARRIVE).await;
        let replies = read_replies(&sent[setup + 3..], &mut s);
        assert_eq!(
            replies,
            vec![(paths[2], Kind::Keepalive, Some((2, b"again".to_vec())))]
        );
    }

    #[tokio::test]
    async fn device_packets_of_one_wake_go_in_one_gso_send() {
        let h = FakeHarness::start(64, false);
        let mut s = h.handshake(A).await;
        // The client uses its session, so the return path is A.
        h.net.push_one(A, &sealed(&mut s, Kind::Keepalive, 0, b"x"));
        let setup = h.net.wait_sent(2, ARRIVE).await.len();
        assert_eq!(setup, 2);

        // Stop the download loop in the middle of a flush: the first device packet meets a full
        // socket, and the wait for writable lasts until the test releases it. (The loops have a
        // flush each; only the download loop sends here.)
        h.net.script([Some(io::Error::from(io::ErrorKind::WouldBlock))]);
        h.net.hold_writable();
        let hold = ipv4_from(CLIENT_IP, 900, 99);
        h.dev.inject(&hold).await.expect("inject");
        wait_until("the loop waits for writable", || h.net.writable_waits() == 1).await;

        // All packets wait for the loop before it can take any.
        let packets: Vec<Vec<u8>> = (0..10).map(|tag| ipv4_from(CLIENT_IP, 1000, tag)).collect();
        for p in &packets {
            h.dev.inject(p).await.expect("inject");
        }
        wait_until("the reader took all packets", || h.dev.pending() == 0).await;
        tokio::task::yield_now().await;
        h.net.release_writable();

        let sent = h.net.wait_sent(setup + 11, ARRIVE).await;
        let replies = read_replies(&sent[setup..], &mut s);
        let mut expected: Vec<Reply> = vec![(A, Kind::Data, Some((0, hold)))];
        expected.extend(packets.iter().map(|p| (A, Kind::Data, Some((0, p.clone())))));
        assert_eq!(replies, expected);
        // The ten packets went in one send with GSO.
        let sends = h.net.sends();
        let size = sent[setup + 1].1.len();
        assert_eq!(
            sends.last(),
            Some(&FakeSend {
                to: A,
                len: 10 * size,
                segment: Some(u16::try_from(size).expect("size")),
            }),
            "{sends:?}"
        );
    }

    /// A device whose writes take 50 ms each. It never gives packets.
    struct SlowDevice {
        net: Arc<FakeNet>,
        /// Each written packet, and how many datagrams the server had sent when its write
        /// ended.
        written: std::sync::Mutex<Vec<(Vec<u8>, usize)>>,
    }

    impl PacketDevice for SlowDevice {
        async fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }

        async fn send(&self, packet: &[u8]) -> io::Result<()> {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let sent = self.net.sent().len();
            self.written
                .lock()
                .expect("lock")
                .push((packet.to_vec(), sent));
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_slow_device_write_does_not_stop_socket_receives() {
        test_log();
        let keypair = StaticKeypair::generate();
        let server = keypair.public;
        let client = StaticKeypair::generate();
        let net = FakeNet::new(64);
        // One datagram per receive: the keepalive comes in the receive after the data.
        net.one_per_recv.store(true, Ordering::SeqCst);
        let device = Arc::new(SlowDevice {
            net: net.clone(),
            written: std::sync::Mutex::new(Vec::new()),
        });
        let cfg = ServerConfig {
            listen: A,
            keypair,
            client: client.public,
            client_inner: DEFAULT_CLIENT_INNER,
            pinger: None,
        };
        let (socket, sender) = fake_sockets(&net);
        let clock: Clock = Arc::new(Instant::now);
        let task = tokio::spawn(run_on(cfg, socket, sender, device.clone(), clock));

        let (init, init_msg) = Initiator::new(&client, &server, Instant::now()).expect("init");
        net.push_one(A, &init_msg);
        let sent = net.wait_sent(1, ARRIVE).await;
        let mut s = init.finish(&sent[0].1).expect("the handshake finishes");

        // A data packet for the device, and a keepalive right after it.
        net.push([
            msg(A, sealed(&mut s, Kind::Data, 0, &ipv4(1))),
            msg(A, sealed(&mut s, Kind::Keepalive, 0, b"k")),
        ]);
        let sent = net.wait_sent(2, ARRIVE).await;
        assert_eq!(
            read_replies(&sent[1..], &mut s),
            vec![(A, Kind::Keepalive, Some((0, b"k".to_vec())))]
        );
        wait_until("the device write ended", || {
            !device.written.lock().expect("lock").is_empty()
        })
        .await;
        let written = device.written.lock().expect("lock").clone();
        // The keepalive was answered while the write still waited.
        assert_eq!(written, vec![(ipv4(1), 2)]);
        task.abort();
    }

    /// A device that takes every write at once and keeps the tag of each packet.
    #[derive(Default)]
    struct CountingDevice {
        tags: std::sync::Mutex<Vec<u8>>,
    }

    impl PacketDevice for CountingDevice {
        async fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }

        async fn send(&self, packet: &[u8]) -> io::Result<()> {
            let tag = packet.last().copied().unwrap_or_default();
            self.tags.lock().expect("lock").push(tag);
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_long_burst_for_the_device_is_not_dropped() {
        test_log();
        let keypair = StaticKeypair::generate();
        let server = keypair.public;
        let client = StaticKeypair::generate();
        let net = FakeNet::new(64);
        let device = Arc::new(CountingDevice::default());
        let cfg = ServerConfig {
            listen: A,
            keypair,
            client: client.public,
            client_inner: DEFAULT_CLIENT_INNER,
            pinger: None,
        };
        let (socket, sender) = fake_sockets(&net);
        let clock: Clock = Arc::new(Instant::now);
        let task = tokio::spawn(run_on(cfg, socket, sender, device.clone(), clock));
        let (init, init_msg) = Initiator::new(&client, &server, Instant::now()).expect("init");
        net.push_one(A, &init_msg);
        let sent = net.wait_sent(1, ARRIVE).await;
        let mut s = init.finish(&sent[0].1).expect("the handshake finishes");

        // Twenty full batches at once, five times the writer's buffers: the loop must let the
        // writer run between batches.
        let count = 20 * BATCH;
        let burst: Vec<FakeMsg> = (0..count)
            .map(|i| {
                let tag = u8::try_from(i % 256).expect("tag");
                msg(A, sealed(&mut s, Kind::Data, 0, &ipv4(tag)))
            })
            .collect();
        net.push(burst);
        wait_until("every packet was written", || {
            device.tags.lock().expect("lock").len() >= count
        })
        .await;
        let tags = device.tags.lock().expect("lock").clone();
        let expected: Vec<u8> = (0..count)
            .map(|i| u8::try_from(i % 256).expect("tag"))
            .collect();
        assert_eq!(tags, expected);
        task.abort();
    }

    /// A device whose writes each take a few turns of the scheduler, as a busy device's
    /// might. It keeps the number of each packet, in its last two bytes.
    #[derive(Default)]
    struct BusyDevice {
        numbers: std::sync::Mutex<Vec<u16>>,
    }

    impl PacketDevice for BusyDevice {
        async fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }

        async fn send(&self, packet: &[u8]) -> io::Result<()> {
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            let number = match packet {
                [.., a, b] => u16::from_be_bytes([*a, *b]),
                _ => u16::MAX,
            };
            self.numbers.lock().expect("lock").push(number);
            Ok(())
        }
    }

    /// Many receives of 1 to 63 datagrams, none a full batch, and a device that is slow to
    /// write: the loop lets the writer catch up, so its queue never overflows.
    #[tokio::test]
    async fn small_batches_for_a_slow_device_are_not_dropped() {
        test_log();
        let keypair = StaticKeypair::generate();
        let server = keypair.public;
        let client = StaticKeypair::generate();
        let net = FakeNet::new(64);
        let device = Arc::new(BusyDevice::default());
        let cfg = ServerConfig {
            listen: A,
            keypair,
            client: client.public,
            client_inner: DEFAULT_CLIENT_INNER,
            pinger: None,
        };
        let (socket, sender) = fake_sockets(&net);
        let clock: Clock = Arc::new(Instant::now);
        let task = tokio::spawn(run_on(cfg, socket, sender, device.clone(), clock));
        let (init, init_msg) = Initiator::new(&client, &server, Instant::now()).expect("init");
        net.push_one(A, &init_msg);
        let sent = net.wait_sent(1, ARRIVE).await;
        let mut s = init.finish(&sent[0].1).expect("the handshake finishes");

        // Receives of 1 to 63 datagrams, four times the writer's buffers in all.
        let mut limits = Vec::new();
        let mut count = 0;
        while count < 4 * WRITE_BUFFERS {
            let n = (limits.len() * 37) % (BATCH - 1) + 1;
            limits.push(n);
            count += n;
        }
        assert!(limits.iter().all(|&n| (1..BATCH).contains(&n)));
        let numbered = |i: usize| {
            let mut p = ipv4_from(CLIENT_IP, 30, 0);
            p[28..].copy_from_slice(&u16::try_from(i).expect("number").to_be_bytes());
            p
        };
        let burst: Vec<FakeMsg> = (0..count)
            .map(|i| msg(A, sealed(&mut s, Kind::Data, 0, &numbered(i))))
            .collect();
        net.limit_recvs(limits.iter().copied());
        net.push(burst);
        wait_until("every packet was written", || {
            device.numbers.lock().expect("lock").len() >= count
        })
        .await;
        // Every receive took its limit: no full batch made the loop wait.
        assert_eq!(net.recv_calls()[1..=limits.len()], limits[..]);
        let numbers = device.numbers.lock().expect("lock").clone();
        let expected: Vec<u16> = (0..count)
            .map(|i| u16::try_from(i).expect("number"))
            .collect();
        assert_eq!(numbers, expected, "no packet dropped, in order");
        task.abort();
    }

    /// A server with a client that said `Hello` (2 datagrams sent so far). The server's clock
    /// stands still, so no hold runs out.
    async fn bonding<D: PacketDevice + 'static>(
        device: Arc<D>,
    ) -> (Arc<FakeNet>, Session, JoinHandle<io::Result<()>>) {
        test_log();
        let keypair = StaticKeypair::generate();
        let server = keypair.public;
        let client = StaticKeypair::generate();
        let net = FakeNet::new(64);
        let cfg = ServerConfig {
            listen: A,
            keypair,
            client: client.public,
            client_inner: DEFAULT_CLIENT_INNER,
            pinger: None,
        };
        let (socket, sender) = fake_sockets(&net);
        let start = Instant::now();
        let clock: Clock = Arc::new(move || start);
        let task = tokio::spawn(run_on(cfg, socket, sender, device, clock));
        let (init, init_msg) = Initiator::new(&client, &server, start).expect("init");
        net.push_one(A, &init_msg);
        let sent = net.wait_sent(1, ARRIVE).await;
        let mut s = init.finish(&sent[0].1).expect("the handshake finishes");
        let mut hello = Vec::new();
        Control::Hello {
            features: Features::ALL_08,
        }
        .encode(&mut hello);
        net.push_one(A, &sealed(&mut s, Kind::Control, 0, &hello));
        net.wait_sent(2, ARRIVE).await;
        (net, s, task)
    }

    /// Upload `i` of 200 bytes, with its number at the end.
    fn upload(s: &Session, i: usize, path: u8, flags: Flags) -> Vec<u8> {
        let mut p = ipv4_from(CLIENT_IP, 200, 0);
        p[198..].copy_from_slice(&u16::try_from(i).expect("number").to_be_bytes());
        let mut out = Vec::new();
        s.sealer()
            .seal_flagged(Kind::Data, path, flags, &p, &mut out)
            .expect("seal");
        out
    }

    /// The longest release of the reorder buffer (`MAX_HELD` packets) reaches the device, and so
    /// do the plain packets that come in the same receive, right behind it.
    #[tokio::test]
    async fn a_full_release_of_held_uploads_is_not_dropped() {
        let device = Arc::new(BusyDevice::default());
        let (net, s, task) = bonding(device.clone()).await;
        let data = |i, path, flags| upload(&s, i, path, flags);
        let written = || device.numbers.lock().expect("lock").len();
        // Bonded data on both paths: from now on a bonded upload waits for a lower counter.
        net.push([
            msg(A, data(0, 0, Flags::BONDED)),
            msg(B, data(1, 1, Flags::BONDED)),
        ]);
        // Upload 2 is missing, and as many as the buffer holds come after it.
        let missing = data(2, 0, Flags::BONDED);
        let held: Vec<FakeMsg> = (3..3 + MAX_HELD)
            .map(|i| msg(A, data(i, 0, Flags::BONDED)))
            .collect();
        net.push(held);
        // An answered keepalive: the server has handled all of them.
        let mut keepalive = Vec::new();
        s.sealer()
            .seal_flagged(Kind::Keepalive, 0, Flags::NONE, b"k", &mut keepalive)
            .expect("seal");
        net.push_one(A, &keepalive);
        net.wait_sent(3, ARRIVE).await;
        wait_until("the first two were written", || written() >= 2).await;
        assert_eq!(written(), 2, "the others wait");

        // It comes, with plain uploads behind it: the rest of its receive and two more.
        let count = 3 + MAX_HELD + 3 * BATCH - 1;
        let mut rest = vec![msg(A, missing)];
        rest.extend((3 + MAX_HELD..count).map(|i| msg(A, data(i, 0, Flags::NONE))));
        net.push(rest);
        wait_until("the last packet was written", || {
            let numbers = device.numbers.lock().expect("lock");
            numbers.last().is_some_and(|&n| usize::from(n) == count - 1)
        })
        .await;
        let numbers = device.numbers.lock().expect("lock").clone();
        assert_eq!(numbers.len(), count, "some were dropped");
        assert!(numbers.iter().map(|&n| usize::from(n)).eq(0..count), "in order");
        task.abort();
    }

    /// A device whose first write never ends.
    #[derive(Default)]
    struct StuckDevice {
        writes: std::sync::atomic::AtomicUsize,
    }

    impl PacketDevice for StuckDevice {
        async fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }

        async fn send(&self, _packet: &[u8]) -> io::Result<()> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            std::future::pending().await
        }
    }

    /// The writer's queue fills up behind a write that never ends. The loop does not wait for
    /// it: more packets for the device are dropped, and the socket is still answered.
    #[tokio::test]
    async fn a_stuck_device_does_not_stop_the_loop() {
        test_log();
        let keypair = StaticKeypair::generate();
        let server = keypair.public;
        let client = StaticKeypair::generate();
        let net = FakeNet::new(64);
        let device = Arc::new(StuckDevice::default());
        let cfg = ServerConfig {
            listen: A,
            keypair,
            client: client.public,
            client_inner: DEFAULT_CLIENT_INNER,
            pinger: None,
        };
        let (socket, sender) = fake_sockets(&net);
        let clock: Clock = Arc::new(Instant::now);
        let task = tokio::spawn(run_on(cfg, socket, sender, device.clone(), clock));
        let (init, init_msg) = Initiator::new(&client, &server, Instant::now()).expect("init");
        net.push_one(A, &init_msg);
        let sent = net.wait_sent(1, ARRIVE).await;
        let mut s = init.finish(&sent[0].1).expect("the handshake finishes");

        // More packets than the writer has buffers, in receives of 50, then a keepalive.
        let count = WRITE_BUFFERS + 100;
        let mut burst: Vec<FakeMsg> = (0..count)
            .map(|i| {
                let tag = u8::try_from(i % 256).expect("tag");
                msg(A, sealed(&mut s, Kind::Data, 0, &ipv4(tag)))
            })
            .collect();
        burst.push(msg(A, sealed(&mut s, Kind::Keepalive, 0, b"k")));
        net.limit_recvs(std::iter::repeat_n(50, count.div_ceil(50)));
        net.push(burst);
        let sent = net.wait_sent(2, ARRIVE).await;
        assert_eq!(
            read_replies(&sent[1..], &mut s),
            vec![(A, Kind::Keepalive, Some((0, b"k".to_vec())))]
        );
        assert_eq!(device.writes.load(Ordering::SeqCst), 1, "the first write never ended");
        task.abort();
    }

    /// The device takes nothing, and two full releases of the reorder buffer come: more than the
    /// writer's queue holds. The rest is dropped. The queue keeps room for the plain uploads
    /// after them, so it never overflows, which would end the server.
    #[tokio::test]
    async fn two_full_releases_to_a_stuck_device_do_not_stop_the_server() {
        const { assert!(2 * MAX_HELD > WRITE_QUEUE) };
        let device = Arc::new(StuckDevice::default());
        let (net, mut s, task) = bonding(device.clone()).await;
        net.push([
            msg(A, upload(&s, 0, 0, Flags::BONDED)),
            msg(B, upload(&s, 1, 1, Flags::BONDED)),
        ]);
        for _ in 0..2 {
            let missing = upload(&s, 2, 0, Flags::BONDED);
            let held: Vec<FakeMsg> = (0..MAX_HELD)
                .map(|i| msg(A, upload(&s, i, 0, Flags::BONDED)))
                .collect();
            net.push(held);
            net.push_one(A, &missing);
        }
        let plain: Vec<FakeMsg> = (0..WRITE_BUFFERS)
            .map(|i| msg(A, upload(&s, i, 0, Flags::NONE)))
            .collect();
        net.push(plain);
        net.push_one(A, &sealed(&mut s, Kind::Keepalive, 0, b"k"));
        let sent = net.wait_sent(3, 4 * ARRIVE).await;
        assert_eq!(
            read_replies(&sent[2..], &mut s),
            vec![(A, Kind::Keepalive, Some((0, b"k".to_vec())))]
        );
        assert_eq!(device.writes.load(Ordering::SeqCst), 1, "the first write never ended");
        assert!(!task.is_finished(), "the server runs");
        task.abort();
    }

    /// A device that gives runs of packets, up to 8 per read, as an offload read does.
    struct RunDevice {
        runs: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<Vec<u8>>>>,
        /// Reads that did not get exactly 8 buffers of `MAX_DATAGRAM` bytes.
        odd_reads: std::sync::atomic::AtomicUsize,
    }

    impl PacketDevice for RunDevice {
        async fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the reader uses recv_batch"))
        }

        async fn send(&self, _packet: &[u8]) -> io::Result<()> {
            Ok(())
        }

        fn batch_size(&self) -> usize {
            8
        }

        async fn recv_batch(
            &self,
            bufs: &mut [Vec<u8>],
            lens: &mut [usize],
        ) -> io::Result<usize> {
            let odd = bufs.len() != 8
                || lens.len() != 8
                || bufs.iter().any(|b| b.len() != MAX_DATAGRAM);
            if odd {
                self.odd_reads.fetch_add(1, Ordering::SeqCst);
            }
            let Some(run) = self.runs.lock().await.recv().await else {
                // No more runs: the device is quiet.
                return std::future::pending().await;
            };
            for ((buf, len), p) in bufs.iter_mut().zip(lens.iter_mut()).zip(&run) {
                buf[..p.len()].copy_from_slice(p);
                *len = p.len();
            }
            Ok(run.len().min(bufs.len()))
        }
    }

    /// A device that reads up to 8 packets at once. Runs of 0 to 8 packets, mixed: most are
    /// good, some too long, some not IPv4, more than the reader's buffers in all. Only the good
    /// ones go to the client, each once, in order, and the reader never runs out of buffers.
    #[tokio::test]
    async fn runs_from_a_batch_device_are_checked_one_by_one() {
        test_log();
        let keypair = StaticKeypair::generate();
        let server = keypair.public;
        let client = StaticKeypair::generate();
        let net = FakeNet::new(64);
        let (runs_tx, runs_rx) = tokio::sync::mpsc::unbounded_channel();
        let device = Arc::new(RunDevice {
            runs: tokio::sync::Mutex::new(runs_rx),
            odd_reads: std::sync::atomic::AtomicUsize::new(0),
        });
        let cfg = ServerConfig {
            listen: A,
            keypair,
            client: client.public,
            client_inner: DEFAULT_CLIENT_INNER,
            pinger: None,
        };
        let (socket, sender) = fake_sockets(&net);
        let clock: Clock = Arc::new(Instant::now);
        let task = tokio::spawn(run_on(cfg, socket, sender, device.clone(), clock));
        let (init, init_msg) = Initiator::new(&client, &server, Instant::now()).expect("init");
        net.push_one(A, &init_msg);
        let sent = net.wait_sent(1, ARRIVE).await;
        let mut s = init.finish(&sent[0].1).expect("the handshake finishes");
        // The client uses its session, so the return path is A.
        net.push_one(A, &sealed(&mut s, Kind::Keepalive, 0, b"x"));
        let setup = net.wait_sent(2, ARRIVE).await.len();
        assert_eq!(setup, 2);

        // Packet j: too long when j % 7 == 3, not IPv4 when j % 7 == 5, else good. Each has
        // its number in its last two bytes.
        // A too-long packet fits in a buffer.
        const { assert!(MAX_INNER < MAX_DATAGRAM) };
        let packet = |j: usize| {
            let len = if j % 7 == 3 { MAX_INNER + 1 } else { 40 };
            let mut p = ipv4_from([203, 0, 113, 9], len, 0);
            p[16..20].copy_from_slice(&CLIENT_IP);
            if j % 7 == 5 {
                p[0] = 0x60;
            }
            p[len - 2..].copy_from_slice(&u16::try_from(j).expect("number").to_be_bytes());
            p
        };
        let mut good = Vec::new();
        let mut j = 0;
        for r in 0..200 {
            let run: Vec<Vec<u8>> = (0..r % 9)
                .map(|_| {
                    let p = packet(j);
                    if j % 7 != 3 && j % 7 != 5 {
                        good.push(p.clone());
                    }
                    j += 1;
                    p
                })
                .collect();
            runs_tx.send(run).expect("the device is there");
        }
        assert!(j > DEVICE_BUFFERS, "more packets than buffers: {j}");

        let sent = net.wait_sent(setup + good.len(), ARRIVE).await;
        assert_eq!(sent.len(), setup + good.len(), "the reader did not stop");
        let replies = read_replies(&sent[setup..], &mut s);
        let expected: Vec<Reply> = good
            .iter()
            .map(|p| (A, Kind::Data, Some((0, p.clone()))))
            .collect();
        assert_eq!(replies, expected);
        assert_eq!(device.odd_reads.load(Ordering::SeqCst), 0, "each read got 8 buffers");
        task.abort();
    }
}

// ---- The device side (0.7) ----

/// The reader has a fixed set of buffers. A packet comes in a buffer of the set, and the
/// reader stops when all of them are out, until one comes back.
#[tokio::test]
async fn device_reader_reuses_its_buffers() {
    let (device, dev) = fake_device();
    let mut reader = DeviceReader::spawn(device);
    let packet = |i: usize| ipv4_from(CLIENT_IP, 100 + i % 50, u8::try_from(i % 256).expect("tag"));
    let total = DEVICE_BUFFERS + 10;
    let feeder = tokio::spawn(async move {
        for i in 0..total {
            dev.inject(&packet(i)).await.expect("inject");
        }
        dev
    });

    // Take all buffers and keep them.
    let mut out = Vec::new();
    let mut batch = Vec::new();
    while out.len() < DEVICE_BUFFERS {
        let n = tokio::time::timeout(ARRIVE, reader.packets.recv_many(&mut batch, BATCH))
            .await
            .expect("packets come");
        assert!(n > 0, "the reader stopped");
        out.extend(batch.drain(..).map(|p| p.expect("a packet")));
    }
    assert_eq!(out.len(), DEVICE_BUFFERS);
    for (i, p) in out.iter().enumerate() {
        assert_eq!(p.bytes(), &packet(i)[..]);
        assert_eq!(p.buf.capacity(), MAX_DATAGRAM);
    }
    // All are held, so their addresses differ; none is new while they are held.
    let addresses: Vec<usize> = out.iter().map(|p| p.buf.as_ptr() as usize).collect();
    // Nothing more comes while every buffer is out.
    assert!(
        tokio::time::timeout(SILENCE, reader.packets.recv())
            .await
            .is_err(),
        "a packet came without a free buffer"
    );

    // Give back ten: the last ten packets come in exactly those buffers.
    let back: Vec<usize> = addresses[..10].to_vec();
    for p in out.drain(..10) {
        reader.give_back(p.buf);
    }
    let mut more = Vec::new();
    while more.len() < 10 {
        let n = tokio::time::timeout(ARRIVE, reader.packets.recv_many(&mut batch, BATCH))
            .await
            .expect("packets come");
        assert!(n > 0, "the reader stopped");
        more.extend(batch.drain(..).map(|p| p.expect("a packet")));
    }
    for (k, p) in more.iter().enumerate() {
        assert_eq!(p.bytes(), &packet(DEVICE_BUFFERS + k)[..]);
        assert!(back.contains(&(p.buf.as_ptr() as usize)), "a new buffer was made");
    }
    feeder.await.expect("the feeder");
}

/// The client sends three datagrams in one GSO call. On loopback the kernel hands them to the
/// server's socket as one GRO run (the socket has UDP GRO on); the server must split it and
/// write each packet once, in order.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_gso_burst_from_the_client_is_split_into_its_datagrams() {
    use std::sync::atomic::Ordering::SeqCst;
    // Only this test sends a GSO run to a socket with GRO on, so the count moves by this one.
    let runs_before = crate::batch::GRO_RUNS.load(SeqCst);
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    let packets: Vec<Vec<u8>> = (1..=3).map(|tag| ipv4_from(CLIENT_IP, 600, tag)).collect();
    let mut run = Vec::new();
    let mut size = 0;
    for p in &packets {
        let mut d = Vec::new();
        s.seal(Kind::Data, 0, p, &mut d).expect("seal");
        size = d.len();
        run.extend_from_slice(&d);
    }
    crate::batch::try_send_gso(&sock, h.addr, &run, u16::try_from(size).expect("size"))
        .expect("GSO send");
    for p in &packets {
        assert_eq!(h.dev.next_written(ARRIVE).await.as_ref(), Some(p));
    }
    assert_eq!(h.dev.next_written(SILENCE).await, None);
    // The three came as one run: the split above really was a GRO split.
    assert!(crate::batch::GRO_RUNS.load(SeqCst) > runs_before, "no GRO run came");
}

/// Many device packets at once reach the client in order, each once (on Linux with GSO).
/// 30 full packets fit in the client socket's receive buffer, also on Windows (64 KiB).
#[tokio::test]
async fn a_burst_of_device_packets_reaches_the_client_in_order() {
    let h = Harness::start().await;
    let sock = h.socket().await;
    let mut s = h.handshake(&sock).await;
    h.send(&sock, &mut s, Kind::Keepalive, 0, b"x").await;
    recv_open(&sock, &mut s).await;
    let packets: Vec<Vec<u8>> = (0..30).map(|tag| ipv4_from(CLIENT_IP, MAX_INNER, tag)).collect();
    for p in &packets {
        h.dev.inject(p).await.expect("inject");
    }
    for p in &packets {
        assert_eq!(recv_open(&sock, &mut s).await, (Kind::Data, 0, p.clone()));
    }
    assert_eq!(recv_within(&sock, SILENCE).await, None);
}

// ---- Two threads, one per direction (0.7) ----

/// A packet from the internet to the client, with `tag` as its last byte.
fn to_client(tag: u8) -> Vec<u8> {
    ipv4_to([203, 0, 113, 9], CLIENT_IP, 40, tag)
}

/// The client rekeys. Until it uses the new session, downloads go under the old one; from the
/// first packet under the new session on, only under the new one.
#[tokio::test]
async fn a_download_is_sealed_with_the_new_session_after_a_confirmed_rotation() {
    let mut h = Harness::start().await;
    let sock = h.socket().await;
    let mut s1 = h.handshake(&sock).await;
    h.send(&sock, &mut s1, Kind::Data, 0, &ipv4(1)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
    h.dev.inject(&to_client(1)).await.expect("inject");
    assert_eq!(recv_open(&sock, &mut s1).await, (Kind::Data, 0, to_client(1)));

    h.advance(120);
    let mut s2 = h.handshake(&sock).await;
    assert_ne!(s1.id(), s2.id());
    // Not confirmed yet: the old session.
    for tag in 2..5 {
        h.dev.inject(&to_client(tag)).await.expect("inject");
        let datagram = recv_within(&sock, ARRIVE).await.expect("a datagram");
        assert_eq!(session_of(&datagram), s1.id(), "packet {tag}");
        let mut out = Vec::new();
        assert_eq!(s1.open(&datagram, &mut out), Ok((Kind::Data, 0)));
        assert_eq!(out, to_client(tag));
    }

    // The first packet under the new session confirms it. Once it is on the device, the
    // download side has the change.
    h.send(&sock, &mut s2, Kind::Data, 0, &ipv4(2)).await;
    assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(2)));
    for tag in 5..40 {
        h.dev.inject(&to_client(tag)).await.expect("inject");
    }
    for tag in 5..40 {
        let datagram = recv_within(&sock, ARRIVE).await.expect("a datagram");
        assert_eq!(session_of(&datagram), s2.id(), "packet {tag}");
        let mut out = Vec::new();
        assert_eq!(s2.open(&datagram, &mut out), Ok((Kind::Data, 0)));
        assert_eq!(out, to_client(tag));
    }
    assert_eq!(recv_within(&sock, Duration::from_millis(100)).await, None);
}

/// A server state for the download side's own checks, without a socket.
fn bare_server(clock: Clock) -> (Server, StaticKeypair, PublicKey) {
    let keypair = StaticKeypair::generate();
    let server = keypair.public;
    let client = StaticKeypair::generate();
    let cfg = ServerConfig {
        listen: SocketAddr::from(([192, 0, 2, 1], 443)),
        keypair,
        client: client.public,
        client_inner: DEFAULT_CLIENT_INNER,
        pinger: None,
    };
    (Server::new(cfg, clock), client, server)
}

/// A handshake with `server` from `from` at `now`. Returns the client's session.
fn bare_handshake(
    server: &mut Server,
    client: &StaticKeypair,
    server_key: &PublicKey,
    from: SocketAddr,
    now: Instant,
) -> Session {
    let (init, msg) = Initiator::new(client, server_key, now).expect("init");
    assert_eq!(server.on_datagram(&msg, from), Action::Send(from));
    init.finish(&server.out).expect("the response finishes the handshake")
}

/// The download side refuses a sealer once its session is 180 s old, on its own, before the
/// upload side has said anything, and lets go of it at once.
#[test]
fn no_packet_is_sealed_after_the_session_expired() {
    let start = Instant::now();
    let offset = Arc::new(AtomicU64::new(0));
    let off = offset.clone();
    let clock: Clock = Arc::new(move || start + Duration::from_millis(off.load(Ordering::SeqCst)));
    let at = |ms: u64| offset.store(ms, Ordering::SeqCst);
    let a = SocketAddr::from(([192, 0, 2, 7], 4000));
    let (mut server, client, server_key) = bare_server(clock.clone());
    let mut s1 = bare_handshake(&mut server, &client, &server_key, a, start);
    let mut out = Vec::new();
    s1.seal(Kind::Keepalive, 0, b"k", &mut out).expect("seal");
    assert_eq!(server.on_datagram(&out, a), Action::Send(a));

    let published = server.send_side();
    let key = Arc::downgrade(published.current.as_ref().expect("a session"));
    let mut down = Download::new(clock.clone(), Arc::default());
    down.side = published;
    assert_eq!(down.seal(&to_client(1)), Some(a));
    let mut plain = Vec::new();
    assert_eq!(s1.open(&down.out, &mut plain), Ok((Kind::Data, 0)));
    assert_eq!(plain, to_client(1));

    // Just before 180 s it still seals; at 180 s it does not, and the sealer is gone.
    at(180_000 - 1);
    assert_eq!(down.seal(&to_client(2)), Some(a));
    at(180_000);
    assert_eq!(down.seal(&to_client(3)), None);
    assert!(down.side.current.is_none() && down.side.previous.is_none());
    assert_eq!(down.seal(&to_client(4)), None);

    // The upload side drops it too; then the send key is gone from memory.
    server.drop_expired(clock());
    let published = server.send_side();
    assert!(published.current.is_none() && published.previous.is_none());
    drop(published);
    assert!(key.upgrade().is_none(), "the expired send key is still held");

    // During a rekey the previous session seals until the client uses the new one. Once the
    // previous one is 180 s old, the download side moves to the new one by itself, as the
    // upload side does when it drops the previous session.
    at(200_000);
    let mut s2 = bare_handshake(&mut server, &client, &server_key, a, clock());
    s2.seal(Kind::Keepalive, 0, b"k", &mut out).expect("seal");
    assert_eq!(server.on_datagram(&out, a), Action::Send(a));
    at(300_000);
    let s3 = bare_handshake(&mut server, &client, &server_key, a, clock());
    down.side = server.send_side();
    assert!(down.side.previous.is_some(), "the new session is not confirmed yet");
    assert_eq!(down.seal(&to_client(5)), Some(a));
    assert_eq!(session_of(&down.out), s2.id());
    at(380_000);
    assert_eq!(down.seal(&to_client(6)), Some(a));
    assert_eq!(session_of(&down.out), s3.id());
    assert!(down.side.previous.is_none());
    // And at 180 s of the new one, nothing.
    at(480_000);
    assert_eq!(down.seal(&to_client(7)), None);
}

/// The client's path moves to another address (a NAT change, another port): device packets
/// follow it at once, every time, and never go to the old address.
#[tokio::test]
async fn the_download_follows_a_roam() {
    let mut h = Harness::start().await;
    let socks = [h.socket().await, h.socket().await, h.socket().await];
    let mut s = h.handshake(&socks[0]).await;
    let mut tag = 0u8;
    // The packet that moves the path: data or a keepalive, both authenticated. Once it is on
    // the device or answered, the download side has the change.
    let moves = [(0, false), (1, false), (2, true), (0, true), (1, false)];
    for (round, (to, by_keepalive)) in (0u8..).zip(moves) {
        let sock = &socks[to];
        if by_keepalive {
            barrier(&h, sock, &mut s, 0).await;
        } else {
            h.send(sock, &mut s, Kind::Data, 0, &ipv4(round)).await;
            assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(round)));
        }
        for _ in 0..5 {
            tag += 1;
            h.dev.inject(&to_client(tag)).await.expect("inject");
            let got = recv_open(sock, &mut s).await;
            assert_eq!(got, (Kind::Data, 0, to_client(tag)), "round {round}");
        }
        for (other, o) in socks.iter().enumerate() {
            if other != to {
                assert_eq!(recv_within(o, Duration::from_millis(20)).await, None, "round {round}");
            }
        }
    }
}

/// A device that has packets for the client all the time, until `stop`. It keeps the number
/// of each packet written to it, in the packet's last two bytes.
struct FloodDevice {
    packet: Vec<u8>,
    made: AtomicU64,
    stop: std::sync::atomic::AtomicBool,
    written: Mutex<Vec<u16>>,
}

impl PacketDevice for FloodDevice {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        if self.stop.load(Ordering::SeqCst) {
            return Err(io::Error::other("the test is over"));
        }
        let n = self.packet.len();
        buf[..n].copy_from_slice(&self.packet);
        self.made.fetch_add(1, Ordering::Relaxed);
        Ok(n)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if let [.., a, b] = packet {
            self.written.lock().expect("lock").push(u16::from_be_bytes([*a, *b]));
        }
        Ok(())
    }
}

/// The real two threads. While the download side sends as fast as it can, the client uploads
/// numbered packets: every one reaches the device, in order. The test only sends more when the
/// earlier ones were written, so no socket buffer overflows; it checks results, not times.
#[test]
fn an_upload_during_a_flooding_download_is_not_starved() {
    test_log();
    let keypair = StaticKeypair::generate();
    let server_key = keypair.public;
    let client = StaticKeypair::generate();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let addr = socket.local_addr().expect("local addr");
    let device = Arc::new(FloodDevice {
        packet: ipv4_to([203, 0, 113, 9], CLIENT_IP, MAX_INNER, 0),
        made: AtomicU64::new(0),
        stop: std::sync::atomic::AtomicBool::new(false),
        written: Mutex::new(Vec::new()),
    });
    let cfg = ServerConfig {
        listen: addr,
        keypair,
        client: client.public,
        client_inner: DEFAULT_CLIENT_INNER,
        pinger: None,
    };
    let download = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let dev = device.clone();
    let server = std::thread::spawn(move || run_threads(cfg, socket, dev, download));

    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
    sock.connect(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_millis(200))).expect("timeout");
    let mut buf = vec![0u8; 65536];
    let (init, msg) = Initiator::new(&client, &server_key, Instant::now()).expect("init");
    sock.send(&msg).expect("send init");
    let n = sock.recv(&mut buf).expect("a handshake response");
    let mut s = init.finish(&buf[..n]).expect("the handshake finishes");
    // A keepalive sets the path: from now on the download floods this socket.
    let mut out = Vec::new();
    s.seal(Kind::Keepalive, 0, b"go", &mut out).expect("seal");
    sock.send(&out).expect("send");

    let deadline = Instant::now() + Duration::from_secs(60);
    let made_before = device.made.load(Ordering::Relaxed);
    let total: u16 = 3000;
    let step: u16 = 50;
    let mut next = 0u16;
    while next < total {
        for i in next..next + step {
            let mut p = ipv4_from(CLIENT_IP, 100, 0);
            p[98..].copy_from_slice(&i.to_be_bytes());
            s.seal(Kind::Data, 0, &p, &mut out).expect("seal");
            sock.send(&out).expect("send");
        }
        next += step;
        while device.written.lock().expect("lock").len() < usize::from(next) {
            assert!(Instant::now() < deadline, "the upload is starved");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let made_after = device.made.load(Ordering::Relaxed);
    let written = device.written.lock().expect("lock").clone();
    assert_eq!(written, (0..total).collect::<Vec<u16>>(), "every upload packet, in order");
    assert!(made_after > made_before, "the download ran during the upload");
    // The download reached the client too, sealed under its session.
    let mut plain = Vec::new();
    let mut data = false;
    while !data {
        assert!(Instant::now() < deadline, "no download datagram came");
        if let Ok(n) = sock.recv(&mut buf) {
            data = matches!(s.open(&buf[..n], &mut plain), Ok((Kind::Data, 0)));
        }
    }

    // The download side stops on a device error, and the upload side with it.
    device.stop.store(true, Ordering::SeqCst);
    let result = server.join().expect("the server thread");
    assert!(result.is_err(), "the server stops with the device");
}

// ---- The download side's state (0.7.1) ----

mod download_side {
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};
    use std::task::Poll;

    use super::*;
    use crate::batch::fake::{FakeIo, FakeNet};

    /// The PC's address, and another one after a roam. Test addresses: nothing is sent.
    const A: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 4000);
    const B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)), 4001);

    /// A clock that moves only when the test says, from a fixed start.
    struct TestClock {
        start: Instant,
        offset: Arc<AtomicU64>,
    }

    impl TestClock {
        fn new() -> TestClock {
            TestClock {
                start: Instant::now(),
                offset: Arc::new(AtomicU64::new(0)),
            }
        }

        fn clock(&self) -> Clock {
            let (start, off) = (self.start, self.offset.clone());
            Arc::new(move || start + Duration::from_millis(off.load(Ordering::SeqCst)))
        }

        fn now(&self) -> Instant {
            self.start + Duration::from_millis(self.offset.load(Ordering::SeqCst))
        }

        fn advance(&self, secs: u64) {
            self.offset.fetch_add(secs * 1000, Ordering::SeqCst);
        }
    }

    /// The client sends a keepalive from `from` under `s`: it authenticates (and confirms `s`).
    fn keepalive(server: &mut Server, s: &mut Session, from: SocketAddr) {
        let mut out = Vec::new();
        s.seal(Kind::Keepalive, 0, b"k", &mut out).expect("seal");
        assert_eq!(server.on_datagram(&out, from), Action::Send(from));
    }

    /// A device that gives the runs the test sends it, each in one read.
    struct RunsDevice {
        runs: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<Vec<u8>>>>,
    }

    impl PacketDevice for RunsDevice {
        async fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the reader uses recv_batch"))
        }

        async fn send(&self, _packet: &[u8]) -> io::Result<()> {
            Ok(())
        }

        fn batch_size(&self) -> usize {
            8
        }

        async fn recv_batch(
            &self,
            bufs: &mut [Vec<u8>],
            lens: &mut [usize],
        ) -> io::Result<usize> {
            let Some(run) = self.runs.lock().await.recv().await else {
                return std::future::pending().await;
            };
            for ((buf, len), p) in bufs.iter_mut().zip(lens.iter_mut()).zip(&run) {
                buf[..p.len()].copy_from_slice(p);
                *len = p.len();
            }
            Ok(run.len().min(bufs.len()))
        }
    }

    fn runs_device() -> (mpsc::UnboundedSender<Vec<Vec<u8>>>, Arc<RunsDevice>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let device = RunsDevice {
            runs: tokio::sync::Mutex::new(rx),
        };
        (tx, Arc::new(device))
    }

    /// A send side to publish at the `n`th next reading of the clock (see `publish_on_seal`).
    type Armed = Arc<Mutex<Option<(usize, SendSide)>>>;

    /// The download loop's clock, read once for each packet it seals. When armed, the upload
    /// side publishes a new send side at the `n`th packet: in the middle of a batch.
    fn publish_on_seal(tx: Arc<watch::Sender<SendSide>>, now: Instant) -> (Clock, Armed) {
        let armed: Armed = Arc::new(Mutex::new(None));
        let arm = armed.clone();
        let clock: Clock = Arc::new(move || {
            let mut slot = arm.lock().expect("lock");
            if let Some((n, _)) = slot.as_mut() {
                *n -= 1;
                if *n == 0
                    && let Some((_, side)) = slot.take()
                {
                    tx.send_replace(side);
                }
            }
            now
        });
        (clock, armed)
    }

    /// The upload side changes the send half while the download side seals a batch. Nothing of
    /// that batch goes out under the old send half: it is sealed again under the new one, and
    /// when there is no send half any more, nothing of it goes out.
    #[tokio::test]
    async fn a_batch_is_sealed_again_when_the_send_half_changes_during_it() {
        let now = Instant::now();
        let (mut server, client, server_key) = bare_server(Arc::new(move || now));
        let mut c1 = bare_handshake(&mut server, &client, &server_key, A, now);
        keepalive(&mut server, &mut c1, A);
        let old = server.send_side();
        // A rekey that the client confirms at once: from then on only the new session seals.
        let mut c2 = bare_handshake(&mut server, &client, &server_key, A, now);
        keepalive(&mut server, &mut c2, A);
        let new = server.send_side();
        assert!(new.previous.is_none() && !same_sealer(&new.current, &old.current));

        let (tx, rx) = watch::channel(SendSide::default());
        tx.send_replace(old);
        let tx = Arc::new(tx);
        let (clock, armed) = publish_on_seal(tx.clone(), now);
        let net = FakeNet::new(64);
        let (runs, device) = runs_device();
        let socket = BatchSocket::send_only(FakeIo(net.clone()));
        let link = DownloadLink::default();
        let _task = AbortOnDrop(tokio::spawn(download_loop(socket, device, clock, rx, link)));

        // The rekey is published while the second of three packets is sealed.
        *armed.lock().expect("lock") = Some((2, new.clone()));
        runs.send(vec![to_client(1), to_client(2), to_client(3)]).expect("run");
        let sent = net.wait_sent(3, ARRIVE).await;
        assert_eq!(sent.len(), 3);
        for ((to, datagram), tag) in sent.iter().zip(1u8..) {
            assert_eq!(*to, A);
            assert_eq!(session_of(datagram), c2.id(), "packet {tag}");
            let mut plain = Vec::new();
            assert_eq!(c2.open(datagram, &mut plain), Ok((Kind::Data, 0)));
            assert_eq!(plain, to_client(tag));
        }

        // The session goes while the second packet of the next batch is sealed: none of the
        // batch goes out. The next packet after the session is back does.
        *armed.lock().expect("lock") = Some((2, SendSide::default()));
        runs.send(vec![to_client(4), to_client(5), to_client(6)]).expect("run");
        wait_until("the batch was sealed", || armed.lock().expect("lock").is_none()).await;
        tx.send_replace(new);
        runs.send(vec![to_client(7)]).expect("run");
        let sent = net.wait_sent(4, ARRIVE).await;
        assert_eq!(sent.len(), 4, "only packet 7 came after the first batch");
        let mut plain = Vec::new();
        assert_eq!(c2.open(&sent[3].1, &mut plain), Ok((Kind::Data, 0)));
        assert_eq!(plain, to_client(7));
    }

    /// `publish` finds out without a new `Arc` whether the send side changed. In every state,
    /// `is_published` says the same as comparing with `send_side()`, for every side published
    /// before. And `publish` sends exactly when there is a change.
    #[test]
    fn publish_sees_every_change_without_cloning() {
        let t = TestClock::new();
        let (mut server, client, server_key) = bare_server(t.clock());
        let (tx, mut rx) = watch::channel(SendSide::default());
        let mut seen: Vec<SendSide> = vec![SendSide::default()];
        // How many `Arc`s each send half of `side` has.
        let arcs = |side: &SendSide| {
            let count = |s: &Option<Arc<Sealer>>| s.as_ref().map_or(0, Arc::strong_count);
            (count(&side.current), count(&side.previous))
        };
        let mut step = |server: &Server, what: &str, changed: bool| {
            let side = server.send_side();
            let before = arcs(&side);
            for (i, old) in seen.iter().enumerate() {
                assert_eq!(server.is_published(old), *old == side, "{what}: side {i}");
            }
            assert!(server.is_published(&side), "{what}");
            assert_eq!(arcs(&side), before, "{what}: is_published made no new Arc");
            server.publish(&tx);
            assert_eq!(rx.has_changed().ok(), Some(changed), "{what}");
            assert!(*rx.borrow_and_update() == side, "{what}");
            let published = arcs(&side);
            server.publish(&tx);
            assert_eq!(rx.has_changed().ok(), Some(false), "{what}: published twice");
            assert_eq!(arcs(&side), published, "{what}: an unchanged publish made no new Arc");
            seen.push(side);
        };
        step(&server, "no session", false);
        let mut c1 = bare_handshake(&mut server, &client, &server_key, A, t.now());
        step(&server, "a session, no path yet", true);
        keepalive(&mut server, &mut c1, A);
        step(&server, "a path", true);
        keepalive(&mut server, &mut c1, A);
        step(&server, "the same again", false);
        keepalive(&mut server, &mut c1, B);
        step(&server, "a roam", true);
        t.advance(120);
        let mut c2 = bare_handshake(&mut server, &client, &server_key, B, t.now());
        step(&server, "a rekey: the previous session seals", true);
        keepalive(&mut server, &mut c2, B);
        step(&server, "the rekey confirmed", true);
        t.advance(180);
        server.drop_expired(t.now());
        step(&server, "expired", true);
    }

    /// The device has nothing for the client. The upload side replaces the send half (a rekey
    /// the client confirmed) and later drops it (expiry): each time the download side lets go
    /// of the old one at once, without waiting for a packet. Then the send key is gone.
    #[tokio::test]
    async fn an_idle_download_side_lets_go_of_a_replaced_send_half() {
        let t = TestClock::new();
        let (mut server, client, server_key) = bare_server(t.clock());
        let mut c1 = bare_handshake(&mut server, &client, &server_key, A, t.now());
        keepalive(&mut server, &mut c1, A);
        let (tx, rx) = watch::channel(SendSide::default());
        server.publish(&tx);
        let key1 = Arc::downgrade(server.send_side().current.as_ref().expect("a session"));
        let net = FakeNet::new(64);
        // A device that never has a packet.
        let (_runs, device) = runs_device();
        let socket = BatchSocket::send_only(FakeIo(net.clone()));
        let _task = AbortOnDrop(tokio::spawn(download_loop(
            socket,
            device,
            t.clock(),
            rx,
            DownloadLink::default(),
        )));
        // Held by the session, the published state and the download side.
        wait_until("the download side took it", || key1.strong_count() == 3).await;

        let mut c2 = bare_handshake(&mut server, &client, &server_key, A, t.now());
        keepalive(&mut server, &mut c2, A);
        server.publish(&tx);
        wait_until("the old send half is gone", || key1.upgrade().is_none()).await;

        let key2 = Arc::downgrade(server.send_side().current.as_ref().expect("a session"));
        wait_until("the download side took the new one", || key2.strong_count() == 3).await;
        t.advance(180);
        server.drop_expired(t.now());
        server.publish(&tx);
        wait_until("the expired send half is gone", || key2.upgrade().is_none()).await;
        assert!(net.sent().is_empty());
    }

    /// The socket is full while the device has a long run of bulk packets for the client (a
    /// download), then a small one (an ACK, a game packet). The small one goes out in the next
    /// send, before the bulk packets that wait: priority holds for a 0.7 PC too.
    #[tokio::test]
    async fn interactive_device_packets_overtake_a_full_bulk_queue() {
        let now = Instant::now();
        let (mut server, client, server_key) = bare_server(Arc::new(move || now));
        let mut c = bare_handshake(&mut server, &client, &server_key, A, now);
        keepalive(&mut server, &mut c, A);
        let (_tx, rx) = watch::channel(server.send_side());
        let net = FakeNet::new(64);
        let (runs, device) = runs_device();
        let socket = BatchSocket::send_only(FakeIo(net.clone()));
        // The first send finds the socket full and waits until the test lets it go.
        net.script([Some(io::ErrorKind::WouldBlock.into())]);
        net.hold_writable();
        let clock: Clock = Arc::new(move || now);
        let link = DownloadLink::default();
        let _task = AbortOnDrop(tokio::spawn(download_loop(socket, device, clock, rx, link)));
        let bulk = |i: u16| {
            let mut p = ipv4_to([203, 0, 113, 9], CLIENT_IP, 1400, 0);
            p[1398..].copy_from_slice(&i.to_be_bytes());
            p
        };
        for start in (0..200u16).step_by(8) {
            runs.send((start..start + 8).map(bulk).collect())
                .expect("run");
        }
        wait_until("the loop waits for the socket", || net.writable_waits() > 0).await;
        runs.send(vec![to_client(7)]).expect("run");
        // The reader takes them all while the loop waits.
        tokio::time::sleep(Duration::from_millis(100)).await;
        net.release_writable();
        let sent = net.wait_sent(201, ARRIVE).await;
        assert_eq!(sent.len(), 201);
        let mut packets = Vec::new();
        for (to, d) in &sent {
            assert_eq!(*to, A);
            let mut plain = Vec::new();
            assert_eq!(c.open(d, &mut plain), Ok((Kind::Data, 0)));
            packets.push(plain);
        }
        let small = packets
            .iter()
            .position(|p| *p == to_client(7))
            .expect("the small packet");
        assert!(small < BATCH, "the small packet went out as number {small} of 201");
        let bulk_order: Vec<Vec<u8>> = packets.into_iter().filter(|p| p.len() == 1400).collect();
        assert_eq!(bulk_order, (0..200u16).map(bulk).collect::<Vec<_>>());
    }

    /// A device whose writes wait until the test lets one through.
    struct GateDevice {
        open: tokio::sync::Semaphore,
    }

    impl PacketDevice for GateDevice {
        async fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }

        async fn send(&self, _packet: &[u8]) -> io::Result<()> {
            self.open.acquire().await.map_err(io::Error::other)?.forget();
            Ok(())
        }
    }

    /// Runs `f` to its end. True when it ended at its first poll, without waiting.
    async fn ends_at_once(f: impl Future<Output = ()>) -> bool {
        let mut f = std::pin::pin!(f);
        let at_once = std::future::poll_fn(|cx| Poll::Ready(f.as_mut().poll(cx).is_ready())).await;
        if !at_once {
            f.await;
        }
        at_once
    }

    /// While the device is stuck, the catch-up does not yield again and again: only after the
    /// writer has run once more.
    #[tokio::test]
    async fn the_catch_up_waits_for_a_stuck_writer_to_run_again() {
        let gate = Arc::new(GateDevice {
            open: tokio::sync::Semaphore::new(0),
        });
        let mut writer = DeviceWriter::spawn(gate.clone());
        // The writer takes one batch and waits for the device; more than a batch stays queued.
        for tag in 0..2 * BATCH + 5 {
            let mut packet = ipv4(u8::try_from(tag % 256).expect("tag"));
            writer.push(&mut packet).expect("push");
        }
        let mut catch_up = CatchUp::default();
        assert!(!ends_at_once(catch_up.run(&writer)).await, "the first catch-up yields");
        assert!(writer.queued() >= BATCH);
        assert_eq!(catch_up.stuck_at, Some(writer.runs()));
        for _ in 0..3 {
            assert!(ends_at_once(catch_up.run(&writer)).await, "skipped while stuck");
        }

        // One write ends: the writer runs, and the next catch-up yields for it again.
        let runs = writer.runs();
        gate.open.add_permits(1);
        wait_until("the writer ran", || writer.runs() != runs).await;
        assert!(!ends_at_once(catch_up.run(&writer)).await, "yields after the writer ran");
        gate.open.add_permits(4 * BATCH);
    }
}

/// A panic in the download loop stops the server: `run_threads` returns an error.
#[tokio::test]
async fn a_panic_in_the_download_loop_makes_run_threads_fail() {
    test_log();
    let keypair = StaticKeypair::generate();
    let client = StaticKeypair::generate();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let cfg = ServerConfig {
        listen: socket.local_addr().expect("local addr"),
        keypair,
        client: client.public,
        client_inner: DEFAULT_CLIENT_INNER,
        pinger: None,
    };
    // The download loop reads the clock for each device packet; on its thread, it panics.
    let clock: Clock = Arc::new(|| {
        let download = std::thread::current().name() == Some("download");
        assert!(!download, "a panic in the download loop (this test wants it)");
        Instant::now()
    });
    let (device, dev) = fake_device();
    let download = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let server =
        std::thread::spawn(move || run_threads_with_clock(cfg, socket, device, download, clock));
    dev.inject(&to_client(1)).await.expect("inject");
    let joined = tokio::time::timeout(ARRIVE, tokio::task::spawn_blocking(move || server.join()))
        .await
        .expect("the server stopped")
        .expect("the join task");
    let result = joined.expect("run_threads itself did not panic");
    assert!(result.is_err(), "run_threads returns an error");
}

// ---- 0.8: Hello, flags, copies, reorder, plan, path reports, flows ----

mod features {
    use std::net::{IpAddr, Ipv4Addr};

    use linkfuse_wire::control::{Control, Features, PlanEntry, ReportEntry, TimedEntry};
    use linkfuse_wire::frame::Flags;
    use linkfuse_wire::session::Opened;

    use super::*;

    /// The PC's two paths. Test addresses: nothing is sent.
    const A: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 4000);
    const B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)), 4001);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// A server without sockets, its clock (set by the test), and the client's session.
    /// Path 0 is at `A`: a keepalive from there confirmed the session.
    struct Bare {
        server: Server,
        client: Session,
        keys: StaticKeypair,
        server_key: PublicKey,
        start: Instant,
        offset: Arc<AtomicU64>,
    }

    impl Bare {
        fn new() -> Bare {
            let start = Instant::now();
            let offset = Arc::new(AtomicU64::new(0));
            let off = offset.clone();
            let clock: Clock = Arc::new(move || start + ms(off.load(Ordering::SeqCst)));
            let (mut server, keys, server_key) = bare_server(clock);
            let client = bare_handshake(&mut server, &keys, &server_key, A, start);
            let mut b = Bare {
                server,
                client,
                keys,
                server_key,
                start,
                offset,
            };
            let k = b.seal(Kind::Keepalive, 0, Flags::NONE, b"k");
            assert_eq!(b.server.on_datagram(&k, A), Action::Send(A));
            b
        }

        fn now(&self) -> Instant {
            self.start + ms(self.offset.load(Ordering::SeqCst))
        }

        /// Sets the clock to `n` ms after the start.
        fn at(&self, n: u64) {
            self.offset.store(n, Ordering::SeqCst);
        }

        fn seal(&mut self, kind: Kind, path: u8, flags: Flags, payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            self.client
                .sealer()
                .seal_flagged(kind, path, flags, payload, &mut out)
                .expect("seal");
            out
        }

        fn data(&mut self, path: u8, flags: Flags, packet: &[u8]) -> Vec<u8> {
            self.seal(Kind::Data, path, flags, packet)
        }

        fn control(&mut self, path: u8, c: &Control) -> Vec<u8> {
            let mut payload = Vec::new();
            c.encode(&mut payload);
            self.seal(Kind::Control, path, Flags::NONE, &payload)
        }

        /// Gives the server one datagram. Returns its action and the packets for the device,
        /// in the order the loop writes them.
        fn feed(&mut self, datagram: &[u8], from: SocketAddr) -> (Action, Vec<Vec<u8>>) {
            let action = self.server.on_datagram(datagram, from);
            let mut written = std::mem::take(&mut self.server.released);
            if action == Action::Device {
                written.push(self.server.plain.clone());
            }
            (action, written)
        }

        /// Bonded data comes on two paths, path 0 (A) and path 1 (B). Only then may a bonded
        /// upload wait for a lower counter.
        fn bond_two_paths(&mut self) {
            for (path, from) in [(0, A), (1, B)] {
                let d = self.data(path, Flags::BONDED, &big(0));
                assert_eq!(self.feed(&d, from), (Action::Nothing, vec![big(0)]));
            }
        }

        /// The timer, as the loop runs it: where a report goes, and the packets for the device.
        fn timer(&mut self) -> (Option<SocketAddr>, Vec<Vec<u8>>) {
            let to = self.server.on_timer(self.now());
            (to, std::mem::take(&mut self.server.released))
        }

        /// Opens what the server last sealed, as the client.
        fn open_reply(&mut self) -> (Opened, Option<Control>) {
            let mut plain = Vec::new();
            let opened = self
                .client
                .open_flagged(&self.server.out, &mut plain, true)
                .expect("the reply opens");
            let control = (opened.kind == Kind::Control)
                .then(|| Control::decode(&plain).expect("a control message"));
            (opened, control)
        }

        /// The client says `Hello` from `from` on `path`. Returns the server's answer.
        fn hello(&mut self, from: SocketAddr, path: u8) -> Control {
            let d = self.control(
                path,
                &Control::Hello {
                    features: Features::ALL_08,
                },
            );
            assert_eq!(self.server.on_datagram(&d, from), Action::Send(from));
            let (opened, control) = self.open_reply();
            assert_eq!(
                (opened.kind, opened.path, opened.flags),
                (Kind::Control, path, Flags::NONE)
            );
            control.expect("an answer")
        }

        /// The server's flags for a reply to `upload`, now.
        fn treatment(&self, reply: &[u8]) -> Flags {
            self.server.flows.treatment(reply, self.now())
        }
    }

    /// A UDP packet from the client's port `sport` to 203.0.113.9:`dport`; `tag` is its last
    /// byte.
    fn udp(sport: u16, dport: u16, tag: u8) -> Vec<u8> {
        let mut p = ipv4_from(CLIENT_IP, 40, tag);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    /// A reply to `udp(sport, dport, _)`.
    fn udp_reply(sport: u16, dport: u16) -> Vec<u8> {
        let mut p = ipv4_to([203, 0, 113, 9], CLIENT_IP, 40, 0);
        p[20..22].copy_from_slice(&dport.to_be_bytes());
        p[22..24].copy_from_slice(&sport.to_be_bytes());
        p
    }

    fn plan_entry(path: u8, share: u16, overflow: bool, copies: bool) -> PlanEntry {
        PlanEntry {
            path,
            share,
            overflow,
            copies,
        }
    }

    fn counter_of(datagram: &[u8]) -> u64 {
        Header::parse_flagged(datagram).expect("header").0.counter
    }

    /// A client that never says `Hello` (0.7) gets only flag-less datagrams and never a
    /// control message, whatever it sends (Review Focus 4).
    #[tokio::test]
    async fn a_0_7_client_never_sees_flags_or_control() {
        let mut h = Harness::start().await;
        let a = h.socket().await;
        let b = h.socket().await;
        let mut s = h.handshake(&a).await;
        let mut got = Vec::new();
        h.send(&a, &mut s, Kind::Data, 0, &ipv4(1)).await;
        assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
        for tag in 1..20 {
            h.dev.inject(&to_client(tag)).await.expect("inject");
            got.push(recv_within(&a, ARRIVE).await.expect("a download"));
        }
        h.send(&b, &mut s, Kind::Keepalive, 1, b"k1").await;
        got.push(recv_within(&b, ARRIVE).await.expect("a keepalive answer"));
        h.send(&a, &mut s, Kind::PathActive, 0, &[1]).await;
        barrier(&h, &a, &mut s, 0).await;
        h.dev.inject(&to_client(30)).await.expect("inject");
        got.push(recv_within(&b, ARRIVE).await.expect("a download on path 1"));
        // A bonded upload and a copy are dropped unopened, and bring nothing back.
        for flags in [Flags::BONDED, Flags::COPY.union(Flags::TWICE)] {
            let mut d = Vec::new();
            s.sealer()
                .seal_flagged(Kind::Data, 0, flags, &ipv4(2), &mut d)
                .expect("seal");
            a.send_to(&d, h.addr).await.expect("send");
        }
        assert_eq!(h.dev.next_written(SILENCE).await, None);
        assert_eq!(recv_within(&a, Duration::from_millis(100)).await, None);
        assert_eq!(recv_within(&b, Duration::from_millis(100)).await, None);
        for d in &got {
            // `parse` is 0.7's: it refuses any flag.
            let (header, _) = Header::parse(d).expect("a header without flags");
            assert_ne!(header.kind, Kind::Control);
        }
    }

    /// Before the client's `Hello`, a control message is dropped before it is opened (0.7
    /// dropped the unknown kind): it moves no path and gets no reply. Only one as short as a
    /// `Hello` is opened, and only a `Hello` counts.
    #[test]
    fn a_control_message_before_hello_is_dropped_unopened() {
        let mut b = Bare::new();
        let full = vec![plan_entry(0, 1000, false, false)];
        let plan = b.control(0, &Control::PathPlan(full.clone()));
        let before = b.server.send_side();
        assert_eq!(b.feed(&plan, B), (Action::Nothing, vec![]));
        // As short as a Hello: opened, but not a Hello.
        let empty = b.control(6, &Control::PathPlan(vec![]));
        assert_eq!(b.feed(&empty, B), (Action::Nothing, vec![]));
        assert_eq!(b.server.send_side(), before);
        assert_eq!((b.server.paths[0], b.server.paths[6]), (Some(A), None));
        assert_eq!(b.server.features, None);
        // As short as a Hello but not authentic (a changed tag), and the same one again (a
        // replay): dropped, from any address, with no reply.
        assert_eq!(empty.len(), HELLO_LEN);
        let mut garbage = empty.clone();
        if let Some(last) = garbage.last_mut() {
            *last ^= 1;
        }
        let mut forged_hello = b.control(
            5,
            &Control::Hello {
                features: Features::ALL_08,
            },
        );
        if let Some(last) = forged_hello.last_mut() {
            *last ^= 1;
        }
        for (d, from) in [(&garbage, B), (&forged_hello, B), (&empty, A), (&empty, B)] {
            assert_eq!(b.feed(d, from), (Action::Nothing, vec![]));
            assert_eq!(b.server.send_side(), before);
            assert_eq!(b.server.features, None);
            assert_eq!(
                (b.server.paths[0], b.server.paths[5], b.server.paths[6]),
                (Some(A), None, None)
            );
        }
        // After Hello the same plan datagram is opened and taken: its counter was not used.
        b.hello(A, 0);
        assert_eq!(b.feed(&plan, A), (Action::Nothing, vec![]));
        assert_eq!(b.server.plan, full);
    }

    #[test]
    fn hello_is_answered_and_enables_flags() {
        let mut b = Bare::new();
        // Before Hello a flagged datagram is refused.
        let bonded = b.data(0, Flags::BONDED, &ipv4(1));
        assert_eq!(b.feed(&bonded, A), (Action::Nothing, vec![]));
        // A Hello on path 1 from B: answered there with every 0.9 feature, and the path is set.
        // The client offered only those of 0.8.
        assert_eq!(
            b.hello(B, 1),
            Control::Hello {
                features: Features::ALL_09
            }
        );
        assert_eq!(b.server.paths[1], Some(B));
        assert_eq!(b.server.send_side().features, Some(Features::ALL_08));
        // Now flagged datagrams are taken.
        let bonded = b.data(0, Flags::BONDED, &ipv4(2));
        assert_eq!(b.feed(&bonded, A), (Action::Nothing, vec![ipv4(2)]));
        let copy = b.data(0, Flags::COPY.union(Flags::TWICE), &ipv4(3));
        assert_eq!(b.feed(&copy, A), (Action::Device, vec![ipv4(3)]));
        // A Hello keeps only the features this server knows too.
        let d = b.control(
            0,
            &Control::Hello {
                features: Features(0xE1),
            },
        );
        assert_eq!(b.server.on_datagram(&d, A), Action::Send(A));
        assert_eq!(b.server.features, Some(Features::BONDING));
        // A rekey keeps them; a new client state (after the session expired) forgets them.
        let now = b.now();
        b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
        assert_eq!(b.server.features, Some(Features::BONDING));
        b.at(200_000);
        b.server.drop_expired(b.now());
        let now = b.now();
        b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
        assert_eq!(b.server.features, None);
        assert_eq!(b.server.send_side().features, None);
        let bonded = b.data(0, Flags::BONDED, &ipv4(4));
        assert_eq!(b.feed(&bonded, A), (Action::Nothing, vec![]));
    }

    #[test]
    fn a_copy_never_moves_a_path() {
        let mut b = Bare::new();
        b.hello(A, 0);
        let copy = Flags::COPY.union(Flags::TWICE);
        // A copy on path 0 from B: delivered; path 0 stays at A, and replies go there.
        let d = b.data(0, copy, &ipv4(1));
        assert_eq!(b.feed(&d, B), (Action::Device, vec![ipv4(1)]));
        assert_eq!(b.server.send_side().to, Some((0, A)));
        // A copy never makes a path either, nor the path to send on.
        let d = b.data(3, copy, &ipv4(2));
        assert_eq!(b.feed(&d, B), (Action::Device, vec![ipv4(2)]));
        let side = b.server.send_side();
        assert_eq!(side.paths, vec![(0, A)]);
        assert_eq!(side.to, Some((0, A)));
        // Without COPY the same datagram moves path 3 to B.
        let d = b.data(3, Flags::NONE, &ipv4(3));
        assert_eq!(b.feed(&d, B), (Action::Device, vec![ipv4(3)]));
        assert_eq!(b.server.send_side().paths, vec![(0, A), (3, B)]);
        assert_eq!(b.server.send_side().to, Some((3, B)));
        // A path change that is a copy is ignored; the same without COPY is taken.
        let d = b.seal(Kind::PathActive, 0, copy, &[0]);
        assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        assert_eq!(b.server.active, None);
        assert_eq!(b.server.send_side().to, Some((3, B)));
        let d = b.seal(Kind::PathActive, 0, Flags::NONE, &[0]);
        assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        assert_eq!(b.server.send_side().to, Some((0, A)));
    }

    /// A rekey (ruling R1'): the server takes flags and control messages in the new session at
    /// once, but sends them (a Hello's answer aside) only once the client said Hello in the
    /// session the server sends in.
    #[test]
    fn a_new_session_sends_no_flags_or_control_until_its_hello() {
        let mut b = Bare::new();
        b.hello(A, 0);
        assert_eq!(b.server.send_side().features_now(), Some(Features::ALL_08));
        let bonded = b.data(0, Flags::BONDED, &ipv4(1));
        assert_eq!(b.feed(&bonded, A), (Action::Nothing, vec![ipv4(1)]));
        // A rekey. Until the client uses the new session, the server sends in the old one,
        // which had the Hello: reports go on.
        let now = b.now();
        b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
        b.at(100);
        assert_eq!(b.timer().0, Some(A));
        assert_eq!(b.server.send_side().features_now(), Some(Features::ALL_08));
        // The client uses the new session, with flags and a plan, and no Hello: both taken.
        let bonded = b.data(0, Flags::BONDED, &ipv4(2));
        assert_eq!(b.feed(&bonded, A), (Action::Nothing, vec![ipv4(2)]));
        let full = vec![plan_entry(0, 1000, false, false)];
        let d = b.control(0, &Control::PathPlan(full.clone()));
        assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        assert_eq!(b.server.plan, full);
        // The server sends in the new session now: no flags and no report in it.
        let side = b.server.send_side();
        assert_eq!(side.features, Some(Features::ALL_08));
        assert_eq!(side.features_now(), None);
        b.at(200);
        assert_eq!(b.timer().0, None);
        // The Hello in the new session is answered; then flags and reports resume.
        b.at(250);
        b.hello(A, 0);
        assert_eq!(b.server.send_side().features_now(), Some(Features::ALL_08));
        b.at(300);
        assert_eq!(b.timer().0, Some(A));
        assert!(matches!(b.open_reply().1, Some(Control::PathReport(_))));
    }

    #[test]
    fn bonded_uploads_are_reordered_before_the_device() {
        let mut b = Bare::new();
        b.hello(A, 0);
        b.bond_two_paths();
        let [d1, d2, d3] = [1, 2, 3].map(|t| b.data(0, Flags::BONDED, &big(t)));
        assert_eq!(b.feed(&d3, A), (Action::Nothing, vec![]));
        assert_eq!(b.feed(&d1, A), (Action::Nothing, vec![big(1)]));
        assert_eq!(b.feed(&d2, A), (Action::Nothing, vec![big(2), big(3)]));
        // A gap that is never filled: the packet above it waits 50 ms, then goes.
        let _lost = b.data(0, Flags::BONDED, &big(4));
        let d5 = b.data(0, Flags::BONDED, &big(5));
        assert_eq!(b.feed(&d5, A), (Action::Nothing, vec![]));
        assert_eq!(b.server.next_wake(), Some(b.start + ms(50)));
        b.at(49);
        assert_eq!(b.timer(), (None, vec![]));
        b.at(50);
        assert_eq!(b.timer(), (None, vec![big(5)]));
        // An upload without BONDED is never held, even above a gap, nor is a small bonded one.
        let _lost = b.data(0, Flags::BONDED, &big(6));
        let d7 = b.data(0, Flags::NONE, &big(7));
        assert_eq!(b.feed(&d7, A), (Action::Device, vec![big(7)]));
        let d8 = b.data(0, Flags::BONDED, &ipv4(8));
        assert_eq!(b.feed(&d8, A), (Action::Nothing, vec![ipv4(8)]));
    }

    /// A path check on the slower path (B) is still on its way. It has a lower counter than the
    /// bonded packets sent after it on path 0, and they do not wait for it.
    #[test]
    fn bonded_uploads_on_one_path_do_not_wait_for_a_path_check_on_another() {
        let mut b = Bare::new();
        b.hello(A, 0);
        let check = b.seal(Kind::Keepalive, 1, Flags::NONE, b"k");
        assert_eq!(b.feed(&check, B), (Action::Send(B), vec![]));
        let first = b.data(0, Flags::BONDED, &big(1));
        assert_eq!(b.feed(&first, A), (Action::Nothing, vec![big(1)]));
        let check = b.seal(Kind::Keepalive, 1, Flags::NONE, b"k");
        let ping = b.data(0, Flags::BONDED, &ipv4(2));
        let bulk = b.data(0, Flags::BONDED, &big(3));
        assert_eq!(b.feed(&ping, A), (Action::Nothing, vec![ipv4(2)]));
        assert_eq!(b.feed(&bulk, A), (Action::Nothing, vec![big(3)]));
        assert_eq!(b.server.uploads.reorder.next_deadline(), None);
        assert_eq!(b.feed(&check, B), (Action::Send(B), vec![]));
    }

    /// A lost upload does not hold up the others for the whole hold: once both paths have brought
    /// later datagrams, it can't come any more. A path check says so too, for a path that brings
    /// no data.
    #[test]
    fn a_lost_upload_is_not_waited_for_once_both_paths_are_past_it() {
        let mut b = Bare::new();
        b.hello(A, 0);
        b.bond_two_paths();
        let _lost = b.data(0, Flags::BONDED, &big(1));
        for t in 2..8 {
            let d = b.data(0, Flags::BONDED, &big(t));
            assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        }
        let d: Vec<_> = (8..12).map(|t| b.data(1, Flags::BONDED, &big(t))).collect();
        for d in &d[..3] {
            assert_eq!(b.feed(d, B), (Action::Nothing, vec![]));
        }
        assert_eq!(b.feed(&d[3], B), (Action::Nothing, (2..12).map(big).collect()));

        let _lost = b.data(0, Flags::BONDED, &big(1));
        for t in 2..6 {
            let d = b.data(0, Flags::BONDED, &big(t));
            assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        }
        let mut checks = Vec::new();
        for _ in 0..NOTE_AHEAD {
            checks = b.seal(Kind::Keepalive, 1, Flags::NONE, b"k");
        }
        // An address that is no path: nobody knows which path this copy came on.
        let copy = b.data(1, Flags::TWICE.union(Flags::COPY), &ipv4(9));
        let elsewhere = SocketAddr::from(([203, 0, 113, 99], 9));
        assert_eq!(b.feed(&copy, elsewhere), (Action::Device, vec![ipv4(9)]));
        assert_eq!(b.feed(&checks, B), (Action::Send(B), (2..6).map(big).collect()));
    }

    /// Datagrams that carry no data packet (keepalives, control messages) fill their gap.
    #[test]
    fn a_keepalive_fills_its_gap_in_the_order() {
        let mut b = Bare::new();
        b.hello(A, 0);
        b.bond_two_paths();
        let k = b.seal(Kind::Keepalive, 0, Flags::NONE, b"k");
        let d = b.data(0, Flags::BONDED, &big(1));
        assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        assert_eq!(b.feed(&k, A), (Action::Send(A), vec![big(1)]));
    }

    /// A rekey while bonded uploads are held (Review Focus 2): the old session's held packets
    /// go out at once when the new session starts, nothing is held for ever, and nothing comes
    /// out twice.
    #[test]
    fn a_new_session_resets_the_reorder() {
        let mut b = Bare::new();
        b.hello(A, 0);
        b.bond_two_paths();
        let d1 = b.data(0, Flags::BONDED, &big(1));
        let d2 = b.data(0, Flags::BONDED, &big(2));
        assert_eq!(b.feed(&d2, A), (Action::Nothing, vec![]));
        // The client rekeys and uses the new session at once; its counters start at 0 again.
        let now = b.now();
        b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
        let [e0, e1, e2] =
            [(0, 10), (0, 11), (1, 12)].map(|(path, t)| b.data(path, Flags::BONDED, &big(t)));
        assert_eq!(counter_of(&e0), 0);
        assert_eq!(b.feed(&e0, A), (Action::Nothing, vec![big(2), big(10)]));
        assert_eq!(b.server.uploads.reorder.next_deadline(), None);
        // The old session is gone: its late packet and a copy of the held one are refused.
        assert_eq!(b.feed(&d1, A), (Action::Nothing, vec![]));
        assert_eq!(b.feed(&d2, A), (Action::Nothing, vec![]));
        // The new session is put in order by its own counters.
        assert_eq!(b.feed(&e2, B), (Action::Nothing, vec![]));
        assert_eq!(b.feed(&e1, A), (Action::Nothing, vec![big(11), big(12)]));
        assert_eq!(b.server.features, Some(Features::ALL_08));
    }

    /// When the session expires, held packets go out at once instead of being lost.
    #[test]
    fn held_uploads_are_delivered_when_the_session_expires() {
        let mut b = Bare::new();
        b.hello(A, 0);
        b.bond_two_paths();
        let _lost = b.data(0, Flags::BONDED, &big(1));
        let d2 = b.data(0, Flags::BONDED, &big(2));
        assert_eq!(b.feed(&d2, A), (Action::Nothing, vec![]));
        b.at(180_000);
        b.server.drop_expired(b.now());
        assert_eq!(std::mem::take(&mut b.server.released), vec![big(2)]);
        assert_eq!(b.server.next_wake(), None);
    }

    #[test]
    fn a_bad_plan_is_ignored() {
        let mut b = Bare::new();
        b.hello(A, 0);
        // Path 1 is not known yet: the whole plan is ignored.
        let unknown = vec![plan_entry(0, 600, false, true), plan_entry(1, 400, true, false)];
        let d = b.control(0, &Control::PathPlan(unknown));
        assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        assert!(b.server.plan.is_empty());
        // Once path 1 is known, the plan is taken as given, in its order.
        let k = b.seal(Kind::Keepalive, 1, Flags::NONE, b"k1");
        assert_eq!(b.feed(&k, B), (Action::Send(B), vec![]));
        let good = vec![plan_entry(1, 400, true, false), plan_entry(0, 600, false, true)];
        let d = b.control(0, &Control::PathPlan(good.clone()));
        assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        assert_eq!(b.server.plan, good);
        assert_eq!(b.server.send_side().plan, good);
        // Shares over 1000, a path twice, more than MAX_PATHS entries, an unknown bit, cut
        // short: the plan stays as it was.
        let mut nine = vec![2u8, 9];
        for path in 0..9 {
            nine.extend_from_slice(&[path, 0, 0, 0]);
        }
        let bad: [&[u8]; 5] = [
            &[2, 2, 0, 0x01, 0xF4, 0, 1, 0x01, 0xF5, 0],
            &[2, 2, 0, 0, 1, 0, 0, 0, 1, 0],
            &nine,
            &[2, 1, 0, 0, 1, 0x04],
            &[2, 1, 0, 0],
        ];
        for payload in bad {
            let d = b.seal(Kind::Control, 0, Flags::NONE, payload);
            assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]), "{payload:?}");
            assert_eq!(b.server.plan, good, "{payload:?}");
        }
        // An empty plan is a plan: no path for bonded downloads.
        let d = b.control(0, &Control::PathPlan(vec![]));
        assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        assert!(b.server.plan.is_empty());
    }

    #[test]
    fn reports_only_while_bonded_traffic_flows() {
        let mut b = Bare::new();
        b.hello(A, 0);
        // Plain uploads: nothing to report.
        let plain = b.data(0, Flags::NONE, &ipv4(1));
        assert_eq!(b.feed(&plain, A), (Action::Device, vec![ipv4(1)]));
        assert_eq!(b.server.next_wake(), None);
        b.at(500);
        assert_eq!(b.timer(), (None, vec![]));
        // A bonded upload at 1 s: a report every 100 ms on the path to send on, for 1 s.
        b.at(1_000);
        let bonded = b.data(0, Flags::BONDED, &ipv4(2));
        assert_eq!(b.feed(&bonded, A), (Action::Nothing, vec![ipv4(2)]));
        assert_eq!(b.server.next_wake(), Some(b.start + ms(1_100)));
        b.at(1_099);
        assert_eq!(b.timer(), (None, vec![]));
        b.at(1_100);
        assert_eq!(b.timer(), (Some(A), vec![]));
        let (opened, report) = b.open_reply();
        assert_eq!((opened.path, opened.flags), (0, Flags::NONE));
        // Counted since the Hello: the Hello, the plain upload and the bonded one.
        let highest = counter_of(&bonded);
        let bytes = (HELLO_LEN + plain.len() + bonded.len()) as u64;
        let entry = |bytes| ReportEntry {
            path: 0,
            bytes,
            packets: 3,
            highest,
            owd_rise_us: 0,
        };
        assert_eq!(report, Some(Control::PathReport(vec![entry(bytes)])));
        // The next one: nothing new arrived, so no bytes, the same totals.
        b.at(1_200);
        assert_eq!(b.timer().0, Some(A));
        assert_eq!(b.open_reply().1, Some(Control::PathReport(vec![entry(0)])));
        // Up to 1 s after the last bonded upload; then they stop.
        for t in (1_300..2_000).step_by(100) {
            b.at(t);
            assert_eq!(b.timer().0, Some(A), "at {t} ms");
        }
        b.at(2_000);
        assert_eq!(b.timer().0, None);
        assert_eq!(b.server.next_wake(), None);
        // A copy starts them again.
        b.at(5_000);
        let copy = b.data(0, Flags::COPY.union(Flags::TWICE), &ipv4(3));
        assert_eq!(b.feed(&copy, A), (Action::Device, vec![ipv4(3)]));
        b.at(5_100);
        assert_eq!(b.timer().0, Some(A));
    }

    /// A send-twice datagram comes twice, once per path. Each copy counts on the path it came
    /// on, though the replay window refuses the second one; nothing else counts.
    #[test]
    fn each_copy_counts_on_the_path_it_came_on() {
        let mut b = Bare::new();
        let k = b.seal(Kind::Keepalive, 1, Flags::NONE, b"k1");
        assert_eq!(b.feed(&k, B), (Action::Send(B), vec![]));
        b.hello(A, 0);
        let copy = b.data(0, Flags::COPY.union(Flags::TWICE), &ipv4(1));
        assert_eq!(b.feed(&copy, B), (Action::Device, vec![ipv4(1)]));
        // A changed datagram with the same header is not the copy: not counted.
        let mut forged = copy.clone();
        if let Some(last) = forged.last_mut() {
            *last ^= 1;
        }
        assert_eq!(b.feed(&forged, A), (Action::Nothing, vec![]));
        // The real second copy is counted; a third one is not.
        assert_eq!(b.feed(&copy, A), (Action::Nothing, vec![]));
        assert_eq!(b.feed(&copy, A), (Action::Nothing, vec![]));
        assert_eq!(b.feed(&copy, B), (Action::Nothing, vec![]));
        // A path that got no copy counts only its own datagrams.
        let c = b.data(2, Flags::NONE, &ipv4(2));
        let third = SocketAddr::from(([192, 0, 2, 9], 4002));
        assert_eq!(b.feed(&c, third), (Action::Device, vec![ipv4(2)]));
        assert_eq!(b.feed(&copy, third), (Action::Nothing, vec![]));
        // The report goes on the path to send on: the last one used, path 2.
        b.at(100);
        assert_eq!(b.timer().0, Some(third));
        let Some(Control::PathReport(entries)) = b.open_reply().1 else {
            panic!("a path report");
        };
        let counter = counter_of(&copy);
        let entry = |path, bytes: usize, packets, highest| ReportEntry {
            path,
            bytes: bytes as u64,
            packets,
            highest,
            owd_rise_us: 0,
        };
        assert_eq!(
            entries,
            vec![
                entry(0, HELLO_LEN + copy.len(), 2, counter),
                entry(1, copy.len(), 1, counter),
                entry(2, c.len(), 1, counter_of(&c)),
            ]
        );
    }

    #[test]
    fn flags_learned_from_uploads_apply_to_replies() {
        let mut b = Bare::new();
        // Before Hello nothing is learned: a 0.7 client's replies stay normal.
        let d = b.data(0, Flags::NONE, &udp(5000, 443, 1));
        assert_eq!(b.feed(&d, A).0, Action::Device);
        assert_eq!(b.server.flows.len(), 0);
        b.hello(A, 0);
        let d = b.data(0, Flags::BONDED, &udp(5000, 443, 2));
        b.feed(&d, A);
        let game = Flags::TWICE.union(Flags::COPY).union(Flags::INTERACTIVE);
        let d = b.data(0, game, &udp(6000, 3074, 3));
        b.feed(&d, A);
        assert_eq!(b.treatment(&udp_reply(5000, 443)), Flags::BONDED);
        assert_eq!(
            b.treatment(&udp_reply(6000, 3074)),
            Flags::TWICE.union(Flags::INTERACTIVE)
        );
        assert_eq!(b.treatment(&udp_reply(7000, 443)), Flags::NONE);
        // An upload that is dropped (not from the client's address) teaches nothing.
        let mut foreign = udp(8000, 443, 4);
        foreign[12..16].copy_from_slice(&[198, 18, 0, 9]);
        let d = b.data(0, Flags::BONDED, &foreign);
        assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
        assert_eq!(b.server.flows.len(), 2);
        // An unflagged upload of the flow makes its replies normal again.
        let d = b.data(0, Flags::NONE, &udp(5000, 443, 5));
        b.feed(&d, A);
        assert_eq!(b.treatment(&udp_reply(5000, 443)), Flags::NONE);
    }

    /// The loop itself: the timer releases a held upload with no other datagram coming, and
    /// path reports go out while bonded uploads flow, then stop.
    #[tokio::test]
    async fn the_loop_releases_held_uploads_and_sends_reports_on_its_own() {
        let mut h = Harness::start().await;
        let sock = h.socket().await;
        let mut s = h.handshake(&sock).await;
        let mut payload = Vec::new();
        Control::Hello {
            features: Features::ALL_08,
        }
        .encode(&mut payload);
        h.send(&sock, &mut s, Kind::Control, 0, &payload).await;
        let d = recv_within(&sock, ARRIVE).await.expect("the answer to Hello");
        let mut plain = Vec::new();
        let opened = s.open_flagged(&d, &mut plain, true).expect("it opens");
        assert_eq!(opened.kind, Kind::Control);
        assert_eq!(
            Control::decode(&plain),
            Ok(Control::Hello {
                features: Features::ALL_09
            })
        );
        // Bonded data on two paths. Then one datagram is lost: the next one waits for it.
        let phone = h.socket().await;
        for (path, tag) in [(1, 1), (0, 2), (0, 3), (0, 4)] {
            let mut d = Vec::new();
            s.sealer()
                .seal_flagged(Kind::Data, path, Flags::BONDED, &big(tag), &mut d)
                .expect("seal");
            if tag == 3 {
                continue;
            }
            let from = if path == 1 { &phone } else { &sock };
            from.send_to(&d, h.addr).await.expect("send");
            assert_eq!(h.dev.next_written(ARRIVE).await, Some(big(tag)));
        }
        let mut reports = 0;
        while let Some(d) = recv_within(&sock, ms(500)).await {
            let o = s.open_flagged(&d, &mut plain, true).expect("it opens");
            assert_eq!(o.kind, Kind::Control);
            assert!(matches!(
                Control::decode(&plain),
                Ok(Control::PathReport(_))
            ));
            reports += 1;
        }
        assert!((3..=11).contains(&reports), "{reports} reports");
    }

    // ---- Downloads through the path scheduler (Task 5) ----

    /// A device packet with these bytes, as the reader gives it.
    fn device_packet(bytes: &[u8]) -> DevicePacket {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        buf[..bytes.len()].copy_from_slice(bytes);
        DevicePacket {
            buf,
            len: bytes.len(),
        }
    }

    /// A reply of `len` bytes to `udp(sport, dport, _)`, with `tag` as its last byte.
    fn reply(sport: u16, dport: u16, len: usize, tag: u8) -> Vec<u8> {
        let mut p = ipv4_to([203, 0, 113, 9], CLIENT_IP, len, tag);
        p[20..22].copy_from_slice(&dport.to_be_bytes());
        p[22..24].copy_from_slice(&sport.to_be_bytes());
        p
    }

    /// Gives `packets` to the download side, then sends what may go now, round by round, as
    /// the loop does. Returns each datagram and where it went.
    fn pump(down: &mut Download, packets: &[Vec<u8>]) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut incoming: Vec<io::Result<DevicePacket>> =
            packets.iter().map(|p| Ok(device_packet(p))).collect();
        assert!(down.take(&mut incoming, drop).is_none());
        let mut sent = Vec::new();
        loop {
            let picked = down.pick();
            down.trim_held(picked, drop);
            if down.chunk.is_empty() {
                return sent;
            }
            down.seal_chunk(|to, d| sent.push((to, d.to_vec())));
            down.finish_chunk(drop);
        }
    }

    impl Bare {
        /// Path 1 at `B`: a keepalive from there.
        fn path_b(&mut self) {
            let k = self.seal(Kind::Keepalive, 1, Flags::NONE, b"k1");
            assert_eq!(self.feed(&k, B), (Action::Send(B), vec![]));
        }

        /// The client uploads on flow `sport` to `dport` with `flags`: its replies get them.
        fn learn(&mut self, flags: Flags, sport: u16, dport: u16) {
            let d = self.data(0, flags, &udp(sport, dport, 0));
            self.feed(&d, A);
            let reply = reply(sport, dport, 40, 0);
            let learned = Flags(flags.0 & !Flags::COPY.0);
            assert_eq!(self.treatment(&reply), learned);
        }

        /// The client's plan for downloads, sent on path 0 from `A`.
        fn plan(&mut self, entries: Vec<PlanEntry>) {
            let d = self.control(0, &Control::PathPlan(entries.clone()));
            assert_eq!(self.feed(&d, A).0, Action::Nothing);
            assert_eq!(self.server.plan, entries);
        }

        /// The download side of this server, with the state it publishes now.
        fn download(&self) -> Download {
            let mut down = Download::new(self.server.clock.clone(), self.server.flows.clone());
            down.set_side(self.server.send_side());
            down
        }

        /// Opens a download as the client: the header and the packet.
        fn open_download(&mut self, d: &[u8]) -> Result<(Opened, Vec<u8>), SessionError> {
            let mut plain = Vec::new();
            let opened = self.client.open_flagged(d, &mut plain, true)?;
            Ok((opened, plain))
        }
    }

    /// How many datagrams went to `to`.
    fn sent_to(sent: &[(SocketAddr, Vec<u8>)], to: SocketAddr) -> usize {
        sent.iter().filter(|(addr, _)| *addr == to).count()
    }

    /// A bonded flow's download goes over both paths of the plan, by their rates (equal at the
    /// start). Each datagram is flagged `BONDED` and names the path it goes on, and the
    /// counters keep the device's order, so the PC can put them back in order.
    #[test]
    fn bonded_downloads_spread_over_plan_paths() {
        let mut b = Bare::new();
        b.path_b();
        b.hello(A, 0);
        b.learn(Flags::BONDED, 5000, 443);
        b.plan(vec![
            plan_entry(0, 500, false, false),
            plan_entry(1, 500, false, false),
        ]);
        let mut down = b.download();
        let mut sent = Vec::new();
        // One 1,400-byte packet per ms (11.2 Mbit/s); each path starts at 10 Mbit/s.
        for t in 0..300u64 {
            b.at(t);
            let tag = u8::try_from(t % 256).expect("tag");
            sent.extend(pump(&mut down, &[reply(5000, 443, 1400, tag)]));
        }
        b.at(400);
        sent.extend(pump(&mut down, &[]));
        assert_eq!(sent.len(), 300);
        let (on_a, on_b) = (sent_to(&sent, A), sent_to(&sent, B));
        assert!((100..=200).contains(&on_a), "{on_a} on A, {on_b} on B");
        let mut order = Vec::new();
        for (to, d) in &sent {
            let (opened, plain) = b.open_download(d).expect("it opens");
            assert_eq!(opened.flags, Flags::BONDED);
            assert_eq!(opened.path, if *to == A { 0 } else { 1 });
            order.push((opened.counter, plain[plain.len() - 1]));
        }
        order.sort_unstable();
        let tags: Vec<u8> = order.iter().map(|&(_, tag)| tag).collect();
        let want: Vec<u8> = (0..300u64).map(|t| (t % 256) as u8).collect();
        assert_eq!(tags, want, "the counters follow the device's order");
    }

    /// The PC's download reports reach the download side and set each path's rate. The loss
    /// is the server's own count (R5): it knows every datagram it sent on a path, the answers
    /// of the upload side too.
    #[test]
    fn download_reports_feed_the_path_rates() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        b.path_b();
        b.hello(A, 0);
        b.learn(Flags::BONDED, 5000, 443);
        b.plan(vec![
            plan_entry(0, 500, false, false),
            plan_entry(1, 500, false, false),
        ]);
        let mut down = b.download();
        let mut sent = Vec::new();
        for t in 0..100u64 {
            if t == 50 {
                // A keepalive's answer on path 0, from the upload side.
                b.at(t);
                let k = b.seal(Kind::Keepalive, 0, Flags::NONE, b"k");
                assert_eq!(b.feed(&k, A), (Action::Send(A), vec![]));
                sent.push((A, b.server.out.clone()));
            }
            b.at(t);
            sent.extend(pump(&mut down, &[reply(5000, 443, 1400, 0)]));
        }
        // Path 0 lost one datagram; path 1 lost none. What the PC got, per path.
        let lost = sent
            .iter()
            .position(|(to, d)| {
                *to == A && Header::parse_flagged(d).is_ok_and(|(h, _)| h.kind == Kind::Data)
            })
            .expect("a download on A");
        let entry = |path: u8, to: SocketAddr| {
            let got: Vec<&Vec<u8>> = sent
                .iter()
                .enumerate()
                .filter(|&(i, (addr, _))| *addr == to && i != lost)
                .map(|(_, (_, d))| d)
                .collect();
            ReportEntry {
                path,
                bytes: got.iter().map(|d| d.len() as u64).sum(),
                packets: u32::try_from(got.len()).expect("count"),
                highest: got.iter().map(|d| counter_of(d)).max().expect("some"),
                owd_rise_us: 0,
            }
        };
        let report = Control::PathReport(vec![entry(0, A), entry(1, B)]);
        b.at(100);
        let d = b.control(0, &report);
        assert_eq!(b.feed(&d, A).0, Action::Nothing);
        let rx = link.feedback.as_mut().expect("the channel");
        while let Ok(note) = rx.try_recv() {
            down.on_feedback(note);
        }
        // Path 1 was busy and lost nothing: its rate rises by 10 %. Path 0 lost one in about
        // fifty, more than 1 %: it is full, and its rate does not rise.
        let rate =
            |down: &mut Download, path| down.sched.rate_bps(path).expect("a path");
        assert_eq!(rate(&mut down, 1), 11_000_000);
        assert!(rate(&mut down, 0) < 10_000_000, "{}", rate(&mut down, 0));
    }

    /// A rekey whose first datagram is data, before the new session's Hello (R1'): nothing
    /// flagged goes out until the Hello, but the paths keep the rates the reports set.
    #[test]
    fn path_rates_survive_a_rekey_until_its_hello() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        b.path_b();
        b.hello(A, 0);
        // The Hello's answer went on path 0: the PC got it too.
        let mut sent = vec![(A, b.server.out.clone())];
        b.learn(Flags::BONDED, 5000, 443);
        b.plan(vec![
            plan_entry(0, 500, false, false),
            plan_entry(1, 500, false, false),
        ]);
        let mut down = b.download();
        for t in 0..100u64 {
            b.at(t);
            sent.extend(pump(&mut down, &[reply(5000, 443, 1400, 0)]));
        }
        // Both paths busy, nothing lost: both rates rise by 10 %.
        let entry = |path: u8, to: SocketAddr| {
            let got: Vec<&Vec<u8>> = sent
                .iter()
                .filter(|(addr, _)| *addr == to)
                .map(|(_, d)| d)
                .collect();
            ReportEntry {
                path,
                bytes: got.iter().map(|d| d.len() as u64).sum(),
                packets: u32::try_from(got.len()).expect("count"),
                highest: got.iter().map(|d| counter_of(d)).max().expect("some"),
                owd_rise_us: 0,
            }
        };
        let report = Control::PathReport(vec![entry(0, A), entry(1, B)]);
        b.at(100);
        let d = b.control(0, &report);
        assert_eq!(b.feed(&d, A).0, Action::Nothing);
        let rx = link.feedback.as_mut().expect("the channel");
        while let Ok(note) = rx.try_recv() {
            down.on_feedback(note);
        }
        let rate =
            |down: &mut Download, path| down.sched.rate_bps(path).expect("a path");
        let both = |down: &mut Download| (rate(down, 0), rate(down, 1));
        assert_eq!(both(&mut down), (11_000_000, 11_000_000));

        // A rekey the client uses at once, with data before its Hello.
        let now = b.now();
        b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
        let d = b.data(0, Flags::NONE, &ipv4(9));
        assert_eq!(b.feed(&d, A).0, Action::Device);
        down.set_side(b.server.send_side());
        assert_eq!(down.side.features_now(), None);
        assert_eq!(both(&mut down), (11_000_000, 11_000_000));
        let mut window = Vec::new();
        for t in 101..150u64 {
            b.at(t);
            window.extend(pump(&mut down, &[reply(5000, 443, 1400, 0)]));
        }
        assert_eq!(window.len(), 49);
        for (to, datagram) in &window {
            assert_eq!(*to, A, "the return path only");
            assert!(Header::parse(datagram).is_ok(), "no flags before the Hello");
        }

        // The Hello: bonding resumes at the rates the paths had.
        b.at(150);
        b.hello(A, 0);
        down.set_side(b.server.send_side());
        assert_eq!(both(&mut down), (11_000_000, 11_000_000));
        b.at(151);
        let sent = pump(&mut down, &[reply(5000, 443, 1400, 0)]);
        assert_eq!(sent.len(), 1);
        let (header, _) = Header::parse_flagged(&sent[0].1).expect("a header");
        assert_eq!(header.flags, Flags::BONDED);
    }

    /// A capped path (the phone) in the plan takes only overflow: with light traffic, and with
    /// short bursts, nothing goes on it.
    #[test]
    fn overflow_path_gets_nothing_under_light_load() {
        let mut b = Bare::new();
        b.path_b();
        b.hello(A, 0);
        b.learn(Flags::BONDED, 5000, 443);
        b.plan(vec![
            plan_entry(0, 1000, false, false),
            plan_entry(1, 0, true, false),
        ]);
        let mut down = b.download();
        let mut sent = Vec::new();
        // 5.6 Mbit/s, and a burst of 30 packets every 200 ms, against 10 Mbit/s.
        for t in 0..2_000u64 {
            b.at(t);
            let mut packets = Vec::new();
            if t % 2 == 0 {
                packets.push(reply(5000, 443, 1400, 0));
            }
            if t % 200 == 0 {
                packets.extend((0..30).map(|_| reply(5000, 443, 1400, 1)));
            }
            sent.extend(pump(&mut down, &packets));
        }
        assert!(sent.len() > 1_000, "{} sent", sent.len());
        assert_eq!(sent_to(&sent, B), 0, "the phone carried downloads");
    }

    /// A send-twice flow (a listed game): each reply is sealed once, with `TWICE | COPY`, and
    /// the same datagram goes on both paths that may carry copies. The PC opens the first; the
    /// second is a replay. Other flows go once, on the path to send on, without flags.
    #[test]
    fn twice_flows_are_sent_on_two_paths() {
        let mut b = Bare::new();
        b.path_b();
        b.hello(A, 0);
        let game = Flags::TWICE.union(Flags::COPY).union(Flags::INTERACTIVE);
        b.learn(game, 6000, 3074);
        b.plan(vec![
            plan_entry(0, 1000, false, true),
            plan_entry(1, 0, true, true),
        ]);
        let mut down = b.download();
        let sent = pump(&mut down, &[reply(6000, 3074, 60, 1)]);
        assert_eq!(sent.len(), 2);
        assert_eq!((sent[0].0, sent[1].0), (A, B));
        assert_eq!(sent[0].1, sent[1].1, "one datagram, sent twice");
        let (opened, plain) = b.open_download(&sent[0].1).expect("it opens");
        assert_eq!(opened.flags, game);
        assert_eq!((opened.kind, opened.path), (Kind::Data, 0));
        assert_eq!(plain, reply(6000, 3074, 60, 1));
        assert_eq!(
            b.open_download(&sent[1].1).map(|_| ()),
            Err(SessionError::Replayed)
        );
        // Another flow: once, on path 0, no flags.
        let sent = pump(&mut down, &[reply(7000, 443, 60, 2)]);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, A);
        assert_eq!(
            b.open_download(&sent[0].1).expect("it opens").0.flags,
            Flags::NONE
        );

        // A rekey the client uses at once, with no Hello in the new session yet (R1'): the
        // game's replies go once, without flags.
        let now = b.now();
        b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
        let d = b.data(0, Flags::NONE, &ipv4(9));
        assert_eq!(b.feed(&d, A).0, Action::Device);
        down.set_side(b.server.send_side());
        let sent = pump(&mut down, &[reply(6000, 3074, 60, 3)]);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, A);
        assert!(Header::parse(&sent[0].1).is_ok(), "a 0.7 header: no flags");
    }

    /// Path 0's line was full once, at about 10 Mbit/s: without that, no path takes overflow.
    fn home_was_full(b: &Bare, down: &mut Download) {
        down.sched.charge_plain(0, 125_000, 90, b.start);
        let full = linkfuse_wire::multipath::ReportInterval {
            bytes: 138_889,
            packets: 100,
            lost: 0,
            owd_rise_us: 6_000,
            span: None,
        };
        down.sched.on_report(0, &full, b.start + ms(100));
    }

    /// The phone's cap runs out during a bonded download (Review Focus 3): the PC's next plan
    /// leaves the phone out, and from then on nothing goes on it, also of what was queued.
    #[test]
    fn plan_without_the_phone_stops_sending_on_it() {
        let mut b = Bare::new();
        b.path_b();
        b.hello(A, 0);
        b.learn(Flags::BONDED, 5000, 443);
        b.plan(vec![
            plan_entry(0, 1000, false, false),
            plan_entry(1, 0, true, false),
        ]);
        let mut down = b.download();
        home_was_full(&b, &mut down);
        let load = || -> Vec<Vec<u8>> { (0..3).map(|_| reply(5000, 443, 1400, 0)).collect() };
        // 33.6 Mbit/s against 10: the line is behind for long, so the phone takes overflow.
        let mut before = Vec::new();
        for t in 0..500u64 {
            b.at(t);
            before.extend(pump(&mut down, &load()));
        }
        assert!(sent_to(&before, B) > 0, "the phone took no overflow");
        b.at(500);
        b.plan(vec![plan_entry(0, 1000, false, false)]);
        down.set_side(b.server.send_side());
        let mut after = Vec::new();
        for t in 500..1_000u64 {
            b.at(t);
            after.extend(pump(&mut down, &load()));
        }
        assert!(after.len() > 300, "{} sent", after.len());
        assert_eq!(sent_to(&after, B), 0, "the phone still carried downloads");
    }

    /// A plan entry with share 0 and no overflow is for copies only (R6): the PC left the path
    /// out of its bonding set (too slow) but chose it for copies. Under a load that makes an
    /// overflow path take traffic, no bonded download goes on it; a send-twice flow's second
    /// copy still does.
    #[test]
    fn a_copies_only_entry_gets_copies_but_no_bonded_downloads() {
        let mut b = Bare::new();
        b.path_b();
        b.hello(A, 0);
        b.learn(Flags::BONDED, 5000, 443);
        let game = Flags::TWICE.union(Flags::COPY).union(Flags::INTERACTIVE);
        b.learn(game, 6000, 3074);
        b.plan(vec![
            plan_entry(0, 1000, false, true),
            plan_entry(1, 0, false, true),
        ]);
        let mut down = b.download();
        home_was_full(&b, &mut down);
        // The same 33.6 Mbit/s against 10 as above, where an overflow path takes traffic.
        let load = || -> Vec<Vec<u8>> { (0..3).map(|_| reply(5000, 443, 1400, 0)).collect() };
        let mut bulk = Vec::new();
        for t in 0..500u64 {
            b.at(t);
            bulk.extend(pump(&mut down, &load()));
        }
        assert!(bulk.len() > 300, "{} sent", bulk.len());
        assert_eq!(sent_to(&bulk, B), 0, "a bonded download went on the copies-only path");
        // The game's reply: one datagram on both paths.
        b.at(600);
        let sent = pump(&mut down, &[reply(6000, 3074, 60, 1)]);
        let copies: Vec<&(SocketAddr, Vec<u8>)> = sent.iter().filter(|(_, d)| d.len() < 200).collect();
        assert_eq!(copies.len(), 2, "{} sent", sent.len());
        assert_eq!((copies[0].0, copies[1].0), (A, B));
        assert_eq!(copies[0].1, copies[1].1, "one datagram, sent twice");
    }

    /// Without the client's Hello (a 0.7 PC) every download goes as in 0.7: on the path to send
    /// on, in the device's order, no flags, nothing through the scheduler. With Hello but one
    /// path and no flagged flow, nothing is paced either.
    #[test]
    fn single_path_is_unchanged_without_hello() {
        let mut b = Bare::new();
        b.at(10);
        let mut down = b.download();
        let packets: Vec<Vec<u8>> = (0..300u16)
            .map(|i| {
                let len = 200 + usize::from(i % 7) * 150;
                let mut p = ipv4_to([203, 0, 113, 9], CLIENT_IP, len, 0);
                p[len - 2..].copy_from_slice(&i.to_be_bytes());
                p
            })
            .collect();
        let check = |b: &mut Bare, sent: Vec<(SocketAddr, Vec<u8>)>| {
            assert_eq!(sent.len(), packets.len());
            let mut last = None;
            for ((to, d), p) in sent.iter().zip(&packets) {
                assert_eq!(*to, A);
                let (h, _) = Header::parse(d).expect("0.7's header: no flags");
                assert_eq!((h.kind, h.path), (Kind::Data, 0));
                assert!(last.is_none_or(|c| h.counter > c));
                last = Some(h.counter);
                assert_eq!(&b.open_download(d).expect("it opens").1, p);
            }
        };
        let sent = pump(&mut down, &packets);
        check(&mut b, sent);
        assert_eq!(down.scheduled, 0);
        assert!(down.spares.is_empty(), "nothing went through the scheduler");
        // With Hello, one path, no flagged flow: all at once, the clock standing still.
        b.hello(A, 0);
        down.set_side(b.server.send_side());
        let sent = pump(&mut down, &packets);
        check(&mut b, sent);
        assert_eq!(down.scheduled, 0);
    }

    // ---- Reports with times (0.9) ----

    /// A client of 0.9 gets its reports with times: each says how long its bytes took to come.
    /// With its priority off too. With priority on, the first one leaves out what came before the
    /// upload (the Hello here): the client holds its uploads by these bytes.
    #[test]
    fn a_0_9_client_gets_reports_with_times() {
        let without = Features::ALL_09.without(Features::PRIORITY);
        for (features, before) in [(Features::ALL_09, 0), (without, HELLO_LEN)] {
            let mut b = Bare::new();
            let answer = Control::Hello { features: Features::ALL_09 };
            assert_eq!(b.hello_with(features), answer);
            assert_eq!(b.server.features, Some(features));
            let mut packets = 1;
            let mut bytes = before as u64;
            let mut upload = |b: &mut Bare, at: u64| {
                b.at(at);
                let d = b.data(0, Flags::BONDED, &ipv4(1));
                b.feed(&d, A);
                packets += 1;
                bytes += d.len() as u64;
                (std::mem::take(&mut bytes), packets, counter_of(&d))
            };
            let report = |b: &mut Bare, at: u64| {
                b.at(at);
                assert_eq!(b.timer().0, Some(A));
                b.open_reply().1
            };
            let timed = |(bytes, packets, highest): (u64, u32, u64), span_ms: u32| {
                let entry = ReportEntry { path: 0, bytes, packets, highest, owd_rise_us: 0 };
                Some(Control::TimedReport(vec![TimedEntry { entry, span_us: span_ms * 1000 }]))
            };
            // No report before: no time to start from.
            let got = upload(&mut b, 1_000);
            assert_eq!(report(&mut b, 1_100), timed(got, 0));
            // From the last datagram of the report before, not from that report.
            let got = upload(&mut b, 1_190);
            assert_eq!(report(&mut b, 1_200), timed(got, 190));
            // Nothing came: no bytes and no time.
            assert_eq!(report(&mut b, 1_300), timed((0, got.1, got.2), 0));
            let got = upload(&mut b, 1_350);
            assert_eq!(report(&mut b, 1_400), timed(got, 160));
        }
    }

    /// A flow after a pause: no report has a time from before it, nor bytes (path 1 had only
    /// keep-alives before the first report).
    #[test]
    fn the_first_report_of_an_upload_leaves_the_idle_time_out() {
        let mut b = Bare::new();
        b.hello_with(Features::ALL_09);
        let send = |b: &mut Bare, at: u64, path: u8, flags: Flags| {
            b.at(at);
            let d = if flags == Flags::BONDED {
                b.data(path, flags, &ipv4(1))
            } else {
                b.seal(Kind::Keepalive, path, flags, &[])
            };
            b.feed(&d, A);
        };
        let report = |b: &mut Bare, at: u64| {
            b.at(at);
            assert_eq!(b.timer().0, Some(A));
            match b.open_reply().1 {
                Some(Control::TimedReport(e)) => {
                    e.iter().map(|e| (e.entry.path, e.entry.bytes > 0, e.span_us / 1000)).collect::<Vec<_>>()
                }
                other => panic!("no report with times: {other:?}"),
            }
        };
        for start in [10_000, 20_000] {
            // Only keep-alives, up to 1 s before the flow.
            send(&mut b, start - 1_000, 1, Flags::NONE);
            send(&mut b, start - 500, 0, Flags::NONE);
            send(&mut b, start, 0, Flags::BONDED);
            assert_eq!(report(&mut b, start + 100), [(0, true, 0), (1, false, 0)]);
            send(&mut b, start + 110, 1, Flags::BONDED);
            send(&mut b, start + 190, 0, Flags::BONDED);
            assert_eq!(report(&mut b, start + 200), [(0, true, 190), (1, true, 0)]);
            send(&mut b, start + 280, 1, Flags::BONDED);
            assert_eq!(report(&mut b, start + 300), [(0, false, 0), (1, true, 170)]);
            // The flow ends.
            b.at(start + 2_000);
            assert_eq!(b.timer().0, None);
        }
    }

    // ---- Reports about plain uploads (0.9) ----

    /// How far the client's clock is ahead of the server's in these tests, in microseconds.
    const CLOCKS_APART: u64 = 7_000_000_000;

    impl Bare {
        /// A keep-alive on `path` with the client's stamp `us`, received now.
        fn stamp(&mut self, path: u8, us: u64) {
            let from = if path == 0 { A } else { B };
            let k = self.seal(Kind::Keepalive, path, Flags::NONE, &us.wrapping_mul(1_000).to_be_bytes());
            assert_eq!(self.feed(&k, from), (Action::Send(from), vec![]));
        }

        /// A keep-alive on `path` that took `delay` ms.
        fn keepalive(&mut self, path: u8, delay: u64) {
            let now_us = self.offset.load(Ordering::SeqCst) * 1_000;
            self.stamp(path, now_us + CLOCKS_APART - delay * 1_000);
        }

        /// The report that is due now, if one is.
        fn due_report(&mut self) -> Option<Vec<TimedEntry>> {
            if self.server.next_wake().is_none_or(|at| at > self.now()) {
                return None;
            }
            assert_eq!(self.timer(), (Some(A), vec![]));
            match self.open_reply().1 {
                Some(Control::TimedReport(entries)) => Some(entries),
                other => panic!("no report with times: {other:?}"),
            }
        }

        /// 100 ms from `t` on with `packets` uploads of 1,400 bytes with `flags`, then a
        /// keep-alive that took `delay` ms. Returns the report about it.
        fn upload(&mut self, t: u64, packets: u64, flags: Flags, delay: u64) -> Option<Vec<TimedEntry>> {
            for i in 0..packets {
                self.at(t + i * 100 / packets);
                let d = self.data(0, flags, &ipv4_from(CLIENT_IP, 1_400, 1));
                self.feed(&d, A);
            }
            self.at(t + 100);
            self.keepalive(0, delay);
            self.due_report()
        }
    }

    /// The rise of path 0 in a report.
    fn rise_of(report: Option<Vec<TimedEntry>>) -> Option<u32> {
        let entry = report?.into_iter().find(|e| e.entry.path == 0)?;
        Some(entry.entry.owd_rise_us)
    }

    /// A plain upload of 1 Mbit/s or more is reported each 100 ms, with the keep-alive that times
    /// it. A slower one is not.
    #[test]
    fn a_plain_upload_is_reported_only_from_1_mbit_on() {
        let mut b = Bare::new();
        b.hello_with(Features::ALL_09);
        // 8 datagrams of 1,432 bytes in 100 ms: 0.92 Mbit/s.
        for t in (1_000..2_900).step_by(100) {
            assert_eq!(b.upload(t, 8, Flags::NONE, 5), None, "at {t} ms");
            assert_eq!(b.server.next_wake(), None);
        }
        // 9 of them: 1.03 Mbit/s. The first 100 ms show that it is an upload.
        assert_eq!(b.upload(2_900, 9, Flags::NONE, 5), None);
        for t in (3_000..5_000).step_by(100) {
            let report = b.upload(t, 9, Flags::NONE, 5).unwrap_or_else(|| panic!("no report at {t} ms"));
            assert_eq!(report.len(), 1);
            let bytes = report[0].entry.bytes;
            // What came before it is left out.
            assert!((12_500..15_000).contains(&bytes), "{bytes} at {t} ms");
            assert_eq!(b.server.next_wake(), None, "the next one goes with the next keep-alive");
        }
        // The last full window was near 4,990 ms: the reports end a second later.
        let after: Vec<u64> = (5_000..8_000)
            .step_by(100)
            .filter(|&t| b.upload(t, 0, Flags::NONE, 5).is_some())
            .collect();
        assert_eq!(after, (5_000..5_900).step_by(100).collect::<Vec<_>>());
    }

    /// A client that did not offer both `TIMED` and `PRIORITY` gets what a 0.8 server sends: no
    /// report about plain uploads, and no rise in those about bonded ones.
    #[test]
    fn a_plain_upload_brings_no_reports_without_times_and_priority() {
        let without = |f| Features::ALL_09.without(f);
        for features in [Features::ALL_08, without(Features::PRIORITY), without(Features::TIMED)] {
            let mut b = Bare::new();
            b.hello_with(features);
            for t in (1_000..3_000).step_by(100) {
                assert_eq!(b.upload(t, 40, Flags::NONE, t / 100), None, "{features:?}");
                assert_eq!(b.server.next_wake(), None, "{features:?}");
            }
        }
        let mut b = Bare::new();
        b.hello_with(without(Features::PRIORITY));
        let mut rises = Vec::new();
        for t in (1_000..2_000).step_by(100) {
            rises.extend(rise_of(b.upload(t, 9, Flags::BONDED, t / 100)));
        }
        assert!(rises.len() >= 9 && rises.iter().all(|&us| us == 0), "{rises:?}");
    }

    /// The rise in a report is how much longer the client's keep-alives take to come than the
    /// quickest one of the last 10 s: the two clocks need not agree.
    #[test]
    fn the_rise_in_an_upload_report_is_the_uploads_own() {
        for flags in [Flags::NONE, Flags::BONDED] {
            let mut b = Bare::new();
            b.hello_with(Features::ALL_09);
            for t in (500..900).step_by(100) {
                assert_eq!(b.upload(t, 0, Flags::NONE, 12), None);
            }
            // Bonded, the first one goes out at once; plain, the first 100 ms show an upload.
            b.upload(900, 9, flags, 12);
            let mut rises = Vec::new();
            for (i, delay) in [12, 12, 42, 42, 42, 20, 20, 12, 12, 12].into_iter().enumerate() {
                let report = b.upload(1_000 + 100 * i as u64, 9, flags, delay);
                rises.push(rise_of(report).expect("a report") / 1_000);
            }
            // The reports about bonded uploads go by their own clock, so each looks at the last
            // two samples: one late keep-alive is no rise.
            let want = if flags == Flags::NONE {
                [0, 0, 30, 30, 30, 8, 8, 0, 0, 0]
            } else {
                [0, 0, 0, 30, 30, 8, 8, 0, 0, 0]
            };
            assert_eq!(rises, want, "{flags:?}");
        }
    }

    /// The other path's delay is its own.
    #[test]
    fn each_path_has_its_own_rise() {
        let mut b = Bare::new();
        b.path_b();
        b.hello_with(Features::ALL_09);
        let active = b.seal(Kind::PathActive, 0, Flags::NONE, &[0]);
        b.feed(&active, A);
        b.at(900);
        b.keepalive(1, 80);
        b.keepalive(0, 10);
        b.at(1_000);
        for _ in 0..9 {
            let d = b.data(0, Flags::NONE, &ipv4_from(CLIENT_IP, 1_400, 1));
            b.feed(&d, A);
        }
        b.at(1_050);
        b.keepalive(1, 95);
        assert_eq!(b.due_report(), None, "only a keep-alive on the path to send on brings one");
        b.at(1_100);
        b.keepalive(0, 30);
        let report = b.due_report().expect("a report");
        let rises: Vec<_> = report.iter().map(|e| (e.entry.path, e.entry.owd_rise_us)).collect();
        assert_eq!(rises, [(0, 20_000), (1, 15_000)]);
    }

    /// The stamp is the client's to choose. Any value is safe, the memory stays bounded, and a
    /// wrong one is forgotten 10 s later at the latest.
    #[test]
    fn any_stamp_of_the_client_is_safe() {
        let mut b = Bare::new();
        b.path_b();
        b.hello_with(Features::ALL_09);
        b.upload(900, 9, Flags::NONE, 5);
        let mut t = 1_000;
        for us in [0, u64::MAX, u64::MAX / 2, 1, u64::MAX / 1_000, i64::MAX as u64, 0, 999_999] {
            for path in [0, 1] {
                b.at(t);
                b.stamp(path, us);
            }
            t += 100;
            b.upload(t, 9, Flags::NONE, 5).expect("a report");
            t += 100;
        }
        // A client that jumps back by less than a second: a rise that is not there, for 10 s.
        b.upload(t, 9, Flags::NONE, 5).expect("a report");
        let jumped = t + 100;
        let rise = |b: &mut Bare, t: u64| rise_of(b.upload(t, 9, Flags::NONE, 905));
        assert_eq!(rise(&mut b, jumped), Some(900_000));
        for t in (jumped + 100..jumped + 10_100).step_by(100) {
            rise(&mut b, t).expect("a report");
        }
        t = jumped + 10_100;
        assert_eq!(rise(&mut b, t), Some(0));
        // A flood of keep-alives, on more paths than a report holds.
        for path in 0..=255u8 {
            for _ in 0..20 {
                let k = b.seal(Kind::Keepalive, path, Flags::NONE, &[0; 8]);
                b.server.on_datagram(&k, A);
            }
        }
        for _ in 0..2_000 {
            b.stamp(0, 5);
        }
        let delays = &b.server.uploads.delays;
        assert!(delays.len() <= MAX_PATHS, "{} paths", delays.len());
        assert!(delays.iter().all(|d| d.samples.len() <= DELAY_SAMPLES));
        // Keep-alives that come close together bring one report.
        b.upload(t + 200, 9, Flags::NONE, 905).expect("a report");
        b.at(t + 340);
        b.keepalive(0, 905);
        assert_eq!(b.due_report(), None);
    }

    /// A rekey changes neither clock: the rise goes on from the same base. A client that starts
    /// again counts from a new start: no false rise.
    #[test]
    fn the_base_of_the_rise_outlives_a_rekey_but_not_the_client() {
        let mut b = Bare::new();
        b.hello_with(Features::ALL_09);
        b.upload(900, 9, Flags::NONE, 10);
        assert_eq!(rise_of(b.upload(1_000, 9, Flags::NONE, 10)), Some(0));
        let now = b.now();
        b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
        // Nothing before the Hello in the new session.
        assert_eq!(b.upload(1_100, 9, Flags::NONE, 40), None);
        b.hello_with(Features::ALL_09);
        assert_eq!(rise_of(b.upload(1_300, 9, Flags::NONE, 40)), Some(30_000));
        // The client restarts: its stamps start at 0 again.
        b.at(1_500);
        b.stamp(0, 1_000);
        assert_eq!(rise_of(b.due_report()), Some(0));
    }

    /// What the upload side told the download side about reports.
    fn reports_told(link: &mut DownloadLink) -> usize {
        let rx = link.feedback.as_mut().expect("the channel");
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter(|note| !matches!(note, Feedback::Sent { .. }))
            .count()
    }

    /// Only a client that offered them may send reports with times.
    #[test]
    fn a_report_with_times_that_was_not_offered_is_dropped() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        let entry = ReportEntry { path: 0, bytes: 1, packets: 1, highest: 0, owd_rise_us: 0 };
        let timed = Control::TimedReport(vec![TimedEntry { entry, span_us: 5 }]);
        for (features, told) in [(Features::ALL_08, 0), (Features::ALL_09, 1)] {
            b.hello_with(features);
            let d = b.control(0, &timed);
            assert_eq!(b.feed(&d, A).0, Action::Nothing);
            assert_eq!(reports_told(&mut link), told, "{features:?}");
            // The one without times is always fine: a 0.9 client sends it right after a rekey.
            let d = b.control(0, &Control::PathReport(vec![entry]));
            assert_eq!(b.feed(&d, A).0, Action::Nothing);
            assert_eq!(reports_told(&mut link), 1, "{features:?}");
        }
    }

    /// After a rekey no report goes out before the Hello in the new session, and the Hello says
    /// which kind the client takes: it may be 0.8 now.
    #[test]
    fn a_rekey_asks_again_which_reports_the_client_takes() {
        let mut b = Bare::new();
        b.hello_with(Features::ALL_09);
        for (n, features) in [(1u64, Features::ALL_09), (2, Features::ALL_08)] {
            let now = b.now();
            b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
            b.at(n * 1_000);
            let bonded = b.data(0, Flags::BONDED, &ipv4(1));
            b.feed(&bonded, A);
            b.at(n * 1_000 + 100);
            assert_eq!(b.timer().0, None, "before the Hello");
            b.hello_with(features);
            b.at(n * 1_000 + 200);
            assert_eq!(b.timer().0, Some(A));
            let timed = matches!(b.open_reply().1, Some(Control::TimedReport(_)));
            assert_eq!(timed, features == Features::ALL_09);
        }
    }

    /// A client with two lines of 20 Mbit/s. The one on path 0 always loses one datagram in 50 as
    /// well. It reports every 100 ms, with times if it offered them.
    struct Lossy {
        b: Bare,
        link: DownloadLink,
        down: Download,
        /// Per path: the datagrams that came and the highest counter.
        got: [(u32, u64); 2],
        t: u64,
    }

    impl Lossy {
        fn new(features: Features) -> Lossy {
            let mut b = Bare::new();
            let link = b.server.link();
            b.path_b();
            b.hello_with(features);
            b.learn(Flags::BONDED, 5000, 443);
            b.plan(vec![plan_entry(0, 500, false, false), plan_entry(1, 500, false, false)]);
            let down = b.download();
            Lossy { b, link, down, got: [(0, 0); 2], t: 0 }
        }

        /// 100 ms of a bonded download of about 45 Mbit/s, and the client's report about it.
        fn interval(&mut self) {
            let mut bytes = [0u64; 2];
            let mut sent = 0;
            for _ in 0..100 {
                self.b.at(self.t);
                self.t += 1;
                let packets: Vec<_> = (0..4).map(|_| reply(5000, 443, 1400, 0)).collect();
                for (to, d) in pump(&mut self.down, &packets) {
                    let path = usize::from(to == B);
                    sent += usize::from(path == 0);
                    let full = bytes[path] + d.len() as u64 > 20_000_000 / 80;
                    if full || (path == 0 && sent % 50 == 0) {
                        continue;
                    }
                    bytes[path] += d.len() as u64;
                    self.got[path] = (self.got[path].0 + 1, counter_of(&d));
                }
            }
            self.b.at(self.t);
            let timed = self.b.server.features.is_some_and(|f| f.contains(Features::TIMED));
            let entries = [0u8, 1].map(|path| {
                let (packets, highest) = self.got[usize::from(path)];
                let bytes = bytes[usize::from(path)];
                ReportEntry { path, bytes, packets, highest, owd_rise_us: 0 }
            });
            let report = if timed {
                let entry = |entry| TimedEntry { entry, span_us: 100_000 };
                Control::TimedReport(entries.map(entry).to_vec())
            } else {
                Control::PathReport(entries.to_vec())
            };
            let d = self.b.control(0, &report);
            assert_eq!(self.b.feed(&d, A).0, Action::Nothing);
            let rx = self.link.feedback.as_mut().expect("the channel");
            while let Ok(note) = rx.try_recv() {
                self.down.on_feedback(note);
            }
        }

        /// The rate of path 0 in Mbit/s.
        fn rate(&self) -> f64 {
            self.down.sched.rate_bps(0).expect("path 0") as f64 / 1e6
        }

        /// A handshake with no Hello yet, and an upload in the new session.
        fn rekey(&mut self) {
            let now = self.b.now();
            let b = &mut self.b;
            b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
            let d = self.b.data(0, Flags::NONE, &ipv4(9));
            assert_eq!(self.b.feed(&d, A).0, Action::Device);
            self.down.set_side(self.b.server.send_side());
        }

        fn hello(&mut self, features: Features) {
            self.b.hello_with(features);
            self.down.set_side(self.b.server.send_side());
        }
    }

    /// Downloads to a client with `TIMED` and `PRIORITY` go at the speed the path delivers. Any
    /// other client gets the rate of 0.8, which goes by the loss (rulings R28 and R35).
    #[test]
    fn downloads_go_at_the_speed_they_deliver_only_with_times_and_priority() {
        let off = Features::PRIORITY;
        let (v09, v08) = (Features::ALL_09, Features::ALL_08);
        let offers = [v09, v08, v09.without(off), v08.without(off)];
        let rates = offers.map(|features| {
            let mut l = Lossy::new(features);
            for _ in 0..30 {
                l.interval();
            }
            l.rate()
        });
        assert!((18.0..=24.0).contains(&rates[0]), "{rates:?}");
        assert!(rates[1..].iter().all(|&rate| rate < 10.0), "{rates:?}");
        // Exactly what 0.8 does: the times change nothing there.
        assert_eq!(rates[2], rates[3]);
    }

    /// A rekey keeps the speeds that were found. A client that comes back as 0.8 starts over.
    #[test]
    fn found_speeds_survive_a_rekey_but_not_a_change_of_the_features() {
        let mut l = Lossy::new(Features::ALL_09);
        for _ in 0..30 {
            l.interval();
        }
        let found = l.rate();
        assert!(found > 12.0, "{found}");
        l.rekey();
        assert_eq!(l.rate(), found, "before the Hello");
        l.hello(Features::ALL_09);
        assert_eq!(l.rate(), found);
        l.rekey();
        l.hello(Features::ALL_08);
        assert_eq!(l.rate(), 10.0, "the start rate");
    }

    /// The client counts whole datagrams in its reports. A path is paced by the same bytes with
    /// a client of 0.9, and by those of the packets with one of 0.8.
    #[test]
    fn a_0_9_download_is_paced_by_the_bytes_the_client_counts() {
        for (features, around) in [(Features::ALL_09, 0), (Features::ALL_08, HEADER_LEN + TAG_LEN)] {
            let mut l = Lossy::new(features);
            let mut on_a = 0;
            for t in 0..1_100u64 {
                l.b.at(t);
                // 32 Mbit/s of small packets, for two paths at 10 Mbit/s each.
                let packets: Vec<_> = (0..20).map(|_| reply(5000, 443, 200, 0)).collect();
                let sent = pump(&mut l.down, &packets);
                if t >= 100 {
                    let to_a = sent.iter().filter(|(to, _)| *to == A);
                    on_a += to_a.map(|(_, d)| d.len() - around).sum::<usize>();
                }
            }
            assert!(on_a.abs_diff(1_250_000) <= 12_500, "{features:?}: {on_a} bytes in a second");
        }
    }

    // ---- The delay limit on downloads (Task 12) ----

    impl Bare {
        /// The client says `Hello` with `features` from `A` on path 0. Returns the server's
        /// answer.
        fn hello_with(&mut self, features: Features) -> Control {
            let d = self.control(0, &Control::Hello { features });
            assert_eq!(self.server.on_datagram(&d, A), Action::Send(A));
            self.open_reply().1.expect("an answer")
        }
    }

    /// With the PC's `PRIORITY`, the server adds its send time to a keep-alive's answer
    /// (`keepalive::stamped`), in microseconds: an answer 25 ms later has a stamp 25,000
    /// higher. Before a `Hello`, without `PRIORITY`, and for a payload that is not one stamp,
    /// the answer is the payload as it came, as from a 0.7 server.
    #[test]
    fn keepalive_answers_carry_the_servers_stamp_only_with_priority() {
        let stamp = 77u64.to_be_bytes();
        let answer = |b: &mut Bare, payload: &[u8]| {
            let k = b.seal(Kind::Keepalive, 0, Flags::NONE, payload);
            assert_eq!(b.server.on_datagram(&k, A), Action::Send(A));
            let mut plain = Vec::new();
            let opened = b
                .client
                .open_flagged(&b.server.out, &mut plain, true)
                .expect("the answer opens");
            assert_eq!(opened.kind, Kind::Keepalive);
            plain
        };
        let mut b = Bare::new();
        assert_eq!(answer(&mut b, &stamp), stamp, "before a Hello");
        b.hello_with(Features::ALL_08.without(Features::PRIORITY));
        assert_eq!(answer(&mut b, &stamp), stamp, "without PRIORITY");
        b.hello_with(Features::ALL_08);
        b.at(1_000);
        let first = linkfuse_wire::keepalive::read(&answer(&mut b, &stamp));
        b.at(1_025);
        let second = linkfuse_wire::keepalive::read(&answer(&mut b, &stamp));
        let (Some((77, Some(first))), Some((77, Some(second)))) = (first, second) else {
            panic!("not stamped: {first:?} {second:?}");
        };
        assert_eq!(second - first, 25_000);
        assert_eq!(answer(&mut b, b"probe"), b"probe");
    }

    /// A new handshake while the old session lives keeps the client's features, but the
    /// client may be 0.7 now (a roll back): until it says Hello in the new session, a
    /// keep-alive's answer is the payload as it came, which 0.7 reads (R12b).
    #[test]
    fn a_keepalive_in_a_session_without_hello_is_never_stamped() {
        let stamp = 77u64.to_be_bytes();
        let mut b = Bare::new();
        b.hello_with(Features::ALL_08);
        let now = b.now();
        b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
        let k = b.seal(Kind::Keepalive, 0, Flags::NONE, &stamp);
        assert_eq!(b.server.on_datagram(&k, A), Action::Send(A));
        assert_eq!(b.server.features, Some(Features::ALL_08), "kept over the rotation");
        let mut plain = Vec::new();
        let opened = b
            .client
            .open(&b.server.out, &mut plain)
            .expect("a 0.7 client opens the answer");
        assert_eq!((opened.0, &plain[..]), (Kind::Keepalive, &stamp[..]));
        // Its Hello in the new session brings the stamps back.
        b.hello_with(Features::ALL_08);
        let k = b.seal(Kind::Keepalive, 0, Flags::NONE, &stamp);
        assert_eq!(b.server.on_datagram(&k, A), Action::Send(A));
        let mut plain = Vec::new();
        b.client.open_flagged(&b.server.out, &mut plain, true).expect("opens");
        assert_eq!(plain.len(), linkfuse_wire::keepalive::STAMPED_LEN);
    }

    /// The real loop, with a device that reads up to 256 packets at once (TUN offload), a
    /// limit that binds (about 3 Mbit/s) and a flood of bulk (about 22 Mbit/s): held bulk never
    /// takes the buffers the next read needs, so an interactive packet behind the flood
    /// leaves soon (R12).
    #[tokio::test]
    async fn held_bulk_never_blocks_an_interactive_packet() {
        let h = Harness::start_batched(MAX_READ_BATCH).await;
        let sock = h.socket().await;
        let mut s = h.handshake(&sock).await;
        let mut hello = Vec::new();
        Control::Hello {
            features: Features::ALL_08,
        }
        .encode(&mut hello);
        h.send(&sock, &mut s, Kind::Control, 0, &hello).await;
        assert_eq!(recv_open(&sock, &mut s).await.0, Kind::Control);

        let stop = std::sync::atomic::AtomicBool::new(false);
        // When the client asked for the interactive packet.
        let asked: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
        let flood = async {
            let mut tick = tokio::time::interval(ms(1));
            let mut sent_interactive = false;
            while !stop.load(Ordering::SeqCst) {
                tick.tick().await;
                for _ in 0..20 {
                    h.dev.inject(&reply(5000, 443, 1400, 1)).await.expect("inject");
                }
                let wanted = asked.lock().expect("lock").is_some();
                if wanted && !sent_interactive {
                    h.dev.inject(&reply(5000, 443, 60, 9)).await.expect("inject");
                    sent_interactive = true;
                }
            }
        };
        let client = async {
            let start = Instant::now();
            let (mut packets, mut highest, mut bytes) = (0u32, 0u64, 0u64);
            // What came between the 4th and the 6th report, and when those two went.
            let mut late_bytes = 0u64;
            let (mut late_from, mut late_until) = (start, start);
            let mut reports = 0u32;
            let mut last_report = start;
            let mut buf = vec![0u8; 2048];
            let mut plain = Vec::new();
            let waited = loop {
                let now = Instant::now();
                if now >= last_report + ms(100) {
                    // As the tunnel client does, the next report comes 100 ms after this one,
                    // also when this one is late. Two at once (a catch-up on a busy machine)
                    // make the second one's interval a moment with a packet or two: not busy,
                    // so the two rising reports set no limit.
                    // Two rising reports set the limit at about 0.8 times the 4 Mbit/s claimed
                    // (500 bytes per ms); then no rise, so it climbs 6 % per report.
                    let line = (now.duration_since(last_report).as_secs_f64() * 500_000.0) as u64;
                    let rise = if reports < 2 { 20_000 } else { 0 };
                    let entry = ReportEntry {
                        path: 0,
                        bytes: bytes.min(line),
                        packets,
                        highest,
                        owd_rise_us: rise,
                    };
                    let mut payload = Vec::new();
                    Control::PathReport(vec![entry]).encode(&mut payload);
                    h.send(&sock, &mut s, Kind::Control, 0, &payload).await;
                    reports += 1;
                    bytes = 0;
                    last_report = now;
                    if reports == 4 {
                        late_from = now;
                    }
                    if reports == 6 {
                        late_until = now;
                        *asked.lock().expect("lock") = Some(Instant::now());
                    }
                }
                assert!(now < start + Duration::from_secs(5), "the interactive packet never came");
                let wait = (last_report + ms(100)).saturating_duration_since(now);
                let Ok(Ok((n, _))) = tokio::time::timeout(wait, sock.recv_from(&mut buf)).await
                else {
                    continue;
                };
                let Ok((kind, _)) = s.open(&buf[..n], &mut plain) else {
                    continue;
                };
                if kind != Kind::Data {
                    continue;
                }
                packets = packets.wrapping_add(1);
                highest = highest.max(counter_of(&buf[..n]));
                bytes += plain.len() as u64;
                if (4..6).contains(&reports) {
                    late_bytes += plain.len() as u64;
                }
                if plain.len() == 60 && plain.last() == Some(&9) {
                    let asked = asked.lock().expect("lock").expect("asked for");
                    break asked.elapsed();
                }
            };
            stop.store(true, Ordering::SeqCst);
            (waited, late_bytes, late_until.duration_since(late_from))
        };
        let ((waited, late_bytes, late), ()) = tokio::join!(client, flood);
        // The limit binds: far less than the flood got through before the interactive packet.
        // Over the time those reports really took (at least 200 ms): a late one makes it longer.
        let late_bps = late_bytes as f64 * 8.0 / late.as_secs_f64();
        assert!(late_bps < 10e6, "{late_bps:.0} bit/s delivered over {late:?}: no limit");
        // Real time: a bound well above the few ms it takes, for slow CI machines. Before the
        // bound on held bulk it waited 1.1 s.
        assert!(waited < ms(150), "the interactive packet waited {waited:?}");
    }

    /// A plain download of 1,400-byte packets on path 0, 27 per ms (about 300 Mbit/s), from
    /// `from` ms for 100 ms, pumped as the loop does each ms. Then the client's report about
    /// path 0 with `rise_us`, which reaches the download side. Returns the datagrams.
    fn plain_interval(
        b: &mut Bare,
        link: &mut DownloadLink,
        down: &mut Download,
        total: &mut u64,
        from: u64,
        rise_us: u32,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut sent = Vec::new();
        for t in from..from + 100 {
            b.at(t);
            let packets: Vec<Vec<u8>> = (0..27).map(|_| reply(5000, 443, 1400, 0)).collect();
            sent.extend(pump(down, &packets));
        }
        b.at(from + 100);
        sent.extend(pump(down, &[]));
        let got: Vec<&Vec<u8>> = sent.iter().map(|(_, d)| d).collect();
        *total += got.len() as u64;
        let entry = ReportEntry {
            path: 0,
            bytes: got.iter().map(|d| d.len() as u64).sum(),
            packets: u32::try_from(*total).expect("count"),
            highest: got.iter().map(|d| counter_of(d)).max().expect("some"),
            owd_rise_us: rise_us,
        };
        let d = b.control(0, &Control::PathReport(vec![entry]));
        assert_eq!(b.feed(&d, A).0, Action::Nothing);
        let rx = link.feedback.as_mut().expect("the channel");
        while let Ok(note) = rx.try_recv() {
            down.on_feedback(note);
        }
        sent
    }

    /// `bulk` bulk device packets at the current time: what goes at once.
    fn burst_now(down: &mut Download, bulk: usize) -> Vec<(SocketAddr, Vec<u8>)> {
        let packets: Vec<Vec<u8>> = (0..bulk).map(|_| reply(5000, 443, 1400, 1)).collect();
        pump(down, &packets)
    }

    /// With the PC's priority on (the `PRIORITY` feature), the download on the one path the
    /// client has is held just under the rate it delivered once its reports show the delay
    /// rising: bulk packets wait in the device's buffers, interactive ones pass them. Without
    /// a rise there is no limit, and the plain packets count against the path's rate.
    #[test]
    fn priority_limits_a_plain_download_while_its_delay_rises() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        assert_eq!(
            b.hello_with(Features::ALL_08),
            Control::Hello {
                features: Features::ALL_09
            }
        );
        let mut down = b.download();
        let mut total = 0;
        let sent = plain_interval(&mut b, &mut link, &mut down, &mut total, 0, 0);
        assert_eq!(sent.len(), 2_700, "no rise: all at once");
        let sent = plain_interval(&mut b, &mut link, &mut down, &mut total, 100, 10_000);
        assert_eq!(sent.len(), 2_700);
        assert_eq!(down.sched.limit_bps(0), None, "one rising report is not enough");
        let rate = down.sched.rate_bps(0).expect("the return path");
        assert!(rate > 10_000_000, "plain packets count: {rate}");
        // The delay rose in two reports in a row: a limit just under what the path delivered.
        let sent = plain_interval(&mut b, &mut link, &mut down, &mut total, 200, 10_000);
        assert_eq!(sent.len(), 2_700);
        let limit = down.sched.limit_bps(0).expect("a limit");
        assert!(
            (270_000_000..=285_000_000).contains(&limit),
            "{limit}: 0.9 times the delivered ~305 Mbit/s"
        );
        // 200 bulk packets at once: the bucket's 5 ms go, the rest wait.
        b.at(310);
        let went = burst_now(&mut down, 200).len();
        assert!((100..=130).contains(&went), "{went} went");
        // A burst may wait.
        assert_eq!(down.bulk.len(), 200 - went);
        assert!(!down.ready());
        let wake = down.next_wake().expect("bulk waits for the limit");
        assert!(wake > b.now() && wake <= b.now() + ms(1), "{:?}", wake - b.now());
        // An interactive packet passes the full bulk queue at once.
        let sent = pump(&mut down, &[reply(5000, 443, 60, 9)]);
        assert_eq!(sent.len(), 1);
        let (_, plain) = b.open_download(&sent[0].1).expect("it opens");
        assert_eq!(plain, reply(5000, 443, 60, 9));
        // As time passes, the bulk goes at the limit: 20 ms more of 300 Mbit/s offered.
        b.at(311);
        assert!(down.ready());
        let mut went = 0;
        for t in 311..=330 {
            b.at(t);
            went += burst_now(&mut down, 27).len();
        }
        let per_20ms = limit as f64 / 8.0 * 0.02 / 1400.0;
        assert!((went as f64 - per_20ms).abs() < 5.0, "{went} in 20 ms");
        // What stays is cut to 64 packets (10 ms at the limit would be more), with the 25 that
        // came on top of them. 60 packets per ms before that are more than twice the limit.
        let mut waiting = Vec::new();
        for t in 331..=399 {
            b.at(t);
            burst_now(&mut down, 60);
            waiting.push(down.bulk.len());
        }
        assert!(waiting.iter().all(|&n| n <= HELD_MAX), "{waiting:?}");
        for t in 400..=600 {
            b.at(t);
            burst_now(&mut down, 25);
            waiting.push(down.bulk.len());
        }
        let shortest = waiting[69..].iter().min();
        assert!(shortest.is_some_and(|&n| n <= HELD_BULK + 30), "{waiting:?}");
        // The delay falls: the limit climbs back.
        plain_interval(&mut b, &mut link, &mut down, &mut total, 601, 0);
        let higher = down.sched.limit_bps(0).expect("a limit");
        assert!(higher > limit, "{higher} after {limit}");
    }

    /// The clock goes on within a round, as a real one does. At some 280 Mbit/s the next packet is
    /// then often allowed just after `pick` looked: the queue still stands, and is cut to 64
    /// packets.
    #[test]
    fn a_standing_queue_is_cut_when_the_clock_moves_within_a_round() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        b.hello_with(Features::ALL_08);
        let mut down = b.download();
        let mut total = 0;
        for (from, rise_us) in [(0, 0), (100, 10_000), (200, 10_000)] {
            plain_interval(&mut b, &mut link, &mut down, &mut total, from, rise_us);
        }
        let limit = down.sched.limit_bps(0).expect("a limit");
        // Each look at the clock takes 5 us. A packet at the limit takes 40.
        let base = b.now();
        let us = Arc::new(AtomicU64::new(0));
        let shown = us.clone();
        down.clock = Arc::new(move || base + Duration::from_micros(shown.fetch_add(5, Ordering::SeqCst)));
        // A long queue, and then just what the limit lets go.
        burst_now(&mut down, 350);
        let (mut owed, mut waiting) = (0, Vec::new());
        for t in 1..=300 {
            us.fetch_max(t * 1_000, Ordering::SeqCst);
            owed += limit / 8_000;
            burst_now(&mut down, (owed / 1_400) as usize);
            owed %= 1_400;
            waiting.push(down.bulk.len());
        }
        assert!(waiting[..50].iter().all(|&n| n > 150), "a burst may wait: {waiting:?}");
        assert!(waiting[150..].iter().all(|&n| n <= HELD_BULK + 30), "{waiting:?}");
    }

    /// When the loop wakes some ms late, the limit lets more go than one round holds. That round
    /// leaves bulk that may go at once, but the queue did not empty: it is cut all the same.
    #[test]
    fn a_full_round_does_not_make_a_standing_queue_look_empty() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        b.hello_with(Features::ALL_08);
        let mut down = b.download();
        let mut total = 0;
        for (from, rise_us) in [(0, 0), (100, 10_000), (200, 10_000)] {
            plain_interval(&mut b, &mut link, &mut down, &mut total, from, rise_us);
        }
        assert!(down.sched.limit_bps(0).is_some());
        // A long queue, and then each 10 ms just what the limit let go: more than one round.
        b.at(310);
        let (mut went, mut waiting) = (burst_now(&mut down, 350).len(), Vec::new());
        for i in 1..=30 {
            b.at(310 + i * 10);
            went = burst_now(&mut down, went).len();
            assert!(went > BATCH, "{went} in one go");
            waiting.push(down.bulk.len());
        }
        assert!(waiting[..5].iter().all(|&n| n > 150), "a burst may wait: {waiting:?}");
        assert!(waiting[15..].iter().all(|&n| n <= HELD_BULK + went), "{waiting:?}");
    }

    /// However fast the upload loop sends notes, the download loop goes on with its packets.
    #[test]
    fn one_round_takes_at_most_256_notes() {
        let mut b = Bare::new();
        b.hello_with(Features::ALL_08);
        let mut down = b.download();
        let (tx, mut rx) = mpsc::channel(1_000);
        for counter in 0..600 {
            tx.try_send(Feedback::Sent { session: 1, path: 0, counter }).expect("room");
        }
        let taken: Vec<usize> = (0..4).map(|_| take_feedback(&mut rx, &mut down)).collect();
        assert_eq!(taken, [256, 256, 88, 0]);
    }

    /// A call, a stream or a cloud game to the client: `mbit` in packets of 1,200 bytes, in bursts
    /// each `every` ms, on a line that is far from full. The client reports each 100 ms; in the
    /// first three reports the delay rose by `rise_us`. Returns the packets that were lost in the
    /// first 5 s and those lost later, in percent of what came from the device.
    fn bursts_after_a_delay(mbit: u64, every: u64, rise_us: u32) -> (f64, f64) {
        let mut b = Bare::new();
        let mut link = b.server.link();
        b.hello_with(Features::ALL_08);
        let mut down = b.download();
        let (mut owed, mut total, mut highest, mut bytes) = (0, 0u32, 0, 0);
        // What came from the device and what was sent, before and after the 5 s.
        let mut counts = [(0u32, 0u32); 2];
        for t in 0..7_000 {
            b.at(t);
            let count = &mut counts[usize::from(t >= 5_000)];
            if t % every == 0 {
                owed += mbit * 125 * every;
            }
            let packets = vec![reply(5000, 4000, 1_200, 0); (owed / 1_200) as usize];
            owed %= 1_200;
            count.0 += packets.len() as u32;
            for (_, d) in pump(&mut down, &packets) {
                (total, highest) = (total + 1, counter_of(&d));
                bytes += d.len() as u64;
                count.1 += 1;
            }
            if t % 100 == 99 {
                let entry = ReportEntry {
                    path: 0,
                    bytes: std::mem::take(&mut bytes),
                    packets: total,
                    highest,
                    owd_rise_us: if t < 300 { rise_us } else { 0 },
                };
                let d = b.control(0, &Control::PathReport(vec![entry]));
                assert_eq!(b.feed(&d, A).0, Action::Nothing);
                let rx = link.feedback.as_mut().expect("the channel");
                while let Ok(note) = rx.try_recv() {
                    down.on_feedback(note);
                }
            }
        }
        // A few may still wait at the border.
        let lost = |(came, sent): (u32, u32)| 100.0 * f64::from(came.saturating_sub(sent)) / f64::from(came);
        (lost(counts[0]), lost(counts[1]))
    }

    /// One short delay that is not its own queue: a download in bursts loses next to nothing, and
    /// nothing after 5 s. The mirror of the PC's test (`an_upload_in_bursts_survives_...`).
    #[test]
    fn a_download_in_bursts_survives_a_short_delay() {
        let mut bad = Vec::new();
        for (mbit, every) in [(3, 16), (3, 32), (3, 40), (6, 16), (6, 32), (6, 40), (30, 40)] {
            for rise_us in [15_000, 30_000] {
                let (first, after) = bursts_after_a_delay(mbit, every, rise_us);
                println!("{mbit} Mbit/s each {every} ms, {rise_us} us late: {first:.1} % lost in 5 s, then {after:.1} %");
                if first > 2.0 || after > 0.0 {
                    bad.push((mbit, every, rise_us));
                }
            }
        }
        assert!(bad.is_empty(), "too much lost: {bad:?}");
    }

    /// The limit fails open: when the client's reports stop while the server keeps sending
    /// (its download fell below what it reports on), the limit goes a second after the last
    /// report, and everything goes at once again (R12).
    #[test]
    fn the_limit_goes_when_the_reports_stop() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        b.hello_with(Features::ALL_08);
        let mut down = b.download();
        let mut total = 0;
        plain_interval(&mut b, &mut link, &mut down, &mut total, 0, 10_000);
        plain_interval(&mut b, &mut link, &mut down, &mut total, 100, 10_000);
        assert!(down.sched.limit_bps(0).is_some());
        // No report from 200 ms on; the download goes on, held by the limit.
        for t in (201..=1_150).step_by(10) {
            b.at(t);
            burst_now(&mut down, 27);
        }
        assert!(down.sched.limit_bps(0).is_some(), "held for a second");
        for t in (1_151..=1_250).step_by(10) {
            b.at(t);
            burst_now(&mut down, 27);
        }
        assert_eq!(down.sched.limit_bps(0), None);
        b.at(1_251);
        assert_eq!(burst_now(&mut down, 200).len(), 200, "all at once");
    }

    /// Held interactive packets are bounded too, even when no bulk waits: the reader always
    /// keeps the buffers for its next read (R12b). Ones the limit does not hold go out in the
    /// next rounds, so none of them is dropped.
    #[test]
    fn held_interactive_packets_are_bounded_without_bulk() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        b.hello_with(Features::ALL_08);
        let mut down = b.download();
        let mut total = 0;
        plain_interval(&mut b, &mut link, &mut down, &mut total, 0, 10_000);
        plain_interval(&mut b, &mut link, &mut down, &mut total, 100, 10_000);
        assert!(down.sched.limit_bps(0).is_some());
        down.bulk.clear();
        for _ in 0..HELD_MAX + 40 {
            let packet = device_packet(&reply(5001, 53, 100, 2));
            down.urgent.push_back((packet, Flags::NONE));
        }
        let mut given_back = 0;
        // Within the interactive share: they may go now.
        assert!(down.ready());
        down.trim_held(Some(b.now()), |_| given_back += 1);
        assert_eq!((down.urgent.len(), given_back), (HELD_MAX + 40, 0));
        // The share is used up (more than 100 ms at the limit): now the limit holds them.
        let now = b.now();
        down.sched.charge_plain(0, 8_000_000, 1, now);
        assert!(!down.ready());
        down.trim_held(Some(now), |_| given_back += 1);
        assert_eq!((down.urgent.len(), given_back), (HELD_MAX, 40));
    }

    /// Without `PRIORITY` (the PC's priority off) the same reports never limit a download, and
    /// nothing changes from before: no path state for a client without a plan.
    #[test]
    fn without_priority_rising_reports_never_limit_downloads() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        let offered = Features::ALL_08.without(Features::PRIORITY);
        assert_eq!(
            b.hello_with(offered),
            Control::Hello {
                features: Features::ALL_09
            }
        );
        let mut down = b.download();
        let mut total = 0;
        for from in [0, 100, 200] {
            let sent = plain_interval(&mut b, &mut link, &mut down, &mut total, from, 30_000);
            assert_eq!(sent.len(), 2_700);
        }
        assert_eq!(down.sched.limit_bps(0), None);
        assert!(down.sched.rate_bps(0).is_none(), "no plan, no path state");
        b.at(310);
        assert_eq!(burst_now(&mut down, 200).len(), 200, "all at once");
        assert_eq!(down.next_wake(), None);
    }

    /// With a plan that holds the return path, the limit sits on that path's state: the plan's
    /// path is not added twice, and the plan's other paths get their own limits.
    #[test]
    fn the_limit_uses_the_plans_entry_for_the_return_path() {
        let mut b = Bare::new();
        let mut link = b.server.link();
        b.path_b();
        b.hello_with(Features::ALL_08);
        b.plan(vec![
            plan_entry(0, 500, false, false),
            plan_entry(1, 500, false, false),
        ]);
        let mut down = b.download();
        let mut total = 0;
        assert_eq!(down.views.len(), 2, "the return path is in the plan");
        plain_interval(&mut b, &mut link, &mut down, &mut total, 0, 10_000);
        plain_interval(&mut b, &mut link, &mut down, &mut total, 100, 10_000);
        assert!(down.sched.limit_bps(0).is_some());
        assert_eq!(down.sched.limit_bps(1), None);
    }

    /// The server measures a game server's round-trip time when the PC asks (`measure`).
    mod measuring {
        use crate::measure::{Done, IN_FLIGHT, Job, Measure, PER_SECOND, Refused};

        use super::*;

        /// A game server: a public address.
        const GAME: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 50);

        fn encoded(c: &Control) -> Vec<u8> {
            let mut payload = Vec::new();
            c.encode(&mut payload);
            payload
        }

        /// The client says Hello with `features` on path 0, and gets the server's Hello.
        async fn hello(h: &Harness, sock: &UdpSocket, s: &mut Session, features: Features) {
            h.send(sock, s, Kind::Control, 0, &encoded(&Control::Hello { features }))
                .await;
            let (kind, _, payload) = recv_open(sock, s).await;
            assert_eq!(
                (kind, Control::decode(&payload)),
                (
                    Kind::Control,
                    Ok(Control::Hello {
                        features: Features::ALL_09
                    })
                )
            );
        }

        /// The client asks to measure `addr` with `id`, on `path`.
        async fn ask(
            h: &Harness,
            sock: &UdpSocket,
            s: &mut Session,
            path: u8,
            id: u16,
            addr: Ipv4Addr,
        ) {
            let request = encoded(&Control::MeasureRequest { id, addr });
            h.send(sock, s, Kind::Control, path, &request).await;
        }

        /// The next datagram on `sock` within `wait`, opened: its path and its control message.
        /// `None` when nothing came. Anything but a control message fails the test.
        async fn answer(
            sock: &UdpSocket,
            s: &mut Session,
            wait: Duration,
        ) -> Option<(u8, Control)> {
            let datagram = recv_within(sock, wait).await?;
            let mut plain = Vec::new();
            let (kind, path) = s.open(&datagram, &mut plain).expect("it opens");
            assert_eq!(kind, Kind::Control);
            Some((path, Control::decode(&plain).expect("a control message")))
        }

        fn result(id: u16, rtt_us: Option<u32>) -> Control {
            Control::MeasureResult { id, rtt_us }
        }

        /// A request in a datagram on `path`.
        fn request(b: &mut Bare, path: u8, id: u16, addr: Ipv4Addr) -> Vec<u8> {
            b.control(path, &Control::MeasureRequest { id, addr })
        }

        /// The jobs the server admitted since the last call.
        fn jobs(b: &mut Bare) -> Vec<Job> {
            b.server.measure.take_jobs().collect()
        }

        fn ids(jobs: &[Job]) -> Vec<u16> {
            jobs.iter().map(|j| j.id).collect()
        }

        #[tokio::test]
        async fn measure_answers_with_the_pingers_result() {
            let silent = Ipv4Addr::new(198, 51, 100, 7);
            let pinger =
                FakePinger::new(Duration::ZERO).answer(GAME, Duration::from_micros(12_345));
            let h = Harness::start_measuring(pinger.clone()).await;
            let a = h.socket().await;
            let b = h.socket().await;
            let mut s = h.handshake(&a).await;
            hello(&h, &a, &mut s, Features::ALL_08).await;
            // A request on path 1 from another socket: answered there, on path 1.
            ask(&h, &b, &mut s, 1, 7, GAME).await;
            assert_eq!(answer(&b, &mut s, ARRIVE).await, Some((1, result(7, Some(12_345)))));
            // No answer from the address: the result says so.
            ask(&h, &a, &mut s, 0, 8, silent).await;
            assert_eq!(answer(&a, &mut s, ARRIVE).await, Some((0, result(8, None))));
            assert_eq!(pinger.pings(), 2);
            assert_eq!(recv_within(&a, Duration::from_millis(100)).await, None);
            assert_eq!(recv_within(&b, Duration::from_millis(100)).await, None);
        }

        /// A server without a pinger answers every request with "no answer".
        #[tokio::test]
        async fn without_a_pinger_every_result_is_no_answer() {
            let h = Harness::start().await;
            let a = h.socket().await;
            let mut s = h.handshake(&a).await;
            hello(&h, &a, &mut s, Features::ALL_08).await;
            ask(&h, &a, &mut s, 0, 3, GAME).await;
            assert_eq!(answer(&a, &mut s, ARRIVE).await, Some((0, result(3, None))));
        }

        #[tokio::test]
        async fn measure_refuses_blocked_addresses() {
            let pinger = FakePinger::new(Duration::ZERO).answer(GAME, Duration::from_millis(9));
            let h = Harness::start_measuring(pinger.clone()).await;
            let a = h.socket().await;
            let mut s = h.handshake(&a).await;
            hello(&h, &a, &mut s, Features::ALL_08).await;
            let blocked = [
                Ipv4Addr::new(169, 254, 169, 254),
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(172, 16, 0, 1),
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(100, 64, 0, 1),
                Ipv4Addr::new(127, 0, 0, 1),
                Ipv4Addr::new(198, 18, 0, 2),
                Ipv4Addr::new(0, 0, 0, 0),
                Ipv4Addr::new(224, 0, 0, 1),
                Ipv4Addr::BROADCAST,
            ];
            for (id, addr) in (1u16..).zip(blocked) {
                ask(&h, &a, &mut s, 0, id, addr).await;
            }
            assert_eq!(recv_within(&a, SILENCE).await, None);
            assert_eq!(pinger.pings(), 0);
            // They used no part of the rate limit: a good request is answered.
            ask(&h, &a, &mut s, 0, 99, GAME).await;
            assert_eq!(answer(&a, &mut s, ARRIVE).await, Some((0, result(99, Some(9_000)))));

            // `decode` refuses them first; the server checks again on its own.
            let mut m = Measure::new(SharedPinger::none());
            let now = Instant::now();
            for addr in blocked {
                assert_eq!(m.request(1, addr, 0, 0, now), Err(Refused::Blocked), "{addr}");
            }
            assert_eq!((m.take_jobs().count(), m.in_flight()), (0, 0));
        }

        /// Only a client whose Hello offered MEASURE gets measurements; a 0.7 client's request
        /// is dropped unopened.
        #[test]
        fn measure_needs_the_feature() {
            let mut b = Bare::new();
            let before = request(&mut b, 0, 1, GAME);
            assert_eq!(b.feed(&before, A), (Action::Nothing, vec![]));
            let d = b.control(
                0,
                &Control::Hello {
                    features: Features::BONDING.union(Features::TWICE),
                },
            );
            assert_eq!(b.server.on_datagram(&d, A), Action::Send(A));
            let d = request(&mut b, 0, 2, GAME);
            assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
            assert!(jobs(&mut b).is_empty());
            b.hello(A, 0);
            let d = request(&mut b, 0, 3, GAME);
            assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
            assert_eq!(ids(&jobs(&mut b)), [3]);
        }

        /// Six requests at once: four are answered, two are dropped without an answer.
        #[tokio::test]
        async fn measure_is_rate_limited() {
            let pinger = FakePinger::new(Duration::ZERO).answer(GAME, Duration::from_millis(4));
            let h = Harness::start_measuring(pinger.clone()).await;
            let a = h.socket().await;
            let mut s = h.handshake(&a).await;
            hello(&h, &a, &mut s, Features::ALL_08).await;
            for id in 1..=6 {
                ask(&h, &a, &mut s, 0, id, GAME).await;
            }
            let mut answered = Vec::new();
            while let Some((_, control)) = answer(&a, &mut s, SILENCE).await {
                match control {
                    Control::MeasureResult { id, rtt_us } => {
                        assert_eq!(rtt_us, Some(4_000));
                        answered.push(id);
                    }
                    other => panic!("not a result: {other:?}"),
                }
            }
            answered.sort_unstable();
            assert_eq!(answered, [1, 2, 3, 4]);
            assert_eq!(pinger.pings(), PER_SECOND);
        }

        /// The limit is per second: a request is admitted again a second after the oldest one.
        #[test]
        fn the_rate_limit_frees_up_after_a_second() {
            let mut b = Bare::new();
            b.hello(A, 0);
            for (t, id) in [(0, 1), (300, 2), (600, 3), (900, 4), (999, 5)] {
                b.at(t);
                let d = request(&mut b, 0, id, GAME);
                assert_eq!(b.feed(&d, A), (Action::Nothing, vec![]));
                // Each job is done at once: no limit on jobs in flight here.
                drop(jobs(&mut b));
            }
            assert_eq!(b.server.measure.in_flight(), 0);
            let mut admitted = Vec::new();
            for (t, id) in [(1_000, 6), (1_100, 7), (1_300, 8), (1_300, 9)] {
                b.at(t);
                let d = request(&mut b, 0, id, GAME);
                b.feed(&d, A);
                admitted.extend(ids(&jobs(&mut b)));
            }
            // 6 replaces the one of 0 ms, 8 the one of 300 ms; 7 and 9 come too early.
            assert_eq!(admitted, [6, 8]);
            let mut m = Measure::new(SharedPinger::none());
            let now = Instant::now();
            for id in 0..PER_SECOND {
                assert_eq!(m.request(0, GAME, 0, 0, now), Ok(()), "{id}");
                drop(m.take_jobs());
            }
            assert_eq!(m.request(0, GAME, 0, 0, now), Err(Refused::RateLimit));
        }

        /// At most `IN_FLIGHT` measurements run at once: a place is free again only once the
        /// result was answered (or the job was dropped).
        #[test]
        fn measurements_in_flight_are_bounded() {
            let mut b = Bare::new();
            b.hello(A, 0);
            let mut held = Vec::new();
            for id in 0..6u16 {
                // A second apart, so the rate limit does not count.
                b.at(u64::from(id) * 1_000);
                let d = request(&mut b, 0, id, GAME);
                b.feed(&d, A);
                held.extend(jobs(&mut b));
            }
            assert_eq!(ids(&held), [0, 1, 2, 3]);
            assert_eq!(b.server.measure.in_flight(), IN_FLIGHT);
            // A finished measurement holds its place until it is answered.
            let done: Done = held.remove(0).finish(Some(Duration::from_millis(1)));
            b.at(7_000);
            let d = request(&mut b, 0, 7, GAME);
            b.feed(&d, A);
            assert!(jobs(&mut b).is_empty());
            assert_eq!(b.server.on_measured(done), Some(A));
            assert_eq!(b.server.measure.in_flight(), IN_FLIGHT - 1);
            let d = request(&mut b, 0, 8, GAME);
            b.feed(&d, A);
            let eight = jobs(&mut b);
            assert_eq!(ids(&eight), [8]);
            // A job that is dropped (its task ended or panicked) frees its place too.
            assert_eq!(b.server.measure.in_flight(), IN_FLIGHT);
            drop(held);
            assert_eq!(b.server.measure.in_flight(), 1);
            drop(eight);
            assert_eq!(b.server.measure.in_flight(), 0);
            let mut m = Measure::new(SharedPinger::none());
            let now = Instant::now();
            let mut kept = Vec::new();
            for second in 0..IN_FLIGHT {
                let at = now + Duration::from_secs(second as u64);
                assert_eq!(m.request(0, GAME, 0, 0, at), Ok(()));
                kept.extend(m.take_jobs());
            }
            let later = now + Duration::from_secs(60);
            assert_eq!(m.request(0, GAME, 0, 0, later), Err(Refused::Busy));
            drop(kept);
            assert_eq!(m.request(0, GAME, 0, 0, later), Ok(()));
        }

        /// The answer goes on the request's path, sealed in the session that seals now, and only
        /// when the client said Hello in it (R1'). After a new client state, old results are
        /// dropped.
        #[test]
        fn the_answer_goes_on_the_requests_path_in_a_hello_session() {
            let mut b = Bare::new();
            b.hello(A, 0);
            let mut queued = Vec::new();
            for (t, id) in [(0, 1), (300, 2), (600, 3)] {
                b.at(t);
                let d = request(&mut b, 1, id, GAME);
                assert_eq!(b.feed(&d, B), (Action::Nothing, vec![]));
                queued.extend(jobs(&mut b));
            }
            assert_eq!(ids(&queued), [1, 2, 3]);
            assert_eq!(queued[0].path, 1);
            let mut queued = queued.into_iter();
            let mut next = |rtt_ms: u64| {
                queued
                    .next()
                    .expect("a job")
                    .finish(Some(Duration::from_millis(rtt_ms)))
            };
            assert_eq!(b.server.on_measured(next(21)), Some(B));
            let (opened, control) = b.open_reply();
            assert_eq!((opened.kind, opened.path, opened.flags), (Kind::Control, 1, Flags::NONE));
            assert_eq!(control, Some(result(1, Some(21_000))));
            // A rekey; the client uses the new session but has not said Hello in it yet.
            let now = b.now();
            b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
            let k = b.seal(Kind::Keepalive, 0, Flags::NONE, b"k");
            assert_eq!(b.server.on_datagram(&k, A), Action::Send(A));
            assert_eq!(b.server.on_measured(next(22)), None);
            // After its Hello the next answer goes out, in the new session.
            b.hello(A, 0);
            assert_eq!(b.server.on_measured(next(23)), Some(B));
            let (opened, control) = b.open_reply();
            assert_eq!((opened.kind, opened.path), (Kind::Control, 1));
            assert_eq!(control, Some(result(3, Some(23_000))));
            // A result from before a new client state is dropped.
            b.at(1_000);
            let d = request(&mut b, 1, 4, GAME);
            b.feed(&d, B);
            let old = jobs(&mut b).pop().expect("a job");
            b.at(200_000);
            b.server.drop_expired(b.now());
            let now = b.now();
            b.client = bare_handshake(&mut b.server, &b.keys, &b.server_key, A, now);
            let k = b.seal(Kind::Keepalive, 1, Flags::NONE, b"k");
            assert_eq!(b.server.on_datagram(&k, B), Action::Send(B));
            b.hello(B, 1);
            assert_eq!(b.server.on_measured(old.finish(None)), None);
            assert_eq!(b.server.measure.in_flight(), 0);
        }

        /// A ping that takes 2 s: data, downloads and keepalives go on meanwhile, then the answer
        /// comes.
        #[tokio::test]
        async fn measure_never_blocks_the_upload_loop() {
            let pinger =
                FakePinger::new(Duration::from_secs(2)).answer(GAME, Duration::from_millis(5));
            let mut h = Harness::start_measuring(pinger.clone()).await;
            let a = h.socket().await;
            let mut s = h.handshake(&a).await;
            hello(&h, &a, &mut s, Features::ALL_08).await;
            let asked = std::time::Instant::now();
            ask(&h, &a, &mut s, 0, 1, GAME).await;
            h.send(&a, &mut s, Kind::Data, 0, &ipv4(1)).await;
            assert_eq!(h.dev.next_written(ARRIVE).await, Some(ipv4(1)));
            h.dev.inject(&to_client(2)).await.expect("inject");
            let (kind, _, payload) = recv_open(&a, &mut s).await;
            assert_eq!((kind, payload), (Kind::Data, to_client(2)));
            barrier(&h, &a, &mut s, 0).await;
            assert!(asked.elapsed() < Duration::from_secs(1), "{:?}", asked.elapsed());
            assert_eq!(pinger.pings(), 1);
            assert_eq!(answer(&a, &mut s, ARRIVE).await, Some((0, result(1, Some(5_000)))));
            assert!(asked.elapsed() >= Duration::from_secs(2), "{:?}", asked.elapsed());
        }

        /// A measuring task that panics is taken out of the set and counted (the loop logs it),
        /// and its place is free again.
        #[tokio::test]
        async fn a_panicking_measurement_is_reaped_and_frees_its_place() {
            let pinger = FakePinger::new(Duration::ZERO).panic_on(GAME);
            let mut m = Measure::new(SharedPinger::new(pinger));
            let now = Instant::now();
            for id in 0..IN_FLIGHT {
                let id = u16::try_from(id).expect("small");
                assert_eq!(m.request(id, GAME, 0, 0, now), Ok(()));
            }
            let (done, _results) = mpsc::channel(IN_FLIGHT);
            let mut tasks = JoinSet::new();
            for job in m.take_jobs() {
                tasks.spawn(job.run(done.clone()));
            }
            wait_until("the tasks end", || m.in_flight() == 0).await;
            // A finished task stays in the set until it is joined.
            let deadline = tokio::time::Instant::now() + ARRIVE;
            let mut panicked = 0;
            while panicked < IN_FLIGHT && tokio::time::Instant::now() < deadline {
                panicked += crate::measure::reap(&mut tasks);
                tokio::task::yield_now().await;
            }
            assert_eq!((panicked, tasks.len(), m.in_flight()), (IN_FLIGHT, 0, 0));
            // Tasks that end well are reaped too, and not counted.
            tasks.spawn(async {});
            let deadline = tokio::time::Instant::now() + ARRIVE;
            while !tasks.is_empty() && tokio::time::Instant::now() < deadline {
                panicked += crate::measure::reap(&mut tasks);
                tokio::task::yield_now().await;
            }
            assert_eq!((panicked, tasks.len()), (IN_FLIGHT, 0));
        }
    }
}
