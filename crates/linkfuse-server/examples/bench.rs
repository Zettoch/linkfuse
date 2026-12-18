//! A loopback throughput benchmark of the server core. Dev only: it is not shipped and not part
//! of LinkFuse. See tests/docker/bench/README.md.
//!
//! It runs `linkfuse_server::run_threads` (two threads, one per direction, each with a
//! current-thread runtime, as the daemon does) with an in-memory device, and a client on
//! loopback that does the same handshake as the PC.
//! The numbers are for comparing one version of the server with another on the same machine,
//! not for judging a network. The server runs on Linux in the real world, so run the benchmark
//! on Linux (tests/docker/bench/run.sh does that in Docker).
//!
//! ```text
//! cargo run --release -p linkfuse-server --example bench -- --seconds 10 --direction both
//! ```
//!
//! `--direction down`: the device makes 1,420-byte packets as fast as the server takes them,
//! the server seals and sends them, and the client counts what arrives. `--direction up`: the
//! client seals and sends 1,420-byte packets as fast as it can, and the device counts what the
//! server writes to it. `both` does the two at the same time. It prints one line per direction:
//!
//! ```text
//! down: 1234.5 Mbit/s, 108765 packets/s
//! ```
//!
//! `--hello none|plain|priority` (default none): after the handshake the client says nothing
//! (a 0.7 PC), or `Hello` with the 0.8 features without or with `PRIORITY` (a PC with traffic
//! priority off or on). With `priority` the server counts each download against the path's
//! delay limit; no reports come, so there is no limit, only its cost.
//!
//! The first second is a warm-up and is not counted. UDP on loopback drops what the receiver
//! cannot take, so the count is on the receiving side. The client counts datagrams in the
//! down direction and opens one of every 256, to check that they are real. The exit code is 1
//! when a check failed or the server stopped, 2 for a bad command line.

#![forbid(unsafe_code)]

use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use linkfuse_server::{DEFAULT_CLIENT_INNER, PacketDevice, ServerConfig};
use linkfuse_wire::control::{Control, Features};
use linkfuse_wire::frame::{HEADER_LEN, Kind, MAX_DATAGRAM};
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::session::{Initiator, MAX_INNER, Session, TAG_LEN};

/// The client's inner address, as on the PC.
const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// A public address (a documentation range) for the other end of the inner packets.
const PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);
/// The size of every inner packet: the biggest the tunnel carries.
const INNER_LEN: usize = MAX_INNER;
/// The size of every sealed datagram that carries one inner packet.
const DATAGRAM_LEN: usize = HEADER_LEN + INNER_LEN + TAG_LEN;
/// Not counted: the time the first packets need to get going.
const WARM_UP: Duration = Duration::from_secs(1);
/// The client opens one in this many datagrams it counts.
const CHECK_EVERY: u64 = 256;
/// How many threads send in the up direction, and how many packets each seals at a time.
const SENDERS: usize = 3;
const SEND_BATCH: usize = 8;
/// How long a socket read waits, so the threads see the stop flag.
const READ_WAIT: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Down,
    Up,
    Both,
}

impl Direction {
    fn down(self) -> bool {
        self != Direction::Up
    }

    fn up(self) -> bool {
        self != Direction::Down
    }
}

/// What the client says in its `Hello` after the handshake, if anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hello {
    /// No Hello: as a 0.7 PC.
    None,
    /// The 0.8 features without `PRIORITY`: a PC with priority off.
    Plain,
    /// All the 0.8 features: a PC with priority on. The server then charges each download
    /// against the path's delay limit (no reports come, so there is no limit).
    Priority,
}

impl Hello {
    fn features(self) -> Option<Features> {
        match self {
            Hello::None => None,
            Hello::Plain => Some(Features::ALL_08.without(Features::PRIORITY)),
            Hello::Priority => Some(Features::ALL_08),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Hello::None => "none",
            Hello::Plain => "plain",
            Hello::Priority => "priority",
        }
    }
}

struct Options {
    seconds: u64,
    direction: Direction,
    hello: Hello,
}

impl Options {
    fn parse(args: &[String]) -> Result<Options, String> {
        let mut seconds = 10;
        let mut direction = Direction::Both;
        let mut hello = Hello::None;
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--seconds" => {
                    seconds = value.parse::<u64>().map_err(|e| format!("--seconds: {e}"))?;
                    if !(1..=600).contains(&seconds) {
                        return Err("--seconds must be from 1 to 600".to_string());
                    }
                }
                "--direction" => {
                    direction = match value.as_str() {
                        "down" => Direction::Down,
                        "up" => Direction::Up,
                        "both" => Direction::Both,
                        other => {
                            return Err(format!("--direction: {other} is not down, up or both"));
                        }
                    };
                }
                "--hello" => {
                    hello = match value.as_str() {
                        "none" => Hello::None,
                        "plain" => Hello::Plain,
                        "priority" => Hello::Priority,
                        other => {
                            return Err(format!("--hello: {other} is not none, plain or priority"));
                        }
                    };
                }
                other => return Err(format!("unknown option {other}")),
            }
        }
        Ok(Options {
            seconds,
            direction,
            hello,
        })
    }
}

/// What the threads count.
#[derive(Default)]
struct Counters {
    /// Datagrams of the down direction that the client received.
    down: AtomicU64,
    /// Packets the server wrote to the device.
    up: AtomicU64,
    /// Datagrams the client sent in the up direction (some are lost on the way).
    sent: AtomicU64,
    /// Packets the device handed to the server in the down direction.
    made: AtomicU64,
    /// Sampled datagrams that did not open as one inner packet.
    bad: AtomicU64,
}

/// The in-memory device. It never touches the real system.
struct BenchDevice {
    /// The packet to make over and over, or `None` when the server only receives.
    produce: Option<Vec<u8>>,
    counters: Arc<Counters>,
}

impl PacketDevice for BenchDevice {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(packet) = &self.produce else {
            return std::future::pending().await;
        };
        let slot = buf
            .get_mut(..packet.len())
            .ok_or_else(|| io::Error::other("the read buffer is too small"))?;
        slot.copy_from_slice(packet);
        self.counters.made.fetch_add(1, Ordering::Relaxed);
        Ok(packet.len())
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if packet.len() == INNER_LEN {
            self.counters.up.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match Options::parse(&args) {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("{e}");
            eprintln!(
                "usage: bench [--seconds <1-600>] [--direction down|up|both] \
                 [--hello none|plain|priority]"
            );
            return ExitCode::from(2);
        }
    };
    match run(&opts) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("bench: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the benchmark. False when a check failed.
fn run(opts: &Options) -> io::Result<bool> {
    let server_pair = StaticKeypair::try_generate().map_err(io::Error::other)?;
    let client_pair = StaticKeypair::try_generate().map_err(io::Error::other)?;
    let server_public = server_pair.public;
    let counters = Arc::new(Counters::default());

    // The server socket is bound here, so the first datagram waits in it if the thread is slow.
    let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    server_socket.set_nonblocking(true)?;
    let server_addr = server_socket.local_addr()?;
    let device = Arc::new(BenchDevice {
        produce: opts
            .direction
            .down()
            .then(|| inner_packet(PEER, CLIENT)),
        counters: counters.clone(),
    });
    let cfg = ServerConfig {
        listen: server_addr,
        keypair: server_pair,
        client: client_pair.public,
        client_inner: DEFAULT_CLIENT_INNER,
        pinger: None,
    };
    // Two threads, one per direction, as the daemon runs it.
    let server = thread::spawn(move || -> io::Result<()> {
        let download = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        linkfuse_server::run_threads(cfg, server_socket, device, download)
    });

    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    sock.connect(server_addr)?;
    sock.set_read_timeout(Some(READ_WAIT))?;
    let stopped = || server.is_finished();
    let session = match handshake(&sock, &client_pair, &server_public, &stopped) {
        Ok(session) => Arc::new(Mutex::new(session)),
        // A server that could not start says why; that is more use than "no response".
        Err(_) if server.is_finished() => return Err(server_stopped(server)),
        Err(e) => return Err(e),
    };
    keepalive(&sock, &session)?;
    if let Some(features) = opts.hello.features() {
        say_hello(&sock, &session, features)?;
    }
    eprintln!(
        "bench: connected to {server_addr}; {} s, {INNER_LEN}-byte packets, direction {}, \
         hello {}",
        opts.seconds,
        match opts.direction {
            Direction::Down => "down",
            Direction::Up => "up",
            Direction::Both => "both",
        },
        opts.hello.name()
    );

    let stop = Arc::new(AtomicBool::new(false));
    let mut clients = Vec::new();
    if opts.direction.down() {
        let (sock, session) = (sock.try_clone()?, session.clone());
        let (stop, counters) = (stop.clone(), counters.clone());
        clients.push(thread::spawn(move || {
            receive_loop(&sock, &session, &stop, &counters)
        }));
    }
    if opts.direction.up() {
        for _ in 0..SENDERS {
            let (sock, session) = (sock.try_clone()?, session.clone());
            let (stop, counters) = (stop.clone(), counters.clone());
            clients.push(thread::spawn(move || {
                send_loop(&sock, &session, &stop, &counters)
            }));
        }
    }

    thread::sleep(WARM_UP);
    let start = Instant::now();
    let before = snapshot(&counters);
    thread::sleep(Duration::from_secs(opts.seconds));
    let after = snapshot(&counters);
    let secs = start.elapsed().as_secs_f64();
    stop.store(true, Ordering::Relaxed);

    let mut ok = true;
    for client in clients {
        match client.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                eprintln!("bench: the client stopped: {e}");
                ok = false;
            }
            Err(_) => {
                eprintln!("bench: a client thread panicked");
                ok = false;
            }
        }
    }
    if server.is_finished() {
        eprintln!("bench: {}", server_stopped(server));
        return Ok(false);
    }
    let bad = counters.bad.load(Ordering::Relaxed);
    if bad > 0 {
        eprintln!("bench: {bad} sampled datagrams did not open as one inner packet");
        ok = false;
    }

    // The rate at the sending end goes to stderr. It shows where packets were lost. If the
    // client sent about as many as the server wrote, the client may be the limit.
    let rate = |i: usize| after[i].saturating_sub(before[i]) as f64 / secs;
    if opts.direction.down() {
        report("down", after[DOWN] - before[DOWN], secs);
        eprintln!(
            "bench: down: the device handed {:.0} packets/s to the server, the client got {:.0}",
            rate(MADE),
            rate(DOWN)
        );
    }
    if opts.direction.up() {
        report("up", after[UP] - before[UP], secs);
        eprintln!(
            "bench: up: the client sent {:.0} packets/s, the server wrote {:.0}",
            rate(SENT),
            rate(UP)
        );
    }
    Ok(ok)
}

/// Indexes of `snapshot`.
const DOWN: usize = 0;
const UP: usize = 1;
const SENT: usize = 2;
const MADE: usize = 3;

fn snapshot(c: &Counters) -> [u64; 4] {
    [
        c.down.load(Ordering::Relaxed),
        c.up.load(Ordering::Relaxed),
        c.sent.load(Ordering::Relaxed),
        c.made.load(Ordering::Relaxed),
    ]
}

fn report(name: &str, packets: u64, secs: f64) {
    let pps = packets as f64 / secs;
    let mbit = pps * (INNER_LEN * 8) as f64 / 1_000_000.0;
    println!("{name}: {mbit:.1} Mbit/s, {pps:.0} packets/s");
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why the server thread ended. Only for a thread that has ended, so `join` does not wait.
fn server_stopped(server: thread::JoinHandle<io::Result<()>>) -> io::Error {
    match server.join() {
        Ok(Ok(())) => io::Error::other("the server stopped"),
        Ok(Err(e)) => io::Error::new(e.kind(), format!("the server stopped: {e}")),
        Err(_) => io::Error::other("the server thread panicked"),
    }
}

/// Does the handshake on `sock` (connected to the server). Up to three tries, two seconds each.
/// Gives up at once when `stopped` says the server has stopped.
fn handshake(
    sock: &UdpSocket,
    client: &StaticKeypair,
    server: &PublicKey,
    stopped: &dyn Fn() -> bool,
) -> io::Result<Session> {
    let mut buf = [0u8; 2048];
    for _ in 0..3 {
        let (mut init, msg) =
            Initiator::new(client, server, Instant::now()).map_err(io::Error::other)?;
        sock.send(&msg)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if stopped() {
                return Err(io::Error::other("the server stopped"));
            }
            let Some(n) = recv_some(sock, &mut buf)? else {
                continue;
            };
            if let Some(resp) = buf.get(..n)
                && let Ok(session) = init.try_finish(resp)
            {
                return Ok(session);
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "no handshake response"))
}

/// One receive with the socket's short timeout. `None` when nothing came.
///
/// "Refused" and "reset" come at once, without the timeout: an earlier datagram found no one
/// listening. Then this waits `READ_WAIT` itself, so a caller that tries again does not spin.
fn recv_some(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<Option<usize>> {
    match sock.recv(buf) {
        Ok(n) => Ok(Some(n)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
            ) =>
        {
            thread::sleep(READ_WAIT);
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// A keep-alive on path 0 and its echo. This also tells the server where to send packets.
fn keepalive(sock: &UdpSocket, session: &Mutex<Session>) -> io::Result<()> {
    let mut out = Vec::with_capacity(MAX_DATAGRAM);
    let mut buf = [0u8; 2048];
    let mut plain = Vec::new();
    lock(session)
        .seal(Kind::Keepalive, 0, b"bench", &mut out)
        .map_err(io::Error::other)?;
    sock.send(&out)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let Some(n) = recv_some(sock, &mut buf)? else {
            continue;
        };
        let Some(datagram) = buf.get(..n) else {
            continue;
        };
        if matches!(lock(session).open(datagram, &mut plain), Ok((Kind::Keepalive, _))) {
            return Ok(());
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "no keep-alive echo"))
}

/// The client's `Hello` with `features` on path 0, and the server's answer.
fn say_hello(sock: &UdpSocket, session: &Mutex<Session>, features: Features) -> io::Result<()> {
    let mut payload = Vec::new();
    Control::Hello { features }.encode(&mut payload);
    let mut out = Vec::with_capacity(MAX_DATAGRAM);
    lock(session)
        .seal(Kind::Control, 0, &payload, &mut out)
        .map_err(io::Error::other)?;
    sock.send(&out)?;
    let mut buf = [0u8; 2048];
    let mut plain = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let Some(n) = recv_some(sock, &mut buf)? else {
            continue;
        };
        let Some(datagram) = buf.get(..n) else {
            continue;
        };
        if matches!(lock(session).open(datagram, &mut plain), Ok((Kind::Control, _))) {
            return Ok(());
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "no answer to Hello"))
}

/// Counts the datagrams of the down direction, and opens a sample of them.
fn receive_loop(
    sock: &UdpSocket,
    session: &Mutex<Session>,
    stop: &AtomicBool,
    counters: &Counters,
) -> io::Result<()> {
    let mut buf = [0u8; 2048];
    let mut plain = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let Some(n) = recv_some(sock, &mut buf)? else {
            continue;
        };
        if n != DATAGRAM_LEN {
            continue;
        }
        let seen = counters.down.fetch_add(1, Ordering::Relaxed) + 1;
        if seen.is_multiple_of(CHECK_EVERY) {
            let opened = buf
                .get(..n)
                .map(|datagram| lock(session).open(datagram, &mut plain));
            if !matches!(opened, Some(Ok((Kind::Data, _)))) || plain.len() != INNER_LEN {
                counters.bad.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    Ok(())
}

/// Seals and sends inner packets as fast as it can. Several of these run at once, so the
/// client is not the limit: each seals a few packets under the session's lock (the counters
/// stay in step), then sends them without it. The threads' packets arrive a little out of
/// order, well inside the anti-replay window.
fn send_loop(
    sock: &UdpSocket,
    session: &Mutex<Session>,
    stop: &AtomicBool,
    counters: &Counters,
) -> io::Result<()> {
    let packet = inner_packet(CLIENT, PEER);
    let mut batch: Vec<Vec<u8>> = (0..SEND_BATCH)
        .map(|_| Vec::with_capacity(MAX_DATAGRAM))
        .collect();
    while !stop.load(Ordering::Relaxed) {
        {
            let mut session = lock(session);
            for out in &mut batch {
                session
                    .seal(Kind::Data, 0, &packet, out)
                    .map_err(io::Error::other)?;
            }
        }
        for out in &batch {
            match sock.send(out) {
                Ok(_) => {
                    counters.sent.fetch_add(1, Ordering::Relaxed);
                }
                // An earlier datagram found no listener, or the buffer is full: go on.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// An IPv4 UDP packet of `INNER_LEN` bytes.
fn inner_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let total = u16::try_from(INNER_LEN).unwrap_or(u16::MAX);
    let mut p = Vec::with_capacity(INNER_LEN);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&[0, 1, 0x40, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    let sum = checksum(&p);
    if let Some(field) = p.get_mut(10..12) {
        field.copy_from_slice(&sum.to_be_bytes());
    }
    // The UDP header (no checksum) and the rest as zero bytes.
    let udp_len = u16::try_from(INNER_LEN - 20).unwrap_or(u16::MAX);
    p.extend_from_slice(&40000u16.to_be_bytes());
    p.extend_from_slice(&7u16.to_be_bytes());
    p.extend_from_slice(&udp_len.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.resize(INNER_LEN, 0);
    p
}

fn checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_inner_packet_is_a_valid_ipv4_packet_of_the_right_size() {
        let p = inner_packet(CLIENT, PEER);
        assert_eq!(p.len(), INNER_LEN);
        assert_eq!(p.first(), Some(&0x45));
        assert_eq!(u16::from_be_bytes([p[2], p[3]]) as usize, INNER_LEN);
        assert_eq!(checksum(&p[..20]), 0);
        assert_eq!(p[12..16], CLIENT.octets());
        assert_eq!(p[16..20], PEER.octets());
    }

    #[test]
    fn options_are_checked() {
        let args = |s: &[&str]| s.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        let o = Options::parse(&args(&["--seconds", "5", "--direction", "up"])).expect("ok");
        assert_eq!((o.seconds, o.direction, o.hello), (5, Direction::Up, Hello::None));
        let o = Options::parse(&args(&["--hello", "priority"])).expect("ok");
        assert_eq!(o.hello.features(), Some(Features::ALL_08));
        let o = Options::parse(&args(&["--hello", "plain"])).expect("ok");
        assert_eq!(o.hello.features(), Some(Features::ALL_08.without(Features::PRIORITY)));
        assert!(Options::parse(&args(&["--hello", "loud"])).is_err());
        assert!(Options::parse(&args(&["--seconds", "0"])).is_err());
        assert!(Options::parse(&args(&["--direction", "sideways"])).is_err());
        assert!(Options::parse(&args(&["--seconds"])).is_err());
    }

    /// When the server thread has ended, the handshake does not wait for a response.
    #[test]
    fn the_handshake_gives_up_when_the_server_stopped() {
        // A port with no one on it: bound, then let go.
        let gone = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let addr = gone.local_addr().expect("addr");
        drop(gone);
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        sock.connect(addr).expect("connect");
        sock.set_read_timeout(Some(READ_WAIT)).expect("timeout");
        let client = StaticKeypair::generate();
        let server = StaticKeypair::generate();
        let err = handshake(&sock, &client, &server.public, &|| true).expect_err("no server");
        assert_eq!(err.to_string(), "the server stopped");
    }

    /// The server thread's error is what the bench reports.
    #[test]
    fn the_servers_own_error_is_reported() {
        let server = thread::spawn(|| -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::AddrInUse, "could not bind"))
        });
        while !server.is_finished() {
            thread::yield_now();
        }
        let err = server_stopped(server);
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(err.to_string(), "the server stopped: could not bind");
    }
}
