//! A small tunnel client for the server smoke test (tests/docker/server-smoke). Dev only: it is
//! not shipped and not part of LinkFuse.
//!
//! It does what the Windows client does on the wire (the Noise IK handshake with mac1, sealed
//! `Data`, `Keepalive` and `PathActive`), but with plain blocking sockets and inner IPv4
//! packets built by hand, from 198.18.0.1. Each test prints `PASS`, `FAIL` or `INFO` lines.
//! The exit code is 1 when any test failed, 2 for a bad command line.
//!
//! ```text
//! smoke_client genkey <key file>
//! smoke_client <test> --server <ip:port> --server-key <base64> --key-file <file> --target <ip>
//! ```
//!
//! Tests: handshake, udp, icmp, bad-source, blocked, paths, garbage, restart, mss, measure.

#![forbid(unsafe_code)]

use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use linkfuse_wire::control::{Control, Features};
use linkfuse_wire::frame::{Header, Kind};
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::session::{HANDSHAKE_INIT_LEN, Initiator, Session};

/// The client's inner address, as on the PC.
const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// The echo port on the target (UDP and TCP).
const ECHO_PORT: u16 = 7;
/// Destination port of packets that must never arrive. run.sh looks for them on the target.
const BAD_SOURCE_PORT: u16 = 47004;
const BLOCKED_PORT: u16 = 47005;
/// How long "nothing comes back" is waited for.
const QUIET: Duration = Duration::from_millis(1500);
/// How long an answer is waited for.
const ANSWER: Duration = Duration::from_secs(2);
/// The lf0 MTU (1420) minus 40 bytes of IPv4 and TCP headers.
const MAX_MSS: u16 = 1380;

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, file] if cmd == "genkey" => match genkey(Path::new(file)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("genkey: {e}");
                ExitCode::from(2)
            }
        },
        [test, rest @ ..] => match Options::parse(rest) {
            Ok(opts) => run_test(test, &opts),
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        },
        [] => {
            eprintln!("usage: smoke_client genkey <file> | smoke_client <test> --server ... (see the source)");
            ExitCode::from(2)
        }
    }
}

fn genkey(path: &Path) -> io::Result<()> {
    let pair = StaticKeypair::try_generate().map_err(io::Error::other)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(pair.private_to_base64().as_bytes())?;
    file.write_all(b"\n")?;
    println!("{}", pair.public.to_base64());
    Ok(())
}

struct Options {
    server: SocketAddr,
    server_key: PublicKey,
    keypair: StaticKeypair,
    target: Ipv4Addr,
}

impl Options {
    fn parse(args: &[String]) -> Result<Options, String> {
        let mut server = None;
        let mut server_key = None;
        let mut key_file = None;
        let mut target = None;
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--server" => server = Some(value.parse::<SocketAddr>().map_err(|e| e.to_string())?),
                "--server-key" => {
                    server_key = Some(PublicKey::from_base64(value).map_err(|e| e.to_string())?);
                }
                "--key-file" => key_file = Some(value.clone()),
                "--target" => target = Some(value.parse::<Ipv4Addr>().map_err(|e| e.to_string())?),
                other => return Err(format!("unknown option {other}")),
            }
        }
        let key_file = key_file.ok_or("--key-file is missing")?;
        let text = std::fs::read_to_string(&key_file).map_err(|e| format!("{key_file}: {e}"))?;
        let keypair = StaticKeypair::from_private_base64(text.trim()).map_err(|e| e.to_string())?;
        Ok(Options {
            server: server.ok_or("--server is missing")?,
            server_key: server_key.ok_or("--server-key is missing")?,
            keypair,
            target: target.ok_or("--target is missing")?,
        })
    }
}

/// Counts results and prints them.
#[derive(Default)]
struct Report {
    failed: bool,
}

impl Report {
    fn check(&mut self, ok: bool, name: &str, detail: impl AsRef<str>) {
        let word = if ok { "PASS" } else { "FAIL" };
        self.failed |= !ok;
        println!("{word} {name}: {}", detail.as_ref());
        let _ = io::stdout().flush();
    }

    fn fail(&mut self, name: &str, detail: impl AsRef<str>) {
        self.check(false, name, detail);
    }
}

fn info(text: impl AsRef<str>) {
    println!("INFO {}", text.as_ref());
    let _ = io::stdout().flush();
}

fn run_test(test: &str, opts: &Options) -> ExitCode {
    let mut report = Report::default();
    let result = match test {
        "handshake" => test_handshake(opts, &mut report),
        "udp" => test_udp(opts, &mut report),
        "icmp" => test_icmp(opts, &mut report),
        "bad-source" => test_bad_source(opts, &mut report),
        "blocked" => test_blocked(opts, &mut report),
        "paths" => test_paths(opts, &mut report),
        "garbage" => test_garbage(opts, &mut report),
        "restart" => test_restart(opts, &mut report),
        "mss" => test_mss(opts, &mut report),
        "measure" => test_measure(opts, &mut report),
        other => {
            eprintln!("unknown test {other}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = result {
        report.fail(test, format!("stopped: {e}"));
    }
    if report.failed { ExitCode::FAILURE } else { ExitCode::SUCCESS }
}

// -------------------------------------------------------------------------------------------
// The tunnel.
// -------------------------------------------------------------------------------------------

/// One client socket: one "link" of the PC.
struct Link {
    sock: UdpSocket,
}

impl Link {
    fn new() -> io::Result<Link> {
        let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
        sock.set_read_timeout(Some(Duration::from_millis(20)))?;
        Ok(Link { sock })
    }

    fn port(&self) -> u16 {
        self.sock.local_addr().map(|a| a.port()).unwrap_or(0)
    }
}

/// A received transport datagram.
struct Received {
    link: usize,
    kind: Kind,
    path: u8,
    payload: Vec<u8>,
}

struct Tunnel {
    server: SocketAddr,
    links: Vec<Link>,
    session: Session,
    out: Vec<u8>,
}

/// Does the handshake on `link` and returns the session. Up to three tries, two seconds each.
fn handshake(opts: &Options, link: &Link) -> io::Result<Session> {
    let mut buf = [0u8; 2048];
    for _ in 0..3 {
        let (mut init, msg) = Initiator::new(&opts.keypair, &opts.server_key, Instant::now())
            .map_err(io::Error::other)?;
        link.sock.send_to(&msg, opts.server)?;
        let deadline = Instant::now() + ANSWER;
        while Instant::now() < deadline {
            let Some((n, from)) = recv(&link.sock, &mut buf)? else {
                continue;
            };
            if from != opts.server {
                continue;
            }
            if let Ok(session) = init.try_finish(&buf[..n]) {
                return Ok(session);
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "no handshake response"))
}

/// One receive with the socket's short timeout. `None` when nothing came.
fn recv(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
    match sock.recv_from(buf) {
        Ok(r) => Ok(Some(r)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

impl Tunnel {
    /// Opens `links` sockets and does the handshake on the first.
    fn open(opts: &Options, links: usize) -> io::Result<Tunnel> {
        let links = (0..links.max(1)).map(|_| Link::new()).collect::<io::Result<Vec<_>>>()?;
        let session = handshake(opts, &links[0])?;
        Ok(Tunnel {
            server: opts.server,
            links,
            session,
            out: Vec::new(),
        })
    }

    fn send(&mut self, link: usize, kind: Kind, path: u8, payload: &[u8]) -> io::Result<()> {
        self.session
            .seal(kind, path, payload, &mut self.out)
            .map_err(io::Error::other)?;
        self.links[link].sock.send_to(&self.out, self.server)?;
        Ok(())
    }

    /// Waits until `want` accepts a datagram, or `wait` passes. Datagrams that do not open or
    /// that `want` refuses are skipped.
    fn wait_for(
        &mut self,
        wait: Duration,
        mut want: impl FnMut(&Received) -> bool,
    ) -> io::Result<Option<Received>> {
        let deadline = Instant::now() + wait;
        let mut buf = [0u8; 2048];
        let mut plain = Vec::new();
        while Instant::now() < deadline {
            for i in 0..self.links.len() {
                let Some((n, from)) = recv(&self.links[i].sock, &mut buf)? else {
                    continue;
                };
                if from != self.server {
                    continue;
                }
                let Ok((kind, path)) = self.session.open(&buf[..n], &mut plain) else {
                    continue;
                };
                let got = Received {
                    link: i,
                    kind,
                    path,
                    payload: plain.clone(),
                };
                if want(&got) {
                    return Ok(Some(got));
                }
            }
        }
        Ok(None)
    }

    /// Any `Data` at all within `wait`.
    fn any_data(&mut self, wait: Duration) -> io::Result<Option<Received>> {
        self.wait_for(wait, |r| r.kind == Kind::Data)
    }

    /// Sends a UDP echo on `link`/`path` and waits for its answer. Returns the link it came on.
    fn udp_echo(
        &mut self,
        opts: &Options,
        link: usize,
        path: u8,
        sport: u16,
    ) -> io::Result<Option<Received>> {
        let token = format!("linkfuse-smoke {sport} {}", nonce());
        let packet = udp_packet(CLIENT, opts.target, sport, ECHO_PORT, token.as_bytes());
        self.send(link, Kind::Data, path, &packet)?;
        let target = opts.target;
        self.wait_for(ANSWER, |r| {
            r.kind == Kind::Data
                && parse_udp(&r.payload).is_some_and(|u| {
                    u.src == target
                        && u.dst == CLIENT
                        && u.sport == ECHO_PORT
                        && u.dport == sport
                        && u.data == token.as_bytes()
                })
        })
    }
}

// -------------------------------------------------------------------------------------------
// Tests.
// -------------------------------------------------------------------------------------------

fn test_handshake(opts: &Options, report: &mut Report) -> io::Result<()> {
    let started = Instant::now();
    let mut t = Tunnel::open(opts, 1)?;
    report.check(
        true,
        "1 handshake",
        format!("done in {} us", started.elapsed().as_micros()),
    );
    let stamp = nonce().to_be_bytes();
    let sent = Instant::now();
    t.send(0, Kind::Keepalive, 0, &stamp)?;
    let got = t.wait_for(ANSWER, |r| r.kind == Kind::Keepalive)?;
    match got {
        Some(r) => report.check(
            r.link == 0 && r.path == 0 && r.payload == stamp,
            "1 keep-alive echo",
            format!(
                "same socket {}, path {}, same payload {}, RTT {} us",
                r.link == 0,
                r.path,
                r.payload == stamp,
                sent.elapsed().as_micros()
            ),
        ),
        None => report.fail("1 keep-alive echo", "no answer"),
    }
    Ok(())
}

fn test_udp(opts: &Options, report: &mut Report) -> io::Result<()> {
    let mut t = Tunnel::open(opts, 1)?;
    let sent = Instant::now();
    match t.udp_echo(opts, 0, 0, 40002)? {
        Some(_) => report.check(
            true,
            "2 udp echo",
            format!(
                "reply from {}:{ECHO_PORT} to {CLIENT}:40002 with the same payload, {} us",
                opts.target,
                sent.elapsed().as_micros()
            ),
        ),
        None => report.fail("2 udp echo", "no matching reply"),
    }
    Ok(())
}

fn test_icmp(opts: &Options, report: &mut Report) -> io::Result<()> {
    let mut t = Tunnel::open(opts, 1)?;
    let id = 0x4c46;
    let seq = 1;
    let data = b"linkfuse-smoke icmp";
    t.send(0, Kind::Data, 0, &icmp_echo(CLIENT, opts.target, id, seq, data))?;
    let target = opts.target;
    let got = t.wait_for(ANSWER, |r| {
        r.kind == Kind::Data
            && parse_ipv4(&r.payload).is_some_and(|ip| {
                ip.src == target
                    && ip.dst == CLIENT
                    && ip.proto == IPPROTO_ICMP
                    && ip.body.len() >= 8 + data.len()
                    && ip.body[0] == 0
                    && ip.body[4..6] == id.to_be_bytes()
                    && ip.body[6..8] == seq.to_be_bytes()
                    && &ip.body[8..] == data
            })
    })?;
    match got {
        Some(_) => report.check(true, "3 icmp echo", format!("echo reply from {target}")),
        None => report.fail("3 icmp echo", "no echo reply"),
    }
    Ok(())
}

fn test_bad_source(opts: &Options, report: &mut Report) -> io::Result<()> {
    let mut t = Tunnel::open(opts, 1)?;
    for src in [Ipv4Addr::new(198, 18, 0, 5), Ipv4Addr::new(192, 0, 2, 1)] {
        // Two packets: to the UDP echo (would answer) and to a port nobody listens on.
        for dport in [ECHO_PORT, BAD_SOURCE_PORT] {
            let packet = udp_packet(src, opts.target, 40004, dport, b"linkfuse-smoke bad source");
            t.send(0, Kind::Data, 0, &packet)?;
        }
        let got = t.any_data(QUIET)?;
        report.check(
            got.is_none(),
            "4 bad inner source",
            format!("source {src}: {}", answer_text(got.as_ref())),
        );
    }
    // The server still works.
    let ok = t.udp_echo(opts, 0, 0, 40014)?.is_some();
    report.check(ok, "4 server still answers", "a good UDP echo afterwards");
    Ok(())
}

fn test_blocked(opts: &Options, report: &mut Report) -> io::Result<()> {
    let mut t = Tunnel::open(opts, 1)?;
    let blocked = [
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(10, 66, 0, 1),
        Ipv4Addr::new(198, 18, 0, 2),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(239, 255, 255, 250),
        Ipv4Addr::new(255, 255, 255, 255),
    ];
    for dst in blocked {
        t.send(
            0,
            Kind::Data,
            0,
            &udp_packet(CLIENT, dst, 40005, BLOCKED_PORT, b"linkfuse-smoke blocked"),
        )?;
        t.send(
            0,
            Kind::Data,
            0,
            &icmp_echo(CLIENT, dst, 0x4c47, 1, b"linkfuse-smoke blocked"),
        )?;
        let got = t.any_data(QUIET)?;
        report.check(
            got.is_none(),
            "5 never-tunnelled destination",
            format!("{dst}: {}", answer_text(got.as_ref())),
        );
    }
    let ok = t.udp_echo(opts, 0, 0, 40015)?.is_some();
    report.check(ok, "5 server still answers", "a good UDP echo afterwards");
    Ok(())
}

fn test_paths(opts: &Options, report: &mut Report) -> io::Result<()> {
    let mut t = Tunnel::open(opts, 2)?;
    info(format!(
        "path 0 = client port {}, path 1 = client port {}",
        t.links[0].port(),
        t.links[1].port()
    ));
    path_step(opts, report, &mut t, "6 first path", (0, 0, 0), 40060)?;
    // The second link: a keep-alive is echoed on it.
    let stamp = nonce().to_be_bytes();
    t.send(1, Kind::Keepalive, 1, &stamp)?;
    let got = t.wait_for(ANSWER, |r| r.kind == Kind::Keepalive && r.payload == stamp)?;
    report.check(
        got.as_ref().is_some_and(|r| r.link == 1 && r.path == 1),
        "6 second path keep-alive",
        match &got {
            Some(r) => format!("echoed on path {} (socket {})", r.path, r.link),
            None => "no answer".to_string(),
        },
    );
    // Without PathActive, answers go to the path of the last packet.
    path_step(opts, report, &mut t, "6 last path wins (no PathActive)", (1, 1, 1), 40061)?;
    path_step(opts, report, &mut t, "6 last path wins again", (0, 0, 0), 40062)?;
    // PathActive(1), sent on path 1 as the Windows client does: data sent on path 0 is now
    // answered on path 1.
    t.send(1, Kind::PathActive, 1, &[1])?;
    path_step(opts, report, &mut t, "6 PathActive moves data to path 1", (0, 0, 1), 40063)?;
    path_step(opts, report, &mut t, "6 PathActive holds", (0, 0, 1), 40064)?;
    // And back: PathActive(0), sent on path 1.
    t.send(1, Kind::PathActive, 1, &[0])?;
    path_step(opts, report, &mut t, "6 PathActive moves data back to path 0", (1, 1, 0), 40065)?;
    Ok(())
}

/// Sends a UDP echo on `link` with path id `path`; passes when the answer comes on socket and
/// path `want`.
fn path_step(
    opts: &Options,
    report: &mut Report,
    t: &mut Tunnel,
    name: &str,
    (link, path, want): (usize, u8, usize),
    sport: u16,
) -> io::Result<()> {
    let got = t.udp_echo(opts, link, path, sport)?;
    let detail = match &got {
        Some(r) => format!(
            "sent on path {path}, answer on path {} (socket {}), wanted path {want}",
            r.path, r.link
        ),
        None => "no answer".to_string(),
    };
    let ok = got.is_some_and(|r| r.link == want && usize::from(r.path) == want);
    report.check(ok, name, detail);
    Ok(())
}

fn test_garbage(opts: &Options, report: &mut Report) -> io::Result<()> {
    let mut t = Tunnel::open(opts, 1)?;
    // A fresh socket, so any answer to the bad datagrams is plain to see.
    let probe = Link::new()?;
    let mut bad: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut junk = Vec::new();
    let mut x = nonce();
    for _ in 0..200 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        junk.push((x >> 56) as u8);
    }
    bad.push(("random bytes", junk.clone()));
    let mut header_only = Vec::new();
    Header::new(Kind::Data, 0x1234_5678, 0, 0).write(&mut header_only);
    bad.push(("a bare Data header", header_only));
    let mut fake_data = Vec::new();
    Header::new(Kind::Data, t.session.id(), 0, 999).write(&mut fake_data);
    fake_data.extend_from_slice(&junk[..64]);
    bad.push(("Data with the right session id but a bad tag", fake_data));
    bad.push(("a 2000-byte datagram", vec![0x01; 2000]));
    let (_, mut init) = Initiator::new(&opts.keypair, &opts.server_key, Instant::now())
        .map_err(io::Error::other)?;
    if let Some(last) = init.last_mut() {
        *last ^= 0x01;
    }
    bad.push(("an init with a bad mac1", init));
    let stranger = StaticKeypair::try_generate().map_err(io::Error::other)?;
    let (_, stranger_init) =
        Initiator::new(&stranger, &opts.server_key, Instant::now()).map_err(io::Error::other)?;
    if stranger_init.len() == HANDSHAKE_INIT_LEN {
        bad.push(("an init from an unknown client key (good mac1)", stranger_init));
    }
    let mut buf = [0u8; 2048];
    for (name, datagram) in bad {
        probe.sock.send_to(&datagram, opts.server)?;
        let deadline = Instant::now() + QUIET;
        let mut answered = false;
        while Instant::now() < deadline {
            if recv(&probe.sock, &mut buf)?.is_some() {
                answered = true;
                break;
            }
        }
        report.check(
            !answered,
            "7 no answer",
            format!("{name}: {}", if answered { "answered" } else { "nothing came back" }),
        );
    }
    // The session still works, and so does a new handshake.
    let stamp = nonce().to_be_bytes();
    t.send(0, Kind::Keepalive, 0, &stamp)?;
    let got = t.wait_for(ANSWER, |r| r.kind == Kind::Keepalive && r.payload == stamp)?;
    report.check(got.is_some(), "7 session still works", "keep-alive echoed");
    let fresh = Tunnel::open(opts, 1);
    report.check(
        fresh.is_ok(),
        "7 new handshake still works",
        match &fresh {
            Ok(_) => "done".to_string(),
            Err(e) => e.to_string(),
        },
    );
    Ok(())
}

/// Sends a UDP echo every 200 ms. Prints `INFO READY` once the tunnel works; run.sh then
/// restarts the server. After two missed echoes it does the handshake again, like the PC.
/// Passes when traffic works again; prints the gap.
fn test_restart(opts: &Options, report: &mut Report) -> io::Result<()> {
    const WINDOW: Duration = Duration::from_secs(60);
    let mut t = Tunnel::open(opts, 1)?;
    let started = Instant::now();
    let mut ok_in_row = 0u32;
    let mut missed_in_row = 0u32;
    let mut ready = false;
    // When the first missed echo was sent, and when the last answer before it came.
    let mut outage: Option<Instant> = None;
    let mut last_answer: Option<Instant> = None;
    let mut gap: Option<Duration> = None;
    let mut rehandshakes = 0u32;
    let mut sport = 41000u16;
    while started.elapsed() < WINDOW {
        sport = if sport >= 41999 { 41000 } else { sport + 1 };
        let sent = Instant::now();
        let token = format!("linkfuse-smoke restart {}", nonce());
        let packet = udp_packet(CLIENT, opts.target, sport, ECHO_PORT, token.as_bytes());
        t.send(0, Kind::Data, 0, &packet)?;
        let target = opts.target;
        let got = t.wait_for(Duration::from_millis(300), |r| {
            r.kind == Kind::Data
                && parse_udp(&r.payload)
                    .is_some_and(|u| u.src == target && u.data == token.as_bytes())
        })?;
        if got.is_some() {
            let now = Instant::now();
            missed_in_row = 0;
            ok_in_row += 1;
            if let Some(since) = outage {
                if gap.is_none() {
                    let since_answer = now.saturating_duration_since(last_answer.unwrap_or(since));
                    gap = Some(since_answer);
                    info(format!(
                        "traffic works again: {} ms after the last answer before the restart, {} ms after the first missed echo ({rehandshakes} new handshakes)",
                        since_answer.as_millis(),
                        now.saturating_duration_since(since).as_millis()
                    ));
                }
                if ok_in_row >= 5 {
                    let gap_ms = gap.map(|g| g.as_millis()).unwrap_or(0);
                    report.check(
                        true,
                        "8 restart",
                        format!("gap {gap_ms} ms (last answer before the restart to the first after it), {rehandshakes} new handshake(s), then 5 echoes in a row"),
                    );
                    return Ok(());
                }
            } else {
                last_answer = Some(now);
                if !ready && ok_in_row >= 3 {
                    ready = true;
                    info("READY");
                }
            }
        } else {
            ok_in_row = 0;
            missed_in_row += 1;
            if ready && outage.is_none() {
                outage = Some(sent);
                info("an echo was missed: the server is restarting");
            }
            if missed_in_row >= 2 && outage.is_some() {
                // Handshake again on the same socket; the server lost the session.
                match handshake(opts, &t.links[0]) {
                    Ok(session) => {
                        rehandshakes += 1;
                        t.session = session;
                        info(format!(
                            "handshake again done at +{} ms",
                            outage.map(|o| o.elapsed().as_millis()).unwrap_or(0)
                        ));
                    }
                    Err(e) => info(format!("handshake again failed: {e}")),
                }
            }
        }
        let spent = sent.elapsed();
        if let Some(rest) = Duration::from_millis(200).checked_sub(spent) {
            std::thread::sleep(rest);
        }
    }
    if outage.is_none() {
        report.fail("8 restart", "no echo was ever missed: the restart was not seen");
    } else {
        report.fail("8 restart", "traffic did not come back within 60 s");
    }
    Ok(())
}

fn test_mss(opts: &Options, report: &mut Report) -> io::Result<()> {
    let mut t = Tunnel::open(opts, 1)?;
    let sport = 40009;
    let seq = (nonce() & 0xFFFF_FFFF) as u32;
    t.send(0, Kind::Data, 0, &tcp_syn(CLIENT, opts.target, sport, ECHO_PORT, seq, 1460))?;
    let target = opts.target;
    let got = t.wait_for(ANSWER, |r| {
        r.kind == Kind::Data
            && parse_ipv4(&r.payload).is_some_and(|ip| {
                ip.src == target
                    && ip.dst == CLIENT
                    && ip.proto == IPPROTO_TCP
                    && ip.body.len() >= 20
                    && ip.body[0..2] == ECHO_PORT.to_be_bytes()
                    && ip.body[2..4] == sport.to_be_bytes()
            })
    })?;
    let Some(r) = got else {
        report.fail("9 mss clamp", "no SYN-ACK came back");
        return Ok(());
    };
    let Some(ip) = parse_ipv4(&r.payload) else {
        report.fail("9 mss clamp", "the answer is not IPv4");
        return Ok(());
    };
    let flags = ip.body[13];
    let ack = u32::from_be_bytes([ip.body[8], ip.body[9], ip.body[10], ip.body[11]]);
    let mss = tcp_mss(ip.body);
    info(format!(
        "SYN-ACK flags {flags:#04x}, ack ok {}, MSS seen by the client {mss:?}",
        ack == seq.wrapping_add(1)
    ));
    report.check(
        flags & 0x12 == 0x12 && mss.is_some_and(|m| m <= MAX_MSS),
        "9 mss clamp (to the client)",
        format!("SYN-ACK MSS {mss:?}, must be at most {MAX_MSS} (lf0 MTU 1420)"),
    );
    // Close the half-open connection.
    t.send(0, Kind::Data, 0, &tcp_rst(CLIENT, opts.target, sport, ECHO_PORT, seq.wrapping_add(1)))?;
    Ok(())
}

/// Says Hello with `MEASURE`, then asks the server for its round-trip time to the target.
/// Passes when the result has a time: the server's ping socket works. Then asks for the
/// addresses the tunnel never carries: no result may come (run.sh checks that the target saw
/// no ping to them).
fn test_measure(opts: &Options, report: &mut Report) -> io::Result<()> {
    let mut t = Tunnel::open(opts, 1)?;
    let control = |r: &Received| (r.kind == Kind::Control).then(|| Control::decode(&r.payload));
    let mut hello = Vec::new();
    Control::Hello {
        features: Features::MEASURE,
    }
    .encode(&mut hello);
    t.send(0, Kind::Control, 0, &hello)?;
    let got = t.wait_for(ANSWER, |r| matches!(control(r), Some(Ok(Control::Hello { .. }))))?;
    match got.as_ref().and_then(control) {
        Some(Ok(Control::Hello { features })) => report.check(
            features.contains(Features::MEASURE),
            "10 hello",
            format!("the server offers features {:#04x}", features.0),
        ),
        _ => {
            report.fail("10 hello", "no Hello came back");
            return Ok(());
        }
    }
    let id = (nonce() & 0xFFFF) as u16;
    let mut ask = Vec::new();
    Control::MeasureRequest {
        id,
        addr: opts.target,
    }
    .encode(&mut ask);
    let sent = Instant::now();
    t.send(0, Kind::Control, 0, &ask)?;
    let is_result = |r: &Received| {
        matches!(control(r), Some(Ok(Control::MeasureResult { id: i, .. })) if i == id)
    };
    // The server waits at most 1 s for the ping's replies.
    let got = t.wait_for(Duration::from_secs(3), is_result)?;
    match got.as_ref().and_then(control) {
        Some(Ok(Control::MeasureResult {
            rtt_us: Some(us), ..
        })) => report.check(
            true,
            "10 measure",
            format!(
                "the server's round-trip time to {}: {us} us (result after {} ms)",
                opts.target,
                sent.elapsed().as_millis()
            ),
        ),
        Some(Ok(Control::MeasureResult { rtt_us: None, .. })) => report.fail(
            "10 measure",
            format!(
                "the result says no answer from {} (ping_group_range? see the server's log)",
                opts.target
            ),
        ),
        _ => report.fail("10 measure", "no result came back"),
    }
    // Never-tunnelled addresses: the server neither measures nor answers.
    let blocked = [
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(100, 64, 0, 1),
    ];
    for (i, addr) in (1u16..).zip(blocked) {
        let mut ask = Vec::new();
        Control::MeasureRequest {
            id: id.wrapping_add(i),
            addr,
        }
        .encode(&mut ask);
        t.send(0, Kind::Control, 0, &ask)?;
    }
    let got = t.wait_for(QUIET, |r| r.kind == Kind::Control)?;
    report.check(
        got.is_none(),
        "10 no measuring of never-tunnelled addresses",
        match got.as_ref().and_then(control) {
            None => "nothing came back".to_string(),
            Some(c) => format!("an answer came back: {c:?}"),
        },
    );
    Ok(())
}

fn answer_text(got: Option<&Received>) -> String {
    match got {
        None => "nothing came back".to_string(),
        Some(r) => match parse_ipv4(&r.payload) {
            Some(ip) => format!("an answer came back from {} (protocol {})", ip.src, ip.proto),
            None => "something came back".to_string(),
        },
    }
}

/// Not secret: tells our own packets apart.
fn nonce() -> u64 {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    (t as u64) ^ u64::from(std::process::id()).rotate_left(32)
}

// -------------------------------------------------------------------------------------------
// Inner packets.
// -------------------------------------------------------------------------------------------

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &b in *part {
            match odd.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, b])),
                None => odd = Some(b),
            }
        }
    }
    if let Some(hi) = odd {
        sum += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, body: &[u8]) -> Vec<u8> {
    let total = u16::try_from(20 + body.len()).unwrap_or(u16::MAX);
    let id = (nonce() & 0xFFFF) as u16;
    let mut p = Vec::with_capacity(20 + body.len());
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&0x4000u16.to_be_bytes());
    p.extend_from_slice(&[64, proto, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    let sum = checksum(&[&p]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(body);
    p
}

fn pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: usize) -> Vec<u8> {
    let mut h = Vec::with_capacity(12);
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    h.extend_from_slice(&[0, proto]);
    h.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    h
}

fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
    let len = 8 + data.len();
    let mut u = Vec::with_capacity(len);
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(data);
    let mut sum = checksum(&[&pseudo_header(src, dst, IPPROTO_UDP, len), &u]);
    if sum == 0 {
        sum = 0xFFFF;
    }
    u[6..8].copy_from_slice(&sum.to_be_bytes());
    ipv4_packet(src, dst, IPPROTO_UDP, &u)
}

fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut m = vec![8, 0, 0, 0];
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(data);
    let sum = checksum(&[&m]);
    m[2..4].copy_from_slice(&sum.to_be_bytes());
    ipv4_packet(src, dst, IPPROTO_ICMP, &m)
}

fn tcp_segment(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    options: &[u8],
) -> Vec<u8> {
    let header_len = 20 + options.len();
    let mut s = Vec::with_capacity(header_len);
    s.extend_from_slice(&sport.to_be_bytes());
    s.extend_from_slice(&dport.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&0u32.to_be_bytes());
    s.push(((header_len / 4) as u8) << 4);
    s.push(flags);
    s.extend_from_slice(&64240u16.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0]);
    s.extend_from_slice(options);
    let sum = checksum(&[&pseudo_header(src, dst, IPPROTO_TCP, s.len()), &s]);
    s[16..18].copy_from_slice(&sum.to_be_bytes());
    ipv4_packet(src, dst, IPPROTO_TCP, &s)
}

fn tcp_syn(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u32, mss: u16) -> Vec<u8> {
    let [hi, lo] = mss.to_be_bytes();
    tcp_segment(src, dst, sport, dport, seq, 0x02, &[2, 4, hi, lo])
}

fn tcp_rst(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u32) -> Vec<u8> {
    tcp_segment(src, dst, sport, dport, seq, 0x04, &[])
}

struct Ipv4<'a> {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    body: &'a [u8],
}

fn parse_ipv4(p: &[u8]) -> Option<Ipv4<'_>> {
    let first = *p.first()?;
    let ihl = usize::from(first & 0x0F) * 4;
    if first >> 4 != 4 || ihl < 20 || p.len() < ihl {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
    if total < ihl || total > p.len() {
        return None;
    }
    let src: [u8; 4] = p.get(12..16)?.try_into().ok()?;
    let dst: [u8; 4] = p.get(16..20)?.try_into().ok()?;
    Some(Ipv4 {
        src: src.into(),
        dst: dst.into(),
        proto: *p.get(9)?,
        body: p.get(ihl..total)?,
    })
}

struct Udp<'a> {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    data: &'a [u8],
}

fn parse_udp(p: &[u8]) -> Option<Udp<'_>> {
    let ip = parse_ipv4(p)?;
    if ip.proto != IPPROTO_UDP {
        return None;
    }
    let b = ip.body;
    let len = usize::from(u16::from_be_bytes([*b.get(4)?, *b.get(5)?]));
    Some(Udp {
        src: ip.src,
        dst: ip.dst,
        sport: u16::from_be_bytes([*b.first()?, *b.get(1)?]),
        dport: u16::from_be_bytes([*b.get(2)?, *b.get(3)?]),
        data: b.get(8..len)?,
    })
}

/// The MSS option of a TCP header.
fn tcp_mss(tcp: &[u8]) -> Option<u16> {
    let header_len = usize::from(tcp.get(12)? >> 4) * 4;
    let mut options = tcp.get(20..header_len)?;
    while let Some((&kind, rest)) = options.split_first() {
        match kind {
            0 => return None,
            1 => options = rest,
            _ => {
                let len = usize::from(*rest.first()?);
                if len < 2 {
                    return None;
                }
                if kind == 2 && len == 4 {
                    return Some(u16::from_be_bytes([*rest.get(1)?, *rest.get(2)?]));
                }
                options = options.get(len..)?;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_have_valid_checksums_and_parse_back() {
        let a = Ipv4Addr::new(198, 18, 0, 1);
        let b = Ipv4Addr::new(203, 0, 113, 20);
        let p = udp_packet(a, b, 1000, 7, b"hello");
        assert_eq!(checksum(&[&p[..20]]), 0);
        let u = parse_udp(&p).expect("parses");
        assert_eq!((u.src, u.dst, u.sport, u.dport, u.data), (a, b, 1000, 7, &b"hello"[..]));
        let ip = parse_ipv4(&p).expect("parses");
        assert_eq!(checksum(&[&pseudo_header(a, b, IPPROTO_UDP, ip.body.len()), ip.body]), 0);
        let syn = tcp_syn(a, b, 1, 2, 3, 1460);
        let ip = parse_ipv4(&syn).expect("parses");
        assert_eq!(tcp_mss(ip.body), Some(1460));
        assert_eq!(checksum(&[&pseudo_header(a, b, IPPROTO_TCP, ip.body.len()), ip.body]), 0);
        let ping = icmp_echo(a, b, 1, 2, b"xyz");
        let ip = parse_ipv4(&ping).expect("parses");
        assert_eq!(checksum(&[ip.body]), 0);
    }
}
