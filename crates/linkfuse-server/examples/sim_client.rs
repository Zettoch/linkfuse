//! The tunnel client of the multipath simulation (tests/docker/multipath). Dev only: it is not
//! shipped and not part of LinkFuse.
//!
//! It does what the PC's tunnel client does for bonding, send twice and priority
//! (`crates/linkfuse-tun/src/tunnel/client.rs`), on Linux, with one UDP socket per network and
//! a TUN device: the handshake, `PathActive`, keep-alives, `Hello`, the path plan, the download
//! reports, the path scheduler for uploads and the reorder buffer for downloads. All of that is
//! built from `linkfuse-wire` alone. Some small parts of the PC client that wire does not export
//! are copied here; each one names its source. Left out: links and the counting of their caps,
//! failover between sessions, rekeys (a run lasts at most `MAX_SECONDS`), games, app lists,
//! DNS and measuring.
//!
//! ```text
//! sim_client genkey <key file>
//! sim_client self-test <tunnel options> [--priority on|off]
//! sim_client run <tunnel options> --tun <device> --seconds <n> [--bond] [--twice]
//!            [--capped <path>] [--priority on|off] [--stats]
//! sim_client echo --target <ip:port> --seconds <n> [--rate <packets/s>]
//! sim_client echo-server --port <port>
//! ```
//!
//! Tunnel options: `--server-key <base64> --key-file <file>`, and one `--path <local ip>,<server
//! ip:port>` per network; the first one is the active path (the home line).
//!
//! - `self-test` connects, and checks the handshake, the server's answer to `Hello`, and a
//!   keep-alive answer on every path (with priority on, stamped by the server).
//! - `run` attaches to a TUN device that already exists (init.sh makes it) and moves its
//!   packets through the tunnel for `--seconds`. `--bond`: every packet is bonded (a bonded app
//!   list of all apps). `--twice`: UDP packets to port 7 are sent twice and are a game (the
//!   echo stream). `--capped`: the path with this number (the first one is 0) is a phone with a
//!   daily cap and *Use for bonding* on: it takes only overflow. It prints `INFO READY` once the server answered `Hello`, `INFO` lines with
//!   `--stats`, and per path at the end `INFO LEFTOUT` (how often and how long it
//!   was left out of bonding while traffic flowed) and `INFO TOTAL` (its bytes).
//! - `echo` sends a game-like UDP stream (100 to 200 bytes, `--rate` packets per second,
//!   default 64) to a UDP echo server through the normal network, and prints one `RESULT` line:
//!   what was lost, and the round-trip times.
//! - `echo-server` answers each UDP datagram on `--port` with the same bytes (the target).
//!
//! The exit code is 1 when a check failed or the tunnel stopped, 2 for a bad command line.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket as StdUdpSocket};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use linkfuse_wire::MAX_PATHS;
use linkfuse_wire::control::{Control, Features, PlanEntry, ReportEntry};
use linkfuse_wire::frame::{Flags, HEADER_LEN, Header, Kind, MAX_DATAGRAM};
use linkfuse_wire::keepalive;
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::multipath::scheduler::{PathView, Send as Route};
use linkfuse_wire::multipath::{MAX_HELD, MAX_HOLD, ReorderBuffer, Scheduler, SentLog};
use linkfuse_wire::session::{
    Initiator, MAX_INNER, Opened, Rotating, Session, SessionError, TAG_LEN,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// A run ends before the session's first rekey (`session::REKEY_AFTER_TIME`, 120 s): this
/// client does not rekey.
const MAX_SECONDS: u64 = 110;

/// The UDP port of the echo stream: `--twice` sends its packets twice.
const ECHO_PORT: u16 = 7;

/// How long the handshake waits for an answer, and how often it tries.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(2);
const HANDSHAKE_TRIES: u32 = 3;

/// The most datagrams or packets taken in one pass of the loop (client.rs `RECV_BATCH`).
const RECV_BATCH: usize = 32;

/// Packets that wait for the TUN device, and datagrams that wait for the loop.
const QUEUE: usize = 1024;

// The PC client's timings (crates/linkfuse-tun/src/tunnel/client.rs and paths.rs).

/// How often the active path is chosen again (client.rs `CHOOSE_EVERY`).
const CHOOSE_EVERY: Duration = Duration::from_millis(250);
/// An unconfirmed `PathActive` is sent again every 250 ms for 2 s, then every second.
const PATH_ACTIVE_FAST_FOR: Duration = Duration::from_secs(2);
const PATH_ACTIVE_SLOW: Duration = Duration::from_secs(1);
/// An unanswered `Hello` is sent again this often, at most `HELLO_TRIES` times in all.
const HELLO_EVERY: Duration = Duration::from_secs(1);
const HELLO_TRIES: u8 = 5;
/// The size of a sealed `Hello` (client.rs `HELLO_LEN`).
const HELLO_LEN: usize = HEADER_LEN + 2 + TAG_LEN;
/// Bonded or copied traffic counts as flowing for this long after its last packet.
const FLOW_WINDOW: Duration = Duration::from_secs(1);
/// While it flows: how often the paths, the plan and the download report are done.
const MULTIPATH_TICK: Duration = Duration::from_millis(100);
/// The plan is sent again this often while traffic flows, and on 2 more ticks after a change.
const PLAN_REPEAT: Duration = Duration::from_secs(5);
const PLAN_AGAIN: u8 = 2;
/// The PC's own queue time of an upload path: its round-trip samples over this long.
const UP_RISE_WINDOW: Duration = Duration::from_millis(200);
/// With priority on: this many plain download bytes in `DOWNLOAD_WINDOW` are a download.
const DOWNLOAD_BYTES: u64 = 12_500;
const DOWNLOAD_WINDOW: Duration = Duration::from_millis(100);
/// Download reports come at most this often.
const MIN_REPORT_GAP: Duration = Duration::from_millis(50);
/// A bonded download waits for a lower counter the paths' round-trip spread plus this.
const HOLD_MARGIN: Duration = Duration::from_millis(10);
/// Keep-alive intervals (paths.rs): the active path while nothing comes on it, a standby path
/// without and with a cap, and a path of the bonding set while traffic flows.
const KEEPALIVE_ACTIVE: Duration = Duration::from_millis(250);
const KEEPALIVE_STANDBY: Duration = Duration::from_secs(1);
const KEEPALIVE_STANDBY_CAPPED: Duration = Duration::from_secs(5);
const KEEPALIVE_BONDING: Duration = Duration::from_millis(100);
/// A path is dead once this long passed since the first unanswered datagram sent on it.
const DEAD_AFTER: Duration = Duration::from_secs(1);
/// The base of a path's queue time: its lowest sample over this long (multipath.rs).
const RTT_BASE: Duration = Duration::from_secs(10);
/// The most delay samples kept per path.
const MAX_SAMPLES: usize = 256;
/// The most copies remembered, to count their second copies.
const SEEN_COPIES: usize = 64;
/// A plan whose shares moved less than this (per mille) is the same plan.
const SHARE_STEP: u16 = 20;
/// A server stamp this much below the last one means the server restarted.
const STAMP_BACK_US: u64 = 1_000_000;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = match args.split_first() {
        Some((command, rest)) => (command.as_str(), rest),
        None => {
            eprintln!("usage: sim_client genkey|self-test|run|echo ... (see the source)");
            return ExitCode::from(2);
        }
    };
    let result = match command {
        "genkey" => match rest {
            [file] => genkey(Path::new(file)).map(|()| true),
            _ => return usage("genkey <key file>"),
        },
        "self-test" | "run" => match Options::parse(rest, command == "run") {
            Ok(opts) if command == "run" => run_command(&opts),
            Ok(opts) => self_test(&opts),
            Err(e) => return usage(&e),
        },
        "echo-server" => match rest {
            [flag, port] if flag == "--port" => match port.parse::<u16>() {
                Ok(port) => echo_server(port),
                Err(_) => return usage("bad --port"),
            },
            _ => return usage("echo-server --port <port>"),
        },
        "echo" => match EchoOptions::parse(rest) {
            Ok(opts) => echo(&opts),
            Err(e) => return usage(&e),
        },
        other => return usage(&format!("unknown command {other}")),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            println!("FAIL {command}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage(message: &str) -> ExitCode {
    eprintln!("sim_client: {message}");
    ExitCode::from(2)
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

fn say(line: impl AsRef<str>) {
    println!("{}", line.as_ref());
    let _ = io::stdout().flush();
}

// -------------------------------------------------------------------------------------------
// Options.
// -------------------------------------------------------------------------------------------

/// One network: this side's address on it and the server's address there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathSpec {
    local: Ipv4Addr,
    server: SocketAddr,
}

/// What the tunnel does with the packets, as the PC's settings would say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Behaviour {
    /// `[tunnel] priority`: the `PRIORITY` feature and interactive packets first.
    priority: bool,
    /// Every packet is bonded.
    bond: bool,
    /// UDP packets to `ECHO_PORT` are sent twice, as a game.
    twice: bool,
    /// The path with a daily cap, if any. It is under its cap, and the user listed it in
    /// `[bonding] capped_links`.
    capped: Option<u8>,
}

struct Options {
    paths: Vec<PathSpec>,
    server_key: PublicKey,
    keypair: StaticKeypair,
    behaviour: Behaviour,
    /// `run` only, which needs Linux.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    tun: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    seconds: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    stats: bool,
}

impl Options {
    fn parse(args: &[String], run: bool) -> Result<Options, String> {
        let mut paths = Vec::new();
        let mut server_key = None;
        let mut key_file = None;
        let mut behaviour = Behaviour {
            priority: true,
            bond: false,
            twice: false,
            capped: None,
        };
        let mut tun = None;
        let mut seconds = None;
        let mut stats = false;
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            match flag.as_str() {
                "--bond" if run => behaviour.bond = true,
                "--twice" if run => behaviour.twice = true,
                "--stats" if run => stats = true,
                _ => {
                    let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
                    match flag.as_str() {
                        "--path" => paths.push(parse_path(value)?),
                        "--server-key" => {
                            server_key =
                                Some(PublicKey::from_base64(value).map_err(|e| e.to_string())?);
                        }
                        "--key-file" => key_file = Some(value.clone()),
                        "--priority" => {
                            behaviour.priority = match value.as_str() {
                                "on" => true,
                                "off" => false,
                                _ => return Err("--priority must be on or off".into()),
                            }
                        }
                        "--capped" if run => {
                            behaviour.capped =
                                Some(value.parse().map_err(|_| format!("bad path {value}"))?);
                        }
                        "--tun" if run => tun = Some(value.clone()),
                        "--seconds" if run => {
                            let n = value.parse::<u64>().map_err(|e| e.to_string())?;
                            if !(1..=MAX_SECONDS).contains(&n) {
                                return Err(format!("--seconds must be 1 to {MAX_SECONDS}"));
                            }
                            seconds = Some(n);
                        }
                        other => return Err(format!("unknown option {other}")),
                    }
                }
            }
        }
        if paths.is_empty() || paths.len() > MAX_PATHS {
            return Err(format!("give 1 to {MAX_PATHS} --path options"));
        }
        if behaviour.capped.is_some_and(|p| usize::from(p) >= paths.len()) {
            return Err("--capped is the number of a --path, from 0".into());
        }
        let key_file = key_file.ok_or("--key-file is missing")?;
        let text = std::fs::read_to_string(&key_file).map_err(|e| format!("{key_file}: {e}"))?;
        let keypair = StaticKeypair::from_private_base64(text.trim()).map_err(|e| e.to_string())?;
        let (tun, seconds) = if run {
            (
                tun.ok_or("--tun is missing")?,
                seconds.ok_or("--seconds is missing")?,
            )
        } else {
            (String::new(), 0)
        };
        Ok(Options {
            paths,
            server_key: server_key.ok_or("--server-key is missing")?,
            keypair,
            behaviour,
            tun,
            seconds,
            stats,
        })
    }
}

/// `<local ip>,<server ip:port>`.
fn parse_path(value: &str) -> Result<PathSpec, String> {
    let (local, server) = value
        .split_once(',')
        .ok_or("--path is <local ip>,<server ip:port>")?;
    Ok(PathSpec {
        local: local
            .parse()
            .map_err(|_| format!("bad local address {local}"))?,
        server: server
            .parse()
            .map_err(|_| format!("bad server address {server}"))?,
    })
}

// -------------------------------------------------------------------------------------------
// The packets' treatment (the PC's `Treatment`, from its tunnel rules).
// -------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Treatment {
    bonded: bool,
    twice: bool,
    game: bool,
}

/// The destination port of an IPv4 UDP packet (its first fragment).
fn udp_dst_port(packet: &[u8]) -> Option<u16> {
    let first = *packet.first()?;
    if first >> 4 != 4 || *packet.get(9)? != 17 {
        return None;
    }
    let fragment = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x1FFF;
    if fragment != 0 {
        return None;
    }
    let ihl = usize::from(first & 0x0F) * 4;
    Some(u16::from_be_bytes([
        *packet.get(ihl + 2)?,
        *packet.get(ihl + 3)?,
    ]))
}

fn treatment(packet: &[u8], b: Behaviour) -> Treatment {
    let echo = b.twice && udp_dst_port(packet) == Some(ECHO_PORT);
    Treatment {
        bonded: b.bond,
        twice: echo,
        game: echo,
    }
}

// -------------------------------------------------------------------------------------------
// Copied from the PC client: crates/linkfuse-tun/src/tunnel/paths.rs (`Health`) and
// multipath.rs (`RttSamples`, `OneWaySamples`, `DownCounts`, `DownReorder`, `plan_differs`).
// -------------------------------------------------------------------------------------------

/// What a path is used for now (paths.rs `Role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Active,
    Standby { capped: bool },
    Bonding,
}

impl Role {
    fn interval(self) -> Duration {
        match self {
            Role::Active => KEEPALIVE_ACTIVE,
            Role::Standby { capped: true } => KEEPALIVE_STANDBY_CAPPED,
            Role::Standby { capped: false } => KEEPALIVE_STANDBY,
            Role::Bonding => KEEPALIVE_BONDING,
        }
    }
}

/// The health of one path (paths.rs `Health`).
#[derive(Debug, Clone, Default)]
struct Health {
    last_traffic: Option<Instant>,
    unanswered_since: Option<Instant>,
    last_keepalive: Option<Instant>,
    srtt: Option<Duration>,
}

impl Health {
    fn on_send(&mut self, now: Instant) {
        if self.unanswered_since.is_none() {
            self.unanswered_since = Some(now);
        }
    }

    fn on_valid(&mut self) {
        self.unanswered_since = None;
    }

    fn on_traffic(&mut self, now: Instant) {
        self.on_valid();
        self.last_traffic = Some(now);
    }

    fn on_rtt(&mut self, rtt: Duration) {
        self.srtt = Some(match self.srtt {
            Some(old) => (old * 7 + rtt) / 8,
            None => rtt,
        });
    }

    fn dead_at(&self) -> Option<Instant> {
        self.unanswered_since.map(|t| t + DEAD_AFTER)
    }

    fn is_dead(&self, now: Instant) -> bool {
        self.dead_at().is_some_and(|t| now >= t)
    }

    fn next_keepalive(&self, role: Role) -> Option<Instant> {
        let by_interval = self.last_keepalive.map(|t| t + role.interval());
        match role {
            Role::Active => by_interval.max(self.last_traffic.map(|t| t + KEEPALIVE_ACTIVE)),
            Role::Standby { .. } | Role::Bonding => by_interval,
        }
    }

    fn keepalive_due(&self, role: Role, now: Instant) -> bool {
        self.next_keepalive(role).is_none_or(|t| now >= t)
    }
}

/// A path's delay samples (multipath.rs `RttSamples`).
#[derive(Debug, Default)]
struct RttSamples {
    samples: VecDeque<(Instant, i64)>,
}

impl RttSamples {
    fn add(&mut self, rtt: Duration, now: Instant) {
        self.add_us(i64::try_from(rtt.as_micros()).unwrap_or(i64::MAX), now);
    }

    fn add_us(&mut self, us: i64, now: Instant) {
        while self
            .samples
            .front()
            .is_some_and(|&(at, _)| now.saturating_duration_since(at) > RTT_BASE)
        {
            self.samples.pop_front();
        }
        if self.samples.len() >= MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back((now, us));
    }

    /// The lowest sample of the last 10 s.
    fn lowest_us(&self, now: Instant) -> Option<i64> {
        self.samples
            .iter()
            .filter(|&&(at, _)| now.saturating_duration_since(at) <= RTT_BASE)
            .map(|&(_, us)| us)
            .min()
    }

    fn lowest(&self, now: Instant) -> Option<Duration> {
        self.lowest_us(now)
            .map(|us| Duration::from_micros(u64::try_from(us).unwrap_or(0)))
    }

    /// The lowest sample that came after `since`, minus the lowest of the last 10 s.
    fn rise_us(&self, since: Instant, now: Instant) -> u32 {
        let recent = self
            .samples
            .iter()
            .filter(|&&(at, _)| at > since)
            .map(|&(_, us)| us)
            .min();
        match (recent, self.lowest_us(now)) {
            (Some(recent), Some(base)) => {
                u32::try_from(recent.saturating_sub(base).max(0)).unwrap_or(u32::MAX)
            }
            _ => 0,
        }
    }
}

/// The download direction's one-way samples, from the server's stamps (multipath.rs
/// `OneWaySamples`).
#[derive(Debug, Default)]
struct OneWaySamples {
    samples: RttSamples,
    last_stamp: Option<u64>,
}

impl OneWaySamples {
    fn add(&mut self, server_us: u64, ours: u64, now: Instant) {
        match self.last_stamp {
            Some(last) if server_us.saturating_add(STAMP_BACK_US) < last => {
                *self = OneWaySamples::default();
                self.last_stamp = Some(server_us);
            }
            Some(last) => self.last_stamp = Some(last.max(server_us)),
            None => self.last_stamp = Some(server_us),
        }
        let ours = i64::try_from(ours).unwrap_or(i64::MAX);
        let theirs = i64::try_from(server_us).unwrap_or(i64::MAX);
        self.samples.add_us(ours.saturating_sub(theirs), now);
    }

    fn rise_us(&self, since: Instant, now: Instant) -> u32 {
        self.samples.rise_us(since, now)
    }
}

#[derive(Debug)]
struct PathCount {
    path: u8,
    bytes: u64,
    packets: u32,
    highest: u64,
}

#[derive(Debug)]
struct SeenCopy {
    counter: u64,
    id: [u8; HEADER_LEN + TAG_LEN],
    len: usize,
    counted: [Option<u8>; 2],
}

fn copy_id(datagram: &[u8]) -> Option<[u8; HEADER_LEN + TAG_LEN]> {
    let head = datagram.get(..HEADER_LEN)?;
    let tag = datagram.get(datagram.len().checked_sub(TAG_LEN)?..)?;
    let mut id = [0u8; HEADER_LEN + TAG_LEN];
    id[..HEADER_LEN].copy_from_slice(head);
    id[HEADER_LEN..].copy_from_slice(tag);
    Some(id)
}

/// What each path received in the current session, for the download reports (multipath.rs
/// `DownCounts`).
#[derive(Debug, Default)]
struct DownCounts {
    session: Option<u32>,
    counts: Vec<PathCount>,
    copies: VecDeque<SeenCopy>,
}

impl DownCounts {
    fn enter(&mut self, session: u32) {
        if self.session != Some(session) {
            self.session = Some(session);
            self.counts.clear();
            self.copies.clear();
        }
    }

    fn count(&mut self, session: u32, path: u8, len: usize, counter: u64) {
        self.enter(session);
        let i = match self.counts.iter().position(|c| c.path == path) {
            Some(i) => i,
            None => {
                if self.counts.len() >= MAX_PATHS {
                    let oldest = self
                        .counts
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, c)| c.highest)
                        .map(|(i, _)| i);
                    if let Some(oldest) = oldest {
                        self.counts.remove(oldest);
                    }
                }
                self.counts.push(PathCount {
                    path,
                    bytes: 0,
                    packets: 0,
                    highest: 0,
                });
                self.counts.len() - 1
            }
        };
        let c = &mut self.counts[i];
        c.bytes = c.bytes.saturating_add(len as u64);
        c.packets = c.packets.wrapping_add(1);
        c.highest = c.highest.max(counter);
    }

    fn remember_copy(&mut self, counter: u64, datagram: &[u8], path: u8) {
        let Some(id) = copy_id(datagram) else {
            return;
        };
        if self.copies.len() >= SEEN_COPIES {
            self.copies.pop_front();
        }
        self.copies.push_back(SeenCopy {
            counter,
            id,
            len: datagram.len(),
            counted: [Some(path), None],
        });
    }

    fn count_second_copy(&mut self, session: u32, counter: u64, datagram: &[u8], path: u8) {
        if self.session != Some(session) {
            return;
        }
        let Some(id) = copy_id(datagram) else {
            return;
        };
        let Some(seen) = self.copies.iter_mut().find(|c| c.counter == counter) else {
            return;
        };
        if seen.id != id || seen.len != datagram.len() || seen.counted.contains(&Some(path)) {
            return;
        }
        let Some(free) = seen.counted.iter_mut().find(|p| p.is_none()) else {
            return;
        };
        *free = Some(path);
        self.count(session, path, datagram.len(), counter);
    }

    fn take_report(&mut self, rise: impl Fn(u8) -> u32) -> Vec<ReportEntry> {
        self.counts
            .iter_mut()
            .map(|c| ReportEntry {
                path: c.path,
                bytes: std::mem::take(&mut c.bytes),
                packets: c.packets,
                highest: c.highest,
                owd_rise_us: rise(c.path),
            })
            .collect()
    }
}

/// The reorder buffer for bonded downloads, one session at a time (multipath.rs
/// `DownReorder`). This client has one session, so it never starts over.
#[derive(Debug)]
struct DownReorder {
    buf: ReorderBuffer,
    session: Option<u32>,
    fresh: bool,
    hold: Duration,
    kept: Option<(Duration, Instant)>,
    /// A test's own hold, in place of the one from the round-trip times (`fix_hold`).
    #[cfg(test)]
    fixed: Option<Duration>,
}

impl Default for DownReorder {
    fn default() -> DownReorder {
        DownReorder {
            buf: ReorderBuffer::new(MAX_HOLD, MAX_HELD),
            session: None,
            fresh: false,
            hold: MAX_HOLD,
            kept: None,
            #[cfg(test)]
            fixed: None,
        }
    }
}

impl DownReorder {
    /// Everything held goes out, and the buffer starts over.
    fn stop(&mut self, out: &mut Vec<Vec<u8>>) {
        self.buf.flush(out);
        self.buf.reset();
        self.session = None;
        self.fresh = false;
    }

    fn enter(&mut self, session: u32, out: &mut Vec<Vec<u8>>) {
        if self.session != Some(session) {
            self.buf.flush(out);
            self.buf.reset();
            self.session = Some(session);
            self.fresh = true;
        }
    }

    fn settle(&mut self, out: &mut Vec<Vec<u8>>) {
        if self.fresh {
            self.fresh = false;
            self.buf.flush(out);
        }
    }

    fn push(
        &mut self,
        opened: &Opened,
        path: u8,
        packet: Vec<u8>,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) {
        self.expire(now);
        self.enter(opened.session, out);
        self.buf
            .push(opened.counter, path, opened.flags, packet, now, out);
        self.settle(out);
    }

    fn note(&mut self, session: u32, counter: u64, now: Instant, out: &mut Vec<Vec<u8>>) {
        self.expire(now);
        self.enter(session, out);
        self.buf.note(counter, now, out);
        self.settle(out);
    }

    fn poll(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        self.expire(now);
        self.buf.poll(now, out);
    }

    fn next_deadline(&self) -> Option<Instant> {
        let due = self.buf.next_deadline()?;
        Some(self.kept.map_or(due, |(_, until)| due.min(until)))
    }

    /// `left`: a living path just left the bonding set; the hold of before stays a little.
    fn set_hold(&mut self, hold: Duration, left: bool, now: Instant) {
        self.expire(now);
        if left {
            let before = self.current_hold();
            self.kept = now.checked_add(before).map(|until| (before, until));
        }
        self.hold = hold;
        self.buf.set_hold(self.current_hold());
    }

    /// Holds packets this long from now on, whatever the round-trip times say. A test that
    /// checks the order then doesn't depend on how busy the machine is. Call it before any
    /// bonded data.
    #[cfg(test)]
    fn fix_hold(&mut self, hold: Duration) {
        self.buf = ReorderBuffer::new(hold, MAX_HELD);
        self.fixed = Some(hold);
    }

    fn current_hold(&self) -> Duration {
        #[cfg(test)]
        if let Some(hold) = self.fixed {
            return hold;
        }
        let kept = self.kept.map_or(Duration::ZERO, |(hold, _)| hold);
        self.hold.max(kept).min(MAX_HOLD)
    }

    fn expire(&mut self, now: Instant) {
        if self.kept.is_some_and(|(_, until)| now >= until) {
            self.kept = None;
            self.buf.set_hold(self.current_hold());
        }
    }
}

fn plan_differs(old: &[PlanEntry], new: &[PlanEntry]) -> bool {
    old.len() != new.len()
        || old.iter().zip(new).any(|(a, b)| {
            a.path != b.path
                || a.overflow != b.overflow
                || a.copies != b.copies
                || a.share.abs_diff(b.share) >= SHARE_STEP
        })
}

// -------------------------------------------------------------------------------------------
// The client (client.rs `Client`, for one session and links without caps).
// -------------------------------------------------------------------------------------------

/// One path: a network and its socket.
struct SimPath {
    id: u8,
    sock: Arc<UdpSocket>,
    health: Health,
    rtts: RttSamples,
    owds: OneWaySamples,
    /// Whole datagrams, both ways.
    sent_bytes: u64,
    received_bytes: u64,
}

struct HelloTry {
    sent: u8,
    next: Instant,
}

struct Client {
    behaviour: Behaviour,
    paths: Vec<SimPath>,
    sessions: Rotating,
    /// The time origin of keep-alive payloads.
    epoch: Instant,
    /// The index of the active path.
    active: usize,
    path_confirmed: bool,
    path_active_since: Instant,
    next_path_active: Instant,
    next_choose: Instant,
    out: Vec<u8>,
    plain: Vec<u8>,
    control: Vec<u8>,
    features: Option<Features>,
    hello: Option<HelloTry>,
    hello_unanswered: bool,
    scheduler: Scheduler,
    queued: usize,
    sent_log: SentLog,
    down: DownCounts,
    reorder: DownReorder,
    delivered: Vec<Vec<u8>>,
    flowing_until: Option<Instant>,
    downloading_until: Option<Instant>,
    download_window: (Instant, u64),
    next_tick: Instant,
    last_report: Instant,
    plan: Option<Vec<PlanEntry>>,
    plan_sent: Instant,
    plan_again: u8,
    bonding_ids: Vec<u8>,
    copies: Vec<u8>,
    /// For the statistics: how often each path was left out of bonding.
    left_out: Vec<LeftOut>,
    to_tun: mpsc::Sender<Vec<u8>>,
    /// Packets the TUN queue had no room for.
    dropped: u64,
}

/// How often and how long a living path with a round-trip time was out of the bonding set while
/// bonded or copied traffic flowed. Not part of the PC client: only for the statistics.
#[derive(Debug, Clone, Default)]
struct LeftOut {
    times: u32,
    total: Duration,
    /// Since when it is out, as last counted.
    since: Option<Instant>,
}

impl LeftOut {
    fn note(&mut self, out: bool, now: Instant) {
        if let Some(since) = self.since {
            self.total += now.saturating_duration_since(since);
        } else if out {
            self.times += 1;
        }
        self.since = out.then_some(now);
    }
}

impl Client {
    /// A client for the session done on path 0. It names the active path and says `Hello`.
    fn new(
        sockets: Vec<Arc<UdpSocket>>,
        session: Session,
        behaviour: Behaviour,
        to_tun: mpsc::Sender<Vec<u8>>,
        epoch: Instant,
        now: Instant,
    ) -> Client {
        let paths = sockets
            .into_iter()
            .enumerate()
            .map(|(i, sock)| SimPath {
                id: i as u8,
                sock,
                health: Health::default(),
                rtts: RttSamples::default(),
                owds: OneWaySamples::default(),
                sent_bytes: 0,
                received_bytes: 0,
            })
            .collect();
        let mut c = Client {
            behaviour,
            paths,
            sessions: Rotating::new(session),
            epoch,
            active: 0,
            path_confirmed: true,
            path_active_since: now,
            next_path_active: now,
            next_choose: now,
            out: Vec::with_capacity(MAX_DATAGRAM),
            plain: Vec::with_capacity(MAX_DATAGRAM),
            control: Vec::new(),
            features: None,
            hello: Some(HelloTry { sent: 0, next: now }),
            hello_unanswered: false,
            scheduler: Scheduler::new(behaviour.priority),
            queued: 0,
            sent_log: SentLog::new(),
            down: DownCounts::default(),
            reorder: DownReorder::default(),
            delivered: Vec::new(),
            flowing_until: None,
            downloading_until: None,
            download_window: (now, 0),
            next_tick: now,
            last_report: now,
            plan: None,
            plan_sent: now,
            plan_again: 0,
            bonding_ids: Vec::new(),
            copies: Vec::new(),
            left_out: Vec::new(),
            to_tun,
            dropped: 0,
        };
        c.left_out = vec![LeftOut::default(); c.paths.len()];
        // The handshake's path answered.
        c.paths[0].health.on_valid();
        c.need_path_active(now);
        c.send_path_active(0, now);
        c.send_hello(now);
        c
    }

    /// The features are known: the server answered `Hello`, or every try went unanswered.
    fn settled(&self) -> bool {
        self.features.is_some() || self.hello_unanswered
    }

    fn index_of_id(&self, id: u8) -> Option<usize> {
        self.paths.iter().position(|p| p.id == id)
    }

    /// Whether path `id` has a daily cap (client.rs: `link.data_cap()`).
    fn capped(&self, id: u8) -> bool {
        self.behaviour.capped == Some(id)
    }

    fn usable(&self, i: usize, now: Instant) -> bool {
        !self.paths[i].health.is_dead(now)
    }

    // ---------------------------------------------------------------------------------------
    // Timers (client.rs `on_timers`, `on_multipath_timers`, `next_wake`).
    // ---------------------------------------------------------------------------------------

    fn on_timers(&mut self, now: Instant) {
        let died = (0..self.paths.len()).any(|i| {
            self.paths[i]
                .health
                .dead_at()
                .is_some_and(|t| now >= t && now < t + CHOOSE_EVERY)
        });
        if died && self.features.is_some() {
            // What waited for a dead path's downloads goes out at once.
            self.reorder.buf.flush(&mut self.delivered);
            self.deliver();
        }
        if died || now >= self.next_choose {
            self.next_choose = now + CHOOSE_EVERY;
            self.choose_active(now);
            self.update_paths(now);
        }
        if !self.path_confirmed && now >= self.next_path_active {
            self.send_path_active(self.active, now);
        }
        if self.hello.as_ref().is_some_and(|h| now >= h.next) {
            self.send_hello(now);
        }
        self.on_multipath_timers(now);
        for i in 0..self.paths.len() {
            let role = self.role(i, now);
            if self.paths[i].health.keepalive_due(role, now) {
                self.send_keepalive(i, now);
            }
        }
    }

    fn on_multipath_timers(&mut self, now: Instant) {
        if self.features.is_none() {
            return;
        }
        if self.flowing(now) {
            if now >= self.next_tick {
                self.multipath_tick(now);
            }
        } else {
            self.flowing_until = None;
        }
        if !self.downloading(now) {
            self.downloading_until = None;
        }
        self.reorder.poll(now, &mut self.delivered);
        self.deliver();
        if self.queued > 0 {
            self.drain_scheduler(now);
        }
    }

    fn next_wake(&self, now: Instant) -> Instant {
        let mut wake = self.next_choose;
        let mut at = |t: Instant| wake = wake.min(t);
        for (i, p) in self.paths.iter().enumerate() {
            if let Some(t) = p.health.next_keepalive(self.role(i, now)) {
                at(t);
            }
            if let Some(t) = p.health.dead_at() {
                at(t);
            }
        }
        if !self.path_confirmed {
            at(self.next_path_active);
        }
        if let Some(h) = &self.hello {
            at(h.next);
        }
        if self.features.is_some() {
            if let Some(until) = self.flowing_until {
                at(until);
                if until > now {
                    at(self.next_tick);
                }
            }
            if let Some(until) = self.downloading_until {
                at(until);
            }
            if let Some(t) = self.reorder.next_deadline() {
                at(t);
            }
            if self.queued > 0
                && let Some(t) = self.scheduler.next_ready()
            {
                at(t);
            }
        }
        wake.max(now + Duration::from_millis(1))
    }

    fn role(&self, i: usize, now: Instant) -> Role {
        let p = &self.paths[i];
        let active = i == self.active;
        // The paths for bonded packets and copies while such traffic flows, the active path
        // too until it has a round-trip time; and the active path during a download (a one-way
        // sample for each download report).
        let timed = self.bonding_ids.contains(&p.id)
            || self.copies.contains(&p.id)
            || (active && p.health.srtt.is_none());
        if (self.flowing(now) && timed) || (active && self.downloading(now)) {
            Role::Bonding
        } else if active {
            Role::Active
        } else {
            Role::Standby {
                capped: self.capped(p.id),
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Sending.
    // ---------------------------------------------------------------------------------------

    /// Sends `self.out` on path `i`. True when it left the socket.
    fn send_out(&mut self, i: usize, now: Instant) -> bool {
        let p = &mut self.paths[i];
        match p.sock.try_send(&self.out) {
            Ok(_) => {
                p.health.on_send(now);
                p.sent_bytes = p.sent_bytes.saturating_add(self.out.len() as u64);
                if self.features.is_some()
                    && let Ok((h, _)) = Header::parse_flagged(&self.out)
                {
                    self.sent_log.on_sent(h.session, p.id, h.counter);
                }
                true
            }
            // A full socket buffer or an ICMP error from earlier: lost, like on the way.
            Err(_) => false,
        }
    }

    fn seal_flagged(&mut self, kind: Kind, path: u8, flags: Flags, payload: &[u8]) -> bool {
        let sealed = if flags == Flags::NONE {
            self.sessions.seal(kind, path, payload, &mut self.out)
        } else {
            self.sessions
                .sealer()
                .seal_flagged(kind, path, flags, payload, &mut self.out)
        };
        sealed.is_ok()
    }

    fn seal(&mut self, kind: Kind, path: u8, payload: &[u8]) -> bool {
        self.seal_flagged(kind, path, Flags::NONE, payload)
    }

    fn send_control(&mut self, i: usize, control: &Control, now: Instant) -> bool {
        let mut payload = std::mem::take(&mut self.control);
        payload.clear();
        control.encode(&mut payload);
        let id = self.paths[i].id;
        let sent = self.seal(Kind::Control, id, &payload) && self.send_out(i, now);
        self.control = payload;
        sent
    }

    fn send_keepalive(&mut self, i: usize, now: Instant) {
        let stamp = now.saturating_duration_since(self.epoch).as_nanos();
        let stamp = u64::try_from(stamp).unwrap_or(u64::MAX).to_be_bytes();
        let id = self.paths[i].id;
        self.paths[i].health.last_keepalive = Some(now);
        if self.seal(Kind::Keepalive, id, &stamp) {
            self.send_out(i, now);
        }
    }

    // ---------------------------------------------------------------------------------------
    // The active path.
    // ---------------------------------------------------------------------------------------

    /// Path 0 (the home line) while it answers, else the first path that answers.
    fn choose_active(&mut self, now: Instant) {
        let chosen = (0..self.paths.len())
            .find(|&i| self.usable(i, now))
            .unwrap_or(self.active);
        if chosen != self.active {
            self.active = chosen;
            say(format!("INFO the tunnel now uses path {chosen}"));
            self.need_path_active(now);
            self.send_path_active(chosen, now);
        }
    }

    fn send_path_active(&mut self, i: usize, now: Instant) {
        let id = self.paths[i].id;
        if self.seal(Kind::PathActive, id, &[id]) {
            self.send_out(i, now);
        }
        let every = if now.saturating_duration_since(self.path_active_since) < PATH_ACTIVE_FAST_FOR
        {
            KEEPALIVE_ACTIVE
        } else {
            PATH_ACTIVE_SLOW
        };
        self.next_path_active = now + every;
    }

    fn need_path_active(&mut self, now: Instant) {
        self.path_confirmed = false;
        self.path_active_since = now;
        self.next_path_active = now;
    }

    // ---------------------------------------------------------------------------------------
    // Hello.
    // ---------------------------------------------------------------------------------------

    /// Sends the `Hello` of this session, or gives up after `HELLO_TRIES` sends: the features go
    /// then, also those found before (client.rs `send_hello`).
    fn send_hello(&mut self, now: Instant) {
        let Some(h) = self.hello.as_mut() else {
            return;
        };
        if h.sent >= HELLO_TRIES {
            self.hello = None;
            if self.features.take().is_some() {
                self.reset_multipath();
            }
            if !self.hello_unanswered {
                self.hello_unanswered = true;
                say("INFO the server does not answer Hello: no 0.8 features");
            }
            return;
        }
        h.sent += 1;
        h.next = now + HELLO_EVERY;
        let features = self.offered();
        self.send_control(self.active, &Control::Hello { features }, now);
    }

    fn offered(&self) -> Features {
        if self.behaviour.priority {
            Features::ALL_08
        } else {
            Features::ALL_08.without(Features::PRIORITY)
        }
    }

    /// Forgets the multipath state (client.rs `reset_multipath`). Held downloads go out; queued
    /// uploads are dropped.
    fn reset_multipath(&mut self) {
        self.reorder.stop(&mut self.delivered);
        self.deliver();
        self.scheduler = Scheduler::new(self.behaviour.priority);
        self.queued = 0;
        self.sent_log = SentLog::new();
        self.down = DownCounts::default();
        self.flowing_until = None;
        self.downloading_until = None;
        self.download_window.1 = 0;
        self.plan = None;
        self.plan_again = 0;
        self.bonding_ids.clear();
        self.copies.clear();
        for p in &mut self.paths {
            p.owds = OneWaySamples::default();
        }
    }

    fn on_hello(&mut self, features: Features, now: Instant) {
        self.hello = None;
        if self.features.is_some() {
            return;
        }
        let features = features.intersection(self.offered());
        self.features = Some(features);
        self.update_paths(now);
    }

    // ---------------------------------------------------------------------------------------
    // Received datagrams (client.rs `on_datagram`, `on_transport`, `on_control`).
    // ---------------------------------------------------------------------------------------

    fn on_datagram(&mut self, i: usize, data: &[u8], now: Instant) {
        let p = &mut self.paths[i];
        p.received_bytes = p.received_bytes.saturating_add(data.len() as u64);
        let flags_ok = self.features.is_some();
        let parsed = if flags_ok {
            Header::parse_flagged(data)
        } else {
            Header::parse(data)
        };
        match parsed {
            Ok((h, _)) if matches!(h.kind, Kind::HandshakeResp | Kind::HandshakeInit) => {}
            Ok((h, _)) if h.kind == Kind::Control && !flags_ok && data.len() != HELLO_LEN => {}
            Ok(_) => self.on_transport(i, data, now),
            Err(_) => {}
        }
    }

    fn on_transport(&mut self, i: usize, datagram: &[u8], now: Instant) {
        let flags_ok = self.features.is_some();
        let opened = match self
            .sessions
            .open_flagged(datagram, &mut self.plain, flags_ok)
        {
            Ok(opened) => opened,
            Err(SessionError::Replayed) if flags_ok => {
                if let Ok((h, _)) = Header::parse_flagged(datagram)
                    && h.flags.contains(Flags::COPY)
                {
                    let id = self.paths[i].id;
                    self.down
                        .count_second_copy(h.session, h.counter, datagram, id);
                }
                return;
            }
            Err(_) => return,
        };
        let sending = self.sessions.sending().id();
        let id = self.paths[i].id;
        self.paths[i].health.on_valid();
        if opened.flags != Flags::NONE && opened.session == sending {
            // The server sends flags only in a session it has a Hello in: it has this one.
            self.hello = None;
        }
        let spread = opened.flags.contains(Flags::BONDED)
            || opened.flags.contains(Flags::COPY)
            || opened.flags.contains(Flags::TWICE);
        if flags_ok && opened.session == sending {
            self.down
                .count(opened.session, id, datagram.len(), opened.counter);
            if opened.flags.contains(Flags::COPY) {
                self.down.remember_copy(opened.counter, datagram, id);
            }
        }
        match opened.kind {
            Kind::Data => {
                self.paths[i].health.on_traffic(now);
                if spread {
                    self.note_flowing(now);
                } else if i == self.active {
                    self.path_confirmed = true;
                    self.note_download(datagram.len(), now);
                } else if self.path_confirmed {
                    self.need_path_active(now);
                }
                if flags_ok {
                    let packet = self.plain.clone();
                    self.reorder
                        .push(&opened, id, packet, now, &mut self.delivered);
                } else {
                    self.delivered.push(self.plain.clone());
                }
            }
            Kind::Keepalive => {
                self.note_counter(opened.session, opened.counter, now);
                if let Some((stamp, server_us)) = keepalive::read(&self.plain) {
                    let sent = self.epoch + Duration::from_nanos(stamp);
                    if sent <= now {
                        self.paths[i].health.on_rtt(now - sent);
                        self.paths[i].rtts.add(now - sent, now);
                    }
                    if let Some(server_us) = server_us {
                        self.on_one_way(i, server_us, now);
                    }
                }
            }
            Kind::Control => {
                self.note_counter(opened.session, opened.counter, now);
                self.on_control(opened.session, now);
            }
            Kind::PathActive | Kind::HandshakeInit | Kind::HandshakeResp => {
                self.note_counter(opened.session, opened.counter, now);
            }
        }
    }

    fn note_counter(&mut self, session: u32, counter: u64, now: Instant) {
        if self.features.is_some() {
            self.reorder
                .note(session, counter, now, &mut self.delivered);
        }
    }

    /// Hands what the reorder buffer let out to the TUN device.
    fn deliver(&mut self) {
        for packet in self.delivered.drain(..) {
            if self.to_tun.try_send(packet).is_err() {
                self.dropped += 1;
            }
        }
    }

    fn on_control(&mut self, session: u32, now: Instant) {
        let Ok(control) = Control::decode(&self.plain) else {
            return;
        };
        match control {
            Control::Hello { features } => self.on_hello(features, now),
            _ if self.features.is_none() => {}
            Control::PathReport(entries) => {
                let since = now.checked_sub(UP_RISE_WINDOW).unwrap_or(now);
                for e in entries {
                    let Some(mut interval) = self.sent_log.on_report(session, &e) else {
                        continue;
                    };
                    // The server cannot time the queue; our keep-alives can.
                    let own = self
                        .index_of_id(e.path)
                        .map_or(0, |i| self.paths[i].rtts.rise_us(since, now));
                    interval.owd_rise_us = interval.owd_rise_us.max(own);
                    if let Some(rate) = self.scheduler.rate_mut(e.path) {
                        rate.on_report(&interval, now);
                    }
                }
            }
            Control::MeasureResult { .. }
            | Control::PathPlan(_)
            | Control::MeasureRequest { .. } => {}
        }
    }

    // ---------------------------------------------------------------------------------------
    // Uploads (client.rs `flags_for`, `on_packet`, `drain_scheduler`).
    // ---------------------------------------------------------------------------------------

    fn flags_for(&self, t: Treatment) -> Flags {
        let Some(features) = self.features else {
            return Flags::NONE;
        };
        let mut flags = Flags::NONE;
        if t.twice && features.contains(Features::TWICE) {
            flags = flags.union(Flags::TWICE);
        }
        if t.bonded && features.contains(Features::BONDING) {
            flags = flags.union(Flags::BONDED);
        }
        if t.game && self.behaviour.priority {
            flags = flags.union(Flags::INTERACTIVE);
        }
        flags
    }

    fn on_packet(&mut self, packet: Vec<u8>, now: Instant) {
        if packet.len() > MAX_INNER {
            return;
        }
        let flags = self.flags_for(treatment(&packet, self.behaviour));
        let spread = flags.contains(Flags::BONDED) || flags.contains(Flags::TWICE);
        if spread {
            self.note_flowing(now);
        }
        if spread || self.queued > 0 {
            if self.scheduler.enqueue(packet, flags, now) {
                self.queued += 1;
            }
            self.drain_scheduler(now);
            return;
        }
        let (i, id) = (self.active, self.paths[self.active].id);
        if self.seal_flagged(Kind::Data, id, flags, &packet) {
            self.send_out(i, now);
        }
    }

    fn drain_scheduler(&mut self, now: Instant) {
        while self.queued > 0 {
            let Some((packet, flags, route)) = self.scheduler.dequeue(now) else {
                break;
            };
            self.queued -= 1;
            let targets: Vec<usize> = match route {
                Route::One(a) => self.index_of_id(a).into_iter().collect(),
                Route::Twice(a, b) => [a, b]
                    .into_iter()
                    .filter_map(|id| self.index_of_id(id))
                    .collect(),
            };
            let Some(&first) = targets.first() else {
                continue;
            };
            let flags = if targets.len() > 1 {
                flags.union(Flags::COPY)
            } else {
                flags
            };
            let id = self.paths[first].id;
            if !self.seal_flagged(Kind::Data, id, flags, &packet) {
                continue;
            }
            for i in targets {
                self.send_out(i, now);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Multipath (client.rs `note_flowing` to `on_one_way`).
    // ---------------------------------------------------------------------------------------

    fn flowing(&self, now: Instant) -> bool {
        self.flowing_until.is_some_and(|t| now < t)
    }

    fn note_flowing(&mut self, now: Instant) {
        let was = self.flowing(now);
        self.flowing_until = Some(now + FLOW_WINDOW);
        if !was {
            if !self.downloading(now) {
                let _ = self.down.take_report(|_| 0);
                self.last_report = now;
            }
            self.multipath_tick(now);
        }
    }

    fn downloading(&self, now: Instant) -> bool {
        self.downloading_until.is_some_and(|t| now < t)
    }

    fn note_download(&mut self, len: usize, now: Instant) {
        if !self
            .features
            .is_some_and(|f| f.contains(Features::PRIORITY))
        {
            return;
        }
        let (start, bytes) = &mut self.download_window;
        if now.saturating_duration_since(*start) >= DOWNLOAD_WINDOW {
            *start = now;
            *bytes = 0;
        }
        *bytes = bytes.saturating_add(len as u64);
        if *bytes < DOWNLOAD_BYTES {
            return;
        }
        let was = self.downloading(now);
        self.downloading_until = Some(now + FLOW_WINDOW);
        if !was && !self.flowing(now) {
            let _ = self.down.take_report(|_| 0);
            self.last_report = now;
        }
    }

    fn multipath_tick(&mut self, now: Instant) {
        self.next_tick = now + MULTIPATH_TICK;
        if self.features.is_none() {
            return;
        }
        self.update_paths(now);
        self.send_plan(now);
        self.send_report(now);
    }

    fn update_paths(&mut self, now: Instant) {
        if self.features.is_none() {
            return;
        }
        let mut views: Vec<PathView> = (0..self.paths.len().min(MAX_PATHS))
            .map(|i| PathView {
                path: self.paths[i].id,
                alive: self.usable(i, now),
                srtt: self.paths[i].health.srtt,
                base_rtt: self.paths[i].rtts.lowest(now),
                capped: self.capped(self.paths[i].id),
                extra_ok: true,
                copies: false,
                copies_only: false,
            })
            .collect();
        let mut ranked: Vec<(Duration, u8)> = views
            .iter()
            .filter(|v| v.alive && v.extra_ok)
            .filter_map(|v| Some((v.srtt?, v.path)))
            .collect();
        ranked.sort_unstable();
        self.copies = match ranked[..] {
            [(_, a), (_, b), ..] => vec![a, b],
            _ => Vec::new(),
        };
        for v in &mut views {
            v.copies = self.copies.contains(&v.path);
        }
        let active = self.paths[self.active].id;
        self.scheduler.set_paths(Some(active), &views, now);
        let before = std::mem::take(&mut self.bonding_ids);
        self.bonding_ids = self
            .scheduler
            .bonding_set()
            .iter()
            .map(|&(id, _)| id)
            .collect();
        let left = before.iter().any(|id| {
            !self.bonding_ids.contains(id) && views.iter().any(|v| v.path == *id && v.alive)
        });
        let flowing = self.flowing(now);
        for (v, left) in views.iter().zip(&mut self.left_out) {
            let out = v.alive && v.srtt.is_some() && !self.bonding_ids.contains(&v.path);
            left.note(flowing && out, now);
        }
        let srtts = views
            .iter()
            .filter(|v| self.bonding_ids.contains(&v.path))
            .filter_map(|v| v.srtt);
        let (low, high) = srtts.fold(
            (None, None),
            |(lo, hi): (Option<Duration>, Option<Duration>), s| {
                (
                    Some(lo.map_or(s, |l| l.min(s))),
                    Some(hi.map_or(s, |h| h.max(s))),
                )
            },
        );
        let spread = match (low, high) {
            (Some(low), Some(high)) => high.saturating_sub(low),
            _ => Duration::ZERO,
        };
        self.reorder.set_hold(spread + HOLD_MARGIN, left, now);
    }

    /// The plan (client.rs `plan_now`).
    fn plan_now(&self) -> Vec<PlanEntry> {
        plan_entries(&self.scheduler.bonding_set(), &self.copies, |id| {
            self.capped(id)
        })
    }

    fn send_plan(&mut self, now: Instant) {
        let entries = self.plan_now();
        let changed = match &self.plan {
            Some(old) => plan_differs(old, &entries),
            // The server may still have an older client's plan.
            None => true,
        };
        let due = self.plan.is_some() && now >= self.plan_sent + PLAN_REPEAT;
        if !changed && !due && self.plan_again == 0 {
            return;
        }
        if self.send_control(self.active, &Control::PathPlan(entries.clone()), now) {
            self.plan_again = if changed {
                PLAN_AGAIN
            } else {
                self.plan_again.saturating_sub(1)
            };
            self.plan = Some(entries);
            self.plan_sent = now;
        }
    }

    fn send_report(&mut self, now: Instant) {
        let sending = self.sessions.sending().id();
        let since = self.last_report;
        self.last_report = now;
        if self.down.session != Some(sending) {
            return;
        }
        let paths = &self.paths;
        let one_way = self
            .features
            .is_some_and(|f| f.contains(Features::PRIORITY));
        let rise = |id: u8| {
            paths.iter().find(|p| p.id == id).map_or(0, |p| {
                if one_way {
                    p.owds.rise_us(since, now)
                } else {
                    p.rtts.rise_us(since, now)
                }
            })
        };
        let entries = self.down.take_report(rise);
        if entries.is_empty() {
            return;
        }
        self.send_control(self.active, &Control::PathReport(entries), now);
    }

    fn on_one_way(&mut self, i: usize, server_us: u64, now: Instant) {
        if !self
            .features
            .is_some_and(|f| f.contains(Features::PRIORITY))
        {
            return;
        }
        let ours = u64::try_from(now.saturating_duration_since(self.epoch).as_micros())
            .unwrap_or(u64::MAX);
        self.paths[i].owds.add(server_us, ours, now);
        if i == self.active
            && self.downloading(now)
            && !self.flowing(now)
            && now.saturating_duration_since(self.last_report) >= MIN_REPORT_GAP
        {
            self.send_report(now);
        }
    }

    // ---------------------------------------------------------------------------------------
    // What the run prints.
    // ---------------------------------------------------------------------------------------

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn rates(&mut self) -> Vec<String> {
        let ids: Vec<u8> = self.paths.iter().map(|p| p.id).collect();
        ids.into_iter()
            .map(|id| {
                self.scheduler.rate_mut(id).map_or("-".to_string(), |r| {
                    format!("{:.1}", r.rate_bps() as f64 / 1e6)
                })
            })
            .collect()
    }
}

/// The plan for the server's downloads (client.rs `plan_now`): the bonding set, and the copy
/// paths outside it as copies only (share 0, no overflow). A `capped` path of the bonding set
/// takes only overflow. An uncapped one never has share 0: it would read as copies only.
fn plan_entries(
    bonding_set: &[(u8, u16)],
    copies: &[u8],
    capped: impl Fn(u8) -> bool,
) -> Vec<PlanEntry> {
    let mut entries: Vec<PlanEntry> = bonding_set
        .iter()
        .map(|&(path, share)| PlanEntry {
            path,
            share,
            overflow: capped(path),
            copies: copies.contains(&path),
        })
        .collect();
    let raised = entries
        .iter()
        .filter(|e| e.share == 0 && !e.overflow)
        .count();
    if raised > 0 {
        for e in entries
            .iter_mut()
            .filter(|e| e.share == 0 && !e.overflow)
        {
            e.share = 1;
        }
        if let Some(largest) = entries.iter_mut().max_by_key(|e| e.share) {
            largest.share = largest
                .share
                .saturating_sub(u16::try_from(raised).unwrap_or(u16::MAX));
        }
    }
    for &path in copies {
        if !entries.iter().any(|e| e.path == path) {
            entries.push(PlanEntry {
                path,
                share: 0,
                overflow: false,
                copies: true,
            });
        }
    }
    entries
}

// -------------------------------------------------------------------------------------------
// Connecting and the loop.
// -------------------------------------------------------------------------------------------

/// Opens one socket per path, bound to its local address and connected to its server address.
async fn open_sockets(paths: &[SocketAddrPair]) -> io::Result<Vec<Arc<UdpSocket>>> {
    let mut socks = Vec::with_capacity(paths.len());
    for &(local, server) in paths {
        let sock = UdpSocket::bind(local).await?;
        sock.connect(server).await?;
        socks.push(Arc::new(sock));
    }
    Ok(socks)
}

type SocketAddrPair = (SocketAddr, SocketAddr);

fn socket_addrs(paths: &[PathSpec]) -> Vec<SocketAddrPair> {
    paths
        .iter()
        .map(|p| (SocketAddr::V4(SocketAddrV4::new(p.local, 0)), p.server))
        .collect()
}

/// The handshake on `sock`: up to `HANDSHAKE_TRIES` tries.
async fn handshake(
    sock: &UdpSocket,
    keypair: &StaticKeypair,
    server_key: &PublicKey,
) -> io::Result<Session> {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    for _ in 0..HANDSHAKE_TRIES {
        let (mut init, msg) =
            Initiator::new(keypair, server_key, Instant::now()).map_err(io::Error::other)?;
        sock.send(&msg).await?;
        let deadline = tokio::time::Instant::now() + HANDSHAKE_WAIT;
        while let Ok(got) = tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
            let Ok(n) = got else {
                // An ICMP error from an earlier send: keep waiting.
                continue;
            };
            if let Ok(session) = init.try_finish(&buf[..n]) {
                return Ok(session);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "no handshake response",
    ))
}

/// Reads path `i`'s socket and hands each datagram to the loop.
fn spawn_reader(i: usize, sock: Arc<UdpSocket>, tx: mpsc::Sender<(usize, Vec<u8>)>) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match sock.recv(&mut buf).await {
                Ok(n) if n <= MAX_DATAGRAM => {
                    if tx.send((i, buf[..n].to_vec())).await.is_err() {
                        return;
                    }
                }
                // Longer than any tunnel datagram, or an ICMP error from an earlier send.
                Ok(_) | Err(_) => {}
            }
        }
    });
}

/// Connects: the sockets, the handshake on path 0, the readers, and a client that has said
/// `Hello`. Packets for the TUN device go to `to_tun`.
async fn connect(
    specs: &[SocketAddrPair],
    keypair: &StaticKeypair,
    server_key: &PublicKey,
    behaviour: Behaviour,
    to_tun: mpsc::Sender<Vec<u8>>,
) -> io::Result<(Client, mpsc::Receiver<(usize, Vec<u8>)>)> {
    let epoch = Instant::now();
    let socks = open_sockets(specs).await?;
    let session = handshake(&socks[0], keypair, server_key).await?;
    let (in_tx, in_rx) = mpsc::channel(QUEUE);
    for (i, sock) in socks.iter().enumerate() {
        spawn_reader(i, sock.clone(), in_tx.clone());
    }
    let client = Client::new(socks, session, behaviour, to_tun, epoch, Instant::now());
    Ok((client, in_rx))
}

/// Runs the client until `until`, or until `done` says so after a pass. Packets from the TUN
/// device come from `up`: what waits of them goes first, then one batch of datagrams, as on the
/// PC. `each_second` runs once a second.
async fn drive(
    c: &mut Client,
    up: &mut mpsc::Receiver<Vec<u8>>,
    inbound: &mut mpsc::Receiver<(usize, Vec<u8>)>,
    until: Instant,
    mut done: impl FnMut(&Client) -> bool,
    mut each_second: impl FnMut(&mut Client, Instant),
) {
    let mut next_second = Instant::now() + Duration::from_secs(1);
    loop {
        let now = Instant::now();
        c.on_timers(now);
        if now >= until || done(c) {
            return;
        }
        if now >= next_second {
            next_second += Duration::from_secs(1);
            each_second(c, now);
        }
        let wake = c.next_wake(now).min(until).min(next_second);
        tokio::select! {
            biased;
            packet = up.recv() => {
                let Some(packet) = packet else { return };
                let now = Instant::now();
                c.on_packet(packet, now);
                for _ in 1..RECV_BATCH {
                    match up.try_recv() {
                        Ok(packet) => c.on_packet(packet, now),
                        Err(_) => break,
                    }
                }
            }
            got = inbound.recv() => {
                let Some((i, data)) = got else { return };
                let now = Instant::now();
                c.on_datagram(i, &data, now);
                for _ in 1..RECV_BATCH {
                    match inbound.try_recv() {
                        Ok((i, data)) => c.on_datagram(i, &data, now),
                        Err(_) => break,
                    }
                }
                c.deliver();
            }
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => {}
        }
    }
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

// -------------------------------------------------------------------------------------------
// self-test.
// -------------------------------------------------------------------------------------------

/// What `self-test` found.
#[derive(Debug)]
struct SelfTest {
    features: Option<Features>,
    /// Per path: its round-trip time, and whether an answer carried the server's stamp.
    paths: Vec<(Option<Duration>, bool)>,
}

/// Connects, waits for the answer to `Hello` and for a keep-alive answer on every path.
async fn self_test_on(
    specs: &[SocketAddrPair],
    keypair: &StaticKeypair,
    server_key: &PublicKey,
    behaviour: Behaviour,
) -> io::Result<SelfTest> {
    let (to_tun, _from_tunnel) = mpsc::channel(QUEUE);
    let (mut c, mut inbound) = connect(specs, keypair, server_key, behaviour, to_tun).await?;
    // Never sends: no packets from a TUN device here.
    let (_up_tx, mut up) = mpsc::channel(1);
    let started = Instant::now();
    // The standby paths' first keep-alive goes at once, and then every second: their answers
    // are in within 1.5 s. Stamps start once the features are known.
    let stamped = |c: &Client| c.paths.iter().all(|p| p.owds.last_stamp.is_some());
    let timed = |c: &Client| c.paths.iter().all(|p| p.health.srtt.is_some());
    drive(
        &mut c,
        &mut up,
        &mut inbound,
        started + Duration::from_secs(8),
        |c| c.settled() && timed(c) && (!behaviour.priority || stamped(c)),
        |_, _| {},
    )
    .await;
    Ok(SelfTest {
        features: c.features,
        paths: c
            .paths
            .iter()
            .map(|p| (p.health.srtt, p.owds.last_stamp.is_some()))
            .collect(),
    })
}

fn self_test(opts: &Options) -> io::Result<bool> {
    let specs = socket_addrs(&opts.paths);
    let found = runtime()?.block_on(self_test_on(
        &specs,
        &opts.keypair,
        &opts.server_key,
        opts.behaviour,
    ))?;
    let mut ok = true;
    let mut check = |pass: bool, name: &str, detail: String| {
        ok &= pass;
        say(format!(
            "{} {name}: {detail}",
            if pass { "PASS" } else { "FAIL" }
        ));
    };
    check(true, "handshake", "done on path 0".into());
    let want = if opts.behaviour.priority {
        Features::ALL_08
    } else {
        Features::ALL_08.without(Features::PRIORITY)
    };
    check(
        found.features == Some(want),
        "hello",
        format!(
            "the server's answer gives features {:?}, want {}",
            found.features.map(|f| f.0),
            want.0
        ),
    );
    for (i, (rtt, stamped)) in found.paths.iter().enumerate() {
        check(
            rtt.is_some(),
            "keep-alive",
            format!("path {i}: answered, rtt {:?}", rtt.map(|d| d.as_micros())),
        );
        if opts.behaviour.priority {
            check(
                *stamped,
                "stamp",
                format!("path {i}: the server stamped its answer: {stamped}"),
            );
        }
    }
    Ok(ok)
}

// -------------------------------------------------------------------------------------------
// run.
// -------------------------------------------------------------------------------------------

#[cfg(not(target_os = "linux"))]
fn run_command(_opts: &Options) -> io::Result<bool> {
    Err(io::Error::other("run needs a Linux TUN device"))
}

#[cfg(target_os = "linux")]
fn run_command(opts: &Options) -> io::Result<bool> {
    let rt = runtime()?;
    rt.block_on(run_tunnel(opts))
}

/// Moves the TUN device's packets through the tunnel for `--seconds`.
#[cfg(target_os = "linux")]
async fn run_tunnel(opts: &Options) -> io::Result<bool> {
    let dev = Arc::new(
        tun_rs::DeviceBuilder::new()
            .name(&opts.tun)
            .inherit_enable_state()
            .build_async()?,
    );
    let (to_tun, mut from_tunnel) = mpsc::channel::<Vec<u8>>(QUEUE);
    let (up_tx, mut up) = mpsc::channel::<Vec<u8>>(QUEUE);
    let reader = dev.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = reader.recv(&mut buf).await {
            if n > 0 && up_tx.send(buf[..n].to_vec()).await.is_err() {
                return;
            }
        }
    });
    let writer = dev.clone();
    tokio::spawn(async move {
        while let Some(packet) = from_tunnel.recv().await {
            let _ = writer.send(&packet).await;
        }
    });

    let specs = socket_addrs(&opts.paths);
    let (mut c, mut inbound) = connect(
        &specs,
        &opts.keypair,
        &opts.server_key,
        opts.behaviour,
        to_tun,
    )
    .await?;
    say("INFO handshake done");
    let started = Instant::now();
    let until = started + Duration::from_secs(opts.seconds);
    // Up to 5 s for the answer to Hello (or for every try to go unanswered).
    drive(
        &mut c,
        &mut up,
        &mut inbound,
        until.min(started + Duration::from_secs(6)),
        Client::settled,
        |_, _| {},
    )
    .await;
    say(format!(
        "INFO READY features {}",
        c.features.map_or("none".to_string(), |f| f.0.to_string())
    ));
    let stats = opts.stats;
    let mut last: Vec<(u64, u64)> = c
        .paths
        .iter()
        .map(|p| (p.sent_bytes, p.received_bytes))
        .collect();
    drive(
        &mut c,
        &mut up,
        &mut inbound,
        until,
        |_| false,
        |c, now| {
            if !stats {
                return;
            }
            let rates = c.rates();
            let mut line = format!(
                "INFO t={:.0}",
                now.saturating_duration_since(started).as_secs_f64()
            );
            for (i, p) in c.paths.iter().enumerate() {
                let (up, down) = (p.sent_bytes - last[i].0, p.received_bytes - last[i].1);
                last[i] = (p.sent_bytes, p.received_bytes);
                line.push_str(&format!(
                    " | path {}: down {:.1} up {:.1} Mbit/s, srtt {} ms, upload rate {} Mbit/s",
                    p.id,
                    down as f64 * 8.0 / 1e6,
                    up as f64 * 8.0 / 1e6,
                    p.health
                        .srtt
                        .map_or("-".to_string(), |d| format!("{:.1}", d.as_secs_f64() * 1e3)),
                    rates[i],
                ));
            }
            line.push_str(&format!(
                " | plan {:?}",
                c.plan
                    .as_ref()
                    .map(|p| p.iter().map(|e| (e.path, e.share)).collect::<Vec<_>>())
            ));
            say(line);
        },
    )
    .await;
    for (p, left) in c.paths.iter().zip(&c.left_out) {
        say(format!(
            "INFO LEFTOUT path {} times {} ms {}",
            p.id,
            left.times,
            left.total.as_millis()
        ));
        say(format!(
            "INFO TOTAL path {} sent {} received {}",
            p.id, p.sent_bytes, p.received_bytes
        ));
    }
    say(format!("INFO dropped for the TUN queue: {}", c.dropped));
    Ok(true)
}

// -------------------------------------------------------------------------------------------
// echo: a game-like UDP stream.
// -------------------------------------------------------------------------------------------

/// The first bytes of each echo packet.
const ECHO_MAGIC: &[u8; 4] = b"LFse";
/// The echo packets' payload sizes: 100 to 200 bytes as IPv4 packets (28 bytes of headers).
const ECHO_SMALLEST: usize = 100 - 28;
const ECHO_SIZES: usize = 101;
/// How long late answers are waited for after the last send.
const ECHO_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug)]
struct EchoOptions {
    target: SocketAddr,
    seconds: u64,
    rate: u32,
}

impl EchoOptions {
    fn parse(args: &[String]) -> Result<EchoOptions, String> {
        let mut target = None;
        let mut seconds = None;
        let mut rate = 64;
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--target" => target = Some(value.parse().map_err(|_| "bad --target")?),
                "--seconds" => {
                    let n: u64 = value.parse().map_err(|_| "bad --seconds")?;
                    if !(1..=600).contains(&n) {
                        return Err("--seconds must be 1 to 600".into());
                    }
                    seconds = Some(n);
                }
                "--rate" => {
                    rate = value.parse().map_err(|_| "bad --rate")?;
                    if !(1..=1000).contains(&rate) {
                        return Err("--rate must be 1 to 1000".into());
                    }
                }
                other => return Err(format!("unknown option {other}")),
            }
        }
        Ok(EchoOptions {
            target: target.ok_or("--target is missing")?,
            seconds: seconds.ok_or("--seconds is missing")?,
            rate,
        })
    }
}

/// The payload of echo packet `seq`, sent `sent_us` after the stream's start.
fn echo_payload(seq: u32, sent_us: u64) -> Vec<u8> {
    // Sizes spread over 100 to 200 bytes, the same for every run.
    let size = ECHO_SMALLEST + (seq as usize * 37) % ECHO_SIZES;
    let mut p = Vec::with_capacity(size);
    p.extend_from_slice(ECHO_MAGIC);
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&sent_us.to_be_bytes());
    p.resize(size, 0x5A);
    p
}

/// The sequence number and send time of an echo payload.
fn read_echo(p: &[u8]) -> Option<(u32, u64)> {
    if p.get(..4)? != ECHO_MAGIC {
        return None;
    }
    let seq = u32::from_be_bytes(p.get(4..8)?.try_into().ok()?);
    let sent = u64::from_be_bytes(p.get(8..16)?.try_into().ok()?);
    Some((seq, sent))
}

/// What came back of `sent` packets: the round-trip time of each one that did (in µs, by
/// sequence number), and how many came twice.
#[derive(Debug)]
struct EchoResult {
    sent: u32,
    rtts: Vec<Option<u64>>,
    duplicates: u32,
}

impl EchoResult {
    fn line(&self) -> String {
        let mut got: Vec<u64> = self.rtts.iter().flatten().copied().collect();
        got.sort_unstable();
        let received = got.len() as u32;
        let lost = self.sent.saturating_sub(received);
        let pct = |q: f64| -> String {
            if got.is_empty() {
                return "-".into();
            }
            let i = ((got.len() as f64 - 1.0) * q).round() as usize;
            format!("{:.1}", got[i.min(got.len() - 1)] as f64 / 1000.0)
        };
        format!(
            "RESULT sent={} received={} lost={} loss_pct={:.3} duplicates={} rtt_ms_min={} \
             rtt_ms_p50={} rtt_ms_p95={} rtt_ms_p99={} rtt_ms_max={}",
            self.sent,
            received,
            lost,
            if self.sent == 0 {
                0.0
            } else {
                f64::from(lost) * 100.0 / f64::from(self.sent)
            },
            self.duplicates,
            pct(0.0),
            pct(0.5),
            pct(0.95),
            pct(0.99),
            pct(1.0),
        )
    }
}

/// Answers every UDP datagram on `port` with the same bytes, on all addresses. The target of
/// the simulation runs it: an echo with no delay of its own.
fn echo_server(port: u16) -> io::Result<bool> {
    let sock = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
    say(format!("INFO echo server on UDP port {port}"));
    let mut buf = [0u8; 2048];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let _ = sock.send_to(&buf[..n], from);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn echo(opts: &EchoOptions) -> io::Result<bool> {
    let sock = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    sock.connect(opts.target)?;
    sock.set_read_timeout(Some(Duration::from_millis(20)))?;
    let count = u32::try_from(opts.seconds * u64::from(opts.rate)).unwrap_or(u32::MAX);
    let start = Instant::now();
    let every = Duration::from_secs(1) / opts.rate;
    let mut result = EchoResult {
        sent: 0,
        rtts: vec![None; count as usize],
        duplicates: 0,
    };
    let mut buf = [0u8; 2048];
    let end = start + every * count + ECHO_GRACE;
    loop {
        let now = Instant::now();
        if result.sent < count && now >= start + every * result.sent {
            let sent_us = u64::try_from(now.duration_since(start).as_micros()).unwrap_or(0);
            // A send refused by an earlier ICMP error counts as sent and lost.
            let _ = sock.send(&echo_payload(result.sent, sent_us));
            result.sent += 1;
            continue;
        }
        if now >= end {
            break;
        }
        let wait = if result.sent < count {
            (start + every * result.sent).saturating_duration_since(now)
        } else {
            end.saturating_duration_since(now)
        };
        sock.set_read_timeout(Some(wait.max(Duration::from_micros(100))))?;
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(_) => continue,
        };
        let at = u64::try_from(Instant::now().duration_since(start).as_micros()).unwrap_or(0);
        if let Some((seq, sent_us)) = read_echo(&buf[..n])
            && let Some(slot) = result.rtts.get_mut(seq as usize)
        {
            if slot.is_some() {
                result.duplicates += 1;
            } else {
                *slot = Some(at.saturating_sub(sent_us));
            }
        }
    }
    say(result.line());
    Ok(true)
}

// -------------------------------------------------------------------------------------------
// Tests.
// -------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_server::testing::{FakeDeviceHandle, fake_device};
    use linkfuse_server::{DEFAULT_CLIENT_INNER, ServerConfig};
    use linkfuse_wire::session::Responder;

    const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    const PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|a| a.to_string()).collect()
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in data.chunks(2) {
            let word = u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
            sum += u32::from(word);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// An IPv4 UDP packet (UDP checksum 0: none).
    fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
        let total = 28 + data.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let sum = checksum(&p[..20]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(data);
        p
    }

    #[test]
    fn options_are_checked() {
        let dir = std::env::temp_dir().join(format!("sim_client_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let key = dir.join("client.key");
        let _ = std::fs::remove_file(&key);
        genkey(&key).expect("genkey");
        let key = key.to_string_lossy().to_string();
        let server = StaticKeypair::generate().public.to_base64();
        let base = [
            "--path",
            "10.231.1.3,10.231.1.2:443",
            "--path",
            "10.231.2.3,10.231.2.2:443",
            "--server-key",
            server.as_str(),
            "--key-file",
            key.as_str(),
        ];
        let o = Options::parse(&args(&base), false).expect("self-test options");
        assert_eq!(o.paths.len(), 2);
        assert_eq!(o.paths[1].local, Ipv4Addr::new(10, 231, 2, 3));
        assert_eq!(o.paths[1].server, "10.231.2.2:443".parse().expect("addr"));
        assert_eq!(
            o.behaviour,
            Behaviour {
                priority: true,
                bond: false,
                twice: false,
                capped: None
            }
        );
        let mut run = base.to_vec();
        run.extend([
            "--tun",
            "lfsim",
            "--seconds",
            "30",
            "--bond",
            "--twice",
            "--priority",
            "off",
            "--capped",
            "1",
        ]);
        let o = Options::parse(&args(&run), true).expect("run options");
        assert_eq!((o.tun.as_str(), o.seconds, o.stats), ("lfsim", 30, false));
        assert_eq!(
            o.behaviour,
            Behaviour {
                priority: false,
                bond: true,
                twice: true,
                capped: Some(1)
            }
        );
        *run.last_mut().expect("the path's number") = "2";
        assert!(Options::parse(&args(&run), true).is_err(), "no path 2");
        // `run` needs its own options; `self-test` refuses them.
        assert!(Options::parse(&args(&base), true).is_err());
        assert!(Options::parse(&args(&run), false).is_err());
        let mut long = base.to_vec();
        long.extend(["--tun", "x", "--seconds", "111"]);
        assert!(
            Options::parse(&args(&long), true).is_err(),
            "longer than a session"
        );
        assert!(Options::parse(&args(&base[4..]), false).is_err(), "no path");
        assert!(parse_path("10.0.0.1").is_err());
        assert!(Options::parse(&args(&["--priority", "maybe"]), false).is_err());
        let e = EchoOptions::parse(&args(&["--target", "203.0.113.20:7", "--seconds", "30"]))
            .expect("echo");
        assert_eq!((e.seconds, e.rate), (30, 64));
        assert!(EchoOptions::parse(&args(&["--target", "x", "--seconds", "3"])).is_err());
        assert!(EchoOptions::parse(&args(&["--target", "1.2.3.4:7"])).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_echo_stream_is_sent_twice_and_everything_bonded_as_asked() {
        let echo = udp_packet(CLIENT, PEER, 40000, ECHO_PORT, b"x");
        let other = udp_packet(CLIENT, PEER, 40000, 9, b"x");
        assert_eq!(udp_dst_port(&echo), Some(ECHO_PORT));
        let mut tcp = echo.clone();
        tcp[9] = 6;
        assert_eq!(udp_dst_port(&tcp), None);
        let mut fragment = echo.clone();
        fragment[7] = 1;
        assert_eq!(udp_dst_port(&fragment), None);
        let none = Behaviour {
            priority: true,
            bond: false,
            twice: false,
            capped: None,
        };
        assert_eq!(treatment(&echo, none), Treatment::default());
        let twice = Behaviour {
            twice: true,
            ..none
        };
        let game = Treatment {
            bonded: false,
            twice: true,
            game: true,
        };
        assert_eq!(treatment(&echo, twice), game);
        assert_eq!(treatment(&other, twice), Treatment::default());
        let bond = Behaviour { bond: true, ..none };
        assert!(treatment(&tcp, bond).bonded && treatment(&echo, bond).bonded);
    }

    /// A client with one path whose features are known and whose `Hello` was sent `sent` times,
    /// and the server's end of its session.
    async fn asking(sent: u8) -> (Client, Session, mpsc::Receiver<Vec<u8>>) {
        let (pc, server) = (StaticKeypair::generate(), StaticKeypair::generate());
        let now = Instant::now();
        let (mut init, msg) = Initiator::new(&pc, &server.public, now).expect("init");
        let (far, resp) = Responder::new()
            .respond(&server, &pc.public, &msg, now)
            .expect("answer");
        let session = init.try_finish(&resp).expect("session");
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        sock.connect(sock.local_addr().expect("address"))
            .await
            .expect("connect");
        let behaviour = Behaviour {
            priority: true,
            bond: true,
            twice: false,
            capped: None,
        };
        let (to_tun, tun) = mpsc::channel(8);
        let mut c = Client::new(vec![Arc::new(sock)], session, behaviour, to_tun, now, now);
        c.features = Some(Features::ALL_08);
        c.hello = Some(HelloTry { sent, next: now });
        (c, far, tun)
    }

    #[tokio::test]
    async fn the_features_go_when_no_try_of_a_hello_is_answered() {
        let (mut c, _far, _tun) = asking(HELLO_TRIES).await;
        c.plan = Some(Vec::new());
        c.send_hello(Instant::now());
        assert!(c.hello.is_none() && c.hello_unanswered);
        assert!(c.features.is_none() && c.plan.is_none());
    }

    #[tokio::test]
    async fn a_datagram_with_flags_answers_the_hello() {
        for (flags, asked) in [(Flags::NONE, true), (Flags::BONDED, false)] {
            let (mut c, far, _tun) = asking(1).await;
            let mut datagram = Vec::new();
            let packet = udp_packet(PEER, CLIENT, 7, 7, b"x");
            far.sealer()
                .seal_flagged(Kind::Data, 0, flags, &packet, &mut datagram)
                .expect("seal");
            c.on_transport(0, &datagram, Instant::now());
            assert_eq!(c.hello.is_some(), asked, "{flags:?}");
            assert!(c.features.is_some());
        }
    }

    /// R6: copies outside the bonding set are copies only; a bonded path never has share 0.
    #[test]
    fn the_plan_follows_the_pc_rules() {
        let e = |path, share, copies| PlanEntry {
            path,
            share,
            overflow: false,
            copies,
        };
        assert_eq!(
            plan_entries(&[(0, 600), (1, 400)], &[0, 1], |_| false),
            vec![e(0, 600, true), e(1, 400, true)]
        );
        // Only path 0 bonds; path 1 carries copies only.
        assert_eq!(
            plan_entries(&[(0, 1000)], &[0, 1], |_| false),
            vec![e(0, 1000, true), e(1, 0, true)]
        );
        assert_eq!(
            plan_entries(&[(0, 1000), (1, 0)], &[], |_| false),
            vec![e(0, 999, false), e(1, 1, false)]
        );
        // A capped path takes only overflow: its share stays 0.
        let phone = PlanEntry {
            overflow: true,
            ..e(1, 0, false)
        };
        assert_eq!(
            plan_entries(&[(0, 1000), (1, 0)], &[], |id| id == 1),
            vec![e(0, 1000, false), phone]
        );
        assert!(plan_entries(&[], &[], |_| false).is_empty());
    }

    #[test]
    fn echo_results_count_losses_and_times() {
        let p = echo_payload(5, 1234);
        assert!((100 - 28..=200 - 28).contains(&p.len()));
        assert_eq!(read_echo(&p), Some((5, 1234)));
        assert!(read_echo(b"LFsx12345678901234567").is_none());
        let sizes: Vec<usize> = (0..200).map(|s| echo_payload(s, 0).len() + 28).collect();
        assert_eq!(sizes.iter().min(), Some(&100));
        assert_eq!(sizes.iter().max(), Some(&200));
        let r = EchoResult {
            sent: 4,
            rtts: vec![Some(10_000), None, Some(12_000), Some(30_000)],
            duplicates: 1,
        };
        assert_eq!(
            r.line(),
            "RESULT sent=4 received=3 lost=1 loss_pct=25.000 duplicates=1 rtt_ms_min=10.0 \
             rtt_ms_p50=12.0 rtt_ms_p95=30.0 rtt_ms_p99=30.0 rtt_ms_max=30.0"
        );
    }

    #[test]
    fn down_counts_count_a_second_copy_once_on_its_own_path() {
        let mut c = DownCounts::default();
        let d: Vec<u8> = (0..60u8).collect();
        c.count(1, 0, d.len(), 9);
        c.remember_copy(9, &d, 0);
        c.count_second_copy(1, 9, &d, 0);
        c.count_second_copy(1, 9, &d, 1);
        c.count_second_copy(1, 9, &d, 1);
        let r = c.take_report(|_| 0);
        let packets: Vec<(u8, u32)> = r.iter().map(|e| (e.path, e.packets)).collect();
        assert_eq!(packets, vec![(0, 1), (1, 1)]);
    }

    /// The real server core on loopback, with an in-memory device, and two paths.
    struct Loopback {
        specs: Vec<SocketAddrPair>,
        keypair: StaticKeypair,
        server_key: PublicKey,
        device: FakeDeviceHandle,
    }

    async fn loopback() -> Loopback {
        let server = StaticKeypair::generate();
        let server_key = server.public;
        let client = StaticKeypair::generate();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let addr = socket.local_addr().expect("addr");
        let (dev, device) = fake_device();
        let cfg = ServerConfig {
            listen: addr,
            keypair: server,
            client: client.public,
            client_inner: DEFAULT_CLIENT_INNER,
            pinger: None,
        };
        tokio::spawn(linkfuse_server::run(cfg, socket, dev));
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        Loopback {
            specs: vec![(local, addr), (local, addr)],
            keypair: client,
            server_key,
            device,
        }
    }

    #[tokio::test]
    async fn self_test_passes_against_the_real_server() {
        let lb = loopback().await;
        for priority in [true, false] {
            let behaviour = Behaviour {
                priority,
                bond: false,
                twice: false,
                capped: None,
            };
            let found = self_test_on(&lb.specs, &lb.keypair, &lb.server_key, behaviour)
                .await
                .expect("self-test");
            let want = if priority {
                Features::ALL_08
            } else {
                Features::ALL_08.without(Features::PRIORITY)
            };
            assert_eq!(found.features, Some(want));
            assert_eq!(found.paths.len(), 2);
            for (rtt, stamped) in found.paths {
                assert!(rtt.is_some(), "every path answers");
                assert_eq!(stamped, priority, "stamped only with priority");
            }
        }
    }

    /// A bonded flow goes up and comes back down over both paths, in order; an echo sent
    /// twice reaches the device once and comes back once.
    #[tokio::test]
    async fn bonded_and_copied_packets_go_both_ways() {
        let mut lb = loopback().await;
        let behaviour = Behaviour {
            priority: true,
            bond: true,
            twice: true,
            capped: None,
        };
        let (to_tun, mut from_tunnel) = mpsc::channel(QUEUE);
        let (mut c, mut inbound) =
            connect(&lb.specs, &lb.keypair, &lb.server_key, behaviour, to_tun)
                .await
                .expect("connect");
        // On loopback the hold would be about 10 ms: a busy machine stops a path for longer, and
        // then the packets rightly come out of order. Longer than the test waits for them.
        c.reorder.fix_hold(Duration::from_secs(30));
        let (up_tx, mut up) = mpsc::channel(QUEUE);
        let start = Instant::now();
        // Until the features and both paths' round-trip times are known.
        let ready =
            |c: &Client| c.features.is_some() && c.paths.iter().all(|p| p.health.srtt.is_some());
        drive(
            &mut c,
            &mut up,
            &mut inbound,
            start + Duration::from_secs(5),
            ready,
            |_, _| {},
        )
        .await;
        assert!(ready(&c), "connected");

        // Up: a bonded packet and the echo, sent twice.
        let bonded = udp_packet(CLIENT, PEER, 5000, 9, b"up");
        let echo = udp_packet(CLIENT, PEER, 5001, ECHO_PORT, b"ping");
        up_tx.send(bonded.clone()).await.expect("send");
        up_tx.send(echo.clone()).await.expect("send");
        let mut written = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while written.len() < 2 && Instant::now() < deadline {
            drive(
                &mut c,
                &mut up,
                &mut inbound,
                Instant::now() + Duration::from_millis(20),
                |_| false,
                |_, _| {},
            )
            .await;
            while let Some(p) = lb.device.next_written(Duration::from_millis(1)).await {
                written.push(p);
            }
        }
        written.sort();
        let mut want = vec![bonded, echo];
        want.sort();
        assert_eq!(written, want, "each once, the copy dropped");

        // Down: the replies. The bonded flow's go over both paths and come out in order, once
        // each path has carried some: nothing waits for the first packet on the second path.
        let echo_reply = udp_packet(PEER, CLIENT, ECHO_PORT, 5001, b"pong");
        lb.device.inject(&echo_reply).await.expect("inject");
        const FIRST: usize = 20;
        let replies: Vec<Vec<u8>> = (0..200u16)
            .map(|i| {
                udp_packet(
                    PEER,
                    CLIENT,
                    9,
                    5000,
                    &[i.to_be_bytes().as_slice(), &[7u8; 1000]].concat(),
                )
            })
            .collect();
        let mut got = Vec::new();
        let mut next = 0;
        let deadline = Instant::now() + Duration::from_secs(10);
        while got.len() < replies.len() + 1 && Instant::now() < deadline {
            // The others follow when the first ones and the echo have arrived.
            let end = if got.len() > FIRST {
                replies.len()
            } else {
                FIRST
            };
            while next < end && lb.device.pending() < 64 {
                lb.device.inject(&replies[next]).await.expect("inject");
                next += 1;
            }
            drive(
                &mut c,
                &mut up,
                &mut inbound,
                Instant::now() + Duration::from_millis(20),
                |_| false,
                |_, _| {},
            )
            .await;
            while let Ok(p) = from_tunnel.try_recv() {
                got.push(p);
            }
        }
        assert_eq!(
            got.iter().filter(|p| **p == echo_reply).count(),
            1,
            "the echo once"
        );
        let mut bonded_got: Vec<Vec<u8>> = got.into_iter().filter(|p| *p != echo_reply).collect();
        assert_eq!(bonded_got.len(), replies.len(), "all");
        bonded_got[..FIRST].sort();
        assert!(bonded_got == replies, "in order once both paths carry data");
        assert!(
            c.paths.iter().all(|p| p.received_bytes > 100_000),
            "both paths carried the download: {:?}",
            c.paths.iter().map(|p| p.received_bytes).collect::<Vec<_>>()
        );
    }
}
