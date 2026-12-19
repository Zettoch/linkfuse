//! Measuring a game server's round-trip time for the PC (0.8, `Features::MEASURE`).
//!
//! The PC asks with `MeasureRequest`, naming one address. The server pings it and answers with
//! `MeasureResult`: the best round-trip time, or none when no answer came. The PC then compares
//! the route through the server with the direct one.
//!
//! Rules:
//! - Only for a client whose `Hello` offered `MEASURE`. The answer goes out sealed in the
//!   session that seals then, only when the client said Hello in it, on the path the request
//!   came on. Requests from before a new client state get no answer.
//! - Never to an address the tunnel never carries (`is_never_tunnelled`): `Control::decode`
//!   refuses such a request, and `Measure::request` checks again.
//! - At most `PER_SECOND` measurements start in any one second, and at most `IN_FLIGHT` run at
//!   once. Other requests are dropped without an answer. So the memory used is fixed.
//! - Measuring runs in a task of its own (`Job::run`): the upload loop never waits for it. The
//!   result comes back to the loop through a channel (`Done`).
//!
//! The daemon pings with `IcmpPinger` (Linux ping sockets, no extra rights). Tests use
//! `FakePinger`, which never touches the network.

use std::fmt;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use linkfuse_wire::is_never_tunnelled;
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};
use tracing::warn;

/// At most this many measurements start in any one second.
pub(crate) const PER_SECOND: usize = 4;

/// At most this many measurements run at once.
pub(crate) const IN_FLIGHT: usize = 4;

/// Something that measures the round-trip time to an address: `IcmpPinger` in the daemon,
/// `FakePinger` in tests.
///
/// Implementations may write `async fn ping`. The future must be `Send`.
pub trait Pinger: Send + Sync + 'static {
    /// The round-trip time to `addr`, or `None` when no answer came.
    fn ping(&self, addr: Ipv4Addr) -> impl Future<Output = Option<Duration>> + Send;
}

/// A measurement in progress.
type PingFuture = Pin<Box<dyn Future<Output = Option<Duration>> + Send>>;

/// A `Pinger` that the server can share with its measuring tasks.
#[derive(Clone)]
pub struct SharedPinger(Arc<dyn Fn(Ipv4Addr) -> PingFuture + Send + Sync>);

impl SharedPinger {
    pub fn new<P: Pinger>(pinger: P) -> SharedPinger {
        let pinger = Arc::new(pinger);
        SharedPinger(Arc::new(move |addr| {
            let pinger = pinger.clone();
            Box::pin(async move { pinger.ping(addr).await })
        }))
    }

    /// A pinger that never gets an answer: for a server without one.
    pub(crate) fn none() -> SharedPinger {
        SharedPinger(Arc::new(|_| Box::pin(async { None })))
    }

    fn ping(&self, addr: Ipv4Addr) -> PingFuture {
        (self.0)(addr)
    }
}

impl fmt::Debug for SharedPinger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedPinger")
    }
}

/// A pinger for tests. It answers each address it was given with its round-trip time, after
/// `delay`, and every other address with `None`. It counts the pings. It never touches the
/// network.
#[derive(Debug, Clone, Default)]
pub struct FakePinger {
    answers: Vec<(Ipv4Addr, Duration)>,
    /// Pinging one of these panics, as a bug in a pinger would.
    panics: Vec<Ipv4Addr>,
    delay: Duration,
    pings: Arc<AtomicUsize>,
}

impl FakePinger {
    /// A pinger that answers after `delay`.
    pub fn new(delay: Duration) -> FakePinger {
        FakePinger {
            delay,
            ..FakePinger::default()
        }
    }

    /// `addr` answers with `rtt`.
    pub fn answer(mut self, addr: Ipv4Addr, rtt: Duration) -> FakePinger {
        self.answers.push((addr, rtt));
        self
    }

    /// Pinging `addr` panics, after `delay`.
    pub fn panic_on(mut self, addr: Ipv4Addr) -> FakePinger {
        self.panics.push(addr);
        self
    }

    /// How many pings started so far, by this pinger and its clones.
    pub fn pings(&self) -> usize {
        self.pings.load(Ordering::SeqCst)
    }
}

impl Pinger for FakePinger {
    async fn ping(&self, addr: Ipv4Addr) -> Option<Duration> {
        self.pings.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        assert!(!self.panics.contains(&addr), "FakePinger panics on {addr}, as asked");
        self.answers
            .iter()
            .find(|(a, _)| *a == addr)
            .map(|&(_, rtt)| rtt)
    }
}

/// Holds one of the `IN_FLIGHT` places while it lives: in a `Job`, in its task, then in its
/// `Done` until the loop has answered. A task that is dropped or panics gives its place back.
#[derive(Debug)]
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A measurement to run, from a request on `path` of the client state `client`.
#[derive(Debug)]
pub(crate) struct Job {
    pub(crate) id: u16,
    pub(crate) addr: Ipv4Addr,
    pub(crate) path: u8,
    pub(crate) client: u64,
    pinger: SharedPinger,
    slot: Slot,
}

impl Job {
    /// Measures, then sends the result to the loop. Run it as a task of its own.
    pub(crate) async fn run(self, done: mpsc::Sender<Done>) {
        let rtt = self.pinger.ping(self.addr).await;
        let result = self.finish(rtt);
        // The channel has room for every place; it fails only when the loop has stopped.
        let _ = done.try_send(result);
    }

    /// The result of this job: `rtt`, or `None` when no answer came.
    pub(crate) fn finish(self, rtt: Option<Duration>) -> Done {
        Done {
            id: self.id,
            path: self.path,
            client: self.client,
            rtt,
            _slot: self.slot,
        }
    }
}

/// Takes the finished measuring tasks out of `tasks`, so the set holds only running ones. A
/// task that panicked is logged; its place was given back as it unwound (`Slot`). Returns how
/// many panicked.
pub(crate) fn reap(tasks: &mut JoinSet<()>) -> usize {
    let mut panicked = 0;
    while let Some(ended) = tasks.try_join_next() {
        if ended_in_panic(ended) {
            panicked += 1;
        }
    }
    panicked
}

/// How a measuring task ended: true, and logged, when it panicked.
pub(crate) fn ended_in_panic(ended: Result<(), JoinError>) -> bool {
    match ended {
        Err(e) if e.is_panic() => {
            warn!("a measurement panicked; it gets no answer");
            true
        }
        _ => false,
    }
}

/// A finished measurement, for the upload loop to answer.
#[derive(Debug)]
pub(crate) struct Done {
    pub(crate) id: u16,
    pub(crate) path: u8,
    pub(crate) client: u64,
    pub(crate) rtt: Option<Duration>,
    _slot: Slot,
}

impl Done {
    /// The round-trip time in microseconds, as `MeasureResult` carries it. A time too long for
    /// the field is sent as its largest value.
    pub(crate) fn rtt_us(&self) -> Option<u32> {
        self.rtt
            .map(|rtt| u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX))
    }
}

/// Which requests may start a measurement. The upload loop starts the admitted ones
/// (`take_jobs`).
pub(crate) struct Measure {
    pinger: SharedPinger,
    /// When the last `PER_SECOND` measurements started; `next` is the oldest.
    started: [Option<Instant>; PER_SECOND],
    next: usize,
    /// How many places are taken (`Slot`).
    in_flight: Arc<AtomicUsize>,
    /// Admitted, not started yet. At most `IN_FLIGHT`.
    jobs: Vec<Job>,
}

/// Why a request was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The address is one the tunnel never carries.
    Blocked,
    /// `PER_SECOND` measurements started in the last second.
    RateLimit,
    /// `IN_FLIGHT` measurements are running.
    Busy,
}

impl Measure {
    pub(crate) fn new(pinger: SharedPinger) -> Measure {
        Measure {
            pinger,
            started: [None; PER_SECOND],
            next: 0,
            in_flight: Arc::new(AtomicUsize::new(0)),
            jobs: Vec::with_capacity(IN_FLIGHT),
        }
    }

    /// A request for `addr` with `id`, on `path` of client state `client`, at `now`. When it
    /// is admitted, a job waits in `take_jobs`.
    pub(crate) fn request(
        &mut self,
        id: u16,
        addr: Ipv4Addr,
        path: u8,
        client: u64,
        now: Instant,
    ) -> Result<(), Refused> {
        if is_never_tunnelled(addr) {
            return Err(Refused::Blocked);
        }
        if self.in_flight.load(Ordering::SeqCst) >= IN_FLIGHT {
            return Err(Refused::Busy);
        }
        // A clock that went back counts as no time passed.
        if self.started[self.next]
            .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(1))
        {
            return Err(Refused::RateLimit);
        }
        self.started[self.next] = Some(now);
        self.next = (self.next + 1) % PER_SECOND;
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        self.jobs.push(Job {
            id,
            addr,
            path,
            client,
            pinger: self.pinger.clone(),
            slot: Slot(self.in_flight.clone()),
        });
        Ok(())
    }

    /// True when admitted jobs wait to start.
    pub(crate) fn has_jobs(&self) -> bool {
        !self.jobs.is_empty()
    }

    /// The admitted jobs, to start now.
    pub(crate) fn take_jobs(&mut self) -> std::vec::Drain<'_, Job> {
        self.jobs.drain(..)
    }

    /// How many places are taken.
    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }
}

#[cfg(target_os = "linux")]
pub use icmp::IcmpPinger;

/// Pings with a Linux ping socket: `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`. It needs no
/// extra rights, only the process's group in `net.ipv4.ping_group_range` (the install script
/// sets it). The kernel fills in the echo's id and checksum, and gives this socket only the
/// replies to its own echoes.
#[cfg(target_os = "linux")]
mod icmp {
    use std::io::{self, IoSliceMut};
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use linkfuse_wire::session::fill_random;
    use nix::sys::socket::{
        AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn,
        recvmsg, setsockopt, socket, sockopt,
    };
    use nix::sys::time::TimeSpec;
    use tokio::io::Interest;
    use tokio::net::UdpSocket;
    use tokio::time::Instant;
    use tracing::{debug, warn};

    use super::Pinger;

    /// Echoes per measurement; the best time counts.
    const ECHOES: usize = 3;
    /// How long the replies are waited for, from the first echo.
    const TIMEOUT: Duration = Duration::from_secs(1);
    const ECHO_REQUEST: u8 = 8;
    const ECHO_REPLY: u8 = 0;
    /// Bytes of data in an echo: random for each measurement, and checked in the replies.
    const PAYLOAD_LEN: usize = 8;
    type Payload = [u8; PAYLOAD_LEN];

    /// Pings with three echoes at once and takes the best time; waits at most 1 s.
    #[derive(Debug, Default)]
    pub struct IcmpPinger {
        /// True once the warning about the ping socket was logged: it comes once only.
        warned: AtomicBool,
    }

    impl IcmpPinger {
        pub fn new() -> IcmpPinger {
            IcmpPinger::default()
        }

        /// Logs that no ping socket could be opened: a warning the first time, then at debug
        /// level. True when it warned.
        fn cannot_open(&self, e: &io::Error) -> bool {
            if self.warned.swap(true, Ordering::Relaxed) {
                debug!(error = %e, "could not open a ping socket");
                return false;
            }
            warn!(
                error = %e,
                "could not open a ping socket, so round-trip times for the PC are not \
                 measured. The server's group must be in net.ipv4.ping_group_range. The install \
                 script sets only an empty range: widen another one yourself, as docs/server.md says"
            );
            true
        }
    }

    impl Pinger for IcmpPinger {
        async fn ping(&self, addr: Ipv4Addr) -> Option<Duration> {
            let Some(payload) = new_payload() else {
                debug!("no random data for a measurement");
                return None;
            };
            let sock = match open() {
                Ok(sock) => sock,
                Err(e) => {
                    self.cannot_open(&e);
                    return None;
                }
            };
            match echoes(&sock, addr, &payload).await {
                Ok(best) => best,
                Err(e) => {
                    debug!(error = %e, "a measurement failed");
                    None
                }
            }
        }
    }

    /// The data for one measurement's echoes. A late reply to an earlier measurement, or to
    /// another program's echo, does not match it.
    fn new_payload() -> Option<Payload> {
        let mut payload = [0u8; PAYLOAD_LEN];
        fill_random(&mut payload).then_some(payload)
    }

    /// A ping socket (`SOCK_DGRAM`, ICMP): the kernel sets the echo's id and checksum, and gives
    /// it only the replies to its own id. Tokio's UDP socket carries it: it only sends and
    /// receives datagrams with an IPv4 address, which a ping socket takes the same way. The
    /// kernel notes when each reply came (`SO_TIMESTAMPNS`).
    fn open() -> io::Result<UdpSocket> {
        let fd: OwnedFd = socket(
            AddressFamily::Inet,
            SockType::Datagram,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            SockProtocol::Icmp,
        )?;
        setsockopt(&fd, sockopt::ReceiveTimestampns, &true)?;
        UdpSocket::from_std(std::net::UdpSocket::from(fd))
    }

    /// When an echo went out: on the task's clock, and on the wall clock that the kernel's
    /// receive times use.
    #[derive(Debug, Clone, Copy)]
    struct Sent {
        at: Instant,
        wall: SystemTime,
    }

    impl Sent {
        fn now() -> Sent {
            Sent {
                at: Instant::now(),
                wall: SystemTime::now(),
            }
        }
    }

    /// The round-trip time of an echo sent at `sent`, whose reply the kernel got at `kernel`
    /// and this task saw at `seen`. The kernel's time leaves out how long the task waited to
    /// run (the upload loop shares its thread). Without it, or when the wall clock stepped,
    /// the task's own time counts: the kernel's time is never later than that.
    fn rtt(sent: &Sent, kernel: Option<SystemTime>, seen: Instant) -> Duration {
        let task = seen.saturating_duration_since(sent.at);
        kernel
            .and_then(|at| at.duration_since(sent.wall).ok())
            .map_or(task, |k| k.min(task))
    }

    /// Sends `ECHOES` echoes to `addr` and waits for their replies, at most `TIMEOUT`. The best
    /// round-trip time, or `None` when no reply came.
    async fn echoes(
        sock: &UdpSocket,
        addr: Ipv4Addr,
        payload: &Payload,
    ) -> io::Result<Option<Duration>> {
        let to = SocketAddrV4::new(addr, 0);
        let deadline = Instant::now() + TIMEOUT;
        let mut sent: [Option<Sent>; ECHOES] = [None; ECHOES];
        for (seq, at) in (1u16..).zip(sent.iter_mut()) {
            *at = Some(send(sock, &request(seq, payload), to).await?);
        }
        let mut best: Option<Duration> = None;
        let mut buf = [0u8; 64];
        while sent.iter().any(Option::is_some) {
            let Ok(received) = tokio::time::timeout_at(deadline, recv(sock, &mut buf)).await
            else {
                break;
            };
            let received = received?;
            let seen = Instant::now();
            if received.from != Some(addr) {
                continue;
            }
            let Some(seq) = reply_seq(buf.get(..received.len).unwrap_or_default(), payload) else {
                continue;
            };
            // Each echo counts once: a copy of a reply finds its place empty.
            let Some(at) = usize::from(seq)
                .checked_sub(1)
                .and_then(|i| sent.get_mut(i))
                .and_then(Option::take)
            else {
                continue;
            };
            let rtt = rtt(&at, received.at, seen);
            best = Some(best.map_or(rtt, |b| b.min(rtt)));
        }
        Ok(best)
    }

    /// Sends one echo. The time is taken right before the send itself, after any wait for room.
    async fn send(sock: &UdpSocket, packet: &[u8], to: SocketAddrV4) -> io::Result<Sent> {
        loop {
            sock.writable().await?;
            let at = Sent::now();
            match sock.try_send_to(packet, to.into()) {
                Ok(_) => return Ok(at),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// A datagram received on the ping socket.
    struct Received {
        len: usize,
        from: Option<Ipv4Addr>,
        /// When the kernel got it, if it said.
        at: Option<SystemTime>,
    }

    async fn recv(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<Received> {
        let fd = sock.as_raw_fd();
        loop {
            sock.readable().await?;
            match sock.try_io(Interest::READABLE, || recv_now(fd, &mut *buf)) {
                Ok(received) => return Ok(received),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// One `recvmsg` on the ping socket, with the kernel's receive time.
    fn recv_now(fd: RawFd, buf: &mut [u8]) -> io::Result<Received> {
        let mut cmsgs = nix::cmsg_space!(TimeSpec);
        let mut iov = [IoSliceMut::new(buf)];
        let msg = recvmsg::<SockaddrIn>(fd, &mut iov, Some(&mut cmsgs), MsgFlags::empty())?;
        let mut at = None;
        for cmsg in msg.cmsgs()? {
            if let ControlMessageOwned::ScmTimestampns(ts) = cmsg {
                at = wall_time(ts);
            }
        }
        Ok(Received {
            len: msg.bytes,
            from: msg.address.map(|a| a.ip()),
            at,
        })
    }

    fn wall_time(ts: TimeSpec) -> Option<SystemTime> {
        let secs = u64::try_from(ts.tv_sec()).ok()?;
        let nanos = u32::try_from(ts.tv_nsec()).ok()?;
        UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
    }

    /// An echo request with sequence number `seq`. The kernel sets the id and the checksum.
    fn request(seq: u16, payload: &Payload) -> [u8; 8 + PAYLOAD_LEN] {
        let mut m = [0u8; 8 + PAYLOAD_LEN];
        m[0] = ECHO_REQUEST;
        m[6..8].copy_from_slice(&seq.to_be_bytes());
        m[8..].copy_from_slice(payload);
        m
    }

    /// The sequence number of an echo reply to one of this measurement's requests.
    fn reply_seq(reply: &[u8], payload: &Payload) -> Option<u16> {
        let (header, data) = reply.split_first_chunk::<8>()?;
        if header[0] != ECHO_REPLY || header[1] != 0 || data != payload {
            return None;
        }
        Some(u16::from_be_bytes([header[6], header[7]]))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_reply_to_our_echo_gives_its_sequence_number() {
            let payload = *b"12345678";
            let mut reply = request(2, &payload);
            reply[0] = ECHO_REPLY;
            // The kernel's id and checksum do not matter.
            reply[2..6].copy_from_slice(&[0xAB, 0xCD, 0x12, 0x34]);
            assert_eq!(reply_seq(&reply, &payload), Some(2));
            // A request, another code, other data, or a cut reply is not ours.
            assert_eq!(reply_seq(&request(2, &payload), &payload), None);
            let mut other = reply;
            other[1] = 1;
            assert_eq!(reply_seq(&other, &payload), None);
            let mut other = reply;
            other[15] ^= 1;
            assert_eq!(reply_seq(&other, &payload), None);
            assert_eq!(reply_seq(&reply[..15], &payload), None);
            assert_eq!(reply_seq(&[], &payload), None);
            // The reply to another measurement (a late one, or another pinger's) is not ours.
            assert_eq!(reply_seq(&reply, b"87654321"), None);
        }

        #[test]
        fn each_measurement_has_its_own_payload() {
            let a = new_payload().expect("the random source works");
            let b = new_payload().expect("the random source works");
            assert_ne!(a, b);
        }

        #[test]
        fn the_kernels_receive_time_counts() {
            let sent = Sent::now();
            let ms = Duration::from_millis;
            // The task saw the reply only 30 ms after the send (it waited for the loop); the
            // kernel got it after 5 ms.
            let seen = sent.at + ms(30);
            assert_eq!(rtt(&sent, Some(sent.wall + ms(5)), seen), ms(5));
            // Without the kernel's time: the task's.
            assert_eq!(rtt(&sent, None, seen), ms(30));
            // A wall clock that stepped back or far forward: the task's time.
            assert_eq!(rtt(&sent, Some(sent.wall - ms(1_000)), seen), ms(30));
            assert_eq!(rtt(&sent, Some(sent.wall + ms(10_000)), seen), ms(30));
        }

        #[test]
        fn the_ping_socket_warning_comes_once() {
            let pinger = IcmpPinger::new();
            let denied = io::Error::from(io::ErrorKind::PermissionDenied);
            assert!(pinger.cannot_open(&denied));
            assert!(!pinger.cannot_open(&denied));
            assert!(!pinger.cannot_open(&denied));
        }
    }
}
