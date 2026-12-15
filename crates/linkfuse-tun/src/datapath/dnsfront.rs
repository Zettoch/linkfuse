//! The adapter's DNS server (198.18.0.2) on the packet path.
//!
//! - UDP questions come from the adapter reader through a bounded queue ([`DNS_QUEUE`]) to a
//!   small pool of tasks ([`dns_pool`]). Each is answered by [`DnsService::answer`] and sent back
//!   as an IPv4/UDP packet from 198.18.0.2 port 53. A reply that doesn't fit the adapter's MTU,
//!   or the size the asker said it takes, is cut to its question with TC set: Windows then asks
//!   again over TCP.
//! - TCP questions reach the TCP/IP stack like any connection; [`serve_dns_tcp`] answers them.
//! - [`TunnelDns`] asks 1.1.1.1 and 8.8.8.8 through the tunnel, from 198.18.0.2.
//!
//! The asking program is looked up only while the rules list apps. Most programs use the
//! Windows resolver, so their questions come from the DNS Client service (`svchost.exe`); that
//! asker counts as unknown, and an unknown asker is not listed. So per-app rules decide a
//! program's connections, while DNS for programs that use the Windows resolver follows the
//! domain list. To have a listed program's lookups go through the tunnel too, list its domains.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use linkfuse_core::LinkTable;
use linkfuse_core::link::FlowKind;
use linkfuse_core::procinfo::Proto;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use super::TunnelSend;
use super::lookup::LookupQueue;
use crate::dns::wire::{self, FLAG_QR, FLAG_TC, HEADER_LEN, Section, rcode};
use crate::dns::{ADAPTER_DNS, DnsService, LinkDns, MAX_IN_FLIGHT, TunnelUpstream, UpstreamFuture};

/// UDP questions waiting for an answer. More are dropped (Windows asks again).
pub(crate) const DNS_QUEUE: usize = 512;
/// Tasks answering UDP questions at once. Most answers come from the cache or within
/// milliseconds; the slow ones wait for an upstream at most `ANSWER_BUDGET`.
pub(crate) const DNS_WORKERS: usize = 32;
/// The longest a DNS question waits for its program's name. Then it is answered without it.
pub(crate) const APP_WAIT: Duration = Duration::from_millis(50);
/// The Windows DNS Client service's program: it asks on behalf of almost every program.
const WINDOWS_DNS_CLIENT: &str = "svchost.exe";
/// The largest DNS message taken over TCP.
pub(crate) const TCP_DNS_MESSAGE_MAX: usize = 4096;
/// Most questions answered on one TCP connection.
pub(crate) const TCP_DNS_QUERIES_MAX: usize = 16;
/// A TCP DNS connection is closed after this long without a whole question.
pub(crate) const TCP_DNS_IDLE: Duration = Duration::from_secs(10);
/// Most questions the tunnel DNS waits on at once (one per answer being worked on).
pub(crate) const TUNNEL_DNS_WAITERS_MAX: usize = MAX_IN_FLIGHT;

/// IPv4 and UDP headers.
const UDP_V4_OVERHEAD: usize = 28;
/// What every DNS client takes over UDP (RFC 1035), also the least an EDNS size counts as.
const DNS_UDP_MIN: usize = 512;
const HOP_LIMIT: u8 = 64;

/// The link a direct question goes out on, and its DNS servers.
pub(crate) type LinkFn = Box<dyn Fn() -> Option<LinkDns> + Send + Sync>;

/// The link the scheduler picks for a new UDP flow over IPv4, as [`LinkDns`].
pub(crate) fn link_dns(table: &LinkTable) -> Option<LinkDns> {
    let link = table.pick_kind(FlowKind::Udp, true, false, &[])?;
    Some(LinkDns { local: link.addrs().v4?, servers: link.dns_servers() })
}

/// Answers the questions sent to the adapter's DNS server.
pub(crate) struct DnsFront {
    pub(crate) service: DnsService,
    pub(crate) link: LinkFn,
    pub(crate) lookups: LookupQueue,
    /// The adapter's MTU: UDP replies must fit it.
    pub(crate) mtu: u16,
}

impl std::fmt::Debug for DnsFront {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsFront").field("mtu", &self.mtu).finish_non_exhaustive()
    }
}

impl DnsFront {
    /// The reply to one DNS message: by the service over the chosen link, or SERVFAIL when no
    /// link can carry it. Empty when there is nothing to answer.
    pub(crate) async fn answer(&self, query: &[u8], app: Option<&str>) -> Vec<u8> {
        match (self.link)() {
            Some(link) => self.service.answer(query, &link, app).await,
            None => servfail(query),
        }
    }

    /// The program that asks from `from`, when it can matter: only while the rules list apps
    /// (else no table read and no wait), and never the Windows DNS Client service
    /// (`svchost.exe`), which asks for almost every program: it counts as unknown.
    pub(crate) async fn asker(&self, proto: Proto, from: SocketAddrV4) -> Option<String> {
        if !self.service.uses_apps() {
            return None;
        }
        self.lookups.app_of(proto, from, APP_WAIT).await.filter(|app| app != WINDOWS_DNS_CLIENT)
    }

    /// Serves one DNS-over-TCP connection from `from` (the asker's address, for its program).
    pub(crate) async fn serve_tcp<S: AsyncRead + AsyncWrite + Unpin>(self: Arc<Self>, stream: S, from: Option<SocketAddrV4>) {
        let app = match from {
            Some(from) => self.asker(Proto::Tcp, from).await,
            None => None,
        };
        serve_dns_tcp(stream, |query| {
            let (front, app) = (self.clone(), app.clone());
            async move { front.answer(&query, app.as_deref()).await }
        })
        .await;
    }

    /// The reply packet for one captured UDP question to 198.18.0.2 port 53, or `None`.
    pub(crate) async fn udp(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        let (from, query) = udp_question(pkt)?;
        let app = self.asker(Proto::Udp, from).await;
        let reply = self.answer(query, app.as_deref()).await;
        if reply.is_empty() {
            return None;
        }
        dns_reply_packet(from, query, &reply, self.mtu)
    }
}

/// SERVFAIL for `query`, or nothing if it isn't a question.
fn servfail(query: &[u8]) -> Vec<u8> {
    match wire::header(query) {
        Some(h) if h.flags & FLAG_QR == 0 => {
            let end = wire::question(query).ok().map(|q| q.end);
            wire::error_reply(query, end, rcode::SERVFAIL)
        }
        _ => Vec::new(),
    }
}

/// The asker and the DNS message of a UDP packet to 198.18.0.2 port 53.
pub(crate) fn udp_question(pkt: &[u8]) -> Option<(SocketAddrV4, &[u8])> {
    let s = SlicedPacket::from_ip(pkt).ok()?;
    let Some(NetSlice::Ipv4(ip)) = &s.net else { return None };
    let Some(TransportSlice::Udp(udp)) = &s.transport else { return None };
    let h = ip.header();
    if ip.is_payload_fragmented() || h.destination_addr() != ADAPTER_DNS || udp.destination_port() != 53 {
        return None;
    }
    Some((SocketAddrV4::new(h.source_addr(), udp.source_port()), udp.payload()))
}

/// An IPv4/UDP packet with checksums.
pub(crate) fn udp_packet(from: SocketAddrV4, to: SocketAddrV4, payload: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(UDP_V4_OVERHEAD + payload.len());
    PacketBuilder::ipv4(from.ip().octets(), to.ip().octets(), HOP_LIMIT)
        .udp(from.port(), to.port())
        .write(&mut out, payload)
        .ok()?;
    Some(out)
}

/// How big a UDP reply the asker of `query` takes: 512 bytes, or its EDNS size if larger.
pub(crate) fn client_udp_limit(query: &[u8]) -> usize {
    let Ok(msg) = wire::parse_message(query) else { return DNS_UDP_MIN };
    msg.records
        .iter()
        .find(|r| r.section == Section::Additional && r.rtype == wire::TYPE_OPT)
        .map_or(DNS_UDP_MIN, |opt| usize::from(opt.class).max(DNS_UDP_MIN))
}

/// `reply` cut to its header and question, with TC set and no records: "ask again over TCP".
pub(crate) fn truncated(reply: &[u8]) -> Vec<u8> {
    let Some(h) = wire::header(reply) else { return Vec::new() };
    let end = if h.qd == 1 { wire::question(reply).ok().map_or(HEADER_LEN, |q| q.end) } else { HEADER_LEN };
    let mut out = reply.get(..end).unwrap_or_default().to_vec();
    let qd = u16::from(end > HEADER_LEN);
    let flags = h.flags | FLAG_TC;
    if let Some(head) = out.get_mut(2..HEADER_LEN) {
        head[..2].copy_from_slice(&flags.to_be_bytes());
        head[2..4].copy_from_slice(&qd.to_be_bytes());
        head[4..].fill(0);
    }
    out
}

/// The packet that carries `reply` (to `query`) back to `to`, from 198.18.0.2 port 53. A reply
/// larger than the MTU or the asker's limit is cut ([`truncated`]).
pub(crate) fn dns_reply_packet(to: SocketAddrV4, query: &[u8], reply: &[u8], mtu: u16) -> Option<Vec<u8>> {
    let limit = usize::from(mtu).saturating_sub(UDP_V4_OVERHEAD).min(client_udp_limit(query));
    let cut;
    let body = if reply.len() > limit {
        cut = truncated(reply);
        &cut[..]
    } else {
        reply
    };
    udp_packet(SocketAddrV4::new(ADAPTER_DNS, 53), to, body)
}

/// Answers UDP questions from `questions` with `workers` tasks; replies go to `replies` (the
/// adapter writer). Ends when the questions channel closes.
pub(crate) async fn dns_pool(
    front: Arc<DnsFront>,
    questions: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
    workers: usize,
) {
    let questions = Arc::new(tokio::sync::Mutex::new(questions));
    let mut running = JoinSet::new();
    for _ in 0..workers.max(1) {
        let (front, questions, replies) = (front.clone(), questions.clone(), replies.clone());
        running.spawn(async move {
            loop {
                let Some(pkt) = questions.lock().await.recv().await else { return };
                if let Some(reply) = front.udp(&pkt).await
                    && replies.send(reply).await.is_err()
                {
                    return;
                }
            }
        });
    }
    while let Some(ended) = running.join_next().await {
        if let Err(e) = ended
            && e.is_panic()
        {
            tracing::warn!("a DNS worker stopped after a panic; the others go on");
        }
    }
}

/// Serves one DNS-over-TCP connection: each message is a 2-byte length and the message (at
/// most [`TCP_DNS_MESSAGE_MAX`]); at most [`TCP_DNS_QUERIES_MAX`] questions, and closed after
/// [`TCP_DNS_IDLE`] without a whole question. An empty answer is not sent.
pub(crate) async fn serve_dns_tcp<S, F, Fut>(mut stream: S, mut answer: F)
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Vec<u8>>,
{
    for _ in 0..TCP_DNS_QUERIES_MAX {
        let len = match tokio::time::timeout(TCP_DNS_IDLE, stream.read_u16()).await {
            Ok(Ok(n)) => usize::from(n),
            _ => return,
        };
        if len == 0 || len > TCP_DNS_MESSAGE_MAX {
            return;
        }
        let mut msg = vec![0u8; len];
        if !matches!(tokio::time::timeout(TCP_DNS_IDLE, stream.read_exact(&mut msg)).await, Ok(Ok(_))) {
            return;
        }
        let reply = answer(msg).await;
        if reply.is_empty() {
            continue;
        }
        let Ok(n) = u16::try_from(reply.len()) else { return };
        let mut out = Vec::with_capacity(2 + reply.len());
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(&reply);
        if stream.write_all(&out).await.is_err() {
            return;
        }
    }
    let _ = stream.shutdown().await;
}

/// One question waiting for its answer from the tunnel.
struct Waiter {
    server: Ipv4Addr,
    /// The question's DNS id: a reply with another id (a late answer to an older question
    /// that used the same port) is ignored.
    id: [u8; 2],
    reply: oneshot::Sender<Vec<u8>>,
}

type Waiters = Arc<Mutex<HashMap<u16, Waiter>>>;

/// Asks DNS servers through the tunnel: an IPv4/UDP packet from 198.18.0.2 and a new random
/// port per question. Only a reply from that server's port 53 to that port is taken; the
/// adapter's downstream hands every packet for 198.18.0.2 to [`TunnelDns::deliver`].
pub(crate) struct TunnelDns {
    waiters: Waiters,
    tunnel: Arc<dyn TunnelSend>,
}

impl std::fmt::Debug for TunnelDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelDns").field("waiting", &self.waiting()).finish_non_exhaustive()
    }
}

/// Removes a waiter when its question ends, however it ends.
struct WaiterGuard {
    waiters: Waiters,
    port: u16,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.port);
    }
}

/// The lowest port a tunnel question uses (the dynamic range).
const PORT_FIRST: u16 = 49_152;

/// A random port from the dynamic range.
fn random_port() -> u16 {
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    // RandomState is seeded from the system's random source.
    let r = std::collections::hash_map::RandomState::new().hash_one((n, std::time::SystemTime::now()));
    PORT_FIRST + (r % u64::from(u16::MAX - PORT_FIRST + 1)) as u16
}

impl TunnelDns {
    pub(crate) fn new(tunnel: Arc<dyn TunnelSend>) -> TunnelDns {
        TunnelDns { waiters: Arc::default(), tunnel }
    }

    /// How many questions wait for an answer.
    pub(crate) fn waiting(&self) -> usize {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Takes a packet from the tunnel for 198.18.0.2. `true` if it answered a waiting question;
    /// anything else is dropped.
    pub(crate) fn deliver(&self, pkt: &[u8]) -> bool {
        let Ok(s) = SlicedPacket::from_ip(pkt) else { return false };
        let Some(NetSlice::Ipv4(ip)) = &s.net else { return false };
        let Some(TransportSlice::Udp(udp)) = &s.transport else { return false };
        let h = ip.header();
        if ip.is_payload_fragmented() || h.destination_addr() != ADAPTER_DNS || udp.source_port() != 53 {
            return false;
        }
        let payload = udp.payload();
        let Some(id) = payload.get(..2) else { return false };
        let mut waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        match waiters.entry(udp.destination_port()) {
            Entry::Occupied(w) if w.get().server == h.source_addr() && w.get().id == id => {
                w.remove().reply.send(payload.to_vec()).is_ok()
            }
            _ => false,
        }
    }

    /// Registers a question with DNS id `id` to `server` on a free random port.
    fn register(&self, server: Ipv4Addr, id: [u8; 2]) -> io::Result<(WaiterGuard, oneshot::Receiver<Vec<u8>>)> {
        let mut waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        if waiters.len() >= TUNNEL_DNS_WAITERS_MAX {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "too many DNS questions in the tunnel"));
        }
        for _ in 0..16 {
            let port = random_port();
            if let Entry::Vacant(v) = waiters.entry(port) {
                let (tx, rx) = oneshot::channel();
                v.insert(Waiter { server, id, reply: tx });
                return Ok((WaiterGuard { waiters: self.waiters.clone(), port }, rx));
            }
        }
        Err(io::Error::new(io::ErrorKind::AddrInUse, "no free port for a DNS question"))
    }
}

impl TunnelUpstream for TunnelDns {
    fn query<'a>(&'a self, server: Ipv4Addr, query: &'a [u8], timeout: Duration) -> UpstreamFuture<'a> {
        Box::pin(async move {
            let id = query
                .get(..2)
                .and_then(|b| <[u8; 2]>::try_from(b).ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DNS question too short"))?;
            let (guard, answer) = self.register(server, id)?;
            let from = SocketAddrV4::new(ADAPTER_DNS, guard.port);
            let pkt = udp_packet(from, SocketAddrV4::new(server, 53), query)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DNS question too big"))?;
            // The resolver's own question belongs to no flow: no special treatment.
            let treatment = linkfuse_core::Treatment::default();
            self.tunnel.send(&pkt, treatment).map_err(|e| io::Error::new(io::ErrorKind::NotConnected, e))?;
            let reply = tokio::time::timeout(timeout, answer).await;
            drop(guard);
            match reply {
                Ok(Ok(reply)) => Ok(reply),
                Ok(Err(_)) => Err(io::Error::other("the DNS question was dropped")),
                Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
            }
        })
    }
}
