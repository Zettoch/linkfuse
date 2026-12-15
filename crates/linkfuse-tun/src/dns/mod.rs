//! The DNS resolver on the LinkFuse adapter, for the tunnel's domain rules.
//!
//! While the tunnel is configured, the adapter's DNS server is [`ADAPTER_DNS`] (inside the
//! adapter's own subnet), and LinkFuse answers it with [`DnsService::answer`]. That way it
//! learns which name a program looked up for each address ([`DomainTable`]), so a new flow to
//! that address can be matched to a domain rule.
//!
//! Where a question goes:
//! - mode off, the tunnel not up, a name or asking program that the rules keep direct, or a
//!   name of the local network ([`is_local_name`]: one label, `.local`, `.lan`, `.home.arpa`,
//!   `.internal`, the reverse zones of private and local ranges): the DNS servers of the link
//!   that carries the question (as Windows would ask them), sent from that link's address. A
//!   link without DNS servers asks 1.1.1.1 over that link.
//! - every other question: 1.1.1.1, then 8.8.8.8, through the tunnel, so the answers fit the
//!   server's location. If both fail, the link's DNS servers are asked, so DNS keeps working
//!   when the tunnel breaks (fail-open). The whole answer takes at most [`ANSWER_BUDGET`].
//!
//! The asking program is often unknown: programs that use the Windows resolver ask through the
//! DNS Client service, which counts as unknown, and an unknown asker is not listed. So per-app
//! rules decide connections, while DNS for those programs follows the domain list.
//!
//! Answers are cached for their TTL (at most an hour, at most [`CACHE_MAX`] answers); failed
//! answers are not cached, negative ones for at most [`NEGATIVE_TTL_MAX`].
//!
//! Browsers' encrypted DNS (DoH) would hide the names. While the rules have domains, the names
//! of the well-known public DoH services, and Firefox's canary name, get NXDOMAIN, which makes
//! browsers use the system's DNS. [`is_doh_endpoint`] lists those services' addresses, so the
//! splitter can also refuse programs' connections to them on ports 443 and 853.

pub mod wire;

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use linkfuse_core::config::TunnelMode;
use linkfuse_core::tunnel_rules::{LiveRules, TunnelRules};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use self::wire::{CLASS_IN, FLAG_QR, FLAG_TC, MAX_ANSWER, MAX_QUERY, Message, Name, Question, Section, rcode};

/// The adapter's DNS server address, inside its own /30. LinkFuse answers it.
pub const ADAPTER_DNS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
/// Public resolvers asked through the tunnel, in order.
pub const TUNNEL_UPSTREAMS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
/// Asked over a link that has no DNS servers of its own.
pub const LINK_FALLBACK_DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// How long one tunnel resolver gets to answer.
pub const TUNNEL_TRY: Duration = Duration::from_secs(1);
/// How long one of the link's DNS servers gets to answer.
pub const DIRECT_TRY: Duration = Duration::from_millis(1500);
/// The longest an answer takes, all tries together.
pub const ANSWER_BUDGET: Duration = Duration::from_secs(3);
/// A try with less time left than this is skipped.
const MIN_TRY: Duration = Duration::from_millis(50);
/// Most DNS servers of a link that are tried.
const MAX_LINK_SERVERS: usize = 3;

/// Most cached answers.
pub const CACHE_MAX: usize = 4096;
/// Longest time an answer is cached.
pub const CACHE_TTL_MAX: Duration = Duration::from_secs(3600);
/// Longest time a negative answer (no such name, or no address of that type) is cached.
pub const NEGATIVE_TTL_MAX: Duration = Duration::from_secs(30);

/// Most names in the domain table, over all addresses.
pub const DOMAIN_TABLE_MAX: usize = 4096;
/// Most names kept for one address.
pub const NAMES_PER_IP: usize = 8;
/// Most answers being worked on at once. One more gets REFUSED at once.
pub const MAX_IN_FLIGHT: usize = 256;
/// The largest EDNS UDP answer size asked of an upstream server (the DNS Flag Day 2020 value:
/// fits one packet on almost every path).
pub const UPSTREAM_EDNS_MAX: u16 = 1232;
/// Shortest time an address is kept in the domain table, even if its TTL is shorter (programs
/// often connect a bit after the TTL ran out).
pub const DOMAIN_TTL_MIN: Duration = Duration::from_secs(30);
/// Longest time an address is kept in the domain table, and how long a listed name is kept
/// (whatever its TTL).
pub const DOMAIN_TTL_MAX: Duration = Duration::from_secs(3600);

/// Longest CNAME chain followed in an answer.
const MAX_CHAIN: usize = 8;

/// The names of the well-known public DoH services. Their subdomains count too.
const DOH_NAMES: [&str; 10] = [
    "dns.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "dns.nextdns.io",
    "dns.adguard-dns.com",
];
/// Firefox turns its automatic DoH off when this name does not exist.
const FIREFOX_CANARY: &str = "use-application-dns.net";

/// The addresses of the well-known public DoH services (Google, Cloudflare and its filtering
/// variants, Quad9 and its variants, OpenDNS, AdGuard).
const DOH_V4: [Ipv4Addr; 18] = [
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(149, 112, 112, 112),
    Ipv4Addr::new(208, 67, 222, 222),
    Ipv4Addr::new(208, 67, 220, 220),
    Ipv4Addr::new(1, 1, 1, 2),
    Ipv4Addr::new(1, 1, 1, 3),
    Ipv4Addr::new(1, 0, 0, 2),
    Ipv4Addr::new(1, 0, 0, 3),
    Ipv4Addr::new(9, 9, 9, 10),
    Ipv4Addr::new(9, 9, 9, 11),
    Ipv4Addr::new(149, 112, 112, 10),
    Ipv4Addr::new(149, 112, 112, 11),
    Ipv4Addr::new(94, 140, 14, 14),
    Ipv4Addr::new(94, 140, 15, 15),
];
const DOH_V6: [Ipv6Addr; 18] = [
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
    Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe),
    Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x9),
    Ipv6Addr::new(0x2620, 0x119, 0x35, 0, 0, 0, 0, 0x35),
    Ipv6Addr::new(0x2620, 0x119, 0x53, 0, 0, 0, 0, 0x53),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1112),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1002),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1113),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1003),
    Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x10),
    Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0xfe, 0x10),
    Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x11),
    Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0xfe, 0x11),
    Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0xad1, 0xff),
    Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0xad2, 0xff),
];

/// Whether `ip:port` is a well-known public DoH or DNS-over-TLS service (ports 443 and 853).
/// While the rules have domains, programs' connections there should be refused so that they
/// fall back to the system's DNS. LinkFuse's own DNS questions use port 53 and don't count.
pub fn is_doh_endpoint(ip: IpAddr, port: u16) -> bool {
    (port == 443 || port == 853) && is_doh_address(ip)
}

/// Whether `ip` is an address of a well-known public DoH or DNS-over-TLS service (any port).
pub fn is_doh_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => DOH_V4.contains(&v4),
        IpAddr::V6(v6) => DOH_V6.contains(&v6),
    }
}

/// Name endings that only the local network knows (RFC 6762, RFC 8375, and the common
/// home-router and company ones).
const LOCAL_SUFFIXES: [&str; 4] = ["local", "lan", "home.arpa", "internal"];

/// Whether a name (lower-case, no trailing dot) belongs to the local network: one label (a
/// printer, a NAS), a [`LOCAL_SUFFIXES`] ending, or the reverse zone of a local range:
/// `in-addr.arpa` for 10/8, 127/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, and
/// `ip6.arpa` for ::1, fe80::/10 and fc00::/7 ([`is_local_ip6_zone`]). Such questions always
/// go to the link's own DNS: the tunnel's resolver can't answer them, and they would tell the
/// server about the home network.
pub fn is_local_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if !name.contains('.') {
        return true;
    }
    if LOCAL_SUFFIXES.iter().any(|s| name == *s || name.strip_suffix(s).is_some_and(|before| before.ends_with('.'))) {
        return true;
    }
    if let Some(reversed) = name.strip_suffix(".ip6.arpa") {
        return is_local_ip6_zone(reversed);
    }
    let Some(reversed) = name.strip_suffix(".in-addr.arpa") else { return false };
    // The labels are the address backwards: the last one is its first byte.
    let mut bytes = reversed.rsplit('.').map(|label| label.parse::<u8>().ok());
    let Some(Some(first)) = bytes.next() else { return false };
    let second = bytes.next().flatten();
    match (first, second) {
        (10 | 127, _) => true,
        (172, Some(b)) => (16..=31).contains(&b),
        (192, Some(168)) | (169, Some(254)) => true,
        (100, Some(b)) => (64..=127).contains(&b),
        _ => false,
    }
}

/// Whether the labels before `ip6.arpa` (hex digits, the address backwards) name a local
/// IPv6 address or range: `::1` (all 32 digits), or a zone inside fe80::/10 (link-local) or
/// fc00::/7 (unique local), given by enough digits to tell.
fn is_local_ip6_zone(reversed: &str) -> bool {
    let mut nibbles = Vec::with_capacity(32);
    for label in reversed.rsplit('.') {
        let mut chars = label.chars();
        let (Some(c), None) = (chars.next(), chars.next()) else { return false };
        let Some(n) = c.to_digit(16) else { return false };
        if nibbles.len() == 32 {
            return false;
        }
        nibbles.push(n);
    }
    match nibbles.as_slice() {
        [0xf, 0xc | 0xd, ..] | [0xf, 0xe, 0x8..=0xb, ..] => true,
        [zeros @ .., 1] => nibbles.len() == 32 && zeros.iter().all(|n| *n == 0),
        _ => false,
    }
}

/// Whether a name (lower-case, no trailing dot) is refused while the rules have domains.
fn is_refused_name(name: &str) -> bool {
    DOH_NAMES.iter().chain(std::iter::once(&FIREFOX_CANARY)).any(|d| {
        name == *d || name.strip_suffix(d).is_some_and(|before| before.ends_with('.'))
    })
}

/// An upstream answer, or why there is none.
pub type UpstreamFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + 'a>>;

/// Asks a DNS server over one link, from that link's address. The real one is [`UdpDirect`].
pub trait DirectUpstream: Send + Sync {
    /// Sends `query` from `local` to `server` port 53 and returns the answer. Gives up after
    /// `timeout`.
    fn query<'a>(&'a self, local: Ipv4Addr, server: Ipv4Addr, query: &'a [u8], timeout: Duration) -> UpstreamFuture<'a>;
}

/// Asks a DNS server through the tunnel (raw IPv4/UDP packets to `server` port 53).
///
/// An implementation must use a new random local port for each question, and accept only a
/// reply from `server` port 53 to that port (the service also checks the id and the question).
pub trait TunnelUpstream: Send + Sync {
    fn query<'a>(&'a self, server: Ipv4Addr, query: &'a [u8], timeout: Duration) -> UpstreamFuture<'a>;
}

/// Whether the tunnel is up now (`TunnelState::Up`).
pub type TunnelUp = Arc<dyn Fn() -> bool + Send + Sync>;

/// The link that carries a question: its IPv4 address and its DNS servers (from
/// `Interface::dns`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkDns {
    pub local: Ipv4Addr,
    pub servers: Vec<IpAddr>,
}

impl LinkDns {
    /// The DNS servers that can be asked from the link's IPv4 address, at most
    /// [`MAX_LINK_SERVERS`]; 1.1.1.1 if there are none.
    fn usable_servers(&self) -> Vec<Ipv4Addr> {
        let mut out: Vec<Ipv4Addr> = self
            .servers
            .iter()
            .filter_map(|s| match s {
                IpAddr::V4(v) => Some(*v),
                IpAddr::V6(_) => None,
            })
            .filter(|v| !v.is_unspecified() && !v.is_loopback() && !v.is_multicast() && !v.is_broadcast() && *v != ADAPTER_DNS)
            .take(MAX_LINK_SERVERS)
            .collect();
        if out.is_empty() {
            out.push(LINK_FALLBACK_DNS);
        }
        out
    }
}

/// Which way a question went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Via {
    Direct,
    Tunnel,
}

/// One name of an address in the [`DomainTable`].
#[derive(Debug)]
struct Named {
    name: Arc<str>,
    expires: Instant,
    /// When it was last recorded (a counter: higher is newer). Also its key in `Names::order`.
    recorded: u64,
}

/// When the table is full, its expired names are cleaned up at most this often (a clean-up
/// looks at every name).
const PURGE_EVERY: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct Names {
    by_ip: HashMap<Ipv4Addr, Vec<Named>>,
    /// Every name held, by when it was recorded: oldest first.
    order: BTreeMap<u64, Ipv4Addr>,
    /// The names that were not kept when recorded, by when they were recorded: oldest first.
    /// They are the first to make room when the table is full.
    loose: BTreeMap<u64, Ipv4Addr>,
    next: u64,
    last_purge: Option<Instant>,
}

impl Names {
    fn total(&self) -> usize {
        self.order.len()
    }

    /// Removes the expired names of `ip`.
    fn drop_expired_of(&mut self, ip: Ipv4Addr, now: Instant) {
        let Some(list) = self.by_ip.get_mut(&ip) else { return };
        let (order, loose) = (&mut self.order, &mut self.loose);
        list.retain(|n| {
            let live = n.expires > now;
            if !live {
                order.remove(&n.recorded);
                loose.remove(&n.recorded);
            }
            live
        });
        if list.is_empty() {
            self.by_ip.remove(&ip);
        }
    }

    /// Removes the expired names of every address.
    fn drop_expired(&mut self, now: Instant) {
        let (order, loose) = (&mut self.order, &mut self.loose);
        self.by_ip.retain(|_, list| {
            list.retain(|n| {
                let live = n.expires > now;
                if !live {
                    order.remove(&n.recorded);
                    loose.remove(&n.recorded);
                }
                live
            });
            !list.is_empty()
        });
        self.last_purge = Some(now);
    }

    /// Removes the name recorded as `seq`.
    fn remove(&mut self, seq: u64) {
        self.loose.remove(&seq);
        let Some(ip) = self.order.remove(&seq) else { return };
        if let Some(list) = self.by_ip.get_mut(&ip) {
            list.retain(|n| n.recorded != seq);
            if list.is_empty() {
                self.by_ip.remove(&ip);
            }
        }
    }

    /// The name recorded as `seq` for `ip`.
    fn get(&self, seq: u64, ip: Ipv4Addr) -> Option<&Named> {
        self.by_ip.get(&ip).and_then(|list| list.iter().find(|n| n.recorded == seq))
    }

    /// Of `candidates` (oldest first), the one to drop: the first that is expired or that
    /// `keep` doesn't want kept, else the first.
    fn pick(&self, candidates: &[(u64, Ipv4Addr)], now: Instant, keep: &dyn Fn(&str) -> bool) -> Option<u64> {
        for (seq, ip) in candidates {
            if self.get(*seq, *ip).is_some_and(|n| n.expires <= now || !keep(&n.name)) {
                return Some(*seq);
            }
        }
        candidates.first().map(|(seq, _)| *seq)
    }

    /// Makes room for one more name in the table: expired names first (cleaned up at most once
    /// per [`PURGE_EVERY`]), then the oldest name that was not kept when recorded and that
    /// `keep` still doesn't want kept, and only when there is none the oldest name.
    ///
    /// A loose name that `keep` now wants kept (the rules changed) leaves the loose index for
    /// good, so each name is checked at most once: O(log n) per new name over time.
    fn make_room(&mut self, now: Instant, keep: &dyn Fn(&str) -> bool) {
        if self.total() < DOMAIN_TABLE_MAX {
            return;
        }
        if self.last_purge.is_none_or(|last| now.duration_since(last) >= PURGE_EVERY) {
            self.drop_expired(now);
        }
        while self.total() >= DOMAIN_TABLE_MAX {
            if let Some((&seq, &ip)) = self.loose.first_key_value() {
                match self.get(seq, ip) {
                    Some(n) if n.expires > now && keep(&n.name) => {
                        // Kept by the current rules: move it to the kept side.
                        self.loose.remove(&seq);
                    }
                    Some(_) => self.remove(seq),
                    None => {
                        self.loose.remove(&seq);
                    }
                }
            } else if let Some(&seq) = self.order.keys().next() {
                self.remove(seq);
            } else {
                return;
            }
        }
    }
}

/// Address → the names programs looked up, from recent answers. Shared with the splitter.
///
/// One address can have several names (shared CDN addresses, or a page that looks up a name of
/// its own pointing at a bank's address): up to [`NAMES_PER_IP`] each, each with its own
/// expiry, and at most [`DOMAIN_TABLE_MAX`] names in all. A listed name wins: the splitter
/// gives a new flow the listed treatment if **any** live name of its address is listed (direct
/// in All except, the tunnel in Only listed), so a later name can't pull a bank's flows into
/// the tunnel, or an Only listed site's flows out of it.
#[derive(Debug, Default)]
pub struct DomainTable {
    inner: Mutex<Names>,
}

impl DomainTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Notes that `ip` is an address of `name`, without any name to protect: see
    /// [`DomainTable::record_with`].
    pub fn record(&self, ip: Ipv4Addr, name: &str, ttl: Duration) {
        self.record_with(ip, name, ttl, &|_| false);
    }

    /// Notes that `ip` is an address of `name`, for `ttl` (kept at least [`DOMAIN_TTL_MIN`],
    /// at most [`DOMAIN_TTL_MAX`]). A name that `keep` wants kept (a listed name) is kept for
    /// [`DOMAIN_TTL_MAX`] whatever its TTL: some programs (Java, connection pools, banking
    /// clients) keep using an address long after its TTL, and their new connections must still
    /// get the listed treatment. A name already held for `ip` gets the new expiry. A new
    /// name always gets in. When `ip` already has [`NAMES_PER_IP`] names, or the table holds
    /// [`DOMAIN_TABLE_MAX`] names, one makes room: an expired name first, then the oldest
    /// recorded name for which `keep` is false, and only if `keep` is true for all of them the
    /// oldest. For the whole table this is exact: no kept name goes while a name that `keep`
    /// doesn't want kept is held. The service's `keep` is "the name is listed".
    pub fn record_with(&self, ip: Ipv4Addr, name: &str, ttl: Duration, keep: &dyn Fn(&str) -> bool) {
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        if name.is_empty() || name.len() > 253 {
            return;
        }
        let now = Instant::now();
        let kept = keep(&name);
        let expires = now + if kept { DOMAIN_TTL_MAX } else { ttl.clamp(DOMAIN_TTL_MIN, DOMAIN_TTL_MAX) };
        let mut names = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let names = &mut *names;
        let recorded = names.next;
        names.next += 1;
        if let Some(held) = names.by_ip.get_mut(&ip).and_then(|list| list.iter_mut().find(|n| *n.name == *name)) {
            names.order.remove(&held.recorded);
            names.loose.remove(&held.recorded);
            names.order.insert(recorded, ip);
            if !kept {
                names.loose.insert(recorded, ip);
            }
            held.expires = expires;
            held.recorded = recorded;
            return;
        }
        // Room for one more name of this address.
        if names.by_ip.get(&ip).is_some_and(|list| list.len() >= NAMES_PER_IP) {
            names.drop_expired_of(ip, now);
            if let Some(list) = names.by_ip.get(&ip)
                && list.len() >= NAMES_PER_IP
            {
                let mut candidates: Vec<(u64, Ipv4Addr)> = list.iter().map(|n| (n.recorded, ip)).collect();
                candidates.sort_unstable();
                if let Some(seq) = names.pick(&candidates, now, keep) {
                    names.remove(seq);
                }
            }
        }
        names.make_room(now, keep);
        names.by_ip.entry(ip).or_default().push(Named { name: Arc::from(name), expires, recorded });
        names.order.insert(recorded, ip);
        if !kept {
            names.loose.insert(recorded, ip);
        }
    }

    /// The live names looked up for `ip`, oldest first; empty if no recent answer gave that
    /// address.
    pub fn lookup(&self, ip: Ipv4Addr) -> Vec<Arc<str>> {
        let now = Instant::now();
        let mut names = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        names.drop_expired_of(ip, now);
        let Some(list) = names.by_ip.get(&ip) else { return Vec::new() };
        let mut live: Vec<&Named> = list.iter().collect();
        live.sort_by_key(|n| n.recorded);
        live.into_iter().map(|n| n.name.clone()).collect()
    }

    /// How many names are held over all addresses (expired ones included until they are
    /// cleaned up).
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).total()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One cached answer.
#[derive(Debug)]
struct Cached {
    reply: Vec<u8>,
    stored: Instant,
    expires: Instant,
    /// Where each TTL is written in `reply`, and its value when stored.
    ttls: Vec<(usize, u32)>,
}

type CacheKey = (Name, u16, u16, Via);

/// Answers the questions sent to the adapter's DNS server.
pub struct DnsService {
    rules: Arc<LiveRules>,
    table: Arc<DomainTable>,
    direct: Arc<dyn DirectUpstream>,
    tunnel: Arc<dyn TunnelUpstream>,
    tunnel_up: TunnelUp,
    cache: Mutex<HashMap<CacheKey, Cached>>,
    /// One permit per answer being worked on.
    in_flight: Semaphore,
}

impl std::fmt::Debug for DnsService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsService").finish_non_exhaustive()
    }
}

impl DnsService {
    pub fn new(
        rules: Arc<LiveRules>,
        table: Arc<DomainTable>,
        direct: Arc<dyn DirectUpstream>,
        tunnel: Arc<dyn TunnelUpstream>,
        tunnel_up: TunnelUp,
    ) -> Self {
        Self {
            rules,
            table,
            direct,
            tunnel,
            tunnel_up,
            cache: Mutex::new(HashMap::new()),
            in_flight: Semaphore::new(MAX_IN_FLIGHT),
        }
    }

    /// Whether the asking program can change an answer's way now: the mode isn't off and the
    /// rules list apps. If not, the caller need not look the asker up.
    pub fn uses_apps(&self) -> bool {
        let rules = self.rules.get();
        rules.mode() != TunnelMode::Off && rules.has_tunnel_apps()
    }

    /// The reply to one DNS message sent to the adapter's DNS server by a program, carried by
    /// `link`. `app` is the asking program's file name (from the question's source port), if
    /// known: the rules decide the way by the app and the name together.
    ///
    /// Always a reply with the query's id: the answer, SERVFAIL when no server answered,
    /// FORMERR for a bad question, NOTIMP for what is not supported (other opcodes, other
    /// classes than IN), REFUSED at once while [`MAX_IN_FLIGHT`] answers are being worked on.
    /// Empty only when there is nothing to answer: fewer bytes than a header, or a message that
    /// is itself a reply.
    pub async fn answer(&self, query: &[u8], link: &LinkDns, app: Option<&str>) -> Vec<u8> {
        let Some(h) = wire::header(query) else { return Vec::new() };
        if h.flags & FLAG_QR != 0 {
            return Vec::new();
        }
        if query.len() > MAX_QUERY {
            return wire::error_reply(query, None, rcode::FORMERR);
        }
        if h.opcode() != 0 {
            return wire::error_reply(query, None, rcode::NOTIMP);
        }
        if h.qd != 1 || h.an != 0 || h.ns != 0 {
            return wire::error_reply(query, None, rcode::FORMERR);
        }
        let Ok(q) = wire::question(query) else {
            return wire::error_reply(query, None, rcode::FORMERR);
        };
        if q.qclass != CLASS_IN {
            return wire::error_reply(query, Some(q.end), rcode::NOTIMP);
        }
        // Held until the answer is ready: a flood of questions can't start unbounded work.
        let Ok(_permit) = self.in_flight.try_acquire() else {
            return wire::error_reply(query, Some(q.end), rcode::REFUSED);
        };

        let rules = self.rules.get();
        let name = q.name.text();
        let off = rules.mode() == TunnelMode::Off;
        if !off && rules.has_domains() && name.as_deref().is_some_and(is_refused_name) {
            return wire::error_reply(query, Some(q.end), rcode::NXDOMAIN);
        }
        let local = name.as_deref().is_some_and(is_local_name);
        let via = if off || local || !(self.tunnel_up)() || !rules.wants_tunnel(app, name.as_deref()) {
            Via::Direct
        } else {
            Via::Tunnel
        };

        if let Some(reply) = self.cached_reply(&q, via, query) {
            self.record(&q, &reply, &rules);
            return reply;
        }
        match self.ask(query, &q, via, link).await {
            Some((mut reply, msg, used)) => {
                finish(&mut reply, query, &q);
                self.store(&q, used, &reply, &msg);
                self.record(&q, &reply, &rules);
                reply
            }
            None => wire::error_reply(query, Some(q.end), rcode::SERVFAIL),
        }
    }

    /// Asks the upstream servers in turn until one gives a usable answer.
    async fn ask(&self, query: &[u8], q: &Question, via: Via, link: &LinkDns) -> Option<(Vec<u8>, Message, Via)> {
        let deadline = Instant::now() + ANSWER_BUDGET;
        let id = random_id();
        let mut upstream_query = query.to_vec();
        wire::set_id(&mut upstream_query, id);
        wire::cap_edns_size(&mut upstream_query, UPSTREAM_EDNS_MAX);
        let upstream_query = &upstream_query[..];

        if via == Via::Tunnel {
            for server in TUNNEL_UPSTREAMS {
                let Some(t) = try_time(TUNNEL_TRY, deadline) else { break };
                let asked = self.tunnel.query(server, upstream_query, t);
                if let Some((reply, msg)) = usable(asked, t, id, q).await {
                    return Some((reply, msg, Via::Tunnel));
                }
            }
            tracing::debug!("the tunnel's DNS servers did not answer; asking the link's DNS");
        }
        for server in link.usable_servers() {
            let Some(t) = try_time(DIRECT_TRY, deadline) else { break };
            let asked = self.direct.query(link.local, server, upstream_query, t);
            if let Some((reply, msg)) = usable(asked, t, id, q).await {
                return Some((reply, msg, Via::Direct));
            }
        }
        None
    }

    /// A cached answer for `q`, made ready for `query`: its id, its question as written, and
    /// TTLs counted down.
    fn cached_reply(&self, q: &Question, via: Via, query: &[u8]) -> Option<Vec<u8>> {
        let key = (q.name.clone(), q.qtype, q.qclass, via);
        let now = Instant::now();
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = cache.get(&key)?;
        if entry.expires <= now {
            cache.remove(&key);
            return None;
        }
        let passed = u32::try_from(now.duration_since(entry.stored).as_secs()).unwrap_or(u32::MAX);
        let mut reply = entry.reply.clone();
        for (at, ttl) in &entry.ttls {
            if let Some(b) = reply.get_mut(*at..*at + 4) {
                b.copy_from_slice(&ttl.saturating_sub(passed).to_be_bytes());
            }
        }
        drop(cache);
        finish(&mut reply, query, q);
        Some(reply)
    }

    /// Caches a good answer for its TTL (see the module docs for the limits).
    fn store(&self, q: &Question, via: Via, reply: &[u8], msg: &Message) {
        let Some(ttl) = cache_ttl(msg) else { return };
        let now = Instant::now();
        let ttls = msg.records.iter().filter(|r| r.rtype != wire::TYPE_OPT).map(|r| (r.ttl_at, r.ttl)).collect();
        let entry = Cached { reply: reply.to_vec(), stored: now, expires: now + ttl, ttls };
        let key = (q.name.clone(), q.qtype, q.qclass, via);
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if !cache.contains_key(&key) && cache.len() >= CACHE_MAX {
            cache.retain(|_, e| e.expires > now);
            if cache.len() >= CACHE_MAX
                && let Some(oldest) = cache.iter().min_by_key(|(_, e)| e.expires).map(|(k, _)| k.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(key, entry);
    }

    /// Notes the IPv4 addresses of an A answer under the name that was asked for, following
    /// CNAMEs within the answer (the addresses usually belong to a CDN's name). Names that
    /// `rules` list (in either list mode) are the last to make room for others.
    fn record(&self, q: &Question, reply: &[u8], rules: &TunnelRules) {
        if q.qtype != wire::TYPE_A {
            return;
        }
        let Some(asked) = q.name.text() else { return };
        let Ok(msg) = wire::parse_message(reply) else { return };
        if msg.header.rcode() != rcode::NOERROR {
            return;
        }
        let answers: Vec<&wire::Record> =
            msg.records.iter().filter(|r| r.section == Section::Answer && r.class == CLASS_IN).collect();
        let mut names = vec![q.name.clone()];
        for _ in 0..MAX_CHAIN {
            let before = names.len();
            for r in &answers {
                if r.rtype == wire::TYPE_CNAME
                    && names.contains(&r.name)
                    && let Ok((target, _)) = wire::read_name(reply, r.rdata.start)
                    && !names.contains(&target)
                {
                    names.push(target);
                }
            }
            if names.len() == before || names.len() > MAX_CHAIN {
                break;
            }
        }
        for r in answers {
            if r.rtype == wire::TYPE_A
                && names.contains(&r.name)
                && let Some(d) = reply.get(r.rdata.clone())
                && let Ok(octets) = <[u8; 4]>::try_from(d)
            {
                let keep = |name: &str| rules.is_listed(None, &[name]);
                self.table.record_with(Ipv4Addr::from(octets), &asked, Duration::from_secs(u64::from(r.ttl)), &keep);
            }
        }
    }

    #[cfg(test)]
    fn cache_len(&self) -> usize {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// A cached answer for `query` by either way, without changing anything visible.
    #[cfg(test)]
    fn cached(&self, query: &[u8]) -> Option<Vec<u8>> {
        let q = wire::question(query).ok()?;
        self.cached_reply(&q, Via::Direct, query).or_else(|| self.cached_reply(&q, Via::Tunnel, query))
    }
}

/// The time for one try: `want`, or less if the deadline is closer; `None` if almost no time
/// is left.
fn try_time(want: Duration, deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    let t = want.min(left);
    (t >= MIN_TRY).then_some(t)
}

/// Waits for one upstream answer (at most `t`) and checks it: right size, a reply with our
/// `id`, the same question, readable, and not SERVFAIL or REFUSED (another server may do
/// better).
async fn usable(asked: UpstreamFuture<'_>, t: Duration, id: u16, q: &Question) -> Option<(Vec<u8>, Message)> {
    let reply = match tokio::time::timeout(t, asked).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "DNS server gave no answer");
            return None;
        }
        Err(_) => return None,
    };
    if reply.len() > MAX_ANSWER {
        return None;
    }
    let msg = wire::parse_message(&reply).ok()?;
    let h = msg.header;
    let same_question = msg.question.as_ref().is_some_and(|a| a.name == q.name && a.qtype == q.qtype && a.qclass == q.qclass);
    let refused = matches!(h.rcode(), rcode::SERVFAIL | rcode::REFUSED);
    (h.id == id && h.flags & FLAG_QR != 0 && h.opcode() == 0 && same_question && !refused).then_some((reply, msg))
}

/// Makes an upstream answer the reply to `query`: the query's id, and its question written as
/// the program wrote it (same name, maybe in other letter case).
fn finish(reply: &mut [u8], query: &[u8], q: &Question) {
    if let Some(h) = wire::header(query) {
        wire::set_id(reply, h.id);
    }
    if let Ok(theirs) = wire::question(reply)
        && theirs.end == q.end
        && let (Some(dst), Some(src)) = (reply.get_mut(wire::HEADER_LEN..q.end), query.get(wire::HEADER_LEN..q.end))
    {
        dst.copy_from_slice(src);
    }
}

/// How long an answer may be cached: the smallest TTL of its answers (at most an hour); for a
/// negative answer the SOA's TTL, at most [`NEGATIVE_TTL_MAX`]. `None`: not cached (an error,
/// a TTL of 0, a negative answer without SOA, or more records than are looked at).
fn cache_ttl(msg: &Message) -> Option<Duration> {
    if !msg.complete || msg.header.flags & FLAG_TC != 0 {
        return None;
    }
    let min_ttl = |section: Section, rtype: Option<u16>| {
        msg.records
            .iter()
            .filter(|r| r.section == section && r.rtype != wire::TYPE_OPT && rtype.is_none_or(|t| r.rtype == t))
            .map(|r| r.ttl)
            .min()
    };
    let secs = match (msg.header.rcode(), min_ttl(Section::Answer, None)) {
        (rcode::NOERROR, Some(ttl)) => Duration::from_secs(u64::from(ttl)).min(CACHE_TTL_MAX),
        (rcode::NOERROR | rcode::NXDOMAIN, None) => {
            Duration::from_secs(u64::from(min_ttl(Section::Authority, Some(wire::TYPE_SOA))?)).min(NEGATIVE_TTL_MAX)
        }
        _ => return None,
    };
    (!secs.is_zero()).then_some(secs)
}

/// A new message id for an upstream question, so a forged answer has to guess it.
fn random_id() -> u16 {
    use std::hash::BuildHasher;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    // RandomState is seeded from the system's random source.
    std::collections::hash_map::RandomState::new().hash_one((n, std::time::SystemTime::now())) as u16
}

/// Asks a DNS server over UDP from a link's address, so the question leaves through that link.
/// A truncated answer is asked again over TCP, from the same address.
#[derive(Debug, Clone, Copy)]
pub struct UdpDirect {
    port: u16,
}

impl Default for UdpDirect {
    fn default() -> Self {
        Self { port: 53 }
    }
}

impl UdpDirect {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    fn with_port(port: u16) -> Self {
        Self { port }
    }

    async fn ask(&self, local: Ipv4Addr, server: Ipv4Addr, query: &[u8]) -> io::Result<Vec<u8>> {
        let target = SocketAddr::from((server, self.port));
        let sock = tokio::net::UdpSocket::bind(SocketAddr::from((local, 0))).await?;
        // Connected: the system only passes on datagrams from the server.
        sock.connect(target).await?;
        sock.send(query).await?;
        let mut buf = vec![0u8; MAX_ANSWER + 1];
        loop {
            let n = sock.recv(&mut buf).await?;
            let Some(answer) = buf.get(..n) else { continue };
            let Some(h) = wire::header(answer) else { continue };
            // Something else (an old answer, a forgery): keep waiting.
            if n > MAX_ANSWER || answer.get(..2) != query.get(..2) || h.flags & FLAG_QR == 0 {
                continue;
            }
            if h.flags & FLAG_TC != 0 {
                return Ok(match self.ask_tcp(local, target, query).await {
                    Ok(full) => full,
                    Err(e) => {
                        tracing::debug!(error = %e, "DNS over TCP failed; passing on the truncated answer");
                        answer.to_vec()
                    }
                });
            }
            return Ok(answer.to_vec());
        }
    }

    async fn ask_tcp(&self, local: Ipv4Addr, target: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sock = tokio::net::TcpSocket::new_v4()?;
        sock.bind(SocketAddr::from((local, 0)))?;
        let mut conn = sock.connect(target).await?;
        let len = u16::try_from(query.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut out = Vec::with_capacity(2 + query.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(query);
        conn.write_all(&out).await?;
        let n = usize::from(conn.read_u16().await?);
        if !(wire::HEADER_LEN..=MAX_ANSWER).contains(&n) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS answer over TCP has a bad length"));
        }
        let mut answer = vec![0u8; n];
        conn.read_exact(&mut answer).await?;
        if answer.get(..2) != query.get(..2) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS answer over TCP has another id"));
        }
        Ok(answer)
    }
}

impl DirectUpstream for UdpDirect {
    fn query<'a>(&'a self, local: Ipv4Addr, server: Ipv4Addr, query: &'a [u8], timeout: Duration) -> UpstreamFuture<'a> {
        Box::pin(async move {
            tokio::time::timeout(timeout, self.ask(local, server, query))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        })
    }
}

#[cfg(test)]
mod tests;
