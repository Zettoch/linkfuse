//! The server's flow table (0.8): how the client's flows want their replies treated.
//!
//! The PC marks its uploads with flags (bonded, send twice, interactive). The server learns
//! each flow's flags from them and gives the flow's replies the same treatment. A flow is the
//! protocol and the two addresses and ports; a reply has them the other way round. A flow
//! that has sent nothing flagged yet is treated as normal (`Flags::NONE`).
//!
//! The table is bounded: at most `MAX_FLOWS` flows. A UDP flow is forgotten after
//! `UDP_IDLE` without an upload, a TCP flow after `TCP_IDLE`; other protocols count as UDP.
//! When the table is full, the flows that are idle too long go first, then an eighth of the
//! table: the ones used least recently. So a full table is looked through once for many new
//! flows, not for each one.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use linkfuse_wire::frame::Flags;

/// The most flows the table holds.
pub(crate) const MAX_FLOWS: usize = 4096;

/// How many flows a full table without idle ones drops at once.
const EVICT: usize = MAX_FLOWS / 8;

/// A UDP flow (or one of another protocol) is forgotten after this long without an upload.
pub(crate) const UDP_IDLE: Duration = Duration::from_secs(60);

/// A TCP flow is forgotten after this long without an upload.
pub(crate) const TCP_IDLE: Duration = Duration::from_secs(300);

const TCP: u8 = 6;
const UDP: u8 = 17;

/// The flags a flow's replies get: the ones about the flow, not about one datagram.
const LEARNED: Flags = Flags(Flags::BONDED.0 | Flags::TWICE.0 | Flags::INTERACTIVE.0);

/// An address and a port.
type Endpoint = (Ipv4Addr, u16);

/// One flow, as seen from the client: its own address and port, and the remote ones. Ports
/// are 0 for protocols without them and for fragments after the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    client: Endpoint,
    remote: Endpoint,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    flags: Flags,
    last: Instant,
}

impl Entry {
    fn is_idle(&self, proto: u8, now: Instant) -> bool {
        let idle = if proto == TCP { TCP_IDLE } else { UDP_IDLE };
        now.saturating_duration_since(self.last) >= idle
    }
}

/// The flows the client marked, and their flags.
#[derive(Debug, Default)]
pub(crate) struct FlowTable {
    flows: HashMap<FlowKey, Entry>,
    /// How often the whole table was looked through.
    #[cfg(test)]
    looks: usize,
}

impl FlowTable {
    #[cfg(test)]
    pub(crate) fn new() -> FlowTable {
        FlowTable::default()
    }

    /// Learns the treatment of the flow of `upload_packet`, an IPv4 packet from the client,
    /// from the flags of the datagram that carried it. An upload without such flags makes the
    /// flow normal again.
    pub(crate) fn learn(&mut self, upload_packet: &[u8], flags: Flags, now: Instant) {
        let flags = Flags(flags.0 & LEARNED.0);
        // Most uploads have no such flags: with no flow marked, there is nothing to do.
        if flags == Flags::NONE && self.flows.is_empty() {
            return;
        }
        let Some(key) = upload_key(upload_packet) else {
            return;
        };
        if flags == Flags::NONE {
            self.flows.remove(&key);
            return;
        }
        if let Some(entry) = self.flows.get_mut(&key) {
            *entry = Entry { flags, last: now };
            return;
        }
        if self.flows.len() >= MAX_FLOWS {
            self.make_room(now);
        }
        self.flows.insert(key, Entry { flags, last: now });
    }

    /// The flags for `download_packet`, an IPv4 packet to the client: those learned from its
    /// flow's uploads, or `Flags::NONE` for a flow that is unknown or idle too long.
    pub(crate) fn treatment(&self, download_packet: &[u8], now: Instant) -> Flags {
        let Some(key) = download_key(download_packet) else {
            return Flags::NONE;
        };
        match self.flows.get(&key) {
            Some(entry) if !entry.is_idle(key.proto, now) => entry.flags,
            _ => Flags::NONE,
        }
    }

    /// Forgets every flow: a new client state.
    pub(crate) fn clear(&mut self) {
        self.flows.clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.flows.len()
    }

    /// Drops the idle flows. When that leaves less than `EVICT` free, the ones used least
    /// recently go too, until that much is free: the next look at the whole table comes only
    /// after `EVICT` new flows.
    fn make_room(&mut self, now: Instant) {
        #[cfg(test)]
        {
            self.looks += 1;
        }
        self.flows
            .retain(|key, entry| !entry.is_idle(key.proto, now));
        let drop = (self.flows.len() + EVICT).saturating_sub(MAX_FLOWS);
        if drop == 0 {
            return;
        }
        let mut oldest: Vec<(Instant, FlowKey)> = self
            .flows
            .iter()
            .map(|(key, entry)| (entry.last, *key))
            .collect();
        if drop < oldest.len() {
            oldest.select_nth_unstable_by_key(drop, |&(last, _)| last);
        }
        for (_, key) in oldest.iter().take(drop) {
            self.flows.remove(key);
        }
    }
}

/// The flow table of both loops: the upload loop learns, the download loop looks up. While no
/// flow is marked, neither takes the lock for a packet without flags.
#[derive(Debug, Default)]
pub(crate) struct SharedFlows {
    table: Mutex<FlowTable>,
    /// True while the table holds a flow. Read without the lock: a change that the other loop
    /// sees a packet late does no harm.
    marked: AtomicBool,
}

impl SharedFlows {
    fn lock(&self) -> MutexGuard<'_, FlowTable> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `FlowTable::learn`.
    pub(crate) fn learn(&self, upload_packet: &[u8], flags: Flags, now: Instant) {
        if flags.0 & LEARNED.0 == 0 && !self.marked.load(Ordering::Relaxed) {
            return;
        }
        let mut table = self.lock();
        table.learn(upload_packet, flags, now);
        self.marked
            .store(!table.flows.is_empty(), Ordering::Relaxed);
    }

    /// `FlowTable::treatment`. No lock while no flow is marked.
    pub(crate) fn treatment(&self, download_packet: &[u8], now: Instant) -> Flags {
        if !self.marked.load(Ordering::Relaxed) {
            return Flags::NONE;
        }
        self.lock().treatment(download_packet, now)
    }

    /// Forgets every flow: a new client state.
    pub(crate) fn clear(&self) {
        self.lock().clear();
        self.marked.store(false, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }
}

/// The protocol, source, destination and their ports of a well-formed IPv4 packet.
fn addresses(packet: &[u8]) -> Option<(u8, Endpoint, Endpoint)> {
    let (&first, _) = packet.split_first()?;
    let header_len = usize::from(first & 0x0F) * 4;
    if first >> 4 != 4 || header_len < 20 || header_len > packet.len() {
        return None;
    }
    let proto = *packet.get(9)?;
    let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
    // The fragment offset: only the first fragment carries the ports.
    let offset = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x1FFF;
    let ports = match (proto, offset) {
        (TCP | UDP, 0) => packet.get(header_len..header_len + 4).map(|p| {
            (
                u16::from_be_bytes([p[0], p[1]]),
                u16::from_be_bytes([p[2], p[3]]),
            )
        }),
        _ => None,
    };
    let (sport, dport) = ports.unwrap_or((0, 0));
    Some((proto, (src.into(), sport), (dst.into(), dport)))
}

fn upload_key(packet: &[u8]) -> Option<FlowKey> {
    let (proto, client, remote) = addresses(packet)?;
    Some(FlowKey {
        proto,
        client,
        remote,
    })
}

fn download_key(packet: &[u8]) -> Option<FlowKey> {
    let (proto, remote, client) = addresses(packet)?;
    Some(FlowKey {
        proto,
        client,
        remote,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: [u8; 4] = [198, 18, 0, 2];
    const REMOTE: [u8; 4] = [203, 0, 113, 9];

    /// An IPv4 packet of `proto` from `src`:`sport` to `dst`:`dport`, 40 bytes.
    fn packet(proto: u8, src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    fn up(proto: u8, sport: u16, dport: u16) -> Vec<u8> {
        packet(proto, CLIENT, sport, REMOTE, dport)
    }

    fn down(proto: u8, sport: u16, dport: u16) -> Vec<u8> {
        packet(proto, REMOTE, sport, CLIENT, dport)
    }

    #[test]
    fn replies_get_the_flags_of_their_uploads() {
        let now = Instant::now();
        let mut t = FlowTable::new();
        t.learn(&up(UDP, 5000, 443), Flags::BONDED, now);
        assert_eq!(t.treatment(&down(UDP, 443, 5000), now), Flags::BONDED);
        // Another port, another protocol, or the upload direction: not the same flow.
        assert_eq!(t.treatment(&down(UDP, 443, 5001), now), Flags::NONE);
        assert_eq!(t.treatment(&down(TCP, 443, 5000), now), Flags::NONE);
        assert_eq!(t.treatment(&up(UDP, 5000, 443), now), Flags::NONE);
        // Only the flags about the flow are kept: not COPY.
        let twice = Flags::TWICE.union(Flags::COPY).union(Flags::INTERACTIVE);
        t.learn(&up(UDP, 6000, 3074), twice, now);
        assert_eq!(
            t.treatment(&down(UDP, 3074, 6000), now),
            Flags::TWICE.union(Flags::INTERACTIVE)
        );
        // An upload without flags makes the flow normal again.
        t.learn(&up(UDP, 5000, 443), Flags::NONE, now);
        assert_eq!(t.treatment(&down(UDP, 443, 5000), now), Flags::NONE);
        assert_eq!(t.len(), 1);
        // Not IPv4, or too short: nothing learned, nothing found.
        t.learn(&[0x60; 40], Flags::BONDED, now);
        t.learn(&[0x45; 10], Flags::BONDED, now);
        assert_eq!(t.len(), 1);
        assert_eq!(t.treatment(&[0x60; 40], now), Flags::NONE);
        assert_eq!(t.treatment(&[], now), Flags::NONE);
    }

    #[test]
    fn protocols_without_ports_and_later_fragments_match_by_address() {
        let now = Instant::now();
        let mut t = FlowTable::new();
        // ICMP: the bytes where ports would be do not count.
        t.learn(&up(1, 1, 2), Flags::INTERACTIVE, now);
        assert_eq!(t.treatment(&down(1, 7, 9), now), Flags::INTERACTIVE);
        // A later fragment of a UDP reply has no ports: it is another flow (ports 0).
        t.learn(&up(UDP, 5000, 443), Flags::BONDED, now);
        let mut fragment = down(UDP, 443, 5000);
        fragment[6..8].copy_from_slice(&0x0010u16.to_be_bytes());
        assert_eq!(t.treatment(&fragment, now), Flags::NONE);
    }

    #[test]
    fn a_full_table_is_not_looked_through_for_every_new_flow() {
        let t0 = Instant::now();
        let us = Duration::from_micros(1);
        let mut t = FlowTable::new();
        // Four times as many new flows as fit, none idle (a scan, or a busy file sharing app).
        let flow = |i: u32| up(UDP, 1 + (i % 60_000) as u16, 443);
        for i in 0..4 * MAX_FLOWS as u32 {
            t.learn(&flow(i), Flags::BONDED, t0 + us * i);
            assert!(t.len() <= MAX_FLOWS);
        }
        let expected = 3 * MAX_FLOWS / EVICT;
        assert!(t.looks <= expected, "{} looks at the table, want {expected}", t.looks);
        // What stays are the ones used last, without a gap.
        let now = t0 + us * (4 * MAX_FLOWS as u32);
        let kept = (0..4 * MAX_FLOWS as u32)
            .filter(|&i| t.flows.contains_key(&upload_key(&flow(i)).expect("a flow")))
            .collect::<Vec<_>>();
        assert!(kept.len() >= MAX_FLOWS - EVICT, "{} kept", kept.len());
        assert_eq!(kept.last(), Some(&(4 * MAX_FLOWS as u32 - 1)));
        assert!(kept.windows(2).all(|w| w[1] == w[0] + 1));
        // A flow in use stays, however old it is.
        t.learn(&up(TCP, 9, 80), Flags::BONDED, now);
        for i in 0..2 * MAX_FLOWS as u32 {
            let at = now + us * i;
            t.learn(&flow(i), Flags::BONDED, at);
            if i % 1000 == 0 {
                t.learn(&up(TCP, 9, 80), Flags::BONDED, at);
            }
        }
        assert_eq!(
            t.treatment(&down(TCP, 80, 9), now + us * (2 * MAX_FLOWS as u32)),
            Flags::BONDED
        );
    }

    #[test]
    fn flow_table_is_bounded_and_expires() {
        let t0 = Instant::now();
        let mut t = FlowTable::new();
        // A TCP and a UDP flow, then more flows than fit, each a millisecond later.
        t.learn(&up(TCP, 1, 80), Flags::BONDED, t0);
        t.learn(&up(UDP, 2, 53), Flags::BONDED, t0);
        let ms = Duration::from_millis(1);
        for i in 0..MAX_FLOWS as u32 + 100 {
            let port = 10_000 + (i % 50_000) as u16;
            let host = [203, 0, (i / 50_000) as u8, 10];
            let now = t0 + ms * (i + 1);
            t.learn(&packet(UDP, CLIENT, port, host, 443), Flags::BONDED, now);
            assert!(t.len() <= MAX_FLOWS);
        }
        assert!(t.len() > MAX_FLOWS - EVICT, "{}", t.len());
        let end = t0 + ms * (MAX_FLOWS as u32 + 100);
        // The least recently used went first: the two first flows and the first new ones.
        assert_eq!(t.treatment(&down(TCP, 80, 1), end), Flags::NONE);
        assert_eq!(t.treatment(&down(UDP, 53, 2), end), Flags::NONE);
        let first_new = packet(UDP, [203, 0, 0, 10], 443, CLIENT, 10_000);
        assert_eq!(t.treatment(&first_new, end), Flags::NONE);
        let newest = packet(
            UDP,
            [203, 0, 0, 10],
            443,
            CLIENT,
            10_000 + MAX_FLOWS as u16 + 99,
        );
        assert_eq!(t.treatment(&newest, end), Flags::BONDED);

        // Idle limits: UDP 60 s, TCP 300 s.
        let mut t = FlowTable::new();
        t.learn(&up(TCP, 1, 80), Flags::BONDED, t0);
        t.learn(&up(UDP, 2, 53), Flags::BONDED, t0);
        let secs = Duration::from_secs;
        assert_eq!(t.treatment(&down(UDP, 53, 2), t0 + secs(59)), Flags::BONDED);
        assert_eq!(t.treatment(&down(UDP, 53, 2), t0 + secs(60)), Flags::NONE);
        assert_eq!(
            t.treatment(&down(TCP, 80, 1), t0 + secs(299)),
            Flags::BONDED
        );
        assert_eq!(t.treatment(&down(TCP, 80, 1), t0 + secs(300)), Flags::NONE);
        // An upload keeps a flow alive.
        t.learn(&up(UDP, 2, 53), Flags::BONDED, t0 + secs(50));
        assert_eq!(
            t.treatment(&down(UDP, 53, 2), t0 + secs(100)),
            Flags::BONDED
        );

        // A full table drops its idle flows first, not the least recently used live one.
        let mut t = FlowTable::new();
        t.learn(&up(TCP, 1, 80), Flags::BONDED, t0);
        for i in 0..MAX_FLOWS as u32 - 1 {
            let port = 10_000 + i as u16;
            t.learn(&up(UDP, port, 443), Flags::BONDED, t0 + ms);
        }
        assert_eq!(t.len(), MAX_FLOWS);
        // 61 s on: every UDP flow is idle, the TCP flow is not.
        let later = t0 + secs(61);
        t.learn(&up(UDP, 9, 9), Flags::BONDED, later);
        assert_eq!(t.len(), 2);
        assert_eq!(t.treatment(&down(TCP, 80, 1), later), Flags::BONDED);
        assert_eq!(t.treatment(&down(UDP, 9, 9), later), Flags::BONDED);

        t.clear();
        assert_eq!(t.len(), 0);
    }
}
