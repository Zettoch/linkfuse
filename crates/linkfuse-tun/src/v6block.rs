//! Refusing IPv6 in system mode (`[system] ipv6 = "block"`).
//!
//! While some connection has internet IPv6 (see `v6capture`), IPv6 internet traffic is routed
//! into the LinkFuse adapter and answered at once with a refusal, so apps fall back to IPv4
//! instead of waiting for a long timeout:
//! - TCP connection attempt (SYN) -> TCP reset. Windows tells the app only after about 2 s (it
//!   sends the SYN again after a reset), so an app that tries IPv6 first uses IPv4 when its own
//!   Happy Eyeballs timer runs out, typically ~200 ms later. That is why LinkFuse captures IPv6
//!   only while a connection has it: otherwise Windows has no internet IPv6 and apps use IPv4
//!   at once.
//! - UDP -> ICMPv6 "destination unreachable: administratively prohibited".
//! - ICMPv6 echo (ping) -> the same ICMPv6 error.
//!
//! Following RFC 4443 / RFC 9293, nothing is sent in reply to: multicast or unspecified
//! addresses, TCP resets, ICMPv6 error messages, or neighbour/router discovery.

use etherparse::icmpv6::DestUnreachableCode;
use etherparse::{Icmpv6Type, NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use std::net::{Ipv6Addr, SocketAddrV6};

const HOP_LIMIT: u8 = 64;
/// RFC 4443: an ICMPv6 error must not exceed the IPv6 minimum MTU (1280 bytes).
const ICMP_ERROR_MAX: usize = 1280;
const IPV6_HEADER: usize = 40;
const ICMPV6_HEADER: usize = 8;
const ICMPV6_ECHO_REQUEST: u8 = 128;

/// Whether this raw IP packet is IPv6.
pub fn is_ipv6(packet: &[u8]) -> bool {
    packet.first().is_some_and(|b| b >> 4 == 6)
}

/// Whether this raw IPv6 packet opens a new TCP connection (SYN without ACK).
pub fn is_tcp_syn(packet: &[u8]) -> bool {
    match SlicedPacket::from_ip(packet) {
        Ok(SlicedPacket { net: Some(NetSlice::Ipv6(_)), transport: Some(TransportSlice::Tcp(tcp)), .. }) => {
            tcp.syn() && !tcp.ack()
        }
        _ => false,
    }
}

/// Where a raw IPv6 TCP or UDP packet goes, read along its extension headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V6Target {
    /// A whole packet: its protocol number (6 TCP, 17 UDP) and destination.
    Whole(u8, SocketAddrV6),
    /// A fragment of TCP or UDP: its protocol number and destination when it is a first
    /// fragment that holds the ports, else only the destination address (a later fragment has
    /// no ports; its fragment header still names TCP or UDP).
    Fragment(Option<(u8, SocketAddrV6)>, Ipv6Addr),
}

/// The most extension headers looked at before the transport header.
const MAX_EXTENSION_HEADERS: usize = 8;

/// Where a raw IPv6 TCP or UDP packet goes ([`V6Target`]). Hop-by-hop, routing, destination
/// options, authentication and fragment headers are skipped (at most
/// [`MAX_EXTENSION_HEADERS`]). `None` for anything else: not IPv6, cut short, another
/// protocol, or a whole packet whose ports don't fit.
pub fn target(packet: &[u8]) -> Option<V6Target> {
    let header = packet.get(..IPV6_HEADER)?;
    if header.first()? >> 4 != 6 {
        return None;
    }
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(header.get(24..40)?).ok()?);
    let mut next = *header.get(6)?;
    let mut at = IPV6_HEADER;
    let mut fragment = false;
    for _ in 0..=MAX_EXTENSION_HEADERS {
        match next {
            6 | 17 => {
                let ports = packet.get(at..at + 4).map(|p| u16::from_be_bytes([p[2], p[3]]));
                let to = ports.map(|port| (next, SocketAddrV6::new(dst, port, 0, 0)));
                return match (fragment, to) {
                    (false, Some(to)) => Some(V6Target::Whole(to.0, to.1)),
                    (false, None) => None,
                    (true, to) => Some(V6Target::Fragment(to, dst)),
                };
            }
            // Hop-by-hop options, routing, destination options: length in 8-byte units, not
            // counting the first 8.
            0 | 43 | 60 => {
                let ext = packet.get(at..at + 2)?;
                next = ext[0];
                at += (usize::from(ext[1]) + 1) * 8;
            }
            // Authentication: length in 4-byte units, not counting the first 2.
            51 => {
                let ext = packet.get(at..at + 2)?;
                next = ext[0];
                at += (usize::from(ext[1]) + 2) * 4;
            }
            44 => {
                let ext = packet.get(at..at + 8)?;
                next = ext[0];
                fragment = true;
                let offset = u16::from_be_bytes([ext[2], ext[3]]) >> 3;
                if offset != 0 {
                    // A later fragment of TCP or UDP only; others (a big ping, ESP) are
                    // none of this.
                    return matches!(next, 6 | 17).then_some(V6Target::Fragment(None, dst));
                }
                at += 8;
            }
            _ => return None,
        }
    }
    None
}

fn no_reply_address(a: &Ipv6Addr) -> bool {
    a.is_multicast() || a.is_unspecified() || (a.segments()[0] & 0xffc0) == 0xfe80
}

/// Build the refusal for one captured IPv6 packet, or `None` if nothing should be sent.
pub fn reject(packet: &[u8]) -> Option<Vec<u8>> {
    let sliced = SlicedPacket::from_ip(packet).ok()?;
    let Some(NetSlice::Ipv6(ip)) = &sliced.net else { return None };
    let (src, dst) = (ip.header().source_addr(), ip.header().destination_addr());
    if no_reply_address(&src) || no_reply_address(&dst) {
        return None;
    }
    // Replies go back from the address the app tried to reach, to the app.
    let back = || PacketBuilder::ipv6(dst.octets(), src.octets(), HOP_LIMIT);
    let mut out = Vec::new();

    match &sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            if tcp.rst() {
                return None;
            }
            // A TCP reset, not ICMPv6: measured on Windows 11, ICMPv6 "unreachable" (no route,
            // prohibited, port) for a SYN is ignored and the app waits ~15+ s, while a reset
            // fails the attempt in ~1-2.5 s (Windows retries a reset SYN twice). Apps with
            // Happy Eyeballs (e.g. curl) still try IPv6 first and so pay ~200 ms before using
            // IPv4; apps using Windows' resolver order weren't offered IPv6 here at all.
            reset(back(), tcp).write(&mut out, &[]).ok()?;
        }
        Some(TransportSlice::Udp(_)) => icmp_unreachable(back, DestUnreachableCode::Prohibited, packet, &mut out)?,
        Some(TransportSlice::Icmpv6(icmp)) => {
            // Only ping gets an answer; errors and neighbour/router discovery never do.
            if icmp.type_u8() != ICMPV6_ECHO_REQUEST {
                return None;
            }
            icmp_unreachable(back, DestUnreachableCode::Prohibited, packet, &mut out)?;
        }
        _ => return None,
    }
    Some(out)
}

/// A TCP reset for one captured IPv4 TCP packet (a connection the splitter refuses, such as one
/// to an encrypted DNS service), or `None` if nothing should be sent: not IPv4 TCP, a reset
/// itself, or to or from a broadcast, multicast or unspecified address. Same rules as for IPv6
/// (see [`reset`]).
pub fn reject_v4_tcp(packet: &[u8]) -> Option<Vec<u8>> {
    let sliced = SlicedPacket::from_ip(packet).ok()?;
    let Some(NetSlice::Ipv4(ip)) = &sliced.net else { return None };
    let Some(TransportSlice::Tcp(tcp)) = &sliced.transport else { return None };
    let (src, dst) = (ip.header().source_addr(), ip.header().destination_addr());
    let no_reply = |a: std::net::Ipv4Addr| a.is_broadcast() || a.is_multicast() || a.is_unspecified();
    if tcp.rst() || no_reply(src) || no_reply(dst) {
        return None;
    }
    let mut out = Vec::new();
    reset(PacketBuilder::ipv4(dst.octets(), src.octets(), HOP_LIMIT), tcp).write(&mut out, &[]).ok()?;
    Some(out)
}

/// The reset for a TCP segment that can't belong to a connection (RFC 793, p. 36):
/// - it carries an ACK: RST with that ACK as its sequence number;
/// - it carries none (a SYN, or anything else): RST+ACK with sequence 0, acknowledging the
///   segment's sequence number plus its length (its data, and 1 each for SYN and FIN).
fn reset(
    back: etherparse::PacketBuilderStep<etherparse::IpHeaders>,
    tcp: &etherparse::TcpSlice<'_>,
) -> etherparse::PacketBuilderStep<etherparse::TcpHeader> {
    let (from, to) = (tcp.destination_port(), tcp.source_port());
    if tcp.ack() {
        return back.tcp(from, to, tcp.acknowledgment_number(), 0).rst();
    }
    let seg_len = u32::try_from(tcp.payload().len())
        .unwrap_or(0)
        .wrapping_add(u32::from(tcp.syn()))
        .wrapping_add(u32::from(tcp.fin()));
    back.tcp(from, to, 0, 0).rst().ack(tcp.sequence_number().wrapping_add(seg_len))
}

fn icmp_unreachable(
    back: impl Fn() -> etherparse::PacketBuilderStep<etherparse::IpHeaders>,
    code: DestUnreachableCode,
    packet: &[u8],
    out: &mut Vec<u8>,
) -> Option<()> {
    let quoted = &packet[..packet.len().min(ICMP_ERROR_MAX - IPV6_HEADER - ICMPV6_HEADER)];
    back().icmpv6(Icmpv6Type::DestinationUnreachable(code)).write(out, quoted).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: [u8; 16] = [0xfd, 0x4c, 0x69, 0x6e, 0x6b, 0x46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const SITE: [u8; 16] = [0x20, 0x01, 0x48, 0x60, 0x48, 0x2b, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0x0e];

    fn syn(src: [u8; 16], dst: [u8; 16]) -> Vec<u8> {
        let mut v = Vec::new();
        PacketBuilder::ipv6(src, dst, 64).tcp(50_000, 443, 1_000, 64_240).syn().write(&mut v, &[]).expect("build");
        v
    }

    #[test]
    fn syn_gets_rst_ack_acknowledging_it() {
        let reply = reject(&syn(APP, SITE)).expect("reply");
        let s = SlicedPacket::from_ip(&reply).expect("parse");
        let Some(NetSlice::Ipv6(ip)) = s.net else { panic!("ipv6") };
        assert_eq!(ip.header().source_addr(), Ipv6Addr::from(SITE));
        assert_eq!(ip.header().destination_addr(), Ipv6Addr::from(APP));
        let Some(TransportSlice::Tcp(tcp)) = s.transport else { panic!("tcp") };
        assert!(tcp.rst() && tcp.ack() && !tcp.syn());
        assert_eq!((tcp.source_port(), tcp.destination_port()), (443, 50_000));
        assert_eq!(tcp.acknowledgment_number(), 1_001);
        // Checksum must be right or the app's TCP stack ignores the reset.
        assert_eq!(
            tcp.to_header().calc_checksum_ipv6_raw(SITE, APP, tcp.payload()).expect("checksum"),
            tcp.checksum()
        );
    }

    #[test]
    fn udp_and_ping_get_icmp_prohibited_within_1280_bytes() {
        let mut udp = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).udp(53_000, 443).write(&mut udp, &[7u8; 1400]).expect("build");
        let reply = reject(&udp).expect("reply");
        assert!(reply.len() <= ICMP_ERROR_MAX);
        let s = SlicedPacket::from_ip(&reply).expect("parse");
        let Some(TransportSlice::Icmpv6(icmp)) = s.transport else { panic!("icmpv6") };
        assert_eq!(icmp.icmp_type(), Icmpv6Type::DestinationUnreachable(DestUnreachableCode::Prohibited));

        let mut ping = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).icmpv6_echo_request(1, 1).write(&mut ping, &[1, 2, 3]).expect("build");
        assert!(reject(&ping).is_some());
    }

    #[test]
    fn never_replies_where_rfcs_forbid_it() {
        // To multicast, from unspecified, link-local.
        let mcast = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 3).octets();
        assert!(reject(&syn(APP, mcast)).is_none());
        assert!(reject(&syn([0; 16], SITE)).is_none());
        let ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets();
        assert!(reject(&syn(APP, ll)).is_none());
        // TCP reset.
        let mut rst = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).tcp(1, 2, 3, 4).rst().write(&mut rst, &[]).expect("build");
        assert!(reject(&rst).is_none());
        // ICMPv6 error and neighbour solicitation.
        let mut err = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64)
            .icmpv6(Icmpv6Type::DestinationUnreachable(DestUnreachableCode::Port))
            .write(&mut err, &[0; 8])
            .expect("build");
        assert!(reject(&err).is_none());
        let mut ns = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 255).icmpv6_raw(135, 0, [0; 4]).write(&mut ns, &[0; 16]).expect("build");
        assert!(reject(&ns).is_none());
        // Not IPv6 / garbage.
        let mut v4 = Vec::new();
        PacketBuilder::ipv4([10, 0, 0, 1], [1, 1, 1, 1], 64).tcp(1, 2, 3, 4).syn().write(&mut v4, &[]).expect("build");
        assert!(!is_ipv6(&v4));
        assert!(reject(&v4).is_none());
        assert!(reject(&[0x60, 1, 2]).is_none());
        assert!(reject(&[]).is_none());
    }

    const APP4: [u8; 4] = [198, 18, 0, 1];
    const DOH4: [u8; 4] = [1, 1, 1, 1];

    fn v4_tcp(
        src: [u8; 4],
        dst: [u8; 4],
        payload: &[u8],
        flags: impl FnOnce(etherparse::PacketBuilderStep<etherparse::TcpHeader>) -> etherparse::PacketBuilderStep<etherparse::TcpHeader>,
    ) -> Vec<u8> {
        let mut v = Vec::new();
        flags(PacketBuilder::ipv4(src, dst, 64).tcp(50_000, 443, 1_000, 64_240)).write(&mut v, payload).expect("build");
        v
    }

    /// The IPv4 and TCP parts of a reply, with both checksums checked.
    fn checked_v4(reply: &[u8]) -> (etherparse::Ipv4Header, etherparse::TcpHeader) {
        let s = SlicedPacket::from_ip(reply).expect("parse");
        let Some(NetSlice::Ipv4(ip)) = s.net else { panic!("ipv4") };
        let ip_header = ip.header().to_header();
        assert_eq!(ip_header.calc_header_checksum(), ip_header.header_checksum, "IPv4 header checksum");
        let Some(TransportSlice::Tcp(tcp)) = s.transport else { panic!("tcp") };
        let sum = tcp
            .to_header()
            .calc_checksum_ipv4_raw(ip_header.source, ip_header.destination, tcp.payload())
            .expect("checksum");
        assert_eq!(sum, tcp.checksum(), "TCP checksum: the app ignores a reset with a bad one");
        (ip_header, tcp.to_header())
    }

    #[test]
    fn v4_syn_gets_rst_ack_acknowledging_it() {
        let reply = reject_v4_tcp(&v4_tcp(APP4, DOH4, &[], |b| b.syn())).expect("reply");
        let (ip, tcp) = checked_v4(&reply);
        assert_eq!((ip.source, ip.destination), (DOH4, APP4), "from the address the app tried");
        assert!(tcp.rst && tcp.ack && !tcp.syn);
        assert_eq!((tcp.source_port, tcp.destination_port), (443, 50_000));
        assert_eq!(tcp.acknowledgment_number, 1_001);
        assert_eq!(tcp.sequence_number, 0);

        // A SYN with data: the data is acknowledged too.
        let reply = reject_v4_tcp(&v4_tcp(APP4, DOH4, &[1, 2, 3], |b| b.syn())).expect("reply");
        assert_eq!(checked_v4(&reply).1.acknowledgment_number, 1_004);
    }

    #[test]
    fn v4_other_tcp_gets_plain_rst_with_their_ack_as_seq() {
        let reply = reject_v4_tcp(&v4_tcp(APP4, DOH4, &[9], |b| b.ack(777))).expect("reply");
        let (_, tcp) = checked_v4(&reply);
        assert!(tcp.rst && !tcp.ack);
        assert_eq!(tcp.sequence_number, 777);
    }

    #[test]
    fn v4_never_replies_to_resets_broadcast_or_other_packets() {
        assert!(reject_v4_tcp(&v4_tcp(APP4, DOH4, &[], |b| b.rst())).is_none());
        assert!(reject_v4_tcp(&v4_tcp(APP4, [255, 255, 255, 255], &[], |b| b.syn())).is_none());
        assert!(reject_v4_tcp(&v4_tcp(APP4, [224, 0, 0, 1], &[], |b| b.syn())).is_none());
        assert!(reject_v4_tcp(&v4_tcp([0, 0, 0, 0], DOH4, &[], |b| b.syn())).is_none());
        let mut udp = Vec::new();
        PacketBuilder::ipv4(APP4, DOH4, 64).udp(1, 443).write(&mut udp, &[1]).expect("build");
        assert!(reject_v4_tcp(&udp).is_none());
        assert!(reject_v4_tcp(&syn(APP, SITE)).is_none(), "IPv6 has its own reject");
        assert!(reject_v4_tcp(&[0x45, 0, 0]).is_none());
        assert!(reject_v4_tcp(&[]).is_none());
    }

    #[test]
    fn v6_segment_without_ack_gets_rst_ack_for_its_length() {
        // RFC 793 p. 36: no ACK in the segment -> <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>.
        let check = |pkt: Vec<u8>, want_ack: u32| {
            let reply = reject(&pkt).expect("reply");
            let s = SlicedPacket::from_ip(&reply).expect("parse");
            let Some(TransportSlice::Tcp(tcp)) = s.transport else { panic!("tcp") };
            assert!(tcp.rst() && tcp.ack() && !tcp.syn());
            assert_eq!(tcp.sequence_number(), 0);
            assert_eq!(tcp.acknowledgment_number(), want_ack);
            assert_eq!(
                tcp.to_header().calc_checksum_ipv6_raw(SITE, APP, tcp.payload()).expect("checksum"),
                tcp.checksum()
            );
        };
        let mut data = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).tcp(50_000, 80, 2_000, 1_000).write(&mut data, &[1, 2, 3, 4]).expect("build");
        check(data, 2_004);
        // FIN counts one, like SYN.
        let mut fin = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).tcp(50_000, 80, 2_000, 1_000).fin().write(&mut fin, &[1, 2]).expect("build");
        check(fin, 2_003);
        // Sequence numbers wrap.
        let mut wrap = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).tcp(50_000, 80, u32::MAX, 1_000).syn().write(&mut wrap, &[]).expect("build");
        check(wrap, 0);
    }

    #[test]
    fn non_syn_tcp_gets_plain_rst_with_their_ack_as_seq() {
        let mut v = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).tcp(50_000, 80, 5, 1_000).ack(777).write(&mut v, &[1]).expect("build");
        let reply = reject(&v).expect("reply");
        let s = SlicedPacket::from_ip(&reply).expect("parse");
        let Some(TransportSlice::Tcp(tcp)) = s.transport else { panic!("tcp") };
        assert!(tcp.rst() && !tcp.ack());
        assert_eq!(tcp.sequence_number(), 777);
    }

    // ---- Tester additions: IPv4 reset builder ----

    /// RFC 1071 checksum, written separately from etherparse's: 0 when `parts` already hold a
    /// correct checksum.
    fn ones_complement(parts: &[&[u8]]) -> u16 {
        let mut bytes: Vec<u8> = parts.concat();
        if bytes.len() % 2 == 1 {
            bytes.push(0);
        }
        let mut sum: u32 = bytes.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// Both checksums of an IPv4/TCP packet, by the independent routine above.
    fn assert_v4_tcp_checksums(pkt: &[u8]) {
        assert!(pkt.len() >= 40, "a reset is at least 40 bytes");
        assert_eq!(usize::from(pkt[0] & 0x0f) * 4, 20);
        assert_eq!(usize::from(u16::from_be_bytes([pkt[2], pkt[3]])), pkt.len(), "total length");
        assert_eq!(ones_complement(&[&pkt[..20]]), 0, "IPv4 header checksum");
        let seg = &pkt[20..];
        let pseudo = [&pkt[12..16], &pkt[16..20], &[0, 6], &(seg.len() as u16).to_be_bytes()].concat();
        assert_eq!(ones_complement(&[&pseudo, seg]), 0, "TCP checksum");
    }

    fn tcp_seg(seq: u32, ack: Option<u32>, payload: &[u8], flags: impl FnOnce(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>) -> Vec<u8> {
        let mut v = Vec::new();
        let b = flags(PacketBuilder::ipv4(APP4, DOH4, 64).tcp(50_000, 443, seq, 64_240));
        match ack {
            Some(a) => b.ack(a).write(&mut v, payload),
            None => b.write(&mut v, payload),
        }
        .expect("build");
        v
    }

    use etherparse::{PacketBuilderStep, TcpHeader};

    #[test]
    fn v4_reset_checksums_hold_by_an_independent_calculation() {
        let cases = [
            tcp_seg(1_000, None, &[], |b| b.syn()),
            tcp_seg(1_000, None, &[1, 2, 3], |b| b.syn()),
            tcp_seg(u32::MAX, None, &[], |b| b.syn()),
            tcp_seg(5, Some(0xdead_beef), &[9; 1001], |b| b.psh()),
            tcp_seg(5, Some(0xffff_ffff), &[], |b| b.fin()),
            tcp_seg(5, Some(77), &[0; 1], |b| b.syn()),
        ];
        for c in &cases {
            let r = reject_v4_tcp(c).expect("reply");
            assert_v4_tcp_checksums(&r);
            assert_eq!(r.len(), 40, "no payload, no options");
            assert_eq!(&r[12..16], &DOH4, "from the address the app tried");
            assert_eq!(&r[16..20], &APP4);
            assert_eq!(r[9], 6);
            assert!(r[8] > 0, "TTL");
        }
    }

    #[test]
    fn v4_reset_flags_and_window_are_plain() {
        let r = reject_v4_tcp(&tcp_seg(1_000, None, &[], |b| b.syn())).expect("reply");
        let (_, tcp) = checked_v4(&r);
        assert!(tcp.rst && tcp.ack && !tcp.syn && !tcp.fin && !tcp.psh && !tcp.urg);
        assert_eq!(tcp.window_size, 0);
        assert_eq!(tcp.data_offset(), 5);
        let r = reject_v4_tcp(&tcp_seg(1_000, Some(55), &[1], |b| b)).expect("reply");
        let (_, tcp) = checked_v4(&r);
        assert!(tcp.rst && !tcp.ack && !tcp.syn && !tcp.fin);
        assert_eq!((tcp.sequence_number, tcp.acknowledgment_number), (55, 0));
    }

    #[test]
    fn v4_syn_ack_sequence_wraps_and_syn_ack_gets_their_ack_as_seq() {
        // SYN at the top of the sequence space: SEG.SEQ + 1 wraps to 0.
        let r = reject_v4_tcp(&tcp_seg(u32::MAX, None, &[], |b| b.syn())).expect("reply");
        assert_eq!(checked_v4(&r).1.acknowledgment_number, 0);
        // SYN with data at the top: wraps too.
        let r = reject_v4_tcp(&tcp_seg(u32::MAX - 1, None, &[1, 2, 3], |b| b.syn())).expect("reply");
        assert_eq!(checked_v4(&r).1.acknowledgment_number, 2);
        // SYN+ACK carries an ACK: the reset's sequence is that ACK, no ACK flag (RFC 793 p. 36).
        let r = reject_v4_tcp(&tcp_seg(1_000, Some(4_242), &[], |b| b.syn())).expect("reply");
        let (_, tcp) = checked_v4(&r);
        assert!(tcp.rst && !tcp.ack);
        assert_eq!(tcp.sequence_number, 4_242);
    }

    #[test]
    fn v4_segment_without_ack_gets_rst_ack_for_its_length() {
        // RFC 793 p. 36: a segment that carries no ACK (and is not a SYN) is answered with
        // <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>. Without it the sender's stack may not
        // accept the reset.
        let r = reject_v4_tcp(&tcp_seg(2_000, None, &[1, 2, 3, 4], |b| b)).expect("reply");
        let (_, tcp) = checked_v4(&r);
        assert!(tcp.rst && tcp.ack, "RST+ACK");
        assert_eq!(tcp.sequence_number, 0);
        assert_eq!(tcp.acknowledgment_number, 2_004);
    }

    #[test]
    fn v4_reset_builder_survives_every_truncation_and_odd_headers() {
        let good = tcp_seg(1_000, None, &[1, 2, 3], |b| b.syn());
        for n in 0..=good.len() {
            if let Some(r) = reject_v4_tcp(&good[..n]) {
                assert_v4_tcp_checksums(&r);
            }
        }
        // Trailing bytes after the packet are ignored.
        let mut padded = good.clone();
        padded.extend_from_slice(&[0; 5]);
        if let Some(r) = reject_v4_tcp(&padded) {
            assert_v4_tcp_checksums(&r);
        }
        // Every single-byte corruption of the headers: no panic.
        for i in 0..40 {
            for v in [0u8, 0xff, 0x0f, 0xf0] {
                let mut bad = good.clone();
                bad[i] = v;
                if let Some(r) = reject_v4_tcp(&bad) {
                    assert_v4_tcp_checksums(&r);
                }
            }
        }
        // A later fragment has no TCP header: no reply.
        let mut frag = good.clone();
        frag[6] = 0x00;
        frag[7] = 0x10; // offset 16 bytes
        assert!(reject_v4_tcp(&frag).is_none());
    }

    #[test]
    fn v4_no_reply_to_a_reset_even_with_other_flags() {
        assert!(reject_v4_tcp(&tcp_seg(1, Some(2), &[], |b| b.rst())).is_none());
        assert!(reject_v4_tcp(&tcp_seg(1, None, &[], |b| b.rst().syn())).is_none());
    }

    /// `pkt` with an extension header `ext` (its first byte is set to the next header) put in
    /// front of the transport header; `kind` is the extension's protocol number.
    fn with_ext(pkt: &[u8], kind: u8, ext: &[u8]) -> Vec<u8> {
        let mut e = ext.to_vec();
        e[0] = pkt[6];
        let mut p = pkt[..40].to_vec();
        p.extend_from_slice(&e);
        p.extend_from_slice(&pkt[40..]);
        p[6] = kind;
        let len = u16::from_be_bytes([p[4], p[5]]) + e.len() as u16;
        p[4..6].copy_from_slice(&len.to_be_bytes());
        p
    }

    #[test]
    fn target_reads_through_extension_headers_and_fragments() {
        let site = Ipv6Addr::from(SITE);
        let at = |port| SocketAddrV6::new(site, port, 0, 0);
        let tcp = syn(APP, SITE);
        let mut udp = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).udp(53_000, 853).write(&mut udp, &[7; 4]).expect("build");
        assert_eq!(target(&tcp), Some(V6Target::Whole(6, at(443))));
        assert_eq!(target(&udp), Some(V6Target::Whole(17, at(853))));
        // Hop-by-hop, destination options, routing (8 bytes each), authentication (12 bytes).
        let hop = [0, 0, 1, 4, 0, 0, 0, 0];
        for (kind, ext) in [(0u8, &hop[..]), (60, &hop[..]), (43, &[0, 0, 0, 0, 0, 0, 0, 0][..]), (51, &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..])] {
            assert_eq!(target(&with_ext(&udp, kind, ext)), Some(V6Target::Whole(17, at(853))), "{kind}");
        }
        let two = with_ext(&with_ext(&tcp, 60, &hop), 0, &hop);
        assert_eq!(target(&two), Some(V6Target::Whole(6, at(443))));
        // A first fragment holds the ports; a later one only the address.
        let first = with_ext(&udp, 44, &[0, 0, 0, 1, 0, 0, 0, 7]);
        assert_eq!(target(&first), Some(V6Target::Fragment(Some((17, at(853))), site)));
        let later = with_ext(&udp, 44, &[0, 0, 0, 0x08, 0, 0, 0, 7]);
        assert_eq!(target(&later), Some(V6Target::Fragment(None, site)));
        let later_tcp = with_ext(&tcp, 44, &[0, 0, 0, 0x08, 0, 0, 0, 7]);
        assert_eq!(target(&later_tcp), Some(V6Target::Fragment(None, site)));
        // A later fragment of another protocol (a big ping, ESP) is none of this.
        let mut big_ping = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).icmpv6_echo_request(1, 1).write(&mut big_ping, &[1; 16]).expect("build");
        for (name, mut pkt) in [("icmpv6", big_ping), ("esp", udp.clone())] {
            if name == "esp" {
                pkt[6] = 50;
            }
            assert_eq!(target(&with_ext(&pkt, 44, &[0, 0, 0, 0x08, 0, 0, 0, 7])), None, "{name} later fragment");
            assert_eq!(target(&with_ext(&pkt, 44, &[0, 0, 0, 1, 0, 0, 0, 7])), None, "{name} first fragment");
        }
        // A first fragment too short for the ports counts as one without them.
        let mut short = with_ext(&udp, 44, &[0, 0, 0, 1, 0, 0, 0, 7]);
        short.truncate(50);
        assert_eq!(target(&short), Some(V6Target::Fragment(None, site)));
        // Other protocols, junk, IPv4, a cut header, too many extension headers.
        let mut ping = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).icmpv6_echo_request(1, 1).write(&mut ping, &[1]).expect("build");
        assert_eq!(target(&ping), None);
        let mut v4 = Vec::new();
        PacketBuilder::ipv4([10, 0, 0, 1], [1, 1, 1, 1], 64).udp(1, 443).write(&mut v4, &[]).expect("build");
        for junk in [&[][..], &[0x60; 39][..], &[0x60; 40][..], &v4[..], &tcp[..42]] {
            assert_eq!(target(junk), None);
        }
        assert_eq!(target(&with_ext(&tcp, 0, &[0, 200, 0, 0, 0, 0, 0, 0])), None, "length past the end");
        let mut deep = udp.clone();
        for _ in 0..=MAX_EXTENSION_HEADERS {
            deep = with_ext(&deep, 60, &hop);
        }
        assert_eq!(target(&deep), None);
    }
}
