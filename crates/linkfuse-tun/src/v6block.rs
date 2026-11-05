//! Refusing IPv6 in system mode (`[system] ipv6 = "block"`).
//!
//! IPv6 internet traffic is routed into the LinkFuse adapter and answered at once with a
//! refusal, so apps fall back to IPv4 instead of waiting for a long timeout:
//! - TCP connection attempt (SYN) -> TCP reset (the app sees "connection refused"; apps that
//!   try IPv6 first then use IPv4, typically ~200 ms later via Happy Eyeballs).
//! - UDP -> ICMPv6 "destination unreachable: administratively prohibited".
//! - ICMPv6 echo (ping) -> the same ICMPv6 error.
//!
//! Following RFC 4443 / RFC 9293, nothing is sent in reply to: multicast or unspecified
//! addresses, TCP resets, ICMPv6 error messages, or neighbour/router discovery.

use etherparse::icmpv6::DestUnreachableCode;
use etherparse::{Icmpv6Type, NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use std::net::Ipv6Addr;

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
            let reply = if tcp.syn() && !tcp.ack() {
                // RST+ACK acknowledging the SYN (and any SYN payload).
                let seg_len = u32::try_from(tcp.payload().len()).unwrap_or(0).wrapping_add(1);
                back()
                    .tcp(tcp.destination_port(), tcp.source_port(), 0, 0)
                    .rst()
                    .ack(tcp.sequence_number().wrapping_add(seg_len))
            } else {
                // Anything else for a connection that can't exist: RST with seq = their ACK.
                back().tcp(tcp.destination_port(), tcp.source_port(), tcp.acknowledgment_number(), 0).rst()
            };
            reply.write(&mut out, &[]).ok()?;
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
}
