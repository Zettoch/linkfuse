//! Which destination addresses the proxy may connect to.
//!
//! Rules (checked on every resolved address, after DNS):
//! - **Always blocked:** this-host/loopback, unspecified, link-local (incl. 169.254.169.254
//!   cloud metadata), multicast, broadcast and reserved ranges. Nothing legitimate is reached
//!   that way through an internet link, and it stops the proxy being used to reach services
//!   that only listen on this computer.
//! - **Private/LAN ranges** (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7, ...): allowed when
//!   the client gave an IP literal (e.g. your router at 192.168.1.1), blocked when a *domain
//!   name* resolved to them. Otherwise a malicious website could use DNS rebinding through
//!   the proxy to reach devices on your network.
//! - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) and NAT64 (`64:ff9b::a.b.c.d`) are checked as the
//!   embedded IPv4 address, so they can't be used to sneak around the rules.

use std::net::{IpAddr, Ipv4Addr};

/// The default blocks everything described in the module docs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DestPolicy {
    /// Allow domain names that resolve to private addresses.
    pub allow_private_via_dns: bool,
    /// Allow loopback destinations. Not configurable from the config file; only for tests and
    /// embedding where both ends are deliberately on this machine.
    pub allow_loopback: bool,
}

/// Why a destination was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// Loopback, link-local, multicast, broadcast, unspecified or reserved.
    Special,
    /// A domain name resolved to a private address.
    PrivateViaDns,
}

impl DestPolicy {
    /// Check one resolved address. `via_dns` is true when it came from resolving a domain name.
    pub fn check(&self, ip: IpAddr, via_dns: bool) -> Result<(), Blocked> {
        let ip = canonical(ip);
        if is_loopback(ip) {
            return if self.allow_loopback { Ok(()) } else { Err(Blocked::Special) };
        }
        if is_special(ip) {
            return Err(Blocked::Special);
        }
        if via_dns && !self.allow_private_via_dns && is_private(ip) {
            return Err(Blocked::PrivateViaDns);
        }
        Ok(())
    }
}

/// Map IPv4-mapped and NAT64 IPv6 addresses to the IPv4 address they carry.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            // 64:ff9b::/96 (RFC 6052 well-known NAT64 prefix)
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let o = v6.octets();
                return IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            }
            IpAddr::V6(v6)
        }
        v4 => v4,
    }
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_loopback(),
        IpAddr::V6(v) => v.is_loopback(),
    }
}

fn is_special(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            o[0] == 0                       // 0.0.0.0/8 "this network"
                || v.is_link_local()        // 169.254.0.0/16
                || v.is_multicast()         // 224.0.0.0/4
                || o[0] >= 240              // 240.0.0.0/4 reserved + 255.255.255.255 broadcast
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_unspecified()
                || v.is_multicast()                    // ff00::/8
                || (s[0] & 0xffc0) == 0xfe80           // fe80::/10 link-local
                || s[..6] == [0, 0, 0, 0, 0, 0]        // ::/96 IPv4-compatible (deprecated)
        }
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()                                   // 10/8, 172.16/12, 192.168/16
                || (o[0] == 100 && (o[1] & 0xc0) == 64)      // 100.64.0.0/10 carrier-grade NAT
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)   // 192.0.0.0/24 IETF protocol
                || (o[0] == 198 && (o[1] & 0xfe) == 18)      // 198.18.0.0/15 benchmarking
        }
        IpAddr::V6(v) => {
            let s = v.segments()[0];
            (s & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (s & 0xffc0) == 0xfec0 // fec0::/10 site-local (deprecated)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn always_blocked() {
        let p = DestPolicy::default();
        for s in [
            "127.0.0.1", "127.8.8.8", "0.0.0.0", "0.1.2.3", "169.254.169.254", "224.0.0.1",
            "239.255.255.250", "255.255.255.255", "240.0.0.1", "::1", "::", "fe80::1", "ff02::1",
            "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "::7f00:1",
        ] {
            assert_eq!(p.check(ip(s), false), Err(Blocked::Special), "{s} as literal");
            assert_eq!(p.check(ip(s), true), Err(Blocked::Special), "{s} via DNS");
        }
    }

    #[test]
    fn private_allowed_as_literal_blocked_via_dns() {
        let p = DestPolicy::default();
        for s in [
            "10.0.0.1", "172.16.5.4", "172.31.255.255", "192.168.1.1", "100.64.0.1", "100.127.255.255",
            "198.18.0.1", "fd00::1", "fc00::1", "::ffff:192.168.1.1", "64:ff9b::c0a8:101",
        ] {
            assert_eq!(p.check(ip(s), false), Ok(()), "{s} literal");
            assert_eq!(p.check(ip(s), true), Err(Blocked::PrivateViaDns), "{s} via DNS");
        }
        let open = DestPolicy { allow_private_via_dns: true, ..p };
        assert_eq!(open.check(ip("192.168.1.1"), true), Ok(()));
        assert_eq!(open.check(ip("127.0.0.1"), true), Err(Blocked::Special), "loopback still blocked");
    }

    #[test]
    fn public_allowed() {
        let p = DestPolicy::default();
        for s in ["1.1.1.1", "8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "64:ff9b::808:808"] {
            assert_eq!(p.check(ip(s), true), Ok(()), "{s}");
        }
        assert_eq!(p.check(ip("2001:db8::1"), true), Ok(()));
    }

    #[test]
    fn loopback_opt_in_for_tests() {
        let p = DestPolicy { allow_loopback: true, ..DestPolicy::default() };
        assert_eq!(p.check(ip("127.0.0.1"), true), Ok(()));
        assert_eq!(p.check(ip("169.254.169.254"), false), Err(Blocked::Special));
    }
}
