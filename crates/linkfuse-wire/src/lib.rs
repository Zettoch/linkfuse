//! LinkFuse tunnel protocol. It is shared by the Windows app and the Linux server.
//! It has no platform code.

#![forbid(unsafe_code)]

pub mod control;
pub mod frame;
pub mod keepalive;
pub mod keys;
pub mod multipath;
pub mod replay;
pub mod session;

/// The most paths (links) one tunnel uses, and the most entries in a path plan or report.
pub const MAX_PATHS: usize = 8;

/// Destinations that never go through the tunnel, as (network, prefix length). The server
/// refuses to forward to them, and the PC always sends them directly. On a cloud VM they would
/// reach the metadata service (169.254.169.254) and the cloud's private networks.
pub const NEVER_TUNNELLED: [(std::net::Ipv4Addr, u8); 10] = {
    use std::net::Ipv4Addr;
    [
        // "This network".
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        // Private networks (RFC 1918).
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        // Carrier-grade NAT (RFC 6598).
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        // Loopback.
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        // Link-local, including the cloud metadata service.
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        // IETF protocol assignments.
        (Ipv4Addr::new(192, 0, 0, 0), 24),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        // Benchmarking; the tunnel's own addresses are in it.
        (Ipv4Addr::new(198, 18, 0, 0), 15),
        // Multicast, reserved and the broadcast address.
        (Ipv4Addr::new(224, 0, 0, 0), 3),
    ]
};

/// True when `addr` is in one of the ranges of `NEVER_TUNNELLED`.
pub fn is_never_tunnelled(addr: std::net::Ipv4Addr) -> bool {
    NEVER_TUNNELLED.iter().any(|&(net, prefix)| {
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        u32::from(addr) & mask == u32::from(net)
    })
}

/// The Noise pattern and algorithms of the tunnel.
pub const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn is_never_tunnelled_covers_each_range_exactly() {
        for (net, prefix) in NEVER_TUNNELLED {
            let first = u32::from(net);
            let last = first | (u32::MAX >> prefix);
            for addr in [first, last] {
                assert!(is_never_tunnelled(Ipv4Addr::from(addr)), "{net}/{prefix}");
            }
        }
        for addr in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(9, 255, 255, 255),
            Ipv4Addr::new(11, 0, 0, 0),
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 128, 0, 0),
            Ipv4Addr::new(172, 32, 0, 0),
            Ipv4Addr::new(198, 20, 0, 0),
            Ipv4Addr::new(223, 255, 255, 255),
        ] {
            assert!(!is_never_tunnelled(addr), "{addr}");
        }
        for addr in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::BROADCAST,
            Ipv4Addr::UNSPECIFIED,
        ] {
            assert!(is_never_tunnelled(addr), "{addr}");
        }
    }
}
