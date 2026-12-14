//! LinkFuse tunnel protocol. It is shared by the Windows app and the Linux server.
//! It has no platform code.

#![forbid(unsafe_code)]

pub mod control;
pub mod frame;
pub mod keys;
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

/// The Noise pattern and algorithms of the tunnel.
pub const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
