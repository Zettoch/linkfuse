//! LinkFuse tunnel server core. It answers the one allowed client over UDP and moves its
//! packets to and from a packet device. It has no platform code: the Linux daemon gives it a
//! TUN device, and the tests give it an in-memory fake (`testing`).

#![forbid(unsafe_code)]

mod core;
pub mod testing;

pub use crate::core::{DEFAULT_CLIENT_INNER, Ipv4Net, PacketDevice, ServerConfig, run};
