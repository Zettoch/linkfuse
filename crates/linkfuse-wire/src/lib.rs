//! LinkFuse tunnel protocol. It is shared by the Windows app and the Linux server.
//! It has no platform code.

#![forbid(unsafe_code)]

pub mod frame;
pub mod keys;
pub mod replay;
pub mod session;

/// The Noise pattern and algorithms of the tunnel.
pub const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
