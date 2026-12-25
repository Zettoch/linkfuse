//! LinkFuse whole-system mode (Windows).
//!
//! Creates the `LinkFuse` Wintun virtual adapter, routes IPv4 internet traffic to it
//! (`0.0.0.0/1` + `128.0.0.0/1`), and terminates captured connections in a userspace TCP/IP
//! stack (`ipstack`). Each connection is then dialed over a real link with the normal
//! scheduler, destination policy and stats.
//!
//! LinkFuse's own outbound sockets are bound to each physical adapter's address, and Windows'
//! strong-host model sends them through that adapter, so they never loop back into LinkFuse.
//! Other programs can bind the same way; Windows is asked to refuse that (see `keep_inside`).
//!
//! IPv6: by default (`[system] ipv6 = "block"`) IPv6 internet traffic is also routed here and
//! refused at once (see `v6block`), so apps use IPv4. With
//! `ipv6 = "route"` it is carried over the links that have IPv6; with `ipv6 = "pass"` it keeps
//! its normal route. Block and route capture IPv6 only while some connection has internet
//! IPv6 (see `v6capture`). ICMP (ping/tracert) is not forwarded.

#![forbid(unsafe_code)]

#[cfg_attr(not(windows), allow(dead_code))]
mod address;
mod datapath;
pub mod dll;
pub mod dns;
pub mod flows;
pub mod keep_inside;
pub mod pipe;
mod predial;
pub mod routes;
pub mod splitter;
pub mod strong_host;
pub mod tunnel;
pub mod v6block;
// Used only by whole-system mode (`system`, Windows); its tests run everywhere.
#[cfg_attr(not(windows), allow(dead_code))]
mod v6capture;
#[cfg(windows)]
mod system;
#[cfg(test)]
mod testlog;

pub use datapath::{ClientOptionsFn, TUNNEL_MTU, TunnelSetup, default_client_options};
#[cfg(windows)]
pub use system::{SystemMode, start};

pub const ADAPTER_NAME: &str = "LinkFuse";
/// Contains "Wintun", so LinkFuse's own adapter discovery classifies it as virtual and never
/// uses it as a link.
pub const ADAPTER_DESCRIPTION: &str = "LinkFuse Wintun adapter";
/// The virtual adapter's Windows id, always the same. With a new one at each start, Windows takes
/// it for a new network each time and keeps a profile for every one.
#[cfg(windows)]
const ADAPTER_GUID: u128 = 0x097d12a4_c422_46aa_8680_8a74ec5eb310;

#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    #[error(transparent)]
    Dll(#[from] dll::DllError),
    #[error("whole-system mode needs administrator rights")]
    NotElevated,
    #[error("cannot create the LinkFuse virtual adapter: {0}")]
    Adapter(std::io::Error),
    #[error("cannot add routes: {0}")]
    Routes(std::io::Error),
    #[error("cannot set up IPv6 on the LinkFuse adapter: {0}")]
    Ipv6(std::io::Error),
    #[error("cannot start the TCP/IP stack: {0}")]
    Stack(String),
    #[error(
        "the system-mode address range {0} overlaps your network link {1}; set [system] address to a different range"
    )]
    AddressClash(String, String),
    #[error("whole-system mode is only available on Windows")]
    Unsupported,
}

#[cfg(not(windows))]
pub async fn start(
    _table: std::sync::Arc<linkfuse_core::LinkTable>,
    _tunnel: Option<TunnelSetup>,
    _notes: Option<std::sync::Arc<dyn strong_host::HostNotes>>,
) -> Result<(), SystemError> {
    Err(SystemError::Unsupported)
}

