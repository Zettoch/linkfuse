//! LinkFuse core: discovers network links (Wi-Fi, Ethernet, USB tethering, cellular),
//! opens TCP connections pinned to a chosen link, monitors link health and decides which
//! link each new connection should use.

pub mod backup;
pub mod clock;
pub mod config;
pub mod desktop;
pub mod degraded;
pub mod dial;
pub mod game_routes;
pub mod hardening;
pub mod health;
pub mod iface;
pub mod latency;
pub mod link;
pub mod metered;
pub mod policy;
pub mod procinfo;
pub mod publicip;
pub mod names;
pub mod rates;
pub mod safe_write;
pub mod scheduler;
pub mod secret;
pub mod tunnel_rules;
pub mod usage;
pub mod usage_history;

pub use config::{Config, DataSaver, TunnelConfig, TunnelMode};
pub use dial::{Dialed, Target};
pub use iface::{Interface, LinkKind};
pub use link::{CapMove, Link, LinkSnapshot, LinkTable};
pub use policy::DestPolicy;
pub use tunnel_rules::{LiveRules, Treatment, TunnelRules};
