//! Configuration file (`linkfuse.toml`). Every field has a safe default.

use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

/// Refuse config files larger than this (defensive; a real config is a few hundred bytes).
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_WEIGHT: u32 = 100;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("config file is larger than 1 MiB")]
    TooLarge,
    #[error("invalid config file: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub proxy: ProxyConfig,
    pub links: LinksConfig,
    pub health: HealthConfig,
    pub system: SystemConfig,
    pub game: GameConfig,
}

/// Game mode (whole-system mode only): latency-sensitive UDP flows go to the link with the
/// lowest, most stable latency instead of being spread by speed.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GameConfig {
    pub enabled: bool,
    /// UDP destination ports that carry bulk data, not game traffic, and so are still spread by
    /// speed. 443 is QUIC/HTTP3 (YouTube, Google, web downloads).
    pub bulk_udp_ports: Vec<u16>,
}

impl Default for GameConfig {
    fn default() -> Self {
        Self { enabled: true, bulk_udp_ports: vec![443] }
    }
}

impl GameConfig {
    /// Whether a UDP flow to `port` should use the low-latency link.
    pub fn is_latency_sensitive_udp(&self, port: u16) -> bool {
        self.enabled && !self.bulk_udp_ports.contains(&port)
    }
}

/// Whole-system mode (virtual adapter) settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SystemConfig {
    /// IPv4 address of the LinkFuse virtual adapter. The default is in 198.18.0.0/15, a range
    /// reserved for benchmarking, so it doesn't clash with home or office networks.
    pub address: std::net::Ipv4Addr,
    pub prefix_len: u8,
    pub mtu: u16,
    /// UDP flows (DNS, games, calls, QUIC) are closed after this long without traffic.
    pub udp_idle_timeout_secs: u64,
    /// What system mode does with IPv6 internet traffic.
    pub ipv6: Ipv6Mode,
}

/// IPv6 handling in system mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6Mode {
    /// Capture IPv6 internet traffic and refuse it at once (TCP reset / ICMPv6 "prohibited"), so
    /// apps fall back to IPv4, which LinkFuse balances and caps. Nothing bypasses LinkFuse.
    #[default]
    Block,
    /// Leave IPv6 alone: it uses Windows' normal route and bypasses LinkFuse.
    Pass,
    /// Capture IPv6 and carry it through LinkFuse over the links that have IPv6 (counted toward
    /// their daily caps). When no such link is up and under its cap, new IPv6 connections are
    /// refused (TCP reset) so apps fall back to IPv4; established ones are never cut.
    Route,
}

impl Ipv6Mode {
    /// Whether system mode captures IPv6 on its adapter (block and route do; pass doesn't).
    pub fn captures(self) -> bool {
        matches!(self, Self::Block | Self::Route)
    }
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            address: std::net::Ipv4Addr::new(198, 18, 0, 1),
            prefix_len: 30,
            mtu: 1500,
            udp_idle_timeout_secs: 60,
            ipv6: Ipv6Mode::Block,
        }
    }
}

impl SystemConfig {
    pub fn udp_idle_timeout(&self) -> Duration {
        Duration::from_secs(self.udp_idle_timeout_secs)
    }
}

/// A string that never appears in `Debug` output (so it can't leak into logs).
#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() { "\"\"" } else { "\"***\"" })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// SOCKS5 listen address; empty string disables it.
    pub socks_listen: String,
    /// HTTP proxy listen address; empty string disables it.
    pub http_listen: String,
    pub max_connections: usize,
    /// Allow listening on non-loopback addresses. Requires `username` and `password`.
    pub allow_non_local: bool,
    /// Proxy login. When set, every client (local or not) must authenticate.
    pub username: String,
    pub password: Secret,
    /// Allow domain names that resolve to private/LAN addresses (off: blocks DNS rebinding).
    /// Private IPs typed directly (e.g. 192.168.1.1) are always allowed.
    pub allow_private_dns_targets: bool,
    pub connect_timeout_secs: u64,
    pub handshake_timeout_secs: u64,
    pub idle_timeout_secs: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            socks_listen: "127.0.0.1:1080".into(),
            http_listen: "127.0.0.1:8080".into(),
            max_connections: 1024,
            allow_non_local: false,
            username: String::new(),
            password: Secret::default(),
            allow_private_dns_targets: false,
            connect_timeout_secs: 10,
            handshake_timeout_secs: 10,
            idle_timeout_secs: 300,
        }
    }
}

impl ProxyConfig {
    /// Credentials, if configured.
    pub fn credentials(&self) -> Option<(&str, &str)> {
        (!self.username.is_empty()).then(|| (self.username.as_str(), self.password.expose()))
    }

    /// Whether any listener is reachable from other machines.
    pub fn listens_non_local(&self) -> Result<bool, ConfigError> {
        Ok([self.socks_addr()?, self.http_addr()?]
            .into_iter()
            .flatten()
            .any(|a| !a.ip().is_loopback()))
    }

    pub fn socks_addr(&self) -> Result<Option<SocketAddr>, ConfigError> {
        parse_listen("socks_listen", &self.socks_listen)
    }
    pub fn http_addr(&self) -> Result<Option<SocketAddr>, ConfigError> {
        parse_listen("http_listen", &self.http_listen)
    }
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs)
    }
    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_secs)
    }
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }
}

fn parse_listen(field: &str, s: &str) -> Result<Option<SocketAddr>, ConfigError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    s.parse()
        .map(Some)
        .map_err(|_| ConfigError::Invalid(format!("proxy.{field} is not a valid ip:port: {s:?}")))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LinksConfig {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    /// Fixed weights by adapter name. A link listed here is never auto-weighted.
    pub weights: HashMap<String, u32>,
    /// Give faster links more connections, based on measured throughput.
    pub auto_weights: bool,
    /// Daily data caps in MiB by adapter name (e.g. a phone on mobile data). Once a link has
    /// carried this much today (local time, upload + download), it gets no new connections
    /// unless every other link is down.
    pub data_caps: HashMap<String, u64>,
    pub refresh_secs: u64,
}

impl Default for LinksConfig {
    fn default() -> Self {
        Self {
            include: Vec::new(),
            exclude: Vec::new(),
            weights: HashMap::new(),
            auto_weights: true,
            data_caps: HashMap::new(),
            refresh_secs: 2,
        }
    }
}

/// Largest daily cap accepted (MiB): 10 TiB.
const MAX_DATA_CAP_MIB: u64 = 10 * 1024 * 1024;

impl LinksConfig {
    /// Whether an adapter (by friendly name, case-insensitive) may be used.
    pub fn allows(&self, name: &str) -> bool {
        let m = |list: &[String]| list.iter().any(|n| n.eq_ignore_ascii_case(name));
        (self.include.is_empty() || m(&self.include)) && !m(&self.exclude)
    }

    /// The fixed weight configured for an adapter (case-insensitive), if any.
    pub fn manual_weight(&self, name: &str) -> Option<u32> {
        self.weights.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, w)| *w)
    }

    /// The daily data cap for an adapter in bytes (case-insensitive), if any.
    pub fn data_cap_bytes(&self, name: &str) -> Option<u64> {
        self.data_caps
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, mib)| mib.saturating_mul(1024 * 1024))
    }

    pub fn refresh_interval(&self) -> Duration {
        Duration::from_secs(self.refresh_secs)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthConfig {
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub failures_before_down: u32,
    pub targets: Vec<SocketAddr>,
    /// Ask api.ipify.org (plain HTTP, only your IP is returned) for each link's public IP, to
    /// detect links that share one internet line.
    pub public_ip_check: bool,
    pub public_ip_interval_secs: u64,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            interval_secs: 5,
            timeout_secs: 2,
            failures_before_down: 2,
            public_ip_check: true,
            public_ip_interval_secs: 600,
            targets: vec![
                SocketAddr::from(([1, 1, 1, 1], 443)),
                SocketAddr::from(([8, 8, 8, 8], 443)),
                SocketAddr::from(([0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111], 443)),
            ],
        }
    }
}

impl HealthConfig {
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_secs)
    }
    pub fn public_ip_interval(&self) -> Duration {
        Duration::from_secs(self.public_ip_interval_secs)
    }
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs)
    }
}

impl Config {
    /// Load and validate a config file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        if std::fs::metadata(path)?.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let text = std::fs::read_to_string(path)?;
        Self::from_toml(&text)
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |m: &str| Err(ConfigError::Invalid(m.to_string()));
        let p = &self.proxy;
        let listens = [p.socks_addr()?, p.http_addr()?];
        if listens.iter().all(Option::is_none) {
            return invalid("both proxy.socks_listen and proxy.http_listen are disabled");
        }
        for addr in listens.into_iter().flatten() {
            if !addr.ip().is_loopback() && !p.allow_non_local {
                return Err(ConfigError::Invalid(format!(
                    "{addr} is not a loopback address; listening on it would expose the proxy to your \
                     network. Set proxy.allow_non_local = true only if you really want that."
                )));
            }
        }
        // Login: both or neither; RFC 1929 limits each to 255 bytes; Basic auth forbids ':' in the user.
        if p.username.is_empty() != p.password.is_empty() {
            return invalid("proxy.username and proxy.password must be set together");
        }
        if p.username.len() > 255 || p.password.expose().len() > 255 {
            return invalid("proxy.username and proxy.password must be at most 255 bytes");
        }
        if p.username.contains(':') || p.username.chars().chain(p.password.expose().chars()).any(char::is_control) {
            return invalid("proxy.username must not contain ':' and neither may contain control characters");
        }
        if p.listens_non_local()? && p.credentials().is_none() {
            return invalid(
                "listening on a non-loopback address requires proxy.username and proxy.password, \
                 otherwise anyone on your network could use your connections",
            );
        }
        if p.max_connections == 0 || p.max_connections > 65_536 {
            return invalid("proxy.max_connections must be between 1 and 65536");
        }
        if p.connect_timeout_secs == 0 || p.handshake_timeout_secs == 0 || p.idle_timeout_secs == 0 {
            return invalid("proxy timeouts must be at least 1 second");
        }
        if self.links.refresh_secs == 0 {
            return invalid("links.refresh_secs must be at least 1");
        }
        if let Some((n, c)) = self.links.data_caps.iter().find(|(_, c)| **c == 0 || **c > MAX_DATA_CAP_MIB) {
            return Err(ConfigError::Invalid(format!(
                "links.data_caps.{n:?} = {c}: caps are in MiB per day and must be between 1 and {MAX_DATA_CAP_MIB}"
            )));
        }
        if let Some((n, w)) = self.links.weights.iter().find(|(_, w)| **w == 0 || **w > MAX_WEIGHT) {
            return Err(ConfigError::Invalid(format!(
                "links.weights.{n:?} = {w}: weights must be between 1 and {MAX_WEIGHT}"
            )));
        }
        let h = &self.health;
        if h.interval_secs == 0 || h.timeout_secs == 0 || h.failures_before_down == 0 {
            return invalid("health interval, timeout and failures_before_down must be at least 1");
        }
        if h.targets.is_empty() {
            return invalid("health.targets must not be empty");
        }
        if h.public_ip_interval_secs < 60 {
            return invalid("health.public_ip_interval_secs must be at least 60");
        }
        let s = &self.system;
        let a = s.address;
        if a.is_loopback() || a.is_unspecified() || a.is_multicast() || a.is_broadcast() || a.is_link_local() {
            return invalid("system.address must be a normal unicast IPv4 address");
        }
        if !(8..=30).contains(&s.prefix_len) {
            return invalid("system.prefix_len must be between 8 and 30");
        }
        if !(1280..=9000).contains(&s.mtu) {
            return invalid("system.mtu must be between 1280 and 9000");
        }
        if s.udp_idle_timeout_secs == 0 {
            return invalid("system.udp_idle_timeout_secs must be at least 1");
        }
        let g = &self.game;
        if g.bulk_udp_ports.len() > 64 {
            return invalid("game.bulk_udp_ports may list at most 64 ports");
        }
        if g.bulk_udp_ports.contains(&0) {
            return invalid("game.bulk_udp_ports must not contain port 0");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().expect("default config must validate");
    }

    #[test]
    fn example_file_parses() {
        let text = include_str!("../../../linkfuse.example.toml");
        let cfg = Config::from_toml(text).expect("example config must parse");
        assert_eq!(cfg.proxy.max_connections, 1024);
    }

    #[test]
    fn rejects_non_loopback_listen() {
        let err = Config::from_toml("[proxy]\nsocks_listen = \"0.0.0.0:1080\"").expect_err("must fail");
        assert!(matches!(err, ConfigError::Invalid(_)));
        assert!(
            Config::from_toml("[proxy]\nsocks_listen = \"0.0.0.0:1080\"\nallow_non_local = true").is_err(),
            "non-local without a login must be refused"
        );
        Config::from_toml(
            "[proxy]\nsocks_listen = \"0.0.0.0:1080\"\nallow_non_local = true\nusername = \"me\"\npassword = \"pw\"",
        )
        .expect("explicit opt-in with a login is allowed");
    }

    #[test]
    fn login_rules() {
        assert!(Config::from_toml("[proxy]\nusername = \"me\"").is_err(), "password missing");
        assert!(Config::from_toml("[proxy]\npassword = \"pw\"").is_err(), "username missing");
        assert!(Config::from_toml("[proxy]\nusername = \"a:b\"\npassword = \"pw\"").is_err());
        assert!(Config::from_toml("[proxy]\nusername = \"a\"\npassword = \"p\\nw\"").is_err());
        let cfg = Config::from_toml("[proxy]\nusername = \"me\"\npassword = \"hunter2\"").expect("valid");
        assert_eq!(cfg.proxy.credentials(), Some(("me", "hunter2")));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("hunter2"), "password must not appear in Debug output");
    }

    #[test]
    fn rejects_unknown_fields_and_bad_weights() {
        assert!(Config::from_toml("[proxy]\nsock_listen = \"127.0.0.1:1\"").is_err());
        assert!(Config::from_toml("[links.weights]\n\"Wi-Fi\" = 0").is_err());
        assert!(Config::from_toml("[links.weights]\n\"Wi-Fi\" = 1000").is_err());
    }

    #[test]
    fn data_caps_and_ipv6_mode() {
        let cfg = Config::from_toml("[links.data_caps]\n\"Ethernet 3\" = 1024").expect("valid");
        assert_eq!(cfg.links.data_cap_bytes("ethernet 3"), Some(1024 * 1024 * 1024));
        assert_eq!(cfg.links.data_cap_bytes("Ethernet 2"), None);
        assert!(Config::from_toml("[links.data_caps]\n\"x\" = 0").is_err());
        assert!(Config::from_toml("[links.data_caps]\n\"x\" = 99999999999").is_err());
        assert_eq!(Config::default().system.ipv6, Ipv6Mode::Block);
        assert_eq!(Config::from_toml("[system]\nipv6 = \"pass\"").expect("valid").system.ipv6, Ipv6Mode::Pass);
        assert!(Config::from_toml("[system]\nipv6 = \"maybe\"").is_err());
    }

    #[test]
    fn game_section() {
        let d = Config::default().game;
        assert!(d.is_latency_sensitive_udp(27015), "CS2 / Source game port");
        assert!(d.is_latency_sensitive_udp(53), "DNS benefits from low latency too");
        assert!(!d.is_latency_sensitive_udp(443), "QUIC is bulk");
        let off = Config::from_toml("[game]\nenabled = false").expect("valid").game;
        assert!(!off.is_latency_sensitive_udp(27015));
        let custom = Config::from_toml("[game]\nbulk_udp_ports = [443, 6881]").expect("valid").game;
        assert!(!custom.is_latency_sensitive_udp(6881));
        assert!(Config::from_toml("[game]\nbulk_udp_ports = [0]").is_err());
        assert!(Config::from_toml("[game]\nbulk_udp_ports = [70000]").is_err(), "not a u16");
    }

    #[test]
    fn system_section_validation() {
        let cfg = Config::from_toml("[system]\naddress = \"198.18.0.1\"\nprefix_len = 30\nmtu = 1500").expect("valid");
        assert_eq!(cfg.system.mtu, 1500);
        for bad in [
            "[system]\naddress = \"127.0.0.1\"",
            "[system]\naddress = \"0.0.0.0\"",
            "[system]\naddress = \"224.0.0.1\"",
            "[system]\naddress = \"169.254.1.1\"",
            "[system]\nprefix_len = 31",
            "[system]\nprefix_len = 4",
            "[system]\nmtu = 500",
            "[system]\nmtu = 65000",
            "[system]\nudp_idle_timeout_secs = 0",
            "[system]\naddress = \"not-an-ip\"",
        ] {
            assert!(Config::from_toml(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn rejects_both_listeners_disabled() {
        assert!(Config::from_toml("[proxy]\nsocks_listen = \"\"\nhttp_listen = \"\"").is_err());
    }

    #[test]
    fn include_exclude_and_weights_are_case_insensitive() {
        let cfg = Config::from_toml(
            "[links]\ninclude = [\"wi-fi\", \"Ethernet\"]\nexclude = [\"ethernet\"]\n[links.weights]\n\"WI-FI\" = 3",
        )
        .expect("valid");
        assert!(cfg.links.allows("Wi-Fi"));
        assert!(!cfg.links.allows("Ethernet"));
        assert!(!cfg.links.allows("Cellular"));
        assert_eq!(cfg.links.manual_weight("wi-fi"), Some(3));
        assert_eq!(cfg.links.manual_weight("Other"), None);
    }
}
