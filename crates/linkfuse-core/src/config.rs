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
    pub notifications: NotificationsConfig,
}

/// Windows notifications from the LinkFuse window (a link stops working or comes back, a daily
/// cap is reached).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationsConfig {
    pub enabled: bool,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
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

/// The local proxies. They only ever listen on this computer (loopback).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// SOCKS5 listen address (loopback only); empty string disables it.
    pub socks_listen: String,
    /// HTTP proxy listen address (loopback only); empty string disables it.
    pub http_listen: String,
    pub max_connections: usize,
    /// Settings of the removed LAN-sharing feature. Still accepted while switched off, so older
    /// config files (which list them with their defaults) keep loading.
    #[serde(rename = "allow_non_local")]
    removed_allow_non_local: bool,
    #[serde(rename = "username")]
    removed_username: String,
    #[serde(rename = "password")]
    removed_password: String,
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
            removed_allow_non_local: false,
            removed_username: String::new(),
            removed_password: String::new(),
            allow_private_dns_targets: false,
            connect_timeout_secs: 10,
            handshake_timeout_secs: 10,
            idle_timeout_secs: 300,
        }
    }
}

impl ProxyConfig {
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
    /// When links that have a daily cap (mobile data) are used. See [`DataSaver`].
    pub data_saver: DataSaver,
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
            data_saver: DataSaver::Backup,
            refresh_secs: 1,
        }
    }
}

/// When links that have a daily cap (mobile data) get new connections.
///
/// In the file: `data_saver = "backup"`, `"when_full"` or `"off"`. The 0.2–0.4 values still
/// work: `true` means `"when_full"` and `false` means `"off"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DataSaver {
    /// Only while no link without a cap is healthy (all are down or unreliable). Game traffic
    /// and IPv6 stay off them too.
    #[default]
    Backup,
    /// Also while the links without a cap are busy (at their best speed for a few seconds).
    WhenFull,
    /// Like any other link, until they reach their cap.
    Off,
}

impl DataSaver {
    /// The value as written in `linkfuse.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Backup => "backup",
            Self::WhenFull => "when_full",
            Self::Off => "off",
        }
    }

    /// Whether links with a cap are kept back at all (every mode but `Off`).
    pub fn saves(self) -> bool {
        self != Self::Off
    }
}

impl<'de> Deserialize<'de> for DataSaver {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = DataSaver;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str(r#""backup", "when_full" or "off""#)
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<DataSaver, E> {
                Ok(if v { DataSaver::WhenFull } else { DataSaver::Off })
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<DataSaver, E> {
                match v {
                    "backup" => Ok(DataSaver::Backup),
                    "when_full" => Ok(DataSaver::WhenFull),
                    "off" => Ok(DataSaver::Off),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Str(v), &self)),
                }
            }
        }
        d.deserialize_any(V)
    }
}

/// Largest daily cap accepted (MiB): 10 TiB.
pub const MAX_DATA_CAP_MIB: u64 = 10 * 1024 * 1024;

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
    /// Load and validate a config file. A link is not read (see [`crate::safe_write::read_bounded`]).
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let bytes = crate::safe_write::read_bounded(path, MAX_CONFIG_BYTES).map_err(|e| {
            if e.kind() == std::io::ErrorKind::FileTooLarge { ConfigError::TooLarge } else { ConfigError::Io(e) }
        })?;
        let text = String::from_utf8(bytes)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "the file is not UTF-8 text"))?;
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
        if p.removed_allow_non_local || !p.removed_username.is_empty() || !p.removed_password.is_empty() {
            return invalid(
                "sharing the proxy with other devices (proxy.allow_non_local, proxy.username, proxy.password) \
                 was removed; delete those lines from your config file",
            );
        }
        for addr in listens.into_iter().flatten() {
            if !addr.ip().is_loopback() {
                return Err(ConfigError::Invalid(format!(
                    "{addr} is not a loopback address; the proxies only listen on this computer \
                     (use 127.0.0.1 or [::1])"
                )));
            }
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
    fn adapters_are_rescanned_every_second_by_default() {
        // An unplugged home line is noticed within a second, so a UDP flow (a game, a call) moves
        // to the backup in under 2 s.
        assert_eq!(Config::default().links.refresh_interval(), Duration::from_secs(1));
    }

    #[test]
    fn data_saver_reads_old_bools_and_the_three_modes() {
        let m = |s: &str| Config::from_toml(&format!("[links]\n{s}")).expect("valid").links.data_saver;
        assert_eq!(Config::from_toml("").expect("valid").links.data_saver, DataSaver::Backup);
        assert_eq!(m("data_saver = true"), DataSaver::WhenFull);
        assert_eq!(m("data_saver = false"), DataSaver::Off);
        assert_eq!(m("data_saver = \"backup\""), DataSaver::Backup);
        assert_eq!(m("data_saver = \"when_full\""), DataSaver::WhenFull);
        assert_eq!(m("data_saver = \"off\""), DataSaver::Off);
    }

    #[test]
    fn a_bad_data_saver_value_names_the_allowed_ones() {
        let err = Config::from_toml("[links]\ndata_saver = \"sometimes\"").expect_err("invalid").to_string();
        assert!(err.contains("backup") && err.contains("when_full") && err.contains("off"), "{err}");
    }

    #[test]
    fn example_file_parses() {
        let text = include_str!("../../../linkfuse.example.toml");
        let cfg = Config::from_toml(text).expect("example config must parse");
        assert_eq!(cfg.proxy.max_connections, 1024);
    }

    #[test]
    fn load_reads_a_file_with_a_size_limit() {
        let dir = std::env::temp_dir().join(format!("linkfuse-config-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let p = dir.join("linkfuse.toml");
        assert!(matches!(Config::load(&p), Err(ConfigError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound));
        std::fs::write(&p, "[proxy]\nmax_connections = 7\n").expect("write");
        assert_eq!(Config::load(&p).expect("load").proxy.max_connections, 7);
        std::fs::write(&p, vec![b'#'; MAX_CONFIG_BYTES as usize + 1]).expect("write");
        assert!(matches!(Config::load(&p), Err(ConfigError::TooLarge)));
        std::fs::write(&p, [b'#', 0xff, b'\n']).expect("write");
        assert!(matches!(Config::load(&p), Err(ConfigError::Io(_))), "not UTF-8");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxies_listen_on_this_computer_only() {
        for bad in ["0.0.0.0:1080", "192.168.1.5:1080", "[::]:1080"] {
            let err = Config::from_toml(&format!("[proxy]\nsocks_listen = \"{bad}\"")).expect_err(bad);
            assert!(matches!(err, ConfigError::Invalid(_)));
        }
        Config::from_toml("[proxy]\nsocks_listen = \"[::1]:1080\"").expect("IPv6 loopback is fine");
    }

    #[test]
    fn removed_sharing_settings_load_only_when_off() {
        // What the old example file contained: still loads.
        Config::from_toml("[proxy]\nallow_non_local = false\nusername = \"\"\npassword = \"\"").expect("defaults load");
        for on in ["allow_non_local = true", "username = \"me\"", "password = \"pw\""] {
            let err = Config::from_toml(&format!("[proxy]\n{on}")).expect_err(on);
            assert!(err.to_string().contains("was removed"), "{err}");
        }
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
