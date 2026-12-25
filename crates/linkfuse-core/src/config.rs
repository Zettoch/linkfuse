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
    pub tunnel: TunnelConfig,
    pub bonding: BondingConfig,
    pub games: GamesConfig,
}

/// The UDP port of the tunnel server when the pairing flow is given an address without one.
pub const DEFAULT_TUNNEL_PORT: u16 = 443;

/// Most entries in `tunnel.apps` and in `tunnel.domains` (each), and in `bonding.apps` and
/// `bonding.capped_links` (each).
pub const MAX_TUNNEL_ENTRIES: usize = 256;
/// Most games in `games.apps`.
pub const MAX_GAMES: usize = 64;
/// Most programs in `system.outside_apps`.
pub const MAX_OUTSIDE_APPS: usize = 64;
/// Longest path in `system.outside_apps`.
const MAX_PROGRAM_PATH: usize = 260;
/// Longest connection name in `bonding.capped_links` (Windows allows 256 characters).
const MAX_LINK_NAME: usize = 256;

/// Bonding (0.8): one flow through the tunnel spread over several links at once. Needs a 0.8
/// server; whole-system mode only.
///
/// When read from a file, `apps` is checked like `tunnel.apps` (lower-cased, duplicates dropped),
/// and `capped_links` keeps each name as written, without duplicates (in any case).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawBondingConfig")]
pub struct BondingConfig {
    /// Off by default.
    pub enabled: bool,
    /// Which tunnel flows are bonded.
    pub scope: BondingScope,
    /// The programs bonded when `scope` is `Listed` (file names, lower-case).
    pub apps: Vec<String>,
    /// Connections with a daily cap (a phone) that may carry bonded and sent-twice packets, by
    /// adapter name (matched in any case). Without this a capped link never does.
    pub capped_links: Vec<String>,
}

/// `[bonding]` as written in the file, before it is checked.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawBondingConfig {
    enabled: bool,
    scope: BondingScope,
    apps: Vec<String>,
    capped_links: Vec<String>,
}

impl TryFrom<RawBondingConfig> for BondingConfig {
    type Error = String;
    fn try_from(r: RawBondingConfig) -> Result<Self, String> {
        BondingConfig { enabled: r.enabled, scope: r.scope, apps: r.apps, capped_links: r.capped_links }.normalized()
    }
}

impl BondingConfig {
    /// Checks every entry and returns the lists in their stored form (see [`BondingConfig`]).
    pub fn normalized(self) -> Result<Self, String> {
        let apps = normalize_list("bonding.apps", self.apps, crate::tunnel_rules::normalize_app)?;
        let list = "bonding.capped_links";
        if self.capped_links.len() > MAX_TUNNEL_ENTRIES {
            return Err(format!(
                "{list} may list at most {MAX_TUNNEL_ENTRIES} entries (it has {})",
                self.capped_links.len()
            ));
        }
        let mut capped_links: Vec<String> = Vec::with_capacity(self.capped_links.len());
        for name in self.capped_links {
            check_link_name(&name).map_err(|why| format!("{list}: {} {why}", shown_entry(&name)))?;
            if !capped_links.iter().any(|n| crate::names::same(n, &name)) {
                capped_links.push(name);
            }
        }
        Ok(Self { apps, capped_links, ..self })
    }
}

/// A connection (adapter) name as `bonding.capped_links` lists it: 1 to 256 characters, without
/// control characters or spaces at either end. The error says why, without the name.
fn check_link_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.chars().count() > MAX_LINK_NAME {
        return Err(format!("must be a connection name of 1 to {MAX_LINK_NAME} characters"));
    }
    if name.chars().any(char::is_control) || name.trim() != name {
        return Err("is not a valid connection name".into());
    }
    Ok(())
}

/// Which tunnel flows are bonded. In the file: `"all"` or `"listed"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BondingScope {
    /// Every flow that goes through the tunnel.
    #[default]
    All,
    /// Only the flows of the programs in `bonding.apps`.
    Listed,
}

impl BondingScope {
    /// The value as written in `linkfuse.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Listed => "listed",
        }
    }
}

/// Games (0.8): programs whose flows get a route of their own and go before bulk traffic in
/// the tunnel. Whole-system mode with the tunnel on only; with the tunnel off or unavailable,
/// games go direct.
///
/// When read from a file, each name is checked like `tunnel.apps` (lower-cased); a game listed
/// twice keeps its first entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawGamesConfig")]
pub struct GamesConfig {
    /// Every listed game's packets go over two links at once, always through the server. Off by
    /// default.
    pub send_twice: bool,
    /// At most [`MAX_GAMES`].
    pub apps: Vec<GameEntry>,
}

/// `[games]` as written in the file, before it is checked.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawGamesConfig {
    send_twice: bool,
    apps: Vec<GameEntry>,
}

impl TryFrom<RawGamesConfig> for GamesConfig {
    type Error = String;
    fn try_from(r: RawGamesConfig) -> Result<Self, String> {
        GamesConfig { send_twice: r.send_twice, apps: r.apps }.normalized()
    }
}

impl GamesConfig {
    /// Checks every entry and returns the list in its stored form (see [`GamesConfig`]).
    pub fn normalized(self) -> Result<Self, String> {
        let list = "games.apps";
        if self.apps.len() > MAX_GAMES {
            return Err(format!("{list} may list at most {MAX_GAMES} games (it has {})", self.apps.len()));
        }
        let mut apps: Vec<GameEntry> = Vec::with_capacity(self.apps.len());
        for e in self.apps {
            let name = crate::tunnel_rules::normalize_app(&e.name)
                .map_err(|why| format!("{list}: {} {why}", shown_entry(&e.name)))?;
            if !apps.iter().any(|a| a.name == name) {
                apps.push(GameEntry { name, route: e.route });
            }
        }
        Ok(Self { apps, ..self })
    }
}

/// One listed game: `{ name = "cs2.exe", route = "auto" }`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameEntry {
    /// The program's file name, lower-case.
    pub name: String,
    #[serde(default)]
    pub route: GameRouteChoice,
}

/// Which way a listed game goes. In the file: `"auto"`, `"direct"` or `"server"`. Send twice
/// always uses the server, whatever this says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GameRouteChoice {
    /// The faster of the two, as measured (see `game_routes`); direct until measured.
    #[default]
    Auto,
    /// Always direct.
    Direct,
    /// Always through the server.
    Server,
}

impl GameRouteChoice {
    /// The value as written in `linkfuse.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Direct => "direct",
            Self::Server => "server",
        }
    }
}

/// The encrypted tunnel to your own server (whole-system mode only).
///
/// The tunnel works only when both `server` and `server_key` are set. With a mode other than
/// `Off` but no server or key, the file is still valid: the tunnel just stays off and every flow
/// goes direct (see [`TunnelConfig::effective_mode`]).
///
/// When read from a file, the lists are checked, lower-cased, a trailing dot is removed from
/// domains, and duplicates are dropped (the first one is kept, in order).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawTunnelConfig")]
pub struct TunnelConfig {
    pub mode: TunnelMode,
    /// The server's IPv4 address and UDP port (`"ip:port"`). The tunnel is IPv4 only.
    pub server: Option<SocketAddr>,
    /// The server's public key: 32 bytes as standard base64 (44 characters).
    pub server_key: Option<String>,
    /// Program file names, such as `discord.exe` (lower-case).
    pub apps: Vec<String>,
    /// Domain names (`klikbca.com`) and wildcards (`*.go.id`, which matches names below `go.id`
    /// but not `go.id` itself), lower-case.
    pub domains: Vec<String>,
    /// Interactive packets (small ones, and a listed game's) go before bulk traffic in the
    /// tunnel (0.8). On by default; off only for troubleshooting.
    pub priority: bool,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        let (apps, domains) = (Vec::new(), Vec::new());
        Self { mode: TunnelMode::Off, server: None, server_key: None, apps, domains, priority: true }
    }
}

/// `[tunnel]` as written in the file, before it is checked.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawTunnelConfig {
    mode: TunnelMode,
    server: Option<SocketAddr>,
    server_key: Option<String>,
    apps: Vec<String>,
    domains: Vec<String>,
    priority: bool,
}

impl Default for RawTunnelConfig {
    fn default() -> Self {
        let TunnelConfig { mode, server, server_key, apps, domains, priority } = TunnelConfig::default();
        Self { mode, server, server_key, apps, domains, priority }
    }
}

impl TryFrom<RawTunnelConfig> for TunnelConfig {
    type Error = String;
    fn try_from(r: RawTunnelConfig) -> Result<Self, String> {
        let RawTunnelConfig { mode, server, server_key, apps, domains, priority } = r;
        TunnelConfig { mode, server, server_key, apps, domains, priority }.normalized()
    }
}

impl TunnelConfig {
    /// Whether a server and its key are set, so the tunnel can run.
    pub fn is_paired(&self) -> bool {
        self.server.is_some() && self.server_key.is_some()
    }

    /// The mode that applies: `Off` until a server and key are set.
    pub fn effective_mode(&self) -> TunnelMode {
        if self.is_paired() { self.mode } else { TunnelMode::Off }
    }

    /// Checks every value and returns the lists in their stored form (see [`TunnelConfig`]).
    /// The error names the bad entry and its list.
    pub fn normalized(self) -> Result<Self, String> {
        if let Some(addr) = self.server {
            check_tunnel_server(addr)?;
        }
        if let Some(key) = &self.server_key
            && !is_public_key(key)
        {
            return Err("tunnel.server_key is not a public key: it must be 44 characters of base64 (32 bytes), \
                        as printed by the server's install script"
                .into());
        }
        let apps = normalize_list("tunnel.apps", self.apps, crate::tunnel_rules::normalize_app)?;
        let domains = normalize_list("tunnel.domains", self.domains, crate::tunnel_rules::normalize_domain)?;
        Ok(Self { apps, domains, ..self })
    }
}

/// Checks a program's full path from `system.outside_apps` and returns its stored form: without
/// quotes around it and with `\` between folders. Only a path with a drive letter: LinkFuse runs as
/// administrator and looks at the file. A drive or a link can still lead to another computer;
/// whole-system mode sees that when it looks, and doesn't let such a program through. The error completes "`path` …".
pub fn normalize_program_path(path: &str) -> Result<String, String> {
    const EXAMPLE: &str = r"C:\Program Files\WireGuard\wireguard.exe";
    let path = path.trim();
    let path = path.strip_prefix('"').and_then(|p| p.strip_suffix('"')).unwrap_or(path);
    if path.chars().count() > MAX_PROGRAM_PATH {
        return Err(format!("is longer than {MAX_PROGRAM_PATH} characters"));
    }
    let path = path.replace('/', r"\");
    let folders = match path.as_bytes() {
        [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic() => &path[3..],
        _ => return Err(format!("must be a full path on this PC, like {EXAMPLE}")),
    };
    // A part that ends in a dot or a space means another name to Windows; ".." is one of them.
    let odd = |part: &str| part.is_empty() || part.ends_with(['.', ' ']);
    if folders.chars().any(|c| c.is_control() || "<>:\"|?*".contains(c)) || folders.split('\\').any(odd) {
        return Err("is not a valid path".into());
    }
    let file = folders.rsplit('\\').next().unwrap_or_default().to_lowercase();
    match file.strip_suffix(".exe") {
        Some(stem) if !stem.is_empty() => Ok(path),
        _ => Err(format!("must end with the program's file, like {EXAMPLE}")),
    }
}

/// Checks each entry of a list and drops duplicates, keeping the first one.
fn normalize_list(
    list: &str,
    entries: Vec<String>,
    normalize: fn(&str) -> Result<String, String>,
) -> Result<Vec<String>, String> {
    if entries.len() > MAX_TUNNEL_ENTRIES {
        return Err(format!("{list} may list at most {MAX_TUNNEL_ENTRIES} entries (it has {})", entries.len()));
    }
    let mut seen = std::collections::HashSet::with_capacity(entries.len());
    let mut out = Vec::with_capacity(entries.len());
    for e in &entries {
        let n = normalize(e).map_err(|why| format!("{list}: {} {why}", shown_entry(e)))?;
        if seen.insert(n.clone()) {
            out.push(n);
        }
    }
    Ok(out)
}

/// An entry as an error message shows it: quoted, and cut to 80 characters plus "…" so a huge
/// entry doesn't fill the message.
fn shown_entry(entry: &str) -> String {
    const MAX_SHOWN: usize = 80;
    match entry.char_indices().nth(MAX_SHOWN) {
        Some((cut, _)) => format!("{:?}", format!("{}…", &entry[..cut])),
        None => format!("{entry:?}"),
    }
}

/// The tunnel server must be a normal IPv4 address with a port.
fn check_tunnel_server(addr: SocketAddr) -> Result<(), String> {
    let SocketAddr::V4(v4) = addr else {
        return Err(format!(
            "tunnel.server {addr}: the tunnel only works over IPv4; use the server's IPv4 address"
        ));
    };
    let ip = v4.ip();
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(format!("tunnel.server {addr}: not a normal unicast IPv4 address"));
    }
    if v4.port() == 0 {
        return Err(format!("tunnel.server {addr}: port 0 is not allowed"));
    }
    Ok(())
}

/// Reads a tunnel server address typed in the pairing flow: `ip` or `ip:port`, IPv4 only. The
/// port defaults to [`DEFAULT_TUNNEL_PORT`].
pub fn parse_tunnel_server(text: &str) -> Result<SocketAddr, String> {
    let text = text.trim();
    let addr = if let Ok(addr) = text.parse::<SocketAddr>() {
        addr
    } else if let Ok(ip) = text.parse::<std::net::IpAddr>() {
        SocketAddr::new(ip, DEFAULT_TUNNEL_PORT)
    } else {
        return Err(format!("{text:?} is not an IPv4 address or ip:port"));
    };
    check_tunnel_server(addr)?;
    Ok(addr)
}

/// Whether `s` is a public key in the form the tunnel uses: standard base64 with padding,
/// 44 characters, 32 bytes. The same rule as `linkfuse_wire::keys::PublicKey::from_base64`
/// (a test checks that they agree); checked here so this crate needs no crypto crates.
fn is_public_key(s: &str) -> bool {
    use base64::Engine as _;
    if s.len() != 44 {
        return false;
    }
    let mut out = [0u8; 33];
    matches!(base64::engine::general_purpose::STANDARD.decode_slice(s, &mut out), Ok(32))
}

/// Which new flows use the tunnel. In the file: `"off"`, `"all"`, `"only_listed"` or
/// `"all_except"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunnelMode {
    /// No flow uses the tunnel.
    #[default]
    Off,
    /// Every flow uses the tunnel.
    All,
    /// Only flows of the listed apps or to the listed domains.
    OnlyListed,
    /// Every flow except those of the listed apps or to the listed domains.
    AllExcept,
}

impl TunnelMode {
    /// The value as written in `linkfuse.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::All => "all",
            Self::OnlyListed => "only_listed",
            Self::AllExcept => "all_except",
        }
    }
}

impl<'de> Deserialize<'de> for TunnelMode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = TunnelMode;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str(r#""off", "all", "only_listed" or "all_except""#)
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<TunnelMode, E> {
                match v {
                    "off" => Ok(TunnelMode::Off),
                    "all" => Ok(TunnelMode::All),
                    "only_listed" => Ok(TunnelMode::OnlyListed),
                    "all_except" => Ok(TunnelMode::AllExcept),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Str(v), &self)),
                }
            }
        }
        d.deserialize_any(V)
    }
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
    /// Refuse connections of other programs that leave directly over one of LinkFuse's links
    /// (browsers do that in video calls), so that every app goes through LinkFuse.
    pub keep_apps_inside: bool,
    /// Programs that may still pick a link themselves: full paths (see [`normalize_program_path`]).
    pub outside_apps: Vec<String>,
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
            keep_apps_inside: true,
            outside_apps: Vec::new(),
        }
    }
}

impl SystemConfig {
    /// The settings with `outside_apps` in its stored form: each path once.
    pub fn normalized(self) -> Result<Self, String> {
        let list = "system.outside_apps";
        if self.outside_apps.len() > MAX_OUTSIDE_APPS {
            let has = self.outside_apps.len();
            return Err(format!("{list} may list at most {MAX_OUTSIDE_APPS} programs (it has {has})"));
        }
        let mut apps: Vec<String> = Vec::with_capacity(self.outside_apps.len());
        for path in &self.outside_apps {
            let path = normalize_program_path(path).map_err(|why| format!("{list}: {} {why}", shown_entry(path)))?;
            if !apps.iter().any(|a| a.to_lowercase() == path.to_lowercase()) {
                apps.push(path);
            }
        }
        Ok(Self { outside_apps: apps, ..self })
    }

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
    /// A TCP connection closes after this long without data. TCP keep-alive finds dead ones long
    /// before that. Sooner in some cases, see `linkfuse_proxy::relay::IdleRule`.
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
            // 2 hours 4 minutes: the least that RFC 5382 asks of a router.
            idle_timeout_secs: 7440,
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
        let mut cfg: Config = toml::from_str(text)?;
        cfg.system = cfg.system.normalized().map_err(ConfigError::Invalid)?;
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
        // Already checked when read from a file; this covers a config made in code.
        self.system.clone().normalized().map_err(ConfigError::Invalid)?;
        self.tunnel.clone().normalized().map_err(ConfigError::Invalid)?;
        self.bonding.clone().normalized().map_err(ConfigError::Invalid)?;
        self.games.clone().normalized().map_err(ConfigError::Invalid)?;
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
    fn apps_stay_inside_by_default() {
        for text in ["", "[system]\nipv6 = \"route\""] {
            let s = Config::from_toml(text).expect("valid").system;
            assert!(s.keep_apps_inside, "{text:?}");
            assert!(s.outside_apps.is_empty(), "{text:?}");
        }
        assert!(!Config::from_toml("[system]\nkeep_apps_inside = false").expect("valid").system.keep_apps_inside);
    }

    #[test]
    fn a_program_path_is_a_full_path_on_a_local_drive() {
        let ok = |s: &str| normalize_program_path(s).expect(s);
        assert_eq!(ok(r"C:\Program Files\WireGuard\wireguard.exe"), r"C:\Program Files\WireGuard\wireguard.exe");
        assert_eq!(ok("  \"D:/x/y.exe\" "), r"D:\x\y.exe");
        assert_eq!(ok(r"c:\Tools\Ünï.EXE"), r"c:\Tools\Ünï.EXE");
        let long = format!(r"C:\{}.exe", "a".repeat(260));
        let bad = [
            "",
            "\"\"",
            "wireguard.exe",
            r"\wireguard.exe",
            r"\\server\share\x.exe",
            "//server/share/x.exe",
            r"\\?\C:\x.exe",
            r"\\.\C:\x.exe",
            "C:x.exe",
            r"1:\x.exe",
            r"C:\",
            r"C:\Program Files",
            r"C:\.exe",
            r"C:\a\..\b.exe",
            r"C:\a\.\b.exe",
            r"C:\a\\b.exe",
            r"C:\a \b.exe",
            "C:\\a\tb.exe",
            r"C:\a*.exe",
            r"C:\x.exe:stream",
            r"C:\x.exe:stream.exe",
            &long,
        ];
        for path in bad {
            assert!(normalize_program_path(path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn outside_apps_are_listed_once_and_at_most_64() {
        let list = |paths: &[String]| Config::from_toml(&format!("[system]\noutside_apps = {paths:?}"));
        let cfg = list(&[r"C:\VPN\vpn.exe".into(), "c:/vpn/VPN.exe".into(), r"C:\b.exe".into()]).expect("valid");
        assert_eq!(cfg.system.outside_apps, [r"C:\VPN\vpn.exe", r"C:\b.exe"]);
        let many = |n: usize| (0..n).map(|i| format!(r"C:\{i}.exe")).collect::<Vec<_>>();
        assert_eq!(list(&many(MAX_OUTSIDE_APPS)).expect("valid").system.outside_apps.len(), MAX_OUTSIDE_APPS);
        for bad in [many(MAX_OUTSIDE_APPS + 1), vec!["vpn.exe".into()]] {
            match list(&bad) {
                Err(ConfigError::Invalid(why)) => assert!(why.contains("system.outside_apps"), "{why}"),
                other => panic!("{other:?}"),
            }
        }
        // A config made in code is checked too.
        let mut cfg = Config::default();
        cfg.system.outside_apps = vec!["vpn.exe".into()];
        assert!(cfg.validate().is_err());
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
        assert_eq!(cfg.tunnel, TunnelConfig::default());
        assert_eq!(cfg.bonding, BondingConfig::default());
        assert_eq!(cfg.games, GamesConfig::default());
        // The example writes each new key with its default.
        let bonding = ["[bonding]", "enabled = false", "scope = \"all\"", "capped_links = []"];
        let keys = bonding.into_iter().chain(["[games]", "send_twice = false"]);
        for key in keys {
            assert!(text.contains(key), "{key}");
        }
        assert!(text.contains("priority = true"));
    }

    #[test]
    fn bonding_games_and_priority_defaults() {
        let cfg = Config::default();
        assert!(!cfg.bonding.enabled, "bonding is off by default");
        assert_eq!(cfg.bonding.scope, BondingScope::All);
        assert!(cfg.bonding.apps.is_empty() && cfg.bonding.capped_links.is_empty());
        assert!(!cfg.games.send_twice, "send twice is off by default");
        assert!(cfg.games.apps.is_empty());
        assert!(cfg.tunnel.priority, "priority is on by default");
        assert!(TunnelConfig::default().priority);
    }

    #[test]
    fn bonding_games_and_priority_round_trip() {
        let cfg = Config::from_toml(
            "[bonding]\nenabled = true\nscope = \"listed\"\napps = [\"IDM.exe\", \"steam.exe\", \"idm.exe\"]\n\
             capped_links = [\"Ethernet 3\", \"ETHERNET 3\", \"Wi-Fi 2\"]\n\
             [games]\nsend_twice = true\n\
             apps = [{ name = \"CS2.exe\", route = \"server\" }, { name = \"valorant.exe\" }, \
                     { name = \"cs2.exe\", route = \"direct\" }, { name = \"dota2.exe\", route = \"direct\" }]\n\
             [tunnel]\npriority = false",
        )
        .expect("valid");
        assert_eq!(
            cfg.bonding,
            BondingConfig {
                enabled: true,
                scope: BondingScope::Listed,
                apps: vec!["idm.exe".into(), "steam.exe".into()],
                capped_links: vec!["Ethernet 3".into(), "Wi-Fi 2".into()],
            },
            "apps lower-cased, duplicates dropped (the first kept), link names kept as written"
        );
        assert!(cfg.games.send_twice);
        assert_eq!(
            cfg.games.apps,
            [
                GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Server },
                GameEntry { name: "valorant.exe".into(), route: GameRouteChoice::Auto },
                GameEntry { name: "dota2.exe".into(), route: GameRouteChoice::Direct },
            ],
            "the route defaults to auto; the first entry of a game wins"
        );
        assert!(!cfg.tunnel.priority);
        for (text, scope) in [("all", BondingScope::All), ("listed", BondingScope::Listed)] {
            let c = Config::from_toml(&format!("[bonding]\nscope = \"{text}\"")).expect(text);
            assert_eq!((c.bonding.scope, scope.as_str()), (scope, text), "written as read");
        }
        for (text, route) in
            [("auto", GameRouteChoice::Auto), ("direct", GameRouteChoice::Direct), ("server", GameRouteChoice::Server)]
        {
            let toml = format!("[games]\napps = [{{ name = \"a.exe\", route = \"{text}\" }}]");
            let c = Config::from_toml(&toml).expect(text);
            assert_eq!((c.games.apps[0].route, route.as_str()), (route, text), "written as read");
        }
    }

    #[test]
    fn bonding_and_games_limits_and_bad_entries() {
        let many = |n: usize, f: &dyn Fn(usize) -> String| (0..n).map(f).collect::<Vec<_>>().join(", ");
        let apps = |n| many(n, &|i| format!("\"a{i}.exe\""));
        let links = |n| many(n, &|i| format!("\"Ethernet {i}\""));
        let games = |n| many(n, &|i| format!("{{ name = \"g{i}.exe\" }}"));
        assert!(Config::from_toml(&format!("[bonding]\napps = [{}]", apps(256))).is_ok());
        assert!(Config::from_toml(&format!("[bonding]\ncapped_links = [{}]", links(256))).is_ok());
        assert!(Config::from_toml(&format!("[games]\napps = [{}]", games(64))).is_ok());
        for (text, list, max) in [
            (format!("[bonding]\napps = [{}]", apps(257)), "bonding.apps", "256"),
            (format!("[bonding]\ncapped_links = [{}]", links(257)), "bonding.capped_links", "256"),
            (format!("[games]\napps = [{}]", games(65)), "games.apps", "64"),
        ] {
            let err = Config::from_toml(&text).expect_err(list).to_string();
            assert!(err.contains(list) && err.contains(max), "{err}");
        }
        // Bad entries are refused like the tunnel's lists: the list and the entry are named.
        for (text, list, entry) in [
            ("[bonding]\napps = [\"ok.exe\", \"discord\"]", "bonding.apps", "\"discord\""),
            ("[bonding]\napps = [\"C:\\\\x\\\\idm.exe\"]", "bonding.apps", "idm.exe"),
            ("[bonding]\ncapped_links = [\"\"]", "bonding.capped_links", "\"\""),
            ("[bonding]\ncapped_links = [\" Ethernet 3\"]", "bonding.capped_links", "\" Ethernet 3\""),
            ("[bonding]\ncapped_links = [\"Eth\\u0001\"]", "bonding.capped_links", "Eth"),
            ("[games]\napps = [{ name = \"cs2\" }]", "games.apps", "\"cs2\""),
            ("[games]\napps = [{ name = \"a/cs2.exe\" }]", "games.apps", "\"a/cs2.exe\""),
        ] {
            let err = Config::from_toml(text).expect_err(text).to_string();
            assert!(err.contains(list) && err.contains(entry), "{text}: {err}");
        }
        let long_link = "x".repeat(257);
        let toml = format!("[bonding]\ncapped_links = [\"{long_link}\"]");
        let err = Config::from_toml(&toml).expect_err("long").to_string();
        assert!(err.contains("bonding.capped_links") && err.len() < 400, "{err}");
        // Bad values name the allowed ones; unknown keys are refused.
        let err = Config::from_toml("[bonding]\nscope = \"some\"").expect_err("scope").to_string();
        assert!(err.contains("all") && err.contains("listed"), "{err}");
        let bad_route = "[games]\napps = [{ name = \"a.exe\", route = \"fast\" }]";
        let err = Config::from_toml(bad_route).expect_err("route").to_string();
        assert!(err.contains("auto") && err.contains("direct") && err.contains("server"), "{err}");
        for bad in [
            "[bonding]\nenable = true",
            "[games]\nsend_twise = true",
            "[games]\napps = [{ name = \"a.exe\", via = \"server\" }]",
            "[games]\napps = [\"a.exe\"]",
            "[tunnel]\npriority = \"yes\"",
        ] {
            assert!(Config::from_toml(bad).is_err(), "{bad}");
        }
        // A config made in code is checked too.
        let bad = GameEntry { name: "x".into(), route: GameRouteChoice::Auto };
        let cfg = Config { games: GamesConfig { apps: vec![bad], ..GamesConfig::default() }, ..Config::default() };
        assert!(cfg.validate().is_err());
    }

    /// A `linkfuse.toml` as LinkFuse 0.7.1 wrote it (every 0.7.1 section, and the tunnel paired).
    const CONFIG_0_7_1: &str = "# LinkFuse settings. Edited by the LinkFuse window; comments are kept.\r\n\r\n\
        [proxy]\r\nsocks_listen = \"127.0.0.1:1080\"\r\nhttp_listen = \"127.0.0.1:8080\"\r\nmax_connections = 1024\r\n\
        allow_private_dns_targets = false\r\nconnect_timeout_secs = 10\r\n\r\n\
        [links]\r\nexclude = [\"vEthernet (WSL)\"]\r\nauto_weights = true\r\ndata_saver = \"backup\"\r\n\r\n\
        [links.data_caps]\r\n\"Ethernet 3\" = 1024\r\n\r\n[system]\r\nipv6 = \"block\"\r\n\r\n\
        [game]\r\nenabled = true\r\nbulk_udp_ports = [443]\r\n\r\n[notifications]\r\nenabled = true\r\n\r\n\
        [tunnel]\r\napps = []\r\nmode = \"all_except\"\r\nserver = \"203.0.113.7:443\"\r\n\
        server_key = \"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\"\r\ndomains = [\"klikbca.com\", \"*.go.id\"]\r\n";

    #[test]
    fn old_config_loads() {
        let cfg = Config::from_toml(CONFIG_0_7_1).expect("a 0.7.1 file loads unchanged");
        assert_eq!(cfg.tunnel.mode, TunnelMode::AllExcept);
        assert!(cfg.tunnel.is_paired());
        assert_eq!(cfg.links.data_cap_bytes("Ethernet 3"), Some(1024 * 1024 * 1024));
        // The 0.8 settings are at their defaults: behaviour as in 0.7.1.
        assert_eq!(cfg.bonding, BondingConfig::default());
        assert_eq!(cfg.games, GamesConfig::default());
        assert!(cfg.tunnel.priority);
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
    fn tunnel_modes_parse_and_default_off() {
        let mode = |s: &str| Config::from_toml(s).map(|c| c.tunnel.mode);
        assert_eq!(Config::default().tunnel.mode, TunnelMode::Off);
        assert_eq!(mode("").expect("no section"), TunnelMode::Off);
        assert_eq!(mode("[tunnel]\napps = []").expect("no mode key"), TunnelMode::Off);
        for (text, want) in [
            ("off", TunnelMode::Off),
            ("all", TunnelMode::All),
            ("only_listed", TunnelMode::OnlyListed),
            ("all_except", TunnelMode::AllExcept),
        ] {
            assert_eq!(mode(&format!("[tunnel]\nmode = \"{text}\"")).expect(text), want);
            assert_eq!(want.as_str(), text, "written as read");
        }
        for bad in ["\"ALL\"", "\"sometimes\"", "\"\"", "true", "1"] {
            let err = mode(&format!("[tunnel]\nmode = {bad}")).expect_err(bad).to_string();
            for allowed in ["off", "all", "only_listed", "all_except"] {
                assert!(err.contains(allowed), "{bad}: {err}");
            }
        }
        // A mode without a server or key is not an error: the tunnel just stays off.
        let cfg = Config::from_toml("[tunnel]\nmode = \"all\"").expect("valid");
        assert!(!cfg.tunnel.is_paired());
        assert_eq!(cfg.tunnel.effective_mode(), TunnelMode::Off);
        assert!(Config::from_toml("[tunnel]\nmodes = \"all\"").is_err(), "unknown key");
    }

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    #[test]
    fn tunnel_server_and_key() {
        let cfg = Config::from_toml(&format!(
            "[tunnel]\nmode = \"all_except\"\nserver = \"203.0.113.7:443\"\nserver_key = \"{KEY}\""
        ))
        .expect("valid");
        assert_eq!(cfg.tunnel.server, Some(SocketAddr::from(([203, 0, 113, 7], 443))));
        assert_eq!(cfg.tunnel.server_key.as_deref(), Some(KEY));
        assert!(cfg.tunnel.is_paired());
        assert_eq!(cfg.tunnel.effective_mode(), TunnelMode::AllExcept);

        let err = Config::from_toml("[tunnel]\nserver = \"[2001:db8::1]:443\"").expect_err("v6").to_string();
        assert!(err.contains("IPv4"), "{err}");
        for bad in ["\"203.0.113.7\"", "\"203.0.113.7:0\"", "\"0.0.0.0:443\"", "\"224.0.0.1:443\"", "\"server:443\""] {
            assert!(Config::from_toml(&format!("[tunnel]\nserver = {bad}")).is_err(), "{bad}");
        }
        for bad in ["", "AAEC", " AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "!AECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="] {
            let err = Config::from_toml(&format!("[tunnel]\nserver_key = \"{bad}\"")).expect_err(bad).to_string();
            assert!(err.contains("server_key"), "{bad}: {err}");
        }
        // The pairing flow's address parser: the port is optional and defaults to 443.
        assert_eq!(parse_tunnel_server("203.0.113.7"), Ok(SocketAddr::from(([203, 0, 113, 7], DEFAULT_TUNNEL_PORT))));
        assert_eq!(parse_tunnel_server(" 203.0.113.7:51820 "), Ok(SocketAddr::from(([203, 0, 113, 7], 51820))));
        assert!(parse_tunnel_server("[2001:db8::1]:443").expect_err("v6").contains("IPv4"));
        assert!(parse_tunnel_server("example.com").is_err());
    }

    #[test]
    fn tunnel_key_check_agrees_with_the_wire_crate() {
        for _ in 0..20 {
            let key = linkfuse_wire::keys::StaticKeypair::generate().public.to_base64();
            Config::from_toml(&format!("[tunnel]\nserver_key = \"{key}\"")).expect("a real key is accepted");
        }
        // Too short, too long, and 44 characters that decode to 33 bytes.
        for bad in [&KEY[..43], &format!("{KEY}A"), "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"] {
            assert!(linkfuse_wire::keys::PublicKey::from_base64(bad).is_err());
            assert!(Config::from_toml(&format!("[tunnel]\nserver_key = \"{bad}\"")).is_err(), "{bad}");
        }
    }

    /// How an error shows an entry: quoted, cut to 80 characters plus "…".
    fn shown(entry: &str) -> String {
        if entry.chars().count() > 80 {
            format!("{:?}", entry.chars().take(80).chain(['…']).collect::<String>())
        } else {
            format!("{entry:?}")
        }
    }

    #[test]
    fn a_long_bad_entry_is_cut_in_the_error() {
        let long_domain = format!("{}.com", "a".repeat(1000));
        let long_app = format!("{}.ex", "b".repeat(1000));
        for (list, cfg) in [
            ("tunnel.domains", TunnelConfig { domains: vec![long_domain.clone()], ..TunnelConfig::default() }),
            ("tunnel.apps", TunnelConfig { apps: vec![long_app.clone()], ..TunnelConfig::default() }),
        ] {
            let err = cfg.normalized().expect_err("too long");
            assert!(err.starts_with(list), "{err}");
            assert!(err.len() < 250, "{} characters: {err}", err.len());
            let cut = if list == "tunnel.apps" { &long_app } else { &long_domain };
            assert!(err.contains(&shown(cut)), "{err}");
        }
        // Through the file too: the TOML error quotes only the `[tunnel]` line.
        let err = Config::from_toml(&format!("[tunnel]\ndomains = [\"{long_domain}\"]")).expect_err("long").to_string();
        assert!(err.len() < 400 && err.contains(&shown(&long_domain)), "{err}");
        // A short entry is shown whole.
        let err = TunnelConfig { apps: vec!["x.ex".into()], ..TunnelConfig::default() }.normalized().expect_err("bad");
        assert!(err.contains("\"x.ex\" "), "{err}");
    }

    #[test]
    fn bad_patterns_are_refused_with_the_entry() {
        for bad in [
            "com",
            "*.com",
            "*",
            "*.",
            "a..com",
            ".example.com",
            "-bad.com",
            "bad-.com",
            "ex ample.com",
            "foo.*.com",
            "*foo.com",
            "**.foo.com",
            "fo_o.com",
            "bücher.de",
            "1.2.3.4",
            "example.com..",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}comx", "abcdefghi.".repeat(25)), // 254 characters
        ] {
            let err = Config::from_toml(&format!("[tunnel]\ndomains = [\"ok.com\", \"{bad}\"]"))
                .expect_err(bad)
                .to_string();
            assert!(err.contains("tunnel.domains") && err.contains(&shown(bad)), "{bad}: {err}");
        }
        for bad in [
            "discord",
            "discord.ex",
            ".exe",
            "C:\\Apps\\discord.exe",
            "apps/discord.exe",
            "c:discord.exe",
            "dis*cord.exe",
            " discord.exe",
            &format!("{}.exe", "a".repeat(252)),
        ] {
            let toml_str = bad.replace('\\', "\\\\");
            let err = Config::from_toml(&format!("[tunnel]\napps = [\"ok.exe\", \"{toml_str}\"]"))
                .expect_err(bad)
                .to_string();
            assert!(err.contains("tunnel.apps") && err.contains(&shown(bad)), "{bad}: {err}");
        }
        let many = |n: usize, f: &dyn Fn(usize) -> String| {
            (0..n).map(|i| format!("\"{}\"", f(i))).collect::<Vec<_>>().join(", ")
        };
        assert!(Config::from_toml(&format!("[tunnel]\ndomains = [{}]", many(256, &|i| format!("d{i}.com")))).is_ok());
        let err = Config::from_toml(&format!("[tunnel]\ndomains = [{}]", many(257, &|i| format!("d{i}.com"))))
            .expect_err("too many")
            .to_string();
        assert!(err.contains("tunnel.domains") && err.contains("256"), "{err}");
        let err = Config::from_toml(&format!("[tunnel]\napps = [{}]", many(257, &|i| format!("a{i}.exe"))))
            .expect_err("too many")
            .to_string();
        assert!(err.contains("tunnel.apps") && err.contains("256"), "{err}");
    }

    #[test]
    fn tunnel_lists_are_lower_cased_and_deduplicated() {
        let cfg = Config::from_toml(
            "[tunnel]\napps = [\"Discord.EXE\", \"steam.exe\", \"discord.exe\"]\n\
             domains = [\"KlikBCA.com.\", \"*.Go.ID\", \"klikbca.com\", \"x-1.example.co.id\"]",
        )
        .expect("valid");
        assert_eq!(cfg.tunnel.apps, ["discord.exe", "steam.exe"]);
        assert_eq!(cfg.tunnel.domains, ["klikbca.com", "*.go.id", "x-1.example.co.id"]);
        let longest = format!("{}.exe", "a".repeat(251));
        Config::from_toml(&format!("[tunnel]\napps = [\"{longest}\"]")).expect("255 characters is fine");
        let longest = format!("*.{}com", "abcdefghi.".repeat(25));
        Config::from_toml(&format!("[tunnel]\ndomains = [\"{longest}\"]")).expect("253 characters after *. is fine");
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
