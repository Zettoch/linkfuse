//! Network adapter discovery, and pinging over one adapter ([`ping_from`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

#[cfg(windows)]
mod windows;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the OS returned error {0} while listing network adapters")]
    Os(u32),
    #[error("listing network adapters is not implemented on this platform yet")]
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkKind {
    Ethernet,
    Wifi,
    /// USB tethering from a phone (RNDIS / Apple Mobile Device Ethernet) or a USB network adapter.
    Usb,
    Cellular,
    /// Loopback, tunnels, VPNs and hypervisor switches. Never used as a link.
    Virtual,
    Other,
}

impl std::fmt::Display for LinkKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            LinkKind::Ethernet => "Ethernet",
            LinkKind::Wifi => "Wi-Fi",
            LinkKind::Usb => "USB",
            LinkKind::Cellular => "Cellular",
            LinkKind::Virtual => "Virtual",
            LinkKind::Other => "Other",
        })
    }
}

/// One network adapter as reported by the OS.
#[derive(Debug, Clone)]
pub struct Interface {
    /// Friendly name, e.g. "Wi-Fi" or "Ethernet 2". Used as the link's identity.
    pub name: String,
    /// Driver description, e.g. "Intel(R) Wi-Fi 6 AX201 160MHz".
    pub description: String,
    pub kind: LinkKind,
    pub up: bool,
    pub addrs: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
    /// Windows' id for the adapter: a GUID in uppercase, without braces. Used to match the
    /// adapter with what Windows says about the connection (for example, metered).
    pub adapter_id: Option<String>,
    /// The adapter's DNS servers, in Windows' order (see [`dns_servers`]).
    pub dns: Vec<IpAddr>,
    /// The networks the adapter itself is on, from its addresses, each once (see [`network_of`]).
    pub networks: Vec<(IpAddr, u8)>,
}

impl Interface {
    /// First IPv4 address that can reach the internet (has an IPv4 gateway, not link-local).
    pub fn usable_v4(&self) -> Option<Ipv4Addr> {
        if !self.gateways.iter().any(|g| matches!(g, IpAddr::V4(v) if !v.is_unspecified())) {
            return None;
        }
        self.addrs.iter().find_map(|a| match a {
            IpAddr::V4(v) if !v.is_loopback() && !v.is_link_local() && !v.is_unspecified() => Some(*v),
            _ => None,
        })
    }

    /// First global IPv6 address, if the adapter also has an IPv6 gateway.
    pub fn usable_v6(&self) -> Option<Ipv6Addr> {
        if !self.gateways.iter().any(|g| matches!(g, IpAddr::V6(v) if !v.is_unspecified())) {
            return None;
        }
        self.addrs.iter().find_map(|a| match a {
            IpAddr::V6(v) if is_global_v6(v) => Some(*v),
            _ => None,
        })
    }

    /// Whether the adapter has a global IPv6 address (not loopback, link-local or unique-local),
    /// with or without an IPv6 gateway. A VPN such as WireGuard routes `::/0` on its tunnel
    /// without a next hop, so it has no gateway. (`usable_v6` is for links: they need one.)
    pub fn has_global_v6(&self) -> bool {
        self.addrs.iter().any(|a| matches!(a, IpAddr::V6(v) if is_global_v6(v)))
    }

    /// Whether this is a phone's USB tethering (Android's RNDIS, or an iPhone). Windows may give a
    /// phone a new adapter, with a new name, when it's plugged into another USB port.
    pub fn is_phone_tethering(&self) -> bool {
        is_phone_tethering(&self.description)
    }

    /// Whether this adapter can be used as a LinkFuse link.
    pub fn is_usable(&self) -> bool {
        self.up
            && self.kind != LinkKind::Virtual
            && (self.usable_v4().is_some() || self.usable_v6().is_some())
    }
}

/// Most DNS servers kept per adapter.
pub const MAX_DNS_SERVERS: usize = 8;

/// The usable DNS servers from an adapter's list: without unspecified addresses, without the
/// site-local `fec0::/10` placeholders Windows lists on adapters that have no IPv6 DNS server,
/// and without repeats. At most [`MAX_DNS_SERVERS`], in the given order.
pub fn dns_servers(found: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in found {
        if out.len() >= MAX_DNS_SERVERS {
            break;
        }
        let placeholder = match ip {
            IpAddr::V4(v) => v.is_unspecified(),
            IpAddr::V6(v) => v.is_unspecified() || (v.segments()[0] & 0xffc0) == 0xfec0,
        };
        if !placeholder && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

fn is_global_v6(v: &Ipv6Addr) -> bool {
    let s = v.segments()[0];
    !v.is_loopback()
        && !v.is_unspecified()
        && !v.is_multicast()
        && (s & 0xffc0) != 0xfe80 // link-local
        && (s & 0xfe00) != 0xfc00 // unique local
}

/// Whether a driver description is a phone's USB tethering. A USB Ethernet adapter (for example
/// "ASIX USB to Gigabit Ethernet") is not.
pub fn is_phone_tethering(description: &str) -> bool {
    let d = description.to_ascii_lowercase();
    ["rndis", "remote ndis", "apple mobile device"].iter().any(|w| d.contains(w))
}

/// Classify an adapter from its IANA ifType and driver description.
pub fn classify(if_type: u32, description: &str) -> LinkKind {
    const ETHERNET: u32 = 6;
    const LOOPBACK: u32 = 24;
    const IEEE80211: u32 = 71;
    const TUNNEL: u32 = 131;
    const WWANPP: u32 = 243;
    const WWANPP2: u32 = 244;

    let d = description.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| d.contains(w));
    let is_virtual = has(&[
        "hyper-v", "virtualbox", "vmware", "virtual", "tap-", "tap adapter", "wintun", "wireguard",
        "vpn", "loopback", "tailscale", "zerotier", "npcap",
    ]);
    let is_usb = has(&["rndis", "remote ndis", "apple mobile device", "usb"]);

    match if_type {
        LOOPBACK | TUNNEL => LinkKind::Virtual,
        IEEE80211 => LinkKind::Wifi,
        WWANPP | WWANPP2 => LinkKind::Cellular,
        _ if is_virtual => LinkKind::Virtual,
        // Bluetooth PAN (phone Bluetooth tethering) reports itself as Ethernet.
        _ if has(&["bluetooth"]) => LinkKind::Other,
        ETHERNET if is_usb => LinkKind::Usb,
        ETHERNET => LinkKind::Ethernet,
        _ => LinkKind::Other,
    }
}

/// Read an adapter GUID such as "{4D36E972-E325-11CE-BFC1-08002BE10318}". Braces are optional
/// and hex digits may be any case. Returns the uppercase form without braces, or `None` if the
/// text is not exactly a GUID.
pub fn parse_adapter_guid(s: &str) -> Option<String> {
    let inner = match (s.strip_prefix('{'), s.strip_suffix('}')) {
        (Some(_), Some(_)) => s.get(1..s.len() - 1)?,
        (None, None) => s,
        _ => return None,
    };
    let groups: Vec<&str> = inner.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    if groups.len() != lens.len() {
        return None;
    }
    for (g, len) in groups.iter().zip(lens) {
        if g.len() != len || !g.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some(inner.to_ascii_uppercase())
}

/// Make an OS-provided label safe to print: replaces control characters (terminal escape
/// sequences) and invisible bidi/zero-width characters (display spoofing) with '?', and caps
/// the length.
pub fn sanitize_label(s: &str) -> String {
    let bad = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
    };
    s.chars().take(256).map(|c| if bad(c) { '?' } else { c }).collect()
}

/// List all network adapters.
pub fn list() -> Result<Vec<Interface>, Error> {
    #[cfg(windows)]
    {
        windows::list()
    }
    #[cfg(not(windows))]
    {
        Err(Error::Unsupported)
    }
}

/// Two settings of one adapter, for one IP version. While either is on, Windows may send a
/// connection out through another adapter than the one whose address it is bound to (checked on
/// Windows 11, 2026-12-24), so LinkFuse can't pick the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSettings {
    /// These are the IPv6 settings; otherwise the IPv4 ones.
    pub v6: bool,
    /// The adapter's interface index now (Windows gives out new ones over time).
    pub if_index: u32,
    /// "Weak host send".
    pub weak_send: bool,
    /// Forwarding, as Windows turns it on to share the internet (Mobile Hotspot).
    pub forwarding: bool,
}

/// Reads [`HostSettings`] of the adapter with this [`Interface::adapter_id`]: one entry per IP
/// version it has, none when the adapter is gone.
pub fn host_settings(adapter_id: &str) -> std::io::Result<Vec<HostSettings>> {
    #[cfg(windows)]
    {
        windows::host_settings(adapter_id)
    }
    #[cfg(not(windows))]
    {
        let _ = adapter_id;
        Ok(Vec::new())
    }
}

/// Windows' own number for the adapter with this [`Interface::adapter_id`] (its LUID), which the
/// Windows filter knows it by. `None` when the adapter is gone, and on other systems than Windows.
pub fn luid(adapter_id: &str) -> std::io::Result<Option<u64>> {
    #[cfg(windows)]
    {
        windows::luid(adapter_id)
    }
    #[cfg(not(windows))]
    {
        let _ = adapter_id;
        Ok(None)
    }
}

/// The network that `addr` with this prefix length is in: `192.168.1.7` and 24 give
/// `192.168.1.0/24`. `None` when the prefix is longer than the address.
pub fn network_of(addr: IpAddr, prefix: u8) -> Option<(IpAddr, u8)> {
    let net = match addr {
        IpAddr::V4(a) => {
            let host = 32u32.checked_sub(prefix.into())?;
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & u32::MAX.checked_shl(host).unwrap_or(0)))
        }
        IpAddr::V6(a) => {
            let host = 128u32.checked_sub(prefix.into())?;
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & u128::MAX.checked_shl(host).unwrap_or(0)))
        }
    };
    Some((net, prefix))
}

/// The data each ping carries: 32 bytes, as Windows' own `ping` sends.
pub const PING_PAYLOAD: [u8; 32] = *b"abcdefghijklmnopqrstuvwabcdefghi";

/// The longest timeout [`ping_from`] hands to Windows.
const PING_TIMEOUT_MAX_MS: u32 = 10_000;

/// Sends one ICMP echo request from `src` (a link's own address, so it leaves through that
/// link) to `dst`, and returns the round-trip time of the answer. `None` without an answer from
/// `dst` within `timeout`, for addresses that can't be pinged (unspecified, broadcast,
/// multicast), and on other systems than Windows. Blocks the calling thread for up to
/// `timeout`: call it off the async runtime's threads.
pub fn ping_from(src: Ipv4Addr, dst: Ipv4Addr, timeout: Duration) -> Option<Duration> {
    if !ping_allowed(src, dst) {
        return None;
    }
    #[cfg(windows)]
    {
        windows::ping(src, dst, ping_timeout_ms(timeout))
    }
    #[cfg(not(windows))]
    {
        let _ = timeout;
        None
    }
}

/// Whether `src` and `dst` are addresses one ping can go between: neither unspecified,
/// broadcast nor multicast.
fn ping_allowed(src: Ipv4Addr, dst: Ipv4Addr) -> bool {
    [src, dst].iter().all(|a| !a.is_unspecified() && !a.is_broadcast() && !a.is_multicast())
}

/// `timeout` in whole milliseconds, as Windows takes it: at least 1, at most 10 s.
fn ping_timeout_ms(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX).clamp(1, PING_TIMEOUT_MAX_MS)
}

/// One ping answer, as Windows reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
struct PingReply {
    /// The status says it is an echo reply (not an error from a router on the way).
    success: bool,
    /// Who answered.
    from: Ipv4Addr,
    rtt_ms: u32,
    /// How many bytes of data came back.
    data_len: u16,
}

/// The round-trip time of `reply`, if it is the answer to our ping to `dst`: an echo reply,
/// from `dst`, with our payload's size, within the longest timeout.
#[cfg_attr(not(windows), allow(dead_code))]
fn reply_rtt(reply: &PingReply, dst: Ipv4Addr) -> Option<Duration> {
    let ours = reply.success
        && reply.from == dst
        && usize::from(reply.data_len) == PING_PAYLOAD.len()
        && reply.rtt_ms <= PING_TIMEOUT_MAX_MS;
    ours.then(|| Duration::from_millis(u64::from(reply.rtt_ms)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(addrs: &[&str], gws: &[&str]) -> Interface {
        Interface {
            name: "Wi-Fi".into(),
            description: "Intel Wi-Fi".into(),
            kind: LinkKind::Wifi,
            up: true,
            addrs: addrs.iter().map(|a| a.parse().expect("ip")).collect(),
            gateways: gws.iter().map(|a| a.parse().expect("ip")).collect(),
            adapter_id: None,
            dns: Vec::new(),
            networks: Vec::new(),
        }
    }

    #[test]
    fn the_network_of_an_address() {
        let of = |a: &str, prefix| network_of(a.parse().expect("ip"), prefix).map(|(n, p)| format!("{n}/{p}"));
        assert_eq!(of("192.168.100.7", 24).as_deref(), Some("192.168.100.0/24"));
        assert_eq!(of("100.70.1.2", 32).as_deref(), Some("100.70.1.2/32"));
        assert_eq!(of("203.0.113.9", 0).as_deref(), Some("0.0.0.0/0"));
        assert_eq!(of("203.0.113.9", 33), None);
        assert_eq!(of("2001:db8:1:2:3::9", 64).as_deref(), Some("2001:db8:1:2::/64"));
        assert_eq!(of("2001:db8::9", 0).as_deref(), Some("::/0"));
        assert_eq!(of("2001:db8::9", 128).as_deref(), Some("2001:db8::9/128"));
        assert_eq!(of("2001:db8::9", 129), None);
    }

    #[test]
    fn dns_servers_skip_placeholders_and_repeats() {
        let ips = |list: &[&str]| -> Vec<IpAddr> { list.iter().map(|a| a.parse().expect("ip")).collect() };
        assert_eq!(
            dns_servers(ips(&[
                "192.168.1.1",
                "0.0.0.0",
                "::",
                "fec0:0:0:ffff::1", // Windows' site-local placeholders
                "fec0:0:0:ffff::2",
                "fe80::1",
                "2001:4860:4860::8888",
                "192.168.1.1",
                "8.8.8.8",
            ])),
            ips(&["192.168.1.1", "fe80::1", "2001:4860:4860::8888", "8.8.8.8"])
        );
        let many: Vec<IpAddr> = (0..100u8).map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i))).collect();
        assert_eq!(dns_servers(many).len(), MAX_DNS_SERVERS);
        assert!(iface(&[], &[]).dns.is_empty());
    }

    #[test]
    fn dns_servers_site_local_range_edges_and_cap_after_filtering() {
        let ips = |list: &[&str]| -> Vec<IpAddr> { list.iter().map(|a| a.parse().expect("ip")).collect() };
        // fec0::/10 is fec0 to feff: all dropped. Just outside (febf, ff02) is kept.
        assert_eq!(
            dns_servers(ips(&["fec0::1", "fed0::1", "feff::1", "febf::1", "ff02::1", "fe80::1"])),
            ips(&["febf::1", "ff02::1", "fe80::1"])
        );
        // Placeholders and repeats don't use up the cap.
        let mut list: Vec<IpAddr> = ips(&["0.0.0.0", "::", "fec0:0:0:ffff::1"]);
        list.extend((0..4u8).flat_map(|i| [IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)); 3]));
        list.extend((4..12u8).map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i))));
        let got = dns_servers(list);
        assert_eq!(got.len(), MAX_DNS_SERVERS);
        assert_eq!(got[0], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)));
        assert_eq!(got[7], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)));
        assert!(dns_servers(Vec::<IpAddr>::new()).is_empty());
        assert!(dns_servers(ips(&["0.0.0.0", "::"])).is_empty());
    }

    #[test]
    fn classify_common_adapters() {
        assert_eq!(classify(71, "Intel(R) Wi-Fi 6 AX201"), LinkKind::Wifi);
        assert_eq!(classify(6, "Realtek PCIe GbE Family Controller"), LinkKind::Ethernet);
        assert_eq!(classify(6, "Remote NDIS based Internet Sharing Device"), LinkKind::Usb);
        assert_eq!(classify(6, "Apple Mobile Device Ethernet"), LinkKind::Usb);
        assert_eq!(classify(6, "Hyper-V Virtual Ethernet Adapter"), LinkKind::Virtual);
        assert_eq!(classify(53, "WireGuard Tunnel"), LinkKind::Virtual);
        assert_eq!(classify(24, "Software Loopback Interface 1"), LinkKind::Virtual);
        assert_eq!(classify(243, "Mobile Broadband"), LinkKind::Cellular);
        assert_eq!(classify(6, "Bluetooth Device (Personal Area Network)"), LinkKind::Other);
    }

    #[test]
    fn phone_tethering_is_told_apart_from_usb_ethernet() {
        assert!(is_phone_tethering("Remote NDIS Compatible Device #2"));
        assert!(is_phone_tethering("Remote NDIS based Internet Sharing Device"));
        assert!(is_phone_tethering("Apple Mobile Device Ethernet"));
        assert!(!is_phone_tethering("ASIX USB to Gigabit Ethernet Family Adapter"));
        assert!(!is_phone_tethering("Realtek Gaming 2.5GbE Family Controller"));
        assert!(!is_phone_tethering("RZ608 Wi-Fi 6E 80MHz"));
    }

    #[test]
    fn adapter_guid_is_read_in_uppercase_without_braces() {
        let want = Some("4D36E972-E325-11CE-BFC1-08002BE10318".to_string());
        assert_eq!(parse_adapter_guid("{4D36E972-E325-11CE-BFC1-08002BE10318}"), want);
        assert_eq!(parse_adapter_guid("{4d36e972-e325-11ce-bfc1-08002be10318}"), want);
        assert_eq!(parse_adapter_guid("4d36e972-E325-11ce-BFC1-08002be10318"), want);
    }

    #[test]
    fn adapter_guid_rejects_anything_else() {
        for bad in [
            "",
            "{}",
            "Ethernet",
            "{4D36E972-E325-11CE-BFC1-08002BE1031G}",  // not hex
            "{4D36E972-E325-11CE-BFC1-08002BE10318",   // one brace
            "4D36E972-E325-11CE-BFC1-08002BE10318}",   // one brace
            "{4D36E972-E325-11CE-BFC1-08002BE103180}", // too long
            "{4D36E972-E325-11CE-BFC1-08002BE1031}",   // too short
            "{4D36E972E-325-11CE-BFC1-08002BE10318}",  // wrong group lengths
            "{4D36E972-E325-11CE-BFC108-002BE10318}",  // wrong group lengths
            "{4D36E972-E325-11CE-BFC1-08002BE10318}x", // trailing text
            "{+D36E972-E325-11CE-BFC1-08002BE10318}",  // sign
            "{\u{FF14}D36E972-E325-11CE-BFC1-08002BE10318}",  // non-ASCII digit
        ] {
            assert_eq!(parse_adapter_guid(bad), None, "{bad}");
        }
    }

    #[test]
    fn adapter_guid_does_not_trim_or_accept_odd_shapes() {
        for bad in [
            " {4D36E972-E325-11CE-BFC1-08002BE10318}",
            "{4D36E972-E325-11CE-BFC1-08002BE10318} ",
            "4D36E972-E325-11CE-BFC1-08002BE10318\n",
            "4D36E972-E325-11CE-BFC1-08002BE10318\0",
            "{ 4D36E972-E325-11CE-BFC1-08002BE10318}",
            "{{4D36E972-E325-11CE-BFC1-08002BE10318}}",
            "{",
            "}",
            "{\u{e9}}",
            "{4D36E972-E325-11CE-BFC1-08002BE1031\u{e9}}",
            "4D36E972-E325-11CE-BFC1-08002BE10318-",
            "-4D36E972-E325-11CE-BFC1-08002BE10318",
            "4D36E972--E325-11CE-BFC1-08002BE10318",
            "4D36E9728E325811CE8BFC1808002BE10318",
        ] {
            assert_eq!(parse_adapter_guid(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn sanitize_strips_escapes_and_bidi() {
        assert_eq!(sanitize_label("Wi-Fi 2"), "Wi-Fi 2");
        assert_eq!(sanitize_label("evil\x1b[2J\x07name"), "evil?[2J?name");
        assert_eq!(sanitize_label("a\u{202E}b\u{200B}c"), "a?b?c");
        assert_eq!(sanitize_label(&"x".repeat(1000)).len(), 256);
    }

    #[test]
    fn usable_needs_gateway_and_routable_address() {
        assert_eq!(
            iface(&["192.168.1.20"], &["192.168.1.1"]).usable_v4(),
            Some(Ipv4Addr::new(192, 168, 1, 20))
        );
        assert!(iface(&["192.168.1.20"], &[]).usable_v4().is_none());
        assert!(iface(&["169.254.3.4"], &["192.168.1.1"]).usable_v4().is_none());
        assert!(!iface(&["169.254.3.4"], &[]).is_usable());
    }

    #[test]
    fn v6_skips_link_local_and_ula() {
        let i = iface(&["fe80::1", "fd00::5", "2001:db8::7"], &["fe80::1"]);
        assert_eq!(i.usable_v6(), Some("2001:db8::7".parse().expect("ip")));
        assert!(iface(&["fe80::1"], &["fe80::1"]).usable_v6().is_none());
    }

    #[test]
    fn global_v6_needs_no_gateway_but_a_global_address() {
        assert!(iface(&["10.0.0.2", "2001:db8::7"], &[]).has_global_v6());
        assert!(iface(&["2001:db8::7"], &["fe80::1"]).has_global_v6());
        for local in [&["fe80::1"][..], &["fd4c:696e:6b46::1"], &["::1"], &["10.0.0.2"], &[]] {
            assert!(!iface(local, &["fe80::1"]).has_global_v6(), "{local:?}");
        }
    }

    #[test]
    fn ping_payload_and_arguments() {
        assert_eq!(PING_PAYLOAD.len(), 32, "32 bytes, as Windows' own ping");
        let (link, game) = (Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(203, 0, 113, 7));
        assert!(ping_allowed(link, game));
        assert!(ping_allowed(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST), "the ignored loopback test");
        for (src, dst) in [
            (Ipv4Addr::UNSPECIFIED, game),
            (link, Ipv4Addr::UNSPECIFIED),
            (link, Ipv4Addr::BROADCAST),
            (Ipv4Addr::BROADCAST, game),
            (link, Ipv4Addr::new(224, 0, 0, 1)),
            (Ipv4Addr::new(239, 1, 2, 3), game),
        ] {
            assert!(!ping_allowed(src, dst), "{src} -> {dst}");
        }
        assert!(ping_from(Ipv4Addr::UNSPECIFIED, game, Duration::from_secs(1)).is_none(), "refused before any I/O");
        // Windows takes whole milliseconds: at least 1, at most 10 s.
        assert_eq!(ping_timeout_ms(Duration::ZERO), 1);
        assert_eq!(ping_timeout_ms(Duration::from_micros(1500)), 1);
        assert_eq!(ping_timeout_ms(Duration::from_millis(1000)), 1000);
        assert_eq!(ping_timeout_ms(Duration::from_secs(3600)), 10_000);
    }

    #[test]
    fn only_a_real_answer_to_our_ping_counts() {
        let game = Ipv4Addr::new(203, 0, 113, 7);
        let good = PingReply { success: true, from: game, rtt_ms: 42, data_len: 32 };
        assert_eq!(reply_rtt(&good, game), Some(Duration::from_millis(42)));
        assert_eq!(reply_rtt(&PingReply { rtt_ms: 0, ..good }, game), Some(Duration::ZERO), "a LAN answer");
        // An error (unreachable, TTL expired) comes from a router on the way, not the game server.
        assert_eq!(reply_rtt(&PingReply { success: false, ..good }, game), None);
        assert_eq!(reply_rtt(&PingReply { from: Ipv4Addr::new(10, 0, 0, 1), ..good }, game), None);
        assert_eq!(reply_rtt(&PingReply { data_len: 8, ..good }, game), None, "not our payload");
        // A time beyond any timeout we use is not believed.
        assert_eq!(reply_rtt(&PingReply { rtt_ms: 60_000, ..good }, game), None);
    }

    /// Sends real ICMP on this PC (to itself): `cargo test -p linkfuse-core -- --ignored ping_from`.
    #[test]
    #[ignore = "sends a real ping"]
    fn ping_from_loopback() {
        let rtt = ping_from(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, Duration::from_secs(1));
        println!("loopback ping: {rtt:?}");
        assert!(rtt.is_some_and(|d| d < Duration::from_secs(1)), "{rtt:?}");
    }

    #[test]
    fn down_or_virtual_is_not_usable() {
        let mut i = iface(&["10.0.0.2"], &["10.0.0.1"]);
        assert!(i.is_usable());
        i.up = false;
        assert!(!i.is_usable());
        i.up = true;
        i.kind = LinkKind::Virtual;
        assert!(!i.is_usable());
    }
}
