//! Live link state shared between the proxy, health checker and UI.

use crate::config::Config;
use crate::iface::{self, Interface, LinkKind};
use crate::latency::{self, LatCandidate, Latency};
use crate::policy::DestPolicy;
use crate::scheduler::{self, Candidate};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

const RTT_UNKNOWN: u32 = u32::MAX;
const NO_CAP: u64 = u64::MAX;

// Lock poisoning only happens if a thread panicked while holding the lock; the data inside
// (plain addresses / a Vec of Arcs) is still consistent, so keep going.
fn rd<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}
fn wr<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkAddrs {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

impl LinkAddrs {
    fn of(i: &Interface) -> Self {
        Self { v4: i.usable_v4(), v6: i.usable_v6() }
    }
}

/// One internet connection (adapter) that traffic can be sent through.
#[derive(Debug)]
pub struct Link {
    pub id: usize,
    pub name: String,
    pub kind: LinkKind,
    addrs: RwLock<LinkAddrs>,
    /// Weight the scheduler uses: the manual weight if set, otherwise the automatic one.
    weight: AtomicU32,
    /// Weight from the config file; when set, automatic weighting leaves this link alone.
    manual_weight: Option<u32>,
    present: AtomicBool,
    up: AtomicBool,
    rtt_ms: AtomicU32,
    /// Smoothed RTT and jitter from health probes (game mode).
    latency: RwLock<Option<Latency>>,
    failures: AtomicU32,
    active: AtomicUsize,
    total: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    /// Throughput bookkeeping for automatic weights (bytes/s; see `rates`).
    last_bytes: AtomicU64,
    rate_bps: AtomicU64,
    peak_bps: AtomicU64,
    /// Decaying amount of data carried (bytes); tells "untried" apart from "slow".
    volume: AtomicU64,
    /// Daily data cap in bytes; `NO_CAP` when unlimited.
    cap: AtomicU64,
    /// Bytes used earlier today that aren't in this session's counters (restored from disk).
    used_base: AtomicU64,
    /// `total_bytes()` at the start of today's counting (session start or midnight).
    day_start_total: AtomicU64,
    /// Public IP seen by an outside server through this link (see `publicip`).
    public_ip: RwLock<Option<IpAddr>>,
}

impl Link {
    /// `manual_weight`: a fixed weight from the config, or `None` for automatic weighting.
    pub fn new(id: usize, name: String, kind: LinkKind, addrs: LinkAddrs, manual_weight: Option<u32>) -> Self {
        let manual_weight = manual_weight.map(|w| w.max(1));
        Self {
            id,
            name,
            kind,
            addrs: RwLock::new(addrs),
            weight: AtomicU32::new(manual_weight.unwrap_or(1)),
            manual_weight,
            present: AtomicBool::new(true),
            // Optimistic until the first health probe says otherwise.
            up: AtomicBool::new(true),
            rtt_ms: AtomicU32::new(RTT_UNKNOWN),
            latency: RwLock::new(None),
            failures: AtomicU32::new(0),
            active: AtomicUsize::new(0),
            total: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            last_bytes: AtomicU64::new(0),
            rate_bps: AtomicU64::new(0),
            peak_bps: AtomicU64::new(0),
            volume: AtomicU64::new(0),
            cap: AtomicU64::new(NO_CAP),
            used_base: AtomicU64::new(0),
            day_start_total: AtomicU64::new(0),
            public_ip: RwLock::new(None),
        }
    }

    pub fn is_weight_manual(&self) -> bool {
        self.manual_weight.is_some()
    }

    /// Set the automatic weight. Ignored for links with a manual weight.
    pub fn set_auto_weight(&self, w: u32) {
        if self.manual_weight.is_none() {
            self.weight.store(w.max(1), Relaxed);
        }
    }

    pub(crate) fn total_bytes(&self) -> u64 {
        self.bytes_up.load(Relaxed).wrapping_add(self.bytes_down.load(Relaxed))
    }
    /// Swap in the new byte total and return the previous one.
    pub(crate) fn swap_last_bytes(&self, total: u64) -> u64 {
        self.last_bytes.swap(total, Relaxed)
    }
    pub(crate) fn set_rates(&self, current_bps: u64, peak_bps: u64) {
        self.rate_bps.store(current_bps, Relaxed);
        self.peak_bps.store(peak_bps, Relaxed);
    }
    pub fn peak_bps(&self) -> u64 {
        self.peak_bps.load(Relaxed)
    }
    pub(crate) fn set_volume(&self, bytes: u64) {
        self.volume.store(bytes, Relaxed);
    }
    pub fn volume_bytes(&self) -> u64 {
        self.volume.load(Relaxed)
    }
    /// Forget speed history (the link may be on a different network now).
    pub(crate) fn reset_rates(&self) {
        self.set_rates(0, 0);
        self.set_volume(0);
    }

    /// Set or clear the daily data cap (bytes).
    pub fn set_data_cap(&self, cap: Option<u64>) {
        self.cap.store(cap.unwrap_or(NO_CAP), Relaxed);
    }
    pub fn data_cap(&self) -> Option<u64> {
        let c = self.cap.load(Relaxed);
        (c != NO_CAP).then_some(c)
    }
    /// Bytes carried today (upload + download), including usage restored from earlier runs.
    pub fn used_today(&self) -> u64 {
        let session = self.total_bytes().saturating_sub(self.day_start_total.load(Relaxed));
        self.used_base.load(Relaxed).saturating_add(session)
    }
    /// Whether the link has reached its daily cap.
    pub fn is_capped(&self) -> bool {
        self.data_cap().is_some_and(|c| self.used_today() >= c)
    }
    /// Add usage recorded earlier today (from the usage file).
    pub fn restore_usage(&self, bytes: u64) {
        self.used_base.store(bytes, Relaxed);
    }
    /// Start counting a new day from zero.
    pub fn start_new_day(&self) {
        self.day_start_total.store(self.total_bytes(), Relaxed);
        self.used_base.store(0, Relaxed);
    }

    pub fn public_ip(&self) -> Option<IpAddr> {
        *rd(&self.public_ip)
    }
    pub fn set_public_ip(&self, ip: Option<IpAddr>) {
        *wr(&self.public_ip) = ip;
    }

    pub fn addrs(&self) -> LinkAddrs {
        *rd(&self.addrs)
    }

    /// Local address on this link of the same family as `remote`.
    pub fn local_addr_for(&self, remote: IpAddr) -> Option<IpAddr> {
        let a = self.addrs();
        match remote {
            IpAddr::V4(_) => a.v4.map(IpAddr::V4),
            IpAddr::V6(_) => a.v6.map(IpAddr::V6),
        }
    }

    pub fn is_present(&self) -> bool {
        self.present.load(Relaxed)
    }
    pub fn is_up(&self) -> bool {
        self.is_present() && self.up.load(Relaxed)
    }
    pub fn weight(&self) -> u32 {
        self.weight.load(Relaxed)
    }
    pub fn active(&self) -> usize {
        self.active.load(Relaxed)
    }

    /// Mark a connection as in use on this link until the guard is dropped.
    pub fn begin(self: &Arc<Self>) -> ActiveGuard {
        self.active.fetch_add(1, Relaxed);
        ActiveGuard(Arc::clone(self))
    }

    pub fn add_up(&self, n: u64) {
        self.bytes_up.fetch_add(n, Relaxed);
    }
    pub fn add_down(&self, n: u64) {
        self.bytes_down.fetch_add(n, Relaxed);
    }
    pub fn record_connect(&self) {
        self.total.fetch_add(1, Relaxed);
    }

    /// Apply a health probe result. Returns `Some(new_state)` if up/down changed.
    pub fn record_probe(&self, rtt: Option<Duration>, failures_before_down: u32) -> Option<bool> {
        match rtt {
            Some(d) => {
                let ms = u32::try_from(d.as_millis()).unwrap_or(RTT_UNKNOWN - 1).min(RTT_UNKNOWN - 1);
                self.rtt_ms.store(ms, Relaxed);
                {
                    let mut lat = wr(&self.latency);
                    *lat = Some(Latency::update(*lat, d.as_secs_f32() * 1000.0));
                }
                self.failures.store(0, Relaxed);
                (!self.up.swap(true, Relaxed)).then_some(true)
            }
            None => {
                let f = self.failures.fetch_add(1, Relaxed).saturating_add(1);
                if f >= failures_before_down {
                    self.rtt_ms.store(RTT_UNKNOWN, Relaxed);
                    // Start latency over when it comes back; old samples describe another state.
                    *wr(&self.latency) = None;
                    self.up.swap(false, Relaxed).then_some(false)
                } else {
                    None
                }
            }
        }
    }

    /// Smoothed latency, if the link has been measured.
    pub fn latency(&self) -> Option<Latency> {
        *rd(&self.latency)
    }

    pub fn snapshot(&self) -> LinkSnapshot {
        let a = self.addrs();
        let rtt = self.rtt_ms.load(Relaxed);
        LinkSnapshot {
            id: self.id,
            name: self.name.clone(),
            kind: self.kind,
            v4: a.v4,
            v6: a.v6,
            weight: self.weight(),
            weight_manual: self.is_weight_manual(),
            present: self.is_present(),
            up: self.is_up(),
            rtt_ms: (rtt != RTT_UNKNOWN).then_some(rtt),
            latency: self.latency(),
            active: self.active(),
            total: self.total.load(Relaxed),
            bytes_up: self.bytes_up.load(Relaxed),
            bytes_down: self.bytes_down.load(Relaxed),
            rate_bps: self.rate_bps.load(Relaxed),
            peak_bps: self.peak_bps(),
            public_ip: self.public_ip(),
            used_today: self.used_today(),
            data_cap: self.data_cap(),
            capped: self.is_capped(),
        }
    }
}

/// Decrements the link's active-connection count when dropped.
#[derive(Debug)]
pub struct ActiveGuard(Arc<Link>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

#[derive(Debug, Clone)]
pub struct LinkSnapshot {
    pub id: usize,
    pub name: String,
    pub kind: LinkKind,
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
    pub weight: u32,
    pub weight_manual: bool,
    pub present: bool,
    pub up: bool,
    pub rtt_ms: Option<u32>,
    pub latency: Option<Latency>,
    pub active: usize,
    pub total: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// Throughput over the last sample (bytes/s, both directions).
    pub rate_bps: u64,
    /// Decaying peak throughput (bytes/s); basis for the automatic weight.
    pub peak_bps: u64,
    pub public_ip: Option<IpAddr>,
    /// Bytes carried today (local time), including earlier runs.
    pub used_today: u64,
    /// Daily cap in bytes, if any.
    pub data_cap: Option<u64>,
    /// Daily cap reached: no new connections unless every other link is down.
    pub capped: bool,
}

/// All known links. Links are never removed (ids stay stable); unplugged ones are marked absent.
#[derive(Debug)]
pub struct LinkTable {
    links: RwLock<Vec<Arc<Link>>>,
    rr: AtomicUsize,
    config: Config,
    dest: DestPolicy,
    /// Link currently chosen for latency-sensitive (game) traffic; `NO_LINK` if none yet.
    game_link: AtomicUsize,
    /// Today's usage from earlier runs, by lowercase adapter name; applied to links as they
    /// appear (a phone may be plugged in after LinkFuse starts).
    restored_usage: RwLock<HashMap<String, u64>>,
}

const NO_LINK: usize = usize::MAX;

impl LinkTable {
    pub fn new(config: Config) -> Self {
        let dest = DestPolicy {
            allow_private_via_dns: config.proxy.allow_private_dns_targets,
            allow_loopback: false,
        };
        Self {
            links: RwLock::new(Vec::new()),
            rr: AtomicUsize::new(0),
            config,
            dest,
            game_link: AtomicUsize::new(NO_LINK),
            restored_usage: RwLock::new(HashMap::new()),
        }
    }

    /// Today's usage saved by an earlier run (lowercase adapter name -> bytes). Applied to
    /// existing links now and to links that appear later.
    pub fn restore_usage(&self, usage: HashMap<String, u64>) {
        let usage: HashMap<String, u64> = usage.into_iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
        for l in rd(&self.links).iter() {
            if let Some(b) = usage.get(&l.name.to_lowercase()) {
                l.restore_usage(*b);
            }
        }
        *wr(&self.restored_usage) = usage;
    }

    /// Midnight: every link starts counting today's usage from zero.
    pub fn start_new_day(&self) {
        wr(&self.restored_usage).clear();
        for l in rd(&self.links).iter() {
            l.start_new_day();
        }
    }

    /// The link currently used for game traffic, if one has been chosen.
    pub fn game_link(&self) -> Option<usize> {
        let id = self.game_link.load(Relaxed);
        (id != NO_LINK).then_some(id)
    }

    /// Choose the lowest, most stable latency link for a latency-sensitive flow (game mode).
    /// Sticks to the previous choice unless another link is clearly better (see `latency`).
    pub fn pick_low_latency(&self, want_v4: bool, want_v6: bool, exclude: &[usize]) -> Option<Arc<Link>> {
        let links = rd(&self.links);
        // First without links over their daily cap; if that leaves nothing, allow them.
        let chosen = [false, true].into_iter().find_map(|allow_capped| {
            let cands: Vec<LatCandidate> = links
                .iter()
                .map(|l| {
                    let a = l.addrs();
                    let family_ok = (want_v4 && a.v4.is_some()) || (want_v6 && a.v6.is_some());
                    LatCandidate {
                        id: l.id,
                        score: l.latency().map(|x| x.score()),
                        eligible: l.is_up()
                            && family_ok
                            && !exclude.contains(&l.id)
                            && (allow_capped || !l.is_capped()),
                    }
                })
                .collect();
            latency::choose(&cands, self.game_link())
        })?;
        let link = links.get(chosen).cloned()?;
        let prev = self.game_link.swap(chosen, Relaxed);
        if prev != chosen {
            let lat = link.latency();
            tracing::info!(
                link = %link.name,
                srtt_ms = lat.map(|l| l.srtt_ms.round()),
                jitter_ms = lat.map(|l| l.jitter_ms.round()),
                "game traffic now uses this link"
            );
        }
        Some(link)
    }

    /// Replace the destination policy (tests and embedding only; the CLI uses the config).
    pub fn with_dest_policy(mut self, dest: DestPolicy) -> Self {
        self.dest = dest;
        self
    }

    pub fn dest_policy(&self) -> DestPolicy {
        self.dest
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn links(&self) -> Vec<Arc<Link>> {
        rd(&self.links).clone()
    }

    pub fn snapshot(&self) -> Vec<LinkSnapshot> {
        rd(&self.links).iter().map(|l| l.snapshot()).collect()
    }

    /// Rescan the OS adapters and update the table.
    pub fn refresh(&self) -> Result<(), iface::Error> {
        let found = iface::list()?;
        self.apply(found);
        Ok(())
    }

    /// Update the table from a list of adapters (separate from `refresh` for testing).
    pub fn apply(&self, found: Vec<Interface>) {
        let usable: Vec<Interface> = found
            .into_iter()
            .filter(|i| i.is_usable() && self.config.links.allows(&i.name))
            .collect();
        let mut links = wr(&self.links);

        for l in links.iter() {
            if !usable.iter().any(|i| i.name == l.name) && l.present.swap(false, Relaxed) {
                l.up.store(false, Relaxed);
                tracing::info!(link = %l.name, "connection disappeared");
            }
        }
        for i in usable {
            let addrs = LinkAddrs::of(&i);
            if let Some(l) = links.iter().find(|l| l.name == i.name) {
                let changed = std::mem::replace(&mut *wr(&l.addrs), addrs) != addrs;
                let came_back = !l.present.swap(true, Relaxed);
                if changed || came_back {
                    // Possibly a different network now: re-learn its public IP and speed.
                    l.set_public_ip(None);
                    l.reset_rates();
                    *wr(&l.latency) = None;
                }
                if came_back {
                    l.up.store(true, Relaxed);
                    l.failures.store(0, Relaxed);
                    tracing::info!(link = %l.name, "connection is back");
                }
            } else {
                let id = links.len();
                tracing::info!(link = %i.name, kind = %i.kind, "new connection found");
                let manual = self.config.links.manual_weight(&i.name);
                let link = Link::new(id, i.name, i.kind, addrs, manual);
                link.set_data_cap(self.config.links.data_cap_bytes(&link.name));
                if let Some(used) = rd(&self.restored_usage).get(&link.name.to_lowercase()) {
                    link.restore_usage(*used);
                }
                links.push(Arc::new(link));
            }
        }
    }

    /// Add a link that is not backed by a discovered adapter (manual setups and tests).
    /// It gets a fixed (manual) weight.
    pub fn add_static(&self, name: &str, kind: LinkKind, addrs: LinkAddrs, weight: u32) -> Arc<Link> {
        let mut links = wr(&self.links);
        let link = Arc::new(Link::new(links.len(), name.to_string(), kind, addrs, Some(weight)));
        links.push(Arc::clone(&link));
        link
    }

    /// Choose a link for a new connection to a target that has IPv4 and/or IPv6 addresses.
    pub fn pick(&self, want_v4: bool, want_v6: bool, exclude: &[usize]) -> Option<Arc<Link>> {
        let links = rd(&self.links);
        let rr = self.rr.fetch_add(1, Relaxed);
        // First without links over their daily cap; if that leaves nothing, allow them, since a
        // capped link is better than no internet.
        [false, true]
            .into_iter()
            .find_map(|allow_capped| {
                let cands: Vec<Candidate> = links
                    .iter()
                    .map(|l| {
                        let a = l.addrs();
                        let family_ok = (want_v4 && a.v4.is_some()) || (want_v6 && a.v6.is_some());
                        Candidate {
                            id: l.id,
                            weight: l.weight(),
                            active: l.active(),
                            eligible: l.is_up()
                                && family_ok
                                && !exclude.contains(&l.id)
                                && (allow_capped || !l.is_capped()),
                        }
                    })
                    .collect();
                scheduler::choose(&cands, rr)
            })
            .and_then(|id| links.get(id).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, ip: &str) -> Interface {
        Interface {
            index: 0,
            name: name.into(),
            description: String::new(),
            kind: LinkKind::Ethernet,
            up: true,
            addrs: vec![ip.parse().expect("ip")],
            gateways: vec!["10.0.0.1".parse().expect("ip")],
        }
    }

    #[test]
    fn apply_adds_removes_and_restores() {
        let t = LinkTable::new(Config::default());
        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), adapter("Ethernet", "10.0.1.2")]);
        assert_eq!(t.links().len(), 2);

        t.apply(vec![adapter("Wi-Fi", "10.0.0.2")]);
        let s = t.snapshot();
        assert!(s[0].up && !s[1].present && !s[1].up);

        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), adapter("Ethernet", "10.0.1.9")]);
        let s = t.snapshot();
        assert_eq!(s.len(), 2, "ids are stable; no duplicate link");
        assert!(s[1].up);
        assert_eq!(s[1].v4, Some(Ipv4Addr::new(10, 0, 1, 9)));
    }

    #[test]
    fn apply_respects_exclude() {
        let cfg = Config::from_toml("[links]\nexclude = [\"Ethernet\"]").expect("valid");
        let t = LinkTable::new(cfg);
        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), adapter("Ethernet", "10.0.1.2")]);
        assert_eq!(t.links().len(), 1);
    }

    #[test]
    fn pick_spreads_and_respects_family_and_state() {
        let t = LinkTable::new(Config::default());
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let a = t.add_static("a", LinkKind::Ethernet, v4, 1);
        let b = t.add_static("b", LinkKind::Wifi, v4, 1);

        let g1 = t.pick(true, false, &[]).expect("link").begin();
        let second = t.pick(true, false, &[]).expect("link");
        assert_ne!(g1.0.id, second.id, "second connection goes to the idle link");

        assert!(t.pick(false, true, &[]).is_none(), "no link has IPv6");
        assert_eq!(t.pick(true, false, &[a.id]).map(|l| l.id), Some(b.id));

        b.record_probe(None, 1);
        drop(g1);
        for _ in 0..5 {
            assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(a.id), "down link skipped");
        }
    }

    #[test]
    fn daily_cap_stops_new_traffic_but_stays_as_last_resort() {
        let t = LinkTable::new(Config::default());
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let home = t.add_static("home", LinkKind::Ethernet, v4, 1);
        let phone = t.add_static("phone", LinkKind::Usb, v4, 100); // phone strongly preferred
        phone.set_data_cap(Some(1_000));

        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id), "under cap: normal choice");
        phone.add_down(600);
        phone.add_up(400); // exactly 1000 bytes: cap reached (upload counts too)
        assert!(phone.is_capped());
        for _ in 0..5 {
            assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(home.id), "capped: skipped");
        }
        // Game traffic also avoids the capped link, even if it has the best latency.
        phone.record_probe(Some(Duration::from_millis(5)), 2);
        home.record_probe(Some(Duration::from_millis(80)), 2);
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(home.id));

        // Home goes down: the capped phone is still used rather than no internet.
        home.record_probe(None, 1);
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id));
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(phone.id));

        // A new day resets usage.
        t.start_new_day();
        assert_eq!(phone.used_today(), 0);
        assert!(!phone.is_capped());
    }

    #[test]
    fn usage_is_restored_for_existing_and_later_links() {
        let cfg = Config::from_toml("[links.data_caps]\n\"Phone\" = 1").expect("valid"); // 1 MiB
        let t = LinkTable::new(cfg);
        t.restore_usage(HashMap::from([("PHONE".to_string(), 2 * 1024 * 1024)]));
        // The phone is plugged in after the restore: it still gets today's usage and its cap.
        t.apply(vec![adapter("Phone", "10.0.0.2")]);
        let phone = &t.links()[0];
        assert_eq!(phone.data_cap(), Some(1024 * 1024));
        assert_eq!(phone.used_today(), 2 * 1024 * 1024);
        assert!(phone.is_capped());
        let s = phone.snapshot();
        assert!(s.capped && s.used_today == 2 * 1024 * 1024);
    }

    #[test]
    fn game_link_prefers_low_stable_latency_and_fails_over() {
        let t = LinkTable::new(Config::default());
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let eth = t.add_static("eth", LinkKind::Ethernet, v4, 1);
        let wifi = t.add_static("wifi", LinkKind::Wifi, v4, 1);
        assert_eq!(t.game_link(), None);
        for _ in 0..4 {
            eth.record_probe(Some(Duration::from_millis(20)), 2);
            wifi.record_probe(Some(Duration::from_millis(300)), 2);
        }
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(eth.id));
        assert_eq!(t.game_link(), Some(eth.id));

        // Ethernet goes down: game traffic moves to Wi-Fi, and its latency history is cleared.
        eth.record_probe(None, 1);
        assert!(eth.latency().is_none());
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(wifi.id));

        // Ethernet is back with one good sample: clearly better (20 vs ~300+), so switch back.
        eth.record_probe(Some(Duration::from_millis(20)), 2);
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(eth.id));
        assert!(t.pick_low_latency(false, true, &[]).is_none(), "no IPv6 link");
    }

    #[test]
    fn probe_threshold() {
        let l = Link::new(0, "x".into(), LinkKind::Wifi, LinkAddrs::default(), None);
        assert_eq!(l.record_probe(None, 2), None);
        assert!(l.is_up());
        assert_eq!(l.record_probe(None, 2), Some(false));
        assert!(!l.is_up());
        assert_eq!(l.record_probe(Some(Duration::from_millis(30)), 2), Some(true));
        assert_eq!(l.snapshot().rtt_ms, Some(30));
    }

    #[test]
    fn active_guard_counts() {
        let l = Arc::new(Link::new(0, "x".into(), LinkKind::Wifi, LinkAddrs::default(), None));
        let g = l.begin();
        let g2 = l.begin();
        assert_eq!(l.active(), 2);
        drop(g);
        drop(g2);
        assert_eq!(l.active(), 0);
    }
}
