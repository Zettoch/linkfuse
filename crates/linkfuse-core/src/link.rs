//! Live link state shared between the proxy, health checker and UI.

use crate::backup::{BackupEpisode, BackupEvent, BackupReason, BackupTracker};
use crate::config::{Config, DataSaver};
use crate::degraded::Degraded;
use crate::iface::{self, Interface, LinkKind};
use crate::latency::{self, LatCandidate, Latency};
use crate::policy::DestPolicy;
use crate::rates::Saturation;
use crate::scheduler::{self, Candidate};
use crate::names;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize};
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

const RTT_UNKNOWN: u32 = u32::MAX;
/// A link that received at least this much in the last second (bytes/s) works, whatever a probe
/// says.
const FULL_LINK_BPS: u64 = 50_000;
/// How many failed probes in a row are set aside for that.
const MAX_SET_ASIDE: u32 = 5;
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
    /// A phone's USB tethering (see `Interface::is_phone_tethering`). Its daily cap follows it
    /// when Windows gives it a new name (see `LinkTable::follow_phone`).
    pub phone: bool,
    addrs: RwLock<LinkAddrs>,
    /// The adapter's DNS servers (`Interface::dns`), for the tunnel's DNS resolver.
    dns: RwLock<Vec<IpAddr>>,
    /// Weight the scheduler uses: the manual weight if set, otherwise the automatic one.
    weight: AtomicU32,
    /// Weight from the config file; when set, automatic weighting leaves this link alone.
    manual_weight: Option<u32>,
    present: AtomicBool,
    up: AtomicBool,
    /// Whether a health probe has completed since the link appeared (or came back). Until then
    /// the link is "pending" and gets traffic only if no other link is up.
    probed: AtomicBool,
    /// Traffic suggests the link may have died; the health monitor checks it right away.
    suspect: AtomicBool,
    rtt_ms: AtomicU32,
    /// Smoothed RTT and jitter from health probes (game mode).
    latency: RwLock<Option<Latency>>,
    failures: AtomicU32,
    /// Open TCP connections.
    active: AtomicUsize,
    /// When each open TCP connection last moved data (what the scheduler balances bulk traffic
    /// by, see `load`).
    activities: RwLock<Vec<Arc<Activity>>>,
    /// Active UDP flows (system mode); balanced separately from TCP.
    udp_active: AtomicUsize,
    /// Stall detection: byte counters at the last sample and how many samples in a row the link
    /// sent without receiving anything.
    stall_last_up: AtomicU64,
    stall_last_down: AtomicU64,
    stall_samples: AtomicU32,
    total: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    /// Throughput bookkeeping for automatic weights (see `rates`): byte total at the last sample
    /// and the decaying peak (bytes/s).
    last_bytes: AtomicU64,
    peak_bps: AtomicU64,
    /// Bytes received at the last sample, and per second between the last two samples.
    last_down: AtomicU64,
    down_bps: AtomicU64,
    /// Failed probes in a row that were set aside because the link was receiving data.
    set_aside: AtomicU32,
    /// Decaying amount of data carried (bytes); tells "untried" apart from "slow".
    volume: AtomicU64,
    /// Whether the link is busy (running near its best speed), and the samples that say so;
    /// updated once a second by the rate sampler (see `rates::Saturation`).
    saturation: RwLock<Saturation>,
    busy: AtomicBool,
    /// Daily data cap in bytes; `NO_CAP` when unlimited.
    cap: AtomicU64,
    /// Bytes used earlier today that aren't in this session's counters (restored from disk).
    used_base: AtomicU64,
    /// `total_bytes()` at the start of today's counting (session start or midnight).
    day_start_total: AtomicU64,
    /// Public IP seen by an outside server through this link (see `publicip`).
    public_ip: RwLock<Option<IpAddr>>,
    /// Up but unreliable (see `degraded`): avoided while another link works.
    degraded: RwLock<Degraded>,
}

impl Link {
    /// `manual_weight`: a fixed weight from the config, or `None` for automatic weighting.
    pub fn new(id: usize, name: String, kind: LinkKind, addrs: LinkAddrs, manual_weight: Option<u32>) -> Self {
        let manual_weight = manual_weight.map(|w| w.max(1));
        Self {
            id,
            name,
            kind,
            phone: false,
            addrs: RwLock::new(addrs),
            dns: RwLock::new(Vec::new()),
            weight: AtomicU32::new(manual_weight.unwrap_or(1)),
            manual_weight,
            present: AtomicBool::new(true),
            // Usable right away; links found by adapter discovery are switched to "pending"
            // (see `LinkTable::apply`) until their first health probe passes.
            up: AtomicBool::new(true),
            probed: AtomicBool::new(true),
            suspect: AtomicBool::new(false),
            rtt_ms: AtomicU32::new(RTT_UNKNOWN),
            latency: RwLock::new(None),
            failures: AtomicU32::new(0),
            active: AtomicUsize::new(0),
            activities: RwLock::new(Vec::new()),
            udp_active: AtomicUsize::new(0),
            stall_last_up: AtomicU64::new(0),
            stall_last_down: AtomicU64::new(0),
            stall_samples: AtomicU32::new(0),
            total: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            last_bytes: AtomicU64::new(0),
            peak_bps: AtomicU64::new(0),
            last_down: AtomicU64::new(0),
            down_bps: AtomicU64::new(0),
            set_aside: AtomicU32::new(0),
            volume: AtomicU64::new(0),
            saturation: RwLock::new(Saturation::default()),
            busy: AtomicBool::new(false),
            cap: AtomicU64::new(NO_CAP),
            used_base: AtomicU64::new(0),
            day_start_total: AtomicU64::new(0),
            public_ip: RwLock::new(None),
            degraded: RwLock::new(Degraded::default()),
        }
    }

    /// Bytes received per second, at the last sample.
    fn down_bps(&self) -> u64 {
        self.down_bps.load(Relaxed)
    }

    /// Whether its data or battery is precious: a phone, or a link with a daily cap.
    pub fn is_sparing(&self) -> bool {
        self.phone || self.data_cap().is_some()
    }

    pub fn is_weight_manual(&self) -> bool {
        self.manual_weight.is_some()
    }

    /// Present but not health-checked yet.
    pub fn is_pending(&self) -> bool {
        self.is_present() && !self.probed.load(Relaxed)
    }
    /// Hold back traffic until the next health probe passes (new or reconnected link).
    pub fn mark_pending(&self) {
        self.probed.store(false, Relaxed);
        self.up.store(false, Relaxed);
        self.failures.store(0, Relaxed);
        self.set_aside.store(0, Relaxed);
        self.suspect.store(false, Relaxed);
    }
    /// Flag the link for an immediate health check. Returns true if it wasn't flagged already.
    pub fn set_suspect(&self) -> bool {
        !self.suspect.swap(true, Relaxed)
    }
    /// Take (and clear) the suspect flag.
    pub fn take_suspect(&self) -> bool {
        self.suspect.swap(false, Relaxed)
    }

    pub fn udp_active(&self) -> usize {
        self.udp_active.load(Relaxed)
    }
    /// Count a UDP flow on this link until the guard is dropped.
    pub fn begin_udp(self: &Arc<Self>) -> UdpGuard {
        self.udp_active.fetch_add(1, Relaxed);
        UdpGuard(Arc::clone(self))
    }

    /// Stall detection, called once per second: true when the link has had flows that sent
    /// data but received nothing for `stall_samples_needed` samples in a row (a link that died
    /// silently: still plugged in, no answers). The counter restarts after reporting.
    pub(crate) fn note_traffic_sample(&self, stall_samples_needed: u32) -> bool {
        let up = self.bytes_up.load(Relaxed);
        let down = self.bytes_down.load(Relaxed);
        let du = up.saturating_sub(self.stall_last_up.swap(up, Relaxed));
        let dd = down.saturating_sub(self.stall_last_down.swap(down, Relaxed));
        let busy = self.active() + self.udp_active() > 0;
        if busy && du > 0 && dd == 0 {
            let n = self.stall_samples.fetch_add(1, Relaxed) + 1;
            if n >= stall_samples_needed {
                self.stall_samples.store(0, Relaxed);
                return true;
            }
        } else {
            self.stall_samples.store(0, Relaxed);
        }
        false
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
    /// Remember the bytes received so far and return how many came since the last call.
    pub(crate) fn take_received(&self) -> u64 {
        let down = self.bytes_down.load(Relaxed);
        down.saturating_sub(self.last_down.swap(down, Relaxed))
    }
    /// Record how fast the link received data in the last second (bytes/s).
    pub(crate) fn note_down_rate(&self, bps: f64) {
        self.down_bps.store(bps as u64, Relaxed);
    }
    pub(crate) fn set_peak_bps(&self, peak_bps: u64) {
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
        self.set_peak_bps(0);
        self.set_volume(0);
        self.note_down_rate(0.0);
        *wr(&self.saturation) = Saturation::default();
        self.busy.store(false, Relaxed);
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
    /// Count usage from another adapter name toward today's total (a phone under its old name).
    fn add_usage(&self, bytes: u64) {
        self.used_base.fetch_add(bytes, Relaxed);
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

    /// The adapter's DNS servers, as Windows last reported them (empty for links added by hand).
    pub fn dns_servers(&self) -> Vec<IpAddr> {
        rd(&self.dns).clone()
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
    /// Open TCP connections, also the silent ones.
    pub fn active(&self) -> usize {
        self.active.load(Relaxed)
    }
    /// The TCP connections that use the link now: still connecting, or with data in the last
    /// [`IDLE_AFTER`]. Programs keep many connections open that do nothing; counting those would
    /// send new connections to a slower link.
    pub fn load(&self) -> usize {
        let now = now_ms();
        rd(&self.activities).iter().filter(|a| a.idle_at(now).is_none_or(|idle| idle < IDLE_AFTER)).count()
    }

    /// Count a TCP connection on this link until the guard is dropped. It counts as connecting
    /// until [`ActiveGuard::connected`].
    pub fn begin(self: &Arc<Self>) -> ActiveGuard {
        self.active.fetch_add(1, Relaxed);
        let activity = Arc::new(Activity(AtomicU64::new(CONNECTING)));
        wr(&self.activities).push(Arc::clone(&activity));
        ActiveGuard { link: Arc::clone(self), activity }
    }

    /// Busy: the link has run near its best speed for the last three seconds, so it has little
    /// room left (see `rates::Saturation`). With data saver on, links that have a daily cap get
    /// new connections only while the links without one are busy.
    pub fn is_busy(&self) -> bool {
        self.busy.load(Relaxed)
    }
    /// Record the latest throughput sample (bytes/s), taken `dt_secs` after the one before.
    pub(crate) fn note_rate_sample(&self, current_bps: f64, dt_secs: f64) {
        let busy = wr(&self.saturation).sample(current_bps, dt_secs);
        self.busy.store(busy, Relaxed);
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

    /// Whether a failed probe was set aside since the last good one, so the link needs another one
    /// soon.
    pub fn is_set_aside(&self) -> bool {
        self.is_up() && self.set_aside.load(Relaxed) > 0
    }

    /// Whether to set a failed probe aside: a full link answers too late to pass a probe, but data
    /// that arrives shows that it works. Only so often in a row, because a line can also carry an
    /// old download while it takes no new connection.
    fn sets_failure_aside(&self) -> bool {
        let working = self.is_up() && self.down_bps.load(Relaxed) >= FULL_LINK_BPS;
        if !working || self.set_aside.load(Relaxed) >= MAX_SET_ASIDE {
            return false;
        }
        self.set_aside.fetch_add(1, Relaxed);
        true
    }

    /// Apply a health probe result. Returns `Some(new_state)` if up/down changed. A failed probe
    /// on a link that is receiving data changes nothing (see [`Link::is_set_aside`]).
    pub fn record_probe(&self, rtt: Option<Duration>, failures_before_down: u32) -> Option<bool> {
        self.probed.store(true, Relaxed);
        match rtt {
            Some(d) => {
                self.set_aside.store(0, Relaxed);
                let ms = u32::try_from(d.as_millis()).unwrap_or(RTT_UNKNOWN - 1).min(RTT_UNKNOWN - 1);
                self.rtt_ms.store(ms, Relaxed);
                {
                    let mut lat = wr(&self.latency);
                    *lat = Some(Latency::update(*lat, d.as_secs_f32() * 1000.0));
                }
                self.failures.store(0, Relaxed);
                let change = wr(&self.degraded).probe(Instant::now(), Some(d), self.is_busy());
                self.log_degraded(change);
                (!self.up.swap(true, Relaxed)).then_some(true)
            }
            None if self.sets_failure_aside() => {
                tracing::debug!(link = %self.name, "check failed while data arrives: the link is full, not down");
                None
            }
            None => {
                let f = self.failures.fetch_add(1, Relaxed).saturating_add(1);
                // Every failed probe counts, also the ones that take the link down: a line that
                // keeps dropping out comes back degraded and must stay clean for a while before
                // it's trusted again (only a new network, see `apply`, starts that over).
                let change = wr(&self.degraded).probe(Instant::now(), None, self.is_busy());
                if f >= failures_before_down {
                    self.rtt_ms.store(RTT_UNKNOWN, Relaxed);
                    // Start latency over when it comes back; old samples describe another state.
                    *wr(&self.latency) = None;
                    self.up.swap(false, Relaxed).then_some(false) // "DOWN" says it all; no extra log
                } else {
                    self.log_degraded(change);
                    None
                }
            }
        }
    }

    /// Up but unreliable: failing probes or connections, or much slower than normal.
    pub fn is_degraded(&self) -> bool {
        rd(&self.degraded).is_degraded()
    }
    /// Up, checked, and not degraded.
    pub fn is_healthy(&self) -> bool {
        self.is_up() && !self.is_pending() && !self.is_degraded()
    }
    /// Whether the health monitor should probe again soon (after a bad probe).
    pub fn wants_fast_probe(&self) -> bool {
        rd(&self.degraded).wants_fast_probe()
    }
    /// A new connection over this link finished (`ok`), or failed in a way that points at the
    /// link (not refused by the destination). Returns `Some(true)` if this made it degraded.
    pub fn record_connect_outcome(&self, now: Instant, ok: bool) -> Option<bool> {
        let change = wr(&self.degraded).connect(now, ok);
        self.log_degraded(change);
        change
    }
    /// Time passed: returns `Some(false)` when a degraded link has been clean long enough.
    pub fn tick_degraded(&self, now: Instant) -> Option<bool> {
        let change = wr(&self.degraded).tick(now);
        self.log_degraded(change);
        change
    }
    pub(crate) fn reset_degraded(&self) {
        wr(&self.degraded).reset();
    }
    fn log_degraded(&self, change: Option<bool>) {
        match change {
            Some(true) => {
                let rule = rd(&self.degraded).reason();
                tracing::warn!(link = %self.name, ?rule, "link is unreliable: avoided while another link works");
            }
            Some(false) => tracing::info!(link = %self.name, "link is reliable again"),
            None => {}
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
            peak_bps: self.peak_bps(),
            public_ip: self.public_ip(),
            used_today: self.used_today(),
            data_cap: self.data_cap(),
            capped: self.is_capped(),
            degraded: self.is_degraded(),
        }
    }
}

/// A link on standby receives less than this per second: room for the tunnel's keep-alives.
const STANDBY_BPS: u64 = 2_000;

/// A connection that moved no data for this long is not load (see [`Link::load`]).
pub const IDLE_AFTER: Duration = Duration::from_secs(2);

/// The value of an [`Activity`] whose connection isn't open yet.
const CONNECTING: u64 = u64::MAX;

/// Milliseconds on a clock that never goes back. It starts at one day, so that tests can set a
/// time before the first call.
fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let since = START.get_or_init(Instant::now).elapsed().as_millis();
    86_400_000 + u64::try_from(since).unwrap_or(u64::MAX / 2)
}

/// When a connection last moved data, in either direction.
#[derive(Debug)]
pub struct Activity(AtomicU64);

impl Activity {
    /// The connection moved data just now.
    pub fn touch(&self) {
        self.0.store(now_ms(), Relaxed);
    }
    /// How long the connection has been silent; `None` while it is still connecting.
    pub fn idle_for(&self) -> Option<Duration> {
        self.idle_at(now_ms())
    }
    fn idle_at(&self, now: u64) -> Option<Duration> {
        let last = self.0.load(Relaxed);
        (last != CONNECTING).then(|| Duration::from_millis(now.saturating_sub(last)))
    }
    #[cfg(test)]
    pub(crate) fn set_silent_for(&self, silent: Duration) {
        self.0.store(now_ms() - silent.as_millis() as u64, Relaxed);
    }
}

/// Takes a connection off the link's counts when dropped.
#[derive(Debug)]
pub struct ActiveGuard {
    link: Arc<Link>,
    activity: Arc<Activity>,
}

impl ActiveGuard {
    /// The connection is open: from now on it counts as load only while it moves data.
    pub fn connected(&self) {
        self.activity.touch();
    }
    /// Where whoever carries the connection notes its data.
    pub fn activity(&self) -> Arc<Activity> {
        Arc::clone(&self.activity)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.link.active.fetch_sub(1, Relaxed);
        let mut all = wr(&self.link.activities);
        if let Some(i) = all.iter().position(|a| Arc::ptr_eq(a, &self.activity)) {
            all.swap_remove(i);
        }
    }
}

/// Decrements the link's UDP flow count when dropped.
#[derive(Debug)]
pub struct UdpGuard(Arc<Link>);

impl Drop for UdpGuard {
    fn drop(&mut self) {
        self.0.udp_active.fetch_sub(1, Relaxed);
    }
}

/// Which counter the scheduler balances a new flow by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    Tcp,
    Udp,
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
    /// Decaying peak throughput (bytes/s); basis for the automatic weight.
    pub peak_bps: u64,
    pub public_ip: Option<IpAddr>,
    /// Bytes carried today (local time), including earlier runs.
    pub used_today: u64,
    /// Daily cap in bytes, if any.
    pub data_cap: Option<u64>,
    /// Daily cap reached: no new connections unless every other link is down.
    pub capped: bool,
    /// Up but unreliable (see `Link::is_degraded`).
    pub degraded: bool,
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
    /// Wakes the health monitor early (a link looks dead, or an adapter may have vanished).
    wake: tokio::sync::Notify,
    refresh_wanted: AtomicBool,
    /// Daily caps by lowercase adapter name: (name as written, MiB per day). Starts as the
    /// config's `[links.data_caps]`; a cap that follows a phone to its new name moves here.
    caps: RwLock<HashMap<String, (String, u64)>>,
    /// Caps that followed a phone, not yet taken by `take_cap_moves`.
    cap_moves: RwLock<Vec<CapMove>>,
    /// Connections with a cap that may carry bonded and sent-twice packets, by lowercase name.
    /// Starts as the config's `bonding.capped_links`; follows a phone with its cap, and changes
    /// with the settings (`set_bonding_links`).
    bonding_links: RwLock<HashSet<String>>,
    /// Set while a cap's adapter is missing and a phone without a cap is connected, but which
    /// phone it is isn't clear (see `follow_phone`).
    cap_unclear: RwLock<Option<String>>,
    /// "backup" mode: when the backup (a link with a cap) is in use, and why.
    backup: RwLock<BackupTracker>,
    /// Backup episodes started or ended, not yet taken by `take_backup_events`.
    backup_events: RwLock<Vec<BackupEvent>>,
    /// Whether some adapter has internet IPv6, from the last scan (see `ipv6_elsewhere`).
    ipv6_elsewhere: AtomicBool,
}

/// Most backup events kept for `take_backup_events` (nobody may be taking them, e.g. the
/// console app).
const MAX_BACKUP_EVENTS: usize = 16;

/// A daily cap that followed a phone to the new name Windows gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapMove {
    /// The adapter name the cap was set for.
    pub from: String,
    /// The phone's new adapter name.
    pub to: String,
    pub mib_per_day: u64,
}

const NO_LINK: usize = usize::MAX;

impl LinkTable {
    pub fn new(config: Config) -> Self {
        let dest = DestPolicy {
            allow_private_via_dns: config.proxy.allow_private_dns_targets,
            allow_loopback: false,
        };
        let mut caps = HashMap::new();
        for (name, mib) in &config.links.data_caps {
            caps.entry(name.to_lowercase()).or_insert_with(|| (name.clone(), *mib));
        }
        let bonding_links = config.bonding.capped_links.iter().map(|n| names::key(n)).collect();
        Self {
            links: RwLock::new(Vec::new()),
            rr: AtomicUsize::new(0),
            config,
            dest,
            game_link: AtomicUsize::new(NO_LINK),
            restored_usage: RwLock::new(HashMap::new()),
            wake: tokio::sync::Notify::new(),
            refresh_wanted: AtomicBool::new(false),
            caps: RwLock::new(caps),
            cap_moves: RwLock::new(Vec::new()),
            bonding_links: RwLock::new(bonding_links),
            cap_unclear: RwLock::new(None),
            backup: RwLock::new(BackupTracker::default()),
            backup_events: RwLock::new(Vec::new()),
            // "Yes" until the first scan says otherwise: whole-system mode then captures IPv6,
            // as it always did, rather than let it go direct by mistake.
            ipv6_elsewhere: AtomicBool::new(true),
        }
    }

    /// The daily cap for an adapter name, in bytes (case-insensitive).
    fn cap_bytes(&self, name: &str) -> Option<u64> {
        rd(&self.caps).get(&name.to_lowercase()).map(|(_, mib)| mib.saturating_mul(1024 * 1024))
    }

    /// Caps that followed a phone to a new adapter name since the last call (to save them in
    /// the config file and tell the user).
    pub fn take_cap_moves(&self) -> Vec<CapMove> {
        std::mem::take(&mut *wr(&self.cap_moves))
    }

    /// Whether the connection `name` (any case) may carry bonded and sent-twice packets although
    /// it has a daily cap: it is in `bonding.capped_links` (under its name now, if its cap
    /// followed a phone). Links without a cap don't need this.
    pub fn bonding_allowed(&self, name: &str) -> bool {
        let links = rd(&self.bonding_links);
        !links.is_empty() && links.contains(&names::key(name))
    }

    /// Takes a new `bonding.capped_links` (a settings change while running).
    pub fn set_bonding_links(&self, capped_links: &[String]) {
        *wr(&self.bonding_links) = capped_links.iter().map(|n| names::key(n)).collect();
    }

    /// A message for the user when a cap's adapter is missing and a phone without a cap is
    /// connected, but LinkFuse can't tell which phone has which cap.
    pub fn cap_unclear(&self) -> Option<String> {
        rd(&self.cap_unclear).clone()
    }

    /// Windows may give a phone a new adapter, with a new name ("Ethernet 3" becomes "Ethernet
    /// 4"), when it's plugged into another USB port; its cap would then no longer apply. When
    /// exactly one capped adapter is missing and exactly one phone without a cap is connected,
    /// the cap and today's usage follow the phone. Anything less clear is left alone and reported
    /// (`cap_unclear`). `seen`: every adapter Windows lists now, usable or not.
    fn follow_phone(&self, links: &[Arc<Link>], seen: &[String]) {
        let mut caps = wr(&self.caps);
        let known_other = |key: &str| links.iter().any(|l| l.name.to_lowercase() == key && !l.phone);
        let missing: Vec<String> = caps
            .keys()
            .filter(|k| !seen.iter().any(|s| s.to_lowercase() == **k) && !known_other(k))
            .cloned()
            .collect();
        let phones: Vec<&Arc<Link>> = links
            .iter()
            .filter(|l| l.phone && l.is_present() && !caps.contains_key(&l.name.to_lowercase()))
            .collect();
        let (old_key, new) = match (missing.as_slice(), phones.as_slice()) {
            ([old], [new]) => (old.clone(), Arc::clone(new)),
            ([], _) | (_, []) => {
                *wr(&self.cap_unclear) = None;
                return;
            }
            _ => {
                let mut names: Vec<&str> = missing.iter().filter_map(|k| caps.get(k)).map(|(n, _)| n.as_str()).collect();
                names.sort_unstable();
                let note = format!(
                    "A daily data cap is set for {}, which isn't connected, and a phone without a cap is. \
                     If it's the same phone under a new name, set its cap in Settings.",
                    names.join(", ")
                );
                let mut unclear = wr(&self.cap_unclear);
                if unclear.as_deref() != Some(note.as_str()) {
                    tracing::warn!("{note}");
                    *unclear = Some(note);
                }
                return;
            }
        };
        *wr(&self.cap_unclear) = None;
        let Some((old_name, mib)) = caps.remove(&old_key) else { return };
        caps.insert(new.name.to_lowercase(), (new.name.clone(), mib));
        drop(caps);
        new.set_data_cap(Some(mib.saturating_mul(1024 * 1024)));
        // Today's usage under the old name counts toward the cap; the old name starts from zero,
        // so nothing is counted twice.
        let restored = wr(&self.restored_usage).remove(&old_key).unwrap_or(0);
        let carried = match links.iter().find(|l| l.name.to_lowercase() == old_key) {
            Some(old) => {
                let used = old.used_today();
                old.set_data_cap(None);
                old.start_new_day();
                used
            }
            None => restored,
        };
        new.add_usage(carried);
        // The permission to carry bonded traffic follows the cap.
        {
            let mut allowed = wr(&self.bonding_links);
            if allowed.remove(&old_key) {
                allowed.insert(names::key(&new.name));
            }
        }
        tracing::info!(
            from = %old_name, to = %new.name, mib_per_day = mib, carried_bytes = carried,
            "the phone has a new adapter name: its daily data cap and today's usage moved with it"
        );
        wr(&self.cap_moves).push(CapMove { from: old_name, to: new.name.clone(), mib_per_day: mib });
    }

    /// A connection or flow on `link` failed in a way that suggests the link itself is broken:
    /// ask the health monitor to check it now instead of at its next scheduled probe.
    pub fn report_problem(&self, link: &Link) {
        if link.set_suspect() {
            tracing::debug!(link = %link.name, "link reported as possibly broken");
        }
        self.wake.notify_one();
    }

    /// An adapter address seems to have disappeared: rescan adapters now.
    pub fn request_refresh(&self) {
        self.refresh_wanted.store(true, Relaxed);
        self.wake.notify_one();
    }

    /// For the health monitor: wait for `report_problem` / `request_refresh`.
    pub(crate) async fn woken(&self) {
        self.wake.notified().await;
    }
    pub(crate) fn take_refresh_wanted(&self) -> bool {
        self.refresh_wanted.swap(false, Relaxed)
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

    /// Whether `link` is a phone or has a daily cap, works, and carries nothing, while a healthy
    /// link without either is there. Then the health monitor probes it less often.
    pub(crate) fn is_on_standby(&self, link: &Link) -> bool {
        let quiet = link.load() == 0 && link.udp_active() == 0 && link.down_bps() < STANDBY_BPS;
        link.is_sparing()
            && quiet
            && link.is_healthy()
            && !link.wants_fast_probe()
            && self.links().iter().any(|l| !l.is_sparing() && l.is_healthy())
    }

    /// Choose the lowest, most stable latency link for a latency-sensitive flow (game mode).
    /// Sticks to the previous choice unless another link is clearly better (see `latency`).
    ///
    /// With data saver on, game traffic (calls included) stays on the links without a daily cap
    /// while one is up, also while they're busy: the game link must not flip with every download.
    pub fn pick_low_latency(&self, want_v4: bool, want_v6: bool, exclude: &[usize]) -> Option<Arc<Link>> {
        let links = rd(&self.links);
        let (chosen, by_saver) = self.choose_low_latency(&links, |pass, l| pass.allows(l, want_v4, want_v6, exclude))?;
        let link = links.get(chosen).cloned()?;
        self.note_pick(&links, &link, by_saver);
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

    /// The link `pick_low_latency(true, false, &[])` would choose for a new game flow now, by the
    /// same passes (data saver's included), but without choosing it: the game link stays and
    /// nothing is counted. A link over its daily cap is never returned, unlike there. For a
    /// measurement made beside the games' traffic (the direct ping to a game's server).
    pub fn peek_low_latency_v4(&self) -> Option<Arc<Link>> {
        let links = rd(&self.links);
        let (chosen, _) = self.choose_low_latency(&links, |pass, l| pass.allows(l, true, false, &[]) && !l.is_capped())?;
        links.get(chosen).cloned()
    }

    /// The choice behind `pick_low_latency`: the first pass with an eligible link decides, and
    /// the current game link stays unless another is clearly better. Returns the link's index
    /// and whether data saver's pass chose it.
    fn choose_low_latency(
        &self,
        links: &[Arc<Link>],
        eligible: impl Fn(SelectionPass, &Link) -> bool,
    ) -> Option<(usize, bool)> {
        self.passes(links, true).find_map(|pass| {
            let cands: Vec<LatCandidate> = links
                .iter()
                .map(|l| LatCandidate { id: l.id, score: l.latency().map(|x| x.score()), eligible: eligible(pass, l) })
                .collect();
            latency::choose(&cands, self.game_link()).map(|id| (id, pass.saver != Saver::Off))
        })
    }

    /// The link that should carry the tunnel now. `current`: the link it uses now, if any.
    ///
    /// The current link stays while it is healthy, so the tunnel never switches to chase small
    /// differences. Otherwise it is the healthy link without a cap with the highest weight, then
    /// the lowest latency (unknown latency last). A link with a cap (the phone) is used only when
    /// no link without one is healthy, in every data saver mode: one path can't be shared the
    /// way new connections are. With nothing healthy, an up but unreliable link beats none. Down
    /// and unchecked links, and links without an IPv4 address, are never used.
    ///
    /// The tunnel on a link with a cap counts like a new connection there: in "backup" mode it
    /// starts a backup episode (see `note_pick`).
    pub fn tunnel_path(&self, current: Option<usize>) -> Option<Arc<Link>> {
        let links = rd(&self.links);
        // The server is reached over IPv4 only: a link without an IPv4 address never counts.
        // (An up link is never pending: `mark_pending` takes it down until its next probe.)
        let usable = || links.iter().filter(|l| l.is_up() && l.addrs().v4.is_some());
        let uncapped_healthy = usable().any(|l| l.data_cap().is_none() && l.is_healthy());
        let keep = current
            .and_then(|id| usable().find(|l| l.id == id))
            .filter(|l| l.is_healthy() && (l.data_cap().is_none() || !uncapped_healthy));
        let link = keep.or_else(|| usable().min_by(|a, b| tunnel_order(a, b))).cloned()?;
        if link.data_cap().is_some() {
            self.note_pick(&links, &link, false);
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

    /// Whether some link can take new IPv6 traffic: up, has an IPv6 address, and under its
    /// daily cap. (Unlike `pick`, a capped link doesn't count: IPv4 is the fallback here.)
    ///
    /// With data saver on, a link that has a daily cap doesn't count either. Otherwise every
    /// site that has IPv6 would go over the phone, the only link with IPv6 in many homes; apps
    /// use IPv4 instead, which data saver can keep on the other links.
    pub fn has_usable_v6(&self) -> bool {
        let saver = self.config.links.data_saver.saves();
        rd(&self.links)
            .iter()
            .any(|l| l.is_up() && l.addrs().v6.is_some() && !l.is_capped() && !(saver && l.data_cap().is_some()))
    }

    /// Whether some adapter on this PC has internet IPv6 (up, with a global IPv6 address; an
    /// IPv6 gateway is not needed: a VPN such as WireGuard has none), from the last adapter
    /// scan. Every adapter counts, also ones that are not links (excluded or virtual ones):
    /// whole-system mode's IPv6 routes would capture their IPv6 too. LinkFuse's own adapter
    /// never counts: its only IPv6 address is unique-local. Whole-system mode captures IPv6
    /// only while this is true. Before the first scan it is true.
    pub fn ipv6_elsewhere(&self) -> bool {
        self.ipv6_elsewhere.load(Relaxed)
    }

    /// Whether data saver has something to save: it is on, and a working link has a daily cap
    /// that isn't used up. (Without such a link, links are chosen exactly as without data saver.)
    fn saving_data(&self, links: &[Arc<Link>]) -> bool {
        self.config.links.data_saver.saves() && links.iter().any(|l| l.is_up() && l.data_cap().is_some() && !l.is_capped())
    }

    /// The passes for one choice: data saver's pass first, if it has something to save, then
    /// the usual ones. `game`: latency-sensitive traffic (see `pick_low_latency`).
    fn passes(&self, links: &[Arc<Link>], game: bool) -> impl Iterator<Item = SelectionPass> {
        let saver = match self.config.links.data_saver {
            DataSaver::Backup => Some(Saver::HealthyUncapped),
            DataSaver::WhenFull if game => Some(Saver::Uncapped),
            DataSaver::WhenFull => Some(Saver::UncappedWithRoom),
            DataSaver::Off => None,
        };
        saver.filter(|_| self.saving_data(links)).map(SelectionPass::saving).into_iter().chain(SELECTION_PASSES)
    }

    /// Called with every link chosen for a new connection or flow; `by_saver`: data saver's pass
    /// chose it. In "backup" mode, a link with a cap chosen by a later pass means the backup is
    /// in use: start an episode if none is running.
    fn note_pick(&self, links: &[Arc<Link>], link: &Link, by_saver: bool) {
        if by_saver || self.config.links.data_saver != DataSaver::Backup || link.data_cap().is_none() {
            return;
        }
        // The links without a cap: while one is healthy, this was one connection falling back
        // (e.g. a dead destination over the home line), not the backup taking over.
        let uncapped = || links.iter().filter(|l| l.data_cap().is_none());
        if uncapped().any(|l| l.is_healthy()) {
            return;
        }
        // The link without a cap that failed: a present one if there is one.
        let Some(home) = uncapped().find(|l| l.is_present()).or_else(|| uncapped().next()) else {
            return; // only links with a cap (two phones): nothing to fall back from
        };
        let reason = if home.is_up() && home.is_degraded() { BackupReason::Unreliable } else { BackupReason::Down };
        let bytes = link.bytes_up.load(Relaxed) + link.bytes_down.load(Relaxed);
        let started =
            wr(&self.backup).on_fallback_pick(Instant::now(), std::time::SystemTime::now(), &home.name, reason, &link.name, bytes);
        if let Some(ev) = started {
            let why = match reason {
                BackupReason::Down => "down",
                BackupReason::Unreliable => "unreliable",
            };
            tracing::info!(home = %home.name, backup = %link.name, why, "using the backup");
            self.push_backup_event(ev);
        }
    }

    fn push_backup_event(&self, ev: BackupEvent) {
        let mut q = wr(&self.backup_events);
        if q.len() >= MAX_BACKUP_EVENTS {
            q.remove(0);
        }
        q.push(ev);
    }

    /// About once a second (the rate sampler): ends a backup episode once a link without a cap
    /// is healthy and the backup has had no new connections for a while.
    pub fn tick_backup(&self, now: Instant) {
        let Some(current) = rd(&self.backup).current() else { return };
        let links = self.links();
        let home_healthy = links.iter().any(|l| l.data_cap().is_none() && l.is_healthy());
        let bytes = links
            .iter()
            .find(|l| l.name == current.backup)
            .map_or(0, |l| l.bytes_up.load(Relaxed) + l.bytes_down.load(Relaxed));
        let ended = wr(&self.backup).tick(now, home_healthy, bytes);
        if let Some(ev) = ended {
            if let BackupEvent::Ended { episode, duration, backup_bytes } = &ev {
                tracing::info!(
                    home = %episode.home,
                    backup = %episode.backup,
                    secs = duration.as_secs(),
                    backup_bytes,
                    "back on the home line"
                );
            }
            self.push_backup_event(ev);
        }
    }

    /// The backup episode running now, if any.
    pub fn backup_episode(&self) -> Option<BackupEpisode> {
        rd(&self.backup).current()
    }

    /// Backup episodes started or ended since the last call (for the window to announce).
    pub fn take_backup_events(&self) -> Vec<BackupEvent> {
        std::mem::take(&mut *wr(&self.backup_events))
    }

    /// Rescan the OS adapters and update the table.
    pub fn refresh(&self) -> Result<(), iface::Error> {
        let found = iface::list()?;
        self.apply(found);
        Ok(())
    }

    /// Update the table from a list of adapters (separate from `refresh` for testing).
    pub fn apply(&self, found: Vec<Interface>) {
        let seen: Vec<String> = found.iter().map(|i| i.name.clone()).collect();
        // All adapters, before the filter below (see `ipv6_elsewhere`).
        let v6 = found.iter().any(|i| i.up && i.has_global_v6());
        self.ipv6_elsewhere.store(v6, Relaxed);
        let usable: Vec<Interface> = found
            .into_iter()
            .filter(|i| i.is_usable() && self.config.links.allows(&i.name))
            .collect();
        let mut links = wr(&self.links);

        for l in links.iter() {
            if !usable.iter().any(|i| i.name == l.name) && l.present.swap(false, Relaxed) {
                l.up.store(false, Relaxed);
                tracing::warn!(link = %l.name, "connection disappeared (unplugged or disabled)");
            }
        }
        for i in usable {
            let addrs = LinkAddrs::of(&i);
            if let Some(l) = links.iter().find(|l| l.name == i.name) {
                *wr(&l.dns) = i.dns.clone();
                let old = std::mem::replace(&mut *wr(&l.addrs), addrs);
                let came_back = !l.present.swap(true, Relaxed);
                let new_network = came_back || old.v4 != addrs.v4;
                if new_network {
                    // Possibly a different network now: forget its public IP, speed and latency.
                    l.set_public_ip(None);
                    l.reset_rates();
                    *wr(&l.latency) = None;
                    l.reset_degraded();
                }
                if new_network || old.v6 != addrs.v6 {
                    // Hold back new traffic until a health probe confirms the link works. An IPv6
                    // change alone (e.g. a phone dropping its mobile IPv6 address when mobile data
                    // goes off) is re-checked the same way, but keeps what was learned over IPv4.
                    l.mark_pending();
                }
                if came_back {
                    tracing::info!(link = %l.name, "connection is back (checking it before use)");
                } else if old != addrs {
                    tracing::warn!(
                        link = %l.name,
                        old_v4 = ?old.v4, new_v4 = ?addrs.v4, old_v6 = ?old.v6, new_v6 = ?addrs.v6,
                        "link addresses changed: holding it back until it passes a check"
                    );
                }
            } else {
                let id = links.len();
                tracing::info!(link = %i.name, kind = %i.kind, "new connection found");
                let manual = self.config.links.manual_weight(&i.name);
                let phone = i.is_phone_tethering();
                let dns = i.dns.clone();
                let mut link = Link::new(id, i.name, i.kind, addrs, manual);
                link.phone = phone;
                *wr(&link.dns) = dns;
                link.set_data_cap(self.cap_bytes(&link.name));
                if let Some(used) = rd(&self.restored_usage).get(&link.name.to_lowercase()) {
                    link.restore_usage(*used);
                }
                link.mark_pending(); // no traffic until the first health probe passes
                links.push(Arc::new(link));
            }
        }
        self.follow_phone(&links, &seen);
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
        self.pick_kind(FlowKind::Tcp, want_v4, want_v6, exclude)
    }

    /// Choose a link for a new flow, balancing TCP connections and UDP flows separately.
    pub fn pick_kind(&self, kind: FlowKind, want_v4: bool, want_v6: bool, exclude: &[usize]) -> Option<Arc<Link>> {
        let links = rd(&self.links);
        let rr = self.rr.fetch_add(1, Relaxed);
        let (link, by_saver) = self.choose(&links, kind, want_v4, want_v6, exclude, rr)?;
        self.note_pick(&links, &link, by_saver);
        Some(link)
    }

    /// The link `pick` would choose now, without counting it as chosen (no round-robin step, no
    /// episode bookkeeping).
    pub(crate) fn peek(&self, want_v4: bool, want_v6: bool, exclude: &[usize]) -> Option<Arc<Link>> {
        let links = rd(&self.links);
        let rr = self.rr.load(Relaxed);
        self.choose(&links, FlowKind::Tcp, want_v4, want_v6, exclude, rr).map(|(l, _)| l)
    }

    /// Whether a slow connection attempt over `first` may be raced on a link with a cap. Not in
    /// "backup" mode while data saver has something to save and `first` is a healthy link
    /// without a cap: then the attempt gets its full time, and a link with a cap is tried only
    /// if it fails.
    pub(crate) fn race_allowed(&self, first: &Link, next_would_be_capped: bool) -> bool {
        let links = rd(&self.links);
        let holds_back = self.config.links.data_saver == DataSaver::Backup
            && self.saving_data(&links)
            && first.is_healthy()
            && first.data_cap().is_none();
        !(holds_back && next_would_be_capped)
    }

    /// The weighted least-connections choice over the passes, and whether data saver's pass
    /// made it. No side effects.
    fn choose(
        &self,
        links: &[Arc<Link>],
        kind: FlowKind,
        want_v4: bool,
        want_v6: bool,
        exclude: &[usize],
        rr: usize,
    ) -> Option<(Arc<Link>, bool)> {
        self.passes(links, false).find_map(|pass| {
            let cands: Vec<Candidate> = links
                .iter()
                .map(|l| {
                    let eligible = pass.allows(l, want_v4, want_v6, exclude);
                    let active = match kind {
                        _ if !eligible => 0, // not looked at
                        FlowKind::Tcp => l.load(),
                        FlowKind::Udp => l.udp_active(),
                    };
                    Candidate { id: l.id, weight: l.weight(), active, eligible }
                })
                .collect();
            scheduler::choose(&cands, rr).and_then(|id| links.get(id).cloned()).map(|l| (l, pass.saver != Saver::Off))
        })
    }
}

/// The tunnel's order of preference (best first): healthy before unreliable, no cap before a
/// cap, under the cap before over it, then the highest weight, then the lowest latency
/// (unknown last).
fn tunnel_order(a: &Link, b: &Link) -> std::cmp::Ordering {
    let class = |l: &Link| (!l.is_healthy(), l.data_cap().is_some(), l.is_capped());
    let rtt = |l: &Link| l.latency().map_or(f32::INFINITY, |x| x.srtt_ms);
    class(a)
        .cmp(&class(b))
        .then_with(|| b.weight().cmp(&a.weight()))
        .then_with(|| rtt(a).total_cmp(&rtt(b)))
}

/// Link selection is tried in passes, each a little less strict, until one finds a link:
/// 0. data saver's pass, only while it has something to save (see `LinkTable::saving_data`):
///    working, not degraded links without a daily cap, so the capped ones (mobile data) are kept
///    for when they're needed. In "when_full" mode bulk traffic also needs those links to have
///    room (not be busy); game traffic stays on them regardless. In "backup" mode busy doesn't
///    matter: only down or degraded links let the capped ones in;
/// 1. working links under their daily cap that aren't degraded;
/// 2. working links over their cap (better than no internet);
/// 3. links not health-checked yet, only when nothing else works (e.g. the first milliseconds
///    after start, before any probe has finished).
#[derive(Debug, Clone, Copy)]
struct SelectionPass {
    saver: Saver,
    allow_capped: bool,
    allow_pending: bool,
    /// Leave out degraded links (passes 0 and 1).
    skip_degraded: bool,
}

/// What data saver's pass asks of a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Saver {
    /// Not data saver's pass.
    Off,
    /// No daily cap (game traffic).
    Uncapped,
    /// No daily cap, and not busy (bulk traffic).
    UncappedWithRoom,
    /// No daily cap ("backup" mode; with `skip_degraded`, only healthy links).
    HealthyUncapped,
}

/// Passes 1 to 3.
const SELECTION_PASSES: [SelectionPass; 3] = [
    SelectionPass { saver: Saver::Off, allow_capped: false, allow_pending: false, skip_degraded: true },
    SelectionPass { saver: Saver::Off, allow_capped: true, allow_pending: false, skip_degraded: false },
    SelectionPass { saver: Saver::Off, allow_capped: true, allow_pending: true, skip_degraded: false },
];

impl SelectionPass {
    /// Pass 0.
    const fn saving(saver: Saver) -> Self {
        SelectionPass { saver, allow_capped: false, allow_pending: false, skip_degraded: true }
    }

    fn allows(self, l: &Link, want_v4: bool, want_v6: bool, exclude: &[usize]) -> bool {
        let a = l.addrs();
        let family_ok = (want_v4 && a.v4.is_some()) || (want_v6 && a.v6.is_some());
        let state_ok = l.is_up() || (self.allow_pending && l.is_pending());
        let saver_ok = match self.saver {
            Saver::Off => true,
            Saver::Uncapped => l.data_cap().is_none(),
            Saver::UncappedWithRoom => l.data_cap().is_none() && !l.is_busy(),
            Saver::HealthyUncapped => l.data_cap().is_none(),
        };
        let degraded_ok = !self.skip_degraded || !l.is_degraded();
        state_ok && family_ok && saver_ok && degraded_ok && !exclude.contains(&l.id) && (self.allow_capped || !l.is_capped())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, ip: &str) -> Interface {
        Interface {
            name: name.into(),
            description: String::new(),
            kind: LinkKind::Ethernet,
            up: true,
            addrs: vec![ip.parse().expect("ip")],
            gateways: vec!["10.0.0.1".parse().expect("ip")],
            adapter_id: None,
            dns: Vec::new(),
            networks: Vec::new(),
        }
    }

    fn probe_ok(l: &Link) {
        l.record_probe(Some(Duration::from_millis(10)), 2);
    }

    #[test]
    fn a_links_dns_servers_follow_its_adapter() {
        let mut wifi = adapter("Wi-Fi", "10.0.0.2");
        wifi.dns = vec!["10.0.0.1".parse().expect("ip")];
        let t = LinkTable::new(Config::default());
        t.apply(vec![wifi.clone()]);
        let l = Arc::clone(&t.links()[0]);
        assert_eq!(l.dns_servers(), wifi.dns);

        wifi.dns = vec!["1.1.1.1".parse().expect("ip"), "2606:4700:4700::1111".parse().expect("ip")];
        t.apply(vec![wifi.clone()]);
        assert_eq!(l.dns_servers(), wifi.dns, "a rescan brings the new list");

        let manual = t.add_static("Manual", LinkKind::Ethernet, LinkAddrs::default(), 1);
        assert!(manual.dns_servers().is_empty());
    }

    #[test]
    fn address_change_holds_a_working_link_back_until_rechecked() {
        // Like a phone dropping its mobile IPv6 address when mobile data is switched off.
        let mut phone = adapter("Phone", "10.0.0.2");
        phone.addrs.push("2001:db8::5".parse().expect("ip"));
        phone.gateways.push("fe80::1".parse().expect("ip"));
        let t = LinkTable::new(Config::default());
        t.apply(vec![phone.clone()]);
        let l = Arc::clone(&t.links()[0]);
        probe_ok(&l);
        assert!(l.is_up() && l.addrs().v6.is_some());

        phone.addrs.retain(|a| a.is_ipv4());
        t.apply(vec![phone.clone()]);
        assert!(l.is_present() && l.is_pending() && !l.is_up(), "held back after the change");
        assert_eq!(l.addrs().v6, None);

        // Same addresses again: no change, stays as the last probe left it.
        probe_ok(&l);
        t.apply(vec![phone]);
        assert!(l.is_up(), "an unchanged rescan doesn't disturb a working link");
    }

    #[test]
    fn only_an_ipv4_change_forgets_what_was_learned() {
        let mut phone = adapter("Phone", "10.0.0.2");
        phone.addrs.push("2001:db8::5".parse().expect("ip"));
        phone.gateways.push("fe80::1".parse().expect("ip"));
        let t = LinkTable::new(Config::default());
        t.apply(vec![phone.clone()]);
        let l = Arc::clone(&t.links()[0]);
        probe_ok(&l);
        l.set_peak_bps(1_000_000);
        l.set_public_ip(Some("203.0.113.7".parse().expect("ip")));

        // New IPv6 address (e.g. the mobile network renumbered): re-checked, nothing forgotten.
        phone.addrs[1] = "2001:db8::6".parse().expect("ip");
        t.apply(vec![phone.clone()]);
        assert!(l.is_pending(), "re-checked");
        assert_eq!(l.peak_bps(), 1_000_000, "speed kept");
        assert!(l.latency().is_some() && l.public_ip().is_some(), "latency and public IP kept");

        // New IPv4 address: possibly another network, so start over.
        probe_ok(&l);
        phone.addrs[0] = "10.0.0.3".parse().expect("ip");
        t.apply(vec![phone]);
        assert!(l.is_pending());
        assert_eq!(l.peak_bps(), 0);
        assert!(l.latency().is_none() && l.public_ip().is_none());
    }

    #[test]
    fn apply_adds_removes_and_restores() {
        let t = LinkTable::new(Config::default());
        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), adapter("Ethernet", "10.0.1.2")]);
        assert_eq!(t.links().len(), 2);
        // New links wait for their first health probe.
        assert!(t.links().iter().all(|l| l.is_pending() && !l.is_up()));
        t.links().iter().for_each(|l| probe_ok(l));
        assert!(t.links().iter().all(|l| l.is_up() && !l.is_pending()));

        t.apply(vec![adapter("Wi-Fi", "10.0.0.2")]);
        let s = t.snapshot();
        assert!(s[0].up && !s[1].present && !s[1].up);

        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), adapter("Ethernet", "10.0.1.9")]);
        let s = t.snapshot();
        assert_eq!(s.len(), 2, "ids are stable; no duplicate link");
        assert!(!s[1].up, "back, but held until it passes a probe");
        assert!(t.links()[1].is_pending());
        probe_ok(&t.links()[1]);
        assert!(t.links()[1].is_up());
        assert_eq!(t.snapshot()[1].v4, Some(Ipv4Addr::new(10, 0, 1, 9)));
    }

    #[test]
    fn pending_links_are_used_only_when_nothing_else_works() {
        let t = LinkTable::new(Config::default());
        t.apply(vec![adapter("Home", "10.0.0.2"), adapter("Phone", "10.0.1.2")]);
        let (home, phone) = (Arc::clone(&t.links()[0]), Arc::clone(&t.links()[1]));
        // Nothing checked yet (first milliseconds after start): pending links still carry traffic.
        assert!(t.pick(true, false, &[]).is_some());
        // Home passes its probe, the phone (dead) hasn't answered yet: only home is used.
        probe_ok(&home);
        for _ in 0..6 {
            assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(home.id));
            assert_eq!(t.pick_kind(FlowKind::Udp, true, false, &[]).map(|l| l.id), Some(home.id));
            assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(home.id));
        }
        assert!(phone.is_pending());
    }

    #[test]
    fn tcp_and_udp_are_balanced_separately() {
        let t = LinkTable::new(Config::default());
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let a = t.add_static("a", LinkKind::Ethernet, v4, 1);
        let b = t.add_static("b", LinkKind::Wifi, v4, 1);
        // Many UDP flows on a must not push TCP away from it...
        let _udp: Vec<_> = (0..10).map(|_| a.begin_udp()).collect();
        let first_tcp = t.pick(true, false, &[]).expect("link");
        let _g = first_tcp.begin();
        let second_tcp = t.pick(true, false, &[]).expect("link");
        assert_ne!(first_tcp.id, second_tcp.id, "TCP alternates regardless of UDP load");
        // ...and new UDP flows spread to the link with fewer UDP flows.
        assert_eq!(t.pick_kind(FlowKind::Udp, true, false, &[]).map(|l| l.id), Some(b.id));
        assert_eq!((a.udp_active(), b.udp_active()), (10, 0));
    }

    #[test]
    fn stall_detection_needs_sending_without_receiving() {
        let l = Arc::new(Link::new(0, "x".into(), LinkKind::Usb, LinkAddrs::default(), None));
        let _flow = l.begin_udp();
        l.add_up(100);
        assert!(!l.note_traffic_sample(2), "one quiet second is not enough");
        l.add_up(100);
        assert!(l.note_traffic_sample(2), "two seconds of sending with no reply");
        // Replies arriving reset it.
        l.add_up(100);
        l.add_down(50);
        assert!(!l.note_traffic_sample(2));
        l.add_up(100);
        assert!(!l.note_traffic_sample(2));
        // No flows at all: never a stall, whatever the counters do.
        let idle = Link::new(1, "y".into(), LinkKind::Usb, LinkAddrs::default(), None);
        idle.add_up(100);
        assert!(!idle.note_traffic_sample(1));
    }

    #[test]
    fn suspect_flag_and_wakeups() {
        let t = LinkTable::new(Config::default());
        let l = t.add_static("x", LinkKind::Usb, LinkAddrs::default(), 1);
        t.report_problem(&l);
        assert!(l.take_suspect());
        assert!(!l.take_suspect(), "cleared once taken");
        t.request_refresh();
        assert!(t.take_refresh_wanted());
        assert!(!t.take_refresh_wanted());
    }

    /// An adapter with a global IPv6 address (and IPv4), with an IPv6 gateway if `gateway`.
    fn v6_adapter(name: &str, v6: &str, gateway: bool) -> Interface {
        let mut i = adapter(name, "10.0.0.2");
        i.addrs.push(v6.parse().expect("ip"));
        if gateway {
            i.gateways.push("fe80::1".parse().expect("ip"));
        }
        i
    }

    #[test]
    fn ipv6_elsewhere_needs_an_up_adapter_with_internet_ipv6() {
        let t = LinkTable::new(Config::default());
        assert!(t.ipv6_elsewhere(), "before the first scan: not \"no\" by accident");

        t.apply(vec![adapter("Wi-Fi", "10.0.0.2")]);
        assert!(!t.ipv6_elsewhere(), "no adapter has IPv6");

        let link_local = v6_adapter("Wi-Fi", "fe80::5", true);
        t.apply(vec![link_local]);
        assert!(!t.ipv6_elsewhere(), "link-local only");

        t.apply(vec![v6_adapter("Wi-Fi", "2001:db8::5", false)]);
        assert!(t.ipv6_elsewhere(), "a global address counts, gateway or not");
        t.apply(vec![adapter("Wi-Fi", "10.0.0.2")]);

        t.apply(vec![v6_adapter("Wi-Fi", "fd00::5", true)]);
        assert!(!t.ipv6_elsewhere(), "ULA only");

        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), v6_adapter("Phone", "2001:db8::5", true)]);
        assert!(t.ipv6_elsewhere(), "one adapter has internet IPv6");

        let mut down = v6_adapter("Phone", "2001:db8::5", true);
        down.up = false;
        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), down]);
        assert!(!t.ipv6_elsewhere(), "a down adapter doesn't count");
    }

    #[test]
    fn ipv6_elsewhere_counts_excluded_and_virtual_adapters_but_never_linkfuses_own() {
        let cfg = Config::from_toml("[links]\nexclude = [\"Ethernet\"]").expect("valid");
        let t = LinkTable::new(cfg);
        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), v6_adapter("Ethernet", "2001:db8::5", true)]);
        assert_eq!(t.links().len(), 1, "excluded: not a link");
        assert!(t.ipv6_elsewhere(), "but its IPv6 counts");

        let mut vpn = v6_adapter("VPN", "2001:db8::9", true);
        vpn.kind = LinkKind::Virtual;
        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), vpn]);
        assert!(t.ipv6_elsewhere(), "a virtual adapter's IPv6 counts");

        // Like WireGuard: a global address and ::/0 on the tunnel, but no IPv6 gateway (no next
        // hop), and no IPv4 either.
        let mut wireguard = v6_adapter("WireGuard", "2001:db8::77", false);
        wireguard.kind = LinkKind::Virtual;
        wireguard.addrs.retain(|a| a.is_ipv6());
        wireguard.gateways.clear();
        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), wireguard]);
        assert!(t.ipv6_elsewhere(), "a VPN without an IPv6 gateway counts");

        // LinkFuse's own adapter: its ULA, no gateway, on-link routes only.
        let mut own = adapter("LinkFuse", "198.18.0.1");
        own.kind = LinkKind::Virtual;
        own.gateways.clear();
        own.addrs.push("fd4c:696e:6b46::1".parse().expect("ip"));
        t.apply(vec![adapter("Wi-Fi", "10.0.0.2"), own]);
        assert!(!t.ipv6_elsewhere(), "LinkFuse's own adapter never counts");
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
        assert_ne!(g1.link.id, second.id, "second connection goes to the idle link");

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
        let t = LinkTable::new(Config::from_toml("[links]\ndata_saver = false").expect("valid"));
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
    fn data_saver_keeps_capped_links_for_when_the_others_are_busy() {
        let t = LinkTable::new(Config::from_toml("[links]
data_saver = \"when_full\"").expect("valid"));
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let home = t.add_static("home", LinkKind::Ethernet, v4, 1);
        let phone = t.add_static("phone", LinkKind::Usb, v4, 10); // faster, but mobile data
        phone.set_data_cap(Some(1 << 30));

        // Home has room: the phone gets nothing, however many connections open at once (a
        // page loading opens dozens), TCP or UDP.
        let held: Vec<_> = (0..30)
            .map(|_| {
                let l = t.pick(true, false, &[]).expect("link");
                assert_eq!(l.id, home.id, "home has room");
                l.begin()
            })
            .collect();
        assert_eq!(t.pick_kind(FlowKind::Udp, true, false, &[]).map(|l| l.id), Some(home.id));
        drop(held);

        // Home at full speed for three seconds (a big download): the phone helps.
        for _ in 0..3 {
            home.note_rate_sample(1_000_000.0, 1.0);
        }
        assert!(home.is_busy());
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id));
        // The download ends: home again.
        home.note_rate_sample(100_000.0, 1.0);
        assert!(!home.is_busy());
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(home.id));

        // Home down: the phone, of course.
        home.record_probe(None, 1);
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id));
    }

    #[test]
    fn data_saver_keeps_game_traffic_off_capped_links_too() {
        let t = LinkTable::new(Config::default());
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let home = t.add_static("home", LinkKind::Ethernet, v4, 1);
        let phone = t.add_static("phone", LinkKind::Usb, v4, 1);
        phone.set_data_cap(Some(1 << 30));
        for _ in 0..4 {
            home.record_probe(Some(Duration::from_millis(80)), 2);
            phone.record_probe(Some(Duration::from_millis(20)), 2);
        }
        // The phone has the better latency, but game traffic (calls included) stays on home...
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(home.id));
        // ...also while home is busy: the game link must not flip with every download.
        for _ in 0..3 {
            home.note_rate_sample(1_000_000.0, 1.0);
        }
        assert!(home.is_busy());
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(home.id));
        // Home down: the phone.
        home.record_probe(None, 1);
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(phone.id));

        // Data saver off: the lowest latency wins, cap or not.
        let t = LinkTable::new(Config::from_toml("[links]\ndata_saver = false").expect("valid"));
        let home = t.add_static("home", LinkKind::Ethernet, v4, 1);
        let phone = t.add_static("phone", LinkKind::Usb, v4, 1);
        phone.set_data_cap(Some(1 << 30));
        for _ in 0..4 {
            home.record_probe(Some(Duration::from_millis(80)), 2);
            phone.record_probe(Some(Duration::from_millis(20)), 2);
        }
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(phone.id));
    }

    #[test]
    fn peeking_at_the_game_link_follows_its_choice_without_making_it() {
        let ids = |l: Option<Arc<Link>>| l.map(|l| l.id);
        // Data saver on: Ethernet at 25 ms beats a phone with a cap at 20 ms.
        let t = LinkTable::new(Config::default());
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let eth = t.add_static("Ethernet", LinkKind::Ethernet, v4, 1);
        let phone = t.add_static("phone", LinkKind::Usb, v4, 1);
        t.add_static("no IPv4", LinkKind::Ethernet, LinkAddrs::default(), 1);
        phone.set_data_cap(Some(1 << 30));
        for _ in 0..4 {
            eth.record_probe(Some(Duration::from_millis(25)), 2);
            phone.record_probe(Some(Duration::from_millis(20)), 2);
        }
        assert_eq!(ids(t.peek_low_latency_v4()), Some(eth.id));
        assert_eq!(t.game_link(), None, "peeking chooses nothing");
        assert_eq!(ids(t.pick_low_latency(true, false, &[])), Some(eth.id), "the same as the choice");

        // Ethernet down: the phone, as game traffic would use it.
        eth.record_probe(None, 1);
        assert_eq!(ids(t.peek_low_latency_v4()), Some(phone.id));
        assert_eq!(t.game_link(), Some(eth.id), "the game link stays");
        // The phone used up: never, though game traffic would still use it (better than nothing).
        phone.set_data_cap(Some(1));
        phone.add_down(10);
        assert!(phone.is_capped());
        assert_eq!(ids(t.peek_low_latency_v4()), None);
        assert_eq!(ids(t.pick_low_latency(true, false, &[])), Some(phone.id));

        // In "backup" mode, peeking at the backup starts no backup episode.
        let t = LinkTable::new(Config::from_toml("[links]\ndata_saver = \"backup\"").expect("valid"));
        let home = t.add_static("home", LinkKind::Ethernet, v4, 1);
        let phone = t.add_static("phone", LinkKind::Usb, v4, 1);
        phone.set_data_cap(Some(1 << 30));
        home.record_probe(None, 1);
        phone.record_probe(Some(Duration::from_millis(20)), 2);
        assert_eq!(ids(t.peek_low_latency_v4()), Some(phone.id));
        assert!(t.backup_episode().is_none());
        assert_eq!(ids(t.pick_low_latency(true, false, &[])), Some(phone.id));
        assert!(t.backup_episode().is_some(), "choosing it does");
    }

    #[test]
    fn without_data_saver_or_caps_links_share_as_before() {
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        // Data saver off: the capped (faster) phone gets its share although home has room.
        let t = LinkTable::new(Config::from_toml("[links]\ndata_saver = false").expect("valid"));
        let home = t.add_static("home", LinkKind::Ethernet, v4, 1);
        let phone = t.add_static("phone", LinkKind::Usb, v4, 10);
        phone.set_data_cap(Some(1 << 30));
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id));
        assert!(!home.is_busy());

        // No link with a cap: a busy link isn't avoided, it just takes its weighted share.
        let t = LinkTable::new(Config::default());
        let fast = t.add_static("fast", LinkKind::Ethernet, v4, 10);
        let _slow = t.add_static("slow", LinkKind::Wifi, v4, 1);
        for _ in 0..3 {
            fast.note_rate_sample(1_000_000.0, 1.0);
        }
        assert!(fast.is_busy());
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(fast.id));

        // The same when the only link with a cap has used it up: nothing left to save.
        let spent = t.add_static("spent", LinkKind::Usb, v4, 1);
        spent.set_data_cap(Some(10));
        spent.add_down(10);
        assert!(spent.is_capped());
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(fast.id));
    }

    #[test]
    fn data_saver_keeps_ipv6_off_links_with_a_cap() {
        let t = LinkTable::new(Config::default());
        let both = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: Some(Ipv6Addr::LOCALHOST) };
        let phone = t.add_static("phone", LinkKind::Usb, both, 1);
        assert!(t.has_usable_v6(), "no cap: IPv6 as usual");
        phone.set_data_cap(Some(1 << 30));
        assert!(!t.has_usable_v6(), "apps use IPv4, which can stay on the other links");
        let _fibre = t.add_static("fibre", LinkKind::Ethernet, both, 1);
        assert!(t.has_usable_v6(), "a link without a cap carries IPv6");
    }

    #[test]
    fn has_usable_v6_needs_an_up_uncapped_link_with_ipv6() {
        let t = LinkTable::new(Config::from_toml("[links]\ndata_saver = false").expect("valid"));
        let home = t.add_static("home", LinkKind::Ethernet, LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None }, 1);
        assert!(!t.has_usable_v6(), "no link has IPv6");
        let phone = t.add_static(
            "phone",
            LinkKind::Usb,
            LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: Some(Ipv6Addr::LOCALHOST) },
            1,
        );
        assert!(t.has_usable_v6());

        phone.set_data_cap(Some(100));
        phone.add_down(100);
        assert!(!t.has_usable_v6(), "capped: IPv6 not offered even as a last resort");
        t.start_new_day();
        assert!(t.has_usable_v6());

        phone.record_probe(None, 1);
        assert!(!phone.is_up());
        assert!(!t.has_usable_v6(), "phone down");
        assert!(home.is_up(), "an IPv4-only link being up doesn't help");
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

    fn phone(name: &str, ip: &str) -> Interface {
        Interface { description: "Remote NDIS Compatible Device #2".into(), kind: LinkKind::Usb, ..adapter(name, ip) }
    }

    fn usb_ethernet(name: &str, ip: &str) -> Interface {
        Interface { description: "ASIX USB to Gigabit Ethernet Family Adapter".into(), kind: LinkKind::Usb, ..adapter(name, ip) }
    }

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn a_phone_with_a_new_name_keeps_its_cap_and_todays_usage() {
        let cfg = Config::from_toml("[links.data_caps]\n\"Ethernet 3\" = 1024").expect("valid");
        let t = LinkTable::new(cfg);
        t.restore_usage(HashMap::from([("ethernet 3".to_string(), 300 * MIB), ("ethernet 4".to_string(), 5 * MIB)]));
        // Plugged into another USB port: Windows calls the phone "Ethernet 4" now.
        t.apply(vec![usb_ethernet("Ethernet 2", "192.168.1.2"), phone("Ethernet 4", "10.231.95.101")]);
        let links = t.links();
        let (home, ph) = (&links[0], &links[1]);
        assert_eq!(home.data_cap(), None, "a USB Ethernet adapter is not a phone");
        assert_eq!(ph.data_cap(), Some(1024 * MIB));
        assert_eq!(ph.used_today(), 305 * MIB, "today's usage under the old name counts");
        assert_eq!(
            t.take_cap_moves(),
            vec![CapMove { from: "Ethernet 3".into(), to: "Ethernet 4".into(), mib_per_day: 1024 }]
        );
        assert!(t.take_cap_moves().is_empty(), "reported once");
        assert_eq!(t.cap_unclear(), None);
        // Rescans don't move it again.
        t.apply(vec![usb_ethernet("Ethernet 2", "192.168.1.2"), phone("Ethernet 4", "10.231.95.101")]);
        assert!(t.take_cap_moves().is_empty());
        assert_eq!(ph.used_today(), 305 * MIB);
    }

    #[test]
    fn the_cap_moves_back_without_counting_twice() {
        let cfg = Config::from_toml("[links.data_caps]\n\"Ethernet 3\" = 1024").expect("valid");
        let t = LinkTable::new(cfg);
        t.apply(vec![phone("Ethernet 3", "10.0.0.2")]);
        let first = Arc::clone(&t.links()[0]);
        first.add_up(100 * MIB);
        // Unplugged, then plugged into another port.
        t.apply(vec![phone("Ethernet 4", "10.0.0.2")]);
        let second = Arc::clone(&t.links()[1]);
        assert_eq!((first.data_cap(), first.used_today()), (None, 0), "the old name starts from zero");
        assert_eq!((second.data_cap(), second.used_today()), (Some(1024 * MIB), 100 * MIB));
        second.add_down(50 * MIB);
        // Back in the first port.
        t.apply(vec![phone("Ethernet 3", "10.0.0.2")]);
        assert_eq!((first.data_cap(), first.used_today()), (Some(1024 * MIB), 150 * MIB));
        assert_eq!((second.data_cap(), second.used_today()), (None, 0));
        assert_eq!(t.take_cap_moves().len(), 2);
    }

    #[test]
    fn follow_phone_renames_capped_links() {
        let cfg = "[links.data_caps]\n\"Ethernet 3\" = 1024\n\"Ethernet 7\" = 50\n\
            [bonding]\ncapped_links = [\"ETHERNET 3\"]";
        let t = LinkTable::new(Config::from_toml(cfg).expect("valid"));
        assert!(t.bonding_allowed("ethernet 3") && t.bonding_allowed("Ethernet 3"), "names in any case");
        assert!(!t.bonding_allowed("Ethernet 4") && !t.bonding_allowed("Ethernet 7"));
        // Plugged into another USB port: the permission follows the phone with its cap.
        t.apply(vec![phone("Ethernet 4", "10.0.0.2"), phone("Ethernet 7", "10.0.0.3")]);
        assert_eq!(t.take_cap_moves().len(), 1);
        assert!(t.bonding_allowed("Ethernet 4"), "moved with the cap");
        assert!(!t.bonding_allowed("Ethernet 3"), "not left behind under the old name");
        // Back in the first port: it moves back.
        t.apply(vec![phone("Ethernet 3", "10.0.0.2"), phone("Ethernet 7", "10.0.0.3")]);
        assert!(t.bonding_allowed("Ethernet 3") && !t.bonding_allowed("Ethernet 4"));

        // A phone whose cap moves but which wasn't allowed stays not allowed.
        let t = LinkTable::new(Config::from_toml("[links.data_caps]\n\"Ethernet 3\" = 1024").expect("valid"));
        t.apply(vec![phone("Ethernet 4", "10.0.0.2")]);
        assert_eq!(t.take_cap_moves().len(), 1);
        assert!(!t.bonding_allowed("Ethernet 4") && !t.bonding_allowed("Ethernet 3"));

        // The list can change while running (a settings edit); a later move follows the new list.
        t.set_bonding_links(&["ethernet 4".to_string()]);
        assert!(t.bonding_allowed("Ethernet 4"));
        t.apply(vec![phone("Ethernet 5", "10.0.0.2")]);
        assert!(t.bonding_allowed("Ethernet 5") && !t.bonding_allowed("Ethernet 4"));
        t.set_bonding_links(&[]);
        assert!(!t.bonding_allowed("Ethernet 5"));
    }

    #[test]
    fn caps_stay_where_they_are_unless_it_is_clear() {
        let caps = "[links.data_caps]\n\"Ethernet 3\" = 1024\n\"Ethernet 5\" = 500";
        // Two missing caps, one phone: which one? Left alone, and said so.
        let t = LinkTable::new(Config::from_toml(caps).expect("valid"));
        t.apply(vec![phone("Ethernet 4", "10.0.0.2")]);
        assert_eq!(t.links()[0].data_cap(), None);
        assert!(t.take_cap_moves().is_empty());
        let note = t.cap_unclear().expect("explained");
        assert!(note.contains("Ethernet 3, Ethernet 5") && note.contains("Settings"), "{note}");

        // The capped adapter is still there (only switched off or without internet): not missing.
        let t = LinkTable::new(Config::from_toml("[links.data_caps]\n\"Ethernet 3\" = 1024").expect("valid"));
        let mut off = phone("Ethernet 3", "10.0.0.3");
        off.up = false;
        t.apply(vec![off, phone("Ethernet 4", "10.0.0.2")]);
        assert!(t.take_cap_moves().is_empty());
        assert_eq!(t.cap_unclear(), None);

        // Only phones get a missing cap; a new USB Ethernet adapter or Wi-Fi doesn't.
        let t = LinkTable::new(Config::from_toml("[links.data_caps]\n\"Ethernet 3\" = 1024").expect("valid"));
        t.apply(vec![usb_ethernet("Ethernet 6", "10.0.0.2"), adapter("Wi-Fi", "10.0.1.2")]);
        assert!(t.links().iter().all(|l| l.data_cap().is_none()));
        assert!(t.take_cap_moves().is_empty());

        // A phone that has its own cap keeps it; the missing one isn't added on top.
        let both = "[links.data_caps]\n\"Ethernet 3\" = 1024\n\"Ethernet 4\" = 200";
        let t = LinkTable::new(Config::from_toml(both).expect("valid"));
        t.apply(vec![phone("Ethernet 4", "10.0.0.2")]);
        assert_eq!(t.links()[0].data_cap(), Some(200 * MIB));
        assert!(t.take_cap_moves().is_empty());
        assert_eq!(t.cap_unclear(), None);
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

    const FULL: f64 = 37_500_000.0; // 300 Mbit/s

    /// A link that received data at `bps` in the last second.
    fn receiving(bps: f64) -> Link {
        let l = Link::new(0, "x".into(), LinkKind::Wifi, LinkAddrs::default(), None);
        l.note_down_rate(bps);
        l
    }

    #[test]
    fn a_failed_probe_on_a_receiving_link_is_set_aside() {
        let l = receiving(FULL);
        for _ in 0..MAX_SET_ASIDE {
            assert_eq!(l.record_probe(None, 2), None);
            assert!(l.is_set_aside());
        }
        // Not unreliable either: in "backup" mode that would open the phone.
        assert!(l.is_up() && !l.is_degraded());
        // Also when traffic asked for the check, where one failure is enough.
        assert_eq!(receiving(FULL).record_probe(None, 1), None);
        // From 50 KB/s on.
        assert_eq!(receiving(50_000.0).record_probe(None, 1), None);
        assert_eq!(receiving(49_999.0).record_probe(None, 1), Some(false));
    }

    /// A line that carries an old download but takes no new connection is still found.
    #[test]
    fn the_sixth_failure_in_a_row_counts() {
        let l = receiving(FULL);
        for _ in 0..MAX_SET_ASIDE + 1 {
            assert_eq!(l.record_probe(None, 2), None);
        }
        assert!(l.is_up());
        assert_eq!(l.record_probe(None, 2), Some(false), "5 set aside, then 2 that count");
        assert!(!l.is_set_aside(), "it is down now");
    }

    #[test]
    fn a_good_probe_starts_the_count_over() {
        let l = receiving(FULL);
        for _ in 0..3 {
            for _ in 0..MAX_SET_ASIDE {
                assert_eq!(l.record_probe(None, 1), None);
            }
            l.record_probe(Some(Duration::from_millis(900)), 1);
            assert!(!l.is_set_aside());
        }
        assert!(l.is_up());
    }

    #[test]
    fn a_link_that_receives_nothing_goes_down_as_before() {
        let l = receiving(FULL);
        assert_eq!(l.record_probe(None, 2), None);
        l.note_down_rate(0.0); // the data stopped: the link died, it wasn't full
        assert_eq!(l.record_probe(None, 2), None);
        assert_eq!(l.record_probe(None, 2), Some(false));
        assert_eq!(receiving(0.0).record_probe(None, 1), Some(false));
    }

    #[test]
    fn a_pending_link_must_pass_a_probe_first() {
        let l = receiving(FULL);
        l.mark_pending();
        l.record_probe(None, 2);
        assert!(!l.is_up() && !l.is_set_aside());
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
        assert_eq!(l.load(), 0);
    }

    /// A fast link (weight 10) with `silent` open connections that moved no data for 3 s, and a
    /// slow one (weight 3). Returns where the next new connection goes, and the open ones.
    fn fast_link_with_silent_connections(silent: usize) -> (LinkTable, Arc<Link>, Vec<ActiveGuard>) {
        let t = LinkTable::new(Config::default());
        let v4 = |n| LinkAddrs { v4: Some(Ipv4Addr::new(10, 0, 0, n)), v6: None };
        let fast = t.add_static("fast", LinkKind::Ethernet, v4(1), 10);
        t.add_static("slow", LinkKind::Wifi, v4(2), 3);
        let open: Vec<ActiveGuard> = (0..silent).map(|_| fast.begin()).collect();
        for g in &open {
            g.activity().set_silent_for(Duration::from_secs(3));
        }
        (t, fast, open)
    }

    #[test]
    fn silent_connections_are_not_load() {
        let (t, fast, _open) = fast_link_with_silent_connections(30);
        assert_eq!(fast.load(), 0);
        for _ in 0..20 {
            assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(fast.id));
        }
    }

    #[test]
    fn data_makes_a_connection_count_again() {
        let (t, fast, open) = fast_link_with_silent_connections(30);
        for g in &open {
            g.activity().touch();
        }
        assert_eq!(fast.load(), 30);
        assert_ne!(t.pick(true, false, &[]).map(|l| l.id), Some(fast.id), "30 working connections are load");
    }

    #[test]
    fn a_connecting_one_always_counts() {
        let l = Arc::new(Link::new(0, "x".into(), LinkKind::Wifi, LinkAddrs::default(), None));
        let g = l.begin();
        assert_eq!(g.activity().idle_for(), None, "still connecting");
        assert_eq!(l.load(), 1);
        g.connected();
        assert_eq!(l.load(), 1, "it just connected");
        g.activity().set_silent_for(IDLE_AFTER);
        assert_eq!(l.load(), 0);
    }

    #[test]
    fn active_still_counts_every_connection() {
        let (_t, fast, open) = fast_link_with_silent_connections(30);
        assert_eq!((fast.active(), fast.snapshot().active), (30, 30));
        drop(open);
        assert_eq!((fast.active(), fast.load()), (0, 0));
    }

    #[test]
    fn a_link_with_failing_probes_but_still_up_is_degraded() {
        let l = Link::new(0, "home".into(), LinkKind::Ethernet, LinkAddrs { v4: Some("10.0.0.2".parse().expect("ip")), v6: None }, None);
        for rtt in [Some(10), None, Some(10), None, Some(10), None] {
            l.record_probe(rtt.map(Duration::from_millis), 10);
        }
        assert!(l.is_up() && l.is_degraded() && !l.is_healthy());
        assert!(l.snapshot().degraded);
    }

    fn mode(m: &str) -> LinkTable {
        LinkTable::new(Config::from_toml(&format!("[links]
data_saver = \"{m}\"")).expect("valid"))
    }

    /// Fail every other probe without going down: degraded but up.
    fn degrade(l: &Link) {
        for rtt in [Some(10), None, Some(10), None, Some(10), None] {
            l.record_probe(rtt.map(Duration::from_millis), 10);
        }
        assert!(l.is_up() && l.is_degraded());
    }

    fn home_and_phone(t: &LinkTable) -> (Arc<Link>, Arc<Link>) {
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let home = t.add_static("home", LinkKind::Ethernet, v4, 1);
        let phone = t.add_static("phone", LinkKind::Usb, v4, 10);
        phone.set_data_cap(Some(1 << 30));
        (home, phone)
    }

    #[test]
    fn a_phone_is_on_standby_only_while_it_is_idle_and_home_is_healthy() {
        let t = mode("backup");
        let (home, phone) = home_and_phone(&t);
        assert!(t.is_on_standby(&phone));
        assert!(!t.is_on_standby(&home), "a link without a cap never is");
        // In use: a connection, a UDP flow, or the tunnel's traffic.
        let connection = phone.begin();
        assert!(!t.is_on_standby(&phone));
        connection.connected();
        assert!(!t.is_on_standby(&phone));
        // One that was left over from an outage and is silent since may stay open for hours.
        connection.activity().set_silent_for(Duration::from_secs(10));
        assert!(t.is_on_standby(&phone));
        drop(connection);
        let flow = phone.begin_udp();
        assert!(!t.is_on_standby(&phone));
        drop(flow);
        phone.note_down_rate(50_000.0);
        assert!(!t.is_on_standby(&phone));
        phone.note_down_rate(400.0);
        assert!(t.is_on_standby(&phone), "the tunnel's keep-alives don't count");
        // The phone must be ready as soon as home isn't healthy.
        degrade(&home);
        assert!(!t.is_on_standby(&phone));
        home.record_probe(None, 1);
        assert!(!t.is_on_standby(&phone));
    }

    #[test]
    fn a_troubled_phone_or_one_that_is_alone_is_not_on_standby() {
        let t = mode("backup");
        let (_home, phone) = home_and_phone(&t);
        degrade(&phone);
        assert!(!t.is_on_standby(&phone));
        phone.record_probe(None, 1);
        assert!(!t.is_on_standby(&phone), "down: checked at the normal pace until it is back");
        phone.mark_pending();
        assert!(!t.is_on_standby(&phone));
        // Only a phone and another link with a cap: neither rests.
        let t = mode("backup");
        let (home, phone) = home_and_phone(&t);
        home.set_data_cap(Some(1 << 30));
        assert!(!t.is_on_standby(&phone) && !t.is_on_standby(&home));
    }

    #[test]
    fn a_new_network_forgets_degraded() {
        let t = LinkTable::new(Config::default());
        t.apply(vec![adapter("home", "10.0.0.2")]);
        let l = t.links().into_iter().next().expect("link");
        for rtt in [Some(10), None, Some(10), None, Some(10), None] {
            l.record_probe(rtt.map(Duration::from_millis), 10);
        }
        assert!(l.is_degraded());
        // Plugged into another network: its old troubles say nothing about the new one.
        t.apply(vec![adapter("home", "192.168.5.20")]);
        assert!(!l.is_degraded());
    }

    #[test]
    fn backup_mode_keeps_a_busy_home_line_off_the_phone() {
        for (m, phone_used) in [("backup", false), ("when_full", true)] {
            let t = mode(m);
            let (home, phone) = home_and_phone(&t);
            for _ in 0..3 {
                home.note_rate_sample(1_000_000.0, 1.0);
            }
            assert!(home.is_busy());
            let on_phone = (0..20).filter(|_| t.pick(true, false, &[]).map(|l| l.id) == Some(phone.id)).count();
            assert_eq!(on_phone > 0, phone_used, "mode {m}: {on_phone} of 20 on the phone");
        }
    }

    #[test]
    fn backup_mode_uses_the_phone_when_home_is_down_or_degraded() {
        let t = mode("backup");
        let (home, phone) = home_and_phone(&t);
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(home.id));
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(home.id));
        degrade(&home);
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id), "degraded");
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(phone.id), "game traffic too");
        home.record_probe(None, 1);
        assert!(!home.is_up());
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id), "down");
    }

    #[test]
    fn a_degraded_link_is_skipped_in_every_mode() {
        let t = mode("off");
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let a = t.add_static("a", LinkKind::Ethernet, v4, 10);
        let b = t.add_static("b", LinkKind::Ethernet, v4, 1);
        degrade(&a);
        for _ in 0..10 {
            assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(b.id));
        }
    }

    #[test]
    fn a_degraded_only_link_still_carries_traffic() {
        let t = mode("backup");
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let only = t.add_static("only", LinkKind::Ethernet, v4, 1);
        degrade(&only);
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(only.id));
        assert_eq!(t.pick_low_latency(true, false, &[]).map(|l| l.id), Some(only.id));
    }

    #[test]
    fn backup_mode_with_only_capped_links_uses_them() {
        let t = mode("backup");
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let a = t.add_static("phone a", LinkKind::Usb, v4, 1);
        let b = t.add_static("phone b", LinkKind::Usb, v4, 1);
        a.set_data_cap(Some(1 << 30));
        b.set_data_cap(Some(1 << 30));
        assert!(t.pick(true, false, &[]).is_some());
        assert!(t.pick_low_latency(true, false, &[]).is_some());
    }

    #[test]
    fn ipv6_gate_follows_the_mode() {
        for (m, v6) in [("backup", false), ("when_full", false), ("off", true)] {
            let t = mode(m);
            let both = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: Some(Ipv6Addr::LOCALHOST) };
            let phone = t.add_static("phone", LinkKind::Usb, both, 1);
            phone.set_data_cap(Some(1 << 30));
            let _home = t.add_static("home", LinkKind::Ethernet, LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None }, 1);
            assert_eq!(t.has_usable_v6(), v6, "mode {m}");
        }
    }

    #[test]
    fn picks_on_the_phone_while_home_is_down_make_one_episode() {
        use crate::backup::{BackupEvent, BackupReason};
        let t = mode("backup");
        let (home, phone) = home_and_phone(&t);
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(home.id));
        assert!(t.take_backup_events().is_empty(), "home in use: no episode");

        home.record_probe(None, 1);
        for _ in 0..3 {
            assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id));
        }
        let ev = t.take_backup_events();
        assert!(matches!(ev.as_slice(), [BackupEvent::Started(e)] if e.reason == BackupReason::Down && e.home == "home" && e.backup == "phone"), "{ev:?}");
        assert!(t.backup_episode().is_some());

        home.record_probe(Some(Duration::from_millis(10)), 1);
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(home.id));
        t.tick_backup(Instant::now() + Duration::from_secs(5));
        assert!(t.take_backup_events().is_empty(), "not quiet long enough");
        t.tick_backup(Instant::now() + Duration::from_secs(11));
        assert!(matches!(t.take_backup_events().as_slice(), [BackupEvent::Ended { .. }]));
        assert!(t.backup_episode().is_none());
    }

    #[test]
    fn an_unreliable_home_line_is_the_reason() {
        use crate::backup::{BackupEvent, BackupReason};
        let t = mode("backup");
        let (home, _phone) = home_and_phone(&t);
        degrade(&home);
        t.pick(true, false, &[]);
        assert!(matches!(t.take_backup_events().as_slice(), [BackupEvent::Started(e)] if e.reason == BackupReason::Unreliable));
    }

    #[test]
    fn episode_survives_the_phone_reaching_its_cap() {
        let t = mode("backup");
        let (home, phone) = home_and_phone(&t);
        home.record_probe(None, 1);
        t.pick(true, false, &[]);
        assert!(t.backup_episode().is_some());
        phone.set_data_cap(Some(1)); // used up
        phone.add_down(10);
        assert!(phone.is_capped());
        assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id), "over the cap beats no internet");
        t.tick_backup(Instant::now() + Duration::from_secs(60));
        assert!(t.backup_episode().is_some(), "home still down");
    }

    #[test]
    fn no_episodes_outside_backup_mode() {
        for m in ["when_full", "off"] {
            let t = mode(m);
            let (home, phone) = home_and_phone(&t);
            home.record_probe(None, 1);
            assert_eq!(t.pick(true, false, &[]).map(|l| l.id), Some(phone.id));
            assert!(t.take_backup_events().is_empty(), "mode {m}");
            assert!(t.backup_episode().is_none(), "mode {m}");
        }
    }

    #[test]
    fn a_failed_connection_over_a_healthy_home_line_is_no_episode() {
        let t = mode("backup");
        let (home, phone) = home_and_phone(&t);
        // One destination failed over home, so the dial tries the next link: the phone. Home
        // itself is fine.
        assert_eq!(t.pick(true, false, &[home.id]).map(|l| l.id), Some(phone.id));
        assert!(t.take_backup_events().is_empty());
        assert!(t.backup_episode().is_none());
    }

    fn ids(l: Option<Arc<Link>>) -> Option<usize> {
        l.map(|l| l.id)
    }

    #[test]
    fn tunnel_stays_on_the_current_healthy_link() {
        let t = mode("backup");
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let wifi = t.add_static("wifi", LinkKind::Wifi, v4, 1);
        let eth = t.add_static("eth", LinkKind::Ethernet, v4, 10);
        // Ethernet is better, but the tunnel is on Wi-Fi and Wi-Fi is fine: no switch.
        assert_eq!(ids(t.tunnel_path(Some(wifi.id))), Some(wifi.id));
        // Wi-Fi turns unreliable: move to the best healthy link.
        degrade(&wifi);
        assert_eq!(ids(t.tunnel_path(Some(wifi.id))), Some(eth.id));
        // Ethernet goes down: back to Wi-Fi, even degraded, rather than nothing.
        eth.record_probe(None, 1);
        assert_eq!(ids(t.tunnel_path(Some(eth.id))), Some(wifi.id));
        // An unknown current id is ignored.
        assert_eq!(ids(t.tunnel_path(Some(99))), Some(wifi.id));
    }

    #[test]
    fn tunnel_picks_best_uncapped_link() {
        let t = mode("backup");
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let phone = t.add_static("phone", LinkKind::Usb, v4, 100);
        phone.set_data_cap(Some(1 << 30));
        let slow = t.add_static("slow", LinkKind::Ethernet, v4, 1);
        let unknown = t.add_static("unknown", LinkKind::Ethernet, v4, 5);
        let far = t.add_static("far", LinkKind::Ethernet, v4, 5);
        let near = t.add_static("near", LinkKind::Wifi, v4, 5);
        let pending = t.add_static("pending", LinkKind::Ethernet, v4, 50);
        pending.mark_pending();
        let down = t.add_static("down", LinkKind::Ethernet, v4, 50);
        down.record_probe(None, 1);
        far.record_probe(Some(Duration::from_millis(80)), 2);
        near.record_probe(Some(Duration::from_millis(20)), 2);
        slow.record_probe(Some(Duration::from_millis(5)), 2);
        // Highest weight wins; among equal weights the lower latency; unknown latency last.
        assert_eq!(ids(t.tunnel_path(None)), Some(near.id));
        near.record_probe(None, 1);
        assert_eq!(ids(t.tunnel_path(None)), Some(far.id));
        far.record_probe(None, 1);
        assert_eq!(ids(t.tunnel_path(None)), Some(unknown.id));
        unknown.record_probe(None, 1);
        assert_eq!(ids(t.tunnel_path(None)), Some(slow.id));
        assert_eq!(ids(t.tunnel_path(Some(down.id))), Some(slow.id), "a down current link is left");
        assert_eq!(ids(t.tunnel_path(Some(pending.id))), Some(slow.id), "a pending current link is left");
    }

    #[test]
    fn tunnel_uses_phone_only_when_no_uncapped_link_is_healthy() {
        for m in ["backup", "when_full", "off"] {
            let t = mode(m);
            let (home, phone) = home_and_phone(&t);
            // Home busy: direct traffic may spill onto the phone in some modes, the tunnel never.
            for _ in 0..3 {
                home.note_rate_sample(1_000_000.0, 1.0);
            }
            assert_eq!(ids(t.tunnel_path(None)), Some(home.id), "mode {m}");
            assert_eq!(ids(t.tunnel_path(Some(phone.id))), Some(home.id), "mode {m}: back to home");
            degrade(&home);
            assert_eq!(ids(t.tunnel_path(Some(home.id))), Some(phone.id), "mode {m}: home degraded");
            home.record_probe(None, 1);
            assert_eq!(ids(t.tunnel_path(Some(phone.id))), Some(phone.id), "mode {m}: home down");
            phone.record_probe(None, 1);
            assert!(t.tunnel_path(Some(phone.id)).is_none(), "mode {m}: nothing up");
            phone.mark_pending();
            assert!(t.tunnel_path(None).is_none(), "mode {m}: pending is never used");
        }
    }

    #[test]
    fn tunnel_never_picks_a_link_without_ipv4() {
        let t = mode("backup");
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let v6 = LinkAddrs { v4: None, v6: Some(Ipv6Addr::LOCALHOST) };
        let six = t.add_static("six", LinkKind::Ethernet, v6, 100);
        let phone6 = t.add_static("phone6", LinkKind::Usb, v6, 100);
        phone6.set_data_cap(Some(1 << 30));
        let home = t.add_static("home", LinkKind::Ethernet, v4, 1);
        let phone = t.add_static("phone", LinkKind::Usb, v4, 1);
        phone.set_data_cap(Some(1 << 30));
        // Healthy, no cap: the IPv6-only link has the higher weight but is skipped.
        assert_eq!(ids(t.tunnel_path(None)), Some(home.id));
        assert_eq!(ids(t.tunnel_path(Some(six.id))), Some(home.id), "an IPv6-only current link is left");
        // With a cap: the same.
        home.record_probe(None, 1);
        assert_eq!(ids(t.tunnel_path(None)), Some(phone.id));
        assert_eq!(ids(t.tunnel_path(Some(phone6.id))), Some(phone.id));
        // Only unreliable links: still IPv4 only.
        degrade(&phone);
        degrade(&six);
        assert_eq!(ids(t.tunnel_path(None)), Some(phone.id));
        // Only IPv6 left: nothing.
        phone.record_probe(None, 1);
        assert!(t.tunnel_path(None).is_none());
    }

    #[test]
    fn tunnel_fallback_starts_a_backup_episode() {
        use crate::backup::{BackupEvent, BackupReason};
        let t = mode("backup");
        let (home, phone) = home_and_phone(&t);
        assert_eq!(ids(t.tunnel_path(None)), Some(home.id));
        assert!(t.take_backup_events().is_empty(), "home in use: no episode");

        home.record_probe(None, 1);
        for _ in 0..3 {
            assert_eq!(ids(t.tunnel_path(Some(home.id))), Some(phone.id));
        }
        let ev = t.take_backup_events();
        assert!(
            matches!(ev.as_slice(), [BackupEvent::Started(e)] if e.reason == BackupReason::Down && e.home == "home" && e.backup == "phone"),
            "{ev:?}"
        );

        home.record_probe(Some(Duration::from_millis(10)), 1);
        assert_eq!(ids(t.tunnel_path(Some(phone.id))), Some(home.id));
        t.tick_backup(Instant::now() + Duration::from_secs(11));
        assert!(matches!(t.take_backup_events().as_slice(), [BackupEvent::Ended { .. }]));
    }

    #[test]
    fn tunnel_with_only_capped_links_takes_the_best_and_stays() {
        let t = mode("backup");
        let v4 = LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None };
        let a = t.add_static("phone-a", LinkKind::Usb, v4, 10);
        a.set_data_cap(Some(1 << 30));
        let b = t.add_static("phone-b", LinkKind::Usb, v4, 1);
        b.set_data_cap(Some(1 << 30));
        // The better (higher weight) capped link wins.
        assert_eq!(ids(t.tunnel_path(None)), Some(a.id));
        // A healthy capped current link is kept: no flapping between two capped links.
        assert_eq!(ids(t.tunnel_path(Some(b.id))), Some(b.id));
        assert_eq!(ids(t.tunnel_path(Some(a.id))), Some(a.id));
        // Current goes down: the other one.
        a.record_probe(None, 1);
        assert_eq!(ids(t.tunnel_path(Some(a.id))), Some(b.id));
        // Two capped links and no uncapped one: nothing to fall back from, so no episode.
        assert!(t.take_backup_events().is_empty());
        assert!(t.backup_episode().is_none());
    }

    #[test]
    fn tunnel_degraded_last_resort_prefers_uncapped_but_healthy_phone_beats_it() {
        let t = mode("backup");
        let (home, phone) = home_and_phone(&t);
        degrade(&home);
        // A healthy phone beats a degraded home line.
        assert_eq!(ids(t.tunnel_path(None)), Some(phone.id));
        // Both degraded: the uncapped one is the last resort, even with a lower weight.
        degrade(&phone);
        assert_eq!(ids(t.tunnel_path(None)), Some(home.id));
        assert_eq!(ids(t.tunnel_path(Some(phone.id))), Some(home.id));
        // Home goes down: the degraded phone is the only link left, so it is used and kept.
        home.record_probe(None, 1);
        assert_eq!(ids(t.tunnel_path(Some(phone.id))), Some(phone.id), "only the degraded phone is left");
    }

    #[test]
    fn tunnel_starts_no_episode_outside_backup_mode_and_starts_one_only_once() {
        for m in ["when_full", "off"] {
            let t = mode(m);
            let (home, phone) = home_and_phone(&t);
            home.record_probe(None, 1);
            assert_eq!(ids(t.tunnel_path(Some(home.id))), Some(phone.id), "mode {m}");
            assert!(t.take_backup_events().is_empty(), "mode {m}");
            assert!(t.backup_episode().is_none(), "mode {m}");
        }
        let t = mode("backup");
        let (home, phone) = home_and_phone(&t);
        home.record_probe(None, 1);
        for _ in 0..5 {
            assert_eq!(ids(t.tunnel_path(Some(phone.id))), Some(phone.id));
        }
        assert_eq!(t.take_backup_events().len(), 1, "repeated calls start one episode");
        assert!(t.backup_episode().is_some());
    }

    #[test]
    fn a_flapping_line_comes_back_degraded() {
        let l = Link::new(0, "home".into(), LinkKind::Ethernet, LinkAddrs { v4: Some("10.0.0.2".parse().expect("ip")), v6: None }, None);
        let ok = Some(Duration::from_millis(10));
        // Down and up twice within a few seconds.
        for rtt in [ok, None, None, ok, None, None, ok] {
            l.record_probe(rtt, 2);
        }
        assert!(l.is_up(), "it answers again");
        assert!(l.is_degraded(), "but it isn't trusted until it has been clean for a while");
    }
}
