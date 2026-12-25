//! Automatic link weights from measured throughput.
//!
//! Passive: no speed tests and no extra data use. Every second the throughput of each link is
//! sampled; each link keeps a *decaying peak* (half-life 5 min) of what it has actually
//! delivered, and a decaying *volume* of how much it has carried. Weights are proportional to
//! the peaks: the fastest link gets [`MAX_AUTO_WEIGHT`], slower ones proportionally less, never
//! below [`MIN_AUTO_WEIGHT`]. Until some link has carried at least 1 Mbit/s, all links stay at
//! weight 1.
//!
//! **An untried link is not a slow link.** A low peak only means "slow" if the link actually
//! carried real traffic ([`MEASURE_BYTES`]); otherwise it may simply never have been given any
//! (e.g. it only carried DNS). Such links get the full weight so they get a fair chance to show
//! their speed. Without this, whichever link happened to get the first download would look
//! fastest and keep all traffic, even if it is the slower one.
//!
//! **A slower link keeps a fair share.** A link's peak is only what it delivered with the
//! connections it was given, and some lines are slow per connection but fast in total (live
//! test: 6 Mbit/s on one connection, 24 Mbit/s on four). Proportional weights alone gave such a
//! link 1 against 10, so it got no new connections and was never measured again. The floor of
//! [`MIN_AUTO_WEIGHT`] keeps about a quarter of new connections on it, enough to show its speed.
//!
//! The same samples tell whether a link is **busy** (running near its best speed), which data
//! saver uses: see [`Saturation`].

use crate::link::LinkTable;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
/// Peaks halve after this long without new traffic, so weights adapt when conditions change.
pub const PEAK_HALF_LIFE_SECS: f64 = 300.0;
/// Below this observed peak (bytes/s, = 1 Mbit/s) there isn't enough evidence to weight links.
pub const MIN_SIGNAL_BPS: f64 = 125_000.0;
pub const MAX_AUTO_WEIGHT: u32 = 10;
/// The lowest automatic weight once links are weighted: about a quarter of new connections when
/// the other link is at [`MAX_AUTO_WEIGHT`].
pub const MIN_AUTO_WEIGHT: u32 = 3;
/// Seconds of "sending, receiving nothing" (with flows open) before a link is checked early.
pub const STALL_SAMPLES: u32 = 2;
/// A link must have carried this much (decaying volume) before a low peak is taken to mean the
/// link is slow rather than just unused.
pub const MEASURE_BYTES: f64 = 4.0 * 1024.0 * 1024.0;
/// A link's capacity estimate halves after this long without being reached again, so it follows
/// a line that has become slower.
pub const CAPACITY_HALF_LIFE_SECS: f64 = 3600.0;
/// A link is busy while each of its last three samples is at least this share of its capacity
/// estimate.
pub const BUSY_SHARE: f64 = 0.7;

fn decay(v: f64, dt_secs: f64) -> f64 {
    v * 0.5f64.powf(dt_secs / PEAK_HALF_LIFE_SECS)
}

/// New decaying peak after `dt_secs` with a fresh sample `current` (bytes/s).
pub fn decay_peak(peak: f64, current: f64, dt_secs: f64) -> f64 {
    decay(peak, dt_secs).max(current)
}

/// Whether a link is busy: running near its best speed, with little room left. With data
/// saver on, links that have a daily cap get new connections only while the others are busy.
///
/// - The **capacity estimate** is the most the link has delivered lately: the highest median
///   of three samples in a row, halving every hour it isn't reached again. The median ignores
///   one odd sample (a burst released from a buffer), and two seconds of real traffic are
///   enough to teach it.
/// - The link is **busy** while each of its last three samples is at least [`BUSY_SHARE`] of
///   that estimate. A page loading (a second or two of traffic) doesn't make a link busy; a
///   download does, from its third second.
///
/// The estimate only knows what it has seen. Until a link has shown its speed once, steady
/// traffic at a lower rate looks like a busy link, so capped links may be used a little earlier
/// than needed; the first burst of traffic corrects it.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Saturation {
    /// The two samples before the latest (bytes/s), older first.
    earlier: [f64; 2],
    /// Capacity estimate (bytes/s).
    capacity: f64,
}

impl Saturation {
    /// Fold in one throughput sample (bytes/s), taken `dt_secs` after the one before. Returns
    /// whether the link is busy now.
    pub fn sample(&mut self, current: f64, dt_secs: f64) -> bool {
        let [a, b] = self.earlier;
        self.earlier = [b, current];
        let faded = self.capacity * 0.5f64.powf(dt_secs / CAPACITY_HALF_LIFE_SECS);
        self.capacity = faded.max(median(a, b, current));
        let floor = BUSY_SHARE * self.capacity;
        self.capacity >= MIN_SIGNAL_BPS && a >= floor && b >= floor && current >= floor
    }
}

/// The middle one of three values.
fn median(a: f64, b: f64, c: f64) -> f64 {
    a.max(b).min(a.min(b).max(c))
}

/// What the weighting knows about one link.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkLoad {
    /// Decaying peak throughput, bytes/s.
    pub peak_bps: f64,
    /// Decaying amount of data carried, bytes.
    pub volume_bytes: f64,
}

/// Weights proportional to peaks, scaled so the fastest is `MAX_AUTO_WEIGHT`, each at least
/// `MIN_AUTO_WEIGHT`.
/// Links that haven't carried [`MEASURE_BYTES`] yet and aren't the fastest get the full weight
/// (unknown, so give them a fair chance).
pub fn auto_weights(links: &[LinkLoad]) -> Vec<u32> {
    let max = links.iter().map(|l| l.peak_bps).fold(0.0, f64::max);
    if max < MIN_SIGNAL_BPS {
        return vec![1; links.len()];
    }
    links
        .iter()
        .map(|l| {
            if l.peak_bps < max && l.volume_bytes < MEASURE_BYTES {
                return MAX_AUTO_WEIGHT;
            }
            ((l.peak_bps / max) * f64::from(MAX_AUTO_WEIGHT)).round().clamp(f64::from(MIN_AUTO_WEIGHT), f64::from(MAX_AUTO_WEIGHT))
                as u32
        })
        .collect()
}

/// Take one sample for every link and update automatic weights.
pub fn sample(table: &LinkTable, dt_secs: f64) {
    let links = table.links();
    let mut loads = Vec::with_capacity(links.len());
    for l in &links {
        let total = l.total_bytes();
        let prev = l.swap_last_bytes(total);
        let delta = total.saturating_sub(prev) as f64;
        let current = delta / dt_secs.max(0.001);
        let peak = decay_peak(l.peak_bps() as f64, current, dt_secs);
        let volume = decay(l.volume_bytes() as f64, dt_secs) + delta;
        l.set_peak_bps(peak as u64);
        l.set_volume(volume as u64);
        l.note_rate_sample(current, dt_secs);
        l.note_down_rate(l.take_received() as f64 / dt_secs.max(0.001));
        loads.push(LinkLoad { peak_bps: peak, volume_bytes: volume });
        // Sending but hearing nothing back for a couple of seconds: have it checked now.
        if l.is_up() && l.note_traffic_sample(STALL_SAMPLES) {
            tracing::info!(link = %l.name, "traffic sent but nothing received for 2 s; checking the link");
            table.report_problem(l);
        }
    }
    if !table.config().links.auto_weights {
        return;
    }
    // Only links that are up compete; weights of down links don't matter (they're skipped).
    let up: Vec<usize> = (0..links.len()).filter(|&i| links[i].is_up()).collect();
    let up_loads: Vec<LinkLoad> = up.iter().map(|&i| loads[i]).collect();
    for (&i, w) in up.iter().zip(auto_weights(&up_loads)) {
        links[i].set_auto_weight(w);
    }
}

/// Spawn the sampler. It runs until the handle is aborted or the runtime shuts down.
pub fn spawn(table: Arc<LinkTable>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SAMPLE_INTERVAL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tick.tick().await;
        // Start counting from now, so traffic before the sampler started isn't one big spike.
        for l in table.links() {
            l.swap_last_bytes(l.total_bytes());
            l.take_received();
        }
        let mut last = Instant::now();
        loop {
            tick.tick().await;
            let now = Instant::now();
            sample(&table, now.duration_since(last).as_secs_f64());
            table.tick_backup(now);
            last = now;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::iface::LinkKind;
    use crate::link::LinkAddrs;

    #[test]
    fn peak_decays_with_half_life_and_jumps_up() {
        let p = decay_peak(1000.0, 0.0, PEAK_HALF_LIFE_SECS);
        assert!((p - 500.0).abs() < 1e-6);
        assert_eq!(decay_peak(100.0, 900.0, 1.0), 900.0);
    }

    /// A link that has carried plenty of data, so its peak is trusted.
    fn busy(peak_bps: f64) -> LinkLoad {
        LinkLoad { peak_bps, volume_bytes: 100.0 * 1024.0 * 1024.0 }
    }
    /// A link that has barely been used (e.g. only DNS).
    fn untried(peak_bps: f64) -> LinkLoad {
        LinkLoad { peak_bps, volume_bytes: 2_000.0 }
    }

    #[test]
    fn weights_are_proportional_with_floor_for_measured_links() {
        // 30 Mbit/s vs 3 Mbit/s (in bytes/s) -> 10 vs 1, raised to the floor
        assert_eq!(auto_weights(&[busy(3_750_000.0), busy(375_000.0)]), vec![10, MIN_AUTO_WEIGHT]);
        assert_eq!(auto_weights(&[busy(2_000_000.0), busy(1_000_000.0)]), vec![10, 5]);
        assert_eq!(auto_weights(&[busy(2_000_000.0), busy(0.0)]), vec![10, MIN_AUTO_WEIGHT], "measured, idle now");
        assert_eq!(auto_weights(&[busy(50_000.0), busy(10_000.0)]), vec![1, 1], "not enough signal yet");
        assert_eq!(auto_weights(&[]), Vec::<u32>::new());
    }

    /// The live-test bug: the first download landed on the slower Wi-Fi, Ethernet carried only
    /// DNS, and Ethernet was then treated as slow. An untried link must get a full share.
    #[test]
    fn untried_link_is_not_treated_as_slow() {
        let wifi = busy(400_000.0); // 3.2 Mbit/s, carried a real download
        let ethernet = untried(200.0); // only a few KB of DNS
        assert_eq!(auto_weights(&[ethernet, wifi]), vec![10, 10]);
        // Once Ethernet has carried real traffic, its real speed decides.
        assert_eq!(auto_weights(&[busy(3_900_000.0), wifi]), vec![10, MIN_AUTO_WEIGHT]);
        // A genuinely slow link that *was* tried keeps the lowest weight.
        assert_eq!(auto_weights(&[busy(3_900_000.0), busy(200_000.0)]), vec![10, MIN_AUTO_WEIGHT]);
    }

    /// The live test of 2026-11-09: the home line measured 6.2 Mbit/s on one connection (it
    /// does 24 Mbit/s on four), the phone 80 Mbit/s on eight. With weight 1 against 10 the home
    /// line got none of 8 new connections, so it was never measured again.
    #[test]
    fn a_slower_link_keeps_a_fair_share() {
        let weights = auto_weights(&[busy(10_000_000.0), busy(775_000.0)]);
        assert_eq!(weights, vec![10, MIN_AUTO_WEIGHT]);
        let mut active = [0usize; 2];
        for rr in 0..8 {
            let cands: Vec<crate::scheduler::Candidate> = (0..2)
                .map(|i| crate::scheduler::Candidate { id: i, weight: weights[i], active: active[i], eligible: true })
                .collect();
            active[crate::scheduler::choose(&cands, rr).expect("a link")] += 1;
        }
        assert_eq!(active, [6, 2], "the home line now gets 2 of 8 connections");
    }

    #[test]
    fn a_link_is_busy_after_three_seconds_near_its_best_speed() {
        let mbit = 125_000.0;
        let mut s = Saturation::default();
        // A page loading: two seconds of traffic teach the capacity, but the link isn't busy.
        assert!(!s.sample(20.0 * mbit, 1.0));
        assert!(!s.sample(24.0 * mbit, 1.0));
        assert!(!s.sample(0.0, 1.0));
        // A steady video at a quarter of that: not busy.
        for _ in 0..10 {
            assert!(!s.sample(5.0 * mbit, 1.0));
        }
        // A download at full speed: busy from its third second, until it ends.
        assert!(!s.sample(22.0 * mbit, 1.0));
        assert!(!s.sample(24.0 * mbit, 1.0));
        assert!(s.sample(23.0 * mbit, 1.0));
        assert!(s.sample(21.0 * mbit, 1.0));
        assert!(!s.sample(2.0 * mbit, 1.0));
    }

    #[test]
    fn one_odd_sample_teaches_nothing_and_the_capacity_fades() {
        let mut s = Saturation::default();
        // A burst released from a buffer: one sample far above the rest.
        for bps in [3e6, 3e6, 9e6, 3e6, 3e6] {
            s.sample(bps, 1.0);
        }
        assert!(s.sample(3e6, 1.0), "busy at 3 MB/s: the 9 MB/s sample didn't raise the capacity");
        // 1.2 MB/s is well under the 3 MB/s the link has shown: not busy.
        for _ in 0..3 {
            assert!(!s.sample(1.2e6, 1.0));
        }
        // An hour without traffic halves the estimate, so the same 1.2 MB/s now counts as busy.
        for _ in 0..3600 {
            assert!(!s.sample(0.0, 1.0));
        }
        assert!(!s.sample(1.2e6, 1.0));
        assert!(!s.sample(1.2e6, 1.0));
        assert!(s.sample(1.2e6, 1.0));
        // Too little traffic to judge (under 1 Mbit/s): never busy.
        let mut quiet = Saturation::default();
        for _ in 0..5 {
            assert!(!quiet.sample(100_000.0, 1.0));
        }
        assert_eq!(median(3.0, 1.0, 2.0), 2.0);
        assert_eq!(median(5.0, 5.0, 1.0), 5.0);
    }

    #[test]
    fn volume_accumulates_and_decays() {
        let t = LinkTable::new(Config::default());
        let l = t.add_static("s", LinkKind::Wifi, LinkAddrs::default(), 1);
        l.add_down(1_000_000);
        sample(&t, 1.0);
        l.add_down(1_000_000);
        sample(&t, 1.0);
        let v = l.volume_bytes() as f64;
        assert!((1_990_000.0..=2_000_000.0).contains(&v), "about 2 MB, slightly decayed: {v}");
        sample(&t, PEAK_HALF_LIFE_SECS); // no traffic for one half-life
        let v2 = l.volume_bytes() as f64;
        assert!((v2 - v / 2.0).abs() < 2.0, "halved: {v2}");
    }

    #[test]
    fn sample_updates_auto_but_not_manual_weights() {
        // Links discovered via apply() use automatic weights unless the config fixes them.
        let t = LinkTable::new(Config::default());
        let iface = |name: &str, ip: &str| crate::iface::Interface {
            name: name.into(),
            description: String::new(),
            kind: LinkKind::Ethernet,
            up: true,
            addrs: vec![ip.parse().expect("ip")],
            gateways: vec!["10.0.0.1".parse().expect("ip")],
            adapter_id: None,
            dns: Vec::new(),
            networks: Vec::new(),
        };
        t.apply(vec![iface("A", "10.0.0.2"), iface("B", "10.0.1.2")]);
        // Discovered links start pending; a passed probe makes them eligible.
        t.links().iter().for_each(|l| { l.record_probe(Some(std::time::Duration::from_millis(5)), 2); });
        let links = t.links();
        // Both carry real traffic for 10 s: A at 3 MB/s, B at 0.5 MB/s (5 MB total, measured).
        for _ in 0..10 {
            links[0].add_down(3_000_000);
            links[1].add_down(500_000);
            sample(&t, 1.0);
        }
        assert_eq!(links[0].weight(), 10);
        assert_eq!(links[1].weight(), MIN_AUTO_WEIGHT, "2 by speed, raised to the floor");

        // A manual weight in the config wins over auto.
        let cfg = Config::from_toml("[links.weights]\n\"B\" = 7").expect("valid");
        let t = LinkTable::new(cfg);
        t.apply(vec![iface("A", "10.0.0.2"), iface("B", "10.0.1.2")]);
        // Discovered links start pending; a passed probe makes them eligible.
        t.links().iter().for_each(|l| { l.record_probe(Some(std::time::Duration::from_millis(5)), 2); });
        let links = t.links();
        links[0].add_down(3_000_000);
        sample(&t, 1.0);
        assert_eq!(links[1].weight(), 7);
        assert!(links[1].is_weight_manual());

        // auto_weights = false leaves everything at 1.
        let cfg = Config::from_toml("[links]\nauto_weights = false").expect("valid");
        let t = LinkTable::new(cfg);
        t.apply(vec![iface("A", "10.0.0.2"), iface("B", "10.0.1.2")]);
        // Discovered links start pending; a passed probe makes them eligible.
        t.links().iter().for_each(|l| { l.record_probe(Some(std::time::Duration::from_millis(5)), 2); });
        let links = t.links();
        links[0].add_down(3_000_000);
        sample(&t, 1.0);
        assert_eq!(links[0].weight(), 1);
    }

    #[test]
    fn static_links_keep_their_weight() {
        let t = LinkTable::new(Config::default());
        let s = t.add_static("s", LinkKind::Wifi, LinkAddrs::default(), 4);
        s.add_down(5_000_000);
        sample(&t, 1.0);
        assert_eq!(s.weight(), 4);
    }

    /// Only received data shows that a link works: sent bytes may still wait in Windows.
    #[test]
    fn a_download_sets_a_failed_probe_aside_and_an_upload_does_not() {
        for (down, up, stays) in [(37_500_000, 0, true), (0, 37_500_000, false)] {
            let t = LinkTable::new(crate::config::Config::default());
            let v4 = Some(std::net::Ipv4Addr::LOCALHOST);
            let l = t.add_static("x", crate::iface::LinkKind::Ethernet, crate::link::LinkAddrs { v4, v6: None }, 1);
            l.add_down(down);
            l.add_up(up);
            sample(&t, 1.0);
            l.record_probe(None, 1);
            assert_eq!(l.is_up(), stays, "down {down}, up {up}");
        }
        // The data stopped before the probe ended.
        let t = LinkTable::new(crate::config::Config::default());
        let v4 = Some(std::net::Ipv4Addr::LOCALHOST);
        let l = t.add_static("x", crate::iface::LinkKind::Ethernet, crate::link::LinkAddrs { v4, v6: None }, 1);
        l.add_down(37_500_000);
        sample(&t, 1.0);
        sample(&t, 1.0);
        l.record_probe(None, 1);
        assert!(!l.is_up());
    }
}
