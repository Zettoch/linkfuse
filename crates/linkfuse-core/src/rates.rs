//! Automatic link weights from measured throughput.
//!
//! Passive: no speed tests and no extra data use. Every second the throughput of each link is
//! sampled; each link keeps a *decaying peak* (half-life 5 min) of what it has actually
//! delivered, and a decaying *volume* of how much it has carried. Weights are proportional to
//! the peaks: the fastest link gets [`MAX_AUTO_WEIGHT`], slower ones proportionally less, never
//! below 1. Until some link has carried at least 1 Mbit/s, all links stay at weight 1.
//!
//! **An untried link is not a slow link.** A low peak only means "slow" if the link actually
//! carried real traffic ([`MEASURE_BYTES`]); otherwise it may simply never have been given any
//! (e.g. it only carried DNS). Such links get the full weight so they get a fair chance to show
//! their speed. Without this, whichever link happened to get the first download would look
//! fastest and keep all traffic, even if it is the slower one.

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
/// Seconds of "sending, receiving nothing" (with flows open) before a link is checked early.
pub const STALL_SAMPLES: u32 = 2;
/// A link must have carried this much (decaying volume) before a low peak is taken to mean the
/// link is slow rather than just unused.
pub const MEASURE_BYTES: f64 = 4.0 * 1024.0 * 1024.0;

fn decay(v: f64, dt_secs: f64) -> f64 {
    v * 0.5f64.powf(dt_secs / PEAK_HALF_LIFE_SECS)
}

/// New decaying peak after `dt_secs` with a fresh sample `current` (bytes/s).
pub fn decay_peak(peak: f64, current: f64, dt_secs: f64) -> f64 {
    decay(peak, dt_secs).max(current)
}

/// What the weighting knows about one link.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkLoad {
    /// Decaying peak throughput, bytes/s.
    pub peak_bps: f64,
    /// Decaying amount of data carried, bytes.
    pub volume_bytes: f64,
}

/// Weights proportional to peaks, scaled so the fastest is `MAX_AUTO_WEIGHT`, each at least 1.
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
            ((l.peak_bps / max) * f64::from(MAX_AUTO_WEIGHT)).round().clamp(1.0, f64::from(MAX_AUTO_WEIGHT)) as u32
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
        l.set_rates(current as u64, peak as u64);
        l.set_volume(volume as u64);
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
        }
        let mut last = Instant::now();
        loop {
            tick.tick().await;
            let now = Instant::now();
            sample(&table, now.duration_since(last).as_secs_f64());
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
        // 30 Mbit/s vs 3 Mbit/s (in bytes/s) -> 10 vs 1
        assert_eq!(auto_weights(&[busy(3_750_000.0), busy(375_000.0)]), vec![10, 1]);
        assert_eq!(auto_weights(&[busy(2_000_000.0), busy(1_000_000.0)]), vec![10, 5]);
        assert_eq!(auto_weights(&[busy(2_000_000.0), busy(0.0)]), vec![10, 1], "measured, really idle-slow");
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
        assert_eq!(auto_weights(&[busy(3_900_000.0), wifi]), vec![10, 1]);
        // A genuinely slow link that *was* tried keeps a low weight.
        assert_eq!(auto_weights(&[busy(3_900_000.0), busy(200_000.0)]), vec![10, 1]);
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
            index: 0,
            name: name.into(),
            description: String::new(),
            kind: LinkKind::Ethernet,
            up: true,
            addrs: vec![ip.parse().expect("ip")],
            gateways: vec!["10.0.0.1".parse().expect("ip")],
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
        assert_eq!(links[1].weight(), 2);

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
}
