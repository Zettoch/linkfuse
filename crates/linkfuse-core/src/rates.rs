//! Automatic link weights from measured throughput.
//!
//! Passive: no speed tests and no extra data use. Every second the throughput of each link is
//! sampled; each link keeps a *decaying peak* (half-life 5 min) of what it has actually
//! delivered. Weights are proportional to those peaks: the fastest link gets
//! [`MAX_AUTO_WEIGHT`], slower ones proportionally less, never below 1, so every link keeps
//! receiving some connections and can show what it can do. Until some link has carried at
//! least 1 Mbit/s, all links stay at weight 1.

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

/// New decaying peak after `dt_secs` with a fresh sample `current` (bytes/s).
pub fn decay_peak(peak: f64, current: f64, dt_secs: f64) -> f64 {
    let decayed = peak * 0.5f64.powf(dt_secs / PEAK_HALF_LIFE_SECS);
    decayed.max(current)
}

/// Weights proportional to peaks, scaled so the fastest is `MAX_AUTO_WEIGHT`, each at least 1.
pub fn auto_weights(peaks: &[f64]) -> Vec<u32> {
    let max = peaks.iter().copied().fold(0.0, f64::max);
    if max < MIN_SIGNAL_BPS {
        return vec![1; peaks.len()];
    }
    peaks
        .iter()
        .map(|p| ((p / max) * f64::from(MAX_AUTO_WEIGHT)).round().clamp(1.0, f64::from(MAX_AUTO_WEIGHT)) as u32)
        .collect()
}

/// Take one sample for every link and update automatic weights.
pub fn sample(table: &LinkTable, dt_secs: f64) {
    let links = table.links();
    let mut peaks = Vec::with_capacity(links.len());
    for l in &links {
        let total = l.total_bytes();
        let prev = l.swap_last_bytes(total);
        let current = total.saturating_sub(prev) as f64 / dt_secs.max(0.001);
        let peak = decay_peak(l.peak_bps() as f64, current, dt_secs);
        l.set_rates(current as u64, peak as u64);
        peaks.push(if l.is_up() { peak } else { 0.0 });
    }
    if !table.config().links.auto_weights {
        return;
    }
    // Only links that are up compete; weights of down links don't matter (they're skipped).
    let up: Vec<usize> = (0..links.len()).filter(|&i| links[i].is_up()).collect();
    let up_peaks: Vec<f64> = up.iter().map(|&i| peaks[i]).collect();
    for (&i, w) in up.iter().zip(auto_weights(&up_peaks)) {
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

    #[test]
    fn weights_are_proportional_with_floor() {
        // 30 Mbit/s vs 3 Mbit/s (in bytes/s) -> 10 vs 1
        assert_eq!(auto_weights(&[3_750_000.0, 375_000.0]), vec![10, 1]);
        assert_eq!(auto_weights(&[2_000_000.0, 1_000_000.0]), vec![10, 5]);
        assert_eq!(auto_weights(&[2_000_000.0, 0.0]), vec![10, 1], "idle link keeps weight 1");
        assert_eq!(auto_weights(&[50_000.0, 10_000.0]), vec![1, 1], "not enough signal yet");
        assert_eq!(auto_weights(&[]), Vec::<u32>::new());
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
        let links = t.links();
        links[0].add_down(3_000_000); // 3 MB in 1 s on A
        links[1].add_down(300_000); // 0.3 MB on B
        sample(&t, 1.0);
        assert_eq!(links[0].weight(), 10);
        assert_eq!(links[1].weight(), 1);

        // A manual weight in the config wins over auto.
        let cfg = Config::from_toml("[links.weights]\n\"B\" = 7").expect("valid");
        let t = LinkTable::new(cfg);
        t.apply(vec![iface("A", "10.0.0.2"), iface("B", "10.0.1.2")]);
        let links = t.links();
        links[0].add_down(3_000_000);
        sample(&t, 1.0);
        assert_eq!(links[1].weight(), 7);
        assert!(links[1].is_weight_manual());

        // auto_weights = false leaves everything at 1.
        let cfg = Config::from_toml("[links]\nauto_weights = false").expect("valid");
        let t = LinkTable::new(cfg);
        t.apply(vec![iface("A", "10.0.0.2"), iface("B", "10.0.1.2")]);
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
