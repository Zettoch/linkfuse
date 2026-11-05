//! The last two minutes of each link's download/upload speed, for the graphs.

use linkfuse_core::LinkSnapshot;
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

/// Samples kept per link: 2 minutes at one sample every 0.5 s.
pub const SAMPLES: usize = 240;

/// One speed sample, bytes per second.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Rate {
    pub down: f64,
    pub up: f64,
}

#[derive(Debug, Default)]
pub struct History {
    /// Last byte counters per link id, and when they were read.
    prev: HashMap<usize, (u64, u64)>,
    last: Option<Instant>,
    rates: HashMap<usize, VecDeque<Rate>>,
}

impl History {
    /// Add one sample from the current counters.
    pub fn push(&mut self, links: &[LinkSnapshot], now: Instant) {
        let secs = self.last.map(|t| now.saturating_duration_since(t).as_secs_f64());
        for s in links {
            let rate = match (secs, self.prev.get(&s.id)) {
                (Some(secs), Some(&(pd, pu))) if secs > 0.0 => Rate {
                    down: s.bytes_down.saturating_sub(pd) as f64 / secs,
                    up: s.bytes_up.saturating_sub(pu) as f64 / secs,
                },
                _ => Rate::default(),
            };
            let h = self.rates.entry(s.id).or_default();
            if h.len() == SAMPLES {
                h.pop_front();
            }
            h.push_back(rate);
        }
        // Forget links that are no longer listed.
        self.rates.retain(|id, _| links.iter().any(|s| s.id == *id));
        self.prev = links.iter().map(|s| (s.id, (s.bytes_down, s.bytes_up))).collect();
        self.last = Some(now);
    }

    /// Oldest first.
    pub fn rates(&self, id: usize) -> impl Iterator<Item = Rate> + '_ {
        self.rates.get(&id).into_iter().flatten().copied()
    }

    pub fn current(&self, id: usize) -> Rate {
        self.rates.get(&id).and_then(|h| h.back().copied()).unwrap_or_default()
    }

    pub fn combined(&self) -> Rate {
        self.rates.values().filter_map(|h| h.back()).fold(Rate::default(), |a, r| Rate { down: a.down + r.down, up: a.up + r.up })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::LinkKind;
    use std::time::Duration;

    fn snap(id: usize, down: u64, up: u64) -> LinkSnapshot {
        LinkSnapshot {
            id,
            name: format!("link{id}"),
            kind: LinkKind::Ethernet,
            v4: None,
            v6: None,
            weight: 1,
            weight_manual: false,
            present: true,
            up: true,
            rtt_ms: None,
            latency: None,
            active: 0,
            total: 0,
            bytes_up: up,
            bytes_down: down,
            rate_bps: 0,
            peak_bps: 0,
            public_ip: None,
            used_today: 0,
            data_cap: None,
            capped: false,
        }
    }

    #[test]
    fn rates_from_counter_deltas_and_bounded() {
        let mut h = History::default();
        let t0 = Instant::now();
        h.push(&[snap(0, 0, 0), snap(1, 0, 0)], t0);
        assert_eq!(h.current(0), Rate::default(), "first sample has nothing to compare with");
        h.push(&[snap(0, 1000, 500), snap(1, 2000, 0)], t0 + Duration::from_millis(500));
        assert_eq!(h.current(0), Rate { down: 2000.0, up: 1000.0 });
        assert_eq!(h.combined(), Rate { down: 6000.0, up: 1000.0 });
        for i in 0..1000u64 {
            h.push(&[snap(0, 1000 + i, 500)], t0 + Duration::from_millis(1000 + i * 500));
        }
        assert_eq!(h.rates(0).count(), SAMPLES);
        assert_eq!(h.rates(1).count(), 0, "a link that disappeared is forgotten");
    }

    #[test]
    fn counters_going_backwards_do_not_underflow() {
        let mut h = History::default();
        let t0 = Instant::now();
        h.push(&[snap(0, 5000, 5000)], t0);
        h.push(&[snap(0, 10, 10)], t0 + Duration::from_secs(1));
        assert_eq!(h.current(0), Rate::default());
        // Same instant twice: no division by zero.
        h.push(&[snap(0, 20, 20)], t0 + Duration::from_secs(1));
        assert_eq!(h.current(0), Rate::default());
    }
}
