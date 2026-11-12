//! Whether a link that is up is still unreliable ("degraded").
//!
//! A link is degraded when, within the last 30 s, any of these holds:
//! - at least 3 of its last 6 health probes failed;
//! - 3 probes in a row took more than both 4 times its normal latency and 400 ms. "Normal" is
//!   the median of its probe times over the last 10 minutes while it wasn't degraded; this rule
//!   waits until there are 5 of them.
//!
//! Failed connections don't count on their own: a destination can fail over one link and seem to
//! connect over another (a mobile operator's proxy accepts any port), so they only make the next
//! probes come sooner (see `wants_fast_probe`), and the probes decide.
//!
//! It stops being degraded after 20 s with none of these. Nothing here reads the clock: every
//! call gets the time, so the rules can be tested exactly.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// How far back failures count.
pub const WINDOW: Duration = Duration::from_secs(30);
/// Clean time needed to stop being degraded.
pub const CLEAR_AFTER: Duration = Duration::from_secs(20);
/// How far back probe times count toward the link's normal latency.
pub const BASELINE_SPAN: Duration = Duration::from_secs(10 * 60);
/// Probe times needed before the latency rule applies.
pub const MIN_BASELINE: usize = 5;
/// A probe is slow above this many times the normal latency…
pub const SLOW_FACTOR: u32 = 4;
/// …and above this.
pub const SLOW_FLOOR: Duration = Duration::from_millis(400);
/// Slow probes in a row that make a link degraded.
pub const SLOW_IN_A_ROW: u32 = 3;
/// How many recent probes the failure rule looks at…
pub const PROBES_LOOKED_AT: usize = 6;
/// …and how many of them must have failed.
pub const PROBE_FAILS: usize = 3;
/// Good probes in a row after which probing goes back to its normal pace.
pub const FAST_PROBE_GOOD: u32 = 3;
/// Most baseline samples kept (a probe every second for 10 minutes would be 600).
const MAX_BASELINE: usize = 200;

/// Which rule made a link degraded (for the log).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DegradedRule {
    ProbeFailures,
    Latency,
}

/// The degraded state of one link. See the module comment for the rules.
#[derive(Debug, Default)]
pub struct Degraded {
    /// Recent probes: when, and whether they succeeded.
    probes: VecDeque<(Instant, bool)>,
    /// Probe times while not degraded (and not slow), for the normal latency.
    baseline: VecDeque<(Instant, Duration)>,
    slow_in_a_row: u32,
    /// Good probes in a row since the last bad one; `None` while probing at the normal pace.
    good_in_a_row: Option<u32>,
    last_bad: Option<Instant>,
    degraded: Option<DegradedRule>,
}

impl Degraded {
    /// A health probe finished (`None` = failed). `busy`: the link is carrying traffic near its
    /// best speed, so a slow answer may just be queued behind it: then a slow probe is neither
    /// held against the link nor taken as its normal latency. Returns `Some(true)` if this made
    /// the link degraded.
    pub fn probe(&mut self, now: Instant, rtt: Option<Duration>, busy: bool) -> Option<bool> {
        self.prune(now);
        let slow = rtt.is_some_and(|d| self.is_slow(d));
        if busy && slow {
            self.probes.push_back((now, true));
            if self.probes.len() > PROBES_LOOKED_AT {
                self.probes.pop_front();
            }
            self.slow_in_a_row = 0;
            return None;
        }
        let good = rtt.is_some() && !slow;
        if let (Some(d), false, false) = (rtt, slow, self.degraded.is_some()) {
            self.baseline.push_back((now, d));
            if self.baseline.len() > MAX_BASELINE {
                self.baseline.pop_front();
            }
        }
        self.slow_in_a_row = if slow { self.slow_in_a_row + 1 } else { 0 };
        self.probes.push_back((now, rtt.is_some()));
        if self.probes.len() > PROBES_LOOKED_AT {
            self.probes.pop_front();
        }
        if good {
            self.good_in_a_row = self.good_in_a_row.map(|n| n + 1).filter(|&n| n < FAST_PROBE_GOOD);
        } else {
            self.good_in_a_row = Some(0);
            self.last_bad = Some(now);
        }
        self.evaluate()
    }

    /// A new connection over the link finished. A failure (pass only failures that point at the
    /// link) makes the next probes come sooner; it never makes the link degraded by itself.
    pub fn connect(&mut self, now: Instant, ok: bool) -> Option<bool> {
        self.prune(now);
        if !ok {
            self.good_in_a_row = Some(0);
        }
        None
    }

    /// Time passed: returns `Some(false)` when the link has been clean for 20 s and stops being
    /// degraded.
    pub fn tick(&mut self, now: Instant) -> Option<bool> {
        self.prune(now);
        let clean = self.last_bad.is_none_or(|t| now.saturating_duration_since(t) >= CLEAR_AFTER);
        if self.degraded.is_some() && clean {
            // Start counting afresh, so failures from the bad spell can't bring it straight back.
            self.degraded = None;
            self.probes.clear();
            self.slow_in_a_row = 0;
            return Some(false);
        }
        None
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded.is_some()
    }

    pub fn reason(&self) -> Option<DegradedRule> {
        self.degraded
    }

    /// Whether the next probe should come soon (1 s): after a failed or slow probe, until
    /// [`FAST_PROBE_GOOD`] good ones in a row.
    pub fn wants_fast_probe(&self) -> bool {
        self.good_in_a_row.is_some()
    }

    /// Forget everything (the link went down, or is on a different network now).
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    fn is_slow(&self, rtt: Duration) -> bool {
        if self.baseline.len() < MIN_BASELINE {
            return false;
        }
        let mut times: Vec<Duration> = self.baseline.iter().map(|(_, d)| *d).collect();
        times.sort_unstable();
        let normal = times[times.len() / 2];
        rtt > (normal * SLOW_FACTOR).max(SLOW_FLOOR)
    }

    fn prune(&mut self, now: Instant) {
        let old = |t: &Instant, span: Duration| now.saturating_duration_since(*t) > span;
        while self.probes.front().is_some_and(|(t, _)| old(t, WINDOW)) {
            self.probes.pop_front();
        }
        while self.baseline.front().is_some_and(|(t, _)| old(t, BASELINE_SPAN)) {
            self.baseline.pop_front();
        }
    }

    fn evaluate(&mut self) -> Option<bool> {
        if self.degraded.is_some() {
            return None;
        }
        let failed_probes = self.probes.iter().filter(|(_, ok)| !ok).count();
        let rule = if failed_probes >= PROBE_FAILS {
            Some(DegradedRule::ProbeFailures)
        } else if self.slow_in_a_row >= SLOW_IN_A_ROW {
            Some(DegradedRule::Latency)
        } else {
            None
        };
        self.degraded = rule;
        rule.map(|_| true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }
    fn ms(n: u64) -> Option<Duration> {
        Some(Duration::from_millis(n))
    }
    /// Probes at 1 s intervals starting at `start`; returns the time after the last one.
    fn probes(d: &mut Degraded, start: Instant, rtts: &[Option<Duration>]) -> Instant {
        let mut t = start;
        for r in rtts {
            d.probe(t, *r, false);
            t += s(1);
        }
        t
    }

    #[test]
    fn three_failed_probes_of_six_make_it_degraded() {
        let mut d = Degraded::default();
        probes(&mut d, Instant::now(), &[ms(20), None, ms(20), None, ms(20), None]);
        assert!(d.is_degraded());
        assert_eq!(d.reason(), Some(DegradedRule::ProbeFailures));
    }

    #[test]
    fn failures_older_than_the_window_dont_count() {
        let mut d = Degraded::default();
        let t0 = Instant::now();
        d.probe(t0, None, false);
        d.probe(t0 + s(1), None, false);
        d.probe(t0 + s(40), None, false);
        assert!(!d.is_degraded());
    }

    #[test]
    fn failed_connections_only_ask_for_closer_checks() {
        // A destination may fail over one link and "connect" over another (a mobile operator's
        // proxy accepts any port), so failed connections never decide on their own: they make the
        // health checks come sooner, and the checks decide.
        let mut d = Degraded::default();
        let t0 = Instant::now();
        for i in 0..6 {
            d.connect(t0 + s(i), false);
        }
        assert!(!d.is_degraded());
        assert!(d.wants_fast_probe());
    }

    #[test]
    fn latency_rule_waits_for_a_baseline() {
        let mut d = Degraded::default();
        probes(&mut d, Instant::now(), &[ms(20), ms(20), ms(20), ms(20), ms(900), ms(900), ms(900)]);
        assert!(!d.is_degraded());
    }

    #[test]
    fn three_slow_probes_in_a_row_make_it_degraded() {
        let mut d = Degraded::default();
        probes(&mut d, Instant::now(), &[ms(20), ms(20), ms(20), ms(20), ms(20), ms(500), ms(500), ms(500)]);
        assert!(d.is_degraded());
        assert_eq!(d.reason(), Some(DegradedRule::Latency));

        let mut d = Degraded::default();
        probes(&mut d, Instant::now(), &[ms(200), ms(200), ms(200), ms(200), ms(200), ms(500), ms(500), ms(500)]);
        assert!(!d.is_degraded(), "500 ms is under 4 x 200 ms");
    }

    #[test]
    fn slow_probes_need_to_be_over_400_ms() {
        let mut d = Degraded::default();
        probes(&mut d, Instant::now(), &[ms(20), ms(20), ms(20), ms(20), ms(20), ms(300), ms(300), ms(300)]);
        assert!(!d.is_degraded());
    }

    #[test]
    fn twenty_clean_seconds_clear_it() {
        let mut d = Degraded::default();
        let t0 = Instant::now();
        let last_bad = probes(&mut d, t0, &[ms(20), None, ms(20), None, ms(20), None]) - s(1);
        assert!(d.is_degraded());
        probes(&mut d, last_bad + s(1), &[ms(20); 10]);
        assert_eq!(d.tick(last_bad + s(19)), None);
        assert!(d.is_degraded());
        assert_eq!(d.tick(last_bad + s(20)), Some(false));
        assert!(!d.is_degraded());
    }

    #[test]
    fn degraded_probes_dont_move_the_baseline() {
        let mut d = Degraded::default();
        let t0 = Instant::now();
        let t = probes(&mut d, t0, &[ms(20), ms(20), ms(20), ms(20), ms(20), ms(900), ms(900), ms(900)]);
        assert!(d.is_degraded());
        let t = probes(&mut d, t, &[ms(900); 5]);
        let last_bad = t - s(1);
        // Clean for 20 s at 20 ms.
        let mut t = last_bad + s(1);
        while t <= last_bad + s(20) {
            d.probe(t, ms(20), false);
            t += s(1);
        }
        d.tick(t);
        assert!(!d.is_degraded());
        // 500 ms is still slow against the 20 ms baseline (the 900 ms probes were not added).
        probes(&mut d, t, &[ms(500), ms(500), ms(500)]);
        assert!(d.is_degraded());
    }

    #[test]
    fn fast_probe_until_three_good() {
        let mut d = Degraded::default();
        let t0 = Instant::now();
        d.probe(t0, None, false);
        assert!(d.wants_fast_probe());
        d.probe(t0 + s(1), ms(20), false);
        d.probe(t0 + s(2), ms(20), false);
        assert!(d.wants_fast_probe());
        d.probe(t0 + s(3), ms(20), false);
        assert!(!d.wants_fast_probe());
    }

    #[test]
    fn reset_forgets_everything() {
        let mut d = Degraded::default();
        probes(&mut d, Instant::now(), &[ms(20), None, ms(20), None, ms(20), None]);
        d.reset();
        assert!(!d.is_degraded() && !d.wants_fast_probe());
    }

    #[test]
    fn slow_probes_on_a_busy_link_are_not_held_against_it() {
        // A big download queues the probe's handshake behind it (bufferbloat): that's a full
        // line, not a broken one.
        let mut d = Degraded::default();
        let t = probes(&mut d, Instant::now(), &[ms(20); 5]);
        for i in 0..5 {
            d.probe(t + s(i), ms(900), true);
        }
        assert!(!d.is_degraded());
        assert!(!d.wants_fast_probe());
        // Failed probes still count while busy.
        let mut d = Degraded::default();
        let t = Instant::now();
        for i in 0..3 {
            d.probe(t + s(i), None, true);
        }
        assert!(d.is_degraded());
    }
}
