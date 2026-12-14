//! A path's sending rate, estimated from the receiver's path reports.
//!
//! The scheduler paces bonded packets on a path at this rate. It starts at `START_RATE_BPS`.
//! Each report covers the time since the one before. If the path was full in that time (more
//! than 1 % of its datagrams lost, or the one-way delay rose by more than 5 ms), the rate
//! becomes 0.9 times what the receiver got. If not, and the sender kept the path busy, the
//! rate rises by 10 %. So a path that slows down is paced below its speed after one report,
//! and a path that is not full any more gets its speed back: a rate never stays down for good.
//! It never goes below `MIN_RATE_BPS`.
//!
//! `owd_rise_us` in a report is how far the one-way delay is above its lowest recent value:
//! the queue the path has built up.

use std::time::{Duration, Instant};

use crate::control::ReportEntry;

/// The rate of a path before its first report, in bits per second.
pub const START_RATE_BPS: u64 = 10_000_000;

/// The lowest rate, in bits per second.
pub const MIN_RATE_BPS: u64 = 500_000;

/// Far above any line. It only keeps the arithmetic in range.
const MAX_RATE_BPS: u64 = 100_000_000_000;

/// A report interval with more than this share of its datagrams lost: the path is full.
const FULL_LOSS: f64 = 0.01;

/// A report interval whose one-way delay rose by more than this: the path is full.
const FULL_OWD_RISE_US: u32 = 5_000;

/// A full path's new rate, as a share of the rate the receiver got.
const FULL_FACTOR: f64 = 0.9;

/// How much the rate rises per report while the path is busy and not full.
const RISE_FACTOR: f64 = 1.1;

/// The path was busy when the sender sent at least this share of what the rate allowed.
/// Below it the sender, not the path, set the pace, so the rate does not rise.
const BUSY_SHARE: f64 = 0.5;

/// A pause in sending longer than this ends the measurement. It starts again at the next send.
const IDLE: Duration = Duration::from_secs(1);

/// The estimated rate of one path. Feed it every send (`on_sent`) and every report about the
/// path (`on_report`).
#[derive(Debug, Clone)]
pub struct PathRate {
    rate: u64,
    full: bool,
    /// Where the interval of the next report starts: the last report, or the first send after
    /// a pause. `None` before either.
    start: Option<Instant>,
    /// Bytes sent since `start`.
    sent: u64,
    last_sent: Option<Instant>,
}

impl Default for PathRate {
    fn default() -> PathRate {
        PathRate::new()
    }
}

impl PathRate {
    /// A path with no reports yet: `START_RATE_BPS`, not full.
    pub fn new() -> PathRate {
        PathRate {
            rate: START_RATE_BPS,
            full: false,
            start: None,
            sent: 0,
            last_sent: None,
        }
    }

    /// Counts `bytes` sent on the path at `now`. The first send after a pause starts a new
    /// measurement.
    pub fn on_sent(&mut self, bytes: usize, now: Instant) {
        let paused = self
            .last_sent
            .is_none_or(|t| now.saturating_duration_since(t) > IDLE);
        if paused {
            self.start = Some(now);
            self.sent = 0;
        }
        self.last_sent = Some(now);
        self.sent = self.sent.saturating_add(bytes as u64);
    }

    /// Takes the receiver's report about the path, received at `now`. It covers the time since
    /// the report before, or since the first send after a pause. A report with no such time
    /// (the first one before any send) only starts the measurement.
    pub fn on_report(&mut self, r: &ReportEntry, now: Instant) {
        let interval = self
            .start
            .map_or(Duration::ZERO, |s| now.saturating_duration_since(s));
        let sent = std::mem::take(&mut self.sent);
        self.start = Some(now);
        if interval.is_zero() {
            return;
        }
        let secs = interval.as_secs_f64();
        let datagrams = u64::from(r.packets) + u64::from(r.lost);
        let lossy = r.lost > 0 && r.lost as f64 > FULL_LOSS * datagrams as f64;
        self.full = lossy || r.owd_rise_us > FULL_OWD_RISE_US;
        if self.full {
            let delivered = r.bytes as f64 * 8.0 / secs;
            self.rate = clamp(delivered * FULL_FACTOR);
        } else if sent as f64 * 8.0 >= BUSY_SHARE * self.rate as f64 * secs {
            self.rate = clamp(self.rate as f64 * RISE_FACTOR);
        }
    }

    /// The rate, in bits per second.
    pub fn rate_bps(&self) -> u64 {
        self.rate
    }

    /// True when the last report showed the path full.
    pub fn is_full(&self) -> bool {
        self.full
    }
}

/// `bps` as a rate: rounded, and between `MIN_RATE_BPS` and `MAX_RATE_BPS`.
fn clamp(bps: f64) -> u64 {
    // `as` saturates, and turns NaN into 0.
    (bps.round() as u64).clamp(MIN_RATE_BPS, MAX_RATE_BPS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn report(bytes: u64, packets: u32, lost: u32, owd_rise_us: u32) -> ReportEntry {
        ReportEntry {
            path: 0,
            bytes,
            packets,
            lost,
            owd_rise_us,
        }
    }

    /// A line of fixed speed with a queue in front of it, fed in steps.
    struct FakeLine {
        /// Bytes per second.
        speed: f64,
        /// The most bytes the queue holds; more are lost.
        buffer: f64,
        queue: f64,
    }

    impl FakeLine {
        fn new(bps: u64) -> FakeLine {
            let speed = bps as f64 / 8.0;
            FakeLine {
                speed,
                // 50 ms of the line's speed.
                buffer: speed * 0.05,
                queue: 0.0,
            }
        }

        /// `sent` bytes go into the line over `dt`. Returns the receiver's report for `dt`.
        fn step(&mut self, sent: f64, dt: Duration) -> ReportEntry {
            const PACKET: f64 = 1250.0;
            self.queue += sent;
            let lost = (self.queue - self.buffer).max(0.0);
            self.queue -= lost;
            let delivered = self.queue.min(self.speed * dt.as_secs_f64());
            self.queue -= delivered;
            let owd_rise = self.queue / self.speed * 1e6;
            report(
                delivered as u64,
                (delivered / PACKET).round() as u32,
                (lost / PACKET).ceil() as u32,
                owd_rise as u32,
            )
        }
    }

    #[test]
    fn starts_at_the_start_rate() {
        let r = PathRate::new();
        assert_eq!(r.rate_bps(), START_RATE_BPS);
        assert!(!r.is_full());
    }

    #[test]
    fn rate_converges() {
        const LINE: u64 = 20_000_000;
        let t0 = Instant::now();
        let step = 10 * MS;
        let mut rate = PathRate::new();
        let mut line = FakeLine::new(LINE);
        let mut later = Vec::new();
        let mut delivered_later = 0u64;
        // The longest time the rate stayed above 1.25 times the line, in reports.
        let (mut run, mut longest_run) = (0u32, 0u32);
        for i in 0..600u32 {
            let now = t0 + step * i;
            // The sender sends at its rate, as the scheduler paces it.
            let sent = rate.rate_bps() as f64 / 8.0 * step.as_secs_f64();
            rate.on_sent(sent as usize, now);
            let r = line.step(sent, step);
            rate.on_report(&r, now + step);
            if rate.rate_bps() > LINE * 5 / 4 {
                run += 1;
                longest_run = longest_run.max(run);
            } else {
                run = 0;
            }
            if i >= 300 {
                later.push(rate.rate_bps());
                delivered_later += r.bytes;
            }
        }
        // After 3 s the rate swings around the line's speed: a full report sets it to 0.9 times
        // the line, then it rises by 10 % per report until the queue grows again.
        let low = LINE * 9 / 10;
        let high = LINE * 5 / 4;
        for &r in &later {
            assert!((low..=high).contains(&r), "rate after 3 s: {r}");
        }
        let mean = later.iter().sum::<u64>() / later.len() as u64;
        assert!(
            (LINE * 39 / 40..=high).contains(&mean),
            "mean rate after 3 s: {mean}"
        );
        // Never above 1.25 times for more than 30 ms in a row.
        assert!(
            longest_run <= 3,
            "{longest_run} reports in a row above 1.25x"
        );
        // The line is kept busy: at least 95 % of its speed is used.
        let used = delivered_later as f64 * 8.0 / 3.0;
        assert!(used >= LINE as f64 * 0.95, "used {used} bit/s");
    }

    #[test]
    fn full_report_sets_the_rate_below_the_delivered_rate() {
        let t0 = Instant::now();
        let mut r = PathRate::new();
        r.on_sent(100_000, t0);
        // 100 ms, 50,000 bytes delivered: 4 Mbit/s. Delay rose by 6 ms: full.
        r.on_report(&report(50_000, 40, 0, 6_000), t0 + 100 * MS);
        assert!(r.is_full());
        assert_eq!(r.rate_bps(), 3_600_000);
    }

    #[test]
    fn loss_over_one_percent_is_full_and_one_percent_is_not() {
        let t0 = Instant::now();
        let mut r = PathRate::new();
        r.on_sent(125_000, t0);
        // 1 lost of 100: exactly 1 %, not full. Busy (125 kB in 100 ms = the rate): rises.
        r.on_report(&report(123_750, 99, 1, 0), t0 + 100 * MS);
        assert!(!r.is_full());
        assert_eq!(r.rate_bps(), 11_000_000);
        // 2 lost of 100: full.
        r.on_sent(137_500, t0 + 100 * MS);
        r.on_report(&report(122_500, 98, 2, 0), t0 + 200 * MS);
        assert!(r.is_full());
        assert_eq!(r.rate_bps(), 8_820_000);
    }

    #[test]
    fn rate_rises_only_while_the_path_is_busy() {
        let t0 = Instant::now();
        let mut r = PathRate::new();
        // 10 Mbit/s for 100 ms allows 125,000 bytes. Sending a quarter of it is not busy.
        r.on_sent(31_250, t0);
        r.on_report(&report(31_250, 25, 0, 0), t0 + 100 * MS);
        assert_eq!(r.rate_bps(), START_RATE_BPS);
        // Half of it is busy.
        r.on_sent(62_500, t0 + 100 * MS);
        r.on_report(&report(62_500, 50, 0, 0), t0 + 200 * MS);
        assert_eq!(r.rate_bps(), 11_000_000);
    }

    #[test]
    fn rate_never_goes_below_the_floor() {
        let t0 = Instant::now();
        let mut r = PathRate::new();
        r.on_sent(100_000, t0);
        // Nothing arrived and everything was lost.
        r.on_report(&report(0, 0, 80, 0), t0 + 100 * MS);
        assert!(r.is_full());
        assert_eq!(r.rate_bps(), MIN_RATE_BPS);
    }

    #[test]
    fn rate_recovers_after_a_full_spell() {
        let t0 = Instant::now();
        let step = 100 * MS;
        let mut r = PathRate::new();
        let mut now = t0;
        // Two seconds of a line that loses 5 % and delivers 1 Mbit/s.
        for _ in 0..20 {
            r.on_sent(20_000, now);
            now += step;
            r.on_report(&report(12_500, 10, 1, 0), now);
        }
        assert!(r.rate_bps() <= 1_000_000, "{}", r.rate_bps());
        // Then the line is fine again and the sender keeps it busy.
        for _ in 0..30 {
            let sent = r.rate_bps() as f64 / 8.0 * step.as_secs_f64();
            r.on_sent(sent as usize, now);
            now += step;
            r.on_report(&report(sent as u64, 10, 0, 0), now);
        }
        assert!(!r.is_full());
        assert!(r.rate_bps() >= START_RATE_BPS, "{}", r.rate_bps());
    }

    #[test]
    fn first_report_and_a_pause_only_start_the_measurement() {
        let t0 = Instant::now();
        let mut r = PathRate::new();
        // A report before anything was sent has no interval: no change.
        r.on_report(&report(1_000, 1, 0, 9_000), t0);
        assert_eq!(r.rate_bps(), START_RATE_BPS);
        // After a long pause, the interval starts at the first send, not at the old report.
        let later = t0 + Duration::from_secs(5);
        r.on_sent(50_000, later);
        r.on_report(&report(50_000, 40, 0, 6_000), later + 100 * MS);
        // 50,000 bytes in 100 ms: 4 Mbit/s, full: 3.6 Mbit/s (not 50,000 bytes over 5.1 s).
        assert_eq!(r.rate_bps(), 3_600_000);
    }
}
