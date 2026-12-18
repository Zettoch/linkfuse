//! A path's sending rate, estimated from the receiver's path reports.
//!
//! The scheduler paces bonded packets on a path at this rate. It starts at `START_RATE_BPS`.
//! Each report covers the time since the one before. Only a report of a busy interval changes
//! the rate: one in which the sender sent at least half of what the rate allowed. If the path
//! was full in that time (more than 1 % of its datagrams lost, or the one-way delay rose by
//! more than 5 ms), the rate becomes 0.9 times what the receiver got, but a full report never
//! raises it. If the path was not full, the rate rises by 10 %. So a path that slows down is
//! paced below its speed after one report, and a path that is not full any more gets its
//! speed back: a rate never stays down for good. It never goes below `MIN_RATE_BPS`.
//!
//! `owd_rise_us` in a report: the lowest one-way delay of the datagrams received on the path
//! in the interval, minus the path's base delay (the lowest one-way delay seen on it
//! recently). This is the queue the path has kept for the whole interval. Taking the lowest
//! delay leaves out jitter: a few late datagrams do not make a path full.

use std::time::{Duration, Instant};

/// What a path delivered in one report interval, as the sender works it out from the
/// receiver's report (`SentLog::on_report`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReportInterval {
    /// Bytes the receiver got on the path in the interval.
    pub bytes: u64,
    /// Datagrams the receiver got on the path in the interval.
    pub packets: u32,
    /// Datagrams sent on the path that the receiver found missing in the interval.
    pub lost: u32,
    /// How much the one-way delay rose, in microseconds (see the module text).
    pub owd_rise_us: u32,
}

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
/// Below it the sender, not the path, set the pace, so the rate does not change.
const BUSY_SHARE: f64 = 0.5;

/// A full report counts as "speed found" only when the sender sent at least this share of what
/// it was allowed to send (the rate, or the delay limit if that is lower): one lost packet or
/// late interval of light traffic says nothing about the line's speed. Lower than `BUSY_SHARE`:
/// a paced upload may stay under that on a full line.
///
/// Accepted: late reports also set the delay limit. So with limits on, three or more of them in
/// a row during light traffic can count as found. The line did show a queue then, and a little
/// data on a capped link is better than no help for a slow line.
const FOUND_SHARE: f64 = 0.25;

/// A pause in sending longer than this ends the measurement. It starts again at the next send.
const IDLE: Duration = Duration::from_secs(1);

/// The estimated rate of one path. Feed it every send (`on_sent`) and every report about the
/// path (`on_report`).
#[derive(Debug, Clone)]
pub struct PathRate {
    rate: u64,
    full: bool,
    /// Some report of real load (`FOUND_SHARE`) showed the path full.
    found: bool,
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
            found: false,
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

    /// Takes the receiver's report about the path, received at `now`, as `SentLog::on_report`
    /// turned it into an interval. It covers the time since the report before, or since the
    /// first send after a pause. A report with no such time (the first one before any send)
    /// only starts the measurement.
    pub fn on_report(&mut self, r: &ReportInterval, now: Instant) {
        self.on_report_limited(r, None, now);
    }

    /// Like `on_report`, for a path whose sender was also held at `limit_bps` (its delay limit)
    /// in the interval. A slow line may be held far below a rate that is still at its start.
    pub fn on_report_limited(&mut self, r: &ReportInterval, limit_bps: Option<u64>, now: Instant) {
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
        let sent_bits = sent as f64 * 8.0;
        let allowed_bps = limit_bps.map_or(self.rate, |limit| limit.min(self.rate));
        self.found |= self.full && sent_bits >= FOUND_SHARE * allowed_bps as f64 * secs;
        // An interval the sender did not fill says nothing about the path's speed.
        let busy = sent_bits >= BUSY_SHARE * self.rate as f64 * secs;
        if !busy {
            return;
        }
        if self.full {
            // Only ever lower: reports that arrive bunched make the interval look short and
            // the delivered rate high.
            let delivered = r.bytes as f64 * 8.0 / secs;
            self.rate = clamp(delivered * FULL_FACTOR).min(self.rate);
        } else {
            self.rate = clamp(self.rate as f64 * RISE_FACTOR);
        }
    }

    /// The rate, in bits per second.
    pub fn rate_bps(&self) -> u64 {
        self.rate
    }

    /// True once a report of real load (at least a quarter of what the sender was allowed to
    /// send) showed the path full: the rate met the line's speed. Before that, the rate only
    /// climbs from `START_RATE_BPS`, and the line may carry far more.
    pub fn is_found(&self) -> bool {
        self.found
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

    fn report(bytes: u64, packets: u32, lost: u32, owd_rise_us: u32) -> ReportInterval {
        ReportInterval {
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
        /// With jitter: the state of the noise generator.
        jitter: Option<u64>,
        /// Intervals in which some packet was delayed more than 5 ms by the noise alone.
        noisy: u32,
    }

    impl FakeLine {
        fn new(bps: u64) -> FakeLine {
            let speed = bps as f64 / 8.0;
            FakeLine {
                speed,
                // 50 ms of the line's speed.
                buffer: speed * 0.05,
                queue: 0.0,
                jitter: None,
                noisy: 0,
            }
        }

        /// The same line, but each packet's delay also varies by up to 20 ms (10 ms either
        /// side of a middle value). In each interval at least one packet gets no extra delay.
        fn with_jitter(bps: u64) -> FakeLine {
            FakeLine {
                jitter: Some(1),
                ..FakeLine::new(bps)
            }
        }

        /// The next noise value, 0 to 20 ms, in microseconds.
        fn noise(state: &mut u64) -> f64 {
            *state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (*state >> 33) as f64 / (1u64 << 31) as f64 * 20_000.0
        }

        /// `sent` bytes go into the line over `dt`. Returns the receiver's report for `dt`.
        /// Its `owd_rise_us` is the lowest delay of a packet in the interval above the line's
        /// base delay, as this module defines it.
        fn step(&mut self, sent: f64, dt: Duration) -> ReportInterval {
            const PACKET: f64 = 1250.0;
            const SAMPLES: usize = 16;
            let before = self.queue / self.speed * 1e6;
            self.queue += sent;
            let lost = (self.queue - self.buffer).max(0.0);
            self.queue -= lost;
            let delivered = self.queue.min(self.speed * dt.as_secs_f64());
            self.queue -= delivered;
            let after = self.queue / self.speed * 1e6;
            let owd_rise = match self.jitter.as_mut() {
                // Without noise: the queue at the end of the interval.
                None => after,
                Some(state) => {
                    // The queue delay of packets through the interval, plus the noise.
                    let mut lowest = f64::MAX;
                    let mut highest = 0.0f64;
                    for k in 0..SAMPLES {
                        let queued = before + (after - before) * k as f64 / (SAMPLES - 1) as f64;
                        let noise = if k == SAMPLES / 2 {
                            0.0
                        } else {
                            FakeLine::noise(state)
                        };
                        lowest = lowest.min(queued + noise);
                        highest = highest.max(noise);
                    }
                    if highest > 5_000.0 {
                        self.noisy += 1;
                    }
                    lowest
                }
            };
            report(
                delivered as u64,
                (delivered / PACKET).round() as u32,
                (lost / PACKET).ceil() as u32,
                owd_rise as u32,
            )
        }
    }

    #[test]
    fn only_a_full_report_of_real_load_finds_the_speed() {
        let t0 = Instant::now();
        // 100 ms at 10 Mbit/s is 125,000 bytes; a quarter of that is real load.
        let found = |sent: usize, lost: u32, rise: u32| {
            let mut r = PathRate::new();
            r.on_sent(sent, t0);
            r.on_report(&report(sent as u64, 17, lost, rise), t0 + 100 * MS);
            assert_eq!(r.is_full(), lost > 0 || rise > 5_000);
            r.is_found()
        };
        for (lost, rise) in [(1, 0), (0, 6_000)] {
            assert!(!found(25_000, lost, rise), "2 Mbit/s, lost {lost}, rise {rise}");
            assert!(!found(31_249, lost, rise), "just below, lost {lost}, rise {rise}");
            assert!(found(31_250, lost, rise), "a quarter, lost {lost}, rise {rise}");
        }
        assert!(!found(125_000, 0, 0), "a clean report");
        // Once found, a light or clean report does not take it back.
        let mut r = PathRate::new();
        r.on_sent(125_000, t0);
        r.on_report(&report(125_000, 90, 0, 6_000), t0 + 100 * MS);
        r.on_sent(1_000, t0 + 100 * MS);
        r.on_report(&report(1_000, 1, 0, 0), t0 + 200 * MS);
        assert!(r.is_found());
    }

    #[test]
    fn the_share_of_a_limited_path_is_that_of_its_limit() {
        let t0 = Instant::now();
        // 2 Mbit/s for 100 ms, with the rate at its start of 10 Mbit/s.
        let after = |limit: Option<u64>, rise: u32| {
            let mut r = PathRate::new();
            r.on_sent(25_000, t0);
            r.on_report_limited(&report(25_000, 18, 0, rise), limit, t0 + 100 * MS);
            (r.is_found(), r.rate_bps())
        };
        assert_eq!(after(None, 6_000), (false, START_RATE_BPS));
        // Held at 2 Mbit/s: all it was allowed to send. The rate itself does not change.
        assert_eq!(after(Some(2_000_000), 6_000), (true, START_RATE_BPS));
        assert_eq!(after(Some(8_000_000), 6_000), (true, START_RATE_BPS));
        assert_eq!(after(Some(8_000_001), 6_000), (false, START_RATE_BPS));
        // A limit above the rate changes nothing, and neither does a clean report.
        assert_eq!(after(Some(50_000_000), 6_000), (false, START_RATE_BPS));
        assert_eq!(after(Some(2_000_000), 0), (false, START_RATE_BPS));
    }

    #[test]
    fn starts_at_the_start_rate() {
        let r = PathRate::new();
        assert_eq!(r.rate_bps(), START_RATE_BPS);
        assert!(!r.is_full());
    }

    /// A sender that keeps `line` busy at its rate for 6 s, with a report every 10 ms. Checks
    /// that the rate is never above 1.25 times `bps` for more than 30 ms in a row. Returns the
    /// rates after 3 s, and how much of the line was used after 3 s, in bits per second.
    fn converge(line: &mut FakeLine, bps: u64) -> (Vec<u64>, f64) {
        let t0 = Instant::now();
        let step = 10 * MS;
        let mut rate = PathRate::new();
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
            if rate.rate_bps() > bps * 5 / 4 {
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
        assert!(
            longest_run <= 3,
            "{longest_run} reports in a row above 1.25x"
        );
        (later, delivered_later as f64 * 8.0 / 3.0)
    }

    #[test]
    fn rate_converges() {
        const LINE: u64 = 20_000_000;
        let (later, used) = converge(&mut FakeLine::new(LINE), LINE);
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
        // The line is kept busy: at least 95 % of its speed is used.
        assert!(used >= LINE as f64 * 0.95, "used {used} bit/s");
    }

    #[test]
    fn jitter_does_not_drag_the_rate_down() {
        const LINE: u64 = 20_000_000;
        let mut line = FakeLine::with_jitter(LINE);
        let (later, used) = converge(&mut line, LINE);
        // The noise alone delays some packet by more than 5 ms in nearly every interval. Only
        // the lowest delay counts, so the rate behaves as on a quiet line.
        assert!(line.noisy >= 500, "noisy intervals: {}", line.noisy);
        let low = LINE * 9 / 10;
        assert!(later.iter().all(|&r| r >= low), "{:?}", later.iter().min());
        let mean = later.iter().sum::<u64>() / later.len() as u64;
        assert!(mean >= LINE * 39 / 40, "mean rate after 3 s: {mean}");
        assert!(used >= LINE as f64 * 0.95, "used {used} bit/s");
    }

    #[test]
    fn jitter_alone_never_makes_a_path_full() {
        let t0 = Instant::now();
        let step = 100 * MS;
        let mut r = PathRate::new();
        // A fast line with a steady 4 Mbit/s on it: no queue, only noise.
        let mut line = FakeLine::with_jitter(1_000_000_000);
        for i in 0..300u32 {
            let now = t0 + step * i;
            r.on_sent(50_000, now);
            let report = line.step(50_000.0, step);
            r.on_report(&report, now + step);
            assert!(!r.is_full(), "full at report {i}");
        }
        // The sender used only part of the rate: it stayed where it was.
        assert_eq!(r.rate_bps(), START_RATE_BPS);
    }

    #[test]
    fn app_limited_full_report_does_not_cut_the_rate() {
        let t0 = Instant::now();
        let mut r = PathRate::new();
        // 10 Mbit/s for 100 ms allows 125,000 bytes; the app sent only 10,000 (the tail of a
        // download). The delay rose, so the path is full, but the little that arrived says
        // nothing about the path's speed.
        r.on_sent(10_000, t0);
        r.on_report(&report(10_000, 8, 0, 6_000), t0 + 100 * MS);
        assert!(r.is_full());
        assert_eq!(r.rate_bps(), START_RATE_BPS);
    }

    #[test]
    fn full_report_never_raises_the_rate() {
        let t0 = Instant::now();
        let mut r = PathRate::new();
        r.on_sent(125_000, t0);
        r.on_report(&report(125_000, 100, 0, 6_000), t0 + 100 * MS);
        assert_eq!(r.rate_bps(), 9_000_000);
        // Two reports arrive 1 ms apart. The second covers 100 ms at the receiver, but here it
        // covers 1 ms: a delivered rate of 900 Mbit/s. A full report only ever lowers the rate.
        r.on_sent(112_500, t0 + 100 * MS);
        r.on_report(&report(112_500, 90, 0, 6_000), t0 + 101 * MS);
        assert!(r.is_full());
        assert_eq!(r.rate_bps(), 9_000_000);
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
        // Two seconds of a line that loses 9 % and delivers 1 Mbit/s, kept busy.
        for _ in 0..20 {
            let sent = r.rate_bps() as f64 / 8.0 * step.as_secs_f64();
            r.on_sent(sent as usize, now);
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
        r.on_sent(100_000, later);
        r.on_report(&report(50_000, 40, 0, 6_000), later + 100 * MS);
        // 50,000 bytes in 100 ms: 4 Mbit/s, full: 3.6 Mbit/s (not 50,000 bytes over 5.1 s).
        assert_eq!(r.rate_bps(), 3_600_000);
    }
}
