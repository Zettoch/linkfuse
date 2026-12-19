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
//! Some lines are policed: they keep no queue, let a burst through, and then drop what is over
//! their speed. The rate can climb far over such a line before the first loss. After that what
//! is sent stays under half of the rate, so the rules above would never lower it. A report with
//! loss and no delay rise over 5 ms is a policed one, if the reports lately lost enough: more
//! than 1 % over the last `RECENT`, and at least `POLICED_LOST` datagrams over the last
//! `LOST_OVER`. It counts also when the path was not busy:
//!
//! - What arrived over the last `RECENT` is the line's speed, its top, if the path was busy or
//!   if it is near the best of the last `BEST_FOR`. The rate goes down to just below it.
//! - Loss in light traffic (the path not busy, and what arrived under `LIGHT_SHARE` of the rate
//!   or far from that best) says little about the line. A report that has `POLICED_LOST` lost
//!   datagrams itself takes at most 30 % off the rate, and sets no top. One with fewer changes
//!   nothing: steady random loss is not a burst.
//! - While there is a top, the rate first holds (`HOLD`), then rises by only 2 % per busy
//!   report. When more than 1.05 times the top arrives, the line is faster: the top goes.
//! - A cut at about the same speed as the last one doubles the next hold, up to `MAX_HOLD`. But
//!   a cut far below the best of the last `BEST_FOR` was an outage: the hold is short again,
//!   also when a long one runs.
//! - A queue (delay) or a full report under the normal rule drops the top too.
//! - Loss that goes on through more than `MAX_CUTS` cuts within a hold does not come from our
//!   speed, as on a weak radio link. Then only the normal rules count for `GIVE_UP_FOR`.
//!
//! `owd_rise_us` in a report: the lowest one-way delay of the datagrams received on the path
//! in the interval, minus the path's base delay (the lowest one-way delay seen on it
//! recently). This is the queue the path has kept for the whole interval. Taking the lowest
//! delay leaves out jitter: a few late datagrams do not make a path full.

use std::collections::VecDeque;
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

/// In a policed report at least this many datagrams were lost over the last `LOST_OVER`. Fewer
/// say too little.
const POLICED_LOST: u64 = 10;

/// The lost datagrams of a policed line are counted over this long. A line of 10 Mbit/s that
/// gets 3 % too much loses only 9 full datagrams in 300 ms.
const LOST_OVER: Duration = Duration::from_millis(500);

/// The speed of a policed line and its share of loss are measured over the reports of this
/// long: they arrive unevenly.
const RECENT: Duration = Duration::from_millis(300);

/// Reports over less time than this give no speed.
const MIN_RECENT: Duration = Duration::from_millis(100);

/// The most reports kept for `LOST_OVER`. They come about every 100 ms.
const MAX_REPORTS: usize = 64;

/// How long a delivered speed counts as the path's best.
const BEST_FOR: Duration = Duration::from_secs(10);

/// The best speeds kept are at least this far apart, so there are at most 101.
const BEST_STEP: Duration = Duration::from_millis(100);

/// A policed report below half of the rate still shows the line's speed when at least this
/// share of the best speed arrived.
const NEAR_BEST: f64 = 0.7;

/// But below this share of the rate it is light traffic, which says nothing about the line.
/// After some seconds of it the best speed is that of the traffic itself.
const LIGHT_SHARE: f64 = 0.25;

/// A policed line's new rate, as a share of what arrived.
const TOP_FACTOR: f64 = 0.97;

/// A loss burst in a trickle lowers the rate to this share of itself at most.
const TRICKLE_FACTOR: f64 = 0.7;

/// How long the rate does not rise after a policed cut.
const HOLD: Duration = Duration::from_secs(3);

/// The longest hold.
const MAX_HOLD: Duration = Duration::from_secs(24);

/// How much the rate rises per report after the hold, while there is a top.
const PROBE_FACTOR: f64 = 1.02;

/// More than this many times the top arrived: the line is faster than the top.
const FASTER: f64 = 1.05;

/// A cut below this many times the last top is at the same speed: the hold doubles. Not for a
/// cut far below the best speed: that was an outage, not the line's speed.
const SAME_SPEED: f64 = 1.1;

/// The most further cuts in a row within a hold. With one more, the loss is not from our speed.
const MAX_CUTS: u8 = 4;

/// How long policed reports are then taken as any other full report.
const GIVE_UP_FOR: Duration = Duration::from_secs(10);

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
    delivered: Delivered,
    /// The speed of a policed line, while the rate follows it.
    top: Option<Top>,
    /// The speed at the last policed cut. It stays when the top goes.
    last_top: Option<f64>,
    /// How long the rate holds after a policed cut.
    hold: Duration,
    /// When the loss was last found not to come from our speed.
    gave_up: Option<Instant>,
}

/// The speed at which a policed line last dropped packets.
#[derive(Debug, Clone, Copy)]
struct Top {
    bps: f64,
    /// When the rate was cut to it. The hold starts here.
    since: Instant,
    /// How many cuts within a hold came right before this one.
    cuts: u8,
}

/// The speed at which the path delivered, from its reports. Bounded.
#[derive(Debug, Clone, Default)]
struct Delivered {
    /// The reports of the last `LOST_OVER`, with the time each came.
    reports: VecDeque<(Instant, ReportInterval)>,
    /// The best speeds of the last `BEST_FOR`, falling, the best first.
    best: VecDeque<(Instant, f64)>,
}

/// What the reports of some time say together.
#[derive(Debug, Clone, Copy)]
struct Span {
    bps: f64,
    /// Datagrams that arrived, and that were lost.
    packets: u64,
    lost: u64,
}

impl Span {
    /// What `reports` say, which cover `time` (not zero).
    fn new<'a>(reports: impl Iterator<Item = &'a ReportInterval>, time: Duration) -> Span {
        let (mut bytes, mut packets, mut lost) = (0.0, 0, 0);
        for r in reports {
            bytes += r.bytes as f64;
            packets += u64::from(r.packets);
            lost += u64::from(r.lost);
        }
        Span {
            bps: bytes * 8.0 / time.as_secs_f64(),
            packets,
            lost,
        }
    }

    /// More than `FULL_LOSS` of the datagrams were lost.
    fn is_lossy(&self) -> bool {
        self.lost > 0 && self.lost as f64 > FULL_LOSS * (self.packets + self.lost) as f64
    }
}

impl Delivered {
    /// Takes the report `r` that came at `now`.
    fn add(&mut self, r: &ReportInterval, now: Instant) {
        self.reports.push_back((now, *r));
        let age = |t: Instant| now.saturating_duration_since(t);
        while self.reports.len() > MAX_REPORTS
            || self.reports.front().is_some_and(|r| age(r.0) > LOST_OVER)
        {
            self.reports.pop_front();
        }
        while self.best.front().is_some_and(|b| age(b.0) > BEST_FOR) {
            self.best.pop_front();
        }
        let Some(Span { bps, .. }) = self.over(RECENT) else {
            return;
        };
        while self.best.back().is_some_and(|b| b.1 <= bps) {
            self.best.pop_back();
        }
        if self.best.back().is_none_or(|b| age(b.0) >= BEST_STEP) {
            self.best.push_back((now, bps));
        }
    }

    /// What the reports of the last `time` say. `None` when they cover less than `MIN_RECENT`.
    fn over(&self, time: Duration) -> Option<Span> {
        let end = self.reports.back()?.0;
        let age = |t: Instant| end.saturating_duration_since(t);
        let mut reports = self.reports.iter().skip_while(|r| age(r.0) > time);
        // The first one only marks where the time starts.
        let time = age(reports.next()?.0);
        (time >= MIN_RECENT).then(|| Span::new(reports.map(|r| &r.1), time))
    }

    /// The best speed of the last `BEST_FOR`.
    fn best(&self) -> Option<f64> {
        self.best.front().map(|b| b.1)
    }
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
            delivered: Delivered::default(),
            top: None,
            last_top: None,
            hold: HOLD,
            gave_up: None,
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
        self.delivered.add(r, now);
        if interval.is_zero() {
            return;
        }
        let secs = interval.as_secs_f64();
        let alone = Span::new(std::iter::once(r), interval);
        let lossy = alone.is_lossy();
        let queued = r.owd_rise_us > FULL_OWD_RISE_US;
        self.full = lossy || queued;
        let sent_bits = sent as f64 * 8.0;
        let allowed_bps = limit_bps.map_or(self.rate, |limit| limit.min(self.rate));
        self.found |= self.full && sent_bits >= FOUND_SHARE * allowed_bps as f64 * secs;
        let busy = sent_bits >= BUSY_SHARE * self.rate as f64 * secs;
        if queued {
            // This line has a queue: the delay shows its speed.
            self.top = None;
        }
        // The reports before may give no speed yet: then this one alone.
        let recent = self.delivered.over(RECENT).unwrap_or(alone);
        let lost = self.delivered.over(LOST_OVER).unwrap_or(alone).lost;
        let dropped = r.lost > 0 && recent.is_lossy() && lost >= POLICED_LOST;
        if dropped && !queued && self.on_policed(busy, r.lost, recent.bps, now) {
            return;
        }
        // Otherwise an interval the sender did not fill says nothing about the path's speed.
        if !busy {
            return;
        }
        if self.full {
            self.top = None;
            // Only ever lower: reports that arrive bunched make the interval look short and
            // the delivered rate high.
            self.rate = clamp(alone.bps * FULL_FACTOR).min(self.rate);
        } else {
            self.rise(now);
        }
    }

    /// A policed report that has `lost` lost datagrams itself: `bps` arrived lately. Returns
    /// false when the loss does not come from our speed: then the normal rules apply.
    fn on_policed(&mut self, busy: bool, lost: u32, bps: f64, now: Instant) -> bool {
        let gave_up = self
            .gave_up
            .is_some_and(|t| now.saturating_duration_since(t) < GIVE_UP_FOR);
        if gave_up {
            return false;
        }
        let near_best = self
            .delivered
            .best()
            .is_some_and(|best| bps >= NEAR_BEST * best);
        let light = bps < LIGHT_SHARE * self.rate as f64;
        if !busy && (light || !near_best) {
            if u64::from(lost) < POLICED_LOST {
                // Steady random loss, not a burst.
                return false;
            }
            let lowest = self.rate as f64 * TRICKLE_FACTOR;
            self.rate = clamp(lowest.max(bps * TOP_FACTOR)).min(self.rate);
            return true;
        }
        let rate = clamp(bps * TOP_FACTOR).min(self.rate);
        let held = self.top.filter(|&top| self.holds(top, now));
        // Reports that come right after a cut still tell of the time before it. Only those that
        // lower the rate again count.
        let cuts = held.map_or(0, |top| top.cuts + u8::from(rate < self.rate));
        if cuts > MAX_CUTS {
            self.top = None;
            self.gave_up = Some(now);
            return false;
        }
        if !near_best {
            self.hold = HOLD;
        } else if held.is_none() {
            let same = self.last_top.is_some_and(|last| bps < SAME_SPEED * last);
            self.hold = if same {
                self.hold.saturating_mul(2).min(MAX_HOLD)
            } else {
                HOLD
            };
        }
        self.last_top = Some(bps);
        self.top = Some(Top {
            bps,
            since: now,
            cuts,
        });
        self.rate = rate;
        true
    }

    /// True while the rate may not rise after the cut to `top`.
    fn holds(&self, top: Top, now: Instant) -> bool {
        now.saturating_duration_since(top.since) < self.hold
    }

    /// A busy report of a path that is not full.
    fn rise(&mut self, now: Instant) {
        let factor = match self.top {
            Some(top) if self.holds(top, now) => return,
            Some(top)
                if self
                    .delivered
                    .over(RECENT)
                    .is_none_or(|recent| recent.bps <= FASTER * top.bps) =>
            {
                PROBE_FACTOR
            }
            _ => {
                self.top = None;
                RISE_FACTOR
            }
        };
        self.rate = clamp(self.rate as f64 * factor);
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

    /// Downloads on a policed line of `line` bit/s with a full bucket of `size` bytes and no
    /// queue. The receiver reports every 100 ms, and the reports arrive `late` (in steps of
    /// 10 ms, in turn).
    #[derive(Clone)]
    struct Policer {
        line: f64,
        size: f64,
        late: [u32; 6],
        rate: PathRate,
        t0: Instant,
        /// The time so far, in steps of 10 ms.
        steps: u32,
        bucket: f64,
        /// What arrived (bytes) and what was lost (datagrams) since the last report.
        got: (f64, f64),
        /// The parts of datagrams (arrived, lost) that the last report left out.
        rest: (f64, f64),
        /// Reports on their way: the step in which they arrive, and what they say.
        coming: VecDeque<(u32, ReportInterval)>,
        /// The line loses everything now.
        down: bool,
        /// Datagrams lost in an outage. The receiver misses them when something arrives again.
        missing: f64,
        /// Datagrams sent and lost so far.
        sent: f64,
        lost: f64,
    }

    impl Policer {
        const LINE: f64 = 310e6;
        const BUCKET: f64 = 20e6;
        const PACKET: f64 = 1250.0;

        /// The line of most tests. Its reports come up to 20 ms late.
        fn new() -> Policer {
            Policer::of(Policer::LINE, Policer::BUCKET, [0, 1, 0, 2, 1, 1])
        }

        fn of(line: f64, size: f64, late: [u32; 6]) -> Policer {
            Policer {
                line,
                size,
                late,
                rate: PathRate::new(),
                t0: Instant::now(),
                steps: 0,
                bucket: size,
                got: (0.0, 0.0),
                rest: (0.0, 0.0),
                coming: VecDeque::new(),
                down: false,
                missing: 0.0,
                sent: 0.0,
                lost: 0.0,
            }
        }

        /// 10 ms in which the apps offer `offered` bit/s.
        fn step(&mut self, offered: f64) {
            let bytes = offered.min(self.rate.rate_bps() as f64) / 8.0 * 0.01;
            self.rate
                .on_sent(bytes as usize, self.t0 + 10 * MS * self.steps);
            let refill = self.line / 8.0 * 0.01;
            self.bucket = (self.bucket + refill).min(self.size);
            let through = if self.down {
                0.0
            } else {
                bytes.min(self.bucket)
            };
            self.bucket -= through;
            let lost = (bytes - through) / Policer::PACKET;
            self.missing += lost;
            self.got.0 += through;
            if !self.down {
                self.got.1 += std::mem::take(&mut self.missing);
            }
            self.sent += bytes / Policer::PACKET;
            self.lost += lost;
            self.steps += 1;
            if self.steps.is_multiple_of(10) {
                let (bytes, lost) = std::mem::take(&mut self.got);
                let packets = bytes / Policer::PACKET + self.rest.0;
                let lost = lost + self.rest.1;
                self.rest = (packets.fract(), lost.fract());
                // The delay varies by 0.4 ms. There is no queue.
                let r = report(bytes as u64, packets as u32, lost as u32, 400);
                let late = self.late[(self.steps / 10) as usize % self.late.len()];
                self.coming.push_back((self.steps + late, r));
            }
            let now = self.t0 + 10 * MS * self.steps;
            while let Some((_, r)) = self.coming.pop_front_if(|c| c.0 <= self.steps) {
                self.rate.on_report(&r, now);
            }
        }
    }

    #[test]
    fn a_policed_line_is_found_after_the_climb() {
        let mut line = Policer::new();
        // The bucket lets the rate climb far over the line before the first loss.
        while line.lost == 0.0 {
            line.step(f64::MAX);
            assert!(line.steps < 1_000, "no loss");
        }
        let top = line.rate.rate_bps() as f64;
        assert!(top > 2.0 * Policer::LINE, "climbed to {top}");
        // Then 10 s of downloads that offer 10 % more than the line carries.
        for i in 0..1_000 {
            if i == 500 {
                (line.sent, line.lost) = (0.0, 0.0);
            }
            line.step(1.1 * Policer::LINE);
        }
        let share = line.rate.rate_bps() as f64 / Policer::LINE;
        let loss = line.lost / line.sent;
        assert!(
            (0.9..=1.1).contains(&share) && loss < 0.005,
            "rate {share} of the line, {loss} lost in the last 5 s"
        );
    }

    #[test]
    fn a_slow_policed_line_is_found_at_a_little_too_much() {
        // 3 % over 10 Mbit/s: three datagrams lost per report.
        const LINE: f64 = 10e6;
        let mut line = Policer::of(LINE, 650e3, [0; 6]);
        let mut rates = 0.0;
        for i in 0..6_000 {
            if i == 5_000 {
                (line.sent, line.lost) = (0.0, 0.0);
            }
            line.step(1.03 * LINE);
            if i >= 5_000 {
                rates += line.rate.rate_bps() as f64 / LINE;
            }
        }
        // The bucket takes a little too much for a while, so the rate goes up and down.
        let (mean, loss) = (rates / 1_000.0, line.lost / line.sent);
        assert!(
            mean <= 1.3 && loss <= 0.015,
            "in the last 10 s of 60: {mean} times the line, {loss} lost"
        );
    }

    #[test]
    fn an_outage_ends_a_long_hold() {
        let mut line = Policer::new();
        while line.rate.hold < MAX_HOLD {
            line.step(1.1 * Policer::LINE);
            assert!(line.steps < 12_000, "the hold is {:?}", line.rate.hold);
        }
        // One outage of 200 ms early in that hold, at every moment between two reports.
        for phase in 0..10 {
            let mut line = line.clone();
            let (mut low, mut longest) = (0, 0);
            for i in 0..4_000 {
                line.down = (100 + phase..120 + phase).contains(&i);
                line.step(1.1 * Policer::LINE);
                let slow = (line.rate.rate_bps() as f64) < 0.5 * Policer::LINE;
                low = if slow { low + 1 } else { 0 };
                longest = longest.max(low);
            }
            assert!(longest <= 600, "phase {phase}: {longest} steps below half");
        }
    }

    #[test]
    fn late_reports_do_not_keep_the_rate_over_a_policed_line() {
        for late in [[0, 2, 1, 4, 1, 3], [3, 0, 2, 1, 4, 0], [1, 3, 0, 0, 2, 4]] {
            for line_bps in [Policer::LINE, 20e6] {
                for over in [1.1, 1.2, 1.5] {
                    let mut line = Policer::of(line_bps, line_bps / 15.0, late);
                    // The steps of 10 ms with loss and a rate far over the line.
                    let mut high = 0;
                    for _ in 0..6_000 {
                        let lost = line.lost;
                        line.step(over * line_bps);
                        let far = line.rate.rate_bps() as f64 > 1.5 * line_bps;
                        high += u32::from(far && line.lost > lost);
                    }
                    assert!(high <= 200, "{late:?}, {over} times {line_bps}: {high}");
                }
            }
        }
    }

    /// 130 s on a line of 300 Mbit/s with a queue of 50 ms, always loaded. Every 30 s it
    /// loses everything for 200 ms, the first time after 15 s and `phase` steps of 10 ms.
    /// The reports come every 100 ms, so the phase is how far an outage starts after one.
    /// Returns the share of the line that was used from 10 s on, and the longest time (in
    /// steps) with a rate below half of the line.
    fn with_outages(phase: u32) -> (f64, u32) {
        const PER_STEP: f64 = 300e6 / 8.0 * 0.01;
        const PACKET: f64 = 1250.0;
        let t0 = Instant::now();
        let mut rate = PathRate::new();
        let mut queue: f64 = 0.0;
        // Since the last report: bytes that arrived, and the lowest delay (in steps).
        let (mut got, mut lowest) = (0.0, f64::MAX);
        // Bytes lost. The receiver sees them missing when something arrives after them.
        let (mut missing, mut seen) = (0.0, 0.0);
        let (mut used, mut low, mut longest) = (0.0, 0, 0);
        for step in 0..13_000 {
            let bytes = rate.rate_bps() as f64 / 8.0 * 0.01;
            rate.on_sent(bytes as usize, t0 + 10 * MS * step);
            if step >= 1_500 + phase && (step - 1_500 - phase) % 3_000 < 20 {
                missing += bytes;
            } else {
                queue += bytes;
                let over = (queue - 6.0 * PER_STEP).max(0.0);
                let through = (queue - over).min(PER_STEP);
                queue -= over + through;
                got += through;
                seen += missing + over;
                missing = 0.0;
                lowest = lowest.min(queue / PER_STEP);
                if step >= 1_000 {
                    used += through;
                }
            }
            let slow = step >= 1_000 && rate.rate_bps() < 150_000_000;
            low = if slow { low + 1 } else { 0 };
            longest = longest.max(low);
            if (step + 1) % 10 == 0 {
                // Nothing arrived: no delay either.
                let rise = if got > 0.0 { lowest * 10_000.0 } else { 0.0 };
                let r = report(
                    got as u64,
                    (got / PACKET) as u32,
                    (seen / PACKET) as u32,
                    rise as u32,
                );
                (got, seen, lowest) = (0.0, 0.0, f64::MAX);
                rate.on_report(&r, t0 + 10 * MS * (step + 1));
            }
        }
        (used / (12_000.0 * PER_STEP), longest)
    }

    #[test]
    fn short_outages_do_not_hold_a_fast_line_down() {
        let (used, longest) = with_outages(0);
        assert!(used >= 0.9 && longest <= 500, "{used}, {longest}");
        // An outage that starts between two reports can cut deeper, but not for a doubled hold.
        for phase in 1..10 {
            let (used, longest) = with_outages(phase);
            assert!(used >= 0.8 && longest <= 750, "{phase}: {used}, {longest}");
        }
    }

    /// A path that gets one report every 100 ms.
    struct Reported {
        rate: PathRate,
        now: Instant,
    }

    impl Reported {
        /// A path that got 150 Mbit/s through, and whose rate climbed past 200 Mbit/s.
        fn climbed() -> Reported {
            let mut p = Reported {
                rate: PathRate::new(),
                now: Instant::now(),
            };
            while p.rate.rate_bps() < 200_000_000 {
                p.report((p.rate.rate_bps() / 1_000_000).min(150), 0, 0);
            }
            p
        }

        /// The next 100 ms: `mbit` Mbit/s arrived and `lost` datagrams did not. Returns the
        /// rate after the report.
        fn report(&mut self, mbit: u64, lost: u32, owd_rise_us: u32) -> u64 {
            self.datagrams(mbit * 10, lost, owd_rise_us)
        }

        /// The same with `arrived` datagrams of 1,250 bytes.
        fn datagrams(&mut self, arrived: u64, lost: u32, owd_rise_us: u32) -> u64 {
            let sent = (arrived + u64::from(lost)) * 1250;
            self.rate.on_sent(sent as usize, self.now);
            self.now += 100 * MS;
            let r = report(arrived * 1250, arrived as u32, lost, owd_rise_us);
            self.rate.on_report(&r, self.now);
            self.rate.rate_bps()
        }

        /// `mbit` arrives for 0.3 s, and in the last 0.1 s the line drops datagrams without a
        /// queue. Returns the rate after that.
        fn policed(&mut self, mbit: u64) -> u64 {
            self.report(mbit, 0, 0);
            self.report(mbit, 0, 0);
            self.report(mbit, 100, 0)
        }

        /// How many busy clean reports of `mbit` leave the rate as it is, before one that
        /// changes it.
        fn held_for(&mut self, mbit: u64) -> u32 {
            let rate = self.rate.rate_bps();
            let mut reports = 0;
            while self.report(mbit, 0, 0) == rate {
                reports += 1;
                assert!(reports < 1_000, "held for ever");
            }
            reports
        }
    }

    /// `bps` times `factor`, as the rate rounds it.
    fn times(bps: u64, factor: f64) -> u64 {
        (bps as f64 * factor).round() as u64
    }

    #[test]
    fn policed_loss_sets_the_rate_just_below_what_arrived() {
        let mut p = Reported::climbed();
        assert_eq!(p.policed(150), 145_500_000);
        assert!(p.rate.is_full() && p.rate.is_found());
    }

    #[test]
    fn policed_loss_counts_far_below_the_rate_too() {
        let mut p = Reported::climbed();
        while p.rate.rate_bps() < 400_000_000 {
            p.report(p.rate.rate_bps() / 2_000_000 + 1, 0, 0);
        }
        // Less than half of the rate, so the path is not busy. But it is about as much as the
        // line ever carried.
        for _ in 0..2 {
            p.report(180, 0, 0);
        }
        assert_eq!(p.report(180, 100, 0), 174_600_000);
    }

    #[test]
    fn a_loss_burst_in_a_trickle_does_not_throw_the_path_down() {
        let mut p = Reported::climbed();
        let before = p.rate.rate_bps();
        for _ in 0..3 {
            assert_eq!(p.report(5, 0, 0), before);
        }
        let after = p.report(5, 30, 0);
        assert_eq!(after, times(before, 0.7));
        // No top: the next busy report raises the rate by 10 %.
        assert_eq!(p.report(140, 0, 0), times(after, 1.1));
    }

    #[test]
    fn a_loss_burst_in_steady_light_traffic_does_not_throw_the_path_down() {
        let mut p = Reported::climbed();
        while p.rate.rate_bps() < 309_000_000 {
            p.report(160, 0, 0);
        }
        // So long that the best speed of the last 10 s is the traffic itself.
        for _ in 0..110 {
            p.report(25, 0, 0);
        }
        let before = p.rate.rate_bps();
        let after = p.report(25, 12, 0);
        assert!(after >= times(before, 0.65), "{before} to {after}");
        // No top: the next busy report raises the rate by 10 %.
        assert_eq!(p.report(200, 0, 0), times(after, 1.1));
    }

    #[test]
    fn steady_random_loss_in_light_traffic_does_not_throw_the_path_down() {
        // With 2 % this fails: now and then a report loses ten datagrams itself, like a burst.
        const LOSS: f64 = 0.01;
        for seed in 1..=10 {
            let mut p = Reported::climbed();
            while p.rate.rate_bps() < 309_000_000 {
                p.report(160, 0, 0);
            }
            let mut random = seed;
            let (mut arrived, mut lowest) = (0, u64::MAX);
            // 60 s of 25 Mbit/s: 250 datagrams per report.
            for _ in 0..600 {
                let sent = (p.rate.rate_bps() / 10_000).min(2_500) / 10;
                let lost = (0..sent)
                    .filter(|_| FakeLine::noise(&mut random) < LOSS * 20_000.0)
                    .count() as u64;
                p.datagrams(sent - lost, lost as u32, 0);
                arrived += sent - lost;
                lowest = lowest.min(p.rate.rate_bps());
            }
            let carried = arrived as f64 / (600.0 * 250.0);
            assert!(
                carried >= 0.95 && lowest >= 50_000_000,
                "seed {seed}: {carried} carried, the lowest rate {lowest}"
            );
        }
    }

    #[test]
    fn one_lost_datagram_is_not_a_policed_line() {
        let mut p = Reported::climbed();
        let before = p.rate.rate_bps();
        // One of 51 is over 1 % of the report, but too few.
        for _ in 0..6 {
            p.report(5, 0, 0);
        }
        assert_eq!(p.report(5, 1, 0), before);
        assert!(p.rate.is_full());
    }

    #[test]
    fn after_a_policed_cut_the_rate_holds_then_probes_slowly() {
        let mut p = Reported::climbed();
        p.policed(150);
        // 3 s without a rise, then 2 % per report.
        assert_eq!(p.held_for(145), 29);
        assert_eq!(p.rate.rate_bps(), 148_410_000);
        assert_eq!(p.report(148, 0, 0), 151_378_200);
        // Not busy: no rise.
        assert_eq!(p.report(20, 0, 0), 151_378_200);
    }

    #[test]
    fn a_faster_line_gets_the_normal_rise_back() {
        let mut p = Reported::climbed();
        p.policed(150);
        p.held_for(145);
        // 160 arrives for 0.3 s: more than 1.05 times the 150 of the cut.
        for _ in 0..3 {
            p.report(160, 0, 0);
        }
        let before = p.rate.rate_bps();
        assert_eq!(p.report(160, 0, 0), times(before, 1.1));
    }

    #[test]
    fn the_hold_doubles_at_the_same_speed_up_to_24_s() {
        let mut p = Reported::climbed();
        for seconds in [3, 6, 12, 24, 24] {
            p.policed(150);
            assert_eq!(p.held_for(145), seconds * 10 - 1);
        }
        // Just below 1.1 times the last cut: still the same speed.
        while p.rate.rate_bps() < 200_000_000 {
            p.report(164, 0, 0);
        }
        p.policed(164);
        assert_eq!(p.held_for(145), 239);
        // At a higher speed it is 3 s again.
        while p.rate.rate_bps() < 250_000_000 {
            p.report(200, 0, 0);
        }
        p.policed(200);
        assert_eq!(p.held_for(190), 29);
    }

    #[test]
    fn loss_that_does_not_stop_is_not_taken_for_a_policer() {
        let mut p = Reported::climbed();
        // A radio link that loses datagrams at any speed: a cut, then four more in its hold.
        p.policed(150);
        for mbit in [142, 134, 127, 120] {
            let before = p.rate.rate_bps();
            assert!(p.report(mbit, 80, 0) < before);
        }
        // The next one counts as any full report: 0.9 times what it delivered, and no hold.
        assert_eq!(p.report(100, 80, 0), 90_000_000);
        assert_eq!(p.report(90, 0, 0), 99_000_000);
        // So for 10 s.
        for _ in 0..97 {
            p.report(40, 0, 0);
        }
        assert_eq!(p.report(90, 100, 0), 81_000_000);
        // Then policed loss counts again: 0.97 times the 73.3 Mbit/s of the last 0.3 s.
        assert_eq!(p.report(90, 100, 0), 71_133_333);
    }

    #[test]
    fn loss_from_before_a_cut_does_not_count_as_a_further_cut() {
        let mut p = Reported::climbed();
        p.policed(150);
        // Datagrams sent at the old rate: they lower the rate no more, but restart the hold.
        for _ in 0..8 {
            assert_eq!(p.report(150, 100, 0), 145_500_000);
        }
        assert_eq!(p.held_for(145), 29);
    }

    #[test]
    fn a_queue_drops_the_top() {
        let mut p = Reported::climbed();
        p.policed(150);
        // Full by delay in light traffic: the rate stays, but the hold is over.
        assert_eq!(p.report(20, 0, 6_000), 145_500_000);
        assert_eq!(p.report(145, 0, 0), 160_050_000);
        // Under load, with loss too: 0.9 times what arrived, and no hold.
        let mut p = Reported::climbed();
        p.policed(150);
        assert_eq!(p.report(140, 50, 6_000), 126_000_000);
        assert_eq!(p.report(120, 0, 0), 138_600_000);
    }

    #[test]
    fn fewer_than_ten_lost_datagrams_keep_the_normal_rule() {
        let t0 = Instant::now();
        let mut r = PathRate::new();
        r.on_sent(125_000, t0);
        // 9 of 100 lost, 9.1 Mbit/s delivered.
        r.on_report(&report(113_750, 91, 9, 0), t0 + 100 * MS);
        assert_eq!(r.rate_bps(), 8_190_000);
        // And no hold.
        r.on_sent(100_000, t0 + 100 * MS);
        r.on_report(&report(100_000, 80, 0, 0), t0 + 200 * MS);
        assert_eq!(r.rate_bps(), 9_009_000);
    }

    #[test]
    fn what_is_kept_of_the_reports_is_bounded() {
        let t0 = Instant::now();
        let mut r = PathRate::new();
        // 20 s of reports 1 ms apart, ever slower: the most that could pile up.
        for i in 0..20_000u64 {
            let now = t0 + MS * i as u32;
            r.on_sent(1_000, now);
            r.on_report(&report(40_000 - i, 10, 0, 0), now + MS);
        }
        assert!(r.delivered.reports.len() <= MAX_REPORTS);
        assert!(r.delivered.best.len() <= 101, "{}", r.delivered.best.len());
    }
}
