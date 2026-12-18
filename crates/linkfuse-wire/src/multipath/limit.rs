//! The delay limit of one path (0.8, traffic priority on): the server holds its downloads on a
//! path just under the line's speed while the queue in front of the line grows.
//!
//! The queue that makes a ping slow during a big download sits in the line or at the ISP, not
//! in the server. Putting interactive packets first cannot shorten it; only sending a little
//! below the line's speed can. The receiver's reports say how much the one-way delay rose
//! (`ReportInterval::owd_rise_us`): that is the signal.
//!
//! - Without a rise there is no limit: the path sends as fast as it can. A path whose sender
//!   is the bottleneck (the server's CPU) shows no rise, so it is never limited.
//! - A report of a busy interval whose delay rose by more than 5 ms sets the limit below the
//!   highest rate the path delivered over the last second (the peak): 0.9 times it, or less
//!   for a bigger rise, so the queue the rise shows drains in about one interval (at least
//!   half the peak). Each further such report cuts again from the lower of the limit and the
//!   peak.
//! - A busy report without a rise raises the limit by 8 %. So the limit climbs back when the
//!   delay falls, and swings just around the line's speed.
//! - Busy: the sender sent at least half of what the limit allowed (half of the delivered peak
//!   before there is a limit). A report of a quiet interval changes nothing, so the tail of a
//!   download, or a pause, never drags the limit down. Loss alone changes nothing either.
//!
//! The limit is a token bucket of 5 ms. Bulk packets wait for its tokens. Interactive packets
//! never wait for them while they stay within their own share: they take what they need and may
//! run the bucket up to 100 ms of the limit below zero, and bulk packets then wait until that is
//! paid back. Only interactive traffic that alone goes past that waits too.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::rate::{MIN_RATE_BPS, ReportInterval};
use super::scheduler::Class;
use crate::frame::MAX_DATAGRAM;

/// A report whose one-way delay rose by more than this shows a queue: the line is full.
pub const LIMIT_RISE_US: u32 = 5_000;

/// The limit after a rise, as a share of the delivered peak (or of the limit before): at most
/// this, lower for a bigger rise (`cut`).
const CUT: f64 = 0.9;

/// The deepest cut after one report, as a share of the delivered peak.
const DEEPEST_CUT: f64 = 0.5;

/// How much the limit rises per busy report without a rise.
const RISE: f64 = 1.08;

/// The interval was busy when the sender sent at least this share of the limit (or of the
/// delivered peak, before there is a limit).
const BUSY_SHARE: f64 = 0.5;

/// The delivered peak is the highest delivered rate over this long.
const PEAK_WINDOW: Duration = Duration::from_secs(1);

/// The most delivered rates kept for the peak. Reports come every 100 ms, so 10 cover it.
const PEAKS: usize = 32;

/// A report interval counts as at least this long. Two reports that arrive bunched would make
/// the second one's interval short and its delivered rate far too high.
const MIN_INTERVAL: Duration = Duration::from_millis(50);

/// A pause in sending longer than this ends the measurement. It starts again at the next send.
const IDLE: Duration = Duration::from_secs(1);

/// The bucket holds this much of the limit.
const BURST: Duration = Duration::from_millis(5);

/// Interactive packets may take the bucket this far below zero (as time at the limit).
const MAX_DEBT: Duration = Duration::from_millis(100);

/// Far above any line. It only keeps the arithmetic in range.
const MAX_LIMIT_BPS: u64 = 100_000_000_000;

/// The delay limit of one path. Feed it every packet sent on the path (`on_sent`) and every
/// report about the path (`on_report`); ask it when a packet may go (`ready_at`).
#[derive(Debug, Clone, Default)]
pub struct DelayLimit {
    /// In bits per second. `None`: no limit.
    limit: Option<u64>,
    /// The token bucket, in bytes, while there is a limit. Below zero after interactive
    /// packets (debt).
    tokens: f64,
    /// When `tokens` was last filled up.
    filled: Option<Instant>,
    /// Where the interval of the next report starts: the last report, or the first send after
    /// a pause. `None` before either.
    start: Option<Instant>,
    /// Bytes sent since `start`.
    sent: u64,
    last_sent: Option<Instant>,
    /// The delivered rate of each recent report, oldest first: (when, bits per second).
    delivered: VecDeque<(Instant, u64)>,
}

impl DelayLimit {
    /// A path with no limit.
    pub fn new() -> DelayLimit {
        DelayLimit::default()
    }

    /// The limit in bits per second. `None`: no limit.
    pub fn limit_bps(&self) -> Option<u64> {
        self.limit
    }

    /// Counts a packet of `bytes` sent on the path at `now`, paced or not. With a limit it
    /// takes its tokens: at most down to the debt floor.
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
        if let Some(speed) = self.speed() {
            self.fill(now);
            self.tokens = (self.tokens - bytes as f64).max(floor(speed));
        }
    }

    /// Takes the receiver's report about the path, received at `now`, as `SentLog::on_report`
    /// turned it into an interval. It covers the time since the report before, or since the
    /// first send after a pause. A report with no such time only starts the measurement.
    pub fn on_report(&mut self, r: &ReportInterval, now: Instant) {
        let interval = self
            .start
            .map_or(Duration::ZERO, |s| now.saturating_duration_since(s));
        let sent = std::mem::take(&mut self.sent);
        self.start = Some(now);
        if interval.is_zero() {
            return;
        }
        let secs = interval.max(MIN_INTERVAL).as_secs_f64();
        let peak = self.note_delivered(r.bytes as f64 * 8.0 / secs, now);
        let sent_bps = sent as f64 * 8.0 / secs;
        let rising = r.owd_rise_us > LIMIT_RISE_US;
        let new = match self.limit {
            None => {
                // Only a rise while this sender kept the path busy is its own queue.
                if !rising || peak <= 0.0 || sent_bps < BUSY_SHARE * peak {
                    return;
                }
                peak * cut(r.owd_rise_us, secs)
            }
            Some(limit) => {
                let limit = limit as f64;
                if sent_bps < BUSY_SHARE * limit {
                    return;
                }
                if rising {
                    limit.min(peak) * cut(r.owd_rise_us, secs)
                } else {
                    limit * RISE
                }
            }
        };
        self.set_limit(clamp(new), now);
    }

    /// When a packet of `len` bytes and `class` may go, from `now` on: `now` without a limit.
    /// A bulk packet needs its size in tokens; an interactive one only leaves the bucket at or
    /// above the debt floor.
    pub fn ready_at(&self, len: usize, class: Class, now: Instant) -> Instant {
        let Some(speed) = self.speed() else {
            return now;
        };
        let need = match class {
            Class::Bulk => (len as f64).min(burst(speed)),
            Class::Interactive => floor(speed) + len as f64,
        };
        let missing = need - self.tokens_at(speed, now);
        if missing <= 0.0 {
            return now;
        }
        // Rounded up, so the bucket is surely full enough then.
        let nanos = (missing / speed * 1e9).ceil() + 1.0;
        now.checked_add(Duration::from_nanos(nanos as u64))
            .unwrap_or(now)
    }

    /// The limit in bytes per second.
    fn speed(&self) -> Option<f64> {
        self.limit.map(|bps| bps as f64 / 8.0)
    }

    /// The tokens at `now`: those of the last fill and what came since, up to a full bucket.
    fn tokens_at(&self, speed: f64, now: Instant) -> f64 {
        let since = self
            .filled
            .map_or(0.0, |f| now.saturating_duration_since(f).as_secs_f64());
        (self.tokens + speed * since).min(burst(speed))
    }

    /// Fills the bucket for the time since the last fill.
    fn fill(&mut self, now: Instant) {
        if let Some(speed) = self.speed()
            && self.filled.is_none_or(|f| now > f)
        {
            self.tokens = self.tokens_at(speed, now);
            self.filled = Some(now);
        }
    }

    /// Notes the rate delivered in a report at `now`. Returns the peak: the highest of the
    /// last `PEAK_WINDOW`, this one included.
    fn note_delivered(&mut self, bps: f64, now: Instant) -> f64 {
        while self
            .delivered
            .front()
            .is_some_and(|&(at, _)| now.saturating_duration_since(at) > PEAK_WINDOW)
        {
            self.delivered.pop_front();
        }
        if self.delivered.len() >= PEAKS {
            self.delivered.pop_front();
        }
        // `as` saturates, and turns NaN into 0.
        self.delivered.push_back((now, bps.round() as u64));
        self.delivered
            .iter()
            .map(|&(_, bps)| bps)
            .max()
            .unwrap_or(0) as f64
    }

    /// Sets the limit at `now`. The bucket is filled at the old limit up to now; the first
    /// limit starts with a full bucket.
    fn set_limit(&mut self, limit: u64, now: Instant) {
        if self.limit.is_some() {
            self.fill(now);
        } else {
            self.tokens = f64::MAX;
            self.filled = Some(now);
        }
        self.limit = Some(limit);
        let speed = limit as f64 / 8.0;
        self.tokens = self.tokens.clamp(floor(speed), burst(speed));
    }
}

/// The most tokens a bucket at `speed` (bytes per second) holds: 5 ms of it, but at least one
/// whole datagram.
fn burst(speed: f64) -> f64 {
    (speed * BURST.as_secs_f64()).max(MAX_DATAGRAM as f64)
}

/// The lowest the tokens of a bucket at `speed` go: interactive packets may borrow this much.
fn floor(speed: f64) -> f64 {
    -speed * MAX_DEBT.as_secs_f64()
}

/// The limit after a rise of `rise_us` in an interval of `secs`, as a share of the delivered
/// peak: enough below it that the queue the rise shows drains in about one interval, but at
/// most `CUT` and at least `DEEPEST_CUT`.
fn cut(rise_us: u32, secs: f64) -> f64 {
    (1.0 - f64::from(rise_us) / 1e6 / secs).clamp(DEEPEST_CUT, CUT)
}

/// `bps` as a limit: rounded, and between `MIN_RATE_BPS` and `MAX_LIMIT_BPS`.
fn clamp(bps: f64) -> u64 {
    // `as` saturates, and turns NaN into 0.
    (bps.round() as u64).clamp(MIN_RATE_BPS, MAX_LIMIT_BPS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const STEP: Duration = Duration::from_millis(100);

    fn report(bytes: u64, owd_rise_us: u32) -> ReportInterval {
        ReportInterval {
            bytes,
            packets: u32::try_from(bytes / 1400).unwrap_or(u32::MAX),
            lost: 0,
            owd_rise_us,
        }
    }

    /// Sends `bytes` in one go at `now`, then the report of the interval comes `STEP` later.
    fn interval(l: &mut DelayLimit, now: Instant, bytes: u64, rise_us: u32) -> Instant {
        l.on_sent(usize::try_from(bytes).expect("fits"), now);
        let at = now + STEP;
        l.on_report(&report(bytes, rise_us), at);
        at
    }

    /// Bytes in `STEP` at `bps`.
    fn per_step(bps: u64) -> u64 {
        bps / 8 / 10
    }

    #[test]
    fn no_rise_means_no_limit() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        for _ in 0..100 {
            now = interval(&mut l, now, per_step(300_000_000), 0);
            // Up to 5 ms is not a rise.
            now = interval(&mut l, now, per_step(300_000_000), LIMIT_RISE_US);
        }
        assert_eq!(l.limit_bps(), None);
        for class in [Class::Bulk, Class::Interactive] {
            assert_eq!(l.ready_at(1400, class, now), now);
        }
    }

    #[test]
    fn a_rise_sets_the_limit_below_the_peak_and_it_climbs_back_when_the_delay_falls() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        // 200 Mbit/s, then 300 Mbit/s delivered: no rise yet.
        now = interval(&mut l, now, per_step(200_000_000), 0);
        now = interval(&mut l, now, per_step(300_000_000), 0);
        // A rise while 250 Mbit/s arrive: 0.9 times the peak of the last second.
        now = interval(&mut l, now, per_step(250_000_000), 8_000);
        assert_eq!(l.limit_bps(), Some(270_000_000));
        // The rise goes on while the sender keeps the limit busy: 10 % less each time.
        now = interval(&mut l, now, per_step(270_000_000), 9_000);
        assert_eq!(l.limit_bps(), Some(243_000_000));
        // The delay falls: 8 % more per busy report.
        now = interval(&mut l, now, per_step(243_000_000), 1_000);
        assert_eq!(l.limit_bps(), Some(262_440_000));
        let _ = interval(&mut l, now, per_step(262_440_000), 0);
        assert_eq!(l.limit_bps(), Some(283_435_200));
    }

    #[test]
    fn a_quiet_interval_changes_nothing() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(300_000_000), 0);
        // The tail of a download: little sent, the queue from before still there.
        now = interval(&mut l, now, 20_000, 30_000);
        assert_eq!(l.limit_bps(), None, "no limit from a quiet interval");
        now = interval(&mut l, now, per_step(300_000_000), 8_000);
        assert_eq!(l.limit_bps(), Some(270_000_000));
        // Quiet again, with or without a rise: the limit stays.
        now = interval(&mut l, now, 20_000, 30_000);
        now = interval(&mut l, now, 20_000, 0);
        assert_eq!(l.limit_bps(), Some(270_000_000));
        // A long pause, then a report: it only starts the measurement.
        now += Duration::from_secs(5);
        l.on_report(&report(1_000_000, 0), now);
        assert_eq!(l.limit_bps(), Some(270_000_000));
    }

    #[test]
    fn loss_alone_never_sets_or_lowers_a_limit() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        for _ in 0..20 {
            l.on_sent(3_750_000, now);
            now += STEP;
            let mut r = report(3_000_000, 0);
            r.lost = 500;
            l.on_report(&r, now);
        }
        assert_eq!(l.limit_bps(), None);
    }

    /// A line of fixed speed with a FIFO queue in front of it (the ISP's), 300 ms deep.
    struct Line {
        /// Bytes per second.
        speed: f64,
        buffer: f64,
        queue: f64,
    }

    impl Line {
        fn new(bps: u64) -> Line {
            let speed = bps as f64 / 8.0;
            Line {
                speed,
                buffer: speed * 0.3,
                queue: 0.0,
            }
        }

        /// The queue's delay now, in microseconds.
        fn delay_us(&self) -> f64 {
            self.queue / self.speed * 1e6
        }

        /// `sent` bytes go in over `dt`; returns what came out.
        fn step(&mut self, sent: f64, dt: Duration) -> f64 {
            self.queue = (self.queue + sent).min(self.buffer);
            let out = self.queue.min(self.speed * dt.as_secs_f64());
            self.queue -= out;
            out
        }
    }

    /// A greedy download through `line`, sent at most at `cpu` (the server's own limit), paced
    /// by `l`, for `secs`, in 1 ms steps, with a report every 100 ms. The report's rise is the
    /// queue delay at the one keep-alive of the interval. Returns, over the second half: the
    /// mean delivered rate, the mean queue delay in ms, and the lowest limit seen.
    fn download(
        l: &mut DelayLimit,
        line: &mut Line,
        t0: Instant,
        cpu: u64,
        secs: u64,
    ) -> (f64, f64, Option<u64>) {
        const PACKET: usize = 1400;
        let steps = secs * 1000;
        let cpu_per_ms = cpu as f64 / 8.0 / 1000.0;
        let mut since_report = 0.0;
        let (mut late_bytes, mut late_delay, mut late_steps) = (0.0, 0.0, 0u64);
        let mut lowest: Option<u64> = None;
        let mut sample = 0.0;
        let mut credit = 0.0;
        for i in 0..steps {
            let now = t0 + MS * u32::try_from(i).expect("fits");
            credit += cpu_per_ms;
            let mut sent = 0.0;
            while credit >= PACKET as f64 && l.ready_at(PACKET, Class::Bulk, now) <= now {
                l.on_sent(PACKET, now);
                credit -= PACKET as f64;
                sent += PACKET as f64;
            }
            // What the CPU could not send now is not saved up beyond one step.
            credit = credit.min(cpu_per_ms.max(PACKET as f64));
            let out = line.step(sent, MS);
            since_report += out;
            if i % 100 == 50 {
                sample = line.delay_us();
            }
            if i % 100 == 99 {
                l.on_report(&report(since_report as u64, sample as u32), now + MS);
                since_report = 0.0;
            }
            if i >= steps / 2 {
                late_bytes += out;
                late_delay += line.delay_us() / 1000.0;
                late_steps += 1;
                if let Some(limit) = l.limit_bps() {
                    lowest = Some(lowest.map_or(limit, |x| x.min(limit)));
                }
            }
        }
        let half = (secs as f64) / 2.0;
        (
            late_bytes * 8.0 / half,
            late_delay / late_steps as f64,
            lowest,
        )
    }

    #[test]
    fn a_full_line_keeps_its_speed_and_a_short_queue() {
        const LINE: u64 = 300_000_000;
        // Unlimited, a sender faster than the line fills its 300 ms queue.
        let mut off = Line::new(LINE);
        for _ in 0..3000 {
            off.step(LINE as f64 / 8.0 / 1000.0 * 1.5, MS);
        }
        assert!(
            off.delay_us() > 250_000.0,
            "the line's own queue: {}",
            off.delay_us()
        );
        // With the limit: at most 10 % slower than the line, and the queue stays short.
        let mut l = DelayLimit::new();
        let mut line = Line::new(LINE);
        let (rate, delay_ms, _) = download(&mut l, &mut line, Instant::now(), 2 * LINE, 6);
        assert!(rate >= LINE as f64 * 0.9, "delivered {rate} bit/s");
        assert!(delay_ms <= 5.0, "mean queue delay {delay_ms} ms");
    }

    #[test]
    fn a_cpu_limited_path_is_never_ratcheted_down() {
        // The line could take 300 Mbit/s; the server sends only 150. No queue, no limit.
        let mut l = DelayLimit::new();
        let mut line = Line::new(300_000_000);
        let (rate, delay_ms, lowest) = download(&mut l, &mut line, Instant::now(), 150_000_000, 4);
        assert_eq!(l.limit_bps(), None);
        assert_eq!(lowest, None);
        assert!(rate >= 140_000_000.0, "{rate}");
        assert!(delay_ms < 1.0, "{delay_ms}");

        // A limit from an earlier full line, 270 Mbit/s; now the CPU is the bottleneck at
        // 150: the limit never goes down.
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(300_000_000), 0);
        let _ = interval(&mut l, now, per_step(300_000_000), 8_000);
        assert_eq!(l.limit_bps(), Some(270_000_000));
        let mut line = Line::new(300_000_000);
        let (_, _, lowest) = download(&mut l, &mut line, now, 150_000_000, 4);
        assert!(lowest.is_some_and(|x| x >= 270_000_000), "{lowest:?}");
    }

    #[test]
    fn interactive_packets_pass_the_limit_within_their_own_share() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(10_000_000), 0);
        now = interval(&mut l, now, per_step(10_000_000), 8_000);
        // 9 Mbit/s: 1,125 bytes per ms; the bucket holds 5 ms.
        assert_eq!(l.limit_bps(), Some(9_000_000));
        // The bulk uses up the bucket.
        while l.ready_at(1400, Class::Bulk, now) <= now {
            l.on_sent(1400, now);
        }
        let bulk_at = l.ready_at(1400, Class::Bulk, now);
        assert!(bulk_at > now);
        // Interactive packets still go at once, up to 100 ms of the limit (112,500 bytes).
        let mut small = 0;
        while l.ready_at(100, Class::Interactive, now) <= now {
            l.on_sent(100, now);
            small += 1;
            assert!(small < 2_000, "interactive packets never wait");
        }
        assert!(
            (1_100..=1_130).contains(&small),
            "{small} interactive packets"
        );
        // Then they wait too, and bulk waits until the debt is paid.
        let later = l.ready_at(100, Class::Interactive, now);
        assert!(later > now && later <= now + MS, "{:?}", later - now);
        assert!(l.ready_at(1400, Class::Bulk, now) >= now + 100 * MS);
    }

    #[test]
    fn the_limit_never_goes_below_the_floor() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(1_000_000), 0);
        for _ in 0..100 {
            let bytes = l.limit_bps().map_or(per_step(1_000_000), per_step);
            now = interval(&mut l, now, bytes, 50_000);
        }
        assert_eq!(l.limit_bps(), Some(MIN_RATE_BPS));
    }

    #[test]
    fn bunched_reports_do_not_make_a_huge_peak() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(100_000_000), 0);
        // The next report arrives 1 ms after the one before: counted as 50 ms.
        l.on_sent(1_250_000, now);
        l.on_report(&report(1_250_000, 0), now + MS);
        now += MS;
        let _ = interval(&mut l, now, per_step(100_000_000), 8_000);
        // The peak is 1,250,000 bytes over 50 ms: 200 Mbit/s, not 10 Gbit/s.
        assert_eq!(l.limit_bps(), Some(180_000_000));
    }
}
