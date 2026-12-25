//! The delay limit of one path (0.8, traffic priority on): the server holds its downloads on a
//! path just under the line's speed while the queue in front of the line grows. From 0.9 the PC
//! does the same with its uploads. This text tells of a download; an upload is its mirror.
//!
//! The queue that makes a ping slow during a big download sits in the line or at the ISP, not
//! in the server. Putting interactive packets first cannot shorten it; only sending a little
//! below the line's speed can. The receiver's reports say how much the one-way delay of the
//! download direction rose (`ReportInterval::owd_rise_us`): that is the signal.
//!
//! - Without a rise there is no limit: the path sends as fast as it can. A path whose sender
//!   is the bottleneck (the server's CPU) shows no rise, so it is never limited.
//! - Two reports in a row of busy intervals whose delay rose by more than 5 ms set the limit
//!   below the highest rate the path delivered over the last second (the peak): by the share
//!   of the interval the rise takes, so the queue it shows drains in about one interval (at
//!   least 5 % less, at most half). One rising report alone (one late or noisy sample)
//!   changes nothing. A cut takes a while to show in the samples, so the next cut needs two
//!   rising reports again; it cuts from the lower of the limit and the peak.
//! - The limit never goes below its floor: 2 Mbit/s, or half the highest rate the path
//!   delivered over the last 10 s if that is more.
//! - A busy report without a rise raises the limit by 6 %. So the limit climbs back when the
//!   delay falls, and swings just around the line's speed.
//! - Busy: the sender sent at least half of what the limit allowed (half of the delivered peak
//!   before there is a limit). With a rise, half of the delivered peak is enough too: the limit
//!   may have climbed far above the line's speed, and a full line must still count. A report of a
//!   quiet interval doesn't change the limit, so the tail of a download, or a pause, never drags
//!   it down. Loss alone changes nothing either.
//!
//! The limit fails open:
//! - Three cuts in a row while the rise does not fall: the queue is not ours (someone else's
//!   traffic on the line, or jitter). The limit goes, and no new one comes for a second. Each
//!   time that happens again the wait doubles, up to 30 s. It starts at a second again once a
//!   limit has stayed for 10 s: then the cuts do help.
//! - No report for a second while the path sends (the receiver stopped reporting), or a pause
//!   of a second in sending: the limit goes. A new download starts without one.
//!
//! Jitter is not a queue. While there is a limit, a single late report (the ones right before and
//! after it are busy and not late) may be the line's jitter, or a short burst of other traffic.
//! Two of them within 3 s are jitter, of the lower of the two rises. The highest such rise of the last
//! minute (50 ms at most) then counts as no rise, and a cut is only as deep as the rise above it.
//!
//! The limit is a token bucket of 5 ms. Bulk packets wait for its tokens. Interactive packets
//! never wait for them while they stay within their own share: they take what they need and may
//! run the bucket up to 100 ms of the limit below zero, and bulk packets then wait until that is
//! paid back. Only interactive traffic that alone goes past that waits too.
//!
//! A sender that keeps few bulk packets waiting and drops the others does it with a `HeldQueue`,
//! which tells a burst from a queue that stays. It also says when packets wait (`on_held`). Then
//! the interval counts as busy, however little was sent: the sender wants more. And without a rise
//! the limit goes at once to 5 % under the peak, if that is more: the cut has drained its queue,
//! and the line did carry the peak. Else a call would lose packets until the limit has climbed
//! back. But not when packets always waited at a limit as high as the peak, and the delay then rose:
//! that sender fills the line itself, and its limit climbs by 6 % as above, so the queue stays
//! short.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::rate::ReportInterval;
use super::scheduler::Class;
use crate::frame::MAX_DATAGRAM;

/// A report whose one-way delay rose by more than this shows a queue: the line is full.
pub const LIMIT_RISE_US: u32 = 5_000;

/// The lowest limit, in bits per second (`DelayLimit` has a higher floor on a faster path).
pub const LIMIT_FLOOR_BPS: u64 = 2_000_000;

/// The floor's share of the highest rate delivered over `FLOOR_WINDOW`.
const FLOOR_SHARE: f64 = 0.5;

/// The window of the floor's highest delivered rate.
const FLOOR_WINDOW: Duration = Duration::from_secs(10);

/// The limit after a rise, as a share of the delivered peak (or of the limit before): at most
/// this, lower for a bigger rise (`cut`).
const CUT: f64 = 0.95;

/// The deepest cut after one report, as a share of the delivered peak.
const DEEPEST_CUT: f64 = 0.5;

/// How much the limit rises per busy report without a rise.
const RISE: f64 = 1.06;

/// The interval was busy when the sender sent at least this share of the limit (or of the
/// delivered peak, before there is a limit).
const BUSY_SHARE: f64 = 0.5;

/// The delivered peak is the highest delivered rate over this long.
const PEAK_WINDOW: Duration = Duration::from_secs(1);

/// The most delivered rates kept. Reports come every 100 ms, so 100 cover `FLOOR_WINDOW`.
const DELIVERED: usize = 128;

/// A report interval counts as at least this long. Two reports that arrive bunched would make
/// the second one's interval short and its delivered rate far too high.
const MIN_INTERVAL: Duration = Duration::from_millis(50);

/// A pause in sending longer than this ends the measurement and the limit. Both start again
/// at the next send.
const IDLE: Duration = Duration::from_secs(1);

/// A limit with no report for longer than this while the path sends goes.
const NO_REPORT: Duration = Duration::from_secs(1);

/// This many cuts in a row while the rise does not fall: the queue is not ours.
const NO_EFFECT_CUTS: u8 = 3;

/// After a limit went because the queue was not ours, no new one comes for this long. It
/// doubles with each such release, up to `MAX_RELEASE_HOLD`.
const RELEASE_HOLD: Duration = Duration::from_secs(1);

/// The longest time without a new limit after a release.
const MAX_RELEASE_HOLD: Duration = Duration::from_secs(30);

/// A limit that stayed this long helps: the next release holds for `RELEASE_HOLD` again.
const HELPS_AFTER: Duration = Duration::from_secs(10);

/// The line's jitter is learned again after this long without a higher late report.
const JITTER_WINDOW: Duration = Duration::from_secs(60);

/// Two single late reports within this long show the line's jitter.
const JITTER_PAIR: Duration = Duration::from_secs(3);

/// The most that counts as jitter, in microseconds.
const MAX_JITTER_US: u32 = 50_000;

/// The bucket holds this much of the limit.
const BURST: Duration = Duration::from_millis(5);

/// Interactive packets may take the bucket this far below zero (as time at the limit).
const MAX_DEBT: Duration = Duration::from_millis(100);

/// A `HeldQueue` stands when it was never shorter than allowed for this long.
const STANDS_AFTER: Duration = Duration::from_millis(100);

/// The most that a `HeldQueue` keeps, as time at the limit.
const LONGEST_HELD: Duration = Duration::from_millis(100);

/// Far above any line. It only keeps the arithmetic in range.
const MAX_LIMIT_BPS: u64 = 100_000_000_000;

/// What the last report showed.
#[derive(Debug, Clone, Copy, Default)]
enum LastReport {
    /// No rise.
    Quiet,
    /// A rise (in microseconds) right after a quiet report.
    Late(u32),
    /// A rise after another one, an interval that was not busy, or nothing yet.
    #[default]
    Rising,
}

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
    /// Bulk packets waited in a `HeldQueue` since `start` (`on_held`).
    held: bool,
    /// And the `HeldQueue` was empty once when packets came.
    emptied: bool,
    /// Packets always waited at a limit as high as the peak before the last cuts: the sender filled
    /// the line itself.
    filled_line: bool,
    last_sent: Option<Instant>,
    /// When the last report came.
    last_report: Option<Instant>,
    /// The delivered rate of each recent report, oldest first: (when, bits per second).
    delivered: VecDeque<(Instant, u64)>,
    /// The last busy report showed a rise.
    rising: bool,
    /// Cuts in a row (no busy report without a rise between them), and the rise at the first.
    cuts: u8,
    first_cut_rise: u32,
    /// No new limit before this (`RELEASE_HOLD`).
    hold_until: Option<Instant>,
    /// How long the last release held new limits off. `None`: the next one holds for
    /// `RELEASE_HOLD`.
    hold: Option<Duration>,
    /// When the limit came, while there is one.
    limited_since: Option<Instant>,
    last: LastReport,
    /// The last single late report: its rise in microseconds, and when it was known to be one.
    single: Option<(u32, Instant)>,
    /// The line's jitter in microseconds, and when it was measured.
    jitter: Option<(u32, Instant)>,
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

    /// True when the limit counts at `now`: there is one, and it is not stale.
    /// Without that, `ready_at` is always `now`.
    pub fn binds(&self, now: Instant) -> bool {
        self.limit.is_some() && !self.stale(now)
    }

    /// Counts a packet of `bytes` sent on the path at `now`, paced or not. With a limit it
    /// takes its tokens: at most down to the debt floor. After a pause, or without a report
    /// for too long, the limit goes first.
    pub fn on_sent(&mut self, bytes: usize, now: Instant) {
        let paused = self
            .last_sent
            .is_none_or(|t| now.saturating_duration_since(t) > IDLE);
        if paused {
            self.start = Some(now);
            self.sent = 0;
            self.held = false;
            self.emptied = false;
        }
        if paused || self.stale(now) {
            self.forget();
        }
        self.last_sent = Some(now);
        self.sent = self.sent.saturating_add(bytes as u64);
        if let Some(speed) = self.speed() {
            self.fill(now);
            self.tokens = (self.tokens - bytes as f64).max(floor(speed));
        }
    }

    /// Bulk packets wait for the limit in a `HeldQueue`: the sender wants more than it gives.
    /// `stood`: some waited already when the last ones came.
    pub fn on_held(&mut self, stood: bool) {
        self.held = true;
        self.emptied |= !stood;
    }

    /// Takes the receiver's report about the path, received at `now`, as `SentLog::on_report`
    /// turned it into an interval. It covers the time since the report before, or since the
    /// first send after a pause. A report with no such time only starts the measurement.
    pub fn on_report(&mut self, r: &ReportInterval, now: Instant) {
        let interval = self
            .start
            .map_or(Duration::ZERO, |s| now.saturating_duration_since(s));
        let sent = std::mem::take(&mut self.sent);
        let held = std::mem::take(&mut self.held);
        let stood = held && !std::mem::take(&mut self.emptied);
        self.start = Some(now);
        self.last_report = Some(now);
        if interval.is_zero() {
            return;
        }
        let secs = interval.max(MIN_INTERVAL).as_secs_f64();
        let peak = self.note_delivered(r.bytes as f64 * 8.0 / secs, now);
        let sent_bps = sent as f64 * 8.0 / secs;
        let jitter = self.jitter_us(now);
        let late = r.owd_rise_us > jitter.max(LIMIT_RISE_US);
        let busy = match self.limit.map(|limit| limit as f64) {
            None => peak > 0.0 && sent_bps >= BUSY_SHARE * peak,
            Some(limit) if late => peak > 0.0 && sent_bps >= BUSY_SHARE * limit.min(peak),
            Some(limit) => held || sent_bps >= BUSY_SHARE * limit,
        };
        if !busy {
            self.last = LastReport::Rising;
            return;
        }
        if !late {
            let last = std::mem::replace(&mut self.last, LastReport::Quiet);
            self.rising = false;
            self.cuts = 0;
            if let Some(limit) = self.limit {
                if let LastReport::Late(rise) = last {
                    self.note_single(rise, now);
                }
                let helps = |t| now.saturating_duration_since(t) >= HELPS_AFTER;
                if self.limited_since.is_some_and(helps) {
                    self.hold = None;
                }
                let back = if held && !self.filled_line { CUT * peak } else { 0.0 };
                self.set_limit(clamp((limit as f64 * RISE).max(back)), now);
            }
            return;
        }
        self.last = match self.last {
            LastReport::Quiet => LastReport::Late(r.owd_rise_us),
            LastReport::Late(_) | LastReport::Rising => LastReport::Rising,
        };
        // Only the second rise in a row cuts: one late sample is not a queue.
        if !std::mem::replace(&mut self.rising, true) {
            return;
        }
        if self.hold_until.is_some_and(|t| now < t) {
            return;
        }
        if self.cuts == 0 {
            self.first_cut_rise = r.owd_rise_us;
        }
        self.cuts = self.cuts.saturating_add(1);
        if self.cuts >= NO_EFFECT_CUTS && r.owd_rise_us >= self.first_cut_rise {
            // The cuts did not shorten the queue: it is someone else's.
            self.forget();
            let hold = self
                .hold
                .map_or(RELEASE_HOLD, |h| (h * 2).min(MAX_RELEASE_HOLD));
            self.hold = Some(hold);
            self.hold_until = now.checked_add(hold);
            return;
        }
        // Later cuts in a row show nothing: the first one may have made the packets wait.
        if self.cuts == 1 {
            self.filled_line = stood && self.limit.is_some_and(|limit| limit as f64 >= peak);
        }
        let from = self.limit.map_or(peak, |limit| (limit as f64).min(peak));
        let new = clamp(from * cut(r.owd_rise_us - jitter, secs)).max(self.floor_bps(now));
        self.set_limit(new, now);
        // The next cut needs two rising reports again: the samples lag the cut.
        self.rising = false;
    }

    /// When a packet of `len` bytes and `class` may go, from `now` on: `now` without a limit.
    /// A bulk packet needs its size in tokens; an interactive one only leaves the bucket at or
    /// above the debt floor.
    pub fn ready_at(&self, len: usize, class: Class, now: Instant) -> Instant {
        let Some(speed) = self.speed().filter(|_| !self.stale(now)) else {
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

    /// True when the limit has had no report for too long: it no longer counts.
    fn stale(&self, now: Instant) -> bool {
        self.limit.is_some()
            && self
                .last_report
                .is_none_or(|t| now.saturating_duration_since(t) > NO_REPORT)
    }

    /// Takes a single late report with a rise of `rise_us`, known to be one at `now`. The second
    /// within `JITTER_PAIR` sets the line's jitter to the lower of the two.
    fn note_single(&mut self, rise_us: u32, now: Instant) {
        let before = self
            .single
            .filter(|&(_, at)| now.saturating_duration_since(at) <= JITTER_PAIR);
        self.single = Some((rise_us, now));
        if let Some((other, _)) = before {
            let both = rise_us.min(other).min(MAX_JITTER_US);
            if both > self.jitter_us(now) {
                self.jitter = Some((both, now));
            }
        }
    }

    /// The line's jitter, as far as it is known at `now`.
    fn jitter_us(&self, now: Instant) -> u32 {
        self.jitter
            .filter(|&(_, at)| now.saturating_duration_since(at) < JITTER_WINDOW)
            .map_or(0, |(us, _)| us)
    }

    /// Drops the limit and what led to it. The delivered rates and the jitter stay: they are
    /// measurements.
    fn forget(&mut self) {
        self.limit = None;
        self.limited_since = None;
        self.tokens = 0.0;
        self.filled = None;
        self.rising = false;
        self.cuts = 0;
        self.filled_line = false;
    }

    /// The lowest limit at `now`: `LIMIT_FLOOR_BPS`, or half the highest rate delivered over
    /// the last 10 s if that is more.
    fn floor_bps(&self, now: Instant) -> u64 {
        let highest = self
            .delivered
            .iter()
            .filter(|&&(at, _)| now.saturating_duration_since(at) <= FLOOR_WINDOW)
            .map(|&(_, bps)| bps)
            .max()
            .unwrap_or(0);
        clamp(highest as f64 * FLOOR_SHARE).max(LIMIT_FLOOR_BPS)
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
            .is_some_and(|&(at, _)| now.saturating_duration_since(at) > FLOOR_WINDOW)
        {
            self.delivered.pop_front();
        }
        if self.delivered.len() >= DELIVERED {
            self.delivered.pop_front();
        }
        // `as` saturates, and turns NaN into 0.
        self.delivered.push_back((now, bps.round() as u64));
        self.delivered
            .iter()
            .filter(|&&(at, _)| now.saturating_duration_since(at) <= PEAK_WINDOW)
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
            self.limited_since = Some(now);
        }
        self.limit = Some(limit);
        let speed = limit as f64 / 8.0;
        self.tokens = self.tokens.clamp(floor(speed), burst(speed));
    }
}

/// The bulk packets that wait for a limit, as their sender counts them, and how many of them must
/// go. It is CoDel's idea: a queue that empties again before the next packets come is a burst (a
/// frame of a video call), and dropping it would break the call. A queue that was longer than
/// allowed for 100 ms without a break only makes every packet late. Then the part that stood all
/// that time is dropped, not the burst on top of it, so TCP sees the full line. More than 100 ms
/// at the limit never waits.
#[derive(Debug, Clone, Default)]
pub struct HeldQueue {
    /// Since when more than allowed waits.
    since: Option<Instant>,
    /// The least that waited since then, in bytes.
    least: usize,
}

impl HeldQueue {
    /// How many bytes must be dropped at `now`. `waiting` bytes wait, `new` of them only now;
    /// what may go now has gone. `allowed` bytes may stay, and always one packet.
    pub fn excess(&mut self, waiting: usize, new: usize, limit_bps: u64, allowed: usize, now: Instant) -> usize {
        let allowed = allowed.max(MAX_DATAGRAM);
        let most = (limit_bps as f64 / 8.0 * LONGEST_HELD.as_secs_f64()) as usize;
        let before = waiting.saturating_sub(new);
        let too_many = waiting.saturating_sub(most.max(MAX_DATAGRAM));
        if before <= allowed {
            self.since = None;
            return too_many;
        }
        let since = *self.since.get_or_insert_with(|| {
            self.least = before;
            now
        });
        self.least = self.least.min(before);
        if now.saturating_duration_since(since) < STANDS_AFTER {
            return too_many;
        }
        self.since = None;
        too_many.max(self.least.saturating_sub(allowed))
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

/// `bps` as a limit: rounded, and between `LIMIT_FLOOR_BPS` and `MAX_LIMIT_BPS`.
fn clamp(bps: f64) -> u64 {
    // `as` saturates, and turns NaN into 0.
    (bps.round() as u64).clamp(LIMIT_FLOOR_BPS, MAX_LIMIT_BPS)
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
            span: None,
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

    /// Two reports in a row of 300 Mbit/s with a rise of 10 ms: a limit of 270 Mbit/s (the
    /// rise takes a tenth of the interval).
    fn limited(l: &mut DelayLimit, mut now: Instant) -> Instant {
        now = interval(l, now, per_step(300_000_000), 10_000);
        now = interval(l, now, per_step(300_000_000), 10_000);
        assert_eq!(l.limit_bps(), Some(270_000_000));
        now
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
    fn one_rising_report_alone_never_cuts() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        // A rise every other report (jitter, one late sample): never two in a row.
        for _ in 0..50 {
            now = interval(&mut l, now, per_step(300_000_000), 20_000);
            now = interval(&mut l, now, per_step(300_000_000), 0);
        }
        assert_eq!(l.limit_bps(), None);
        // Two in a row cut.
        let _ = limited(&mut l, now);
    }

    #[test]
    fn a_rise_sets_the_limit_below_the_peak_and_it_climbs_back_when_the_delay_falls() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        // 200 Mbit/s, then 300 Mbit/s delivered: no rise yet.
        now = interval(&mut l, now, per_step(200_000_000), 0);
        now = interval(&mut l, now, per_step(300_000_000), 0);
        // A rise of 8 ms while 250 Mbit/s arrive, twice: 0.92 times the peak of the last
        // second.
        now = interval(&mut l, now, per_step(250_000_000), 8_000);
        assert_eq!(l.limit_bps(), None, "one rise is not enough");
        now = interval(&mut l, now, per_step(250_000_000), 8_000);
        assert_eq!(l.limit_bps(), Some(276_000_000));
        // The rise goes on while the sender keeps the limit busy: the next cut also needs two
        // rising reports. A rise of 6 ms cuts 6 %.
        now = interval(&mut l, now, per_step(276_000_000), 6_000);
        assert_eq!(l.limit_bps(), Some(276_000_000));
        now = interval(&mut l, now, per_step(276_000_000), 6_000);
        assert_eq!(l.limit_bps(), Some(259_440_000));
        // The delay falls: 6 % more per busy report.
        now = interval(&mut l, now, per_step(259_440_000), 1_000);
        assert_eq!(l.limit_bps(), Some(275_006_400));
        let _ = interval(&mut l, now, per_step(275_006_400), 0);
        assert_eq!(l.limit_bps(), Some(291_506_784));
    }

    /// After a deep cut the line's queue is gone, and what waits here would be dropped.
    #[test]
    fn a_limit_that_holds_packets_back_returns_at_once_after_a_cut() {
        for (held, limit) in [(false, 106_000_000), (true, 190_000_000)] {
            let mut l = DelayLimit::new();
            let mut now = Instant::now();
            for _ in 0..2 {
                now = interval(&mut l, now, per_step(200_000_000), 50_000);
            }
            assert_eq!(l.limit_bps(), Some(100_000_000));
            if held {
                l.on_held(true);
            }
            interval(&mut l, now, per_step(100_000_000), 0);
            assert_eq!(l.limit_bps(), Some(limit), "held {held}");
        }
    }

    /// Packets always waited while the delay rose: the upload filled the line itself, and the
    /// limit climbs as before. Bursts that are gone before the next ones did not.
    #[test]
    fn a_queue_that_stood_before_a_cut_does_not_bring_the_limit_back_at_once() {
        for (waits, limit) in [([true, true], 106_000_000), ([true, false], 190_000_000)] {
            let mut l = DelayLimit::new();
            let mut now = Instant::now();
            for _ in 0..2 {
                now = interval(&mut l, now, per_step(200_000_000), 50_000);
            }
            for _ in 0..2 {
                l.on_held(true);
                now = interval(&mut l, now, per_step(190_000_000), 0);
            }
            assert_eq!(l.limit_bps(), Some(201_400_000), "above the peak");
            for _ in 0..2 {
                waits.iter().for_each(|&stood| l.on_held(stood));
                now = interval(&mut l, now, per_step(200_000_000), 50_000);
            }
            assert_eq!(l.limit_bps(), Some(100_000_000));
            l.on_held(true);
            interval(&mut l, now, per_step(100_000_000), 0);
            assert_eq!(l.limit_bps(), Some(limit), "{waits:?}");
        }
    }

    /// A limit that a cut put under a call's own rate makes its packets wait. That does not show
    /// that the call fills the line.
    #[test]
    fn a_second_cut_in_one_delay_still_lets_the_limit_come_back_at_once() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        for _ in 0..4 {
            l.on_held(true);
            now = interval(&mut l, now, per_step(200_000_000), 30_000);
        }
        assert_eq!(l.limit_bps(), Some(100_000_000), "two cuts");
        l.on_held(true);
        interval(&mut l, now, per_step(100_000_000), 0);
        assert_eq!(l.limit_bps(), Some(190_000_000));
    }

    /// A sender whose packets wait for the limit wants more, however little of them went.
    #[test]
    fn a_limit_that_holds_packets_back_rises_also_when_little_was_sent() {
        let mut l = DelayLimit::new();
        let mut now = limited(&mut l, Instant::now());
        // The peak is over a second old after these.
        for _ in 0..11 {
            now = interval(&mut l, now, 20_000, 0);
        }
        assert_eq!(l.limit_bps(), Some(270_000_000), "nothing waited");
        for limit in [286_200_000, 303_372_000] {
            l.on_held(true);
            now = interval(&mut l, now, 20_000, 0);
            assert_eq!(l.limit_bps(), Some(limit));
        }
        // It counts for its own interval only.
        let _ = interval(&mut l, now, 20_000, 0);
        assert_eq!(l.limit_bps(), Some(303_372_000));
    }

    /// 8 Mbit/s: 1,000 bytes are 1 ms.
    const HELD_BPS: u64 = 8_000_000;
    const ALLOWED: usize = 10_000;

    #[test]
    fn a_burst_that_is_gone_before_the_next_one_is_never_dropped() {
        let mut q = HeldQueue::default();
        let t0 = Instant::now();
        // 32,000 bytes each 40 ms: they are gone after 32 ms.
        for t in 0..4_000u32 {
            let came = if t % 40 == 0 { 32_000 } else { 0 };
            let waiting = 32_000usize.saturating_sub((t % 40) as usize * 1_000);
            assert_eq!(q.excess(waiting, came, HELD_BPS, ALLOWED, t0 + MS * t), 0, "at {t} ms");
        }
    }

    #[test]
    fn what_stands_for_100_ms_is_dropped_but_not_the_burst_on_top() {
        let mut q = HeldQueue::default();
        let t0 = Instant::now();
        // 25,000 bytes always wait, and each 20 ms 20,000 more come for a moment.
        for t in (0..100u32).step_by(20) {
            assert_eq!(q.excess(45_000, 20_000, HELD_BPS, ALLOWED, t0 + MS * t), 0, "at {t} ms");
        }
        assert_eq!(q.excess(45_000, 20_000, HELD_BPS, ALLOWED, t0 + MS * 100), 15_000);
        // The next 100 ms count anew.
        for t in (120..220u32).step_by(20) {
            assert_eq!(q.excess(45_000, 20_000, HELD_BPS, ALLOWED, t0 + MS * t), 0, "at {t} ms");
        }
        assert_eq!(q.excess(45_000, 20_000, HELD_BPS, ALLOWED, t0 + MS * 220), 15_000);
    }

    /// The limit rises while the queue stands, and what may stay with it.
    #[test]
    fn a_queue_that_is_short_for_the_new_limit_is_not_dropped() {
        let mut q = HeldQueue::default();
        let t0 = Instant::now();
        for (t, waiting) in [(0, 11_000), (50, 25_000)] {
            assert_eq!(q.excess(waiting, 0, HELD_BPS, ALLOWED, t0 + MS * t), 0);
        }
        assert_eq!(q.excess(25_000, 0, 2 * HELD_BPS, 2 * ALLOWED, t0 + MS * 100), 0);
    }

    #[test]
    fn never_more_than_100_ms_waits_and_one_packet_always_may() {
        let mut q = HeldQueue::default();
        let now = Instant::now();
        assert_eq!(q.excess(130_000, 130_000, HELD_BPS, ALLOWED, now), 30_000);
        // At a very low limit all of this is less than a packet.
        for t in 0..1_000u32 {
            assert_eq!(q.excess(MAX_DATAGRAM, 0, 80_000, 100, now + MS * t), 0);
        }
    }

    #[test]
    fn a_quiet_interval_changes_nothing() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(300_000_000), 0);
        // The tail of a download: little sent, the queue from before still there.
        now = interval(&mut l, now, 20_000, 30_000);
        now = interval(&mut l, now, 20_000, 30_000);
        assert_eq!(l.limit_bps(), None, "no limit from quiet intervals");
        now = limited(&mut l, now);
        // Quiet again, with or without a rise: the limit stays.
        now = interval(&mut l, now, 20_000, 30_000);
        now = interval(&mut l, now, 20_000, 0);
        assert_eq!(l.limit_bps(), Some(270_000_000));
        // A quiet report between two rising ones neither counts as a fall nor breaks the pair.
        now = interval(&mut l, now, per_step(270_000_000), 0);
        assert_eq!(l.limit_bps(), Some(286_200_000));
        now = interval(&mut l, now, per_step(286_200_000), 10_000);
        now = interval(&mut l, now, 20_000, 0);
        let _ = interval(&mut l, now, per_step(286_200_000), 10_000);
        assert_eq!(l.limit_bps(), Some(257_580_000));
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

    #[test]
    fn reports_that_stop_while_the_path_sends_end_the_limit() {
        let mut l = DelayLimit::new();
        let mut now = limited(&mut l, Instant::now());
        // The receiver stops reporting (a download below its threshold, lost reports) while
        // the path sends more than the limit: the limit holds for a second, then the path
        // sends freely.
        let last_report = now;
        while now < last_report + Duration::from_millis(900) {
            l.on_sent(200_000, now);
            now += 5 * MS;
        }
        assert_eq!(l.limit_bps(), Some(270_000_000));
        assert!(l.ready_at(1400, Class::Bulk, now) > now, "still held");
        while now <= last_report + Duration::from_millis(1100) {
            l.on_sent(200_000, now);
            now += 5 * MS;
        }
        assert_eq!(l.limit_bps(), None);
        for _ in 0..1000 {
            assert_eq!(l.ready_at(1400, Class::Bulk, now), now);
            l.on_sent(1400, now);
        }
        // Without a send meanwhile, the stale limit holds nothing either.
        let mut l = DelayLimit::new();
        let now = limited(&mut l, Instant::now());
        assert!(l.binds(now));
        let later = now + Duration::from_millis(1100);
        assert_eq!(l.ready_at(1_000_000, Class::Bulk, later), later);
        assert!(!l.binds(later), "stale: it no longer counts");
        assert!(!DelayLimit::new().binds(now));
    }

    #[test]
    fn a_new_download_after_a_pause_starts_unlimited() {
        let mut l = DelayLimit::new();
        let now = limited(&mut l, Instant::now());
        // Nothing sent for more than a second; the receiver's last reports came meanwhile.
        let later = now + Duration::from_millis(1500);
        l.on_report(&report(0, 0), now + Duration::from_millis(500));
        l.on_report(&report(0, 0), later - MS);
        l.on_sent(1400, later);
        assert_eq!(l.limit_bps(), None);
        for _ in 0..1000 {
            assert_eq!(l.ready_at(1400, Class::Bulk, later), later);
            l.on_sent(1400, later);
        }
    }

    #[test]
    fn a_queue_that_is_not_ours_releases_the_limit() {
        // Someone else's traffic keeps a queue of 30 ms on the line. Our cuts do not shorten
        // it: after three cuts without the rise falling, the limit goes.
        let mut l = DelayLimit::new();
        let t0 = Instant::now();
        let mut now = t0;
        let mut limited_reports = 0;
        let mut lowest = u64::MAX;
        let mut released_after = None;
        for i in 0..50 {
            let bytes = l.limit_bps().map_or(per_step(100_000_000), per_step);
            now = interval(&mut l, now, bytes, 30_000);
            if let Some(limit) = l.limit_bps() {
                limited_reports += 1;
                lowest = lowest.min(limit);
            } else if limited_reports > 0 && released_after.is_none() {
                released_after = Some(i);
            }
        }
        assert!(
            released_after.is_some_and(|i| i <= 5),
            "released after {released_after:?}"
        );
        // At most half of the time limited, and never below half the delivered peak.
        assert!(
            limited_reports <= 25,
            "{limited_reports} of 50 reports limited"
        );
        assert!(lowest >= 50_000_000, "{lowest}");
    }

    #[test]
    fn a_shrinking_queue_keeps_its_limit() {
        // Our own queue: each cut shortens it, so the cuts go on.
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(100_000_000), 0);
        for rise in [40_000, 35_000, 30_000, 25_000, 20_000, 15_000, 10_000] {
            let bytes = l.limit_bps().map_or(per_step(100_000_000), per_step);
            now = interval(&mut l, now, bytes, rise);
        }
        let limit = l.limit_bps().expect("a limit");
        assert!(limit < 80_000_000, "{limit}");
    }

    #[test]
    fn the_limit_never_goes_below_its_floor() {
        // Half the highest rate delivered over the last 10 s.
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(100_000_000), 0);
        for i in 0..20 {
            let bytes = l.limit_bps().map_or(per_step(100_000_000), per_step);
            now = interval(&mut l, now, bytes, 60_000 - i * 1_000);
        }
        assert_eq!(l.limit_bps(), Some(50_000_000));
        // And at least 2 Mbit/s.
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(1_000_000), 0);
        for i in 0..20 {
            let bytes = l.limit_bps().map_or(per_step(1_000_000), per_step);
            now = interval(&mut l, now, bytes, 60_000 - i * 1_000);
        }
        assert_eq!(l.limit_bps(), Some(LIMIT_FLOOR_BPS));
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

    thread_local! {
        /// Where `download` starts its noise. Each test runs on a thread of its own.
        static SEED: std::cell::Cell<u64> = const { std::cell::Cell::new(0x9E37_79B9_7F4A_7C15) };
    }

    /// A small random number source for the tests (xorshift).
    struct Noise(u64);

    impl Noise {
        /// A number in `0..1`.
        fn next(&mut self) -> f64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    /// A greedy download through `line`, sent at most at `cpu` (the server's own limit), paced
    /// by `l`, for `secs`, in 1 ms steps, with a report every 100 ms. The report's rise is the
    /// queue delay just before the report (the receiver reports when a sample comes), plus up
    /// to `jitter_us` of noise (the lowest noise is 0, as the receiver's base). Returns, over
    /// the second half: the mean delivered rate, the mean queue delay in ms, and the lowest
    /// limit seen.
    fn download(
        l: &mut DelayLimit,
        line: &mut Line,
        t0: Instant,
        cpu: u64,
        secs: u64,
        jitter_us: f64,
    ) -> (f64, f64, Option<u64>) {
        const PACKET: usize = 1400;
        let steps = secs * 1000;
        let cpu_per_ms = cpu as f64 / 8.0 / 1000.0;
        let mut noise = Noise(SEED.get());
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
            if i % 100 == 99 {
                sample = line.delay_us() + noise.next() * jitter_us;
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
        let (rate, delay_ms, _) = download(&mut l, &mut line, Instant::now(), 2 * LINE, 6, 0.0);
        assert!(rate >= LINE as f64 * 0.9, "delivered {rate} bit/s");
        assert!(delay_ms <= 5.0, "mean queue delay {delay_ms} ms");
    }

    #[test]
    fn a_jittery_line_keeps_its_speed() {
        // Each sample has up to 10 ms of noise, more than the 5 ms that counts as a rise.
        const LINE: u64 = 300_000_000;
        let mut l = DelayLimit::new();
        let mut line = Line::new(LINE);
        let (rate, delay_ms, _) =
            download(&mut l, &mut line, Instant::now(), 2 * LINE, 60, 10_000.0);
        assert!(rate >= LINE as f64 * 0.9, "delivered {rate} bit/s");
        assert!(delay_ms <= 30.0, "mean queue delay {delay_ms} ms");
    }

    /// A minute of download with jitter, on lines of 30, 100 and 300 Mbit/s: at least `share`
    /// of the line. The sender is faster than the line, so the queue is our own too. Returns
    /// the highest mean queue delay, in ms. `seeds` runs with different noise per line.
    fn jitter_costs_little(jitter_ms: f64, share: f64, seeds: u64) -> f64 {
        let mut worst = 0.0_f64;
        for bps in [30_000_000, 100_000_000, 300_000_000] {
            for seed in 1..=seeds {
                SEED.set(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let (mut l, mut line) = (DelayLimit::new(), Line::new(bps));
                let t0 = Instant::now();
                let (rate, delay_ms, _) =
                    download(&mut l, &mut line, t0, 2 * bps, 60, jitter_ms * 1000.0);
                let got = rate / bps as f64;
                println!("0-{jitter_ms} ms, {bps} bit/s, seed {seed}: {got:.3}, {delay_ms:.1} ms");
                assert!(
                    got >= share,
                    "0-{jitter_ms} ms at {bps} bit/s, seed {seed}: {got:.3} of the line"
                );
                worst = worst.max(delay_ms);
            }
        }
        worst
    }

    #[test]
    fn jitter_up_to_10_ms_costs_at_most_a_tenth() {
        let delay_ms = jitter_costs_little(10.0, 0.9, 4);
        assert!(delay_ms <= 30.0, "mean queue delay {delay_ms} ms");
    }

    #[test]
    fn jitter_up_to_20_ms_costs_little_and_our_own_queue_stays_short() {
        let delay_ms = jitter_costs_little(20.0, 0.85, 4);
        assert!(delay_ms <= 30.0, "mean queue delay {delay_ms} ms");
    }

    /// With more jitter the limit may go for up to 30 s at a time, and our own queue with it:
    /// the speed comes first.
    #[test]
    fn jitter_up_to_30_and_50_ms_costs_little_speed() {
        jitter_costs_little(30.0, 0.85, 4);
        jitter_costs_little(50.0, 0.85, 4);
    }

    #[test]
    fn jitter_on_a_path_that_is_not_full_costs_little() {
        // The line could take 300 Mbit/s; the server sends only 150. The jitter is all there is.
        for jitter_ms in [10.0, 20.0, 30.0, 50.0] {
            let (mut l, mut line) = (DelayLimit::new(), Line::new(300_000_000));
            let t0 = Instant::now();
            let (rate, _, _) =
                download(&mut l, &mut line, t0, 150_000_000, 60, jitter_ms * 1000.0);
            println!("0-{jitter_ms} ms: {:.3} of the sender's speed", rate / 150e6);
            assert!(rate >= 0.85 * 150e6, "0-{jitter_ms} ms: {rate} bit/s");
        }
    }

    #[test]
    fn the_jitter_is_forgotten_after_a_minute() {
        let mut l = DelayLimit::new();
        let mut now = limited(&mut l, Instant::now());
        let busy = |l: &DelayLimit| l.limit_bps().map_or(per_step(300_000_000), per_step);
        // Two single late reports: jitter of 20 ms, the lower one.
        for rise in [0, 20_000, 0, 35_000, 0] {
            let bytes = busy(&l);
            now = interval(&mut l, now, bytes, rise);
        }
        // So 20 ms no longer counts as a rise, and the limit goes up.
        let before = l.limit_bps();
        for _ in 0..4 {
            let bytes = busy(&l);
            now = interval(&mut l, now, bytes, 20_000);
        }
        assert!(l.limit_bps() > before);
        // A cut is as deep as the rise above the jitter: 30 ms cuts 10 %.
        let before = l.limit_bps().expect("a limit");
        for _ in 0..2 {
            now = interval(&mut l, now, per_step(before), 30_000);
        }
        let after = l.limit_bps().expect("a limit");
        assert!((after as f64 / before as f64 - 0.9).abs() < 0.01, "{before} to {after}");
        // The next download knows it, but not the one after a minute: 20 ms is a rise again.
        for (pause, limited) in [(2, false), (61, true)] {
            now += Duration::from_secs(pause);
            for _ in 0..4 {
                now = interval(&mut l, now, per_step(300_000_000), 20_000);
            }
            assert_eq!(l.limit_bps().is_some(), limited, "after {pause} s");
        }
    }

    #[test]
    fn a_full_line_is_seen_also_below_half_the_limit() {
        // A minute-long download at the line's 100 Mbit/s, without a rise: the limit climbs past
        // twice that.
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        for _ in 0..2 {
            now = interval(&mut l, now, per_step(100_000_000), 10_000);
        }
        for _ in 0..60 {
            now = interval(&mut l, now, per_step(100_000_000), 0);
        }
        let high = l.limit_bps().expect("a limit");
        assert!(high > 200_000_000, "{high}");
        // Now the line is full, and the queue is 90 ms long.
        for _ in 0..4 {
            now = interval(&mut l, now, per_step(100_000_000), 90_000);
        }
        let after = l.limit_bps().expect("a limit");
        assert!(after < 100_000_000, "{high} to {after}");
    }

    #[test]
    fn a_burst_before_a_pause_is_not_jitter() {
        let mut l = DelayLimit::new();
        let mut now = limited(&mut l, Instant::now());
        // Twice: no rise, a burst, four reports that are not busy, then no rise again.
        for _ in 0..2 {
            for (share, rise) in [(1, 0), (1, 40_000), (50, 0), (50, 0), (50, 0), (50, 0), (1, 0)] {
                let bytes = per_step(l.limit_bps().expect("a limit")) / share;
                now = interval(&mut l, now, bytes, rise);
            }
        }
        // And one burst alone, right between two reports without a rise.
        now += Duration::from_millis(500);
        for rise in [0, 40_000, 0] {
            let bytes = per_step(l.limit_bps().expect("a limit"));
            now = interval(&mut l, now, bytes, rise);
        }
        assert_eq!(l.jitter_us(now), 0);
        // A queue of 39 ms is a queue.
        let before = l.limit_bps().expect("a limit");
        for _ in 0..2 {
            now = interval(&mut l, now, per_step(before), 39_000);
        }
        let after = l.limit_bps().expect("a limit");
        assert!(after < before, "{before} to {after}");
    }

    /// A download over a clean line, for a minute, by a sender that grows until the delay
    /// rises: `growth` times as fast every 100 ms, until what waits (for the limit and in the line) takes
    /// 90 ms, then a twentieth less. With `bursts`, web pages come too, past the limit: at least
    /// that long apart (in ms, and up to 4 s more), as much as the line carries in 10 to 20 ms.
    /// Returns the share of the line's speed
    /// (pages included) and the mean queue in ms, over the second half, and the highest jitter
    /// learned.
    fn growing_download(bps: u64, growth: f64, bursts: Option<u32>, seed: u64) -> (f64, f64, u32) {
        const PACKET: usize = 1400;
        const STEPS: u32 = 60_000;
        let (mut l, mut line) = (DelayLimit::new(), Line::new(bps));
        let mut noise = Noise(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let t0 = Instant::now();
        // The sender's speed in bytes per ms.
        let mut speed = line.speed * 0.9 / 1000.0;
        let mut waiting = 0.0;
        let mut was_late = false;
        let (mut since_report, mut late_bytes, mut late_delay) = (0.0, 0.0, 0.0);
        let mut next_burst = 1000;
        let mut learned = 0;
        for i in 0..STEPS {
            let now = t0 + MS * i;
            waiting += speed;
            let mut sent = 0.0;
            while waiting >= PACKET as f64 && l.ready_at(PACKET, Class::Bulk, now) <= now {
                l.on_sent(PACKET, now);
                waiting -= PACKET as f64;
                sent += PACKET as f64;
            }
            if let Some(apart) = bursts
                && i == next_burst
            {
                let page = line.speed * (0.010 + 0.010 * noise.next());
                l.on_sent(page as usize, now);
                sent += page;
                next_burst += apart + (noise.next() * 4000.0) as u32;
            }
            let out = line.step(sent, MS);
            since_report += out;
            if i % 100 == 99 {
                // Once for each time it gets late: what waits needs time to go.
                let late = (waiting + line.queue) / line.speed > 0.09;
                speed *= match (late, was_late) {
                    (true, false) => 0.95,
                    (true, true) => 1.0,
                    (false, _) => growth,
                };
                was_late = late;
                l.on_report(&report(since_report as u64, line.delay_us() as u32), now + MS);
                since_report = 0.0;
                learned = learned.max(l.jitter_us(now + MS));
            }
            if i >= STEPS / 2 {
                late_bytes += out;
                late_delay += line.delay_us() / 1000.0;
            }
        }
        let half = f64::from(STEPS) / 2.0;
        let share = late_bytes / (line.speed * half / 1000.0);
        let delay_ms = late_delay / half;
        println!(
            "growing, {bps} bit/s, by {growth}, bursts {bursts:?}, seed {seed}: {share:.3}, \
             {delay_ms:.1} ms, jitter {learned} us"
        );
        (share, delay_ms, learned)
    }

    #[test]
    fn a_long_download_on_a_clean_line_keeps_the_queue_short() {
        for bps in [100_000_000, 300_000_000] {
            for growth in [1.002, 1.005, 1.01, 1.02] {
                let (share, delay_ms, _) = growing_download(bps, growth, None, 1);
                assert!(delay_ms <= 8.0, "{bps}, by {growth}: mean queue delay {delay_ms} ms");
                assert!(share >= 0.95, "{bps}, by {growth}: {share} of the line");
            }
        }
    }

    #[test]
    fn bursts_on_a_clean_line_are_not_jitter() {
        for bps in [20_000_000, 100_000_000, 300_000_000] {
            for seed in 1..=4 {
                let (_, delay_ms, learned) = growing_download(bps, 1.005, Some(3_500), seed);
                assert_eq!(learned, 0, "{bps}, seed {seed}");
                assert!(delay_ms <= 8.0, "{bps}, seed {seed}: mean queue delay {delay_ms} ms");
                // Closer together two bursts can look like jitter, but the lower one counts for
                // a minute only: the queue stays short all the same.
                let (_, delay_ms, _) = growing_download(bps, 1.005, Some(1_000), seed);
                assert!(delay_ms <= 8.0, "{bps}, seed {seed}: mean queue delay {delay_ms} ms");
            }
        }
    }

    #[test]
    fn the_wait_after_a_release_doubles_until_a_limit_helps() {
        /// Reports with a steady rise until a limit came and went. Returns the time from the
        /// start to the new limit, in reports, and the end.
        fn until_released(l: &mut DelayLimit, mut now: Instant) -> (u32, Instant) {
            let mut waited = 0;
            while l.limit_bps().is_none() {
                now = interval(l, now, per_step(100_000_000), 80_000);
                waited += 1;
                assert!(waited < 1000, "no limit came");
            }
            while let Some(limit) = l.limit_bps() {
                now = interval(l, now, per_step(limit), 80_000);
            }
            (waited, now)
        }
        let mut l = DelayLimit::new();
        let (_, mut now) = until_released(&mut l, Instant::now());
        // In reports, every 100 ms.
        for expected in [10, 20, 40, 80, 160, 300, 300] {
            let (waited, end) = until_released(&mut l, now);
            assert!(waited.abs_diff(expected) <= 1, "{waited}, want {expected}");
            now = end;
        }
        // A new limit stays for 10 s, as the rise falls again and again: it helps.
        while l.limit_bps().is_none() {
            now = interval(&mut l, now, per_step(100_000_000), 80_000);
        }
        for i in 0..105 {
            let limit = l.limit_bps().expect("a limit");
            let rise = if i % 3 == 0 { 0 } else { 10_000 };
            now = interval(&mut l, now, per_step(limit), rise);
        }
        while let Some(limit) = l.limit_bps() {
            now = interval(&mut l, now, per_step(limit), 80_000);
        }
        let (waited, _) = until_released(&mut l, now);
        assert!(waited.abs_diff(10) <= 1, "{waited}");
    }

    #[test]
    fn a_cpu_limited_path_is_never_ratcheted_down() {
        // The line could take 300 Mbit/s; the server sends only 150. No queue, no limit.
        let mut l = DelayLimit::new();
        let mut line = Line::new(300_000_000);
        let (rate, delay_ms, lowest) =
            download(&mut l, &mut line, Instant::now(), 150_000_000, 4, 0.0);
        assert_eq!(l.limit_bps(), None);
        assert_eq!(lowest, None);
        assert!(rate >= 140_000_000.0, "{rate}");
        assert!(delay_ms < 1.0, "{delay_ms}");

        // A limit from an earlier full line, 270 Mbit/s; now the CPU is the bottleneck at
        // 150: the limit never goes down.
        let mut l = DelayLimit::new();
        let now = limited(&mut l, Instant::now());
        let mut line = Line::new(300_000_000);
        let (_, _, lowest) = download(&mut l, &mut line, now, 150_000_000, 4, 0.0);
        assert!(lowest.is_some_and(|x| x >= 270_000_000), "{lowest:?}");
    }

    #[test]
    fn interactive_packets_pass_the_limit_within_their_own_share() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(10_000_000), 10_000);
        now = interval(&mut l, now, per_step(10_000_000), 10_000);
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
    fn bunched_reports_do_not_make_a_huge_peak() {
        let mut l = DelayLimit::new();
        let mut now = Instant::now();
        now = interval(&mut l, now, per_step(100_000_000), 8_000);
        // The next report arrives 1 ms after the one before: counted as 50 ms.
        l.on_sent(1_250_000, now);
        l.on_report(&report(1_250_000, 8_000), now + MS);
        // The peak is 1,250,000 bytes over 50 ms: 200 Mbit/s, not 10 Gbit/s. The rise of 8 ms
        // takes 16 % of the 50 ms.
        assert_eq!(l.limit_bps(), Some(168_000_000));
    }
}
