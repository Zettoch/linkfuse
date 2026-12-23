//! A path's sending rate, from the speed at which the path delivers (0.9).
//!
//! It takes the place of `PathRate` when the receiver's reports say what time they cover
//! (`ReportInterval::span`). `PathRate` goes by loss, and loss alone can't tell a full line
//! from one that always loses a little. Here the speed is measured: the bytes that arrived over
//! the time they took. Loss counts only when it is more than the line's normal.
//!
//! - *Speed*: bytes over span, of at least `MIN_PACKETS` datagrams and `MIN_SPAN`. Shorter
//!   intervals are added up until they are enough. It is never more than the speed at which
//!   this side sent lately, so a peer that lies can't make it as high as it likes.
//! - *Busy*: the sender sent at least 80 % of what the rate allowed. A report that is not busy
//!   never lowers the rate, but for the two cases below.
//! - *Normal loss*: the lowest share of loss of the busy reports of the last 10 s, at most 5 %.
//! - *Full*: clearly more loss than 2 points above the normal (`SIGMAS`: a few lost packets are
//!   chance). Or a queue: the delay rose in all of the last reports, and in the same time less
//!   arrived than was sent. A rise without that is jitter, or a queue that stays as it is.
//! - *Climb*: until the first full report the rate doubles with each busy report, while the
//!   speed follows it.
//! - *Top*: a full report shows the line's speed. The rate is the median of the last three such
//!   speeds. While the delay shows a queue, the rate is a little lower, so that it empties.
//! - *Probe*: every 5 s the rate goes 5 % over the top for 200 ms. On a slow line that is less than
//!   a packet: there it goes further, and for longer. When more arrives, the line is faster: the
//!   rate climbs again, by 25 % per report. When not, the next probe waits twice as long, up to
//!   40 s. So does the one after a climb that ended near the old top: a policed line lets a burst
//!   through that looks like a faster line. The first failed probe of a top does
//!   not change the wait.
//! - *A top must hold*: a short outage in light traffic looks like a full line, and then the rate
//!   is no more than the traffic. The next outage would lower it again, and so on. So a top that
//!   is new, or clearly lower than at the last probe, is probed at once, after the first report
//!   that is not full. Full reports don't put a probe off. A probe in which less than the top
//!   arrived shows nothing, because that loss was not the probe's: it comes again at once.
//! - *Slower*: three full reports in a row under 80 % of the top are the new top. One or two
//!   are not: after an outage one report has the time of the whole outage in it.
//!
//! TCP can't fill a rate that is far over the line's speed: the losses hold it back. No report
//! would be busy then, and both the rate and the losses would stay. But light traffic on a good
//! line loses packets too, in a short outage. The difference is the speed at which the loss comes:
//! as much got through just before, or does just after. So the best speeds that arrived without
//! loss are kept (*clean speed*), and reports with loss that are not busy count in two cases only:
//!
//! - *The end of a climb*, until the top has three speeds, or one and 2 s have passed. A report
//!   that brought about half of the climb's best speed takes the rate down, but never below the
//!   clean speed of the last 2 s. Before the first busy full report that is only a *guess* of the
//!   top. Each such report makes a new one, so the path gets busy soon and shows its real speed.
//!   Light traffic that made a new path climb (from about 8 Mbit/s on) can end here too. It fills
//!   the guess, so the path is busy, and more loss then lowers the rate, until a probe shows that
//!   the line carries more.
//! - *A rate far over the line's speed*: the line got much slower, or nothing paced the path
//!   before. It takes three reports with loss (two at the end of a climb):
//!   - A report counts only when clearly more was sent in it than the clean speed of the last 2 s.
//!     So a shorter spell of loss does nothing, and the rate gives way 2 s after a line got slower
//!     at the soonest. It can take a minute: when TCP soon sends little more than the slower line
//!     carries, a report without loss now and then is enough to keep the rate. At the end of a
//!     climb each one counts: the clean speed may be a burst there.
//!   - A report without loss ends the count, unless clearly more was sent in those with loss than
//!     arrived in this one.
//!   - Then the rate goes to the median of their speeds, or to the clean speed since the first of
//!     them if that is higher, and climbs again from there.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::rate::{MIN_RATE_BPS, ReportInterval, START_RATE_BPS};

/// Far above any line. It only keeps the arithmetic in range.
const MAX_RATE_BPS: u64 = 100_000_000_000;

/// Fewer datagrams, or less time, give no speed.
const MIN_PACKETS: u32 = 20;
const MIN_SPAN: Duration = Duration::from_millis(20);

/// The path was busy when the sender sent at least this share of what the rate allowed.
const BUSY_SHARE: f64 = 0.8;

/// What was sent is measured over at least this long: reports can arrive close together.
const MIN_SENT: Duration = Duration::from_millis(50);

/// What was sent in this time limits the speed that a report can show.
const SENT_FOR: Duration = Duration::from_millis(500);

/// The most intervals and delays kept. Reports come about every 100 ms.
const MAX_REPORTS: usize = 64;

/// The normal loss is the lowest of this long.
const NORMAL_FOR: Duration = Duration::from_secs(10);

/// The shares of loss kept are at least this far apart, so there are at most 101.
const NORMAL_STEP: Duration = Duration::from_millis(100);

/// More loss than this is never normal.
const MAX_NORMAL: f64 = 0.05;

/// The path is full with this much more loss than the normal.
const FULL_LOSS: f64 = 0.02;

/// But only when chance hardly gives as much: by this many standard deviations.
const SIGMAS: f64 = 3.0;

/// A one-way delay that rose by more than this may be a queue, as in `PathRate`.
const QUEUE_RISE_US: u32 = 5_000;

/// It is one when it rose in every report of the last `QUEUE_FOR`, and in at least this many.
const QUEUE_REPORTS: usize = 3;
const QUEUE_FOR: Duration = Duration::from_millis(300);

/// The queue comes from a full line when less than this share of what was sent arrived.
const SHORT: f64 = 0.85;

/// The rate goes below the top by the share of this time that the queue takes. So the queue
/// empties in about this time.
const DRAIN: Duration = Duration::from_millis(300);

/// But by this share at most.
const MOST_DRAIN: f64 = 0.5;

/// The rate climbs on when at least this share of it arrives.
const FOLLOWS: f64 = 0.7;

/// How much the rate rises per report in the first climb, and in one after a probe.
const CLIMB: f64 = 2.0;
const CLIMB_AGAIN: f64 = 1.25;

/// The top is the median of this many speeds.
const SPEEDS: usize = 3;

/// A full report below this share of the top may show a slower line.
const SLOWER: f64 = 0.8;

/// The end of a climb takes this long at most.
const SETTLE_FOR: Duration = Duration::from_secs(2);

/// At the end of a climb, a full report that is not busy needs this share of the best speed. And
/// a guess of the top counts only when the first real speed is at least this share of it.
const NEAR_BEST: f64 = 0.55;

/// This many reports with loss that are not busy, each within this time of the last, and none
/// without loss at about their speed between them or just before: the rate is far over the line's
/// speed.
const TOO_FAST: usize = 3;
const TOO_FAST_FOR: Duration = Duration::from_secs(2);

/// At the end of a climb this many are enough.
const TOO_FAST_UNSETTLED: usize = 2;

/// The clean speed is the best speed without loss of this long.
const CLEAN_FOR: Duration = Duration::from_secs(2);

/// Clearly more was sent when it is this many times what arrived without loss.
const MORE: f64 = 1.25;

/// The rate of a probe, as a multiple of the top, and how long it lasts.
const PROBE: f64 = 1.05;
const PROBE_FOR: Duration = Duration::from_millis(200);

/// On a slow line that is less than a packet. So a probe adds at least this much, and takes at
/// least the time of this many bits at the top: 40 full packets, enough for a speed.
const LEAST_PROBE_BPS: f64 = 200_000.0;
const LEAST_PROBE_BITS: f64 = 400_000.0;

/// The reports until this long after a probe tell of it.
const JUDGE_FOR: Duration = Duration::from_millis(200);

/// More than this many times the top arrived in a probe: the line is faster.
const FASTER: f64 = 1.025;

/// A climb that ends below this many times the old top found the same line.
const SAME: f64 = 1.1;

/// The time to the next probe, at first and at most.
const PROBE_EVERY: Duration = Duration::from_secs(5);
const MAX_PROBE_EVERY: Duration = Duration::from_secs(40);

/// The rate goes up to the speed at once when that is more than this many times the rate: the
/// path was alone, and nothing paced it.
const CATCH_UP: f64 = 1.5;

/// More than this many times what the rate allowed went out: nothing paced the path.
const UNPACED: f64 = 1.25;

/// A report that shows a line's limit counts as "speed found" only when the sender sent at least
/// this share of what it was allowed to send, as in `PathRate`.
const FOUND_SHARE: f64 = 0.25;

/// A pause in sending longer than this ends the measurement. It starts again at the next send.
const IDLE: Duration = Duration::from_secs(1);

/// The estimated rate of one path, for a peer that sends timed reports. Feed it every send
/// (`on_sent`) and every report about the path (`on_report_limited`), as `PathRate`.
#[derive(Debug, Clone)]
pub struct DeliveryRate {
    rate: u64,
    full: bool,
    found: bool,
    phase: Phase,
    /// The last `SPEEDS` speeds of the full line. The top is their median.
    speeds: VecDeque<f64>,
    /// When the first of them came after a climb.
    top_since: Option<Instant>,
    /// The reports that `on_too_fast` counts.
    too_fast: Option<TooFast>,
    /// The best speeds of the reports without loss in the last `CLEAN_FOR`, falling, the best
    /// first.
    clean: VecDeque<(Instant, f64)>,
    /// A top that no busy report showed, at the end of a climb. It counts until there are two
    /// speeds.
    guess: Option<f64>,
    /// The full reports in a row that were far below the top.
    slower: Vec<f64>,
    /// The best speed since the last climb began. 0: the rate has not climbed yet.
    best: f64,
    next_probe: Option<Instant>,
    probe_every: Duration,
    /// The top at the last probe. Infinite: a probe has still to show something about this top.
    probed: f64,
    /// A probe of this top failed.
    failed: bool,
    last_sent: Option<Instant>,
    sending: Sending,
    arrived: Arrived,
    loss: Loss,
    /// The delays of the last reports, in microseconds, and when they came.
    rises: VecDeque<(Instant, u32)>,
}

/// The reports that `on_too_fast` counts: fewer than `TOO_FAST`.
#[derive(Debug, Clone)]
struct TooFast {
    speeds: Vec<f64>,
    /// The lowest speed at which this side sent in them.
    sent: f64,
    /// The best speed of a report without loss since the first one.
    clean: f64,
    last: Instant,
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// The rate climbs. After a probe: from this top.
    Climb(Option<f64>),
    /// The rate is the top.
    Top,
    /// The rate goes over the top until `until`. `over`: it is back, the reports still come.
    /// `shown`: a report gave a speed.
    Probe {
        until: Instant,
        over: bool,
        shown: bool,
    },
}

/// What this side sent, and what the rate allowed.
#[derive(Debug, Clone, Default)]
struct Sending {
    /// Since the last report.
    current: Sent,
    /// `current` is counted up to here. `None` before the first send and the first report.
    until: Option<Instant>,
    /// Between the reports before, with the time of each report. Those of the last `SENT_FOR`.
    before: VecDeque<(Instant, Sent)>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Sent {
    time: Duration,
    bits: f64,
    /// What the rate allowed, in bits.
    allowed: f64,
}

impl Sent {
    /// The sender sent most of what the rate allowed.
    fn is_busy(&self) -> bool {
        self.bits > 0.0 && !self.time.is_zero() && self.bits >= BUSY_SHARE * self.allowed
    }

    /// The mean speed, in bits per second.
    fn bps(&self) -> f64 {
        if self.time.is_zero() {
            return 0.0;
        }
        self.bits / self.time.as_secs_f64()
    }

    fn plus(self, other: &Sent) -> Sent {
        Sent {
            time: self.time.saturating_add(other.time),
            bits: self.bits + other.bits,
            allowed: self.allowed + other.allowed,
        }
    }
}

/// The bytes that arrived and the time they took.
#[derive(Debug, Clone, Default)]
struct Arrived {
    /// Not enough for a speed yet.
    bytes: u64,
    span: Duration,
    packets: u32,
    /// What was sent meanwhile.
    sent: Sent,
    /// The last `QUEUE_REPORTS` that were enough.
    last: VecDeque<Interval>,
}

/// Enough for a speed.
#[derive(Debug, Clone, Copy)]
struct Interval {
    bits: f64,
    secs: f64,
    sent: Sent,
}

/// The datagrams that were lost, and how many are normal.
#[derive(Debug, Clone, Default)]
struct Loss {
    /// Of datagrams too few to judge yet.
    packets: u32,
    lost: u32,
    /// The lowest shares of the busy reports of the last `NORMAL_FOR`, rising, the lowest first.
    lowest: VecDeque<(Instant, f64)>,
}

impl Sending {
    /// Counts the time up to `now`, in which the rate was `rate`.
    fn pass(&mut self, rate: u64, now: Instant) {
        let time = self
            .until
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
        self.current.time = self.current.time.saturating_add(time);
        self.current.allowed += rate as f64 * time.as_secs_f64();
        self.until = Some(self.until.map_or(now, |t| t.max(now)));
    }

    /// A report came at `now`: the next interval starts.
    fn end(&mut self, now: Instant) {
        self.before.push_back((now, std::mem::take(&mut self.current)));
        while self.before.len() > MAX_REPORTS
            || self
                .before
                .front()
                .is_some_and(|b| now.saturating_duration_since(b.0) > SENT_FOR)
        {
            self.before.pop_front();
        }
    }

    /// What was sent between the last reports, over at least `MIN_SENT` if there is as much.
    fn lately(&self) -> Sent {
        let mut sum = Sent::default();
        for (_, sent) in self.before.iter().rev() {
            sum = sum.plus(sent);
            if sum.time >= MIN_SENT {
                break;
            }
        }
        sum
    }

    /// The highest speed at which this side sent lately, in bits per second.
    fn best_bps(&self) -> Option<f64> {
        let mut best: Option<f64> = None;
        let mut sum = Sent::default();
        for (_, sent) in &self.before {
            sum = sum.plus(sent);
            if sum.time >= MIN_SENT {
                let bps = sum.bits / sum.time.as_secs_f64();
                best = Some(best.map_or(bps, |b| b.max(bps)));
                sum = Sent::default();
            }
        }
        best
    }
}

impl Arrived {
    /// Takes a report, and what was sent since the one before. True when there is enough for a
    /// speed: it is in `last` then.
    ///
    /// Bytes and span are always of the same interval, also after a lost report. The packets are
    /// not: they only say that the interval was not almost empty.
    fn add(&mut self, r: &ReportInterval, sent: &Sent) -> bool {
        let Some(span) = r.span else {
            return false;
        };
        self.bytes = self.bytes.saturating_add(r.bytes);
        self.span = self.span.saturating_add(span);
        self.packets = self.packets.saturating_add(r.packets);
        self.sent = self.sent.plus(sent);
        if self.packets < MIN_PACKETS || self.span < MIN_SPAN {
            return false;
        }
        self.last.push_back(Interval {
            bits: self.bytes as f64 * 8.0,
            secs: self.span.as_secs_f64(),
            sent: self.sent,
        });
        if self.last.len() > QUEUE_REPORTS {
            self.last.pop_front();
        }
        self.start();
        true
    }

    /// Forgets what is not enough for a speed yet.
    fn start(&mut self) {
        (self.bytes, self.span, self.packets) = (0, Duration::ZERO, 0);
        self.sent = Sent::default();
    }

    /// The speed of the last `reports` that were enough, in bits per second. Each covers at
    /// least `MIN_SPAN`.
    fn bps(&self, reports: usize) -> Option<f64> {
        let last = self.last.iter().rev().take(reports);
        let (bits, secs) = last.fold((0.0, 0.0), |sum, i| (sum.0 + i.bits, sum.1 + i.secs));
        (secs > 0.0).then(|| bits / secs)
    }

    /// What was sent while the last `reports` that were enough arrived.
    fn sent(&self, reports: usize) -> Sent {
        let last = self.last.iter().rev().take(reports);
        last.fold(Sent::default(), |sum, i| sum.plus(&i.sent))
    }
}

impl Loss {
    /// Takes a report. True when clearly more was lost than is normal.
    fn add(&mut self, r: &ReportInterval, busy: bool, now: Instant) -> bool {
        self.packets = self.packets.saturating_add(r.packets);
        self.lost = self.lost.saturating_add(r.lost);
        let all = f64::from(self.packets) + f64::from(self.lost);
        if all < f64::from(MIN_PACKETS) {
            return false;
        }
        let lost = f64::from(std::mem::take(&mut self.lost));
        self.packets = 0;
        let age = |t: Instant| now.saturating_duration_since(t);
        while self.lowest.front().is_some_and(|l| age(l.0) > NORMAL_FOR) {
            self.lowest.pop_front();
        }
        let normal = self.lowest.front().map_or(0.0, |l| l.1.min(MAX_NORMAL));
        let share = lost / all;
        if busy {
            while self.lowest.back().is_some_and(|l| l.1 >= share) {
                self.lowest.pop_back();
            }
            if self.lowest.back().is_none_or(|l| age(l.0) >= NORMAL_STEP) {
                self.lowest.push_back((now, share));
            }
        }
        let most = normal + FULL_LOSS;
        lost > most * all + SIGMAS * (most * (1.0 - most) * all).sqrt()
    }
}

impl Default for DeliveryRate {
    fn default() -> DeliveryRate {
        DeliveryRate::new()
    }
}

impl DeliveryRate {
    /// A path with no reports yet: `START_RATE_BPS`, not full.
    pub fn new() -> DeliveryRate {
        DeliveryRate {
            rate: START_RATE_BPS,
            full: false,
            found: false,
            phase: Phase::Climb(None),
            speeds: VecDeque::new(),
            top_since: None,
            too_fast: None,
            clean: VecDeque::new(),
            guess: None,
            slower: Vec::new(),
            best: 0.0,
            next_probe: None,
            probe_every: PROBE_EVERY,
            probed: f64::INFINITY,
            failed: false,
            last_sent: None,
            sending: Sending::default(),
            arrived: Arrived::default(),
            loss: Loss::default(),
            rises: VecDeque::new(),
        }
    }

    /// Counts `bytes` sent on the path at `now`. The first send after a pause starts a new
    /// measurement. It also ends a probe that is over.
    pub fn on_sent(&mut self, bytes: usize, now: Instant) {
        let paused = self
            .last_sent
            .is_none_or(|t| now.saturating_duration_since(t) > IDLE);
        if paused {
            self.sending = Sending {
                until: Some(now),
                ..Sending::default()
            };
            self.arrived = Arrived::default();
            (self.loss.packets, self.loss.lost) = (0, 0);
            self.rises.clear();
        }
        self.last_sent = Some(now);
        self.end_probe(now);
        self.sending.current.bits += bytes as f64 * 8.0;
    }

    /// Takes the receiver's report about the path, received at `now`, as
    /// `SentLog::on_timed_report` turned it into an interval. `limit_bps`: the sender was also
    /// held at this rate (its delay limit) in the interval.
    pub fn on_report_limited(
        &mut self,
        r: &ReportInterval,
        limit_bps: Option<u64>,
        now: Instant,
    ) {
        self.sending.pass(self.rate, now);
        let measured = self.arrived.add(r, &self.sending.current);
        self.sending.end(now);
        self.end_probe(now);
        // What was sent in the time of the speed, or in the last `MIN_SENT` if that is longer.
        let mut sent = self.sending.lately();
        let meanwhile = self.arrived.sent(1);
        if measured && meanwhile.time > sent.time {
            sent = meanwhile;
        }
        let sends = sent.bits > 0.0 && !sent.time.is_zero();
        let busy = sent.is_busy();
        let lossy = self.loss.add(r, busy, now);
        let queue = self.queue_us(r, now);
        let sent_bps = self.sending.best_bps();
        let speed = |reports| Some(self.arrived.bps(reports)?.min(sent_bps?));
        // Jitter moves packets from one report to another: it evens out over a few.
        let short = queue.is_some()
            && measured
            && speed(QUEUE_REPORTS).is_some_and(|bps| {
                bps < SHORT * self.arrived.sent(QUEUE_REPORTS).bps()
            });
        self.full = lossy || short;
        let speed = speed(if lossy { 1 } else { QUEUE_REPORTS }).filter(|_| measured && self.full);
        let last = self.arrived.bps(1).filter(|_| measured);
        let last = last.and_then(|bps| Some(bps.min(sent_bps?)));

        // One report with a delay is enough here, as in `PathRate`.
        let shown = lossy || r.owd_rise_us > QUEUE_RISE_US;
        let held = limit_bps.map_or(f64::INFINITY, |bps| bps as f64 * sent.time.as_secs_f64());
        self.found |= shown && sends && sent.bits >= FOUND_SHARE * sent.allowed.min(held);

        self.on_clean(r, now);
        if self.full {
            let clean = self.clean_bps();
            let near = |bps: f64| self.best > 0.0 && bps >= NEAR_BEST * self.best;
            match speed {
                Some(bps) if busy => self.on_full(bps, true, now),
                Some(bps) if sends && !self.is_settled(now) && near(bps) => {
                    self.on_full(bps.max(clean), false, now);
                }
                _ if !busy && sends && lossy && r.packets > 1 => {
                    self.on_too_fast(last, sent.bps(), now);
                }
                _ => {}
            }
        } else {
            self.slower.clear();
            if busy {
                self.too_fast = None;
            }
            self.on_room(last, &sent, queue.is_some(), now);
        }
        if let (Some(rise), Phase::Top, true) = (queue, self.phase, busy) {
            let share = f64::from(rise) / DRAIN.as_micros() as f64;
            self.set_rate(self.top() * (1.0 - share.min(MOST_DRAIN)), now);
        }
    }

    /// Takes the delay of a report. When the delays show a queue: the shortest it was, in
    /// microseconds. A report with no datagrams has no delay.
    fn queue_us(&mut self, r: &ReportInterval, now: Instant) -> Option<u32> {
        if r.packets > 0 {
            self.rises.push_back((now, r.owd_rise_us));
        }
        let old = |t: Instant| now.saturating_duration_since(t) >= QUEUE_FOR;
        while self.rises.len() > MAX_REPORTS
            || (self.rises.len() > QUEUE_REPORTS && self.rises.front().is_some_and(|q| old(q.0)))
        {
            self.rises.pop_front();
        }
        let shortest = self.rises.iter().map(|q| q.1).min()?;
        (self.rises.len() >= QUEUE_REPORTS && shortest > QUEUE_RISE_US).then_some(shortest)
    }

    /// False while the rate climbs, and at the end of a climb (see the module text).
    fn is_settled(&self, now: Instant) -> bool {
        let long = |t: Instant| now.saturating_duration_since(t) >= SETTLE_FOR;
        !matches!(self.phase, Phase::Climb(_))
            && !self.speeds.is_empty()
            && (self.speeds.len() >= SPEEDS || self.top_since.is_some_and(long))
    }

    /// The full line carried `bps`. When the path was not `busy` that is a guess.
    fn on_full(&mut self, bps: f64, busy: bool, now: Instant) {
        let settled = self.is_settled(now);
        match self.phase {
            Phase::Climb(Some(before)) if bps <= SAME * before => self.probe_failed(),
            Phase::Climb(_) => {
                self.speeds.clear();
                self.guess = None;
                self.top_since = Some(now);
                self.probe_every = PROBE_EVERY;
                self.probed = f64::INFINITY;
                self.failed = false;
            }
            // Less than the top arrived: that loss was not the probe's. The probe comes again.
            Phase::Probe { .. } if FASTER * bps < self.top() => self.probed = f64::INFINITY,
            Phase::Probe { .. } => self.probe_failed(),
            Phase::Top => {}
        }
        if settled && bps < SLOWER * self.top() {
            self.slower.push(bps);
            if self.slower.len() == SPEEDS {
                self.speeds = self.slower.drain(..).collect();
                self.probe_every = PROBE_EVERY;
            }
        } else if !busy && self.speeds.is_empty() {
            self.guess = Some(bps);
            self.top_since = Some(now);
        } else {
            if self.guess.is_some_and(|guess| bps < NEAR_BEST * guess) {
                self.guess = None;
            }
            self.slower.clear();
            self.speeds.push_back(bps);
            if self.speeds.len() > SPEEDS {
                self.speeds.pop_front();
            }
        }
        match self.phase {
            // A probe comes when it is due, also when loss goes on.
            Phase::Top => self.set_rate(self.top(), now),
            _ => self.follow_top(now),
        }
        self.probe_new_top(now);
    }

    /// `bps` arrived with too much loss, although the sender sent only `sent_bps`, less than the
    /// rate allows. After a few such reports the rate is far over the line's speed, and the losses
    /// hold the sender back.
    fn on_too_fast(&mut self, bps: Option<f64>, sent_bps: f64, now: Instant) {
        let Some(bps) = bps else {
            return;
        };
        // A path that has not climbed yet is no exception. Light traffic makes it climb only from
        // about 8 Mbit/s on: less does not keep the first rate busy.
        let unsure = !self.is_settled(now) && self.best > 0.0;
        // As much got through without loss just before: this is a bad moment of the line. Not at
        // the end of a climb: what got through before may be the burst that a policed line allows.
        if !unsure && sent_bps <= MORE * self.clean_bps() {
            return;
        }
        let old = |t: Instant| now.saturating_duration_since(t) >= TOO_FAST_FOR;
        let mut before = self.too_fast.take().filter(|t| !old(t.last));
        let row = before.get_or_insert_with(|| TooFast {
            speeds: Vec::new(),
            sent: f64::INFINITY,
            clean: 0.0,
            last: now,
        });
        row.speeds.push(bps);
        row.sent = row.sent.min(sent_bps);
        row.last = now;
        let enough = if unsure { TOO_FAST_UNSETTLED } else { TOO_FAST };
        if row.speeds.len() < enough {
            self.too_fast = before;
            return;
        }
        let rate = median(&row.speeds).unwrap_or(0.0).max(row.clean);
        let rate = rate.min(self.rate as f64);
        self.climb(None, rate, rate, now);
    }

    /// The best speed without loss of the last `CLEAN_FOR`, in bits per second.
    fn clean_bps(&self) -> f64 {
        self.clean.front().map_or(0.0, |c| c.1)
    }

    /// Takes the speed of a report without loss. It ends the count of `on_too_fast`, unless clearly
    /// more was sent in the reports counted than arrived in this one.
    fn on_clean(&mut self, r: &ReportInterval, now: Instant) {
        while self
            .clean
            .front()
            .is_some_and(|c| now.saturating_duration_since(c.0) > CLEAN_FOR)
        {
            self.clean.pop_front();
        }
        let Some(span) = r.span.filter(|&span| r.lost == 0 && span >= MIN_SPAN) else {
            return;
        };
        let bps = r.bytes as f64 * 8.0 / span.as_secs_f64();
        let bps = bps.min(self.sending.best_bps().unwrap_or(0.0));
        while self.clean.back().is_some_and(|c| c.1 <= bps) {
            self.clean.pop_back();
        }
        if self.clean.len() < MAX_REPORTS {
            self.clean.push_back((now, bps));
        }
        let Some(row) = &mut self.too_fast else {
            return;
        };
        row.clean = row.clean.max(bps);
        if MORE * bps >= row.sent {
            self.too_fast = None;
        }
    }

    /// The line is not full. `bps` arrived, if the report says so. `queued`: the delay shows a
    /// queue all the same.
    fn on_room(&mut self, bps: Option<f64>, sent: &Sent, queued: bool, now: Instant) {
        let busy = sent.is_busy();
        // Far more than the rate went out: nothing paced the path, so the rate says nothing.
        let paced = busy && sent.bits <= UNPACED * sent.allowed;
        let rate = self.rate as f64;
        if let Some(bps) = bps
            && bps > CATCH_UP * rate
        {
            self.climb(None, bps, bps, now);
            return;
        }
        match self.phase {
            Phase::Climb(before) => {
                if let Some(bps) = bps
                    && paced
                    && bps >= FOLLOWS * rate
                {
                    let by = before.map_or(CLIMB, |_| CLIMB_AGAIN);
                    self.best = self.best.max(bps);
                    self.set_rate(rate * by, now);
                }
            }
            Phase::Top => {
                if busy && !queued && self.next_probe.is_some_and(|t| now >= t) {
                    self.start_probe(now);
                } else {
                    self.set_rate(self.top(), now);
                }
            }
            Phase::Probe { until, over, shown } => {
                let top = self.top();
                if let Some(bps) = bps
                    && !queued
                    && bps >= FASTER * top
                {
                    self.climb(Some(top), bps, top * CLIMB_AGAIN, now);
                } else if now.saturating_duration_since(until) >= JUDGE_FOR {
                    // A probe that could not show anything did not fail.
                    if shown && busy {
                        self.probe_failed();
                    } else if bps.is_some() {
                        self.probed = f64::INFINITY;
                    }
                    self.follow_top(now);
                    self.probe_new_top(now);
                } else if bps.is_some_and(|bps| FASTER * bps >= top) {
                    self.phase = Phase::Probe {
                        until,
                        over,
                        shown: true,
                    };
                }
            }
        }
    }

    /// The rate climbs, from `rate` on. `bps`: the best speed so far. `before`: the top that a
    /// probe found too low.
    fn climb(&mut self, before: Option<f64>, bps: f64, rate: f64, now: Instant) {
        self.phase = Phase::Climb(before);
        self.best = bps;
        self.set_rate(rate, now);
    }

    /// The rate goes to the top, until the next probe.
    fn follow_top(&mut self, now: Instant) {
        self.phase = Phase::Top;
        self.next_probe = now.checked_add(self.probe_every);
        self.set_rate(self.top(), now);
    }

    /// Loss alone may have made a top that is new, or lower than at the last probe: the next probe
    /// comes at once.
    fn probe_new_top(&mut self, now: Instant) {
        if SAME * self.top() < self.probed {
            self.next_probe = Some(now);
        }
    }

    /// The last probe found nothing. After the first one of a top the next ones come less often.
    fn probe_failed(&mut self) {
        if self.failed {
            self.probe_every = self.probe_every.saturating_mul(2).min(MAX_PROBE_EVERY);
        }
        self.failed = true;
    }

    /// The rate goes over the top for a short time. What arrived before does not count.
    fn start_probe(&mut self, now: Instant) {
        let top = self.top();
        self.probed = top;
        let least = Duration::from_secs_f64(LEAST_PROBE_BITS / top.max(MIN_RATE_BPS as f64));
        self.phase = Phase::Probe {
            until: now + PROBE_FOR.max(least),
            over: false,
            shown: false,
        };
        self.arrived.start();
        self.set_rate((top * PROBE).max(top + LEAST_PROBE_BPS), now);
    }

    /// Takes the rate back to the top at the end of a probe.
    fn end_probe(&mut self, now: Instant) {
        if let Phase::Probe {
            until,
            over: false,
            shown,
        } = self.phase
            && now >= until
        {
            self.phase = Phase::Probe {
                until,
                over: true,
                shown,
            };
            self.set_rate(self.top(), now);
        }
    }

    /// The median of the speeds, the lower one of two. A guess counts until there are two.
    fn top(&self) -> f64 {
        match (self.guess, self.speeds.len()) {
            (Some(guess), 0) => guess,
            (Some(guess), 1) => guess.max(self.speeds[0]),
            _ => median(&self.speeds).unwrap_or(self.rate as f64),
        }
    }

    /// Sets the rate from `now` on.
    fn set_rate(&mut self, bps: f64, now: Instant) {
        self.sending.pass(self.rate, now);
        self.rate = clamp(bps);
    }

    /// The rate, in bits per second.
    pub fn rate_bps(&self) -> u64 {
        self.rate
    }

    /// True once a report of real load (at least a quarter of what the sender was allowed to
    /// send) showed a full line or a delay. Before that, the line may carry far more.
    pub fn is_found(&self) -> bool {
        self.found
    }

    /// True when the last report showed the path full.
    pub fn is_full(&self) -> bool {
        self.full
    }
}

/// The lower one of two in the middle.
fn median<'a>(of: impl IntoIterator<Item = &'a f64>) -> Option<f64> {
    let mut sorted: Vec<f64> = of.into_iter().copied().collect();
    sorted.sort_by(f64::total_cmp);
    sorted.get(sorted.len().saturating_sub(1) / 2).copied()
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
    const MBIT: f64 = 1e6;

    /// A path that sends for 100 ms at a time and gets a report at the end of each.
    struct Path {
        rate: DeliveryRate,
        now: Instant,
    }

    impl Path {
        fn new() -> Path {
            let now = Instant::now();
            let mut rate = DeliveryRate::new();
            rate.on_sent(0, now);
            Path { rate, now }
        }

        /// Sends the share `sent` of the rate, and takes `report` for it.
        fn step(&mut self, sent: f64, report: ReportInterval) {
            let part = self.rate.rate_bps() as f64 * sent / 80.0 / 10.0;
            for _ in 0..10 {
                self.now += 10 * MS;
                self.rate.on_sent(part as usize, self.now);
            }
            self.rate.on_report_limited(&report, None, self.now);
        }

        fn mbit(&self) -> f64 {
            self.rate.rate_bps() as f64 / MBIT
        }

        /// A path whose line of 100 Mbit/s was found.
        fn at_100() -> Path {
            let mut path = Path::new();
            for _ in 0..30 {
                let sent = path.mbit();
                path.step(1.0, line_100(sent));
            }
            assert_eq!(path.mbit(), 100.0);
            path
        }
    }

    /// 100 ms in which `mbit` arrived.
    fn arrived(mbit: f64, packets: u32, lost: u32) -> ReportInterval {
        ReportInterval {
            bytes: (mbit * 12_500.0) as u64,
            packets,
            lost,
            owd_rise_us: 0,
            span: Some(100 * MS),
        }
    }

    /// What a line of 100 Mbit/s without a queue makes of `sent` Mbit/s in 100 ms.
    fn line_100(sent: f64) -> ReportInterval {
        let packets = |mbit: f64| (mbit * 12_500.0 / 1_250.0) as u32;
        let got = sent.min(100.0);
        arrived(got, packets(got), packets(sent - got))
    }

    /// The memory stays bounded.
    fn check_bounds(rate: &DeliveryRate) {
        assert!((MIN_RATE_BPS..=MAX_RATE_BPS).contains(&rate.rate_bps()));
        assert!(rate.speeds.len() <= SPEEDS && rate.slower.len() < SPEEDS);
        assert!(rate.speeds.iter().all(|s| s.is_finite()));
        assert!(rate.sending.before.len() <= MAX_REPORTS);
        assert!(rate.rises.len() <= MAX_REPORTS);
        assert!(rate.arrived.last.len() <= QUEUE_REPORTS);
        assert!(rate.loss.lowest.len() <= 102);
        assert!(rate.clean.len() <= MAX_REPORTS && rate.clean.iter().all(|c| c.1.is_finite()));
        assert!(rate.too_fast.as_ref().is_none_or(|t| t.speeds.len() < TOO_FAST));
    }

    #[test]
    fn the_first_climb_doubles_until_the_line_is_full() {
        let mut path = Path::new();
        let mut rates = vec![path.mbit()];
        for _ in 0..5 {
            path.step(1.0, line_100(path.mbit()));
            rates.push(path.mbit());
        }
        assert_eq!(rates, [10.0, 20.0, 40.0, 80.0, 160.0, 100.0]);
        assert!(path.rate.is_full() && path.rate.is_found());
    }

    #[test]
    fn the_rate_does_not_climb_when_the_speed_does_not_follow() {
        let mut path = Path::new();
        for _ in 0..20 {
            // Neither loss nor a delay, but only 12 Mbit/s arrive.
            path.step(1.0, arrived(path.mbit().min(12.0), 100, 0));
        }
        assert_eq!(path.mbit(), 20.0);
    }

    #[test]
    fn light_traffic_does_not_lower_the_rate() {
        // A line that was found, and a new path.
        for mut path in [Path::at_100(), Path::new()] {
            let rate = path.mbit();
            // Slow, late, a little loss, and a burst of it every 0.5 s.
            for i in 0..200 {
                let lost = [0, 1, 1, 0, 42][i % 5];
                let report = ReportInterval {
                    owd_rise_us: 8_000,
                    ..arrived(5.0, 45, lost)
                };
                path.step(5.0 / rate, report);
                assert_eq!(path.mbit(), rate, "{i}");
            }
        }
    }

    #[test]
    fn a_guess_is_not_below_what_got_through() {
        // 15 Mbit/s make a new path climb, but don't fill it.
        let mut path = Path::new();
        for i in 0..200 {
            let share = (15.0 / path.mbit()).min(1.0);
            let sent = share * path.mbit();
            // Every 0.5 s a fifth of a report is lost.
            let lost = if i % 5 == 4 && share < 0.8 { 0.2 } else { 0.0 };
            let packets = |mbit: f64| (mbit * 10.0) as u32;
            path.step(share, arrived(sent * (1.0 - lost), packets(sent), packets(sent * lost)));
            assert!(path.mbit() >= 10.0 && (i < 5 || path.mbit() >= 15.0), "{i}");
        }
        assert!(path.rate.speeds.is_empty() && path.rate.guess.is_some());
    }

    #[test]
    fn slow_reports_without_loss_do_not_save_a_rate_far_over_the_line() {
        // As in `a_rate_far_over_the_line_gives_way_to_losses`, but now and then nothing is lost,
        // because less was sent.
        let mut path = Path::at_100();
        let mut reports = 0;
        while path.mbit() == 100.0 && reports < 100 {
            reports += 1;
            if reports % 2 == 1 {
                path.step(0.3, arrived(10.0, 100, 200));
            } else {
                path.step(0.1, arrived(10.0, 100, 0));
            }
        }
        // The 100 Mbit/s from before are too old after 2 s. Then the third with loss counts.
        assert_eq!((reports, path.mbit()), (25, 10.0));
    }

    #[test]
    fn near_silence_is_not_part_of_the_speed_after_it() {
        let mut path = Path::at_100();
        let late = |mbit: f64, packets| ReportInterval {
            owd_rise_us: 8_000,
            ..arrived(mbit, packets, 0)
        };
        for quiet in 0..12 {
            for _ in 0..quiet {
                path.step(0.003, late(0.3, 3));
            }
            for _ in 0..5 {
                path.step(1.0, late(path.mbit(), 900));
                assert!(path.mbit() >= 90.0, "{quiet}: {}", path.mbit());
            }
        }
    }

    #[test]
    fn a_probe_that_shows_nothing_has_not_failed() {
        let mut path = Path::at_100();
        let probes = |path: &Path| matches!(path.rate.phase, Phase::Probe { .. });
        while !probes(&path) {
            path.step(1.0, line_100(path.mbit()));
        }
        let before = path.rate.probe_every;
        while probes(&path) {
            let report = ReportInterval {
                span: None,
                ..line_100(100.0)
            };
            path.step(1.0, report);
        }
        assert_eq!(path.rate.probe_every, before);
    }

    #[test]
    fn a_probe_of_a_slow_line_is_more_than_a_packet() {
        let mut path = Path::new();
        while path.mbit() != 1.0 || matches!(path.rate.phase, Phase::Climb(_)) {
            path.step(1.0, arrived(1.0, 10, 70));
        }
        // 1 Mbit/s are 10 packets in 100 ms.
        let mut most = 0.0;
        for _ in 0..100 {
            path.step(1.0, arrived(path.mbit().min(1.0), 10, 0));
            most = path.mbit().max(most);
        }
        assert_eq!(most, 1.2);
    }

    #[test]
    fn a_rate_far_over_the_line_gives_way_to_losses() {
        // The line is down to 10 Mbit/s, and TCP offers only 30 because of the losses.
        let mut path = Path::at_100();
        let mut reports = 0;
        while path.mbit() == 100.0 && reports < 100 {
            path.step(0.3, arrived(10.0, 100, 200));
            reports += 1;
        }
        // For 2 s it may be a bad moment: 100 Mbit/s got through before. Then two may be chance,
        // and the third counts. So the rate gives way after 2.3 s.
        assert_eq!((reports, path.mbit()), (23, 10.0));
        for _ in 0..10 {
            path.step(1.0, arrived(path.mbit().min(10.0), 100, 40));
        }
        assert_eq!(path.mbit(), 10.0);
    }

    #[test]
    fn one_slow_report_is_an_outage_and_three_are_a_slower_line() {
        let mut path = Path::at_100();
        for _ in 0..2 {
            path.step(1.0, arrived(30.0, 300, 700));
            assert_eq!(path.mbit(), 100.0);
        }
        path.step(1.0, line_100(100.0));
        for _ in 0..2 {
            path.step(1.0, arrived(30.0, 300, 700));
        }
        assert_eq!(path.mbit(), 100.0);
        path.step(1.0, arrived(30.0, 300, 700));
        assert_eq!(path.mbit(), 30.0);
    }

    #[test]
    fn plain_reports_give_no_speed() {
        let mut path = Path::new();
        for i in 0..100 {
            let mut report = arrived(path.mbit(), 100, if i > 50 { 30 } else { 0 });
            report.span = None;
            path.step(1.0, report);
            assert_eq!(path.mbit(), 10.0);
        }
        assert!(path.rate.is_full());
    }

    #[test]
    fn after_a_lost_report_only_bytes_and_span_make_the_speed() {
        // The packets and the losses cover two intervals, the bytes and the span one.
        let mut path = Path::at_100();
        for _ in 0..3 {
            path.step(1.0, arrived(90.0, 2 * 900, 2 * 100));
        }
        assert_eq!(path.mbit(), 90.0);
    }

    #[test]
    fn short_intervals_are_added_up() {
        // A line of 1 Mbit/s: 10 packets in 100 ms. Its speed takes two reports.
        let mut path = Path::new();
        for _ in 0..10 {
            path.step(1.0, arrived(1.0, 10, 70));
        }
        assert_eq!(path.mbit(), 1.0);
    }

    #[test]
    fn a_queue_with_less_arriving_is_a_full_line_and_jitter_is_not() {
        let late = |mbit: f64| ReportInterval {
            owd_rise_us: 12_000,
            ..arrived(mbit, 500, 0)
        };
        // All of it arrives, only later: jitter, or a queue that stays. It gets time to empty.
        let mut path = Path::at_100();
        for _ in 0..10 {
            path.step(1.0, late(path.mbit()));
            assert!(!path.rate.is_full());
        }
        assert_eq!(path.mbit(), 96.0);
        path.step(1.0, arrived(96.0, 900, 0));
        assert_eq!(path.mbit(), 100.0);
        // Less arrives: the line got slower.
        for _ in 0..8 {
            path.step(1.0, late(60.0));
        }
        assert!((55.0..=60.0).contains(&path.mbit()), "{}", path.mbit());
    }

    #[test]
    fn a_failed_probe_makes_the_next_one_wait_longer() {
        let mut path = Path::at_100();
        let mut probes = Vec::new();
        for i in 0..2_000 {
            let before = path.mbit();
            path.step(1.0, line_100(before));
            if path.mbit() > before {
                probes.push(i);
            }
        }
        // In steps of 100 ms: twice as far apart each time, up to 40 s.
        let gaps: Vec<i32> = probes.windows(2).map(|w| w[1] - w[0]).collect();
        assert!((95..=110).contains(&gaps[0]), "{gaps:?}");
        assert!((195..=210).contains(&gaps[1]), "{gaps:?}");
        assert!((395..=410).contains(&gaps[2]), "{gaps:?}");
        assert!((395..=410).contains(&gaps[3]), "{gaps:?}");
    }

    #[test]
    fn loss_does_not_put_a_probe_off() {
        let mut path = Path::at_100();
        // A tenth is lost in every tenth report, whatever the rate is.
        let steps = (1..200).find(|i| {
            path.step(1.0, arrived(100.0, 1_000, if i % 10 == 0 { 100 } else { 0 }));
            path.mbit() > 100.0
        });
        assert!(steps.is_some_and(|i| i <= 60), "{steps:?}");
    }

    #[test]
    fn a_probe_in_an_outage_has_not_failed() {
        let mut path = Path::at_100();
        let probes = |path: &Path| matches!(path.rate.phase, Phase::Probe { .. });
        // Two probes fail. The third falls into an outage.
        for _ in 0..3 {
            while probes(&path) {
                path.step(1.0, line_100(path.mbit()));
            }
            while !probes(&path) {
                path.step(1.0, line_100(path.mbit()));
            }
        }
        let before = path.rate.probe_every;
        path.step(1.0, arrived(50.0, 500, 500));
        assert!(!probes(&path) && path.mbit() == 100.0);
        path.step(1.0, line_100(100.0));
        assert!(probes(&path));
        assert_eq!(path.rate.probe_every, before);
    }

    #[test]
    fn a_path_that_was_not_paced_starts_at_its_speed() {
        let mut path = Path::new();
        path.step(8.0, arrived(80.0, 800, 0));
        assert_eq!(path.mbit(), 80.0);
        // A report of more than was sent does not raise it further than that.
        path.step(0.0, arrived(1e6, 800, 0));
        assert_eq!(path.mbit(), 80.0);
    }

    #[test]
    fn a_peer_that_lies_changes_nothing_but_its_own_rate() {
        let spans = [None, Some(0), Some(1), Some(20_000), Some(u64::from(u32::MAX))];
        let numbers = [0, 1, 19, 20, 1_000, u32::MAX];
        let mut path = Path::new();
        let mut random = 1u64;
        let mut pick = |n: usize| {
            random = random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (random >> 33) as usize % n
        };
        let mut sent = 0.0f64;
        for _ in 0..20_000 {
            let report = ReportInterval {
                bytes: [0, 1, 125_000, u64::MAX][pick(4)],
                packets: numbers[pick(6)],
                lost: numbers[pick(6)],
                owd_rise_us: numbers[pick(6)],
                span: spans[pick(5)].map(Duration::from_micros),
            };
            // What is sent ends at 50 Mbit/s.
            let share = (50.0 / path.mbit()).min(1.0);
            sent = sent.max(share * path.mbit());
            path.step(share, report);
            check_bounds(&path.rate);
            // Busy ends at 80 % of the rate, and a climb doubles it.
            assert!(path.mbit() <= 2.0 * sent / BUSY_SHARE + 1.0, "{}", path.mbit());
        }
        // Many reports at one moment, and times that go back.
        let now = path.now;
        for i in 0..1_000u32 {
            let at = now - 5 * MS * (i % 7);
            path.rate.on_sent(1_400, at);
            path.rate.on_report_limited(&arrived(1e9, u32::MAX, 0), Some(0), at);
            check_bounds(&path.rate);
        }
    }

    #[test]
    fn a_pause_starts_the_measurement_again() {
        let mut path = Path::at_100();
        path.now += Duration::from_secs(60);
        path.rate.on_sent(0, path.now);
        // The minute is not part of the interval: this one is busy, and full.
        path.step(1.0, arrived(95.0, 950, 100));
        path.step(1.0, arrived(95.0, 950, 100));
        assert_eq!(path.mbit(), 95.0);
    }
}
