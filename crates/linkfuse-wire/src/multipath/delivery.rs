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
//!   never lowers the rate, but for the cases below.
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
//! Often TCP slows down before a report is full. But a line that drops what is over its speed,
//! without a queue, tells its speed in another way: what was sent *between two losses* is what it
//! carries, however unevenly TCP sent it. This counts from one loss to the first one that comes 0.5 s
//! or more after it; closer ones in between don't end it. All of it is dropped, and the next loss
//! starts anew, when the delay limit held the sender, or when nearly nothing was sent in a report
//! (under 5 % of what the rate allows): silence says nothing about the line. To leave out only that
//! report would be wrong: full load from long ago would count with what is sent now.
//!
//! - *Clearly less than the rate allowed* went out, and the path was busy, or its top is *unsure*:
//!   that speed is the top. Unsure is a climb, a guess (below), and what a probe's climb found,
//!   until the next probe: a policed line may have let a burst through. When the line turns out to
//!   be the one from before that climb, the rate goes back to the old top.
//! - *As much as the rate allowed* went out: the rate may be a little over the line's speed. The
//!   losses then keep TCP from filling the path, and a second line with a daily cap never gets to
//!   help. So the rate takes a *step* of 1.5 % down, and one more with each loss, as long as each
//!   step takes away half of the loss. Else the loss is not the rate's: the steps are taken back,
//!   and the next one waits twice as long, up to 40 s.
//!
//! On a line that always loses a little, TCP may never send as much as the line carries. What was
//! sent between two losses is then TCP's speed, not the line's. `is_seen_full` tells the two apart.
//! The scheduler asks it before it paces a line that has nothing to share. It belongs to the top:
//!
//! - Losses that a line always has come evenly. What a full line drops comes in a *burst*: clearly
//!   more is lost in the report that ends the run than its share in the run before. So a top is
//!   seen full when a full report showed it, or a run that ended with a burst or a full report.
//! - In a climb nothing is seen yet. When the rate goes back to an old top, that one is as full as
//!   it was.
//!
//! A line with a long queue (20 ms and more) loses nothing for a long time. There a top that is
//! unsure, or the start rate, gives way when what arrives would not make the path busy (but not when
//! it is under 5 %). And a loss counts for every top, busy or not: a line that got slower may never
//! be busy again, as TCP sends less. But it may be the queue of other traffic on the line. So this
//! is a *trial*: a queue of our own is gone within 2 s. If not, the rate goes back up, and the next
//! trial waits as the steps do.
//!
//! The queue of other traffic can end in that time too. In light traffic the rate would then stay at
//! what this PC happened to send. So when the queue of a trial ends, a probe comes at once. When more
//! arrives, the line was not full and the trial was wrong: the rate climbs, and the next trial waits
//! longer. When not, the queue was ours, and the lower rate stays. A probe that was not filled says
//! nothing here either: TCP that has just slowed down looks like light traffic.
//! While the delay limit holds the sender, and for 40 s after, there is no trial without a loss: the
//! limit does the same, and what arrives is its speed, not the line's.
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

/// Nearly nothing was sent when it is less than this share of what the rate allows. That says
/// nothing about the line.
const SMALL: f64 = 0.05;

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

/// A report with this many lost datagrams is a loss. One or two may be chance.
const LOST: u32 = 3;

/// What was sent between two losses shows the line's speed when it took at least this long. Losses
/// that come sooner are passed over.
const RUN_FOR: Duration = Duration::from_millis(500);

/// It is clearly less than the rate below this share of it.
const RUN_SHARE: f64 = 0.98;

/// A step down is to this share of the rate. It helps when less than `HELPS` of the loss is left.
const STEP: f64 = 0.985;
const HELPS: f64 = 0.5;

/// A queue longer than this may lower the rate when less than `BUSY_SHARE` of the rate arrives, or at
/// a loss. That trial is over after `SETTLE_FOR`.
const LONG_QUEUE_US: u32 = 20_000;

/// A pause in sending longer than this ends the measurement. It starts again at the next send.
const IDLE: Duration = Duration::from_secs(1);

/// The estimated rate of one path, for a peer that sends timed reports. Feed it every send
/// (`on_sent`) and every report about the path (`on_report_limited`), as `PathRate`.
#[derive(Debug, Clone)]
pub struct DeliveryRate {
    rate: u64,
    full: bool,
    found: bool,
    /// See `is_seen_full`.
    seen_full: bool,
    /// `seen_full` of the top before the last climb.
    seen_before: bool,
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
    /// The top before the last climb, and `probe_every` then, until a probe of the new top starts.
    /// The climb may have ended on a burst that a policed line let through.
    old: Option<(f64, Duration)>,
    last_sent: Option<Instant>,
    sending: Sending,
    arrived: Arrived,
    loss: Loss,
    /// The delays of the last reports, in microseconds, and when they came.
    rises: VecDeque<(Instant, u32)>,
    /// Since the last loss. `None`: there was none at this rate.
    run: Option<Run>,
    /// The rate may be a little over the line's speed: the top before the first step down, and the
    /// share that was lost before the last one.
    step: Option<(f64, f64)>,
    next_step: Later,
    /// The rate went down because of a long queue. That may be the queue of other traffic.
    trial: Option<Trial>,
    /// When the delay limit last held the sender.
    held: Option<Instant>,
    next_trial: Later,
}

/// What was sent since the last loss, and what was lost of it, in bits.
#[derive(Debug, Clone, Copy, Default)]
struct Run {
    sent: Sent,
    lost: f64,
}

impl Run {
    /// Report `r`, which came after this run, says that clearly more was lost than the run's share.
    fn ends_in_burst(&self, r: &ReportInterval) -> bool {
        let share = self.lost / self.sent.bits.max(1.0);
        let usual = share * (f64::from(r.packets) + f64::from(r.lost));
        f64::from(r.lost) > usual + SIGMAS * usual.sqrt()
    }
}

/// A lower rate that goes back up when the queue stays long until `until`, or when the probe after it
/// shows that the line was not full.
#[derive(Debug, Clone, Copy)]
struct Trial {
    until: Instant,
    /// The queue is gone, and the probe is on its way.
    over: bool,
    /// The rate before, whether it was one of a climb, and `seen_full` then.
    from: f64,
    climb: bool,
    seen_full: bool,
}

/// When to try again to go down, and how long the wait was. It doubles each time that did not help.
#[derive(Debug, Clone, Copy)]
struct Later {
    at: Option<Instant>,
    wait: Duration,
}

impl Later {
    const NEW: Self = Self {
        at: None,
        wait: PROBE_EVERY,
    };

    fn is_due(&self, now: Instant) -> bool {
        self.at.is_none_or(|at| now >= at)
    }

    fn wait(&mut self, now: Instant) {
        self.at = now.checked_add(self.wait);
    }

    fn wait_longer(&mut self, now: Instant) {
        self.wait = (self.wait * 2).min(MAX_PROBE_EVERY);
        self.wait(now);
    }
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
            seen_full: false,
            seen_before: false,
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
            old: None,
            last_sent: None,
            sending: Sending::default(),
            arrived: Arrived::default(),
            loss: Loss::default(),
            rises: VecDeque::new(),
            run: None,
            step: None,
            next_step: Later::NEW,
            trial: None,
            held: None,
            next_trial: Later::NEW,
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
            self.run = None;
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
        if limit_bps.is_some_and(|bps| bps < self.rate) {
            // The delay limit held the sender: what was sent says nothing about the line.
            self.run = None;
            self.rises.clear();
            self.held = Some(now);
        }
        if self.sending.current.bits < SMALL * self.sending.current.allowed {
            self.run = None;
        }
        let burst = self.run.as_ref().is_some_and(|run| run.ends_in_burst(r));
        if let Some(run) = &mut self.run {
            run.sent = run.sent.plus(&self.sending.current);
            // The lost ones are as long as the mean of what arrived.
            let len = r.bytes as f64 * 8.0 / f64::from(r.packets.max(1));
            run.lost += f64::from(r.lost) * len;
        }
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
        let arrives = speed(QUEUE_REPORTS).filter(|_| measured);
        let short = queue.is_some()
            && arrives.is_some_and(|bps| bps < SHORT * self.arrived.sent(QUEUE_REPORTS).bps());
        self.full = lossy || short;
        let speed = if lossy { speed(1) } else { arrives };
        let speed = speed.filter(|_| measured && self.full);
        let last = self.arrived.bps(1).filter(|_| measured);
        let last = last.and_then(|bps| Some(bps.min(sent_bps?)));

        // One report with a delay is enough here, as in `PathRate`.
        let shown = lossy || r.owd_rise_us > QUEUE_RISE_US;
        let held = limit_bps.map_or(f64::INFINITY, |bps| bps as f64 * sent.time.as_secs_f64());
        self.found |= shown && sends && sent.bits >= FOUND_SHARE * sent.allowed.min(held);

        self.on_clean(r, now);
        let long_queue = queue.is_some_and(|us| us > LONG_QUEUE_US);
        if let Some(trial) = &mut self.trial {
            if !long_queue && !trial.over {
                // It is gone. A probe shows whether it was this path's (see the module text).
                trial.over = true;
                self.next_probe = Some(now);
            } else if long_queue && !trial.over && now >= trial.until {
                let trial = *trial;
                self.take_back(trial, now);
            }
        }
        let long_queue = long_queue && self.next_trial.is_due(now);
        if r.lost >= LOST && self.on_loss(long_queue, burst, now) {
            return;
        }
        if long_queue
            && !self.full
            && self.held.is_none_or(|t| now.saturating_duration_since(t) >= MAX_PROBE_EVERY)
            && (self.is_unsure() || matches!(self.phase, Phase::Climb(_)))
            && let Some(bps) = arrives.filter(|bps| *bps < BUSY_SHARE * self.rate as f64)
            && bps >= SMALL * self.rate as f64
        {
            self.start_trial(now);
            self.on_less(bps, false, now);
            return;
        }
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

    /// True in a climb, and until a busy path showed the top after it. After a probe's climb: until
    /// the next probe.
    fn is_unsure(&self) -> bool {
        let climbs = matches!(self.phase, Phase::Climb(_)) && self.best > 0.0;
        climbs || self.old.is_some() || (self.guess.is_some() && self.speeds.is_empty())
    }

    /// Datagrams were lost. Judges what was sent since the loss before (see the module text).
    /// `burst`: more of them than in the run before. True when that says enough about the rate.
    fn on_loss(&mut self, long_queue: bool, burst: bool, now: Instant) -> bool {
        let run = self.run.get_or_insert_default();
        if run.sent.time < RUN_FOR {
            return false;
        }
        let Run { sent, lost } = std::mem::take(run);
        let busy = sent.is_busy();
        // Of what the rate allowed then: it was lower while a queue emptied.
        let share = sent.bits / sent.allowed.max(1.0);
        let steady = busy && !self.full && matches!(self.phase, Phase::Top);
        if (steady || long_queue || self.is_unsure()) && share < RUN_SHARE {
            if long_queue {
                self.start_trial(now);
            }
            self.on_less(share * self.rate as f64, busy, now);
            self.seen_full |= self.full || burst;
            return true;
        }
        if steady {
            self.step_down(lost / sent.bits.max(1.0), now);
        }
        steady
    }

    /// The share `lost` was lost although the rate looks right. Takes the rate a little down, or
    /// back up when the step before did not help.
    fn step_down(&mut self, lost: f64, now: Instant) {
        let top = match self.step.take() {
            Some((from, before)) if lost > HELPS * before => {
                self.next_step.wait_longer(now);
                from
            }
            None if !self.next_step.is_due(now) => return,
            step => {
                if step.is_none() {
                    self.next_step.wait(now);
                }
                self.step = Some((step.map_or(self.top(), |s| s.0), lost));
                STEP * self.rate as f64
            }
        };
        self.guess = None;
        self.speeds = VecDeque::from([top]);
        self.set_rate(top, now);
    }

    /// The rate is about to go down because of a long queue.
    fn start_trial(&mut self, now: Instant) {
        if self.trial.is_none() {
            self.trial = Some(Trial {
                until: now + SETTLE_FOR,
                over: false,
                from: self.rate as f64,
                climb: matches!(self.phase, Phase::Climb(_)),
                seen_full: self.seen_full,
            });
        }
    }

    /// The queue of this path would be gone by now. It is the queue of other traffic: the rate goes
    /// back up.
    fn take_back(&mut self, trial: Trial, now: Instant) {
        self.trial = None;
        self.next_trial.wait_longer(now);
        self.run = None;
        // What waited now goes out at once. With the delay that is there, it would look like a full
        // line: a queue counts again after a few reports.
        self.rises.clear();
        self.guess = None;
        self.speeds.clear();
        if trial.climb {
            self.climb(None, self.best, trial.from, now);
        } else {
            self.speeds.push_back(trial.from);
            self.seen_full = trial.seen_full;
            self.follow_top(now);
        }
    }

    /// The line carries `bps`, clearly less than the rate. When the path was not `busy` that is a
    /// guess.
    fn on_less(&mut self, bps: f64, busy: bool, now: Instant) {
        // What was sent at the old rate says nothing about the new one.
        self.run = None;
        self.seen_full = false;
        if self.end_climb(bps, now) {
            return;
        }
        if let Some((old, wait)) = self.old.take()
            && bps <= SAME * old
        {
            // It is the line from before the climb.
            self.seen_full = self.seen_before;
            self.guess = None;
            self.speeds = VecDeque::from([old]);
            (self.probed, self.probe_every) = (old, wait);
            self.probe_failed();
            self.follow_top(now);
            return;
        }
        self.speeds.clear();
        self.guess = None;
        self.too_fast = None;
        self.step = None;
        if busy {
            self.speeds.push_back(bps);
        } else {
            self.guess = Some(bps);
        }
        self.top_since = Some(now);
        self.follow_top(now);
        self.probe_new_top(now);
    }

    /// Ends a climb, if there is one, on a line that carried `bps`. True when that is the line from
    /// before the climb: the rate is back at its top.
    fn end_climb(&mut self, bps: f64, now: Instant) -> bool {
        let Phase::Climb(before) = self.phase else {
            return false;
        };
        if before.is_some_and(|before| bps <= SAME * before) {
            self.seen_full |= self.seen_before;
            self.probe_failed();
            self.follow_top(now);
            return true;
        }
        self.speeds.clear();
        self.guess = None;
        self.step = None;
        self.old = before.map(|before| (before, self.probe_every));
        self.top_since = Some(now);
        self.probe_every = PROBE_EVERY;
        self.probed = f64::INFINITY;
        self.failed = false;
        false
    }

    /// The full line carried `bps`. When the path was not `busy` that is a guess.
    fn on_full(&mut self, bps: f64, busy: bool, now: Instant) {
        self.seen_full = true;
        let settled = self.is_settled(now);
        if self.end_climb(bps, now) {
            return;
        }
        match self.phase {
            // Less than the top arrived: that loss was not the probe's. The probe comes again.
            Phase::Probe { .. } if FASTER * bps < self.top() => self.probed = f64::INFINITY,
            Phase::Probe { .. } => {
                self.trial = None;
                self.probe_failed();
            }
            Phase::Climb(_) | Phase::Top => {}
        }
        if settled && bps < SLOWER * self.top() {
            self.slower.push(bps);
            if self.slower.len() == SPEEDS {
                self.speeds = self.slower.drain(..).collect();
                self.step = None;
                self.old = None;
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
        let paced = sent.bits <= UNPACED * sent.allowed;
        let rate = self.rate as f64;
        // More than the rate can arrive on a paced path too: from a queue that empties.
        if let Some(bps) = bps
            && !paced
            && bps > CATCH_UP * rate
        {
            self.climb(None, bps, bps, now);
            return;
        }
        match self.phase {
            Phase::Climb(before) => {
                if let Some(bps) = bps
                    && busy
                    && paced
                    && bps >= FOLLOWS * rate
                {
                    let by = before.map_or(CLIMB, |_| CLIMB_AGAIN);
                    self.best = self.best.max(bps);
                    self.run = None;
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
                    if self.trial.is_some() {
                        self.next_trial.wait_longer(now);
                    }
                    self.climb(Some(top), bps, top * CLIMB_AGAIN, now);
                } else if now.saturating_duration_since(until) >= JUDGE_FOR {
                    // A probe that could not show anything did not fail.
                    if shown && busy {
                        self.trial = None;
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
        self.seen_before = self.seen_full;
        self.seen_full = false;
        self.old = None;
        self.run = None;
        self.trial = None;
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
        self.old = None;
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

    /// True when the rate goes by a speed at which the line was full. False in a climb, and while
    /// the rate goes by what was sent between losses that the line always has: that may be all that
    /// TCP sends (see the module text).
    pub fn is_seen_full(&self) -> bool {
        self.seen_full
    }

    /// True while the rate climbs. It may then be far over the line's speed.
    pub fn is_climbing(&self) -> bool {
        matches!(self.phase, Phase::Climb(_))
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
            self.step_held(sent, report, None);
        }

        /// The same, with the sender's delay limit in Mbit/s.
        fn step_held(&mut self, sent: f64, report: ReportInterval, limit: Option<f64>) {
            let part = self.rate.rate_bps() as f64 * sent / 80.0 / 10.0;
            for _ in 0..10 {
                self.now += 10 * MS;
                self.rate.on_sent(part as usize, self.now);
            }
            let limit = limit.map(|mbit| (mbit * MBIT) as u64);
            self.rate.on_report_limited(&report, limit, self.now);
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
        assert!(rate.run.is_none_or(|r| r.lost.is_finite() && r.sent.bits.is_finite()));
        assert!(rate.step.is_none_or(|f| f.0.is_finite() && f.1.is_finite()));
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
    fn a_queue_that_empties_is_not_a_faster_line() {
        let mut path = Path::at_100();
        let late = |mbit: f64| ReportInterval {
            owd_rise_us: 150_000,
            ..arrived(mbit, 900, 0)
        };
        for _ in 0..3 {
            path.step(1.0, late(100.0));
        }
        // The rate is down to half, so that the queue empties. It does so at the line's speed.
        for _ in 0..5 {
            assert_eq!(path.mbit(), 50.0);
            path.step(1.0, late(100.0));
        }
    }

    /// A path in a first climb, at 160 Mbit/s.
    fn at_160() -> Path {
        let mut path = Path::new();
        while path.mbit() < 160.0 {
            path.step(1.0, arrived(path.mbit(), 500, 0));
        }
        path
    }

    #[test]
    fn what_was_sent_between_two_losses_ends_a_climb() {
        let mut path = at_160();
        // TCP sends 60 of the 160 Mbit/s, and a few packets are lost now and then.
        for i in 0..12 {
            let lost = if i % 6 == 0 { 5 } else { 0 };
            path.step(60.0 / path.mbit(), arrived(60.0, 600, lost));
            // The first loss only starts the count.
            let rate = path.mbit();
            let right = if i < 6 { 160.0..=160.0 } else { 59.0..=64.0 };
            assert!(right.contains(&rate), "{i}: {rate}");
        }
    }

    #[test]
    fn only_a_full_report_shows_the_line_full() {
        // The first full report ends the climb.
        let mut path = Path::new();
        while path.mbit() <= 100.0 {
            assert!(!path.rate.is_seen_full(), "{}", path.mbit());
            path.step(1.0, line_100(path.mbit()));
        }
        path.step(1.0, line_100(path.mbit()));
        assert!(path.rate.is_seen_full());
        // A good report changes nothing.
        path.step(1.0, line_100(path.mbit()));
        assert!(path.rate.is_seen_full());
        // Later TCP sends 85 % of the rate and always loses a little: that is TCP's speed.
        let mut path = Path::at_100();
        assert!(path.rate.is_seen_full());
        for _ in 0..12 {
            path.step(0.85, arrived(0.85 * path.mbit(), 800, 8));
        }
        assert!(path.mbit() < 90.0, "{}", path.mbit());
        assert!(!path.rate.is_seen_full());
    }

    /// A line that was full gets faster: a probe finds it, and the rate climbs. The line is not seen
    /// full then, so only `is_climbing` tells it from one that TCP can't fill.
    #[test]
    fn a_climb_is_told_from_a_top_that_was_not_full() {
        let mut path = Path::new();
        assert!(path.rate.is_climbing(), "the first climb");
        for _ in 0..30 {
            path.step(1.0, line_100(path.mbit()));
        }
        assert!(!path.rate.is_climbing());
        let mut climbed = false;
        for _ in 0..200 {
            path.step(1.0, arrived(path.mbit(), 1000, 0));
            climbed |= path.rate.is_climbing();
            assert_eq!(path.rate.is_seen_full(), !path.rate.is_climbing());
        }
        assert!(climbed);
        // The new top goes by even loss.
        let mbit = 0.6 * path.mbit();
        for _ in 0..30 {
            path.step(mbit / path.mbit(), arrived(mbit, 1000, 8));
        }
        assert!(!path.rate.is_seen_full() && !path.rate.is_climbing(), "{}", path.mbit());
    }

    #[test]
    fn a_burst_of_loss_shows_the_line_full_and_even_loss_does_not() {
        // TCP sends 60 of the 160 Mbit/s of a climb. The first loss starts a run, and the last
        // report ends it after 0.5 s. What was lost in the four between them says whether its loss
        // is one that the line always has.
        for (before, last, full) in [(0, 5, true), (5, 5, false), (5, 11, false), (5, 12, true)] {
            let mut path = at_160();
            path.step(60.0 / path.mbit(), arrived(60.0, 600, 3));
            for _ in 0..4 {
                path.step(60.0 / path.mbit(), arrived(60.0, 600, before));
            }
            assert!(path.mbit() > 150.0, "{before} {last}: {}", path.mbit());
            path.step(60.0 / path.mbit(), arrived(60.0, 600, last));
            assert!((55.0..=64.0).contains(&path.mbit()), "{before} {last}: {}", path.mbit());
            assert_eq!(path.rate.is_seen_full(), full, "{before} {last}");
        }
    }

    #[test]
    fn a_full_report_that_ends_a_run_shows_the_line_full() {
        // As above, but at the end of the run a queue grew and less arrived than was sent. The loss
        // stays even.
        let mut path = at_160();
        for lost in [3, 5, 5] {
            path.step(60.0 / path.mbit(), arrived(60.0, 600, lost));
        }
        for _ in 0..3 {
            assert!(path.mbit() > 150.0 && !path.rate.is_seen_full(), "{}", path.mbit());
            let report = ReportInterval {
                owd_rise_us: 10_000,
                ..arrived(40.0, 400, 3)
            };
            path.step(60.0 / path.mbit(), report);
        }
        assert!(path.mbit() < 70.0, "{}", path.mbit());
        assert!(path.rate.full && path.rate.is_seen_full());
    }

    #[test]
    fn an_old_top_is_as_full_as_it_was() {
        // A policed line of 100 Mbit/s lets a burst through at a probe, and the rate climbs. In
        // `ended`, a full report ends that climb at 150 first.
        let after = |path: &mut Path, ended: bool| {
            for _ in 0..200 {
                path.step(1.0, arrived(path.mbit(), 900, 0));
                if path.mbit() > if ended { 150.0 } else { 110.0 } {
                    break;
                }
            }
            assert!(path.mbit() > 110.0 && !path.rate.is_seen_full(), "{}", path.mbit());
            if ended {
                path.step(1.0, arrived(150.0, 900, 60));
                assert!((140.0..=151.0).contains(&path.mbit()), "{}", path.mbit());
                assert!(path.rate.is_seen_full());
            }
            // Then it brings 100 again, with a loss now and then: it is the line from before.
            for i in 0..20 {
                if path.mbit() < 110.0 {
                    break;
                }
                let lost = if i % 6 == 0 { 3 } else { 1 };
                path.step(100.0 / path.mbit(), arrived(100.0, 900, lost));
            }
            assert!((99.0..=106.0).contains(&path.mbit()), "{}", path.mbit());
        };
        for ended in [false, true] {
            let mut path = Path::at_100();
            after(&mut path, ended);
            assert!(path.rate.is_seen_full(), "{ended}");
            // The same with a top that no full report showed.
            let mut path = Path::at_100();
            path.rate.seen_full = false;
            after(&mut path, ended);
            assert!(!path.rate.is_seen_full(), "{ended}");
        }
    }

    #[test]
    fn a_queue_of_other_traffic_does_not_hide_that_the_line_was_full() {
        // TCP sends 25 of 100 Mbit/s, and something else keeps a queue with some loss.
        let mut path = Path::at_100();
        let mut low = false;
        for i in 0..40 {
            path.step(25.0 / path.mbit(), at_25(80, if i % 6 == 5 { 3 } else { 1 }));
            if path.mbit() < 50.0 {
                low = true;
                assert!(!path.rate.is_seen_full(), "{i}");
            } else if low {
                assert!(path.rate.is_seen_full(), "{i}");
                return;
            }
        }
        panic!("the trial did not end: {}", path.mbit());
    }

    #[test]
    fn a_climb_forgets_that_the_line_was_full() {
        let mut path = Path::at_100();
        assert!(path.rate.is_seen_full());
        // The line is faster now: a probe finds that.
        for _ in 0..200 {
            path.step(1.0, arrived(path.mbit(), 900, 0));
            if path.mbit() > 110.0 {
                break;
            }
        }
        assert!(path.mbit() > 110.0 && !path.rate.is_seen_full(), "{}", path.mbit());
    }

    #[test]
    fn a_long_queue_ends_a_climb() {
        let late = |us| ReportInterval {
            owd_rise_us: us,
            ..arrived(60.0, 600, 0)
        };
        for (us, rates) in [(15_000, 160.0..=160.0), (40_000, 50.0..=60.0)] {
            let mut path = at_160();
            for _ in 0..4 {
                path.step(60.0 / path.mbit(), late(us));
            }
            assert!(rates.contains(&path.mbit()), "{us}: {}", path.mbit());
        }
    }

    #[test]
    fn a_long_queue_lowers_the_start_rate_too() {
        // The line takes 5 Mbit/s, half the start rate, and TCP keeps its queue full.
        let mut path = Path::new();
        for _ in 0..10 {
            let report = ReportInterval {
                owd_rise_us: 90_000,
                ..arrived(5.0, 45, 0)
            };
            path.step(5.0 / path.mbit(), report);
        }
        assert!(path.mbit() <= 5.0, "{}", path.mbit());
    }

    /// A report of a path that sends 25 Mbit/s, with a queue of `ms`.
    fn at_25(ms: u32, lost: u32) -> ReportInterval {
        ReportInterval {
            owd_rise_us: ms * 1_000,
            ..arrived(25.0, 250, lost)
        }
    }

    #[test]
    fn a_line_that_got_slower_is_not_busy_and_still_lowers_the_rate() {
        // TCP sends the 25 Mbit/s that the line takes now. Its queue is full now and then.
        let mut path = Path::at_100();
        for i in 0..18 {
            let sent = 25.0 / path.mbit();
            path.step(sent, at_25(80, if i % 6 == 5 { 5 } else { 0 }));
        }
        assert!((23.0..=27.0).contains(&path.mbit()), "{}", path.mbit());
        // The queue empties. The rate stays, also when a probe fills the queue again.
        for i in 0..30 {
            path.step(1.0, at_25(if i < 15 { 0 } else { 30 }, 0));
            assert!(path.mbit() <= 27.0, "{i}: {}", path.mbit());
        }
    }

    #[test]
    fn a_queue_of_other_traffic_does_not_keep_the_rate_down() {
        // Light traffic on a new path. Something else on the line keeps a queue of 30 ms.
        let mut path = Path::new();
        let (mut low, mut waits, mut before) = (0, 0.0, 4.0);
        for _ in 0..200 {
            // What waited goes out as fast as the rate allows, and a part of it arrives later.
            waits += 4.0;
            let mbit = path.mbit().min(waits);
            waits -= mbit;
            let report = ReportInterval {
                owd_rise_us: 30_000,
                ..arrived(0.6 * mbit + 0.4 * before, 40, 0)
            };
            before = mbit;
            path.step(mbit / path.mbit(), report);
            low += u32::from(path.mbit() < 10.0);
        }
        // Two trials of 2 s in 20 s: the second one waits 10 s.
        assert!((20..=50).contains(&low), "{low}");
    }

    #[test]
    fn a_queue_of_other_traffic_that_ends_was_not_ours() {
        // Light traffic on a new path. Every 5 s something else fills the line for 1 s.
        let mut path = Path::new();
        let (mut waits, mut most) = (0.0, 0.0);
        for i in 0..400 {
            waits += 4.0;
            let mbit = path.mbit().min(waits);
            waits -= mbit;
            most = f64::max(most, waits);
            let report = ReportInterval {
                owd_rise_us: if i % 50 < 10 { 60_000 } else { 0 },
                ..arrived(mbit, 40, 0)
            };
            path.step(mbit / path.mbit(), report);
        }
        // Never more than 0.2 s of the traffic waits, and the rate is well over the traffic.
        assert!(most <= 8.0, "{most}");
        assert!(path.mbit() >= 5.0, "{}", path.mbit());
    }

    #[test]
    fn a_line_that_nearly_fills_the_rate_lowers_it_too() {
        // The line takes 15 Mbit/s of the 20 after the first climb. That is not busy.
        let mut path = Path::new();
        path.step(1.0, arrived(10.0, 100, 0));
        assert_eq!(path.mbit(), 20.0);
        for _ in 0..10 {
            let report = ReportInterval {
                owd_rise_us: 90_000,
                ..arrived(15.0, 150, 0)
            };
            path.step((15.0 / path.mbit()).min(1.0), report);
        }
        assert!(path.mbit() <= 15.0, "{}", path.mbit());
    }

    #[test]
    fn silence_between_two_losses_is_not_the_speed_of_the_line() {
        let mut path = at_160();
        path.step(60.0 / path.mbit(), arrived(60.0, 600, 5));
        // 30 s of nearly nothing, and then a page with a loss.
        for _ in 0..300 {
            path.step(0.1 / path.mbit(), arrived(0.1, 1, 0));
        }
        path.step(60.0 / path.mbit(), arrived(60.0, 600, 5));
        assert!(path.mbit() >= 60.0, "{}", path.mbit());
    }

    #[test]
    fn a_climb_on_a_burst_goes_back_to_the_old_top() {
        let mut path = Path::at_100();
        while path.mbit() <= 150.0 {
            path.step(1.0, arrived(path.mbit(), 1_000, 0));
        }
        // The burst is over, and that was a busy report. TCP then sends what the line takes.
        path.step(1.0, arrived(150.0, 1_500, 300));
        assert_eq!(path.mbit(), 150.0);
        for i in 0..12 {
            path.step(99.0 / path.mbit(), arrived(98.0, 980, if i % 6 == 0 { 10 } else { 0 }));
        }
        assert_eq!(path.mbit(), 100.0);
    }

    #[test]
    fn time_in_which_the_delay_limit_held_says_nothing_about_the_line() {
        let mut path = at_160();
        for i in 0..20 {
            let lost = if i % 6 == 0 { 5 } else { 0 };
            path.step_held(60.0 / path.mbit(), arrived(60.0, 600, lost), Some(60.0));
            assert_eq!(path.mbit(), 160.0, "{i}");
        }
    }

    #[test]
    fn time_in_which_a_queue_emptied_does_not_lower_the_top() {
        let mut path = Path::at_100();
        for i in 0..20 {
            // A few are lost in each report. For 0.6 s there is a queue.
            let report = ReportInterval {
                owd_rise_us: if (2..8).contains(&i) { 60_000 } else { 0 },
                ..arrived(path.mbit(), 990, 4)
            };
            path.step(1.0, report);
        }
        // At most a step down, which is 1.5 %.
        assert!(path.mbit() >= 98.0, "{}", path.mbit());
    }

    #[test]
    fn a_rate_a_little_over_the_line_steps_down() {
        // The line takes 98 Mbit/s. That is too little loss for a full report.
        let mut path = Path::at_100();
        for _ in 0..40 {
            let sent = path.mbit();
            let lost = ((sent - 98.0) * 10.0).max(0.0) as u32;
            path.step(1.0, arrived(sent.min(98.0), 980, lost));
        }
        assert!((96.0..98.5).contains(&path.mbit()), "{}", path.mbit());
    }

    #[test]
    fn a_step_down_that_does_not_help_is_taken_back() {
        // One percent is lost, whatever the rate is.
        let mut path = Path::at_100();
        let (mut low, mut reports) = (0, 0);
        for _ in 0..600 {
            path.step(1.0, arrived(0.99 * path.mbit().min(100.0), 990, 10));
            low += u32::from(path.mbit() < 99.0);
            reports += 1;
        }
        assert!(low > 0 && low <= reports / 10, "{low}");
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
