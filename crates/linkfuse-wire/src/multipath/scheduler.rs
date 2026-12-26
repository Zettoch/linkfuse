//! The path scheduler: which path each packet goes out on, and when.
//!
//! Both ends use it: the PC for uploads, the server for downloads. Packets wait in two bounded
//! queues, one per class. With priority on, interactive packets go first; with it off, there
//! is one queue in arrival order. Each packet then takes a path by its flags:
//!
//! - No `BONDED` or `TWICE`: the active path, at once, as in 0.7.
//! - `TWICE` (also with `BONDED`): two paths that may carry copies, at once. These are the
//!   paths marked for copies if any are marked, else the two with the lowest round-trip time.
//!   With fewer than two such paths, the active path.
//! - `BONDED`: spread over the bondable paths in proportion to their rates. Each path is paced
//!   by a token bucket at its rate (one exception is below). A capped path takes only what the
//!   uncapped paths cannot (overflow). It is used only under sustained load: once the oldest
//!   bonded packet at the head of a queue has waited more than 5 ms, and that has lasted 200 ms
//!   without a break. A burst such as a web page, or one full read of the server, stays off it.
//!   So does the first ramp of the uncapped paths' rates: until a report of real load showed
//!   each of them full, packets wait for the rate, not for the line. Once on, overflow stays on
//!   for at least 1 s, and until the bonded bytes offered over the last second fit in 90 % of the
//!   uncapped paths' rates. While on, a capped path takes a packet only when such a head has
//!   waited more than 5 ms and no uncapped bucket has the tokens. With one bondable path there
//!   is no bonding and no pacing: the packet goes on that path. With no uncapped bondable path
//!   there is no bonding either: the packet goes on the active path, like a plain one, so a
//!   phone never carries a bonded flow alone.
//!
//! With timed rates and the delay limit (both below), one uncapped path next to capped ones only is
//! not paced from the start: it has nothing to share, so its delay limit alone holds it, as with one
//! bondable path. It is paced once a report showed the line full (`DeliveryRate::is_seen_full`),
//! until its rate climbs again or goes by no more than what TCP sent. On a line that always loses a
//! little, the rate is often no more than what TCP sent lately. A pace at that speed slows TCP
//! down, and the packets that wait for it look like more than the line carries: they would go on
//! the capped path. There they arrive later, and the whole download waits for them.
//!
//! The same goes for a fast line next to much slower ones without a cap (0.9.2). While the fast line
//! is not seen full and has at least twice the rate of the others together, it goes alone and without
//! a pace, and the others take only overflow, as capped ones do. Else the lines share by their rates,
//! as lines of about the same speed always do. The rules around it (`find_ahead`):
//!
//! - It does not start in a climb: the rate may then be far over the line's speed. Nor before the
//!   others' speeds are found: a line that nobody has tried yet is not a slow one.
//! - A line that real load has filled before (`is_found`) must go 1 s without being seen full first.
//!   After a climb, the report that shows it full often comes a little later.
//! - It ends below 1.5 times the others' rates, or when the line is seen full. Without real load that
//!   filled the line, some losses that came together by chance can look like a full line. That does
//!   not end it.
//! - It ends when the delay limit holds the line: one with a queue loses nothing when it is full.
//!
//! The flags come out as they went in: they tell the other end how to treat the flow.
//!
//! A path is bondable while it is alive, may carry extra traffic (`extra_ok`), and its
//! round-trip time is at most twice the best one plus 20 ms. A path far slower to answer than
//! the best one would make the bonded packets wait for it at the receiver. This compares the
//! lowest round-trip times of the last 10 s (`base_rtt`), so a queue that our own download
//! builds on a line does not put the line out. A path already in bonding leaves only above 1.25
//! times that limit, so one near it does not come and go. When no path has a round-trip time
//! (the server), there is no such rule, and paths rank by their order.
//!
//! Every packet sent counts against its path's bucket, paced or not, so the bonded packets on
//! the active path leave room for the plain ones.
//!
//! The delay limit (`set_limits`, with the PC's priority on: the server's downloads, and from
//! 0.9 the PC's uploads to a server that times them): each path also has a
//! `DelayLimit`, which the receiver's reports set. Then every packet waits for its path's
//! limit as well: a bulk packet for its tokens, an interactive one only past its own share.
//! Copies (`TWICE`) count against it but never wait for it. A capped path that is not the
//! active one has no limit: it carries only overflow, and plain pings go on the active path. On
//! mobile data the delay varies without a queue, and a limit would only slow the path. Its rate
//! still paces it. The price: a bonded interactive packet that overflows can meet a queue there.
//! The limit starts new when the path becomes the active one. The server's plain downloads leave
//! from the device's queues, not from these: `plain_ready_at` says when one may go and
//! `charge_plain` counts it. The PC's plain uploads go at once and are counted the same way, but
//! while the limit binds (`limit_binds`) the bulk ones wait here in a queue of their own
//! (`enqueue_plain`). It takes turns with the other bulk queue, so neither starves, and a plain
//! packet that waits for its path never blocks a bonded one that may go on another. Without
//! limits, all this changes nothing.
//!
//! Timed (`set_timed`, 0.9: the server's downloads, for a client that sends timed reports): each
//! path's rate is the speed at which it delivers (`DeliveryRate`), not the one that loss allows
//! (`PathRate`). Then every size counts as the whole datagram, as the receiver counts it.
//! Otherwise the size of the packet in it counts, as in 0.8.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::delivery::DeliveryRate;
use super::limit::DelayLimit;
use super::rate::{PathRate, ReportInterval};
use crate::MAX_PATHS;
use crate::frame::{Flags, HEADER_LEN, MAX_DATAGRAM};
use crate::session::TAG_LEN;

/// The most interactive packets that wait. Over it, new ones are dropped, as on a full link.
pub const INTERACTIVE_QUEUE: usize = 256;

/// The most bulk packets that wait (with priority off: the most packets).
pub const BULK_QUEUE: usize = 1024;

/// IPv4 packets up to this size are interactive: pure TCP ACKs, DNS, game and voice packets.
const SMALL_PACKET: usize = 160;

/// A token bucket holds this much of its path's rate.
const BURST: Duration = Duration::from_millis(5);

/// Plain packets and copies may take a bucket this far below zero (as time at the path's
/// rate). Bonded packets on that path then wait until it is paid back.
const MAX_DEBT: Duration = Duration::from_millis(100);

/// The leave-out rule's margin: a path is bondable up to twice the best base round-trip time
/// plus this.
const LEAVE_OUT_MARGIN: Duration = Duration::from_millis(20);

/// The uncapped paths are behind when the oldest bonded packet at the head of a queue has
/// waited longer than this.
const OVERFLOW_AFTER: Duration = Duration::from_millis(5);

/// A capped path takes bonded packets (overflow) only once the uncapped paths have been behind
/// for this long without a break. A burst, such as a web page, waits a little but is over
/// before this; only sustained load uses a capped link. One full read of the server (256
/// packets, about 360 kB) takes 143 ms at 20 Mbit/s.
const OVERFLOW_SUSTAIN: Duration = Duration::from_millis(200);

/// Overflow, once on, stays on for at least this long. Then it ends once the bonded bytes
/// offered over the last `OVERFLOW_RELEASE` fit in `RELEASE_SHARE` of what the uncapped
/// bondable paths carry in that time. Waits do not keep it on: bursts wait a little, but the
/// uncapped paths carry them alone.
const OVERFLOW_RELEASE: Duration = Duration::from_secs(1);

/// The share of the uncapped bondable paths' rates that the offered load must fit in for
/// overflow to end.
const RELEASE_SHARE: f64 = 0.9;

/// A path goes alone from this many times the rate of the other uncapped ones together on, and until
/// less than `STAYS_AHEAD` times.
const AHEAD: f64 = 2.0;
const STAYS_AHEAD: f64 = 1.5;

/// A path that was full before goes alone only after this long without being seen full.
const AHEAD_AFTER: Duration = Duration::from_secs(1);

/// The offered load is counted in buckets of this length. `LOAD_BUCKETS` whole buckets make
/// `OVERFLOW_RELEASE`.
const LOAD_BUCKET: Duration = Duration::from_millis(100);

/// The whole buckets in the offered load's window.
const LOAD_BUCKETS: u64 = 10;

/// What a datagram holds besides its packet.
const OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// A packet's priority class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Interactive,
    Bulk,
}

/// The scheduler's queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueId {
    Interactive,
    Bulk,
    Plain,
}

impl QueueId {
    /// The class of its packets.
    fn class(self) -> Class {
        match self {
            QueueId::Interactive => Class::Interactive,
            QueueId::Bulk | QueueId::Plain => Class::Bulk,
        }
    }
}

/// The class of `packet`: interactive when `flags` has `INTERACTIVE` (a listed game), or when
/// it is an IPv4 packet of at most 160 bytes. Bulk otherwise.
pub fn classify(packet: &[u8], flags: Flags) -> Class {
    let small_ipv4 = packet.len() <= SMALL_PACKET && packet.first().is_some_and(|&b| b >> 4 == 4);
    if flags.contains(Flags::INTERACTIVE) || small_ipv4 {
        Class::Interactive
    } else {
        Class::Bulk
    }
}

/// What the scheduler needs to know about one path.
///
/// The PC knows each path's round-trip time. The server does not: it passes the PC's plan in
/// plan order, with `srtt: None` on every path, `capped` from the entry's `overflow` and
/// `copies` from its `copies`, and `copies_only` for an entry with share 0 that is not an
/// overflow path. When no path has an srtt, every alive `extra_ok` path that is not
/// `copies_only` is bondable, and paths rank by their `set_paths` order instead of by srtt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathView {
    pub path: u8,
    pub alive: bool,
    /// The smoothed round-trip time. `None` before the first measurement. While other paths
    /// have one, such a path is not used for bonding or copies.
    pub srtt: Option<Duration>,
    /// The lowest round-trip time of the last 10 s: the line without the queue our own traffic
    /// builds on it. Only the leave-out rule uses it. `None`: `srtt` stands in.
    pub base_rtt: Option<Duration>,
    /// The link has a data cap: it takes bonded packets only as overflow.
    pub capped: bool,
    /// The path may carry bonded or copied packets: healthy, not degraded, and if capped then
    /// listed and under its cap.
    pub extra_ok: bool,
    /// The path is chosen for copies. When any alive `extra_ok` path is marked, copies go only
    /// on marked paths.
    pub copies: bool,
    /// The path carries copies only: it is never bondable and never takes overflow. It can
    /// still be one of the two paths of send-twice copies.
    pub copies_only: bool,
}

/// Where one packet goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Send {
    /// On this path.
    One(u8),
    /// The same datagram on both paths.
    Twice(u8, u8),
}

/// A path's rate, with the estimator that `Scheduler::set_timed` chose.
enum Rate {
    /// From the loss, as in 0.8.
    Loss(PathRate),
    /// From the times in the receiver's reports. It is much bigger, so it has its own memory.
    Timed(Box<DeliveryRate>),
}

impl Rate {
    fn new(timed: bool) -> Rate {
        if timed {
            Rate::Timed(Box::default())
        } else {
            Rate::Loss(PathRate::new())
        }
    }

    fn on_sent(&mut self, bytes: usize, now: Instant) {
        match self {
            Rate::Loss(rate) => rate.on_sent(bytes, now),
            Rate::Timed(rate) => rate.on_sent(bytes, now),
        }
    }

    fn on_report_limited(&mut self, r: &ReportInterval, limit_bps: Option<u64>, now: Instant) {
        match self {
            Rate::Loss(rate) => rate.on_report_limited(r, limit_bps, now),
            Rate::Timed(rate) => rate.on_report_limited(r, limit_bps, now),
        }
    }

    fn rate_bps(&self) -> u64 {
        match self {
            Rate::Loss(rate) => rate.rate_bps(),
            Rate::Timed(rate) => rate.rate_bps(),
        }
    }

    fn is_found(&self) -> bool {
        match self {
            Rate::Loss(rate) => rate.is_found(),
            Rate::Timed(rate) => rate.is_found(),
        }
    }

    /// `DeliveryRate::is_seen_full`. The rate of 0.8 can't tell: it always paces.
    fn is_seen_full(&self) -> bool {
        match self {
            Rate::Loss(_) => true,
            Rate::Timed(rate) => rate.is_seen_full(),
        }
    }

    /// `DeliveryRate::is_climbing`.
    fn is_climbing(&self) -> bool {
        match self {
            Rate::Loss(_) => false,
            Rate::Timed(rate) => rate.is_climbing(),
        }
    }
}

/// One path's state.
struct PathState {
    view: PathView,
    rate: Rate,
    /// The token bucket, in bytes. Below zero after plain packets or copies (debt).
    tokens: f64,
    /// When `tokens` was last filled up.
    filled: Instant,
    /// The smooth weighted round robin's current weight.
    current: i128,
    /// The delay limit. Only for `limit` and `limit_mut`, which say when it counts.
    delay_limit: DelayLimit,
    /// The path has a cap and was not the active path at the last `set_paths`.
    overflow_only: bool,
    /// The path was bondable at the last `set_paths`.
    bonded: bool,
}

impl PathState {
    fn new(view: PathView, timed: bool, now: Instant) -> PathState {
        let mut state = PathState {
            view,
            rate: Rate::new(timed),
            tokens: 0.0,
            filled: now,
            current: 0,
            delay_limit: DelayLimit::new(),
            overflow_only: false,
            bonded: false,
        };
        state.tokens = state.burst();
        state
    }

    /// The delay limit, with limits on (`limits`). `None` for a path that carries only
    /// overflow: see the module text. Everything that asks for the limit goes through here or
    /// `limit_mut`, so `dequeue` and `next_ready` always agree.
    fn limit(&self, limits: bool) -> Option<&DelayLimit> {
        (limits && !self.overflow_only).then_some(&self.delay_limit)
    }

    /// Like `limit`, to feed it.
    fn limit_mut(&mut self, limits: bool) -> Option<&mut DelayLimit> {
        (limits && !self.overflow_only).then_some(&mut self.delay_limit)
    }

    /// The path's rate in bytes per second.
    fn speed(&self) -> f64 {
        self.rate.rate_bps() as f64 / 8.0
    }

    /// The most tokens the bucket holds: 5 ms of the rate, but at least one whole datagram.
    fn burst(&self) -> f64 {
        (self.speed() * BURST.as_secs_f64()).max(MAX_DATAGRAM as f64)
    }

    /// The tokens a packet of `len` bytes needs: its size, or a full bucket if it is bigger.
    fn need(&self, len: usize) -> f64 {
        (len as f64).min(self.burst())
    }

    /// Fills the bucket for the time since the last fill.
    fn fill(&mut self, now: Instant) {
        if now > self.filled {
            let time = (now - self.filled).as_secs_f64();
            self.tokens = (self.tokens + self.speed() * time).min(self.burst());
            self.filled = now;
        }
    }

    /// When the bucket has the tokens for a packet of `len` bytes.
    fn ready_at(&self, len: usize) -> Option<Instant> {
        let missing = self.need(len) - self.tokens;
        if missing <= 0.0 {
            return Some(self.filled);
        }
        // Rounded up, so the bucket is surely full enough then.
        let nanos = (missing / self.speed() * 1e9).ceil() + 1.0;
        self.filled.checked_add(Duration::from_nanos(nanos as u64))
    }

    /// Counts a packet of `len` bytes sent on the path, paced or not.
    fn charge(&mut self, len: usize, now: Instant) {
        self.rate.on_sent(len, now);
        let floor = -self.speed() * MAX_DEBT.as_secs_f64();
        self.tokens = (self.tokens - len as f64).max(floor);
    }
}

/// A waiting packet: its bytes, its flags and when it was queued.
type Queued = (Vec<u8>, Flags, Instant);

/// How bonded packets go, from the bondable paths.
enum Bonding {
    /// No uncapped bondable path: as plain packets, on the active path.
    Off,
    /// One bondable path, uncapped: on it, not paced.
    Single(usize),
    /// Two or more, at least one uncapped: paced (but see `unpaced`) and spread.
    On,
}

/// Chooses the path for each packet and paces bonded packets. Keep one per sender.
pub struct Scheduler {
    priority: bool,
    /// The delay limit is on (`set_limits`).
    limits: bool,
    /// The rates go by the times in the reports (`set_timed`).
    timed: bool,
    active: Option<u8>,
    paths: Vec<PathState>,
    /// Indexes into `paths` of the bondable paths.
    bondable: Vec<usize>,
    /// The path that is so much faster than the others without a cap that it goes alone (see
    /// `find_ahead`).
    ahead: Option<u8>,
    /// The path that is so much faster and not seen full, and since when without a break.
    could_since: Option<(u8, Instant)>,
    /// The two paths for copies, if there are two.
    twice: Option<(u8, u8)>,
    interactive: VecDeque<Queued>,
    bulk: VecDeque<Queued>,
    /// The bulk packets of `enqueue_plain`.
    plain: VecDeque<Queued>,
    /// The last bulk packet to go was not a plain one: the next turn is that of `plain`.
    plain_next: bool,
    /// The latest time any call passed in.
    now: Option<Instant>,
    /// Overflow to capped paths is off: since when the uncapped paths have been behind without
    /// a break (see `OVERFLOW_AFTER`). `None` while they are not.
    behind_since: Option<Instant>,
    /// Overflow is off: the last time the uncapped paths were seen not behind.
    caught_up: Option<Instant>,
    /// Overflow to capped paths is on.
    overflow_on: bool,
    /// Overflow is on: since when.
    on_since: Option<Instant>,
    /// The last time `watch` ran. Overflow did not end before it.
    watched: Option<Instant>,
    /// Bucket 0 of the offered load starts here: the first time any call passed in.
    origin: Option<Instant>,
    /// The bonded bytes offered, per bucket: (bucket number, bytes). The slot is the number
    /// modulo the length: the window's whole buckets and the current one.
    offered: [(u64, u64); LOAD_BUCKETS as usize + 1],
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the packets: they are the user's traffic.
        f.debug_struct("Scheduler")
            .field("priority", &self.priority)
            .field("limits", &self.limits)
            .field("timed", &self.timed)
            .field("active", &self.active)
            .field("bonding_set", &self.bonding_set())
            .field("interactive", &self.interactive.len())
            .field("bulk", &self.bulk.len())
            .field("plain", &self.plain.len())
            .finish_non_exhaustive()
    }
}

impl Scheduler {
    /// A scheduler with no paths yet. `priority`: interactive packets go first.
    pub fn new(priority: bool) -> Scheduler {
        Scheduler {
            priority,
            limits: false,
            timed: false,
            active: None,
            paths: Vec::new(),
            bondable: Vec::new(),
            ahead: None,
            could_since: None,
            twice: None,
            interactive: VecDeque::new(),
            bulk: VecDeque::new(),
            plain: VecDeque::new(),
            plain_next: false,
            now: None,
            behind_since: None,
            caught_up: None,
            overflow_on: false,
            on_since: None,
            watched: None,
            origin: None,
            offered: [(0, 0); LOAD_BUCKETS as usize + 1],
        }
    }

    /// Sets the active path and what is known about each path. A path keeps its rate and its
    /// bucket while it stays in `paths`. At most `MAX_PATHS` paths are used.
    pub fn set_paths(&mut self, active: Option<u8>, paths: &[PathView], now: Instant) {
        debug_assert!(paths.len() <= MAX_PATHS, "more than MAX_PATHS paths");
        self.tick(now);
        let unpaced = self.unpaced_path();
        let mut old = std::mem::take(&mut self.paths);
        for view in paths.iter().take(MAX_PATHS) {
            if self.paths.iter().any(|s| s.view.path == view.path) {
                continue;
            }
            let state = match old.iter().position(|s| s.view.path == view.path) {
                Some(i) => PathState {
                    view: *view,
                    ..old.swap_remove(i)
                },
                None => PathState::new(*view, self.timed, now),
            };
            self.paths.push(state);
        }
        self.active = active;
        for s in &mut self.paths {
            s.overflow_only = s.view.capped && active != Some(s.view.path);
            if s.overflow_only {
                // Nothing from before counts when the path becomes the active one.
                s.delay_limit = DelayLimit::new();
            }
        }

        // Without any srtt (the server), every alive extra_ok path counts, in the given order.
        let no_rtts = self.paths.iter().all(|s| s.view.srtt.is_none());
        let usable =
            |s: &PathState| s.view.alive && s.view.extra_ok && (no_rtts || s.view.srtt.is_some());
        // A copies-only path is never bondable, so it does not set the leave-out limit either.
        let bonds = |s: &PathState| usable(s) && !s.view.copies_only;
        let base = |s: &PathState| s.view.base_rtt.or(s.view.srtt);
        let best = self.paths.iter().filter(|s| bonds(s)).filter_map(base).min();
        // The leave-out rule. Without round-trip times there is nothing to leave out by.
        let limit = best.map(|best| best.saturating_mul(2).saturating_add(LEAVE_OUT_MARGIN));
        let near = |s: &PathState| match (base(s), limit) {
            // A path in bonding leaves only above 1.25 times the limit.
            (Some(rtt), Some(limit)) if s.bonded => rtt <= limit.saturating_add(limit / 4),
            (Some(rtt), Some(limit)) => rtt <= limit,
            _ => no_rtts,
        };
        let bondable = self
            .paths
            .iter()
            .enumerate()
            .filter(|(_, s)| bonds(s) && near(s));
        self.bondable = bondable.map(|(i, _)| i).collect();
        for (i, s) in self.paths.iter_mut().enumerate() {
            s.bonded = self.bondable.contains(&i);
        }

        // Copies: the marked paths if any are marked, else all usable ones; the best two by
        // srtt, or by order without srtts.
        let any_marked = self.paths.iter().any(|s| usable(s) && s.view.copies);
        let mut ranked: Vec<(Duration, usize, u8)> = self
            .paths
            .iter()
            .enumerate()
            .filter(|(_, s)| usable(s) && (s.view.copies || !any_marked))
            .map(|(i, s)| (s.view.srtt.unwrap_or_default(), i, s.view.path))
            .collect();
        ranked.sort_unstable();
        self.twice = match ranked[..] {
            [(_, _, a), (_, _, b), ..] => Some((a, b)),
            _ => None,
        };
        self.find_ahead();
        self.pace_from_now(unpaced);
        // Bonding may have turned on or off.
        self.watch(now);
    }

    /// Whether the receiver's reports are timed, and the rates go by that (see the module text).
    /// Only for the server's downloads, to a client that offered `TIMED` and `PRIORITY`: the
    /// PC's uploads keep the 0.8 rate, because light uploads got worse with the other one. A
    /// change starts every rate over. The same value again (a rekey) changes nothing.
    pub fn set_timed(&mut self, on: bool) {
        if self.timed == on {
            return;
        }
        self.timed = on;
        for s in &mut self.paths {
            s.rate = Rate::new(on);
            s.tokens = s.burst();
        }
        self.find_ahead();
    }

    /// The rate of `path` in bits per second. `None` if the path is not in the last `set_paths`.
    pub fn rate_bps(&self, path: u8) -> Option<u64> {
        self.paths
            .iter()
            .find(|s| s.view.path == path)
            .map(|s| s.rate.rate_bps())
    }

    /// Turns the delay limit on or off (see the module text). Off, every path forgets its
    /// limit.
    pub fn set_limits(&mut self, on: bool) {
        let unpaced = self.unpaced_path();
        if self.limits && !on {
            for s in &mut self.paths {
                s.delay_limit = DelayLimit::new();
            }
        }
        self.limits = on;
        self.find_ahead();
        self.pace_from_now(unpaced);
    }

    /// Takes the receiver's report about `path`, received at `now`: it sets the path's rate,
    /// and its limit if it has one. A path not in the last `set_paths` is left out.
    pub fn on_report(&mut self, path: u8, r: &ReportInterval, now: Instant) {
        let limits = self.limits;
        let unpaced = self.unpaced_path();
        if let Some(s) = self.paths.iter_mut().find(|s| s.view.path == path) {
            // The limit that held while the packets of this report went out.
            let held = s.limit(limits).and_then(DelayLimit::limit_bps);
            s.rate.on_report_limited(r, held, now);
            if let Some(limit) = s.limit_mut(limits) {
                limit.on_report(r, now);
            }
        }
        self.find_ahead();
        self.pace_from_now(unpaced);
    }

    /// The limit of `path` in bits per second. `None`: no limit (or limits off, a path that
    /// carries only overflow, or no such path).
    pub fn limit_bps(&self, path: u8) -> Option<u64> {
        self.limit_of(path).and_then(DelayLimit::limit_bps)
    }

    /// True when the limit of `path` counts at `now` (`DelayLimit::binds`).
    /// Without that, `plain_ready_at` is `now` for every packet.
    pub fn limit_binds(&self, path: u8, now: Instant) -> bool {
        self.limit_of(path).is_some_and(|limit| limit.binds(now))
    }

    /// The bits per second that bonded packets have together while limits hold them all at `now`:
    /// the sum over the uncapped paths that carry them, and the rates of the capped ones. Those
    /// count before they take overflow too: a queue as short as the home line alone needs runs
    /// empty before anything waits long enough to call them. `None`: some uncapped path has no
    /// limit that counts.
    pub fn bonded_limit_bps(&self, now: Instant) -> Option<u64> {
        let limit = |path: u8| self.limit_bps(path).filter(|_| self.limit_binds(path, now));
        match self.bonding() {
            Bonding::Off => limit(self.active?),
            Bonding::Single(only) => limit(self.paths[only].view.path),
            Bonding::On => {
                let paths = self.bondable.iter().map(|&i| &self.paths[i]);
                paths
                    .map(|s| if s.view.capped { Some(s.rate.rate_bps()) } else { limit(s.view.path) })
                    .sum()
            }
        }
    }

    /// When a packet of `len` bytes and `class` that does not go through the queues may go on
    /// `path`, from `now` on: at once without limits or without a limit on the path.
    pub fn plain_ready_at(&self, path: u8, len: usize, class: Class, now: Instant) -> Instant {
        self.limit_ready(path, self.counted(len, 1), class, now)
    }

    /// Counts `packets` packets of `len` bytes in all, sent on `path` at `now`, that did not go
    /// through the queues (the server's plain downloads): against the path's rate, its bucket
    /// and its limit. Only with limits on: without them, nothing changes.
    pub fn charge_plain(&mut self, path: u8, len: usize, packets: usize, now: Instant) {
        if !self.limits {
            return;
        }
        let len = self.counted(len, packets);
        self.advance(now);
        if let Some(s) = self.paths.iter_mut().find(|s| s.view.path == path) {
            s.fill(now);
            s.charge(len, now);
            if let Some(limit) = s.limit_mut(true) {
                limit.on_sent(len, now);
            }
        }
    }

    /// Bulk packets wait in a `HeldQueue` for the limit of `path`; `stood`: some did already when
    /// the last ones came (`DelayLimit::on_held`).
    pub fn note_held(&mut self, path: u8, stood: bool) {
        let limits = self.limits;
        let path = self.paths.iter_mut().find(|s| s.view.path == path);
        if let Some(limit) = path.and_then(|s| s.limit_mut(limits)) {
            limit.on_held(stood);
        }
    }

    /// The limit of `path`, if it has one (`PathState::limit`).
    fn limit_of(&self, path: u8) -> Option<&DelayLimit> {
        self.paths
            .iter()
            .find(|s| s.view.path == path)
            .and_then(|s| s.limit(self.limits))
    }

    /// When a packet that counts as `len` bytes (`counted`) and has `class` may go on `path` as
    /// its limit allows: `now` without limits.
    fn limit_ready(&self, path: u8, len: usize, class: Class, now: Instant) -> Instant {
        self.limit_of(path)
            .map_or(now, |limit| limit.ready_at(len, class, now))
    }

    /// The bytes that `packets` packets of `len` bytes in all count as, for the rates, the
    /// buckets, the limits and the offered load: timed, those of their datagrams, as in the
    /// receiver's reports.
    fn counted(&self, len: usize, packets: usize) -> usize {
        if self.timed {
            len.saturating_add(packets.saturating_mul(OVERHEAD))
        } else {
            len
        }
    }

    /// Queues `packet`. Returns false when its queue is full: the packet is dropped.
    pub fn enqueue(&mut self, packet: Vec<u8>, flags: Flags, now: Instant) -> bool {
        self.advance(now);
        if flags.contains(Flags::BONDED) && !flags.contains(Flags::TWICE) {
            // Offered load, also when the queue is full.
            self.offer(self.counted(packet.len(), 1), now);
        }
        self.push(QueueId::Bulk, packet, flags, now)
    }

    /// Like `enqueue`, for a packet that is not bonded or copied and that the delay limit may
    /// hold: a bulk one waits in the queue of its own.
    pub fn enqueue_plain(&mut self, packet: Vec<u8>, flags: Flags, now: Instant) -> bool {
        self.advance(now);
        self.push(QueueId::Plain, packet, flags, now)
    }

    /// Queues a packet: an interactive one in its queue, a bulk one in `bulk`.
    fn push(&mut self, bulk: QueueId, packet: Vec<u8>, flags: Flags, now: Instant) -> bool {
        let interactive = self.priority && classify(&packet, flags) == Class::Interactive;
        let (id, bound) = if interactive {
            (QueueId::Interactive, INTERACTIVE_QUEUE)
        } else {
            (bulk, BULK_QUEUE)
        };
        let queue = self.queue_mut(id);
        if queue.len() >= bound {
            return false;
        }
        queue.push_back((packet, flags, now));
        true
    }

    fn queue(&self, id: QueueId) -> &VecDeque<Queued> {
        match id {
            QueueId::Interactive => &self.interactive,
            QueueId::Bulk => &self.bulk,
            QueueId::Plain => &self.plain,
        }
    }

    fn queue_mut(&mut self, id: QueueId) -> &mut VecDeque<Queued> {
        match id {
            QueueId::Interactive => &mut self.interactive,
            QueueId::Bulk => &mut self.bulk,
            QueueId::Plain => &mut self.plain,
        }
    }

    /// The next packet that may go now, with its flags (as queued) and its path or paths. The
    /// packet counts as sent on them. `None` when nothing may go: see `next_ready`.
    ///
    /// Each queue goes in order. With priority on, the interactive queue goes first; when its
    /// first packet must wait for pacing, the first bulk packet may go before it. The two bulk
    /// queues take turns.
    pub fn dequeue(&mut self, now: Instant) -> Option<(Vec<u8>, Flags, Send)> {
        self.tick(now);
        self.watch(now);
        let bulk = if self.plain_next {
            [QueueId::Plain, QueueId::Bulk]
        } else {
            [QueueId::Bulk, QueueId::Plain]
        };
        for id in [QueueId::Interactive, bulk[0], bulk[1]] {
            let Some((packet, flags, _)) = self.queue(id).front() else {
                continue;
            };
            let (len, flags) = (self.counted(packet.len(), 1), *flags);
            let Some(send) = self.choose(len, flags, id.class(), now) else {
                continue;
            };
            let (packet, flags, _) = self.queue_mut(id).pop_front()?;
            if id != QueueId::Interactive {
                self.plain_next = id == QueueId::Bulk;
            }
            match send {
                Send::One(a) => self.charge(a, len, now),
                Send::Twice(a, b) => {
                    self.charge(a, len, now);
                    self.charge(b, len, now);
                }
            }
            // A new head: `next_ready` must see whether the paths are still behind.
            self.watch(now);
            return Some((packet, flags, send));
        }
        None
    }

    /// Takes out the bulk packet that waits longest, with its flags: for a sender that keeps the
    /// queues short while a limit holds them (at `now`). `plain`: from the queue of
    /// `enqueue_plain`, else from the other one. Never one that goes twice: no limit holds it.
    pub fn drop_oldest(&mut self, plain: bool, now: Instant) -> Option<(Vec<u8>, Flags)> {
        let queue = if plain { &mut self.plain } else { &mut self.bulk };
        let at = queue.iter().position(|(_, flags, _)| !flags.contains(Flags::TWICE))?;
        let (packet, flags, _) = queue.remove(at)?;
        // There may be a new head, as in `dequeue`.
        self.watch(now);
        Some((packet, flags))
    }

    /// Takes out the bonded bulk packet that came last, never one that goes twice. Unlike
    /// `drop_oldest` it leaves the head, whose wait calls a capped path (`OVERFLOW_AFTER`).
    pub fn drop_newest_bonded(&mut self) -> Option<(Vec<u8>, Flags)> {
        let at = self.bulk.iter().rposition(|(_, flags, _)| !flags.contains(Flags::TWICE))?;
        self.bulk.remove(at).map(|(packet, flags, _)| (packet, flags))
    }

    /// Takes out everything that waits, with its flags: the interactive packets first, each queue
    /// in its order. For a sender that has no more use for the queues.
    pub fn take_waiting(&mut self) -> Vec<(Vec<u8>, Flags)> {
        let bulk = self.bulk.drain(..).chain(self.plain.drain(..));
        self.interactive.drain(..).chain(bulk).map(|(packet, flags, _)| (packet, flags)).collect()
    }

    /// When the next waiting packet may go (at or before the last time passed in: at once).
    /// `None` when nothing waits, or when what waits needs a path there is none of.
    pub fn next_ready(&self) -> Option<Instant> {
        let now = self.now?;
        [QueueId::Interactive, QueueId::Bulk, QueueId::Plain]
            .into_iter()
            .filter_map(|id| Some((id.class(), self.queue(id).front()?)))
            .filter_map(|(class, (packet, flags, _))| {
                self.ready_at(self.counted(packet.len(), 1), *flags, class, now)
            })
            .min()
    }

    /// The paths that carry bonded packets, with their share in per mille, in `set_paths`
    /// order. The uncapped paths share 1000 by their rates; a capped one has 0 (it takes only
    /// overflow). One path: no bonding, it has 1000. No uncapped bondable path: no bonding,
    /// empty.
    pub fn bonding_set(&self) -> Vec<(u8, u16)> {
        match self.bonding() {
            Bonding::Off => Vec::new(),
            Bonding::Single(i) => vec![(self.paths[i].view.path, 1000)],
            Bonding::On => {
                let rate = |s: &PathState| u128::from(s.rate.rate_bps());
                let total: u128 = self
                    .bondable
                    .iter()
                    .map(|&i| &self.paths[i])
                    .filter(|s| !s.view.capped)
                    .map(rate)
                    .sum();
                let mut set: Vec<(u8, u16)> = self
                    .bondable
                    .iter()
                    .map(|&i| {
                        let s = &self.paths[i];
                        let share = if !s.view.capped && total > 0 {
                            // At most 1000, so it fits.
                            (rate(s) * 1000 / total) as u16
                        } else {
                            0
                        };
                        (s.view.path, share)
                    })
                    .collect();
                // Rounding down leaves a few per mille; the largest share takes them.
                let sum: u16 = set.iter().map(|&(_, share)| share).sum();
                if let Some(largest) = set.iter_mut().max_by_key(|&&mut (_, share)| share) {
                    largest.1 += 1000u16.saturating_sub(sum);
                }
                set
            }
        }
    }

    /// Notes the time. It never goes back.
    fn advance(&mut self, now: Instant) {
        self.now = Some(self.now.map_or(now, |t| t.max(now)));
        self.origin.get_or_insert(now);
    }

    /// The number of the load bucket that `t` falls in.
    fn bucket(&self, t: Instant) -> u64 {
        let since = self
            .origin
            .map_or(Duration::ZERO, |o| t.saturating_duration_since(o));
        (since.as_nanos() / LOAD_BUCKET.as_nanos()) as u64
    }

    /// When load bucket `n` starts. `None` if that is too far ahead to say.
    fn bucket_start(&self, n: u64) -> Option<Instant> {
        let nanos = u64::try_from(LOAD_BUCKET.as_nanos()).ok()?.checked_mul(n)?;
        self.origin?.checked_add(Duration::from_nanos(nanos))
    }

    /// Counts `len` bonded bytes offered at `now`.
    fn offer(&mut self, len: usize, now: Instant) {
        let n = self.bucket(now);
        let slot = &mut self.offered[(n % (LOAD_BUCKETS + 1)) as usize];
        if slot.0 != n {
            *slot = (n, 0);
        }
        slot.1 = slot.1.saturating_add(len as u64);
    }

    /// The bonded bytes offered in the `LOAD_BUCKETS` whole buckets before the one `t` falls
    /// in. It changes only when a bucket starts.
    fn offered_before(&self, t: Instant) -> u64 {
        let n = self.bucket(t);
        self.offered
            .iter()
            .filter(|&&(b, _)| b < n && b + LOAD_BUCKETS >= n)
            .map(|&(_, bytes)| bytes)
            .sum()
    }

    /// The most bytes the window may hold for overflow to end: `RELEASE_SHARE` of what the
    /// uncapped bondable paths carry in `OVERFLOW_RELEASE` (without those of `overflows`).
    fn release_limit(&self) -> f64 {
        let speed: f64 = self
            .bondable
            .iter()
            .map(|&i| &self.paths[i])
            .filter(|s| !self.overflows(s))
            .map(PathState::speed)
            .sum();
        speed * OVERFLOW_RELEASE.as_secs_f64() * RELEASE_SHARE
    }

    /// Overflow is on: when it ends, if no more bonded packets are offered. Not before
    /// `OVERFLOW_RELEASE` after it turned on, nor before the last `watch`. The window's load
    /// only drops when a bucket leaves it, so the end is the earliest of these moments (or of
    /// those bucket changes) at which the load fits.
    fn release_at(&self) -> Option<Instant> {
        let floor = self.on_since?.checked_add(OVERFLOW_RELEASE)?;
        let start = self.watched.map_or(floor, |w| w.max(floor));
        let limit = self.release_limit();
        let fits = |t: Instant| self.offered_before(t) as f64 <= limit;
        // Bucket `b` leaves the window when bucket `b + LOAD_BUCKETS + 1` starts.
        let leaves = self
            .offered
            .iter()
            .filter(|&&(_, bytes)| bytes > 0)
            .filter_map(|&(b, _)| self.bucket_start(b.checked_add(LOAD_BUCKETS + 1)?))
            .filter(|&t| t > start);
        std::iter::once(start)
            .chain(leaves)
            .filter(|&t| fits(t))
            .min()
    }

    /// Notes the time and fills every bucket.
    fn tick(&mut self, now: Instant) {
        self.advance(now);
        for s in &mut self.paths {
            s.fill(now);
        }
    }

    /// How bonded packets go now.
    fn bonding(&self) -> Bonding {
        if !self.bondable.iter().any(|&i| !self.paths[i].view.capped) {
            return Bonding::Off;
        }
        match self.bondable[..] {
            [only] => Bonding::Single(only),
            _ => Bonding::On,
        }
    }

    /// The bondable paths without a cap, as indexes into `paths`.
    fn uncapped(&self) -> impl Iterator<Item = usize> {
        self.bondable.iter().copied().filter(|&i| !self.paths[i].view.capped)
    }

    /// Finds the path without a cap that goes alone next to others without one: the fastest, by the
    /// rules in the module text. None with the rate of 0.8: that always counts as full.
    fn find_ahead(&mut self) {
        let before = self.ahead.take();
        let could = self.could_since.take();
        let Some(now) = self.now.filter(|_| self.limits && self.uncapped().count() > 1) else {
            return;
        };
        let rate = |i: usize| self.paths[i].rate.rate_bps();
        let Some(first) = self.uncapped().max_by_key(|&i| rate(i)) else {
            return;
        };
        let others = || self.uncapped().filter(|&i| i != first);
        if !others().all(|i| self.paths[i].rate.is_found()) {
            return;
        }
        let sum: u64 = others().map(rate).sum();
        let s = &self.paths[first];
        let path = s.view.path;
        let alone = before == Some(path);
        let held = s.delay_limit.limit_bps().is_some();
        let full = if alone { s.rate.is_seen_full() && s.rate.is_found() } else { s.rate.is_seen_full() };
        let times = if alone { STAYS_AHEAD } else { AHEAD };
        let faster = s.rate.rate_bps() as f64 >= times * sum as f64;
        if held || full || !faster || (!alone && s.rate.is_climbing()) {
            return;
        }
        let since = could.filter(|c| c.0 == path).map_or(now, |c| c.1);
        self.could_since = Some((path, since));
        if alone || !s.rate.is_found() || now.saturating_duration_since(since) >= AHEAD_AFTER {
            self.ahead = Some(path);
        }
    }

    /// The path carries only what the others can't: it has a cap, or another path goes alone.
    fn overflows(&self, s: &PathState) -> bool {
        s.view.capped || self.ahead.is_some_and(|ahead| ahead != s.view.path)
    }

    /// The path that needs no tokens while bonding is on (an index into `paths`): the only one that
    /// carries more than overflow, until a report showed it full (see the module text). Only with the
    /// delay limit, which then holds it alone. `None` without bonding: a line on its
    /// own is a case of its own.
    fn unpaced(&self) -> Option<usize> {
        if !matches!(self.bonding(), Bonding::On) {
            return None;
        }
        let mut uncapped = self.bondable.iter().copied().filter(|&i| !self.overflows(&self.paths[i]));
        let only = uncapped.next().filter(|_| self.limits)?;
        (uncapped.next().is_none() && !self.paths[only].rate.is_seen_full()).then_some(only)
    }

    /// The path of `unpaced`.
    fn unpaced_path(&self) -> Option<u8> {
        self.unpaced().map(|i| self.paths[i].view.path)
    }

    /// `before` was `unpaced_path` before a change. If that path is paced now, what it sent without
    /// a pace is no debt.
    fn pace_from_now(&mut self, before: Option<u8>) {
        if before.is_none() || before == self.unpaced_path() {
            return;
        }
        if let Some(s) = self.paths.iter_mut().find(|s| Some(s.view.path) == before) {
            s.tokens = s.tokens.max(0.0);
        }
    }

    /// When the oldest bonded packet at the head of a queue was queued, while bonding is on.
    fn oldest_bonded_head(&self) -> Option<Instant> {
        if !matches!(self.bonding(), Bonding::On) {
            return None;
        }
        [&self.interactive, &self.bulk]
            .into_iter()
            .filter_map(|queue| queue.front())
            .filter(|(_, flags, _)| flags.contains(Flags::BONDED) && !flags.contains(Flags::TWICE))
            .map(|&(_, _, queued)| queued)
            .min()
    }

    /// When the uncapped paths are behind if the heads stay as they are: the oldest bonded
    /// head has waited longer than `OVERFLOW_AFTER`, from the next nanosecond on. `None`
    /// without a bonded head, or while the speed of an uncapped path is not found yet (its
    /// rate still climbs for the first time).
    fn behind_at(&self) -> Option<Instant> {
        let uncapped = self.bondable.iter().map(|&i| &self.paths[i]).filter(|s| !self.overflows(s));
        if !uncapped.into_iter().all(|s| s.rate.is_found()) {
            return None;
        }
        let head = self.oldest_bonded_head()?;
        Some(
            head.checked_add(OVERFLOW_AFTER + Duration::from_nanos(1))
                .unwrap_or(head),
        )
    }

    /// Overflow is off: since when the uncapped paths are behind, or will be if the heads stay
    /// as they are. Not before the last time they were seen caught up.
    fn behind_from(&self) -> Option<Instant> {
        if self.behind_since.is_some() {
            return self.behind_since;
        }
        let from = self.behind_at()?;
        Some(self.caught_up.map_or(from, |t| from.max(t)))
    }

    /// Whether the uncapped paths are behind at `now`.
    fn behind(&self, now: Instant) -> bool {
        self.behind_at().is_some_and(|at| at <= now)
    }

    /// Notes at `now` whether the uncapped paths are behind, and turns overflow on or off.
    ///
    /// Off: overflow turns on once they have been behind for `OVERFLOW_SUSTAIN` without a
    /// break. On: it turns off at `release_at`, when the offered load fits the uncapped paths.
    /// The oldest bonded head only changes in `dequeue` and `set_paths`, and both call this,
    /// so a change that happened between calls is dated exactly. (`enqueue` only adds a newer
    /// head.)
    fn watch(&mut self, now: Instant) {
        let behind = self.behind(now);
        // Each change is dated, and another may follow it before `now`. A few rounds: overflow
        // is on for at least `OVERFLOW_RELEASE` each time, so more only after a long silence.
        for _ in 0..4 {
            if self.overflow_on {
                let Some(release) = self.release_at().filter(|&r| r <= now) else {
                    break;
                };
                self.overflow_on = false;
                self.on_since = None;
                self.behind_since = None;
                self.caught_up = Some(release);
                self.watched = Some(release);
                continue;
            }
            if !behind {
                self.behind_since = None;
                self.caught_up = Some(now);
                break;
            }
            if self.behind_since.is_none() {
                self.behind_since = self.behind_from().map(|from| from.min(now));
            }
            let on = self
                .behind_since
                .and_then(|since| since.checked_add(OVERFLOW_SUSTAIN))
                .filter(|&on| on <= now);
            let Some(on) = on else { break };
            self.overflow_on = true;
            self.on_since = Some(on);
            self.behind_since = None;
        }
        self.watched = Some(self.watched.map_or(now, |w| w.max(now)));
    }

    /// The first time from `t` on at which a capped path may take overflow, if the heads stay
    /// as they are and nothing goes before: overflow is on and the uncapped paths are behind.
    /// Follows `watch`.
    fn overflow_from(&self, t: Instant) -> Option<Instant> {
        let behind_at = self.behind_at()?;
        if self.overflow_on {
            // It stays on until the release.
            let from = t.max(behind_at);
            let release = self.release_at();
            if release.is_none_or(|release| from < release) {
                return Some(from);
            }
            // Off at the release; on again after being behind for `OVERFLOW_SUSTAIN`.
            let on = behind_at.max(release?).checked_add(OVERFLOW_SUSTAIN)?;
            return Some(t.max(on));
        }
        let on = self.behind_from()?.checked_add(OVERFLOW_SUSTAIN)?;
        Some(t.max(on))
    }

    /// Where a packet that counts as `len` bytes, with `flags`, from the queue of `class`, goes
    /// at `now` (`watch` ran). `None`: it must wait. With limits on, it also waits for its
    /// path's limit, unless it is a copy.
    fn choose(&mut self, len: usize, flags: Flags, class: Class, now: Instant) -> Option<Send> {
        if flags.contains(Flags::TWICE) {
            return match self.twice {
                Some((a, b)) => Some(Send::Twice(a, b)),
                None => self.active.map(Send::One),
            };
        }
        let allowed = |path: u8| self.limit_ready(path, len, class, now) <= now;
        let active = self.active.filter(|&a| allowed(a)).map(Send::One);
        if !flags.contains(Flags::BONDED) {
            return active;
        }
        match self.bonding() {
            Bonding::Off => active,
            // No bonding: no pacing but the limit's.
            Bonding::Single(only) => {
                let path = self.paths[only].view.path;
                allowed(path).then_some(Send::One(path))
            }
            Bonding::On => {
                // `overflow_on` is up to date: `watch` ran at `now`. A capped path only for a
                // head that waited: a burst that has not waited stays off it.
                let overflow = self.overflow_on && self.behind(now);
                self.pick_bonded(len, class, overflow, now).map(Send::One)
            }
        }
    }

    /// When a packet that counts as `len` bytes, with `flags`, from the queue of `class`, may
    /// go: what `choose` would wait for.
    fn ready_at(&self, len: usize, flags: Flags, class: Class, now: Instant) -> Option<Instant> {
        let limit = |path: u8| self.limit_ready(path, len, class, now);
        if flags.contains(Flags::TWICE) {
            return (self.twice.is_some() || self.active.is_some()).then_some(now);
        }
        if !flags.contains(Flags::BONDED) {
            return self.active.map(limit);
        }
        match self.bonding() {
            Bonding::Off => self.active.map(limit),
            Bonding::Single(only) => Some(limit(self.paths[only].view.path)),
            Bonding::On => {
                // A capped path only while the overflow rule allows it. From `now` on: the
                // rule may have changed since the bucket was ready.
                let unpaced = self.unpaced();
                let paths = self.bondable.iter().map(|&i| (i, &self.paths[i]));
                paths
                    .filter_map(|(i, s)| {
                        let mut ready = limit(s.view.path);
                        if unpaced != Some(i) {
                            ready = ready.max(s.ready_at(len)?);
                        }
                        if self.overflows(s) {
                            self.overflow_from(ready.max(now))
                        } else {
                            Some(ready)
                        }
                    })
                    .min()
            }
        }
    }

    /// A bondable path for a bonded packet that counts as `len` bytes, of `class`, by smooth
    /// weighted round robin on the rates among the uncapped paths whose bucket (and limit)
    /// allows it (`unpaced`: only the limit); if there are none and `overflow`, among the capped
    /// ones, and those that count as such (`overflows`). `None`: none allows it yet.
    fn pick_bonded(
        &mut self,
        len: usize,
        class: Class,
        overflow: bool,
        now: Instant,
    ) -> Option<u8> {
        let limits = self.limits;
        let unpaced = self.unpaced();
        let kinds: &[bool] = if overflow { &[false, true] } else { &[false] };
        for &spare in kinds {
            let mut total = 0i128;
            let mut best: Option<(usize, i128)> = None;
            for &i in &self.bondable {
                let overflows = self.overflows(&self.paths[i]);
                let s = &mut self.paths[i];
                let limited = s
                    .limit(limits)
                    .is_some_and(|limit| limit.ready_at(len, class, now) > now);
                let paced = unpaced != Some(i) && s.tokens < s.need(len);
                if overflows != spare || paced || limited {
                    continue;
                }
                let weight = i128::from(s.rate.rate_bps());
                s.current += weight;
                total += weight;
                if best.is_none_or(|(_, current)| s.current > current) {
                    best = Some((i, s.current));
                }
            }
            if let Some((i, _)) = best {
                let s = &mut self.paths[i];
                s.current -= total;
                return Some(s.view.path);
            }
        }
        None
    }

    /// Counts a packet of `len` bytes (`counted`) sent on `path` (`tick` ran): against its rate
    /// and bucket, and its limit if it has one.
    fn charge(&mut self, path: u8, len: usize, now: Instant) {
        let limits = self.limits;
        if let Some(s) = self.paths.iter_mut().find(|s| s.view.path == path) {
            s.charge(len, now);
            if let Some(limit) = s.limit_mut(limits) {
                limit.on_sent(len, now);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multipath::rate::ReportInterval;

    const MS: Duration = Duration::from_millis(1);
    const MBIT: u64 = 1_000_000;

    fn view(path: u8, srtt_ms: u64) -> PathView {
        PathView {
            path,
            alive: true,
            srtt: Some(Duration::from_millis(srtt_ms)),
            base_rtt: None,
            capped: false,
            extra_ok: true,
            copies: false,
            copies_only: false,
        }
    }

    /// A path as the server sees it: no round-trip time.
    fn server_view(path: u8, capped: bool, copies: bool) -> PathView {
        PathView {
            srtt: None,
            capped,
            copies,
            ..view(path, 0)
        }
    }

    /// An IPv4 packet of `len` bytes whose bytes after the first count up from `tag`.
    fn packet(len: usize, tag: u8) -> Vec<u8> {
        let mut p: Vec<u8> = (0..len).map(|i| tag.wrapping_add(i as u8)).collect();
        p[0] = 0x45;
        p
    }

    /// Sets `path`'s rate to about `bps` with busy 100 ms intervals: reports of a path that is
    /// not full raise the rate to `bps` or more, then full ones (2 % lost) lower it to `bps`.
    fn set_rate(s: &mut Scheduler, path: u8, bps: u64, t: Instant) {
        let path = s.paths.iter_mut().find(|s| s.view.path == path);
        let Some(Rate::Loss(rate)) = path.map(|s| &mut s.rate) else {
            panic!("a path with the 0.8 rate");
        };
        let report = |bytes, lost| ReportInterval {
            bytes,
            packets: 50,
            lost,
            owd_rise_us: 0,
            span: None,
        };
        let mut now = t;
        let mut full = false;
        while !full || rate.rate_bps() > bps + 1_000 {
            // All that the rate allows in 100 ms: busy.
            let busy = rate.rate_bps() / 80;
            rate.on_sent(busy as usize, now);
            now += 100 * MS;
            full |= rate.rate_bps() >= bps;
            if full {
                // 0.9 times the delivered rate is `bps`.
                let bytes = (bps as f64 / 8.0 * 0.1 / 0.9).round() as u64;
                rate.on_report(&report(bytes, 1), now);
            } else {
                rate.on_report(&report(busy, 0), now);
            }
        }
        let got = rate.rate_bps();
        assert!(got.abs_diff(bps) < 1_000, "rate {got}, wanted {bps}");
    }

    /// Bytes sent per path id, while `offered_bps` of `len`-byte packets with `flags` are
    /// queued in 1 ms steps for `time`, and everything that may go is taken after each step.
    fn run(
        s: &mut Scheduler,
        start: Instant,
        time: Duration,
        offered_bps: u64,
        len: usize,
        flags: Flags,
    ) -> [u64; 256] {
        run_watching(s, start, time, offered_bps, len, flags, time).0
    }

    /// Like `run`, and also the longest time the oldest waiting packet had waited after a
    /// step, from `watch_from` into the run on.
    fn run_watching(
        s: &mut Scheduler,
        start: Instant,
        time: Duration,
        offered_bps: u64,
        len: usize,
        flags: Flags,
        watch_from: Duration,
    ) -> ([u64; 256], Duration) {
        let mut sent = [0u64; 256];
        let mut longest = Duration::ZERO;
        let mut credit = 0.0;
        let steps = time.as_millis() as u32;
        for i in 0..steps {
            let now = start + MS * i;
            credit += offered_bps as f64 / 8.0 / 1000.0;
            while credit >= len as f64 {
                credit -= len as f64;
                s.enqueue(packet(len, 0), flags, now);
            }
            while let Some((p, _, send)) = s.dequeue(now) {
                match send {
                    Send::One(a) => sent[usize::from(a)] += p.len() as u64,
                    Send::Twice(a, b) => {
                        sent[usize::from(a)] += p.len() as u64;
                        sent[usize::from(b)] += p.len() as u64;
                    }
                }
            }
            if MS * i >= watch_from {
                let oldest = [&s.interactive, &s.bulk]
                    .into_iter()
                    .filter_map(|queue| queue.front())
                    .map(|&(_, _, queued)| now - queued)
                    .max();
                longest = longest.max(oldest.unwrap_or_default());
            }
        }
        (sent, longest)
    }

    /// Bytes sent per path id while bonded 64 kB bursts (a web page each), 15 Mbit/s on
    /// average, are queued for `time`, in 1 ms steps.
    fn run_bursts(s: &mut Scheduler, start: Instant, time: Duration) -> [u64; 256] {
        let mut sent = [0u64; 256];
        let mut credit = 0.0;
        for i in 0..time.as_millis() as u32 {
            let now = start + MS * i;
            credit += 15e6 / 8.0 / 1000.0;
            if credit >= 64_000.0 {
                credit -= 64_000.0;
                for _ in 0..50 {
                    assert!(s.enqueue(packet(1280, 0), Flags::BONDED, now));
                }
            }
            for (p, _, send) in drain(s, now) {
                let Send::One(path) = send else {
                    panic!("bonded packets go on one path");
                };
                sent[usize::from(path)] += p.len() as u64;
            }
        }
        sent
    }

    /// Takes everything that may go at `now`.
    fn drain(s: &mut Scheduler, now: Instant) -> Vec<(Vec<u8>, Flags, Send)> {
        std::iter::from_fn(|| s.dequeue(now)).collect()
    }

    fn share(part: u64, whole: u64) -> f64 {
        part as f64 / whole as f64
    }

    #[test]
    fn classify_small_ipv4_and_flagged_packets_are_interactive() {
        assert_eq!(classify(&packet(40, 0), Flags::NONE), Class::Interactive);
        assert_eq!(classify(&packet(160, 0), Flags::NONE), Class::Interactive);
        assert_eq!(classify(&packet(161, 0), Flags::NONE), Class::Bulk);
        assert_eq!(
            classify(&packet(1400, 0), Flags::INTERACTIVE),
            Class::Interactive
        );
        assert_eq!(
            classify(&packet(1400, 0), Flags::BONDED.union(Flags::INTERACTIVE)),
            Class::Interactive
        );
        // Not IPv4.
        let mut v6 = packet(60, 0);
        v6[0] = 0x60;
        assert_eq!(classify(&v6, Flags::NONE), Class::Bulk);
        assert_eq!(classify(&[], Flags::NONE), Class::Bulk);
    }

    #[test]
    fn plain_packets_take_the_active_path_unpaced() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(2), &[view(1, 10), view(2, 20)], t0);
        let t = t0 + 100 * MS;
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, MBIT, t0);
        // 500 kB at one instant: far more than 1 Mbit/s allows, yet all go at once.
        for i in 0..500 {
            assert!(s.enqueue(packet(1000, i as u8), Flags::NONE, t));
        }
        let out = drain(&mut s, t);
        assert_eq!(out.len(), 500);
        for (i, (p, flags, send)) in out.iter().enumerate() {
            assert_eq!(*p, packet(1000, i as u8), "in order");
            assert_eq!(*flags, Flags::NONE);
            assert_eq!(*send, Send::One(2));
        }
        assert_eq!(s.next_ready(), None);
    }

    #[test]
    fn no_active_path_holds_plain_packets() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(None, &[view(1, 10)], t0);
        assert!(s.enqueue(packet(1000, 0), Flags::NONE, t0));
        assert!(s.dequeue(t0).is_none());
        assert_eq!(s.next_ready(), None);
        s.set_paths(Some(1), &[view(1, 10)], t0);
        assert_eq!(s.next_ready(), Some(t0));
        assert_eq!(s.dequeue(t0).map(|(_, _, send)| send), Some(Send::One(1)));
    }

    #[test]
    fn interactive_overtakes_bulk() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10)], t0);
        for i in 0..10 {
            assert!(s.enqueue(packet(1400, i), Flags::NONE, t0));
        }
        // A pure ACK, then a big packet of a listed game.
        assert!(s.enqueue(packet(52, 100), Flags::NONE, t0));
        assert!(s.enqueue(packet(1400, 101), Flags::INTERACTIVE, t0));
        let out: Vec<Vec<u8>> = drain(&mut s, t0).into_iter().map(|(p, ..)| p).collect();
        let mut want = vec![packet(52, 100), packet(1400, 101)];
        want.extend((0..10).map(|i| packet(1400, i)));
        assert_eq!(out, want);
    }

    #[test]
    fn priority_off_keeps_fifo() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(false);
        s.set_paths(Some(1), &[view(1, 10)], t0);
        let mut want = Vec::new();
        for i in 0..10u8 {
            let p = if i % 3 == 0 {
                packet(52, i)
            } else {
                packet(1400, i)
            };
            let flags = if i == 5 {
                Flags::INTERACTIVE
            } else {
                Flags::NONE
            };
            assert!(s.enqueue(p.clone(), flags, t0));
            want.push(p);
        }
        let out: Vec<Vec<u8>> = drain(&mut s, t0).into_iter().map(|(p, ..)| p).collect();
        assert_eq!(out, want);
    }

    #[test]
    fn bonded_split_follows_rates() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        for (rate1, rate2, offered) in [(20, 20, 60), (20, 20, 10), (30, 10, 60), (30, 10, 20)] {
            let mut s = Scheduler::new(true);
            s.set_paths(Some(1), &[view(1, 10), view(2, 12)], t0);
            set_rate(&mut s, 1, rate1 * MBIT, t0);
            set_rate(&mut s, 2, rate2 * MBIT, t0);
            let time = Duration::from_secs(2);
            let sent = run(&mut s, start, time, offered * MBIT, 1200, Flags::BONDED);
            let total = sent[1] + sent[2];
            let want = share(rate1, rate1 + rate2);
            let got = share(sent[1], total);
            assert!(
                (got - want).abs() <= 0.05,
                "{rate1}+{rate2} at {offered}: path 1 got {got}, wanted {want}"
            );
            // Never faster than the rates allow (plus one burst each).
            let allowed = ((rate1 + rate2) * MBIT) as f64 / 8.0 * 2.0 + 30_000.0;
            assert!(total as f64 <= allowed, "{total} > {allowed}");
            if offered > rate1 + rate2 {
                // Under heavy load the paths are used to at least 95 % of their rates.
                assert!(total as f64 >= allowed * 0.95, "{total}");
            }
        }
    }

    #[test]
    fn bonded_packets_wait_and_next_ready_says_until_when() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), view(2, 10)], t0);
        set_rate(&mut s, 1, 8 * MBIT, t0);
        set_rate(&mut s, 2, 8 * MBIT, t0);
        let t = t0 + Duration::from_secs(1);
        // Each bucket holds 5 ms of 1 MB/s = 5,000 bytes: five 900-byte packets go on each
        // path, then the buckets are too empty.
        for i in 0..20 {
            assert!(s.enqueue(packet(900, i), Flags::BONDED, t));
        }
        assert_eq!(drain(&mut s, t).len(), 10);
        // The missing 400 bytes take 0.4 ms to fill.
        let ready = s.next_ready().expect("bonded packets wait");
        let late = t + MS + Duration::from_micros(1);
        assert!(ready > t && ready <= late, "{:?}", ready - t);
        assert!(s.dequeue(ready - Duration::from_micros(100)).is_none());
        assert!(s.dequeue(ready).is_some());
        // A plain packet behind them in another class is not held up.
        assert!(s.enqueue(packet(52, 99), Flags::NONE, ready));
        assert_eq!(s.next_ready(), Some(ready));
        let (p, _, send) = s.dequeue(ready).expect("plain packet goes");
        assert_eq!((p, send), (packet(52, 99), Send::One(1)));
    }

    #[test]
    fn one_bondable_path_is_not_paced() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        // Path 2 may not carry bonded packets: bonding is off.
        let mut phone = view(2, 10);
        phone.extra_ok = false;
        s.set_paths(Some(1), &[view(1, 10), phone], t0);
        set_rate(&mut s, 1, MBIT, t0);
        let t = t0 + 100 * MS;
        for i in 0..300 {
            assert!(s.enqueue(packet(1200, i as u8), Flags::BONDED, t));
        }
        let out = drain(&mut s, t);
        assert_eq!(out.len(), 300);
        assert!(
            out.iter()
                .all(|(_, f, send)| { *f == Flags::BONDED && *send == Send::One(1) })
        );
        assert_eq!(s.bonding_set(), vec![(1, 1000)]);
    }

    #[test]
    fn capped_path_takes_only_overflow() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        let mut phone = view(2, 15);
        phone.capped = true;
        let paths = [view(1, 10), phone];
        // Light load: less than the uncapped path's rate.
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &paths, t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        let sent = run(
            &mut s,
            start,
            Duration::from_secs(2),
            15 * MBIT,
            1200,
            Flags::BONDED,
        );
        assert_eq!(sent[2], 0);
        assert!(sent[1] >= 15 * MBIT / 8 * 2 * 95 / 100, "{}", sent[1]);
        // Heavy load: the phone takes the rest, the uncapped path stays full.
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &paths, t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        let sent = run(
            &mut s,
            start,
            Duration::from_secs(2),
            30 * MBIT,
            1200,
            Flags::BONDED,
        );
        assert!(sent[2] > 0);
        assert!(sent[1] >= 20 * MBIT / 8 * 2 * 95 / 100, "{}", sent[1]);
        assert!(sent[2] <= 10 * MBIT / 8 * 2 * 105 / 100, "{}", sent[2]);
        // The plan gives the phone no share of its own.
        assert_eq!(s.bonding_set(), vec![(1, 1000), (2, 0)]);
    }

    #[test]
    fn slow_laggy_path_is_left_out() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), view(2, 60)], t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        let sent = run(
            &mut s,
            start,
            Duration::from_secs(1),
            30 * MBIT,
            1200,
            Flags::BONDED,
        );
        assert_eq!(sent[2], 0);
        assert!(sent[1] > 0);
        assert_eq!(s.bonding_set(), vec![(1, 1000)]);
        // At exactly twice the best plus 20 ms, a path is still in.
        s.set_paths(Some(1), &[view(1, 10), view(2, 40)], start);
        assert_eq!(s.bonding_set(), vec![(1, 500), (2, 500)]);
        // Once in, it leaves above 1.25 times that.
        s.set_paths(Some(1), &[view(1, 10), view(2, 51)], start);
        assert_eq!(s.bonding_set(), vec![(1, 1000)]);
    }

    /// A path with lowest round-trip time `base_ms`, and `srtt_ms` under load.
    fn loaded(path: u8, base_ms: u64, srtt_ms: u64) -> PathView {
        PathView {
            base_rtt: Some(Duration::from_millis(base_ms)),
            ..view(path, srtt_ms)
        }
    }

    fn bonded_paths(s: &Scheduler) -> Vec<u8> {
        s.bonding_set().iter().map(|&(p, _)| p).collect()
    }

    #[test]
    fn a_queue_of_our_own_does_not_put_a_line_out() {
        // The simulation's lines, 10 and 40 ms: exactly at the limit. A download builds a
        // queue on the second one.
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        for (i, queue) in [0, 5, 20, 60, 100, 10].into_iter().enumerate() {
            let t = t0 + 100 * MS * i as u32;
            s.set_paths(Some(1), &[loaded(1, 10, 10), loaded(2, 40, 40 + queue)], t);
            assert_eq!(bonded_paths(&s), vec![1, 2], "with {queue} ms of queue");
        }
        // A line that is slow to answer without any queue is left out, also when a queue on
        // the first one makes the two look alike.
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[loaded(1, 10, 60), loaded(2, 80, 80)], t0);
        assert_eq!(bonded_paths(&s), vec![1]);
    }

    #[test]
    fn a_path_leaves_bonding_above_the_limit_and_a_quarter_and_returns_at_the_limit() {
        // The best is 10 ms: the limit is 40 ms, and a path in bonding leaves above 50 ms.
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        let mut t = t0;
        let mut step = |s: &mut Scheduler, base_ms: u64, want: &[u8], why: &str| {
            t += 100 * MS;
            s.set_paths(Some(1), &[loaded(1, 10, 10), loaded(2, base_ms, base_ms)], t);
            assert_eq!(bonded_paths(s), want, "{base_ms} ms: {why}");
        };
        step(&mut s, 41, &[1], "never in, so the plain limit counts");
        step(&mut s, 40, &[1, 2], "at the limit");
        step(&mut s, 50, &[1, 2], "in, up to 1.25 times the limit");
        step(&mut s, 51, &[1], "above that it leaves");
        step(&mut s, 50, &[1], "out, so the plain limit counts");
        step(&mut s, 41, &[1], "still above it");
        step(&mut s, 40, &[1, 2], "back at the limit");
        // A path that died starts over: it is not in bonding any more.
        let dead = PathView {
            alive: false,
            ..loaded(2, 45, 45)
        };
        s.set_paths(Some(1), &[loaded(1, 10, 10), dead], t0 + 2_000 * MS);
        assert_eq!(bonded_paths(&s), vec![1]);
        s.set_paths(Some(1), &[loaded(1, 10, 10), loaded(2, 45, 45)], t0 + 2_100 * MS);
        assert_eq!(bonded_paths(&s), vec![1]);
    }

    #[test]
    fn not_extra_ok_path_gets_nothing() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        let mut phone = view(2, 5);
        phone.capped = true;
        let paths = |phone| [view(1, 10), phone, view(3, 12)];
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &paths(phone), t0);
        for path in 1..=3 {
            set_rate(&mut s, path, 10 * MBIT, t0);
        }
        // Heavy load: the phone takes overflow while it is under its cap.
        let sent = run(
            &mut s,
            start,
            Duration::from_secs(1),
            40 * MBIT,
            1200,
            Flags::BONDED,
        );
        assert!(sent[2] > 0);
        // Its cap runs out: from the next set_paths on, not one byte.
        phone.extra_ok = false;
        let later = start + Duration::from_secs(1);
        s.set_paths(Some(1), &paths(phone), later);
        let all = [
            Flags::BONDED,
            Flags::TWICE,
            Flags::BONDED.union(Flags::TWICE),
        ];
        for (i, flags) in all.into_iter().enumerate() {
            let from = later + Duration::from_secs(i as u64);
            let sent = run(&mut s, from, Duration::from_secs(1), 40 * MBIT, 1200, flags);
            assert_eq!(sent[2], 0, "{flags:?}");
            assert!(sent[1] > 0 && sent[3] > 0, "{flags:?}");
        }
        assert_eq!(s.bonding_set(), vec![(1, 500), (3, 500)]);
    }

    #[test]
    fn twice_uses_two_best_paths() {
        let t0 = Instant::now();
        let mut dead = view(4, 1);
        dead.alive = false;
        let mut not_ok = view(5, 2);
        not_ok.extra_ok = false;
        let mut unmeasured = view(6, 0);
        unmeasured.srtt = None;
        let mut s = Scheduler::new(true);
        s.set_paths(
            Some(1),
            &[
                view(1, 30),
                view(2, 10),
                view(3, 20),
                dead,
                not_ok,
                unmeasured,
            ],
            t0,
        );
        set_rate(&mut s, 2, MBIT, t0);
        set_rate(&mut s, 3, MBIT, t0);
        let t = t0 + 100 * MS;
        // Copies are not paced: 100 kB at 1 Mbit/s all go at once.
        for i in 0..100 {
            assert!(s.enqueue(packet(1000, i), Flags::TWICE, t));
        }
        let out = drain(&mut s, t);
        assert_eq!(out.len(), 100);
        assert!(
            out.iter()
                .all(|(_, f, send)| { *f == Flags::TWICE && *send == Send::Twice(2, 3) })
        );
    }

    #[test]
    fn twice_with_one_path_falls_back_to_one() {
        let t0 = Instant::now();
        let mut dead = view(2, 5);
        dead.alive = false;
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), dead], t0);
        assert!(s.enqueue(packet(1000, 0), Flags::TWICE, t0));
        let (_, flags, send) = s.dequeue(t0).expect("goes");
        // The flag stays: it tells the other end the flow wants copies.
        assert_eq!((flags, send), (Flags::TWICE, Send::One(1)));
    }

    #[test]
    fn bursts_under_light_load_stay_off_the_capped_path() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        let mut phone = view(2, 15);
        phone.capped = true;
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), phone], t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        // A burst waits up to about 20 ms for the uncapped path, but that is not sustained
        // load.
        let sent = run_bursts(&mut s, start, Duration::from_secs(2));
        assert_eq!(sent[2], 0);
        assert!(sent[1] >= 15 * MBIT / 8 * 2 * 95 / 100, "{}", sent[1]);
        // Sustained 30 Mbit/s for 3 s: the uncapped path cannot keep up, so after 200 ms of
        // waiting packets the phone takes the rest.
        let later = start + Duration::from_secs(2);
        let sent = run(
            &mut s,
            later,
            Duration::from_secs(3),
            30 * MBIT,
            1200,
            Flags::BONDED,
        );
        assert!(sent[2] > 0);
        assert!(sent[1] >= 20 * MBIT / 8 * 3 * 95 / 100, "{}", sent[1]);
        let total = sent[1] + sent[2];
        assert!(total >= 28 * MBIT / 8 * 3, "{} bit/s", total * 8 / 3);
    }

    #[test]
    fn overflow_stays_on_under_sustained_load_and_ends_with_it() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        let mut phone = view(2, 15);
        phone.capped = true;
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), phone], t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        // Sustained 30 Mbit/s for 3 s. The phone starts to help after about 205 ms. The queue
        // built until then (about 250 kB) drains at 10 Mbit/s, by about 415 ms. From then on
        // the phone keeps helping: no packet waits long again (no cycles).
        let (sent, longest) = run_watching(
            &mut s,
            start,
            Duration::from_secs(3),
            30 * MBIT,
            1200,
            Flags::BONDED,
            450 * MS,
        );
        assert!(longest <= 10 * MS, "a packet waited {longest:?}");
        assert!(sent[2] > 0);
        let total = sent[1] + sent[2];
        assert!(total >= 28 * MBIT / 8 * 3, "{} bit/s", total * 8 / 3);
        // The load drops to 15 Mbit/s: the uncapped path alone keeps up. After about a second
        // the overflow ends, and the phone takes nothing more.
        let later = start + Duration::from_secs(3);
        run(&mut s, later, 1100 * MS, 15 * MBIT, 1200, Flags::BONDED);
        assert!(!s.overflow_on, "overflow still on");
        let later = later + 1100 * MS;
        let sent = run(&mut s, later, 400 * MS, 15 * MBIT, 1200, Flags::BONDED);
        assert_eq!(sent[2], 0);
        // Bursts after that stay off the phone again.
        let later = later + 400 * MS;
        let sent = run_bursts(&mut s, later, Duration::from_secs(1));
        assert_eq!(sent[2], 0);
    }

    #[test]
    fn bursts_after_sustained_load_end_the_overflow() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        let mut phone = view(2, 15);
        phone.capped = true;
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), phone], t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        // A sustained 30 Mbit/s spell turns overflow on.
        let time = Duration::from_secs(1);
        run(&mut s, start, time, 30 * MBIT, 1200, Flags::BONDED);
        assert!(s.overflow_on, "sustained load turns overflow on");
        // Then 64 kB bursts, 15 Mbit/s on average: the uncapped path alone could carry them.
        // Once the last second's load fits, overflow ends, though each burst waits a little.
        let later = start + time;
        run_bursts(&mut s, later, 1100 * MS);
        assert!(!s.overflow_on, "overflow still on");
        let later = later + 1100 * MS;
        let sent = run_bursts(&mut s, later, 900 * MS);
        assert_eq!(sent[2], 0, "bytes on the phone after 1.1 s of bursts");
        assert!(!s.overflow_on, "overflow on again");
    }

    #[test]
    fn load_just_above_the_uncapped_rate_keeps_overflow_on() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        let mut phone = view(2, 15);
        phone.capped = true;
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), phone], t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        // 22 Mbit/s on a 20 Mbit/s uncapped path, for 3 s: overflow stays on, the phone takes
        // the rest to the end, and no packet waits long.
        let (_, longest) = run_watching(
            &mut s,
            start,
            Duration::from_secs(2),
            22 * MBIT,
            1200,
            Flags::BONDED,
            500 * MS,
        );
        assert!(longest <= 10 * MS, "a packet waited {longest:?}");
        assert!(s.overflow_on, "overflow off under load");
        let later = start + Duration::from_secs(2);
        let sent = run(
            &mut s,
            later,
            Duration::from_secs(1),
            22 * MBIT,
            1200,
            Flags::BONDED,
        );
        assert!(s.overflow_on, "overflow off under load");
        assert!(sent[2] > 0, "the phone no longer helps");
        assert!(
            sent[1] + sent[2] >= 21 * MBIT / 8,
            "{} bit/s",
            (sent[1] + sent[2]) * 8
        );
    }

    #[test]
    fn next_ready_sees_a_release_that_passed_without_a_dequeue() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        let mut phone = view(2, 15);
        phone.capped = true;
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), phone], t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        // Overflow on, then the load ends and the queue drains. Overflow ends once the last
        // second's load fits.
        run(
            &mut s,
            start,
            Duration::from_secs(1),
            30 * MBIT,
            1200,
            Flags::BONDED,
        );
        let mut now = start + Duration::from_secs(1);
        for _ in 0..100_000 {
            let Some(ready) = s.next_ready() else { break };
            now = now.max(ready);
            drain(&mut s, now);
        }
        assert!(s.next_ready().is_none(), "the queue drains");
        assert!(s.overflow_on);
        let release = s.release_at().expect("overflow ends");
        // Shortly before the release, plain packets put the uncapped bucket deep in debt; the
        // phone's bucket is full.
        let d = release - 50 * MS;
        assert!(d > now, "the release is still ahead");
        for _ in 0..250 {
            assert!(s.enqueue(packet(1000, 0), Flags::NONE, d));
        }
        assert_eq!(drain(&mut s, d).len(), 250);
        assert_eq!(s.release_at(), Some(release));
        // A bonded packet comes after the release, with no dequeue in between. Overflow has
        // ended, so the phone may not take it: next_ready is later than now.
        let mut now = release + 30 * MS;
        assert!(s.enqueue(packet(1200, 1), Flags::BONDED, now));
        for _ in 0..1000 {
            let ready = s.next_ready().expect("the bonded packet waits");
            assert!(ready > now, "ready at once but nothing goes");
            now = ready;
            if let Some((_, _, send)) = s.dequeue(now) {
                assert_eq!(send, Send::One(1), "the phone after the release");
                assert!(s.next_ready().is_none());
                return;
            }
        }
        panic!("the bonded packet never went");
    }

    #[test]
    fn overflow_starts_only_after_sustained_waiting() {
        let t0 = Instant::now();
        let start = t0 + Duration::from_secs(1);
        let mut phone = view(2, 15);
        phone.capped = true;
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), phone], t0);
        set_rate(&mut s, 1, 8 * MBIT, t0);
        set_rate(&mut s, 2, 8 * MBIT, t0);
        // 400 kB at once: far more than path 1 sends in 205 ms (about 210 kB).
        for _ in 0..400 {
            assert!(s.enqueue(packet(1000, 0), Flags::BONDED, start));
        }
        let mut first_on_phone = None;
        let mut now = start;
        for _ in 0..10_000 {
            for (_, _, send) in drain(&mut s, now) {
                if send == Send::One(2) && first_on_phone.is_none() {
                    first_on_phone = Some(now);
                }
            }
            if first_on_phone.is_some() {
                break;
            }
            let Some(ready) = s.next_ready() else { break };
            assert!(ready > now, "ready at once but nothing went");
            now = ready;
        }
        // The head waits more than 5 ms, then that lasts 200 ms: about 205 ms in all.
        let first = first_on_phone.expect("the phone takes overflow") - start;
        assert!(first > OVERFLOW_AFTER + OVERFLOW_SUSTAIN, "{first:?}");
        assert!(
            first <= OVERFLOW_AFTER + OVERFLOW_SUSTAIN + 2 * MS,
            "{first:?}"
        );
    }

    /// The tunnel's bytes around each packet, which the receiver counts too.
    const AROUND: u64 = OVERHEAD as u64;

    /// Like `run`, over an uncapped path 1 whose line carries `line_bps`, with its receiver's
    /// report every 100 ms: what is sent above the line's speed queues there.
    fn run_on_line(
        s: &mut Scheduler,
        start: Instant,
        tenths: u32,
        offered_bps: u64,
        line_bps: u64,
    ) -> [u64; 256] {
        let mut sent = [0u64; 256];
        for i in 0..tenths {
            let now = start + 100 * MS * i;
            let got = run(s, now, 100 * MS, offered_bps, 1400, Flags::BONDED);
            let line = line_bps / 80;
            // A receiver with times: its bytes are those of the datagrams.
            let sent_1 = got[1] + if s.timed { got[1] / 1400 * AROUND } else { 0 };
            let report = ReportInterval {
                bytes: sent_1.min(line),
                packets: (sent_1.min(line) / 1400) as u32,
                lost: 0,
                owd_rise_us: if sent_1 > line { 10_000 } else { 0 },
                span: s.timed.then_some(100 * MS),
            };
            s.on_report(1, &report, now + 100 * MS);
            for (all, n) in sent.iter_mut().zip(got) {
                *all += n;
            }
        }
        sent
    }

    #[test]
    fn the_first_ramp_of_a_fast_line_stays_off_the_capped_path() {
        // Home carries 100 Mbit/s, but its rate starts at 10 and rises by 10 % per report. A
        // 60 Mbit/s download waits for that ramp, not for the line: no reason for the phone.
        let t0 = Instant::now();
        for limits in [false, true] {
            let paths = [server_view(1, false, false), server_view(2, true, false)];
            let mut s = Scheduler::new(limits);
            s.set_limits(limits);
            s.set_paths(Some(1), &paths, t0);
            let sent = run_on_line(&mut s, t0, 40, 60 * MBIT, 100 * MBIT);
            assert_eq!(sent[2], 0, "bytes on the phone during the ramp (limits {limits})");
            assert!(sent[1] > 60 * MBIT / 8 * 2, "{}", sent[1]);
            // A 20 Mbit/s line under the same load is full: the phone helps within 2 s.
            let mut s = Scheduler::new(limits);
            s.set_limits(limits);
            s.set_paths(Some(1), &paths, t0);
            let sent = run_on_line(&mut s, t0, 20, 60 * MBIT, 20 * MBIT);
            assert!(sent[2] > 0, "the phone never helped (limits {limits})");
        }
    }

    #[test]
    fn a_bad_report_of_light_traffic_does_not_end_the_first_ramp() {
        // Light browsing on a jittery line, then the download of the test above: one lost
        // packet, or one late interval, says nothing about the speed of the line.
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        let mut on_phone = Vec::new();
        for (lost, owd_rise_us) in [(0, 0), (1, 0), (0, 6_000)] {
            let after_light = |line_bps: u64| {
                let mut s = Scheduler::new(true);
                s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, true, false)], t0);
                let light = run(&mut s, t0, 100 * MS, 2 * MBIT, 1400, Flags::BONDED)[1];
                let packets = (light / 1400) as u32 - lost;
                let report = ReportInterval { bytes: u64::from(packets) * 1400, packets, lost, owd_rise_us, span: None };
                s.on_report(1, &report, start);
                run_on_line(&mut s, start, 40, 60 * MBIT, line_bps)[2]
            };
            on_phone.push((lost, owd_rise_us, after_light(100 * MBIT)));
            // On a 20 Mbit/s line the same download does fill it: the phone helps.
            assert!(after_light(20 * MBIT) > 0, "lost {lost}, rise {owd_rise_us}: the phone never helped");
        }
        assert!(on_phone.iter().all(|&(.., bytes)| bytes == 0), "(lost, rise, bytes on the phone): {on_phone:?}");
    }

    /// One TCP-like download for 20 s over home (path 1, `home_bps`, first in first out) and a
    /// capped phone (path 2, 20 Mbit/s), both with `rtt`. Its window starts at 10 packets and
    /// grows by one per round trip; each packet that arrives lets the next one go. Reports come
    /// every 100 ms. Returns the bytes sent on the phone.
    fn phone_bytes_of_a_download(limits: bool, home_bps: u64, rtt: Duration) -> u64 {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_limits(limits);
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, true, false)], t0);
        let speeds = [home_bps, 20 * MBIT];
        // Per line: when it is free again, and the packets on it: (arrival, time queued).
        let mut free = [t0; 2];
        let mut on_line: [VecDeque<(Instant, Duration)>; 2] = Default::default();
        let mut acks: Vec<Instant> = Vec::new();
        let (mut window, mut flying, mut on_phone) = (10.0f64, 0u32, 0u64);
        let mut arrived = [(0u32, Duration::MAX); 2];
        for i in 0..20_000u32 {
            let now = t0 + MS * i;
            let before = acks.len();
            acks.retain(|&at| at > now);
            let acked = (before - acks.len()) as u32;
            flying -= acked;
            window += f64::from(acked) / window;
            while f64::from(flying) < window {
                s.enqueue(packet(1400, 0), Flags::BONDED, now);
                flying += 1;
            }
            while let Some((p, _, send)) = s.dequeue(now) {
                let Send::One(path) = send else { panic!("{send:?}") };
                let line = usize::from(path) - 1;
                let queued = free[line].saturating_duration_since(now);
                free[line] = free[line].max(now) + Duration::from_nanos(1400 * 8 * 1_000_000_000 / speeds[line]);
                on_line[line].push_back((free[line] + rtt / 2, queued));
                acks.push(free[line] + rtt);
                on_phone += if path == 2 { p.len() as u64 } else { 0 };
            }
            for (line, packets) in on_line.iter_mut().enumerate() {
                while packets.front().is_some_and(|&(at, _)| at <= now) {
                    let (_, queued) = packets.pop_front().expect("a packet");
                    arrived[line] = (arrived[line].0 + 1, arrived[line].1.min(queued));
                }
                if i % 100 == 99 && arrived[line].0 > 0 {
                    let (packets, queued) = std::mem::replace(&mut arrived[line], (0, Duration::MAX));
                    let report = ReportInterval {
                        bytes: u64::from(packets) * 1400,
                        packets,
                        lost: 0,
                        owd_rise_us: queued.as_micros() as u32,
                        span: None,
                    };
                    s.on_report(line as u8 + 1, &report, now);
                }
            }
        }
        on_phone
    }

    #[test]
    fn the_phone_helps_a_slow_line_held_at_its_delay_limit() {
        // Home is held near 2 Mbit/s, the limit's floor: a fifth of the rate estimate, which
        // is still at its start. That is all it was allowed to send, so the line is full.
        let got = [40, 60, 100].map(|rtt| {
            let bytes = phone_bytes_of_a_download(true, 2 * MBIT, MS * rtt);
            (rtt, bytes as f64 * 8.0 / 20.0 / MBIT as f64)
        });
        assert!(got.iter().all(|&(_, mbit)| mbit > 2.0), "(rtt in ms, Mbit/s on the phone): {got:?}");
    }

    #[test]
    fn a_bad_report_of_light_traffic_with_limits_on_does_not_end_the_first_ramp() {
        // As above, with limits on: one lost packet, one late interval, or two late ones. The
        // second one sets a limit, but that did not hold yet when its packets went out.
        let t0 = Instant::now();
        for (lost, rises) in [(1, &[0][..]), (0, &[6_000]), (0, &[6_000, 6_000])] {
            let mut s = Scheduler::new(true);
            s.set_limits(true);
            s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, true, false)], t0);
            let mut now = t0;
            for &owd_rise_us in rises {
                let light = run(&mut s, now, 100 * MS, 2 * MBIT, 1400, Flags::BONDED)[1];
                now += 100 * MS;
                let packets = (light / 1400) as u32 - lost;
                let report = ReportInterval { bytes: u64::from(packets) * 1400, packets, lost, owd_rise_us, span: None };
                s.on_report(1, &report, now);
            }
            let sent = run_on_line(&mut s, now, 40, 60 * MBIT, 100 * MBIT);
            assert_eq!(sent[2], 0, "bytes on the phone, lost {lost}, rises {rises:?}");
        }
    }

    #[test]
    fn one_full_server_read_at_a_time_stays_off_the_capped_path() {
        // The server reads up to 256 packets of a download at once: 358 kB, 143 ms at
        // 20 Mbit/s. One each second is 3 Mbit/s: home carries it alone.
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, true, false)], t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        let start = t0 + Duration::from_secs(1);
        let (mut on_phone, mut spells, mut was_on) = (0, 0, false);
        for i in 0..10_000u32 {
            let now = start + MS * i;
            if i % 1000 == 0 {
                for _ in 0..256 {
                    assert!(s.enqueue(packet(1400, 0), Flags::BONDED, now));
                }
            }
            on_phone += drain(&mut s, now).iter().filter(|(.., send)| *send == Send::One(2)).count();
            spells += u32::from(s.overflow_on && !was_on);
            was_on = s.overflow_on;
        }
        assert_eq!((on_phone, spells), (0, 0), "(packets on the phone, times overflow came on)");
    }

    #[test]
    fn no_uncapped_bondable_path_means_no_bonding() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        // The uncapped line is degraded; only the phone may carry bonded packets.
        let mut ethernet = view(1, 10);
        ethernet.extra_ok = false;
        let mut phone = view(2, 10);
        phone.capped = true;
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[ethernet, phone], t0);
        let sent = run(
            &mut s,
            start,
            Duration::from_secs(1),
            30 * MBIT,
            1200,
            Flags::BONDED,
        );
        assert_eq!(sent[2], 0);
        assert!(sent[1] >= 30 * MBIT / 8 * 95 / 100, "{}", sent[1]);
        assert_eq!(s.bonding_set(), vec![]);
    }

    #[test]
    fn server_style_paths_without_rtts_still_bond() {
        let t0 = Instant::now();
        let start = t0 + 100 * MS;
        // The plan's paths, in plan order, with no round-trip times; path 3 is overflow.
        let paths = [
            server_view(1, false, false),
            server_view(2, false, false),
            server_view(3, true, false),
        ];
        let new = || {
            let mut s = Scheduler::new(true);
            s.set_paths(Some(1), &paths, t0);
            for path in 1..=3 {
                set_rate(&mut s, path, 20 * MBIT, t0);
            }
            s
        };
        let mut s = new();
        assert_eq!(s.bonding_set(), vec![(1, 500), (2, 500), (3, 0)]);
        // Less than the two uncapped paths carry: the overflow path stays unused.
        let sent = run(
            &mut s,
            start,
            Duration::from_secs(2),
            30 * MBIT,
            1200,
            Flags::BONDED,
        );
        assert_eq!(sent[3], 0);
        let got = share(sent[1], sent[1] + sent[2]);
        assert!((got - 0.5).abs() <= 0.05, "path 1 got {got}");
        // More than they carry: the overflow path takes the rest.
        let mut s = new();
        let sent = run(
            &mut s,
            start,
            Duration::from_secs(2),
            60 * MBIT,
            1200,
            Flags::BONDED,
        );
        assert!(sent[3] > 0);
        for path in [1, 2] {
            assert!(sent[path] >= 20 * MBIT / 8 * 2 * 95 / 100, "{}", sent[path]);
        }
    }

    #[test]
    fn twice_uses_the_paths_marked_for_copies() {
        let t0 = Instant::now();
        let first = |s: &mut Scheduler| {
            assert!(s.enqueue(packet(1000, 0), Flags::TWICE, t0));
            s.dequeue(t0).map(|(_, _, send)| send)
        };
        let mut s = Scheduler::new(true);
        // Marked paths win over a lower round-trip time.
        let marked = |p, ms| PathView {
            copies: true,
            ..view(p, ms)
        };
        s.set_paths(Some(1), &[view(1, 10), marked(2, 20), marked(3, 30)], t0);
        assert_eq!(first(&mut s), Some(Send::Twice(2, 3)));
        // The server: no round-trip times, copies marked by the plan.
        let paths = [
            server_view(1, false, true),
            server_view(2, false, false),
            server_view(3, true, true),
        ];
        s.set_paths(Some(1), &paths, t0);
        assert_eq!(first(&mut s), Some(Send::Twice(1, 3)));
        // Nothing marked and no round-trip times: the first two in `set_paths` order.
        let paths = [
            server_view(2, false, false),
            server_view(1, false, false),
            server_view(3, false, false),
        ];
        s.set_paths(Some(1), &paths, t0);
        assert_eq!(first(&mut s), Some(Send::Twice(2, 1)));
    }

    #[test]
    fn queues_are_bounded() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10)], t0);
        for i in 0..INTERACTIVE_QUEUE {
            assert!(s.enqueue(packet(52, i as u8), Flags::NONE, t0), "{i}");
        }
        assert!(!s.enqueue(packet(52, 0), Flags::NONE, t0));
        assert!(!s.enqueue(packet(1400, 0), Flags::INTERACTIVE, t0));
        for i in 0..BULK_QUEUE {
            assert!(s.enqueue(packet(1400, i as u8), Flags::NONE, t0), "{i}");
        }
        assert!(!s.enqueue(packet(1400, 0), Flags::NONE, t0));
        // Taking one makes room for one.
        assert!(s.dequeue(t0).is_some());
        assert!(s.enqueue(packet(52, 0), Flags::NONE, t0));
        assert!(!s.enqueue(packet(52, 0), Flags::NONE, t0));

        // With priority off, there is one queue of BULK_QUEUE packets of any class.
        let mut s = Scheduler::new(false);
        s.set_paths(Some(1), &[view(1, 10)], t0);
        for i in 0..BULK_QUEUE {
            let p = if i % 2 == 0 {
                packet(52, 0)
            } else {
                packet(1400, 0)
            };
            assert!(s.enqueue(p, Flags::NONE, t0), "{i}");
        }
        assert!(!s.enqueue(packet(52, 0), Flags::NONE, t0));
        assert!(!s.enqueue(packet(1400, 0), Flags::NONE, t0));
    }

    #[test]
    fn bonding_set_shares_follow_rates() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        assert_eq!(s.bonding_set(), vec![]);
        s.set_paths(Some(1), &[view(1, 10), view(2, 10), view(3, 10)], t0);
        set_rate(&mut s, 1, 10 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        set_rate(&mut s, 3, 30 * MBIT, t0);
        let set = s.bonding_set();
        assert_eq!(
            set.iter().map(|&(p, _)| p).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(set.iter().map(|&(_, sh)| u32::from(sh)).sum::<u32>(), 1000);
        for (&(_, got), want) in set.iter().zip([167u16, 333, 500]) {
            assert!(got.abs_diff(want) <= 1, "{set:?}");
        }
        // All capped: no bonding.
        let capped = |p| PathView {
            capped: true,
            ..view(p, 10)
        };
        s.set_paths(Some(1), &[capped(1), capped(2)], t0);
        assert_eq!(s.bonding_set(), vec![]);
        // No usable path: empty.
        let dead = PathView {
            alive: false,
            ..view(1, 10)
        };
        s.set_paths(Some(1), &[dead], t0);
        assert_eq!(s.bonding_set(), vec![]);
    }

    #[test]
    fn a_copies_only_path_never_bonds_but_takes_copies() {
        let t0 = Instant::now();
        let only = |p, srtt_ms| PathView {
            copies: true,
            copies_only: true,
            ..view(p, srtt_ms)
        };
        let marked = |p, srtt_ms| PathView {
            copies: true,
            ..view(p, srtt_ms)
        };
        // The PC: home 20 ms, the phone 80 ms outside the bonding set but chosen for copies.
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[marked(1, 20), only(2, 80)], t0);
        assert_eq!(s.bonding_set(), vec![(1, 1000)]);
        // The server: no round-trip times; the copies-only entry is not bondable either.
        let server_only = PathView {
            copies_only: true,
            ..server_view(2, false, true)
        };
        let mut srv = Scheduler::new(true);
        srv.set_paths(Some(1), &[server_view(1, false, true), server_only, server_view(3, false, false)], t0);
        assert_eq!(srv.bonding_set().iter().map(|&(p, _)| p).collect::<Vec<_>>(), vec![1, 3]);
        // Copies go on both, before any load.
        for sched in [&mut s, &mut srv] {
            assert!(sched.enqueue(packet(200, 0), Flags::TWICE, t0));
            let sent: Vec<Send> = drain(sched, t0).into_iter().map(|(_, _, send)| send).collect();
            assert_eq!(sent, vec![Send::Twice(1, 2)]);
        }
        // Not an overflow path, even capped and under sustained load: two uncapped paths are
        // paced and behind, and a capped bondable path would take overflow. This one never does.
        let capped_only = PathView {
            capped: true,
            ..server_only
        };
        let paths = [server_view(1, false, true), capped_only, server_view(3, false, false)];
        srv.set_paths(Some(1), &paths, t0);
        assert_eq!(srv.bonding_set().iter().map(|&(p, _)| p).collect::<Vec<_>>(), vec![1, 3]);
        // Both lines were full once: without that, no path takes overflow.
        set_rate(&mut srv, 1, 10 * MBIT, t0);
        set_rate(&mut srv, 3, 10 * MBIT, t0);
        let mut now = t0 + 100 * MS;
        let mut used = Vec::new();
        for round in 0..2000u32 {
            for _ in 0..20 {
                srv.enqueue(packet(1400, round as u8), Flags::BONDED, now);
            }
            for (_, _, send) in drain(&mut srv, now) {
                if !used.contains(&send) {
                    used.push(send);
                }
            }
            now += MS;
        }
        assert!(!used.contains(&Send::One(2)), "a bonded packet on a copies-only path: {used:?}");
        assert!(used.contains(&Send::One(1)) && used.contains(&Send::One(3)), "{used:?}");
        // The same load with path 2 an ordinary capped path does overflow onto it: the check
        // above proves something.
        let mut srv = Scheduler::new(true);
        let paths = [server_view(1, false, true), server_view(2, true, true), server_view(3, false, false)];
        srv.set_paths(Some(1), &paths, t0);
        set_rate(&mut srv, 1, 10 * MBIT, t0);
        set_rate(&mut srv, 3, 10 * MBIT, t0);
        let mut now = t0 + 100 * MS;
        let mut overflow = false;
        for round in 0..2000u32 {
            for _ in 0..20 {
                srv.enqueue(packet(1400, round as u8), Flags::BONDED, now);
            }
            overflow |= drain(&mut srv, now).iter().any(|&(_, _, send)| send == Send::One(2));
            now += MS;
        }
        assert!(overflow, "an ordinary capped path took no overflow");
    }

    #[test]
    fn paths_keep_their_rate_across_set_paths() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), view(2, 10)], t0);
        set_rate(&mut s, 2, 3 * MBIT, t0);
        s.set_paths(Some(2), &[view(2, 15), view(3, 10)], t0);
        assert!(s.rate_bps(2).is_some_and(|r| r.abs_diff(3 * MBIT) < 1_000));
        assert_eq!(s.rate_bps(1), None);
        assert_eq!(
            s.rate_bps(3),
            Some(crate::multipath::rate::START_RATE_BPS)
        );
    }

    // ---- The delay limit (the server with the PC's priority on) ----

    /// A report of `bytes` in 100 ms with this delay rise.
    fn delivered(bytes: u64, owd_rise_us: u32) -> ReportInterval {
        ReportInterval {
            bytes,
            packets: u32::try_from(bytes / 1400).expect("fits"),
            lost: 0,
            owd_rise_us,
            span: None,
        }
    }

    /// One path as the server keeps it for the limit alone: alive, no bonding, no copies.
    fn limit_view(path: u8) -> PathView {
        PathView {
            extra_ok: false,
            copies_only: true,
            ..server_view(path, false, false)
        }
    }

    /// 300 Mbit/s of plain packets sent outside the queues for 100 ms, then a report with
    /// `rise_us`. Returns the time of the report.
    fn plain_interval(s: &mut Scheduler, path: u8, t: Instant, rise_us: u32) -> Instant {
        for i in 0..100u32 {
            for _ in 0..27 {
                s.charge_plain(path, 1400, 1, t + MS * i);
            }
        }
        let at = t + 100 * MS;
        s.on_report(path, &delivered(3_750_000, rise_us), at);
        at
    }

    #[test]
    fn without_limits_plain_packets_change_nothing() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[limit_view(1)], t0);
        let mut t = t0;
        for _ in 0..5 {
            t = plain_interval(&mut s, 1, t, 30_000);
        }
        // Not counted: the rate saw no send, and there is no limit.
        assert_eq!(s.rate_bps(1), Some(crate::multipath::rate::START_RATE_BPS));
        assert_eq!(s.limit_bps(1), None);
        for class in [Class::Bulk, Class::Interactive] {
            assert_eq!(s.plain_ready_at(1, 1400, class, t), t);
        }
        // Queued plain packets go at once, as before.
        for i in 0..500 {
            assert!(s.enqueue(packet(1400, i as u8), Flags::NONE, t));
        }
        assert_eq!(drain(&mut s, t).len(), 500);
    }

    #[test]
    fn with_limits_no_rise_means_no_limit_but_plain_packets_count() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_limits(true);
        s.set_paths(Some(1), &[limit_view(1)], t0);
        let mut t = t0;
        for _ in 0..5 {
            t = plain_interval(&mut s, 1, t, 0);
        }
        assert_eq!(s.limit_bps(1), None);
        assert_eq!(s.plain_ready_at(1, 1400, Class::Bulk, t), t);
        // The rate saw the busy path: it rose.
        let rate = s.rate_bps(1).expect("a path");
        assert!(rate > crate::multipath::rate::START_RATE_BPS, "{rate}");
    }

    #[test]
    fn with_limits_a_rise_holds_bulk_but_not_interactive_packets() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_limits(true);
        s.set_paths(Some(1), &[limit_view(1)], t0);
        let mut t = plain_interval(&mut s, 1, t0, 10_000);
        t = plain_interval(&mut s, 1, t, 10_000);
        // Two rising reports: 0.9 times the 300 Mbit/s delivered.
        assert_eq!(s.limit_bps(1), Some(270_000_000));
        // Plain packets outside the queues: the bucket's 5 ms, then bulk waits.
        let mut bulk = 0;
        while s.plain_ready_at(1, 1400, Class::Bulk, t) <= t {
            s.charge_plain(1, 1400, 1, t);
            bulk += 1;
        }
        assert_eq!(bulk, 120, "5 ms at 270 Mbit/s");
        assert!(s.plain_ready_at(1, 1400, Class::Bulk, t) > t);
        assert_eq!(s.plain_ready_at(1, 60, Class::Interactive, t), t);
        // Queued: the bulk waits, the interactive packet goes first and at once.
        for i in 0..10 {
            assert!(s.enqueue(packet(1400, i), Flags::NONE, t));
        }
        assert!(s.enqueue(packet(60, 99), Flags::NONE, t));
        let out = drain(&mut s, t);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, packet(60, 99));
        let next = s.next_ready().expect("bulk waits");
        assert!(next > t && next <= t + MS, "{:?}", next - t);
        // A bonded packet on the only path waits for the limit too.
        assert!(s.enqueue(packet(1400, 50), Flags::BONDED, t));
        let mut sent = 0;
        let end = t + 10 * MS;
        while let Some(at) = s.next_ready().filter(|&at| at <= end) {
            sent += drain(&mut s, at).len();
        }
        // As the tokens come, the 10 bulk packets and the bonded one go (10 ms at 270 Mbit/s
        // is room for about 240).
        assert_eq!(sent, 11);
        assert_eq!(s.next_ready(), None);
        // The delay falls: the limit climbs back.
        let mut t = end;
        for _ in 0..3 {
            t = plain_interval(&mut s, 1, t, 0);
        }
        assert!(
            s.limit_bps(1).is_some_and(|l| l > 270_000_000),
            "{:?}",
            s.limit_bps(1)
        );
    }

    /// The PC's uploads have limits, but keep the rate of 0.8: only `set_timed` changes it.
    #[test]
    fn limits_do_not_change_how_the_rate_is_estimated() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[limit_view(1)], t0);
        s.set_limits(true);
        assert!(matches!(s.paths[0].rate, Rate::Loss(_)));
        s.set_paths(Some(1), &[limit_view(1), limit_view(2)], t0 + MS);
        plain_interval(&mut s, 1, t0 + MS, 10_000);
        assert!(s.paths.iter().all(|p| matches!(p.rate, Rate::Loss(_))));
    }

    #[test]
    fn the_oldest_bulk_packet_is_dropped_and_no_small_one() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        for tag in 0..2 {
            assert!(s.enqueue(packet(1400, tag), Flags::BONDED, t0));
            assert!(s.enqueue_plain(packet(1400, 10 + tag), Flags::NONE, t0));
            assert!(s.enqueue_plain(packet(60, 20 + tag), Flags::NONE, t0));
        }
        let mut drop = |plain| s.drop_oldest(plain, t0).map(|(p, _)| p[1] - 1);
        assert_eq!([drop(true), drop(true), drop(true)], [Some(10), Some(11), None]);
        assert_eq!([drop(false), drop(false), drop(false)], [Some(0), Some(1), None]);
        for tag in 0..2 {
            assert!(s.enqueue(packet(1400, tag), Flags::BONDED, t0));
        }
        let newest = [s.drop_newest_bonded(), s.drop_newest_bonded(), s.drop_newest_bonded()];
        assert_eq!(newest.map(|p| p.map(|(p, _)| p[1] - 1)), [Some(1), Some(0), None]);
        assert_eq!(s.take_waiting().len(), 2);
    }

    /// A packet of a flow that goes twice waits for no limit, only behind a bonded one.
    #[test]
    fn a_packet_that_goes_twice_is_never_dropped() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        let both = Flags::BONDED.union(Flags::TWICE);
        for (tag, flags) in [(0, Flags::BONDED), (1, Flags::TWICE), (2, Flags::BONDED), (3, both)] {
            assert!(s.enqueue(packet(1400, tag), flags, t0));
        }
        let tag = |p: Option<(Vec<u8>, Flags)>| p.map(|(p, _)| p[1] - 1);
        assert_eq!(tag(s.drop_newest_bonded()), Some(2));
        assert_eq!(tag(s.drop_oldest(false, t0)), Some(0));
        assert_eq!(tag(s.drop_newest_bonded()), None);
        assert_eq!(tag(s.drop_oldest(false, t0)), None);
        let left: Vec<u8> = s.take_waiting().iter().map(|(p, _)| p[1] - 1).collect();
        assert_eq!(left, [1, 3]);
    }

    /// A plain and a bonded upload at once, while the active path's limit binds. The other path
    /// has room for bonded packets only: plain ones that wait never block it, and they get most of
    /// the active path.
    #[test]
    fn waiting_plain_packets_do_not_block_bonded_ones_and_neither_starves() {
        let t0 = Instant::now();
        let mut s = home_and_phone(true, t0);
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, false, false)], t0);
        // 20 Mbit/s came on the active path, and its delay rose twice.
        let mut t = t0;
        for _ in 0..2 {
            for i in 0..100 {
                s.charge_plain(1, 2_500, 1, t + MS * i);
            }
            t += 100 * MS;
            s.on_report(1, &delivered(250_000, 30_000), t);
        }
        assert!(s.limit_binds(1, t));
        let mut sent = [[0u64; 2]; 2];
        for _ in 0..500 {
            while s.plain.len() < 20 {
                assert!(s.enqueue_plain(packet(1400, 0), Flags::NONE, t));
            }
            while s.bulk.len() < 200 {
                assert!(s.enqueue(packet(1400, 1), Flags::BONDED, t));
            }
            for (_, flags, route) in drain(&mut s, t) {
                let Send::One(path) = route else { panic!("{route:?}") };
                sent[usize::from(flags == Flags::BONDED)][usize::from(path == 2)] += 1400 * 8 * 2;
            }
            t += MS;
        }
        let [[plain, astray], [bonded, other]] = sent;
        assert_eq!(astray, 0, "plain packets on the other path");
        assert!(other >= 17 * MBIT, "the other path carried {other} bit/s of its 20 Mbit/s");
        // The limit is 14 Mbit/s.
        assert!(plain >= 7 * MBIT, "plain {plain} and bonded {bonded} bit/s on the active path");
    }

    #[test]
    fn the_limit_of_bonded_packets_is_the_sum_of_the_paths() {
        let t0 = Instant::now();
        let cut = |s: &mut Scheduler, path: u8, from: Instant| {
            let t = plain_interval(s, path, from, 30_000);
            plain_interval(s, path, t, 30_000)
        };
        let mut s = home_and_phone(true, t0);
        assert_eq!(s.bonded_limit_bps(t0), None);
        let t = cut(&mut s, 1, t0);
        let home = s.limit_bps(1);
        assert!(home.is_some());
        // The phone has a cap and so no limit, but what it can carry counts, also before it helps.
        assert!(!s.overflow_on);
        let phone = s.rate_bps(2);
        assert_eq!(s.bonded_limit_bps(t), home.zip(phone).map(|(a, b)| a + b));
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, false, false)], t);
        assert_eq!(s.bonded_limit_bps(t), None, "path 2 has no limit");
        let t = cut(&mut s, 2, t);
        let both = s.limit_bps(1).zip(s.limit_bps(2)).map(|(a, b)| a + b);
        assert!(both > home);
        assert_eq!(s.bonded_limit_bps(t), both);
        s.set_paths(Some(1), &[server_view(1, false, false)], t);
        assert_eq!(s.bonded_limit_bps(t), s.limit_bps(1));
    }

    #[test]
    fn take_waiting_empties_the_queues_in_order() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        for tag in 0..3 {
            assert!(s.enqueue(packet(1400, tag), Flags::BONDED, t0));
            assert!(s.enqueue_plain(packet(1400, 20 + tag), Flags::NONE, t0));
            assert!(s.enqueue(packet(60, 10 + tag), Flags::NONE, t0));
        }
        let tags: Vec<_> = s.take_waiting().iter().map(|(p, f)| (p[1] - 1, *f)).collect();
        let small = (10..13).map(|tag| (tag, Flags::NONE));
        let bonded = (0..3).map(|tag| (tag, Flags::BONDED));
        let plain = (20..23).map(|tag| (tag, Flags::NONE));
        assert_eq!(tags, small.chain(bonded).chain(plain).collect::<Vec<_>>());
        assert!(s.take_waiting().is_empty());
        assert_eq!(s.next_ready(), None);
    }

    #[test]
    fn turning_limits_off_forgets_them() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_limits(true);
        s.set_paths(Some(1), &[limit_view(1)], t0);
        let t = plain_interval(&mut s, 1, t0, 10_000);
        let t = plain_interval(&mut s, 1, t, 10_000);
        assert!(s.limit_bps(1).is_some());
        s.set_limits(false);
        assert_eq!(s.limit_bps(1), None);
        assert_eq!(s.plain_ready_at(1, 1400, Class::Bulk, t), t);
        // A path not in the plan has no limit.
        s.set_limits(true);
        assert_eq!(s.plain_ready_at(7, 1400, Class::Bulk, t), t);
    }

    // ---- No delay limit on a path that carries only overflow ----

    /// The rises of a phone's reports: two late ones in a row, then none. That sets a delay
    /// limit, but it is no queue for the rate (`rate.rs` wants three).
    const LATE: [u32; 3] = [6_000, 9_000, 0];

    /// A home line (path 1, active) and a phone with a cap (path 2), as the server sees them, at
    /// 20 Mbit/s each.
    fn home_and_phone(limits: bool, t0: Instant) -> Scheduler {
        let mut s = Scheduler::new(true);
        s.set_limits(limits);
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, true, false)], t0);
        set_rate(&mut s, 1, 20 * MBIT, t0);
        set_rate(&mut s, 2, 20 * MBIT, t0);
        s
    }

    #[test]
    fn late_reports_do_not_slow_a_path_that_carries_only_overflow() {
        let t0 = Instant::now();
        let on_phone = [false, true].map(|limits| {
            let mut s = home_and_phone(limits, t0);
            let mut sent = 0;
            for i in 0..30u32 {
                let now = t0 + Duration::from_secs(1) + 100 * MS * i;
                let got = run(&mut s, now, 100 * MS, 100 * MBIT, 1400, Flags::BONDED)[2];
                let at = now + 100 * MS;
                s.on_report(2, &delivered(got, LATE[i as usize % 3]), at);
                assert_eq!(s.limit_bps(2), None, "report {i}");
                assert!(!s.limit_binds(2, at));
                assert_eq!(s.plain_ready_at(2, 1400, Class::Bulk, at), at);
                sent += got;
            }
            sent
        });
        assert!(on_phone[0] > 20 * MBIT / 8 * 3, "{on_phone:?}");
        assert_eq!(on_phone[0], on_phone[1], "bytes on the phone, limits off and on");
    }

    #[test]
    fn the_rate_still_paces_a_path_that_carries_only_overflow() {
        let t0 = Instant::now();
        let mut s = home_and_phone(true, t0);
        let start = t0 + Duration::from_secs(1);
        // No reports: the rate stays. 100 Mbit/s offered, 20 of it fit.
        run(&mut s, start, Duration::from_secs(1), 100 * MBIT, 1400, Flags::BONDED);
        let time = Duration::from_secs(2);
        let sent = run(&mut s, start + Duration::from_secs(1), time, 100 * MBIT, 1400, Flags::BONDED);
        let mbit = sent[2] as f64 * 8.0 / 2.0 / MBIT as f64;
        assert!((19.0..=20.5).contains(&mbit), "{mbit} Mbit/s on the phone");
    }

    #[test]
    fn a_capped_active_path_has_a_limit() {
        // Home is gone: the phone is the active path, and the pings go there.
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_limits(true);
        s.set_paths(Some(2), &[server_view(2, true, false)], t0);
        let t = plain_interval(&mut s, 2, t0, 10_000);
        assert_eq!(s.limit_bps(2), None, "one late report is not enough");
        let t = plain_interval(&mut s, 2, t, 10_000);
        assert_eq!(s.limit_bps(2), Some(270_000_000));
        assert!(s.limit_binds(2, t));
        s.charge_plain(2, 1_000_000, 700, t);
        assert!(s.plain_ready_at(2, 1400, Class::Bulk, t) > t);
    }

    #[test]
    fn the_limit_starts_clean_when_the_phone_becomes_the_active_path() {
        let both = [server_view(1, false, false), server_view(2, true, false)];
        // The plan may still call the phone a capped path, or leave it out (`limit_view`).
        for alone in [server_view(2, true, false), limit_view(2)] {
            let mut t = Instant::now();
            let mut s = Scheduler::new(true);
            s.set_limits(true);
            s.set_paths(Some(1), &both, t);
            for round in 0..2 {
                // Overflow only: late reports set no limit.
                for _ in 0..4 {
                    t = plain_interval(&mut s, 2, t, 10_000);
                    assert_eq!(s.limit_bps(2), None, "round {round}");
                }
                // Home goes down. Nothing from before counts: two late reports, as ever.
                s.set_paths(Some(2), &[alone], t);
                assert_eq!(s.limit_bps(2), None, "round {round}");
                t = plain_interval(&mut s, 2, t, 10_000);
                assert_eq!(s.limit_bps(2), None, "round {round}");
                t = plain_interval(&mut s, 2, t, 10_000);
                assert_eq!(s.limit_bps(2), Some(270_000_000), "round {round}");
                // Home is back: no limit at once.
                s.set_paths(Some(1), &both, t);
                assert_eq!(s.limit_bps(2), None, "round {round}");
                assert!(!s.limit_binds(2, t));
                assert_eq!(s.plain_ready_at(2, 1400, Class::Bulk, t), t);
            }
        }
    }

    #[test]
    fn an_uncapped_second_path_keeps_its_limit() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_limits(true);
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, false, false)], t0);
        let t = plain_interval(&mut s, 2, t0, 10_000);
        plain_interval(&mut s, 2, t, 10_000);
        assert_eq!(s.limit_bps(2), Some(270_000_000));
        assert_eq!(s.limit_bps(1), None);
    }

    #[test]
    fn next_ready_is_when_a_packet_goes_with_late_reports_on_both_paths() {
        // Home has a limit, the phone has late reports but none. At `next_ready` a packet goes,
        // and not before: no busy loop, no late wake-up.
        let t0 = Instant::now();
        let mut s = home_and_phone(true, t0);
        let mut now = t0 + Duration::from_secs(1);
        let (mut went, mut limited) = ([0u32; 3], false);
        for i in 0..20usize {
            let end = now + 100 * MS;
            let mut bytes = [0u64; 3];
            for _ in 0..1_000 {
                s.enqueue(packet(1400, 0), Flags::BONDED, now);
            }
            while let Some(at) = s.next_ready().filter(|&at| at < end) {
                if at > now + Duration::from_micros(2) {
                    let before = at - Duration::from_micros(1);
                    assert!(s.dequeue(before).is_none(), "a packet goes before next_ready");
                }
                now = now.max(at);
                let Some((p, _, Send::One(path))) = s.dequeue(now) else {
                    panic!("nothing goes at next_ready");
                };
                went[usize::from(path)] += 1;
                bytes[usize::from(path)] += p.len() as u64;
            }
            now = end;
            for path in [1u8, 2] {
                let report = delivered(bytes[usize::from(path)], LATE[i % 3]);
                s.on_report(path, &report, now);
            }
            limited |= s.limit_bps(1).is_some();
            assert_eq!(s.limit_bps(2), None);
        }
        assert!(limited, "home never had a limit");
        assert!(went[1] > 500 && went[2] > 500, "packets per path: {went:?}");
    }

    // ---- Timed reports (the server's downloads, 0.9) ----

    /// 100 ms of bonded load on the paths 1 and 2, then the report about each. The line of path
    /// 1 carries `line_bps`, queues nothing and loses one packet in 50. Path 2 has no limit.
    fn lossy_interval(s: &mut Scheduler, now: Instant, line_bps: u64) {
        let got = run(s, now, 100 * MS, 100 * MBIT, 1368, Flags::BONDED);
        for path in [1u8, 2] {
            let sent = got[usize::from(path)] / 1368;
            let fits = if path == 1 { (sent - sent / 50).min(line_bps / 80 / 1400) } else { sent };
            let report = ReportInterval {
                bytes: fits * 1400,
                packets: fits as u32,
                lost: (sent - fits) as u32,
                owd_rise_us: 0,
                span: Some(100 * MS),
            };
            s.on_report(path, &report, now + 100 * MS);
        }
    }

    #[test]
    fn a_timed_path_goes_at_the_speed_it_delivers() {
        // Loss alone takes the 0.8 rate far down on a line of 20 Mbit/s that always loses 2 %.
        let t0 = Instant::now();
        let rates = [false, true].map(|timed| {
            let mut s = Scheduler::new(true);
            s.set_timed(timed);
            s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, false, false)], t0);
            for i in 0..60 {
                lossy_interval(&mut s, t0 + 100 * MS * i, 20 * MBIT);
            }
            s.rate_bps(1).expect("a path") as f64 / MBIT as f64
        });
        assert!(rates[0] < 10.0, "loss alone: {rates:?}");
        assert!((18.0..=24.0).contains(&rates[1]), "timed: {rates:?}");
    }

    #[test]
    fn only_a_change_of_timed_starts_the_rates_over() {
        let start = Some(crate::multipath::rate::START_RATE_BPS);
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, false, false)], t0);
        set_rate(&mut s, 1, 3 * MBIT, t0);
        let found = s.rate_bps(1);
        s.set_timed(false);
        assert_eq!(s.rate_bps(1), found, "off as before");
        s.set_timed(true);
        assert_eq!(s.rate_bps(1), start, "turned on");
        for i in 0..20 {
            lossy_interval(&mut s, t0 + 100 * MS * i, 20 * MBIT);
        }
        let found = s.rate_bps(1);
        assert_ne!(found, start);
        // As after a rekey.
        s.set_timed(true);
        assert_eq!(s.rate_bps(1), found, "on as before");
        s.set_timed(false);
        assert_eq!(s.rate_bps(1), start, "turned off");
    }

    /// The bytes of packets of 100 bytes that go in a second at the start rate on path 1.
    fn small_packets_in_a_second(timed: bool) -> u64 {
        let t0 = Instant::now();
        let mut s = Scheduler::new(false);
        s.set_timed(timed);
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, false, false)], t0);
        // The first packets empty the bucket.
        run(&mut s, t0, 100 * MS, 40 * MBIT, 100, Flags::BONDED);
        run(&mut s, t0 + 100 * MS, Duration::from_secs(1), 40 * MBIT, 100, Flags::BONDED)[1]
    }

    #[test]
    fn a_timed_path_counts_the_bytes_that_its_receiver_counts() {
        // The receiver counts whole datagrams. 0.8 paced the packets in them.
        let line = crate::multipath::rate::START_RATE_BPS / 8;
        let packets = small_packets_in_a_second(true) / 100;
        assert!((packets * (100 + AROUND)).abs_diff(line) <= line / 100, "{packets} packets");
        let packets = small_packets_in_a_second(false) / 100;
        assert!((packets * 100).abs_diff(line) <= line / 100, "0.8: {packets} packets");
    }

    #[test]
    fn a_timed_path_counts_plain_packets_as_its_receiver_does() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_timed(true);
        s.set_limits(true);
        s.set_paths(Some(1), &[limit_view(1)], t0);
        let mut t = plain_interval(&mut s, 1, t0, 10_000);
        t = plain_interval(&mut s, 1, t, 10_000);
        assert_eq!(s.limit_bps(1), Some(270_000_000));
        // 5 ms at 270 Mbit/s are 120 datagrams of 1,400 bytes: one by one, or in one go.
        let mut one_by_one = 0;
        while s.plain_ready_at(1, 1368, Class::Bulk, t) <= t {
            s.charge_plain(1, 1368, 1, t);
            one_by_one += 1;
        }
        assert_eq!(one_by_one, 120);
        t += 5 * MS;
        s.charge_plain(1, 119 * 1368, 119, t);
        assert_eq!(s.plain_ready_at(1, 1368, Class::Bulk, t), t);
        s.charge_plain(1, 1368, 1, t);
        assert!(s.plain_ready_at(1, 1368, Class::Bulk, t) > t);
    }

    #[test]
    fn a_timed_home_line_keeps_light_load_off_the_phone() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_timed(true);
        s.set_limits(true);
        let phone = server_view(2, true, false);
        // The second line is not listed: it may carry nothing extra.
        let other = PathView { extra_ok: false, ..server_view(3, false, false) };
        s.set_paths(Some(1), &[server_view(1, false, false), phone, other], t0);
        // The first climb: home carries 100 Mbit/s, and the download wants 60.
        let sent = run_on_line(&mut s, t0, 40, 60 * MBIT, 100 * MBIT);
        assert_eq!((sent[2], sent[3]), (0, 0), "during the climb");
        // Web pages, then a stream.
        let mut now = t0 + Duration::from_secs(4);
        for _ in 0..5 {
            let sent = run_bursts(&mut s, now, Duration::from_secs(1));
            assert_eq!((sent[2], sent[3]), (0, 0), "web pages");
            now += Duration::from_secs(1);
        }
        let sent = run_on_line(&mut s, now, 50, 30 * MBIT, 100 * MBIT);
        assert_eq!((sent[2], sent[3]), (0, 0), "a stream");
        // More than home carries: now the phone helps, and nothing else.
        now += Duration::from_secs(5);
        let sent = run_on_line(&mut s, now, 50, 200 * MBIT, 100 * MBIT);
        assert!(sent[2] > 0, "the phone never helped");
        assert_eq!(sent[3], 0);
    }

    /// A home line (path 1) and a phone with a cap (path 2) on the server, with timed reports.
    fn timed_home_and_phone(t0: Instant) -> Scheduler {
        let mut s = Scheduler::new(true);
        s.set_limits(true);
        s.set_timed(true);
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, true, false)], t0);
        s
    }

    /// Queues `packets` full bonded packets at `now`, and says how many go at once on the paths 1
    /// and 2. Checks that `next_ready` agrees.
    fn at_once(s: &mut Scheduler, packets: usize, now: Instant) -> (usize, usize) {
        for _ in 0..packets {
            assert!(s.enqueue(packet(1368, 0), Flags::BONDED, now));
        }
        let ready = s.next_ready().is_some_and(|t| t <= now);
        let went = drain(s, now);
        assert_eq!(ready, !went.is_empty(), "next_ready is wrong before");
        assert!(s.next_ready().is_none_or(|t| t > now), "next_ready is wrong after");
        let on = |path| went.iter().filter(|(_, _, send)| *send == Send::One(path)).count();
        (on(1), on(2))
    }

    /// The report about 100 ms in which path 1 got `sent` packets and brought `came` of them.
    fn timed_report(sent: u32, came: u32) -> ReportInterval {
        ReportInterval {
            bytes: u64::from(came) * 1400,
            packets: came,
            lost: sent - came,
            owd_rise_us: 0,
            span: Some(100 * MS),
        }
    }

    #[test]
    fn a_line_next_to_a_phone_with_a_cap_is_paced_only_once_it_was_full() {
        let t0 = Instant::now();
        let mut s = timed_home_and_phone(t0);
        // 500 packets are 56 Mbit/s, far over the start rate. Nothing says that the line is full.
        let mut now = t0;
        for i in 0..10 {
            assert_eq!(at_once(&mut s, 500, now), (500, 0), "interval {i}");
            now += 100 * MS;
            // Steady loss of 2 %.
            s.on_report(1, &timed_report(500, 490), now);
        }
        // Now a third is lost: the line is full. It is paced, but what just went out is no debt.
        assert_eq!(at_once(&mut s, 750, now), (750, 0));
        now += 100 * MS;
        assert_eq!(at_once(&mut s, 750, now), (750, 0));
        s.on_report(1, &timed_report(750, 500), now);
        let (home, phone) = at_once(&mut s, 500, now);
        assert!(home < 100 && phone == 0, "not paced, or a burst on the phone: {home}, {phone}");
        let ready = s.next_ready().expect("packets wait");
        assert!(ready <= now + 5 * MS, "waits {:?} for a debt", ready - now);
    }

    #[test]
    fn a_line_that_gets_a_pace_owes_nothing_for_the_time_before() {
        type Change = fn(&mut Scheduler, Instant);
        let changes: [(&str, Change); 3] = [
            ("a line without a cap joins", |s, now| {
                let lines = [(1, false), (2, true), (3, false)];
                s.set_paths(Some(1), &lines.map(|(p, cap)| server_view(p, cap, false)), now);
            }),
            ("the phone loses its cap", |s, now| {
                let lines = [(1, false), (2, false)];
                s.set_paths(Some(1), &lines.map(|(p, cap)| server_view(p, cap, false)), now);
            }),
            ("no delay limit any more", |s, _| s.set_limits(false)),
        ];
        for (name, change) in changes {
            let t0 = Instant::now();
            let mut s = timed_home_and_phone(t0);
            assert_eq!(at_once(&mut s, 750, t0), (750, 0), "{name}");
            change(&mut s, t0);
            // Its start rate of 10 Mbit/s brings a packet in about 1 ms.
            let first = (0..200u32).find(|&ms| {
                let now = t0 + ms * MS;
                assert!(s.enqueue(packet(1368, 0), Flags::BONDED, now));
                drain(&mut s, now).iter().any(|(_, _, send)| *send == Send::One(1))
            });
            assert!(first.is_some_and(|ms| ms <= 5), "{name}: after {first:?} ms");
        }
    }

    #[test]
    fn lines_without_a_cap_share_as_before() {
        // A line on its own has no pace either. When a second line without a cap joins, what the
        // first one sent still counts, as in 0.8. Only a line next to a capped one owes nothing.
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_timed(true);
        s.set_limits(true);
        s.set_paths(Some(1), &[server_view(1, false, false)], t0);
        assert_eq!(at_once(&mut s, 750, t0), (750, 0));
        let lines = [(1, false), (3, false)].map(|(p, cap)| server_view(p, cap, false));
        s.set_paths(Some(1), &lines, t0);
        assert!(s.paths[0].tokens < 0.0, "{}", s.paths[0].tokens);
    }

    #[test]
    fn only_a_line_that_is_alone_next_to_capped_ones_goes_without_a_pace() {
        // Two lines without a cap share by their rates, so both are paced from the start. So is
        // every line without the delay limit, or with the rate of 0.8.
        let t0 = Instant::now();
        let mut s = timed_home_and_phone(t0);
        let lines = [(1, false), (2, false), (3, true)].map(|(p, cap)| server_view(p, cap, false));
        s.set_paths(Some(1), &lines, t0);
        let (a, b) = at_once(&mut s, 500, t0);
        assert!(a + b < 100, "{a} and {b} packets at once");
        for (limits, timed) in [(true, false), (false, true), (false, false)] {
            let mut s = Scheduler::new(true);
            s.set_limits(limits);
            s.set_timed(timed);
            s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, true, false)], t0);
            let (home, phone) = at_once(&mut s, 500, t0);
            assert!(home < 100 && phone == 0, "limits {limits}, timed {timed}: {home}, {phone}");
        }
    }

    /// Which path each packet of a random run takes, and when the next one may go, as one number.
    /// Lines come and go, lose packets and get full.
    fn trace(seed: u64, timed: bool, limits: bool, capped: [bool; 3]) -> u64 {
        let mut state = seed;
        // SplitMix64: always the same numbers for a seed.
        let mut below = |n: u64| {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % n
        };
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        let mut add = |n: u64| hash = (hash ^ n).wrapping_mul(0x0100_0000_01b3);
        let t0 = Instant::now();
        let mut s = Scheduler::new(limits);
        s.set_limits(limits);
        s.set_timed(timed);
        let lines = [100u64, 20, 40].map(|mbit| mbit * MBIT);
        // Per path since its last report: packets and bytes.
        let mut sent = [(0u32, 0u64); 3];
        for ms in 0..8_000u32 {
            let now = t0 + ms * MS;
            if ms % 1_000 == 0 {
                let alive = [0, 1, 2].map(|path| ms == 0 || path == 0 || below(4) != 0);
                let view = |i: usize| PathView { alive: alive[i], ..server_view(i as u8 + 1, capped[i], false) };
                s.set_paths(Some(1), &[view(0), view(1), view(2)], now);
            }
            // 0 to 160 Mbit/s, another load every 500 ms.
            let load = if ms % 500 == 0 { below(15) } else { u64::from(ms / 500 * 7 % 15) };
            for _ in 0..below(load + 1) + load / 2 {
                let flags = if below(20) == 0 { Flags::NONE } else { Flags::BONDED };
                let len = if below(10) == 0 { 100 } else { 1368 };
                add(u64::from(s.enqueue(packet(len, 0), flags, now)));
            }
            for (p, _, send) in drain(&mut s, now) {
                let Send::One(path) = send else { panic!("not twice") };
                add(u64::from(path));
                let sent = &mut sent[usize::from(path) - 1];
                *sent = (sent.0 + 1, sent.1 + (p.len() + OVERHEAD) as u64);
            }
            add(s.next_ready().map_or(0, |t| t.saturating_duration_since(now).as_nanos() as u64));
            if ms % 100 == 99 {
                for (i, sent) in sent.iter_mut().enumerate() {
                    let (packets, bytes) = std::mem::take(sent);
                    if packets == 0 {
                        continue;
                    }
                    let most = lines[i] / 80;
                    let over = bytes.saturating_sub(most) * u64::from(packets) / bytes;
                    let lost = (over as u32 + (packets / 200) * below(2) as u32).min(packets);
                    let report = ReportInterval {
                        bytes: bytes * u64::from(packets - lost) / u64::from(packets),
                        packets: packets - lost,
                        lost,
                        owd_rise_us: if over > 0 { 10_000 } else { below(2_000) as u32 },
                        span: timed.then_some(100 * MS),
                    };
                    s.on_report(i as u8 + 1, &report, now);
                }
            }
        }
        hash
    }

    /// The same numbers as in 0.9.1: a fast line goes alone only with timed reports and the delay
    /// limit, next to other lines without a cap.
    #[test]
    fn without_timed_reports_nothing_changes() {
        let none = [false; 3];
        let runs = [
            (false, false, none),
            (false, true, none),
            (true, false, none),
            (false, true, [false, false, true]),
            (true, true, [false, true, true]),
        ];
        let got = runs.map(|(timed, limits, capped)| [1, 2, 3].map(|seed| trace(seed, timed, limits, capped)));
        assert_eq!(got, TRACES);
    }

    const TRACES: [[u64; 3]; 5] = [
        [16_151_225_680_210_866_816, 7_747_765_799_178_468_978, 12_650_926_770_728_775_025],
        [8_963_754_327_329_436_409, 13_768_374_346_246_427_938, 17_333_142_706_373_248_976],
        [2_726_916_097_959_137_652, 17_582_881_809_187_653_554, 2_172_198_674_639_789_667],
        [12_819_317_993_921_320_982, 16_457_290_086_249_705_994, 14_042_377_463_255_984_371],
        [4_519_441_807_526_667_579, 7_245_536_546_400_389_731, 2_791_222_313_266_809_617],
    ];

    /// Two lines without a cap. Path 1 carries 56 Mbit/s, always loses 2 % and was never seen full.
    /// Path 2 was full at `slow` packets of 1,400 bytes in 100 ms, if that is not 0.
    fn fast_and_slow(slow: u32) -> (Scheduler, Instant) {
        let mut now = Instant::now();
        let mut s = timed_home_and_phone(now);
        for i in 0..10 {
            assert_eq!(at_once(&mut s, 500, now), (500, 0), "interval {i}");
            if slow > 0 {
                s.charge(2, 500 * 1400, now);
            }
            now += 100 * MS;
            s.on_report(1, &timed_report(500, 490), now);
            if slow > 0 {
                s.on_report(2, &timed_report(500, slow), now);
            }
        }
        s.set_paths(Some(1), &[server_view(1, false, false), server_view(2, false, false)], now);
        assert_eq!(s.paths[1].rate.is_found(), slow > 0);
        now += 10 * MS;
        s.tick(now);
        (s, now)
    }

    /// When the fast line dies while it goes alone, the next packet takes path 2.
    #[test]
    fn the_second_line_takes_over_when_the_fast_one_dies() {
        let (mut s, mut now) = fast_and_slow(100);
        assert_eq!(at_once(&mut s, 500, now), (500, 0), "the fast line alone");
        now += MS;
        let dead = PathView { alive: false, ..server_view(1, false, false) };
        s.set_paths(Some(2), &[dead, server_view(2, false, false)], now);
        assert_eq!(at_once(&mut s, 1, now), (0, 1));
    }

    #[test]
    fn a_line_goes_alone_only_when_it_is_much_faster() {
        // 11 Mbit/s, and 45: more than half of what the fast line brings.
        for (slow, alone) in [(100, true), (400, false)] {
            let (mut s, now) = fast_and_slow(slow);
            let rates = [1, 2].map(|path| s.rate_bps(path).expect("a path") / MBIT);
            let went = at_once(&mut s, 500, now);
            assert_eq!(went == (500, 0), alone, "{rates:?} Mbit/s: {went:?}");
            assert_eq!(went.1 > 0, !alone, "{rates:?} Mbit/s: {went:?}");
        }
    }

    /// A line that goes alone does so until it is less than 1.5 times as fast.
    #[test]
    fn a_line_that_goes_alone_does_not_come_and_go() {
        for (times, alone) in [(1.7, true), (1.3, false)] {
            let (mut s, mut now) = fast_and_slow(100);
            let mbit = |s: &Scheduler, path| s.rate_bps(path).expect("a path") as f64 / MBIT as f64;
            assert_eq!(s.ahead, Some(1));
            // Path 2 gets faster. A packet each 100 ms is 0.112 Mbit/s.
            let slow = (mbit(&s, 1) / times / 0.112) as u32;
            for _ in 0..20 {
                s.charge(1, 500 * 1400, now);
                s.charge(2, 2 * slow as usize * 1400, now);
                now += 100 * MS;
                s.on_report(1, &timed_report(500, 490), now);
                s.on_report(2, &timed_report(2 * slow, slow), now);
            }
            let ratio = mbit(&s, 1) / mbit(&s, 2);
            assert!((times - 0.15..times + 0.15).contains(&ratio), "{ratio}");
            assert_eq!(s.ahead == Some(1), alone, "{ratio}");
        }
    }

    /// Without the delay limit nothing would hold a line that has no pace.
    #[test]
    fn no_line_goes_alone_without_the_delay_limit() {
        let (mut s, mut now) = fast_and_slow(100);
        assert_eq!(s.ahead, Some(1));
        s.set_limits(false);
        assert_eq!(s.ahead, None);
        now += 10 * MS;
        let (fast, slow) = at_once(&mut s, 500, now);
        assert!(slow > 0 && fast + slow < 100, "{fast} and {slow}");
    }

    /// Nobody knows yet how fast path 2 is: it must get packets, or nobody ever will.
    #[test]
    fn a_line_whose_speed_is_not_known_is_not_a_slow_one() {
        let (mut s, now) = fast_and_slow(0);
        let (fast, slow) = at_once(&mut s, 500, now);
        assert!(slow > 0, "{fast} and {slow}");
    }

    /// A line with a queue drops nothing when it is full: its delay rises, and the limit holds it.
    #[test]
    fn a_line_that_its_delay_limit_holds_does_not_go_alone() {
        let (mut s, mut now) = fast_and_slow(100);
        for _ in 0..3 {
            at_once(&mut s, 500, now);
            now += 100 * MS;
            s.on_report(1, &ReportInterval { owd_rise_us: 30_000, ..timed_report(500, 490) }, now);
        }
        assert!(s.limit_bps(1).is_some());
        drop(s.take_waiting());
        now += 10 * MS;
        let (fast, slow) = at_once(&mut s, 500, now);
        assert!(slow > 0, "{fast} and {slow}");
    }

    proptest::proptest! {
        /// Paths 2 and 3 may or may not carry extra traffic; path 1 is active and always may.
        /// Waiting until `next_ready` again and again lets every packet out, once, each queue
        /// in order, and a bonded or copied packet never on a path that may not carry it (nor a
        /// bonded packet on a copies-only path).
        #[test]
        fn every_packet_goes_out_once_and_only_where_allowed(
            packets in proptest::collection::vec((40usize..1500, 0u8..16), 1..300),
            rates in proptest::collection::vec(1u64..50, 3),
            srtts in proptest::collection::vec(1u64..80, 3),
            extra_ok in proptest::collection::vec(proptest::prelude::any::<bool>(), 2),
            capped in proptest::collection::vec(proptest::prelude::any::<bool>(), 3),
            copies in proptest::collection::vec(proptest::prelude::any::<bool>(), 3),
            copies_only in proptest::collection::vec(proptest::prelude::any::<bool>(), 2),
            // As on the server: no path has a round-trip time.
            no_rtts in proptest::prelude::any::<bool>(),
            priority in proptest::prelude::any::<bool>(),
            // The packets come in two waves, this far apart (so overflow can end in between).
            split in 0usize..300,
            pause_ms in 0u64..2500,
        ) {
            let t0 = Instant::now();
            let views: Vec<PathView> = (0..3)
                .map(|i| PathView {
                    capped: capped[i],
                    extra_ok: i == 0 || extra_ok[i - 1],
                    copies: copies[i],
                    // Path 1 is the active path: never copies-only.
                    copies_only: i > 0 && copies_only[i - 1],
                    srtt: if no_rtts { None } else { Some(Duration::from_millis(srtts[i])) },
                    ..view(i as u8 + 1, 0)
                })
                .collect();
            let mut s = Scheduler::new(priority);
            s.set_paths(Some(1), &views, t0);
            for (i, &r) in rates.iter().enumerate() {
                set_rate(&mut s, i as u8 + 1, r * MBIT, t0);
            }
            let mut now = t0 + 100 * MS;
            // Each accepted packet's queue: 0 interactive, 1 bulk.
            let mut queue_of = Vec::new();
            let mut seen = vec![false; packets.len()];
            let mut last = [None::<usize>; 2];
            let split = split.min(packets.len());
            for (wave, ids) in [0..split, split..packets.len()].into_iter().enumerate() {
                if wave == 1 {
                    now += Duration::from_millis(pause_ms);
                }
                for id in ids {
                    let (len, bits) = packets[id];
                    let mut p = packet(len, 0);
                    p[1..3].copy_from_slice(&(id as u16).to_be_bytes());
                    let flags = Flags(bits);
                    let queue = usize::from(!(priority && classify(&p, flags) == Class::Interactive));
                    if s.enqueue(p, flags, now) {
                        queue_of.push(Some(queue));
                    } else {
                        queue_of.push(None);
                    }
                }
                for _ in 0..100_000 {
                    for (p, flags, send) in drain(&mut s, now) {
                        let id = usize::from(u16::from_be_bytes([p[1], p[2]]));
                        proptest::prop_assert!(!seen[id], "packet {} twice", id);
                        seen[id] = true;
                        let queue = queue_of[id].expect("only accepted packets come out");
                        proptest::prop_assert!(last[queue].is_none_or(|l| l < id), "out of order");
                        last[queue] = Some(id);
                        let extra = flags.contains(Flags::BONDED) || flags.contains(Flags::TWICE);
                        let used = match send {
                            Send::One(a) => vec![a],
                            Send::Twice(a, b) => vec![a, b],
                        };
                        for path in used {
                            let v = views[usize::from(path) - 1];
                            proptest::prop_assert!(!extra || v.extra_ok, "{:?} on {}", flags, path);
                            // A copies-only path takes copies, never a bonded packet alone.
                            let bonded_alone = flags.contains(Flags::BONDED) && !flags.contains(Flags::TWICE);
                            proptest::prop_assert!(!bonded_alone || !v.copies_only, "bonded on {}", path);
                            if !extra {
                                proptest::prop_assert_eq!(path, 1);
                            }
                        }
                    }
                    match s.next_ready() {
                        None => break,
                        Some(ready) => {
                            proptest::prop_assert!(ready > now, "ready at once but nothing went");
                            now = ready;
                        }
                    }
                }
            }
            let accepted = queue_of.iter().filter(|q| q.is_some()).count();
            proptest::prop_assert_eq!(seen.iter().filter(|&&s| s).count(), accepted);
        }
    }
}
