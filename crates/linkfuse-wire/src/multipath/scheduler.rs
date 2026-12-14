//! The path scheduler: which path each packet goes out on, and when.
//!
//! Both ends use it: the PC for uploads, the server for downloads. Packets wait in two bounded
//! queues, one per class. With priority on, interactive packets go first; with it off, there
//! is one queue in arrival order. Each packet then takes a path by its flags:
//!
//! - No `BONDED` or `TWICE`: the active path, at once, as in 0.7.
//! - `TWICE` (also with `BONDED`): the two paths with the lowest round-trip time that may carry
//!   copies, at once. With fewer than two such paths, the active path.
//! - `BONDED`: spread over the bondable paths in proportion to their rates. Each path is paced
//!   by a token bucket at its rate. A capped path takes only what the uncapped paths cannot
//!   (overflow). With fewer than two bondable paths there is no bonding and no pacing: the one
//!   bondable path, or with none, the active path.
//!
//! The flags come out as they went in: they tell the other end how to treat the flow.
//!
//! A path is bondable while it is alive, may carry extra traffic (`extra_ok`), and its
//! round-trip time is at most twice the best one plus 20 ms. A path far slower to answer than
//! the best one would make the bonded packets wait for it at the receiver.
//!
//! Every packet sent counts against its path's bucket, paced or not, so the bonded packets on
//! the active path leave room for the plain ones.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::rate::PathRate;
use crate::MAX_PATHS;
use crate::frame::{Flags, MAX_DATAGRAM};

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

/// The leave-out rule's margin: a path is bondable up to twice the best srtt plus this.
const LEAVE_OUT_MARGIN: Duration = Duration::from_millis(20);

/// A packet's priority class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Interactive,
    Bulk,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathView {
    pub path: u8,
    pub alive: bool,
    /// The smoothed round-trip time. `None` before the first measurement: such a path is not
    /// used for bonding or copies.
    pub srtt: Option<Duration>,
    /// The link has a data cap: it takes bonded packets only as overflow.
    pub capped: bool,
    /// The path may carry bonded or copied packets: healthy, not degraded, and if capped then
    /// listed and under its cap.
    pub extra_ok: bool,
}

/// Where one packet goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Send {
    /// On this path.
    One(u8),
    /// The same datagram on both paths.
    Twice(u8, u8),
}

/// One path's state.
struct PathState {
    view: PathView,
    rate: PathRate,
    /// The token bucket, in bytes. Below zero after plain packets or copies (debt).
    tokens: f64,
    /// When `tokens` was last filled up.
    filled: Instant,
    /// The smooth weighted round robin's current weight.
    current: i128,
}

impl PathState {
    fn new(view: PathView, now: Instant) -> PathState {
        let mut state = PathState {
            view,
            rate: PathRate::new(),
            tokens: 0.0,
            filled: now,
            current: 0,
        };
        state.tokens = state.burst();
        state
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

/// Chooses the path for each packet and paces bonded packets. Keep one per sender.
pub struct Scheduler {
    priority: bool,
    active: Option<u8>,
    paths: Vec<PathState>,
    /// Indexes into `paths` of the bondable paths.
    bondable: Vec<usize>,
    /// The two paths for copies, if there are two.
    twice: Option<(u8, u8)>,
    interactive: VecDeque<(Vec<u8>, Flags)>,
    bulk: VecDeque<(Vec<u8>, Flags)>,
    /// The latest time any call passed in.
    now: Option<Instant>,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the packets: they are the user's traffic.
        f.debug_struct("Scheduler")
            .field("priority", &self.priority)
            .field("active", &self.active)
            .field("bonding_set", &self.bonding_set())
            .field("interactive", &self.interactive.len())
            .field("bulk", &self.bulk.len())
            .finish_non_exhaustive()
    }
}

impl Scheduler {
    /// A scheduler with no paths yet. `priority`: interactive packets go first.
    pub fn new(priority: bool) -> Scheduler {
        Scheduler {
            priority,
            active: None,
            paths: Vec::new(),
            bondable: Vec::new(),
            twice: None,
            interactive: VecDeque::new(),
            bulk: VecDeque::new(),
            now: None,
        }
    }

    /// Sets the active path and what is known about each path. A path keeps its rate and its
    /// bucket while it stays in `paths`. At most `MAX_PATHS` paths are used.
    pub fn set_paths(&mut self, active: Option<u8>, paths: &[PathView], now: Instant) {
        debug_assert!(paths.len() <= MAX_PATHS, "more than MAX_PATHS paths");
        self.tick(now);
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
                None => PathState::new(*view, now),
            };
            self.paths.push(state);
        }
        self.active = active;

        let usable = |s: &PathState| s.view.alive && s.view.extra_ok && s.view.srtt.is_some();
        let best = self
            .paths
            .iter()
            .filter(|s| usable(s))
            .filter_map(|s| s.view.srtt)
            .min();
        self.bondable.clear();
        if let Some(best) = best {
            let limit = best.saturating_mul(2).saturating_add(LEAVE_OUT_MARGIN);
            let bondable = self
                .paths
                .iter()
                .enumerate()
                .filter(|(_, s)| usable(s) && s.view.srtt.is_some_and(|srtt| srtt <= limit));
            self.bondable.extend(bondable.map(|(i, _)| i));
        }
        let mut by_srtt: Vec<(Duration, u8)> = self
            .paths
            .iter()
            .filter(|s| usable(s))
            .filter_map(|s| s.view.srtt.map(|srtt| (srtt, s.view.path)))
            .collect();
        by_srtt.sort_unstable();
        self.twice = match by_srtt[..] {
            [(_, a), (_, b), ..] => Some((a, b)),
            _ => None,
        };
    }

    /// The rate of `path`, to feed its reports. `None` if the path is not in the last
    /// `set_paths`. The scheduler counts the sends itself.
    pub fn rate_mut(&mut self, path: u8) -> Option<&mut PathRate> {
        self.paths
            .iter_mut()
            .find(|s| s.view.path == path)
            .map(|s| &mut s.rate)
    }

    /// Queues `packet`. Returns false when its queue is full: the packet is dropped.
    pub fn enqueue(&mut self, packet: Vec<u8>, flags: Flags, now: Instant) -> bool {
        self.advance(now);
        let interactive = self.priority && classify(&packet, flags) == Class::Interactive;
        let (queue, bound) = if interactive {
            (&mut self.interactive, INTERACTIVE_QUEUE)
        } else {
            (&mut self.bulk, BULK_QUEUE)
        };
        if queue.len() >= bound {
            return false;
        }
        queue.push_back((packet, flags));
        true
    }

    /// The next packet that may go now, with its flags (as queued) and its path or paths. The
    /// packet counts as sent on them. `None` when nothing may go: see `next_ready`.
    ///
    /// Each queue goes in order. With priority on, the interactive queue goes first; when its
    /// first packet must wait for pacing, the first bulk packet may go before it.
    pub fn dequeue(&mut self, now: Instant) -> Option<(Vec<u8>, Flags, Send)> {
        self.tick(now);
        for interactive in [true, false] {
            let queue = if interactive {
                &self.interactive
            } else {
                &self.bulk
            };
            let Some((packet, flags)) = queue.front() else {
                continue;
            };
            let (len, flags) = (packet.len(), *flags);
            let Some(send) = self.choose(len, flags) else {
                continue;
            };
            let queue = if interactive {
                &mut self.interactive
            } else {
                &mut self.bulk
            };
            let (packet, flags) = queue.pop_front()?;
            match send {
                Send::One(a) => self.charge(a, len, now),
                Send::Twice(a, b) => {
                    self.charge(a, len, now);
                    self.charge(b, len, now);
                }
            }
            return Some((packet, flags, send));
        }
        None
    }

    /// When the next waiting packet may go (at or before the last time passed in: at once).
    /// `None` when nothing waits, or when what waits needs a path there is none of.
    pub fn next_ready(&self) -> Option<Instant> {
        let now = self.now?;
        [&self.interactive, &self.bulk]
            .into_iter()
            .filter_map(|queue| queue.front())
            .filter_map(|(packet, flags)| self.ready_at(packet.len(), *flags, now))
            .min()
    }

    /// The paths that carry bonded packets, with their share in per mille, in `set_paths`
    /// order. The uncapped paths share 1000 by their rates; a capped one has 0 (it takes only
    /// overflow), unless all are capped. One path: no bonding, it has 1000.
    pub fn bonding_set(&self) -> Vec<(u8, u16)> {
        let one = |i: usize| self.paths[i].view.path;
        match self.bondable[..] {
            [] => Vec::new(),
            [i] => vec![(one(i), 1000)],
            _ => {
                let all_capped = self.bondable.iter().all(|&i| self.paths[i].view.capped);
                let counts = |s: &PathState| all_capped || !s.view.capped;
                let rate = |s: &PathState| u128::from(s.rate.rate_bps());
                let total: u128 = self
                    .bondable
                    .iter()
                    .map(|&i| &self.paths[i])
                    .filter(|s| counts(s))
                    .map(rate)
                    .sum();
                let mut set: Vec<(u8, u16)> = self
                    .bondable
                    .iter()
                    .map(|&i| {
                        let s = &self.paths[i];
                        let share = if counts(s) && total > 0 {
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
    }

    /// Notes the time and fills every bucket.
    fn tick(&mut self, now: Instant) {
        self.advance(now);
        for s in &mut self.paths {
            s.fill(now);
        }
    }

    /// Where a packet of `len` bytes with `flags` goes now. `None`: it must wait.
    fn choose(&mut self, len: usize, flags: Flags) -> Option<Send> {
        if flags.contains(Flags::TWICE) {
            return match self.twice {
                Some((a, b)) => Some(Send::Twice(a, b)),
                None => self.active.map(Send::One),
            };
        }
        if !flags.contains(Flags::BONDED) {
            return self.active.map(Send::One);
        }
        match self.bondable[..] {
            [] => self.active.map(Send::One),
            // No bonding: no pacing.
            [only] => Some(Send::One(self.paths[only].view.path)),
            _ => self.pick_bonded(len).map(Send::One),
        }
    }

    /// When a packet of `len` bytes with `flags` may go: what `choose` would wait for.
    fn ready_at(&self, len: usize, flags: Flags, now: Instant) -> Option<Instant> {
        let unpaced = if flags.contains(Flags::TWICE) {
            self.twice.is_some() || self.active.is_some()
        } else if !flags.contains(Flags::BONDED) || self.bondable.is_empty() {
            self.active.is_some()
        } else if self.bondable.len() == 1 {
            true
        } else {
            let paths = self.bondable.iter().map(|&i| &self.paths[i]);
            return paths.filter_map(|s| s.ready_at(len)).min();
        };
        unpaced.then_some(now)
    }

    /// A bondable path for a bonded packet of `len` bytes, by smooth weighted round robin on
    /// the rates among the uncapped paths whose bucket allows it; if there are none, among the
    /// capped ones. `None`: no bucket allows it yet.
    fn pick_bonded(&mut self, len: usize) -> Option<u8> {
        for capped in [false, true] {
            let mut total = 0i128;
            let mut best: Option<(usize, i128)> = None;
            for &i in &self.bondable {
                let s = &mut self.paths[i];
                if s.view.capped != capped || s.tokens < s.need(len) {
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

    /// Counts a packet of `len` bytes sent on `path`.
    fn charge(&mut self, path: u8, len: usize, now: Instant) {
        if let Some(s) = self.paths.iter_mut().find(|s| s.view.path == path) {
            s.charge(len, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::ReportEntry;

    const MS: Duration = Duration::from_millis(1);
    const MBIT: u64 = 1_000_000;

    fn view(path: u8, srtt_ms: u64) -> PathView {
        PathView {
            path,
            alive: true,
            srtt: Some(Duration::from_millis(srtt_ms)),
            capped: false,
            extra_ok: true,
        }
    }

    /// An IPv4 packet of `len` bytes whose bytes after the first count up from `tag`.
    fn packet(len: usize, tag: u8) -> Vec<u8> {
        let mut p: Vec<u8> = (0..len).map(|i| tag.wrapping_add(i as u8)).collect();
        p[0] = 0x45;
        p
    }

    /// Sets `path`'s rate to about `bps` with two reports: one that starts the measurement and
    /// one of a full 100 ms interval.
    fn set_rate(s: &mut Scheduler, path: u8, bps: u64, t: Instant) {
        let rate = s.rate_mut(path).expect("path is set");
        let report = |bytes| ReportEntry {
            path,
            bytes,
            packets: 100,
            lost: 0,
            owd_rise_us: 6_000,
        };
        rate.on_report(&report(0), t);
        // 0.9 times the delivered rate is `bps`.
        let bytes = (bps as f64 / 8.0 * 0.1 / 0.9).round() as u64;
        rate.on_report(&report(bytes), t + 100 * MS);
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
        let mut sent = [0u64; 256];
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
        s.set_paths(Some(1), &[view(1, 10), view(2, 41)], start);
        assert_eq!(s.bonding_set(), vec![(1, 1000)]);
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
        // All capped: they share by their rates.
        let capped = |p| PathView {
            capped: true,
            ..view(p, 10)
        };
        s.set_paths(Some(1), &[capped(1), capped(2)], t0);
        let set = s.bonding_set();
        assert_eq!(set.iter().map(|&(_, sh)| u32::from(sh)).sum::<u32>(), 1000);
        assert!(set[0].1.abs_diff(333) <= 1, "{set:?}");
        // No usable path: empty.
        let dead = PathView {
            alive: false,
            ..view(1, 10)
        };
        s.set_paths(Some(1), &[dead], t0);
        assert_eq!(s.bonding_set(), vec![]);
    }

    #[test]
    fn paths_keep_their_rate_across_set_paths() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(true);
        s.set_paths(Some(1), &[view(1, 10), view(2, 10)], t0);
        set_rate(&mut s, 2, 3 * MBIT, t0);
        s.set_paths(Some(2), &[view(2, 15), view(3, 10)], t0);
        let rate = |s: &mut Scheduler, p| s.rate_mut(p).map(|r| r.rate_bps());
        assert!(rate(&mut s, 2).is_some_and(|r| r.abs_diff(3 * MBIT) < 1_000));
        assert_eq!(rate(&mut s, 1), None);
        assert_eq!(
            rate(&mut s, 3),
            Some(crate::multipath::rate::START_RATE_BPS)
        );
    }

    proptest::proptest! {
        /// Paths 2 and 3 may or may not carry extra traffic; path 1 is active and always may.
        /// Waiting until `next_ready` again and again lets every packet out, once, each queue
        /// in order, and a bonded or copied packet never on a path that may not carry it.
        #[test]
        fn every_packet_goes_out_once_and_only_where_allowed(
            packets in proptest::collection::vec((40usize..1500, 0u8..16), 1..300),
            rates in proptest::collection::vec(1u64..50, 3),
            srtts in proptest::collection::vec(1u64..80, 3),
            extra_ok in proptest::collection::vec(proptest::prelude::any::<bool>(), 2),
            capped in proptest::collection::vec(proptest::prelude::any::<bool>(), 3),
            priority in proptest::prelude::any::<bool>(),
        ) {
            let t0 = Instant::now();
            let views: Vec<PathView> = (0..3)
                .map(|i| PathView {
                    capped: capped[i],
                    extra_ok: i == 0 || extra_ok[i - 1],
                    ..view(i as u8 + 1, srtts[i])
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
            for (id, &(len, bits)) in packets.iter().enumerate() {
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
            let mut seen = vec![false; packets.len()];
            let mut last = [None::<usize>; 2];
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
            let accepted = queue_of.iter().filter(|q| q.is_some()).count();
            proptest::prop_assert_eq!(seen.iter().filter(|&&s| s).count(), accepted);
        }
    }
}
