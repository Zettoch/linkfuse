//! The PC's side of multipath (0.8), without I/O: what the client task keeps to put bonded
//! downloads back in order, to report what each path received, to time each path's queue and
//! to show how much each link carries. The client task (`client.rs`) does the sending.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use linkfuse_wire::MAX_PATHS;
use linkfuse_wire::control::{PlanEntry, ReportEntry, TimedEntry};
use linkfuse_wire::frame::HEADER_LEN;
use linkfuse_wire::multipath::{MAX_HELD, MAX_HOLD, ReorderBuffer};
use linkfuse_wire::session::{Opened, TAG_LEN};

/// The base of a path's queue time: its lowest round-trip time over this long.
pub(crate) const RTT_BASE: Duration = Duration::from_secs(10);

/// The most round-trip samples kept per path. At one per 100 ms, 10 s is 100.
const MAX_SAMPLES: usize = 256;

/// The most copies remembered, to count their second copies.
const SEEN_COPIES: usize = 64;

/// A plan whose shares moved less than this (per mille) is the same plan: it is not sent again
/// before its 5 s repeat. The server paces by its own rates; the shares are for information.
const SHARE_STEP: u16 = 20;

/// The window over which the links' shares are measured.
const SHARE_WINDOW: Duration = Duration::from_secs(1);

/// A path's delay samples, to tell how much its queue grew: the lowest sample of an interval
/// minus the lowest of the last 10 s (the one-way delay rise of path reports). Two kinds:
/// keep-alive round-trip times (both ways), and with `PRIORITY` the one-way delay of the
/// download direction plus the clocks' offset (`linkfuse_wire::keepalive`), which may be
/// below zero; the offset cancels in the rise.
#[derive(Debug, Default)]
pub(crate) struct RttSamples {
    /// (when it came, microseconds).
    samples: VecDeque<(Instant, i64)>,
}

impl RttSamples {
    pub(crate) fn add(&mut self, rtt: Duration, now: Instant) {
        self.add_us(i64::try_from(rtt.as_micros()).unwrap_or(i64::MAX), now);
    }

    /// Adds a sample of `us` microseconds that came at `now`.
    pub(crate) fn add_us(&mut self, us: i64, now: Instant) {
        while self
            .samples
            .front()
            .is_some_and(|&(at, _)| now.saturating_duration_since(at) > RTT_BASE)
        {
            self.samples.pop_front();
        }
        if self.samples.len() >= MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back((now, us));
    }

    /// The rise in microseconds: the lowest sample that came after `since`, minus the lowest
    /// sample of the last 10 s. 0 without a sample since then. A sample that came at `since`
    /// belongs to the interval before: each one counts in one interval only.
    pub(crate) fn rise_us(&self, since: Instant, now: Instant) -> u32 {
        let recent = self.samples.iter().filter(|&&(at, _)| at > since).map(|&(_, us)| us).min();
        match (recent, self.lowest_us(now)) {
            // The base is the lowest of all, so the difference is never below zero.
            (Some(recent), Some(base)) => u32::try_from(recent.saturating_sub(base).max(0)).unwrap_or(u32::MAX),
            _ => 0,
        }
    }

    /// The lowest sample of the last 10 s.
    fn lowest_us(&self, now: Instant) -> Option<i64> {
        let recent = self.samples.iter().filter(|&&(at, _)| now.saturating_duration_since(at) <= RTT_BASE);
        recent.map(|&(_, us)| us).min()
    }

    /// The lowest round-trip time of the last 10 s: the line without our own queue on it.
    pub(crate) fn lowest(&self, now: Instant) -> Option<Duration> {
        self.lowest_us(now).map(|us| Duration::from_micros(u64::try_from(us).unwrap_or(0)))
    }
}

/// A server stamp this much (1 s) below the last one on a path means the server restarted:
/// the path's one-way samples start again. Less is an answer that came out of order.
const STAMP_BACK_US: u64 = 1_000_000;

/// A path's one-way samples of the download direction (with `PRIORITY`), from the server's
/// stamps on keep-alive answers (`linkfuse_wire::keepalive`).
#[derive(Debug, Default)]
pub(crate) struct OneWaySamples {
    samples: RttSamples,
    /// The highest server stamp in `samples`.
    last_stamp: Option<u64>,
}

impl OneWaySamples {
    /// Adds the answer that the server stamped `server_us` and that came at `ours` µs on the
    /// PC's clock, at `now`. Each clock counts from its own start; the offset cancels in the
    /// rise. A stamp far below the last one means the server restarted and counts from a new
    /// start: the old samples would make a huge false rise, so they go.
    pub(crate) fn add(&mut self, server_us: u64, ours: u64, now: Instant) {
        match self.last_stamp {
            Some(last) if server_us.saturating_add(STAMP_BACK_US) < last => {
                *self = OneWaySamples::default();
                self.last_stamp = Some(server_us);
            }
            Some(last) => self.last_stamp = Some(last.max(server_us)),
            None => self.last_stamp = Some(server_us),
        }
        let ours = i64::try_from(ours).unwrap_or(i64::MAX);
        let theirs = i64::try_from(server_us).unwrap_or(i64::MAX);
        self.samples.add_us(ours.saturating_sub(theirs), now);
    }

    /// As `RttSamples::rise_us`.
    pub(crate) fn rise_us(&self, since: Instant, now: Instant) -> u32 {
        self.samples.rise_us(since, now)
    }
}

/// What one path received in this session.
#[derive(Debug)]
struct PathCount {
    path: u8,
    /// Bytes since the last report.
    bytes: u64,
    /// Datagrams so far; wraps.
    packets: u32,
    /// The highest counter so far.
    highest: u64,
    /// When the last one came.
    last: Instant,
    /// `last` at the last report that had bytes. `None` before the first of a flow.
    reported: Option<Instant>,
}

/// A delivered copy: its counter, what identifies its bytes, and the paths it was counted on.
#[derive(Debug)]
struct SeenCopy {
    counter: u64,
    /// The header and the tag. A datagram with these and the same length is the same copy for
    /// counting: anyone who could make one could also just send the copy again.
    id: [u8; HEADER_LEN + TAG_LEN],
    len: usize,
    counted: [Option<u8>; 2],
}

impl SeenCopy {
    fn id_of(datagram: &[u8]) -> Option<[u8; HEADER_LEN + TAG_LEN]> {
        let head = datagram.get(..HEADER_LEN)?;
        let tag = datagram.get(datagram.len().checked_sub(TAG_LEN)?..)?;
        let mut id = [0u8; HEADER_LEN + TAG_LEN];
        id[..HEADER_LEN].copy_from_slice(head);
        id[HEADER_LEN..].copy_from_slice(tag);
        Some(id)
    }
}

/// What each path received from the server in the current session, for the download reports
/// (`TimedEntry`). Every authenticated datagram counts, of any kind; a copy counts on the
/// path it arrived on, the second one too.
#[derive(Debug, Default)]
pub(crate) struct DownCounts {
    session: Option<u32>,
    /// At most `MAX_PATHS`, in the order first seen.
    counts: Vec<PathCount>,
    /// At most `SEEN_COPIES`, oldest first.
    copies: VecDeque<SeenCopy>,
}

impl DownCounts {
    /// The session counted now.
    pub(crate) fn session(&self) -> Option<u32> {
        self.session
    }

    fn enter(&mut self, session: u32) {
        if self.session != Some(session) {
            self.session = Some(session);
            self.counts.clear();
            self.copies.clear();
        }
    }

    /// Counts a datagram of `len` bytes with `counter`, of `session`, received on `path` at `now`.
    pub(crate) fn count(&mut self, session: u32, path: u8, len: usize, counter: u64, now: Instant) {
        self.enter(session);
        let i = match self.counts.iter().position(|c| c.path == path) {
            Some(i) => i,
            None => {
                if self.counts.len() >= MAX_PATHS {
                    // A report holds at most MAX_PATHS: forget the path used least recently.
                    let oldest = self.counts.iter().enumerate().min_by_key(|(_, c)| c.highest).map(|(i, _)| i);
                    if let Some(oldest) = oldest {
                        self.counts.remove(oldest);
                    }
                }
                self.counts.push(PathCount {
                    path,
                    bytes: 0,
                    packets: 0,
                    highest: 0,
                    last: now,
                    reported: None,
                });
                self.counts.len() - 1
            }
        };
        let c = &mut self.counts[i];
        c.bytes = c.bytes.saturating_add(len as u64);
        c.packets = c.packets.wrapping_add(1);
        c.highest = c.highest.max(counter);
        c.last = now;
    }

    /// Remembers a delivered copy (already counted on `path`), so its second copy is counted.
    pub(crate) fn remember_copy(&mut self, counter: u64, datagram: &[u8], path: u8) {
        let Some(id) = SeenCopy::id_of(datagram) else {
            return;
        };
        if self.copies.len() >= SEEN_COPIES {
            self.copies.pop_front();
        }
        self.copies.push_back(SeenCopy { counter, id, len: datagram.len(), counted: [Some(path), None] });
    }

    /// A datagram the replay window refused: when it is the second copy of a delivered copy of
    /// `session`, it counts on `path`, the path it came on. Once per path. Returns whether it did:
    /// only then it is known to come from the server.
    pub(crate) fn count_second_copy(
        &mut self,
        session: u32,
        counter: u64,
        datagram: &[u8],
        path: u8,
        now: Instant,
    ) -> bool {
        if self.session != Some(session) {
            return false;
        }
        let Some(id) = SeenCopy::id_of(datagram) else {
            return false;
        };
        let Some(seen) = self.copies.iter_mut().find(|c| c.counter == counter) else {
            return false;
        };
        if seen.id != id || seen.len != datagram.len() || seen.counted.contains(&Some(path)) {
            return false;
        }
        let Some(free) = seen.counted.iter_mut().find(|p| p.is_none()) else {
            return false;
        };
        *free = Some(path);
        self.count(session, path, datagram.len(), counter, now);
        true
    }

    /// Leaves the bytes since the last report out of the next one.
    pub(crate) fn forget_bytes(&mut self) {
        for c in &mut self.counts {
            c.bytes = 0;
        }
    }

    /// A flow starts: the first report of each path that brings bytes has no time, so none goes
    /// back to before the flow.
    pub(crate) fn forget_times(&mut self) {
        for c in &mut self.counts {
            c.reported = None;
        }
    }

    /// The report about every counted path, with `rise(path)` as its delay rise. The byte
    /// counts and the times start again at 0.
    pub(crate) fn take_report(&mut self, rise: impl Fn(u8) -> u32) -> Vec<TimedEntry> {
        self.counts
            .iter_mut()
            .map(|c| {
                let before = c.reported;
                if c.bytes > 0 {
                    // Else nothing came since: `last` may be from before `forget_times`.
                    c.reported = Some(c.last);
                }
                let span = before.map_or(Duration::ZERO, |t| c.last.saturating_duration_since(t));
                TimedEntry {
                    entry: ReportEntry {
                        path: c.path,
                        bytes: std::mem::take(&mut c.bytes),
                        packets: c.packets,
                        highest: c.highest,
                        owd_rise_us: rise(c.path),
                    },
                    span_us: u32::try_from(span.as_micros()).unwrap_or(u32::MAX),
                }
            })
            .collect()
    }
}

/// The reorder buffer for bonded downloads, one session at a time. A datagram of another
/// session releases everything held first, then the buffer starts over for it (its counters
/// start again at 0). After the first datagram of a session the gaps below it are given up, so
/// nothing waits for counters from before.
#[derive(Debug)]
pub(crate) struct DownReorder {
    buf: ReorderBuffer,
    session: Option<u32>,
    fresh: bool,
    /// The hold that the bonding set needs now.
    hold: Duration,
    /// A path left the bonding set: its packets are still on the way, so the hold of before
    /// stays until this time.
    kept: Option<(Duration, Instant)>,
}

impl Default for DownReorder {
    fn default() -> DownReorder {
        DownReorder {
            buf: ReorderBuffer::new(MAX_HOLD, MAX_HELD),
            session: None,
            fresh: false,
            hold: MAX_HOLD,
            kept: None,
        }
    }
}

impl DownReorder {
    fn enter(&mut self, session: u32, out: &mut Vec<Vec<u8>>) {
        if self.session != Some(session) {
            self.buf.flush(out);
            self.buf.reset();
            self.session = Some(session);
            self.fresh = true;
        }
    }

    fn settle(&mut self, out: &mut Vec<Vec<u8>>) {
        if self.fresh {
            self.fresh = false;
            self.buf.flush(out);
        }
    }

    /// A data packet, `opened` from a datagram that came on `path`: in `out` it goes, with what
    /// it frees, unless it is bonded and waits for a lower counter.
    pub(crate) fn push(
        &mut self,
        opened: &Opened,
        path: u8,
        packet: Vec<u8>,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) {
        self.expire(now);
        self.enter(opened.session, out);
        self.buf.push(opened.counter, path, opened.flags, packet, now, out);
        self.settle(out);
    }

    /// A counter of `session` that came on `path` and carried no data packet: it fills its gap.
    pub(crate) fn note(
        &mut self,
        session: u32,
        counter: u64,
        path: u8,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) {
        self.expire(now);
        self.enter(session, out);
        self.buf.note(counter, Some(path), now, out);
        self.settle(out);
    }

    /// The held packets whose hold ran out, and those that wait only for lost ones.
    pub(crate) fn poll(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        self.expire(now);
        self.buf.poll(now, out);
    }

    /// When the first held packet goes out, or when the kept hold ends if that is earlier: then
    /// the shorter hold counts for what is held.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let due = self.buf.next_deadline()?;
        Some(self.kept.map_or(due, |(_, until)| due.min(until)))
    }

    /// Sets the hold (at most `MAX_HOLD`). `left`: a living path just left the bonding set.
    /// Then the hold of before stays for as long as it is itself, unless the new one is longer.
    pub(crate) fn set_hold(&mut self, hold: Duration, left: bool, now: Instant) {
        self.expire(now);
        if left {
            let before = self.current_hold();
            self.kept = now.checked_add(before).map(|until| (before, until));
        }
        self.hold = hold;
        self.buf.set_hold(self.current_hold());
    }

    fn current_hold(&self) -> Duration {
        let kept = self.kept.map_or(Duration::ZERO, |(hold, _)| hold);
        self.hold.max(kept).min(MAX_HOLD)
    }

    /// Drops the kept hold once its time is over.
    fn expire(&mut self, now: Instant) {
        if self.kept.is_some_and(|(_, until)| now >= until) {
            self.kept = None;
            self.buf.set_hold(self.current_hold());
        }
    }

    /// How many packets went out after they were held (`ReorderBuffer::waited`).
    pub(crate) fn waited(&self) -> u64 {
        self.buf.waited()
    }

    /// A path died: what waited for its packets goes out at once.
    pub(crate) fn flush(&mut self, out: &mut Vec<Vec<u8>>) {
        self.buf.flush(out);
    }

    /// No session any more: everything held goes out, and the buffer starts over.
    pub(crate) fn stop(&mut self, out: &mut Vec<Vec<u8>>) {
        self.buf.flush(out);
        self.buf.reset();
        self.session = None;
        self.fresh = false;
    }
}

/// How much each path carried over the last second, from snapshots of its byte count (sent
/// and received). For the window: a capped link that takes overflow shows its real share.
#[derive(Debug, Default)]
pub(crate) struct ShareMeter {
    /// Oldest first. The oldest one is at least `SHARE_WINDOW` old once there are enough.
    snaps: VecDeque<(Instant, Vec<(u8, u64)>)>,
}

impl ShareMeter {
    /// Notes each path's byte count so far.
    pub(crate) fn record(&mut self, now: Instant, carried: Vec<(u8, u64)>) {
        // Keep one snapshot at least a window old as the base.
        while self
            .snaps
            .get(1)
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= SHARE_WINDOW)
        {
            self.snaps.pop_front();
        }
        self.snaps.push_back((now, carried));
    }

    pub(crate) fn clear(&mut self) {
        self.snaps.clear();
    }

    /// Each path that carried bytes in the window, with its share per mille, in path order of
    /// the newest snapshot. Empty with fewer than two snapshots.
    pub(crate) fn shares(&self) -> Vec<(u8, u16)> {
        let (Some((_, first)), Some((_, last))) = (self.snaps.front(), self.snaps.back()) else {
            return Vec::new();
        };
        if self.snaps.len() < 2 {
            return Vec::new();
        }
        let deltas: Vec<(u8, u64)> = last
            .iter()
            .map(|&(path, n)| {
                let before = first.iter().find(|&&(p, _)| p == path).map_or(0, |&(_, b)| b);
                (path, n.saturating_sub(before))
            })
            .filter(|&(_, d)| d > 0)
            .collect();
        let total: u128 = deltas.iter().map(|&(_, d)| u128::from(d)).sum();
        if total == 0 {
            return Vec::new();
        }
        // At most 1000 each, so it fits.
        let mut shares: Vec<(u8, u16)> =
            deltas.iter().map(|&(path, d)| (path, (u128::from(d) * 1000 / total) as u16)).collect();
        let sum: u16 = shares.iter().map(|&(_, s)| s).sum();
        if let Some(largest) = shares.iter_mut().max_by_key(|&&mut (_, s)| s) {
            largest.1 += 1000u16.saturating_sub(sum);
        }
        shares
    }
}

/// Whether `new` differs from the plan sent last in a way the server must hear at once: other
/// paths, other overflow or copies marks, or a share that moved by `SHARE_STEP` or more.
pub(crate) fn plan_differs(old: &[PlanEntry], new: &[PlanEntry]) -> bool {
    old.len() != new.len()
        || old.iter().zip(new).any(|(a, b)| {
            a.path != b.path
                || a.overflow != b.overflow
                || a.copies != b.copies
                || a.share.abs_diff(b.share) >= SHARE_STEP
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_wire::frame::{Flags, Kind};

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn rise_is_the_lowest_recent_sample_over_the_10_s_base() {
        let mut s = RttSamples::default();
        let t0 = Instant::now();
        assert_eq!(s.rise_us(t0, t0), 0, "no samples");
        s.add(20 * MS, t0);
        s.add(25 * MS, t0 + 100 * MS);
        s.add(32 * MS, t0 + 200 * MS);
        s.add(30 * MS, t0 + 300 * MS);
        // Since 200 ms: lowest 30, base 20.
        assert_eq!(s.rise_us(t0 + 150 * MS, t0 + 300 * MS), 10_000);
        assert_eq!(s.rise_us(t0 + 400 * MS, t0 + 400 * MS), 0, "no sample in the interval");
        // 10 s later the 20 ms sample has left the base.
        s.add(31 * MS, t0 + 10_250 * MS);
        assert_eq!(s.rise_us(t0 + 10_200 * MS, t0 + 10_250 * MS), 1_000);
    }

    #[test]
    fn a_sample_counts_in_one_interval_only() {
        let mut s = RttSamples::default();
        let t0 = Instant::now();
        s.add(20 * MS, t0);
        s.add(32 * MS, t0 + 190 * MS);
        // A report at 190 ms took the 32 ms sample; the next interval has none of its own.
        assert_eq!(s.rise_us(t0 + 100 * MS, t0 + 190 * MS), 12_000);
        assert_eq!(s.rise_us(t0 + 190 * MS, t0 + 300 * MS), 0);
        s.add(21 * MS, t0 + 250 * MS);
        assert_eq!(s.rise_us(t0 + 190 * MS, t0 + 300 * MS), 1_000);
    }

    #[test]
    fn one_way_samples_carry_the_clocks_offset_which_cancels() {
        // The server's clock is far ahead: every sample is below zero.
        let mut s = RttSamples::default();
        let t0 = Instant::now();
        let offset = -5_000_000_000_i64;
        s.add_us(offset + 12_000, t0);
        s.add_us(offset + 30_000, t0 + 100 * MS);
        assert_eq!(s.rise_us(t0 + 50 * MS, t0 + 100 * MS), 18_000);
        s.add_us(i64::MAX, t0 + 200 * MS);
        assert_eq!(s.rise_us(t0 + 150 * MS, t0 + 200 * MS), u32::MAX, "never wraps");
    }

    /// A restarted server stamps from a new start: its stamps fall far below the last ones.
    /// The old samples go, so there is no false rise (R12b). An answer out of order is a
    /// good sample.
    #[test]
    fn a_restarted_servers_stamps_start_the_samples_again() {
        let mut s = OneWaySamples::default();
        let t0 = Instant::now();
        // The server ran an hour; the one-way delay is 20 ms.
        let (server, pc) = (3_600_000_000_u64, 50_000_000_u64);
        s.add(server, pc + 20_000, t0);
        s.add(server + 100_000, pc + 120_000 + 2_000, t0 + 100 * MS);
        assert_eq!(s.rise_us(t0 + 50 * MS, t0 + 100 * MS), 2_000);
        // An earlier answer that came late: a sample, not a restart.
        s.add(server + 50_000, pc + 120_000 + 1_000, t0 + 100 * MS + MS);
        assert_eq!(s.last_stamp, Some(server + 100_000));
        // The server restarted at 200 ms: its stamps start near zero.
        s.add(1_000, pc + 200_000 + 21_000, t0 + 200 * MS);
        assert_eq!(s.rise_us(t0 + 150 * MS, t0 + 200 * MS), 0, "no false rise");
        s.add(101_000, pc + 300_000 + 24_000, t0 + 300 * MS);
        assert_eq!(s.rise_us(t0 + 250 * MS, t0 + 300 * MS), 3_000);
    }

    #[test]
    fn rtt_samples_are_bounded() {
        let mut s = RttSamples::default();
        let t0 = Instant::now();
        for i in 0..1000u32 {
            s.add(MS * (i % 7 + 1), t0 + MS * i);
        }
        assert!(s.samples.len() <= MAX_SAMPLES);
    }

    #[test]
    fn down_counts_report_per_path_and_restart_with_a_session() {
        let mut c = DownCounts::default();
        let now = Instant::now();
        let entries = |c: &mut DownCounts, rise: u32| {
            let report = c.take_report(|p| u32::from(p) * rise);
            report.into_iter().map(|e| e.entry).collect::<Vec<_>>()
        };
        c.count(7, 0, 100, 1, now);
        c.count(7, 1, 50, 2, now);
        c.count(7, 0, 100, 3, now);
        let r = entries(&mut c, 5);
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].path, r[0].bytes, r[0].packets, r[0].highest, r[0].owd_rise_us), (0, 200, 2, 3, 0));
        assert_eq!((r[1].path, r[1].bytes, r[1].packets, r[1].highest, r[1].owd_rise_us), (1, 50, 1, 2, 5));
        // Bytes per interval, packets and the highest counter for the session.
        c.count(7, 0, 10, 4, now);
        let r = entries(&mut c, 0);
        assert_eq!((r[0].bytes, r[0].packets, r[0].highest), (10, 3, 4));
        assert_eq!((r[1].bytes, r[1].packets), (0, 1));
        // A new session starts over.
        c.count(8, 1, 10, 0, now);
        assert_eq!(c.session(), Some(8));
        let r = entries(&mut c, 0);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].path, r[0].packets), (1, 1));
    }

    /// Each path's time goes from its last datagram in the report before to its last one in
    /// this report.
    #[test]
    fn down_counts_time_each_path() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut c = DownCounts::default();
        let spans = |c: &mut DownCounts| {
            c.take_report(|_| 0).iter().map(|e| (e.entry.path, e.span_us)).collect::<Vec<_>>()
        };
        c.count(7, 0, 100, 1, at(0));
        c.count(7, 0, 100, 2, at(20));
        assert_eq!(spans(&mut c), [(0, 0)], "nothing before it");
        c.count(7, 0, 100, 3, at(50));
        c.count(7, 1, 100, 4, at(60));
        c.count(7, 0, 100, 5, at(115));
        assert_eq!(spans(&mut c), [(0, 95_000), (1, 0)]);
        // Nothing came on path 0. Then the time covers both reports, as nothing was counted.
        c.count(7, 1, 100, 6, at(200));
        assert_eq!(spans(&mut c), [(0, 0), (1, 140_000)]);
        // A second copy counts as any other datagram.
        let d = datagram(7, 60);
        c.count(7, 1, d.len(), 7, at(210));
        c.remember_copy(7, &d, 1);
        c.count_second_copy(7, 7, &d, 0, at(315));
        assert_eq!(spans(&mut c), [(0, 200_000), (1, 10_000)]);
        // Longer than the field: the most it holds. A new session starts over.
        c.count(7, 0, 100, 8, at(5_000_000));
        assert_eq!(spans(&mut c), [(0, u32::MAX), (1, 0)]);
        c.count(8, 0, 100, 0, at(5_000_010));
        assert_eq!(spans(&mut c), [(0, 0)]);
    }

    #[test]
    fn down_counts_forget_the_time_before_a_flow() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut c = DownCounts::default();
        let report = |c: &mut DownCounts| {
            let r = c.take_report(|_| 0);
            r.iter().map(|e| (e.entry.path, e.entry.bytes, e.span_us / 1000)).collect::<Vec<_>>()
        };
        c.count(7, 0, 100, 1, at(0));
        c.count(7, 1, 100, 2, at(10));
        report(&mut c);
        // A keep-alive on each while nothing flows. A flow starts with a datagram on path 0.
        c.count(7, 1, 100, 3, at(4_000));
        c.count(7, 0, 100, 4, at(5_000));
        c.forget_bytes();
        c.forget_times();
        // The report that goes out at once changes nothing.
        assert_eq!(report(&mut c), [(0, 0, 0), (1, 0, 0)]);
        c.count(7, 0, 100, 5, at(5_090));
        assert_eq!(report(&mut c), [(0, 100, 0), (1, 0, 0)]);
        c.count(7, 0, 100, 6, at(5_180));
        c.count(7, 1, 100, 7, at(5_190));
        assert_eq!(report(&mut c), [(0, 100, 90), (1, 100, 0)]);
        c.count(7, 1, 100, 8, at(5_270));
        assert_eq!(report(&mut c), [(0, 0, 0), (1, 100, 80)]);
        // The bytes stay without `forget_bytes`.
        c.count(7, 0, 100, 9, at(5_280));
        c.forget_times();
        assert_eq!(report(&mut c), [(0, 100, 0), (1, 0, 0)]);
    }

    #[test]
    fn down_counts_keep_at_most_max_paths() {
        let mut c = DownCounts::default();
        for path in 0..20u8 {
            c.count(1, path, 1, u64::from(path), Instant::now());
        }
        let r = c.take_report(|_| 0);
        assert_eq!(r.len(), MAX_PATHS);
        assert!(r.iter().any(|e| e.entry.path == 19), "the newest path is kept");
    }

    fn datagram(counter: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| counter.wrapping_add(i as u8)).collect()
    }

    #[test]
    fn a_second_copy_counts_once_on_its_own_path() {
        let mut c = DownCounts::default();
        let now = Instant::now();
        let d = datagram(9, 60);
        c.count(1, 0, d.len(), 9, now);
        c.remember_copy(9, &d, 0);
        assert!(!c.count_second_copy(1, 9, &d, 0, now), "the first copy's own path");
        assert!(c.count_second_copy(1, 9, &d, 1, now));
        assert!(!c.count_second_copy(1, 9, &d, 1, now), "again");
        let mut other = d.clone();
        other[3] ^= 1;
        assert!(!c.count_second_copy(1, 9, &other, 2, now), "other bytes");
        assert!(!c.count_second_copy(2, 9, &d, 3, now), "another session");
        let r = c.take_report(|_| 0);
        let packets: Vec<(u8, u32)> = r.iter().map(|e| (e.entry.path, e.entry.packets)).collect();
        assert_eq!(packets, vec![(0, 1), (1, 1)]);
    }

    /// What the header of a bonded data packet says.
    fn bonded(session: u32, counter: u64) -> Opened {
        Opened { kind: Kind::Data, path: 0, flags: Flags::BONDED, counter, session }
    }

    #[test]
    fn a_path_check_on_the_phone_holds_up_no_data_on_home() {
        let mut r = DownReorder::default();
        let t0 = Instant::now();
        let mut out = Vec::new();
        r.push(&bonded(5, 0), 0, vec![0], t0, &mut out);
        // Counter 1 is a path check, still on its way over the phone (path 1).
        r.push(&bonded(5, 2), 0, vec![2], t0 + MS, &mut out);
        assert_eq!(out, vec![vec![0], vec![2]]);
        assert_eq!(r.next_deadline(), None);
        r.note(5, 1, 1, t0 + 20 * MS, &mut out);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn reorder_releases_held_packets_when_a_path_dies() {
        let mut r = DownReorder::default();
        let t0 = Instant::now();
        r.set_hold(MAX_HOLD, false, t0);
        let mut out = Vec::new();
        r.push(&bonded(5, 0), 0, vec![0], t0, &mut out);
        assert_eq!(out, vec![vec![0]]);
        out.clear();
        // Counter 1 went on path 0, which dies; 2 and 3 on path 1 wait for it.
        r.push(&bonded(5, 2), 1, vec![2], t0, &mut out);
        r.push(&bonded(5, 3), 1, vec![3], t0, &mut out);
        assert!(out.is_empty(), "held");
        assert_eq!(r.next_deadline(), Some(t0 + MAX_HOLD));
        r.flush(&mut out);
        assert_eq!(out, vec![vec![2], vec![3]], "at once, in order");
        assert_eq!(r.next_deadline(), None);
        // A late packet goes out at once.
        out.clear();
        r.push(&bonded(5, 1), 0, vec![1], t0, &mut out);
        assert_eq!(out, vec![vec![1]]);
    }

    #[test]
    fn a_lost_download_is_not_waited_for_once_both_paths_are_past_it() {
        let mut r = DownReorder::default();
        let t0 = Instant::now();
        let mut out = Vec::new();
        r.push(&bonded(5, 0), 0, vec![0], t0, &mut out);
        r.push(&bonded(5, 1), 1, vec![1], t0, &mut out);
        out.clear();
        // Counter 2 went on path 0 and is lost. Path 1 brings only an answer to a path check.
        for counter in 3..10 {
            r.push(&bonded(5, counter), 0, vec![counter as u8], t0 + MS, &mut out);
        }
        assert!(out.is_empty(), "2 may be on its way on path 1");
        r.note(5, 200, 1, t0 + 2 * MS, &mut out);
        assert_eq!(out, (3..10).map(|counter| vec![counter]).collect::<Vec<_>>());
        assert_eq!(r.next_deadline(), None);
    }

    #[test]
    fn the_old_hold_stays_for_its_own_length_after_a_path_leaves() {
        let t0 = Instant::now();
        let held = |r: &mut DownReorder, counter: u64, at: Instant| {
            let mut out = Vec::new();
            // The first packet goes on path 0, the others on path 1: data on two paths.
            let path = u8::from(counter > 0);
            r.push(&bonded(5, counter), path, vec![counter as u8], at, &mut out);
            out.is_empty()
        };
        let released = |r: &mut DownReorder, at: Instant| {
            let mut out = Vec::new();
            r.poll(at, &mut out);
            out.len()
        };
        let mut r = DownReorder::default();
        r.set_hold(40 * MS, false, t0);
        assert!(!held(&mut r, 0, t0));
        // The slower path leaves: its packets (1) are still on the way, 40 ms at most.
        r.set_hold(10 * MS, true, t0);
        assert!(held(&mut r, 2, t0 + MS));
        // The next ticks set the new hold again: the old one still counts.
        r.set_hold(10 * MS, false, t0 + 10 * MS);
        assert_eq!(released(&mut r, t0 + 39 * MS), 0, "the old hold is dropped too early");
        // The wake-up is at the moment it drops, not later.
        assert_eq!(r.next_deadline(), Some(t0 + 40 * MS));
        assert_eq!(released(&mut r, t0 + 40 * MS), 1, "39 ms old: past the new hold");
        // From now on the new hold counts.
        assert!(held(&mut r, 4, t0 + 50 * MS));
        assert_eq!(r.next_deadline(), Some(t0 + 60 * MS));
        assert_eq!(released(&mut r, t0 + 60 * MS), 1);

        // Never above the global limit, neither the hold nor the time it is kept.
        let mut r = DownReorder::default();
        r.set_hold(10 * MAX_HOLD, false, t0);
        r.set_hold(10 * MS, true, t0);
        assert!(!held(&mut r, 0, t0));
        assert!(held(&mut r, 2, t0));
        assert_eq!(r.next_deadline(), Some(t0 + MAX_HOLD));
        assert_eq!(released(&mut r, t0 + MAX_HOLD), 1);
        assert!(held(&mut r, 4, t0 + MAX_HOLD));
        assert_eq!(r.next_deadline(), Some(t0 + MAX_HOLD + 10 * MS));

        // A path that came back meanwhile with a longer hold: the longer one counts.
        let mut r = DownReorder::default();
        r.set_hold(20 * MS, false, t0);
        r.set_hold(10 * MS, true, t0);
        r.set_hold(50 * MS, false, t0 + MS);
        assert!(!held(&mut r, 0, t0));
        assert!(held(&mut r, 2, t0 + 2 * MS));
        assert_eq!(released(&mut r, t0 + 51 * MS), 0);
        assert_eq!(released(&mut r, t0 + 52 * MS), 1);
    }

    #[test]
    fn the_lowest_round_trip_is_that_of_the_last_10_s() {
        let mut r = RttSamples::default();
        let t0 = Instant::now();
        assert_eq!(r.lowest(t0), None);
        r.add(40 * MS, t0);
        r.add(90 * MS, t0 + 5000 * MS);
        assert_eq!(r.lowest(t0 + 5000 * MS), Some(40 * MS));
        assert_eq!(r.lowest(t0 + RTT_BASE), Some(40 * MS));
        assert_eq!(r.lowest(t0 + RTT_BASE + MS), Some(90 * MS));
        assert_eq!(r.lowest(t0 + 2 * RTT_BASE), None);
    }

    #[test]
    fn reorder_starts_over_for_a_new_session_without_losing_what_it_held() {
        let mut r = DownReorder::default();
        let t0 = Instant::now();
        let mut out = Vec::new();
        r.push(&bonded(1, 0), 0, vec![0], t0, &mut out);
        r.push(&bonded(1, 2), 1, vec![2], t0, &mut out);
        assert_eq!(out, vec![vec![0]]);
        // The new session's counters start at 0 again; its first packet is not held.
        r.push(&bonded(2, 4), 0, vec![10], t0, &mut out);
        assert_eq!(out, vec![vec![0], vec![2], vec![10]]);
        r.note(2, 5, 0, t0, &mut out);
        r.push(&bonded(2, 7), 1, vec![11], t0, &mut out);
        assert_eq!(out.len(), 3, "7 waits for 6");
        r.stop(&mut out);
        assert_eq!(out.last(), Some(&vec![11]));
    }

    #[test]
    fn shares_follow_the_bytes_of_the_last_second() {
        let mut m = ShareMeter::default();
        let t0 = Instant::now();
        assert!(m.shares().is_empty());
        m.record(t0, vec![(0, 1000), (1, 5000)]);
        assert!(m.shares().is_empty(), "one snapshot");
        m.record(t0 + 500 * MS, vec![(0, 4000), (1, 6000)]);
        assert_eq!(m.shares(), vec![(0, 750), (1, 250)]);
        // A second on, the first snapshot is no longer the base.
        m.record(t0 + 1500 * MS, vec![(0, 4000), (1, 7000)]);
        assert_eq!(m.shares(), vec![(1, 1000)]);
        m.clear();
        assert!(m.shares().is_empty());
    }

    #[test]
    fn plans_differ_by_paths_marks_or_a_real_share_change() {
        let e = |path, share, overflow, copies| PlanEntry { path, share, overflow, copies };
        let a = [e(0, 500, false, true), e(1, 500, false, true)];
        assert!(!plan_differs(&a, &a));
        assert!(!plan_differs(&a, &[e(0, 510, false, true), e(1, 490, false, true)]));
        assert!(plan_differs(&a, &[e(0, 520, false, true), e(1, 480, false, true)]));
        assert!(plan_differs(&a, &[e(0, 1000, false, true)]));
        assert!(plan_differs(&a, &[e(0, 500, true, true), e(1, 500, false, true)]));
        assert!(plan_differs(&a, &[e(0, 500, false, false), e(1, 500, false, true)]));
        assert!(plan_differs(&a, &[e(2, 500, false, true), e(1, 500, false, true)]));
    }
}
