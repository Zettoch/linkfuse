//! The reorder buffer for bonded packets.
//!
//! Bonded packets of one session travel over several paths with different delays, so they
//! arrive out of order. The receiver puts them back in order by the session's counter before
//! it delivers them. These packets are never held:
//!
//! - One that is not bonded.
//! - An interactive one (`scheduler::classify`): it matters more that it is early than that it
//!   is in order.
//! - Any packet while bonded data comes on one path only (`ReorderBuffer::counts`). That path
//!   keeps its order. Path checks and control messages take counters of the same session and may go
//!   over a slower path, but nothing has to wait for them. When a path falls silent, what still
//!   waits goes out before the next bulk packet of the other one, so that one never overtakes it.
//!
//! Any other bonded packet waits until each lower counter since the last release has been seen
//! (as a packet or as a note) or is lost, or until it has waited the hold. Then it goes out, and
//! with it every held packet below it, in counter order. The gaps below it are given up: a packet
//! that fills one later is late and goes out at once. The replay window has accepted it, so it is
//! never dropped, and no packet comes out twice.
//!
//! A path delivers in the order it was sent on: both ends number a packet when it leaves. So a
//! missing counter is lost once every path that counts has brought a few higher ones
//! (`Line::passed`). Without this, each lost packet would hold up all bonded traffic for the whole
//! hold. The hold is for what is left: a path that just stopped or brings little, the last packets
//! before a pause, and a packet that is slower than the hold allows. That one comes late.
//!
//! Memory is bounded: at most `max_packets` held packets (over it, the oldest go out), and the
//! buffer spans at most `replay::WINDOW` counters. A counter more than that below the newest one
//! would be refused by the replay window, so its gap is given up at once.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::MAX_HOLD;
use super::scheduler::{Class, classify};
use crate::MAX_PATHS;
use crate::frame::Flags;
use crate::replay::WINDOW;

/// The most counters the buffer spans, from the lowest gap to the newest counter.
const SPAN: u64 = WINDOW;

/// A bonded packet waits only if bonded data also came on another path within this long.
const SPREAD_FOR: Duration = Duration::from_secs(1);

/// A path without bonded data for this long, while the others bring some, is not waited for any
/// more. Else every loss on a busy path would wait the whole hold, for as long as `SPREAD_FOR`
/// after a phone's last packet. As long as the longest hold: what left before the path's last
/// packet is not on its way any more. The price: when the path starts again, its first packets
/// come late, by as much as it is slower. They go out at once, and from the first one on the
/// path is waited for again.
const SILENT_AFTER: Duration = MAX_HOLD;

/// After a time this long without bonded data on any path, the silence of each one counts from
/// the next data: such a pause says nothing about one path. TCP makes one in each round trip while
/// it starts. After a shorter pause, at least half of `SILENT_AFTER` is left for a slower path.
const PAUSE: Duration = Duration::from_millis(50);

/// A path is past a missing packet when this many later packets came on it. So a packet may come up
/// to three places late: some lines swap neighbours. TCP takes a packet for lost after about as many
/// later ones, so waiting for more gains little. Only packets of the same path say this. The
/// session's counters don't: on a path that carries one packet in seven, two neighbours are seven
/// counters apart.
const LATER: usize = 4;

/// How many counters a note may be ahead of a packet on the same path. The server answers path
/// checks in another thread than the one that sends the downloads, so an answer can overtake a
/// whole round of data that has its counters already (64 datagrams at most), and some other answers
/// among them. These are the session's counters: the round has them, whichever path each goes on.
pub const NOTE_AHEAD: u64 = 128;

/// What the buffer knows about one counter above the last release.
enum Slot {
    /// Not seen yet: a gap.
    Missing,
    /// Seen and already delivered, or used by something that is not a packet (a note).
    Seen,
    /// A bonded packet that waits for a gap below it.
    Held(Vec<u8>),
}

/// A path that brought bonded data.
#[derive(Debug, Clone, Copy)]
struct Line {
    path: u8,
    /// The highest counters of the packets that came on it, the highest first. 0 for those that
    /// did not come yet.
    latest: [u64; LATER],
    /// The highest counter that notes on it say it is past.
    noted: u64,
    /// When bonded data last came on it.
    data: Instant,
}

impl Line {
    /// Every counter below this that went on the path has come, or is lost.
    fn passed(&self) -> u64 {
        self.noted.max(self.latest[LATER - 1])
    }

    /// The packet with `counter` came on it.
    fn packet_came(&mut self, counter: u64) {
        // The replay window lets no counter through twice. Counted twice, it would say too much.
        if self.latest.contains(&counter) {
            return;
        }
        if let Some(i) = self.latest.iter().position(|&latest| counter > latest) {
            self.latest[i..].rotate_right(1);
            self.latest[i] = counter;
        }
    }
}

/// Puts one session's bonded packets back in counter order. Keep one per session. When the
/// session changes, call `flush` and then `reset`: counters start again at 0.
pub struct ReorderBuffer {
    max_hold: Duration,
    hold: Duration,
    max_packets: usize,
    /// The lowest counter not released or given up yet. Lower counters are late.
    base: u64,
    /// `ring[i]` is counter `base + i`. Either empty, or `ring[0]` is a gap and the last slot
    /// is not one. Never longer than `SPAN`.
    ring: VecDeque<Slot>,
    /// The held packets as (arrival, counter), in arrival order. Entries below `base` were
    /// released with a later packet and are skipped.
    order: VecDeque<(Instant, u64)>,
    /// How many `Slot::Held` the ring has.
    held: usize,
    /// The paths that brought bonded data in this session, at most `MAX_PATHS`.
    lines: Vec<Line>,
    /// When bonded data last came on any path, and when it started to come without a `PAUSE`.
    flowing: Option<(Instant, Instant)>,
    /// See `late`.
    late: u64,
    /// See `waited`.
    waited: u64,
}

impl std::fmt::Debug for ReorderBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the packets: they are the user's traffic.
        f.debug_struct("ReorderBuffer")
            .field("hold", &self.hold)
            .field("base", &self.base)
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

impl ReorderBuffer {
    /// An empty buffer for a new session. Its hold starts at `max_hold`. Callers pass
    /// `MAX_HOLD` and `MAX_HELD`.
    pub fn new(max_hold: Duration, max_packets: usize) -> ReorderBuffer {
        ReorderBuffer {
            max_hold,
            hold: max_hold,
            max_packets,
            base: 0,
            ring: VecDeque::new(),
            order: VecDeque::new(),
            held: 0,
            lines: Vec::with_capacity(MAX_PATHS),
            flowing: None,
            late: 0,
            waited: 0,
        }
    }

    /// How many packets came late since `new`: their counter was released or given up already.
    /// `reset` keeps the count.
    pub fn late(&self) -> u64 {
        self.late
    }

    /// How many packets went out after they were held, since `new`. `reset` keeps the count. The
    /// difference over one call tells how many of the packets it put in `out` were held; the only
    /// other one is the packet given to `push`.
    pub fn waited(&self) -> u64 {
        self.waited
    }

    /// Sets how long a bonded packet waits for a gap below it, at most `max_hold`. Packets
    /// already held use the new value from the next call.
    pub fn set_hold(&mut self, hold: Duration) {
        self.hold = hold.min(self.max_hold);
    }

    /// Takes the packet with `counter` and `flags` that came on `path`, after the replay window
    /// accepted it. Puts in `out` what can be delivered now: the packet itself unless it must
    /// wait for a gap (see the module text), the held packets it frees, those that waited only for
    /// lost ones, and those whose hold ran out by `now`.
    pub fn push(
        &mut self,
        counter: u64,
        path: u8,
        flags: Flags,
        packet: Vec<u8>,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) {
        let bonded = flags.contains(Flags::BONDED);
        let spread = bonded && self.data_is_spread(path, now);
        // The server may not know which path a copy came on. No packet has u64::MAX (see `index`).
        if !flags.contains(Flags::COPY)
            && counter != u64::MAX
            && let Some(line) = self.line_mut(path)
        {
            line.packet_came(counter);
        }
        let bulk = bonded && classify(&packet, flags) == Class::Bulk;
        let may_wait = bulk && spread;
        if bulk && !spread && self.held > 0 {
            // The other path fell silent while packets waited for its data. This packet waits
            // no more, so they must not either: it would overtake them.
            self.release_held_below(counter, out);
        }
        match self.index(counter, out) {
            // Late: its counter was released or given up already.
            None => {
                if counter < self.base {
                    self.late += 1;
                }
                out.push(packet);
            }
            Some(i) => {
                let slot = self.slot_mut(i);
                let missing = matches!(slot, Slot::Missing);
                // A counter seen before is never held. The replay window stops such a
                // duplicate; if one comes anyway, it is delivered like a late packet.
                let wait = may_wait && i > 0 && missing;
                if wait {
                    *slot = Slot::Held(packet);
                    self.held += 1;
                    self.order.push_back((now, counter));
                    self.compact_order();
                } else {
                    if missing {
                        *slot = Slot::Seen;
                    }
                    out.push(packet);
                }
                self.release_ready(out);
                if self.held > self.max_packets {
                    self.release_oldest(out);
                }
            }
        }
        self.poll(now, out);
    }

    /// Notes a counter that carried no data packet: a keep-alive, a control message or a
    /// dropped packet. It fills its gap. A late note fills none. `path` is the one it came on,
    /// if known: what is still missing far below it did not go there, or is lost.
    pub fn note(
        &mut self,
        counter: u64,
        path: Option<u8>,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) {
        if let Some(line) = path.and_then(|path| self.line_mut(path)) {
            line.noted = line.noted.max(counter.saturating_sub(NOTE_AHEAD));
        }
        if let Some(i) = self.index(counter, out) {
            let slot = self.slot_mut(i);
            if matches!(slot, Slot::Missing) {
                *slot = Slot::Seen;
            }
            self.release_ready(out);
        }
        self.poll(now, out);
    }

    /// Puts in `out` the held packets that wait only for lost ones, and those whose hold ran out
    /// by `now`, with every held packet below them.
    pub fn poll(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        self.give_up_lost(now, out);
        while let Some(&(arrived, counter)) = self.order.front() {
            if counter >= self.base && now.saturating_duration_since(arrived) < self.hold {
                break;
            }
            self.order.pop_front();
            if counter >= self.base {
                // `counter` is below u64::MAX (see `index`), so this does not overflow.
                self.release_below(counter + 1, out);
                self.release_ready(out);
            }
        }
    }

    /// When the next held packet's hold runs out; `None` when nothing is held. Call `poll`
    /// then.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.order
            .iter()
            .find(|&&(_, counter)| counter >= self.base)
            .map(|&(arrived, _)| arrived.checked_add(self.hold).unwrap_or(arrived))
    }

    /// Puts every held packet in `out` at once, in counter order, and gives up the gaps.
    /// For a path that died: what waited for it would only wait out the hold.
    pub fn flush(&mut self, out: &mut Vec<Vec<u8>>) {
        let len = self.ring.len() as u64;
        out.extend(self.ring.drain(..).filter_map(|slot| match slot {
            Slot::Held(packet) => Some(packet),
            Slot::Missing | Slot::Seen => None,
        }));
        self.base += len;
        self.waited += self.held as u64;
        self.held = 0;
        self.order.clear();
    }

    /// Forgets every counter and path, for a new session: its counters start again at 0. When
    /// the session changes, callers must call `flush` first, so no held packet is lost. A debug
    /// build panics if packets are still held.
    pub fn reset(&mut self) {
        debug_assert!(self.held == 0, "flush before reset");
        self.base = 0;
        self.ring.clear();
        self.order.clear();
        self.held = 0;
        self.lines.clear();
        self.flowing = None;
    }

    /// Notes bonded data that came on `path` at `now`. True when another path counts too.
    fn data_is_spread(&mut self, path: u8, now: Instant) -> bool {
        let since = self
            .flowing
            .filter(|&(last, _)| now.saturating_duration_since(last) < PAUSE)
            .map_or(now, |(_, since)| since);
        self.flowing = Some((now, since));
        if let Some(line) = self.line_mut(path) {
            line.data = now;
        } else {
            if self.lines.len() >= MAX_PATHS {
                // Forget the path that brought nothing for the longest time.
                let oldest = (0..self.lines.len()).min_by_key(|&i| self.lines[i].data);
                if let Some(oldest) = oldest {
                    self.lines.swap_remove(oldest);
                }
            }
            self.lines.push(Line { path, latest: [0; LATER], noted: 0, data: now });
        }
        self.lines.iter().any(|line| line.path != path && self.counts(line, now))
    }

    /// True when a missing packet may still be on its way on `line`: bonded data came on it in
    /// the last `SPREAD_FOR`, and the others have not gone on without it for `SILENT_AFTER`.
    fn counts(&self, line: &Line, now: Instant) -> bool {
        let silent_since = self.flowing.map_or(line.data, |(_, since)| since.max(line.data));
        now.saturating_duration_since(line.data) <= SPREAD_FOR
            && now.saturating_duration_since(silent_since) <= SILENT_AFTER
    }

    /// What is known about `path`. `None` for a path without bonded data: nothing waits for it.
    fn line_mut(&mut self, path: u8) -> Option<&mut Line> {
        self.lines.iter_mut().find(|line| line.path == path)
    }

    /// Gives up the gaps that every path that counts has passed. Also while nothing waits: else the
    /// first packet of a path that starts again would wait for what was lost long before.
    fn give_up_lost(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        let counting = self.lines.iter().filter(|line| self.counts(line, now));
        if let Some(end) = counting.map(Line::passed).min() {
            self.release_below(end, out);
            self.release_ready(out);
        }
    }

    /// The ring index of `counter`, or `None` when it is late. Gives up the gaps a counter
    /// this far ahead leaves behind, so the index is always below `SPAN`.
    fn index(&mut self, counter: u64, out: &mut Vec<Vec<u8>>) -> Option<usize> {
        // Noise reserves u64::MAX and the replay window refuses it. Treat it as late, so
        // `base` never passes u64::MAX.
        if counter < self.base || counter == u64::MAX {
            return None;
        }
        if counter - self.base >= SPAN {
            // The replay window refuses counters this far below `counter`: stop waiting.
            self.release_below(counter - (SPAN - 1), out);
            self.release_ready(out);
        }
        // Below SPAN, so it fits in usize.
        usize::try_from(counter - self.base).ok()
    }

    /// The slot at ring index `i` (below `SPAN`), adding gaps up to it.
    fn slot_mut(&mut self, i: usize) -> &mut Slot {
        while self.ring.len() <= i {
            self.ring.push_back(Slot::Missing);
        }
        &mut self.ring[i]
    }

    /// Releases from the front while the front slot is not a gap.
    fn release_ready(&mut self, out: &mut Vec<Vec<u8>>) {
        while self
            .ring
            .front()
            .is_some_and(|slot| !matches!(slot, Slot::Missing))
        {
            self.pop_front(out);
        }
        self.trim_order();
    }

    /// Releases every counter below `end`, giving up its gaps.
    fn release_below(&mut self, end: u64, out: &mut Vec<Vec<u8>>) {
        while self.base < end {
            if self.ring.is_empty() {
                self.base = end;
                break;
            }
            self.pop_front(out);
        }
        self.trim_order();
    }

    /// Releases every held packet below `counter`, giving up the gaps below them.
    fn release_held_below(&mut self, counter: u64, out: &mut Vec<Vec<u8>>) {
        let below = usize::try_from(counter.saturating_sub(self.base)).unwrap_or(usize::MAX);
        let last = self.ring.iter().take(below).rposition(|slot| matches!(slot, Slot::Held(_)));
        if let Some(last) = last {
            // `last` is an index of the ring, so this stays below `counter`.
            self.release_below(self.base + last as u64 + 1, out);
            self.release_ready(out);
        }
    }

    /// Releases up to and including the lowest held packet, then what follows it in order.
    fn release_oldest(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some(slot) = self.ring.front() {
            let was_held = matches!(slot, Slot::Held(_));
            self.pop_front(out);
            if was_held {
                break;
            }
        }
        self.release_ready(out);
    }

    /// Removes the front slot, delivering its packet if it holds one.
    fn pop_front(&mut self, out: &mut Vec<Vec<u8>>) {
        if let Some(slot) = self.ring.pop_front() {
            if let Slot::Held(packet) = slot {
                out.push(packet);
                self.held -= 1;
                self.waited += 1;
            }
            self.base += 1;
        }
    }

    /// Drops released entries from the front of `order`, so `next_deadline` finds the live
    /// one at once.
    fn trim_order(&mut self) {
        while self
            .order
            .front()
            .is_some_and(|&(_, counter)| counter < self.base)
        {
            self.order.pop_front();
        }
    }

    /// Drops every released entry once `order` gets long. Entries are pushed in arrival
    /// order but released in counter order, so released ones can sit behind a held one.
    fn compact_order(&mut self) {
        if self.order.len() > 2 * SPAN as usize {
            let base = self.base;
            self.order.retain(|&(_, counter)| counter >= base);
        }
    }

    #[cfg(test)]
    fn held_count(&self) -> usize {
        self.held
    }

    /// Panics when the bookkeeping is off.
    #[cfg(test)]
    fn check_invariants(&self) {
        let held = self
            .ring
            .iter()
            .filter(|slot| matches!(slot, Slot::Held(_)))
            .count();
        assert_eq!(self.held, held, "held count");
        assert!(self.ring.len() as u64 <= SPAN, "span");
        assert!(self.order.len() <= 2 * SPAN as usize + 1, "order length");
        if let (Some(first), Some(last)) = (self.ring.front(), self.ring.back()) {
            assert!(matches!(first, Slot::Missing), "the front is a gap");
            assert!(!matches!(last, Slot::Missing), "the back is not a gap");
        }
        assert!(
            self.order
                .front()
                .is_none_or(|&(_, counter)| counter >= self.base),
            "order is trimmed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multipath::MAX_HELD;
    use proptest::prelude::*;

    const MS: Duration = Duration::from_millis(1);

    fn buffer() -> ReorderBuffer {
        ReorderBuffer::new(MAX_HOLD, MAX_HELD)
    }

    /// A buffer that gets bonded data on two paths at `now`, so a bonded packet on any path may
    /// wait for the next second.
    fn spread_buffer(now: Instant) -> ReorderBuffer {
        let mut b = buffer();
        spread(&mut b, now);
        b
    }

    fn spread(b: &mut ReorderBuffer, now: Instant) {
        b.data_is_spread(8, now);
        b.data_is_spread(9, now);
    }

    /// A packet whose bytes are its counter, so tests can read back what came out.
    fn pkt(counter: u64) -> Vec<u8> {
        counter.to_be_bytes().to_vec()
    }

    /// A small IPv4 packet, as a ping: interactive.
    fn ping() -> Vec<u8> {
        let mut p = vec![0; 60];
        p[0] = 0x45;
        p
    }

    /// The counters of the packets in `out`, and `out` emptied.
    fn take(out: &mut Vec<Vec<u8>>) -> Vec<u64> {
        out.drain(..)
            .map(|p| u64::from_be_bytes(p.try_into().expect("8-byte test packet")))
            .collect()
    }

    #[test]
    fn in_order_passes_straight_through() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        let mut out = Vec::new();
        for c in 0..10 {
            b.push(c, 0, Flags::BONDED, pkt(c), t0, &mut out);
            assert_eq!(take(&mut out), vec![c]);
            assert_eq!(b.next_deadline(), None);
        }
    }

    #[test]
    fn a_gap_holds_until_filled() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        let mut out = Vec::new();
        for c in [3, 1, 2] {
            b.push(c, 0, Flags::BONDED, pkt(c), t0, &mut out);
        }
        assert!(out.is_empty(), "held behind the gap at 0");
        assert_eq!(b.next_deadline(), Some(t0 + MAX_HOLD));
        b.push(0, 0, Flags::BONDED, pkt(0), t0 + MS, &mut out);
        assert_eq!(take(&mut out), vec![0, 1, 2, 3]);
        assert_eq!(b.next_deadline(), None);
        b.push(4, 0, Flags::BONDED, pkt(4), t0 + MS, &mut out);
        assert_eq!(take(&mut out), vec![4]);
    }

    #[test]
    fn a_gap_is_given_up_after_hold() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        b.set_hold(30 * MS);
        let mut out = Vec::new();
        b.push(1, 0, Flags::BONDED, pkt(1), t0, &mut out);
        b.push(2, 0, Flags::BONDED, pkt(2), t0 + 10 * MS, &mut out);
        // A second gap at 4.
        b.push(5, 0, Flags::BONDED, pkt(5), t0 + 20 * MS, &mut out);
        assert_eq!(b.next_deadline(), Some(t0 + 30 * MS));
        b.poll(t0 + 29 * MS, &mut out);
        assert!(out.is_empty(), "not before 30 ms");
        b.poll(t0 + 30 * MS, &mut out);
        assert_eq!(
            take(&mut out),
            vec![1, 2],
            "the gap at 0 is given up at 30 ms"
        );
        // 5 still waits for 3 and 4, until 30 ms after it came.
        assert_eq!(b.next_deadline(), Some(t0 + 50 * MS));
        b.push(3, 0, Flags::BONDED, pkt(3), t0 + 40 * MS, &mut out);
        assert_eq!(take(&mut out), vec![3]);
        b.poll(t0 + 49 * MS, &mut out);
        assert!(out.is_empty());
        b.poll(t0 + 50 * MS, &mut out);
        assert_eq!(take(&mut out), vec![5]);
        assert_eq!(b.next_deadline(), None);
        // A late packet is delivered at once, never dropped.
        b.push(0, 0, Flags::BONDED, pkt(0), t0 + 60 * MS, &mut out);
        assert_eq!(take(&mut out), vec![0]);
        b.push(4, 0, Flags::BONDED, pkt(4), t0 + 60 * MS, &mut out);
        assert_eq!(take(&mut out), vec![4]);
    }

    #[test]
    fn late_packets_are_counted() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        b.push(0, 0, Flags::BONDED, pkt(0), t0, &mut out);
        b.push(2, 1, Flags::BONDED, pkt(2), t0, &mut out);
        assert_eq!(take(&mut out), vec![0]);
        b.poll(t0 + MAX_HOLD, &mut out);
        assert_eq!(take(&mut out), vec![2]);
        assert_eq!(b.late(), 0);
        b.push(1, 0, Flags::BONDED, pkt(1), t0 + MAX_HOLD, &mut out);
        assert_eq!(take(&mut out), vec![1], "still delivered");
        assert_eq!(b.late(), 1);
        // A late note is not a packet.
        b.note(1, Some(0), t0 + MAX_HOLD, &mut out);
        assert_eq!(b.late(), 1);
        // The count goes on in the next session.
        b.flush(&mut out);
        b.reset();
        assert_eq!(b.late(), 1);
    }

    #[test]
    fn packets_that_were_held_are_counted_when_they_go_out() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        let push = |b: &mut ReorderBuffer, counter, path, at, out: &mut Vec<Vec<u8>>| {
            b.push(counter, path, Flags::BONDED, pkt(counter), at, out);
        };
        push(&mut b, 0, 0, t0, &mut out);
        for counter in [2, 3, 5, 7, 9] {
            push(&mut b, counter, 1, t0, &mut out);
        }
        assert_eq!(take(&mut out), vec![0]);
        assert_eq!(b.waited(), 0, "0 was not held, the others still are");
        // 1 fills a gap and was not held itself; a note is no packet.
        push(&mut b, 1, 0, t0, &mut out);
        assert_eq!((take(&mut out), b.waited()), (vec![1, 2, 3], 2));
        b.note(4, Some(0), t0, &mut out);
        assert_eq!((take(&mut out), b.waited()), (vec![5], 3));
        b.poll(t0 + MAX_HOLD, &mut out);
        assert_eq!((take(&mut out), b.waited()), (vec![7, 9], 5));
        // A late packet was not held.
        push(&mut b, 6, 0, t0 + MAX_HOLD, &mut out);
        assert_eq!((take(&mut out), b.waited()), (vec![6], 5));
        // A flush lets out the rest. The count goes on in the next session.
        push(&mut b, 11, 1, t0 + MAX_HOLD, &mut out);
        b.flush(&mut out);
        assert_eq!((take(&mut out), b.waited()), (vec![11], 6));
        b.reset();
        assert_eq!(b.waited(), 6);
    }

    #[test]
    fn hold_is_clamped_to_max_hold() {
        let t0 = Instant::now();
        let mut b = ReorderBuffer::new(40 * MS, MAX_HELD);
        b.set_hold(Duration::from_secs(5));
        spread(&mut b, t0);
        let mut out = Vec::new();
        b.push(1, 0, Flags::BONDED, pkt(1), t0, &mut out);
        assert_eq!(b.next_deadline(), Some(t0 + 40 * MS));
    }

    #[test]
    fn zero_hold_never_holds() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        b.set_hold(Duration::ZERO);
        let mut out = Vec::new();
        b.push(1, 0, Flags::BONDED, pkt(1), t0, &mut out);
        assert_eq!(take(&mut out), vec![1]);
        assert_eq!(b.next_deadline(), None);
    }

    #[test]
    fn non_bonded_never_waits() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        let mut out = Vec::new();
        b.push(3, 0, Flags::NONE, pkt(3), t0, &mut out);
        assert_eq!(take(&mut out), vec![3], "out at once, despite the gaps");
        assert_eq!(b.next_deadline(), None, "nothing held");
        b.push(1, 0, Flags::BONDED, pkt(1), t0, &mut out);
        assert!(out.is_empty(), "bonded 1 waits for 0");
        b.push(0, 0, Flags::NONE, pkt(0), t0, &mut out);
        assert_eq!(
            take(&mut out),
            vec![0, 1],
            "plain 0 fills the gap and frees 1"
        );
        b.push(2, 0, Flags::BONDED, pkt(2), t0, &mut out);
        assert_eq!(take(&mut out), vec![2], "3 was seen, so nothing waits");
        b.push(4, 0, Flags::BONDED, pkt(4), t0, &mut out);
        assert_eq!(take(&mut out), vec![4]);
    }

    #[test]
    fn data_on_one_path_never_waits() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        // Home (0) carries the data. Counter 1 is a path check on the phone (1), still on its
        // way, and 4 is lost.
        for c in [0, 2, 3, 5, 6] {
            b.push(c, 0, Flags::BONDED, pkt(c), t0 + MS * c as u32, &mut out);
            assert_eq!(take(&mut out), vec![c], "at once");
            assert_eq!(b.next_deadline(), None);
        }
        b.note(1, Some(0), t0 + 30 * MS, &mut out);
        assert!(out.is_empty());
        // Plain data on the phone changes nothing.
        b.push(7, 1, Flags::NONE, pkt(7), t0 + 31 * MS, &mut out);
        b.push(9, 0, Flags::BONDED, pkt(9), t0 + 32 * MS, &mut out);
        assert_eq!(take(&mut out), vec![7, 9]);
    }

    #[test]
    fn data_on_two_paths_waits_until_one_is_silent_for_a_second() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        b.push(0, 0, Flags::BONDED, pkt(0), t0, &mut out);
        b.push(1, 1, Flags::BONDED, pkt(1), t0, &mut out);
        assert_eq!(take(&mut out), vec![0, 1]);
        // 2 is missing: held on either path, as long as the other one had data.
        b.push(3, 0, Flags::BONDED, pkt(3), t0 + MS, &mut out);
        b.push(4, 1, Flags::BONDED, pkt(4), t0 + 2 * MS, &mut out);
        assert!(out.is_empty());
        assert_eq!(b.next_deadline(), Some(t0 + MS + MAX_HOLD));
        b.push(2, 1, Flags::BONDED, pkt(2), t0 + 10 * MS, &mut out);
        assert_eq!(take(&mut out), vec![2, 3, 4]);
        // The last data on path 1 is 1 s old: it still counts. A moment later it does not: the
        // next packet does not wait, and what is held goes out before it.
        let t = t0 + 1010 * MS;
        b.push(6, 0, Flags::BONDED, pkt(6), t, &mut out);
        assert!(out.is_empty());
        b.push(8, 0, Flags::BONDED, pkt(8), t + MS, &mut out);
        assert_eq!(take(&mut out), vec![6, 8]);
        assert_eq!(b.next_deadline(), None);
        b.push(5, 0, Flags::BONDED, pkt(5), t + 2 * MS, &mut out);
        assert_eq!(take(&mut out), vec![5], "late, delivered at once");
    }

    #[test]
    fn a_path_that_falls_silent_never_turns_the_other_ones_packets_around() {
        // Path 1 died: every second counter is lost with it. Path 0 brings the others in order,
        // so they must come out in order, also around the moment path 1 stops counting.
        let t0 = Instant::now();
        let mut b = buffer();
        b.set_hold(15 * MS);
        let mut out = Vec::new();
        b.push(0, 0, Flags::BONDED, pkt(0), t0, &mut out);
        b.push(1, 1, Flags::BONDED, pkt(1), t0, &mut out);
        let sent: Vec<u64> = (1..300).map(|i| 2 * i + 1).collect();
        for (i, &c) in (1u32..).zip(&sent) {
            b.push(c, 0, Flags::BONDED, pkt(c), t0 + 5 * MS * i, &mut out);
            b.check_invariants();
        }
        let mut want = vec![0, 1];
        want.extend(&sent);
        assert_eq!(take(&mut out), want);
        assert_eq!(b.next_deadline(), None);
    }

    #[test]
    fn interactive_packets_never_wait() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        b.push(0, 0, Flags::BONDED, pkt(0), t0, &mut out);
        b.push(1, 1, Flags::BONDED, pkt(1), t0, &mut out);
        out.clear();
        // 2 is missing. A small packet, and a big one of a listed game.
        b.push(3, 0, Flags::BONDED, ping(), t0, &mut out);
        assert_eq!(std::mem::take(&mut out), vec![ping()]);
        let game = Flags::BONDED.union(Flags::INTERACTIVE);
        b.push(4, 0, game, pkt(4), t0, &mut out);
        assert_eq!(take(&mut out), vec![4]);
        assert_eq!(b.next_deadline(), None);
        // Their counters are seen: 5 waits for 2 alone.
        b.push(5, 0, Flags::BONDED, pkt(5), t0, &mut out);
        assert!(out.is_empty());
        b.note(2, Some(0), t0, &mut out);
        assert_eq!(take(&mut out), vec![5]);
    }

    #[test]
    fn reset_forgets_the_paths_and_flush_does_not() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        b.push(0, 0, Flags::BONDED, pkt(0), t0, &mut out);
        b.push(1, 1, Flags::BONDED, pkt(1), t0, &mut out);
        b.flush(&mut out);
        out.clear();
        b.push(3, 0, Flags::BONDED, pkt(3), t0, &mut out);
        assert!(out.is_empty(), "path 1 still counts");
        b.flush(&mut out);
        b.reset();
        out.clear();
        b.push(1, 0, Flags::BONDED, pkt(1), t0, &mut out);
        assert_eq!(take(&mut out), vec![1], "no other path yet");
    }

    #[test]
    fn notes_fill_gaps() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        let mut out = Vec::new();
        b.push(2, 0, Flags::BONDED, pkt(2), t0, &mut out);
        b.note(0, Some(0), t0, &mut out);
        assert!(out.is_empty(), "1 is still missing");
        b.note(1, Some(0), t0, &mut out);
        assert_eq!(take(&mut out), vec![2]);
        // A late note changes nothing.
        b.note(0, Some(0), t0, &mut out);
        assert!(out.is_empty());
        // A note ahead counts as seen.
        b.note(4, Some(0), t0, &mut out);
        b.push(3, 0, Flags::BONDED, pkt(3), t0, &mut out);
        assert_eq!(take(&mut out), vec![3]);
        b.push(5, 0, Flags::BONDED, pkt(5), t0, &mut out);
        assert_eq!(take(&mut out), vec![5]);
        assert_eq!(b.next_deadline(), None);
    }

    #[test]
    fn memory_bound_releases_the_oldest() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        let mut out = Vec::new();
        // Gaps at 0 and 2: 1 and 3..=last are held, MAX_HELD packets.
        let last = MAX_HELD as u64 + 1;
        b.push(1, 0, Flags::BONDED, pkt(1), t0, &mut out);
        for c in 3..=last {
            b.push(c, 0, Flags::BONDED, pkt(c), t0, &mut out);
        }
        assert!(out.is_empty(), "MAX_HELD packets fit");
        b.push(last + 1, 0, Flags::BONDED, pkt(last + 1), t0, &mut out);
        assert_eq!(take(&mut out), vec![1], "one more releases the oldest");
        b.note(2, Some(0), t0, &mut out);
        assert_eq!(take(&mut out), (3..=last + 1).collect::<Vec<_>>());
    }

    #[test]
    fn counters_the_replay_window_would_refuse_are_not_waited_for() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        let mut out = Vec::new();
        b.push(1, 0, Flags::BONDED, pkt(1), t0, &mut out);
        let far = crate::replay::WINDOW;
        b.push(far, 0, Flags::BONDED, pkt(far), t0, &mut out);
        // 0 is now more than a window below the newest counter: it can never come.
        assert_eq!(take(&mut out), vec![1]);
        b.flush(&mut out);
        assert_eq!(take(&mut out), vec![far]);
    }

    #[test]
    fn flush_releases_everything_in_order() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        let mut out = Vec::new();
        for c in [5, 2, 9, 7] {
            b.push(c, 0, Flags::BONDED, pkt(c), t0, &mut out);
        }
        b.push(3, 0, Flags::NONE, pkt(3), t0, &mut out);
        assert_eq!(take(&mut out), vec![3]);
        // A path died: what is held goes out at once, in counter order.
        b.flush(&mut out);
        assert_eq!(take(&mut out), vec![2, 5, 7, 9]);
        assert_eq!(b.next_deadline(), None);
        // The gaps are given up: newer packets do not wait for them.
        b.push(10, 0, Flags::BONDED, pkt(10), t0, &mut out);
        assert_eq!(take(&mut out), vec![10]);
        b.push(4, 0, Flags::BONDED, pkt(4), t0, &mut out);
        assert_eq!(take(&mut out), vec![4], "late, delivered at once");
        b.poll(t0 + Duration::from_secs(1), &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn reset_forgets_old_counters() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        let mut out = Vec::new();
        for c in 0..5 {
            b.push(c, 0, Flags::BONDED, pkt(c), t0, &mut out);
        }
        b.push(7, 0, Flags::BONDED, pkt(7), t0, &mut out);
        assert_eq!(take(&mut out), vec![0, 1, 2, 3, 4]);
        // A new session: the old one's held packets go out first, then its counters are
        // forgotten. The new session's counters start again at 0.
        b.flush(&mut out);
        assert_eq!(take(&mut out), vec![7]);
        b.reset();
        assert_eq!(b.next_deadline(), None);
        b.poll(t0 + Duration::from_secs(1), &mut out);
        assert!(out.is_empty(), "nothing of the old session comes out later");
        let t1 = t0 + Duration::from_secs(1);
        spread(&mut b, t1);
        b.push(1, 0, Flags::BONDED, pkt(1), t1, &mut out);
        assert!(
            out.is_empty(),
            "1 is new and waits for 0, it is not a late packet"
        );
        b.push(0, 0, Flags::BONDED, pkt(0), t1, &mut out);
        assert_eq!(take(&mut out), vec![0, 1]);
        b.poll(t0 + Duration::from_secs(2), &mut out);
        assert!(out.is_empty(), "nothing else comes out");
        assert_eq!(b.next_deadline(), None);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "flush before reset")]
    fn reset_with_held_packets_panics_in_debug_builds() {
        let t0 = Instant::now();
        let mut b = spread_buffer(t0);
        let mut out = Vec::new();
        b.push(1, 0, Flags::BONDED, pkt(1), t0, &mut out);
        b.reset();
    }

    /// A bonded bulk packet with `counter` comes on `path`.
    fn push(b: &mut ReorderBuffer, counter: u64, path: u8, at: Instant, out: &mut Vec<Vec<u8>>) {
        b.push(counter, path, Flags::BONDED, pkt(counter), at, out);
        b.check_invariants();
    }

    #[test]
    fn a_lost_packet_holds_up_nothing_once_every_line_is_past_it() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        // Even counters on path 0, odd ones on path 1. 10 is lost.
        for c in (0..10).chain(11..18) {
            push(&mut b, c, (c % 2) as u8, t0, &mut out);
        }
        assert_eq!(take(&mut out), (0..10).collect::<Vec<_>>());
        // Path 1 is past 10 with 11, 13, 15 and 17. Path 0 is not: 12, 14 and 16 may have
        // overtaken it.
        push(&mut b, 18, 0, t0, &mut out);
        assert_eq!(take(&mut out), (11..19).collect::<Vec<_>>(), "no wait for the hold");
        assert_eq!(b.next_deadline(), None);
        // If it comes after all, it still goes out, once.
        push(&mut b, 10, 0, t0 + MS, &mut out);
        assert_eq!(take(&mut out), vec![10]);
        assert_eq!(b.late(), 1);
    }

    /// Path 0 brings a packet after 20 ms, path 1 after 48 ms. One packet leaves each ms, every
    /// third one on path 1. Returns when each packet came out, as (counter, ms). `lost` never
    /// comes.
    fn two_lines(lost: u64) -> Vec<(u64, u64)> {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        // Both lines carried data just before.
        push(&mut b, 0, 0, t0, &mut out);
        push(&mut b, 1, 1, t0, &mut out);
        let path = |c: u64| u8::from(c.is_multiple_of(3));
        let mut arrivals: Vec<(u64, u64)> = (2..300)
            .filter(|&c| c != lost)
            .map(|c| (c + if path(c) == 0 { 20 } else { 48 }, c))
            .collect();
        arrivals.sort_unstable();
        let mut got = Vec::new();
        for (ms, c) in arrivals {
            push(&mut b, c, path(c), t0 + MS * ms as u32, &mut out);
            got.extend(take(&mut out).into_iter().map(|c| (c, ms)));
        }
        assert_eq!(b.late(), 0);
        got
    }

    #[test]
    fn a_packet_that_is_only_slow_is_waited_for() {
        let got: Vec<u64> = two_lines(u64::MAX).into_iter().map(|(c, _)| c).collect();
        assert_eq!(got, (0..300).collect::<Vec<_>>(), "nothing out of order");
    }

    #[test]
    fn a_loss_is_waited_for_until_the_slower_line_is_past_it() {
        // 100 went on path 0 and is lost. Path 1 may have it until 102, 105, 108 and 111 came
        // there, the last one at 159 ms. The hold would end at 221 ms.
        let got = two_lines(100);
        let order: Vec<u64> = got.iter().map(|&(c, _)| c).collect();
        assert_eq!(order, (0..300).filter(|&c| c != 100).collect::<Vec<_>>());
        let next = got.iter().find(|&&(c, _)| c == 101).map(|&(_, ms)| ms);
        assert_eq!(next, Some(159));
    }

    #[test]
    fn a_line_that_is_silent_while_the_other_delivers_holds_up_nothing() {
        let t0 = Instant::now();
        let mut b = buffer();
        b.set_hold(40 * MS);
        let mut out = Vec::new();
        push(&mut b, 0, 1, t0, &mut out);
        out.clear();
        // Path 0 brings a packet each ms. 50, 90 and 150 are lost.
        let mut came_out = vec![0; 301];
        for c in (1..=300).filter(|c| ![50, 90, 150].contains(c)) {
            push(&mut b, c, 0, t0 + MS * c as u32, &mut out);
            for released in take(&mut out) {
                came_out[released as usize] = c;
            }
        }
        // Path 1 may have 50: the hold counts.
        assert_eq!(came_out[51], 91);
        // It was silent for 100 ms: nothing waits for it any more.
        assert_eq!(came_out[91], 101);
        assert_eq!(came_out[151], 151);
        // It starts again: its first packet comes late, and the next one is waited for.
        push(&mut b, 302, 0, t0 + 302 * MS, &mut out);
        assert_eq!(take(&mut out), vec![302]);
        push(&mut b, 301, 1, t0 + 303 * MS, &mut out);
        assert_eq!(take(&mut out), vec![301]);
        push(&mut b, 304, 0, t0 + 304 * MS, &mut out);
        assert!(out.is_empty());
        push(&mut b, 303, 1, t0 + 305 * MS, &mut out);
        assert_eq!(take(&mut out), vec![303, 304]);
    }

    #[test]
    fn a_pause_of_all_lines_is_not_the_silence_of_one() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        push(&mut b, 0, 0, t0, &mut out);
        push(&mut b, 1, 1, t0, &mut out);
        out.clear();
        // The next data comes 300 ms later, on both lines. Path 1 is 28 ms slower.
        let t1 = t0 + 300 * MS;
        for c in 3..30 {
            push(&mut b, c, 0, t1 + MS * c as u32, &mut out);
        }
        assert!(out.is_empty(), "2 is on its way on path 1");
        push(&mut b, 2, 1, t1 + 30 * MS, &mut out);
        assert_eq!(take(&mut out), (2..30).collect::<Vec<_>>());
    }

    #[test]
    fn a_small_swap_on_a_line_loses_nothing() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        push(&mut b, 0, 0, t0, &mut out);
        for c in 100..104 {
            push(&mut b, c, 1, t0, &mut out);
        }
        out.clear();
        // 4 overtakes 1 on path 0, by three places.
        for c in [4, 1, 2, 3] {
            push(&mut b, c, 0, t0, &mut out);
        }
        assert_eq!(take(&mut out), vec![1, 2, 3, 4]);
        // By four places is too much: 5 comes late, and only once.
        for c in [9, 6, 7, 8, 5] {
            push(&mut b, c, 0, t0, &mut out);
        }
        assert_eq!(take(&mut out), vec![6, 7, 8, 9, 5]);
        assert_eq!(b.late(), 1);
        // A counter that comes twice counts once.
        for c in [14, 14, 14, 14] {
            push(&mut b, c, 0, t0, &mut out);
        }
        assert_eq!(b.lines[0].latest, [14, 9, 8, 7]);
    }

    #[test]
    fn swapped_neighbours_are_not_lost_however_little_their_line_carries() {
        // Path 1 brings one packet in `share`, 27 ms after path 0 would. Every 50th one there
        // swaps places with the next. The counters of two neighbours are `share` apart.
        for share in [2, 3, 4, 7, 10, 30] {
            let t0 = Instant::now();
            let mut b = buffer();
            b.set_hold(37 * MS);
            let mut out = Vec::new();
            let count = 300 * share;
            let mut slow: Vec<u64> = (0..count).filter(|c| c % share == 1).collect();
            let times = slow.clone();
            for pair in slow.chunks_mut(50) {
                pair.swap(0, 1);
            }
            // Ten packets leave each ms.
            let mut arrivals: Vec<(u64, u8, u64)> =
                times.iter().zip(&slow).map(|(&at, &c)| (at + 270, 1, c)).collect();
            arrivals.extend((0..count).filter(|c| c % share != 1).map(|c| (c, 0, c)));
            arrivals.sort_unstable();
            // Path 1 counts from the start, before its first packet comes.
            b.data_is_spread(1, t0);
            for (at, path, c) in arrivals {
                push(&mut b, c, path, t0 + MS * at as u32 / 10, &mut out);
            }
            b.flush(&mut out);
            assert_eq!(b.late(), 0, "one in {share}");
            assert!(take(&mut out).into_iter().eq(0..count), "one in {share}");
        }
    }

    #[test]
    fn a_new_session_forgets_how_far_the_lines_were() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        for c in 1000..1020 {
            push(&mut b, c, (c % 2) as u8, t0, &mut out);
        }
        b.note(2000, Some(0), t0, &mut out);
        b.note(2001, Some(1), t0, &mut out);
        b.flush(&mut out);
        b.reset();
        out.clear();
        push(&mut b, 0, 0, t0 + MS, &mut out);
        push(&mut b, 1, 1, t0 + MS, &mut out);
        push(&mut b, 3, 0, t0 + MS, &mut out);
        assert_eq!(take(&mut out), vec![0, 1], "2 is on its way on path 1");
        push(&mut b, 2, 1, t0 + 5 * MS, &mut out);
        assert_eq!(take(&mut out), vec![2, 3]);
        assert_eq!(b.late(), 0);
    }

    #[test]
    fn notes_say_how_far_a_line_is() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        push(&mut b, 0, 0, t0, &mut out);
        push(&mut b, 1, 1, t0, &mut out);
        out.clear();
        // 2 is lost, and path 1 brings no more data.
        for c in 3..20 {
            push(&mut b, c, 0, t0 + MS, &mut out);
        }
        // Not known where this one came, a line without data, and one that may have overtaken a
        // whole round of data.
        b.note(1000, None, t0 + MS, &mut out);
        b.note(1001, Some(2), t0 + MS, &mut out);
        b.note(NOTE_AHEAD + 2, Some(1), t0 + MS, &mut out);
        assert!(out.is_empty());
        b.note(NOTE_AHEAD + 3, Some(1), t0 + MS, &mut out);
        assert_eq!(take(&mut out), (3..20).collect::<Vec<_>>());
        b.check_invariants();
    }

    #[test]
    fn with_three_lines_the_last_one_counts() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        for c in 0..3 {
            push(&mut b, c, c as u8, t0, &mut out);
        }
        out.clear();
        // 3 is lost. Paths 0 and 1 go on, path 2 is slower.
        for c in 4..40 {
            push(&mut b, c, (c % 2) as u8, t0 + MS, &mut out);
        }
        for c in 41..44 {
            push(&mut b, c, 2, t0 + 2 * MS, &mut out);
        }
        assert!(out.is_empty(), "path 2 may still have 3");
        push(&mut b, 44, 2, t0 + 2 * MS, &mut out);
        assert_eq!(take(&mut out), (4..40).collect::<Vec<_>>(), "3 is given up, 40 is not");
        push(&mut b, 40, 0, t0 + 2 * MS, &mut out);
        assert_eq!(take(&mut out), (40..45).collect::<Vec<_>>());
        assert_eq!(b.late(), 0);
    }

    #[test]
    fn a_copy_says_nothing_about_its_line() {
        // The server may not know which line a copy came on.
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        push(&mut b, 0, 0, t0, &mut out);
        push(&mut b, 1, 1, t0, &mut out);
        out.clear();
        for c in 10..14 {
            push(&mut b, c + 10, 1, t0, &mut out);
            b.push(c, 0, Flags::BONDED.union(Flags::COPY), pkt(c), t0, &mut out);
        }
        assert!(out.is_empty());
        push(&mut b, 2, 0, t0, &mut out);
        assert_eq!(take(&mut out), vec![2]);
    }

    #[test]
    fn the_highest_counters_and_many_paths_do_no_harm() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        for path in 0..=u8::MAX {
            push(&mut b, u64::from(path) * 2, path, t0, &mut out);
        }
        assert!(b.lines.len() <= MAX_PATHS);
        for c in [u64::MAX, u64::MAX - 1, 0, u64::MAX - 3, u64::MAX] {
            for path in [0, 254, 255] {
                push(&mut b, c, path, t0, &mut out);
                b.note(c, Some(path), t0, &mut out);
                b.note(c, None, t0, &mut out);
                b.check_invariants();
            }
        }
        b.flush(&mut out);
        assert_eq!(out.len(), 256 + 15);
    }

    /// One step of a random run: a packet or a note for a counter, after some time.
    #[derive(Debug, Clone)]
    struct Step {
        counter: u64,
        /// 0 and 1: a bonded packet, 2: a plain one, 3: a note.
        kind: u8,
        path: u8,
        /// The packet's size. Up to 160 bytes it is interactive.
        len: usize,
        after_ms: u64,
        poll: bool,
    }

    fn step() -> impl Strategy<Value = Step> {
        // Mostly short times, and now and then one around the second a path's data counts.
        let after_ms = prop_oneof![30 => 0u64..40, 1 => 900u64..1100];
        let len = prop_oneof![1 => 20usize..=160, 3 => 161usize..1400];
        // Mostly close together, and now and then further ahead than the buffer spans.
        let counter = prop_oneof![100 => 0u64..3000, 1 => 0..3 * WINDOW];
        (counter, 0u8..4, 0u8..4, len, after_ms, any::<bool>()).prop_map(
            |(counter, kind, path, len, after_ms, poll)| Step {
                counter,
                kind,
                path,
                len,
                after_ms,
                poll,
            },
        )
    }

    /// An IPv4 packet of `len` bytes that carries `number`.
    fn numbered(number: u64, len: usize) -> Vec<u8> {
        let mut p = vec![0; len];
        p[0] = 0x45;
        p[1..9].copy_from_slice(&number.to_be_bytes());
        p
    }

    fn number_of(packet: &[u8]) -> u64 {
        u64::from_be_bytes(packet[1..9].try_into().expect("a numbered packet"))
    }

    proptest! {
        #[test]
        fn any_arrival_order_delivers_each_packet_once_in_order_when_complete(
            order in (1u64..400).prop_flat_map(|n| Just((0..n).collect::<Vec<u64>>()).prop_shuffle()),
            notes in proptest::collection::vec(any::<bool>(), 400),
        ) {
            let t0 = Instant::now();
            let mut b = spread_buffer(t0);
            let mut out = Vec::new();
            let mut pushed = Vec::new();
            for &c in &order {
                // Some counters are keep-alives or control messages: only noted.
                if notes.get(c as usize).copied().unwrap_or(false) {
                    b.note(c, Some(0), t0, &mut out);
                } else {
                    b.push(c, 0, Flags::BONDED, pkt(c), t0, &mut out);
                    pushed.push(c);
                }
            }
            pushed.sort_unstable();
            prop_assert_eq!(take(&mut out), pushed);
            prop_assert_eq!(b.next_deadline(), None);
            b.flush(&mut out);
            prop_assert!(out.is_empty());
        }

        /// Lines with their own delay, random loss, and neighbours that swap places: each packet
        /// that arrives comes out once, in order, and none waits for the hold.
        #[test]
        fn lines_with_loss_and_small_swaps_stay_in_order(
            delays in proptest::collection::vec(0u64..40, 2..5),
            packets in proptest::collection::vec((any::<u8>(), 0u8..100, any::<bool>()), 50..800),
            loss_pct in 0u8..30,
        ) {
            let t0 = Instant::now();
            let lines = delays.len();
            let mut b = buffer();
            let mut out = Vec::new();
            // Every line carried data just before, so each one counts from the start.
            for c in 0..lines as u64 {
                push(&mut b, c, c as u8, t0, &mut out);
            }
            prop_assert_eq!(take(&mut out).len(), lines);
            // One packet leaves each ms. Of 10 in a row each line brings one at least.
            let mut on_line: Vec<Vec<(u64, u64)>> = vec![Vec::new(); lines];
            for (i, &(line, dice, _)) in packets.iter().enumerate() {
                let line = if i % 10 < lines { i % 10 } else { usize::from(line) % lines };
                if dice >= loss_pct || i % 10 < lines {
                    let c = (lines + i) as u64;
                    on_line[line].push((c + delays[line], c));
                }
            }
            let mut arrivals = Vec::new();
            for (line, mut came) in on_line.into_iter().enumerate() {
                let mut i = 1;
                while i < came.len() {
                    let (before, after) = (came[i - 1].1, came[i].1);
                    if packets[(after - lines as u64) as usize].2 {
                        (came[i - 1].1, came[i].1) = (after, before);
                        i += 1;
                    }
                    i += 1;
                }
                arrivals.extend(came.into_iter().map(|(ms, c)| (ms, line as u8, c)));
            }
            // Those that come on one line in the same ms keep their places.
            arrivals.sort_by_key(|&(ms, line, _)| (ms, line));
            let slowest = delays.iter().max().copied().unwrap_or(0);
            let mut got = Vec::new();
            for &(ms, line, c) in &arrivals {
                push(&mut b, c, line, t0 + MS * ms as u32, &mut out);
                for released in take(&mut out) {
                    // It left at `released` ms, and the hold ends 100 ms after it came. Four
                    // later packets of a line take 50 ms at most, with a swap.
                    prop_assert!(ms <= released + slowest + 55, "{} came out at {}", released, ms);
                    got.push(released);
                }
            }
            b.flush(&mut out);
            got.extend(take(&mut out));
            let mut want: Vec<u64> = arrivals.iter().map(|&(_, _, c)| c).collect();
            want.sort_unstable();
            prop_assert_eq!(got, want);
            prop_assert_eq!(b.late(), 0);
        }

        #[test]
        fn every_packet_comes_out_exactly_once(
            steps in proptest::collection::vec(step(), 0..600),
            max_packets in 0usize..64,
            hold_ms in 0u64..120,
        ) {
            let t0 = Instant::now();
            let mut now = t0;
            let mut b = ReorderBuffer::new(MAX_HOLD, max_packets);
            b.set_hold(Duration::from_millis(hold_ms));
            let mut got: Vec<u64> = Vec::new();
            let mut out = Vec::new();
            let mut pushed = 0u64;
            // When bonded data last came on each path.
            let mut data: [Option<Instant>; 4] = [None; 4];
            for s in &steps {
                now += Duration::from_millis(s.after_ms);
                if s.kind == 3 {
                    b.note(s.counter, (s.path < 3).then_some(s.path), now, &mut out);
                } else {
                    let bonded = s.kind < 2;
                    let flags = if bonded { Flags::BONDED } else { Flags::NONE };
                    // Packets carry their push number, so duplicates of a counter differ.
                    b.push(s.counter, s.path, flags, numbered(pushed, s.len), now, &mut out);
                    let other = (0u8..).zip(&data).any(|(path, at)| {
                        path != s.path && at.is_some_and(|at| now - at <= Duration::from_secs(1))
                    });
                    if !(bonded && other && s.len > 160) {
                        let at_once = out.iter().any(|p| number_of(p) == pushed);
                        prop_assert!(at_once, "{:?} was held", s);
                    }
                    if bonded {
                        data[usize::from(s.path)] = Some(now);
                    }
                    pushed += 1;
                }
                got.extend(out.drain(..).map(|p| number_of(&p)));
                if s.poll {
                    b.poll(now, &mut out);
                }
                prop_assert!(b.held_count() <= max_packets);
                b.check_invariants();
                if let Some(deadline) = b.next_deadline() {
                    prop_assert!(deadline <= now + MAX_HOLD);
                }
            }
            b.flush(&mut out);
            got.extend(out.drain(..).map(|p| number_of(&p)));
            got.sort_unstable();
            prop_assert_eq!(got, (0..pushed).collect::<Vec<_>>());
            prop_assert_eq!(b.next_deadline(), None);
        }
    }

    /// Everything a buffer does over 20,000 random steps, as one number: what comes out and in which
    /// order, the counts and the deadlines. One to three paths, with losses, swaps, copies, small
    /// packets, notes, pauses and steps of up to 20,000 counters.
    fn trace(seed: u64) -> u64 {
        let mut state = seed;
        // SplitMix64: always the same numbers for a seed.
        let mut below = |n: u64| {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % n
        };
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        let mut add = |bytes: &[u8]| {
            for b in bytes {
                hash = (hash ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
            }
        };
        let paths = seed % 3 + 1;
        let t0 = Instant::now();
        let mut at = Duration::ZERO;
        let mut next = 0;
        let mut on_the_way: Vec<VecDeque<(u64, u64)>> = vec![VecDeque::new(); 3];
        let mut b = buffer();
        let mut out = Vec::new();
        for _ in 0..20_000 {
            at += Duration::from_micros(if below(400) == 0 { below(400_000) } else { below(900) });
            let now = t0 + at;
            for _ in 0..below(3) {
                if below(1500) == 0 {
                    next += below(20_000);
                }
                let path = below(paths);
                if below(40) != 0 {
                    on_the_way[path as usize].push_back((next, below(100)));
                }
                next += 1;
            }
            let path = below(paths);
            let queue = &mut on_the_way[path as usize];
            if queue.len() > 1 && below(30) == 0 {
                queue.swap(0, 1);
            }
            if let Some((counter, what)) = queue.pop_front() {
                let bulk = pkt(counter);
                let mut small = ping();
                small[52..].copy_from_slice(&bulk);
                let (id, from) = (path as u8, (what % 2 == 0).then_some(path as u8));
                match what {
                    0..5 => b.note(counter, from, now, &mut out),
                    5..10 => b.push(counter, id, Flags::BONDED, small, now, &mut out),
                    10..13 => b.push(counter, id, Flags::BONDED.union(Flags::COPY), bulk, now, &mut out),
                    13..16 => b.push(counter, id, Flags::NONE, bulk, now, &mut out),
                    16 => {
                        b.push(counter, id, Flags::BONDED, bulk.clone(), now, &mut out);
                        b.push(counter, id, Flags::BONDED, bulk, now, &mut out);
                    }
                    _ => b.push(counter, id, Flags::BONDED, bulk, now, &mut out),
                }
            }
            match below(3000) {
                0..30 => b.poll(now, &mut out),
                30..34 => b.set_hold(Duration::from_millis(below(250))),
                34..36 => b.flush(&mut out),
                36 => {
                    b.flush(&mut out);
                    b.reset();
                    next = 0;
                    on_the_way.iter_mut().for_each(VecDeque::clear);
                }
                _ => {}
            }
            for packet in out.drain(..) {
                add(&packet);
            }
            let deadline = b.next_deadline().map_or(0, |t| (t - t0).as_micros() as u64 + 1);
            for n in [b.late(), b.waited(), deadline] {
                add(&n.to_le_bytes());
            }
        }
        // The steps did what they are for.
        assert!(b.late() > 0 && (paths == 1 || b.waited() > 100), "{seed}: {} {}", b.late(), b.waited());
        hash
    }

    /// The numbers are from 0.9.1's buffer, which kept a slot for each counter. How the buffer keeps
    /// its packets may change, what it does may not. A change that is meant needs new numbers.
    #[test]
    fn the_order_is_the_same_as_in_0_9_1() {
        let traces: Vec<u64> = (0..32).map(trace).collect();
        assert_eq!(traces, TRACES);
    }

    const TRACES: [u64; 32] = [
        0xa1a2850d33cb5acb, 0x0c5088393027fa7b, 0xac8d76cf6641dc19, 0xc0112b344d24e6c8,
        0xe0a03dfdebbb5245, 0x7ff90987ffe04bc8, 0x217b3e335b0b43fc, 0x2741d4d7d14b9c48,
        0xea3045f3e90bf076, 0x27ab9aca24b81473, 0x5f178f439c0a2d46, 0xfcbc60a0bdb92e0f,
        0x2528b510989f485a, 0x7b242dbd7c8b91b9, 0x70c34596031e9198, 0x7a9247386d905f62,
        0x48f44a76d54cafa1, 0x640c0680c1aa93b5, 0x262ddc5e1d1368ac, 0x23b7714944961a7b,
        0xa73d2b97218734b6, 0x950154c1cf6ab974, 0x68d7339c6147fe93, 0xa308bc40b387c9b5,
        0x6a1a072e7d51d7ba, 0xa8996482c980af98, 0x10cd8a915b6db20e, 0x32938981fa61e1ed,
        0x91ee0105d30c097a, 0x9bd91eb398dfa36b, 0xd90fa6db03e90107, 0x8ce0d78f18324490,
    ];
}
