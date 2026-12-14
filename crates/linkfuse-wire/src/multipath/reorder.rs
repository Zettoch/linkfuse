//! The reorder buffer for bonded packets.
//!
//! Bonded packets of one session travel over several paths with different delays, so they
//! arrive out of order. The receiver puts them back in order by the session's counter before
//! it delivers them. A packet that is not bonded is never held.
//!
//! A bonded packet waits until every lower counter since the last release has been seen (as a
//! packet or as a note), or until it has waited the hold. Then it goes out, and with it every
//! held packet below it, in counter order. The gaps below it are given up: a packet that fills
//! one later is late and goes out at once. The replay window has accepted it, so it is never
//! dropped, and no packet comes out twice.
//!
//! Memory is bounded: at most `max_packets` held packets (over it, the oldest go out), and the
//! buffer spans at most `replay::WINDOW` counters. A counter more than that below the newest one
//! would be refused by the replay window, so its gap is given up at once.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::replay::WINDOW;

/// The most counters the buffer spans, from the lowest gap to the newest counter.
const SPAN: u64 = WINDOW;

/// What the buffer knows about one counter above the last release.
enum Slot {
    /// Not seen yet: a gap.
    Missing,
    /// Seen and already delivered, or used by something that is not a packet (a note).
    Seen,
    /// A bonded packet that waits for a gap below it.
    Held(Vec<u8>),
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
        }
    }

    /// Sets how long a bonded packet waits for a gap below it, at most `max_hold`. Packets
    /// already held use the new value from the next call.
    pub fn set_hold(&mut self, hold: Duration) {
        self.hold = hold.min(self.max_hold);
    }

    /// Takes the packet with `counter`, after the replay window accepted it. Puts in `out`
    /// what can be delivered now: the packet itself unless it is bonded and waits for a gap,
    /// the held packets it frees, and those whose hold ran out by `now`.
    pub fn push(
        &mut self,
        counter: u64,
        bonded: bool,
        packet: Vec<u8>,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) {
        match self.index(counter, out) {
            // Late: its counter was released or given up already.
            None => out.push(packet),
            Some(i) => {
                let slot = self.slot_mut(i);
                let missing = matches!(slot, Slot::Missing);
                // A counter seen before is never held. The replay window stops such a
                // duplicate; if one comes anyway, it is delivered like a late packet.
                let wait = bonded && i > 0 && missing;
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
    /// dropped packet. It fills its gap. A late note changes nothing.
    pub fn note(&mut self, counter: u64, now: Instant, out: &mut Vec<Vec<u8>>) {
        if let Some(i) = self.index(counter, out) {
            let slot = self.slot_mut(i);
            if matches!(slot, Slot::Missing) {
                *slot = Slot::Seen;
            }
            self.release_ready(out);
        }
        self.poll(now, out);
    }

    /// Puts in `out` the held packets whose hold ran out by `now`, with every held packet
    /// below them.
    pub fn poll(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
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
        self.held = 0;
        self.order.clear();
    }

    /// Forgets every counter, for a new session: its counters start again at 0. When the
    /// session changes, callers must call `flush` first, so no held packet is lost. A debug
    /// build panics if packets are still held.
    pub fn reset(&mut self) {
        debug_assert!(self.held == 0, "flush before reset");
        self.base = 0;
        self.ring.clear();
        self.order.clear();
        self.held = 0;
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
        // Below SPAN (2048), so it fits in usize.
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
    use crate::multipath::{MAX_HELD, MAX_HOLD};
    use proptest::prelude::*;

    const MS: Duration = Duration::from_millis(1);

    fn buffer() -> ReorderBuffer {
        ReorderBuffer::new(MAX_HOLD, MAX_HELD)
    }

    /// A packet whose bytes are its counter, so tests can read back what came out.
    fn pkt(counter: u64) -> Vec<u8> {
        counter.to_be_bytes().to_vec()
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
        let mut b = buffer();
        let mut out = Vec::new();
        for c in 0..10 {
            b.push(c, true, pkt(c), t0, &mut out);
            assert_eq!(take(&mut out), vec![c]);
            assert_eq!(b.next_deadline(), None);
        }
    }

    #[test]
    fn a_gap_holds_until_filled() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        for c in [3, 1, 2] {
            b.push(c, true, pkt(c), t0, &mut out);
        }
        assert!(out.is_empty(), "held behind the gap at 0");
        assert_eq!(b.next_deadline(), Some(t0 + MAX_HOLD));
        b.push(0, true, pkt(0), t0 + MS, &mut out);
        assert_eq!(take(&mut out), vec![0, 1, 2, 3]);
        assert_eq!(b.next_deadline(), None);
        b.push(4, true, pkt(4), t0 + MS, &mut out);
        assert_eq!(take(&mut out), vec![4]);
    }

    #[test]
    fn a_gap_is_given_up_after_hold() {
        let t0 = Instant::now();
        let mut b = buffer();
        b.set_hold(30 * MS);
        let mut out = Vec::new();
        b.push(1, true, pkt(1), t0, &mut out);
        b.push(2, true, pkt(2), t0 + 10 * MS, &mut out);
        // A second gap at 4.
        b.push(5, true, pkt(5), t0 + 20 * MS, &mut out);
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
        b.push(3, true, pkt(3), t0 + 40 * MS, &mut out);
        assert_eq!(take(&mut out), vec![3]);
        b.poll(t0 + 49 * MS, &mut out);
        assert!(out.is_empty());
        b.poll(t0 + 50 * MS, &mut out);
        assert_eq!(take(&mut out), vec![5]);
        assert_eq!(b.next_deadline(), None);
        // A late packet is delivered at once, never dropped.
        b.push(0, true, pkt(0), t0 + 60 * MS, &mut out);
        assert_eq!(take(&mut out), vec![0]);
        b.push(4, true, pkt(4), t0 + 60 * MS, &mut out);
        assert_eq!(take(&mut out), vec![4]);
    }

    #[test]
    fn hold_is_clamped_to_max_hold() {
        let t0 = Instant::now();
        let mut b = ReorderBuffer::new(40 * MS, MAX_HELD);
        b.set_hold(Duration::from_secs(5));
        let mut out = Vec::new();
        b.push(1, true, pkt(1), t0, &mut out);
        assert_eq!(b.next_deadline(), Some(t0 + 40 * MS));
    }

    #[test]
    fn zero_hold_never_holds() {
        let t0 = Instant::now();
        let mut b = buffer();
        b.set_hold(Duration::ZERO);
        let mut out = Vec::new();
        b.push(1, true, pkt(1), t0, &mut out);
        assert_eq!(take(&mut out), vec![1]);
        assert_eq!(b.next_deadline(), None);
    }

    #[test]
    fn non_bonded_never_waits() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        b.push(3, false, pkt(3), t0, &mut out);
        assert_eq!(take(&mut out), vec![3], "out at once, despite the gaps");
        assert_eq!(b.next_deadline(), None, "nothing held");
        b.push(1, true, pkt(1), t0, &mut out);
        assert!(out.is_empty(), "bonded 1 waits for 0");
        b.push(0, false, pkt(0), t0, &mut out);
        assert_eq!(
            take(&mut out),
            vec![0, 1],
            "plain 0 fills the gap and frees 1"
        );
        b.push(2, true, pkt(2), t0, &mut out);
        assert_eq!(take(&mut out), vec![2], "3 was seen, so nothing waits");
        b.push(4, true, pkt(4), t0, &mut out);
        assert_eq!(take(&mut out), vec![4]);
    }

    #[test]
    fn notes_fill_gaps() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        b.push(2, true, pkt(2), t0, &mut out);
        b.note(0, t0, &mut out);
        assert!(out.is_empty(), "1 is still missing");
        b.note(1, t0, &mut out);
        assert_eq!(take(&mut out), vec![2]);
        // A late note changes nothing.
        b.note(0, t0, &mut out);
        assert!(out.is_empty());
        // A note ahead counts as seen.
        b.note(4, t0, &mut out);
        b.push(3, true, pkt(3), t0, &mut out);
        assert_eq!(take(&mut out), vec![3]);
        b.push(5, true, pkt(5), t0, &mut out);
        assert_eq!(take(&mut out), vec![5]);
        assert_eq!(b.next_deadline(), None);
    }

    #[test]
    fn memory_bound_releases_the_oldest() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        // Gaps at 0 and 2: 1 and 3..=1025 are held, 1,024 packets.
        b.push(1, true, pkt(1), t0, &mut out);
        for c in 3..=1025 {
            b.push(c, true, pkt(c), t0, &mut out);
        }
        assert!(out.is_empty(), "1,024 packets fit");
        b.push(1026, true, pkt(1026), t0, &mut out);
        assert_eq!(take(&mut out), vec![1], "the 1,025th releases the oldest");
        b.note(2, t0, &mut out);
        assert_eq!(take(&mut out), (3..=1026).collect::<Vec<_>>());
    }

    #[test]
    fn counters_the_replay_window_would_refuse_are_not_waited_for() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        b.push(1, true, pkt(1), t0, &mut out);
        let far = crate::replay::WINDOW;
        b.push(far, true, pkt(far), t0, &mut out);
        // 0 is now more than a window below the newest counter: it can never come.
        assert_eq!(take(&mut out), vec![1]);
        b.flush(&mut out);
        assert_eq!(take(&mut out), vec![far]);
    }

    #[test]
    fn flush_releases_everything_in_order() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        for c in [5, 2, 9, 7] {
            b.push(c, true, pkt(c), t0, &mut out);
        }
        b.push(3, false, pkt(3), t0, &mut out);
        assert_eq!(take(&mut out), vec![3]);
        // A path died: what is held goes out at once, in counter order.
        b.flush(&mut out);
        assert_eq!(take(&mut out), vec![2, 5, 7, 9]);
        assert_eq!(b.next_deadline(), None);
        // The gaps are given up: newer packets do not wait for them.
        b.push(10, true, pkt(10), t0, &mut out);
        assert_eq!(take(&mut out), vec![10]);
        b.push(4, true, pkt(4), t0, &mut out);
        assert_eq!(take(&mut out), vec![4], "late, delivered at once");
        b.poll(t0 + Duration::from_secs(1), &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn reset_forgets_old_counters() {
        let t0 = Instant::now();
        let mut b = buffer();
        let mut out = Vec::new();
        for c in 0..5 {
            b.push(c, true, pkt(c), t0, &mut out);
        }
        b.push(7, true, pkt(7), t0, &mut out);
        assert_eq!(take(&mut out), vec![0, 1, 2, 3, 4]);
        // A new session: the old one's held packets go out first, then its counters are
        // forgotten. The new session's counters start again at 0.
        b.flush(&mut out);
        assert_eq!(take(&mut out), vec![7]);
        b.reset();
        assert_eq!(b.next_deadline(), None);
        b.poll(t0 + Duration::from_secs(1), &mut out);
        assert!(out.is_empty(), "nothing of the old session comes out later");
        b.push(1, true, pkt(1), t0 + Duration::from_secs(1), &mut out);
        assert!(
            out.is_empty(),
            "1 is new and waits for 0, it is not a late packet"
        );
        b.push(0, true, pkt(0), t0 + Duration::from_secs(1), &mut out);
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
        let mut b = buffer();
        let mut out = Vec::new();
        b.push(1, true, pkt(1), t0, &mut out);
        b.reset();
    }

    /// One step of a random run: a packet, a note or nothing for a counter, after some time.
    #[derive(Debug, Clone)]
    struct Step {
        counter: u64,
        kind: u8,
        after_ms: u64,
        poll: bool,
    }

    fn step() -> impl Strategy<Value = Step> {
        (0u64..3000, 0u8..3, 0u64..40, any::<bool>()).prop_map(|(counter, kind, after_ms, poll)| {
            Step {
                counter,
                kind,
                after_ms,
                poll,
            }
        })
    }

    proptest! {
        #[test]
        fn any_arrival_order_delivers_each_packet_once_in_order_when_complete(
            order in (1u64..400).prop_flat_map(|n| Just((0..n).collect::<Vec<u64>>()).prop_shuffle()),
            notes in proptest::collection::vec(any::<bool>(), 400),
        ) {
            let t0 = Instant::now();
            let mut b = buffer();
            let mut out = Vec::new();
            let mut pushed = Vec::new();
            for &c in &order {
                // Some counters are keep-alives or control messages: only noted.
                if notes.get(c as usize).copied().unwrap_or(false) {
                    b.note(c, t0, &mut out);
                } else {
                    b.push(c, true, pkt(c), t0, &mut out);
                    pushed.push(c);
                }
            }
            pushed.sort_unstable();
            prop_assert_eq!(take(&mut out), pushed);
            prop_assert_eq!(b.next_deadline(), None);
            b.flush(&mut out);
            prop_assert!(out.is_empty());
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
            let mut out = Vec::new();
            let mut pushed = 0u64;
            for s in &steps {
                now += Duration::from_millis(s.after_ms);
                match s.kind {
                    // Packets carry their push number, so duplicates of a counter differ.
                    0 | 1 => {
                        b.push(s.counter, s.kind == 0, pkt(pushed), now, &mut out);
                        pushed += 1;
                    }
                    _ => b.note(s.counter, now, &mut out),
                }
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
            let mut got = take(&mut out);
            got.sort_unstable();
            prop_assert_eq!(got, (0..pushed).collect::<Vec<_>>());
            prop_assert_eq!(b.next_deadline(), None);
        }
    }
}
