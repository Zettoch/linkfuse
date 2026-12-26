//! The anti-replay window: each counter is accepted at most once.
//!
//! Packets travel over several paths, so they arrive out of order. The window keeps one bit
//! for each of the last `WINDOW` counters below the highest one seen. A counter older than
//! that is refused, as is one seen before.
//!
//! Only mark a counter after its packet has been authenticated. Otherwise a forged packet
//! with a huge counter would move the window and make real packets look too old.

/// How many counters below the highest one are still accepted (the highest included).
pub const WINDOW: u64 = 16_384;

const WORDS: usize = (WINDOW / 64) as usize;

/// Remembers which recent counters have been seen.
#[derive(Clone)]
pub struct ReplayWindow {
    /// One more than the highest counter seen; 0 when none has been seen.
    next: u64,
    /// Bit `c % WINDOW` is set when counter `c` (inside the window) has been seen.
    bits: [u64; WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        ReplayWindow::new()
    }
}

impl std::fmt::Debug for ReplayWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayWindow")
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl ReplayWindow {
    /// An empty window: every counter is new.
    pub fn new() -> ReplayWindow {
        ReplayWindow {
            next: 0,
            bits: [0; WORDS],
        }
    }

    /// Whether `counter` would be accepted. Changes nothing.
    pub fn check(&self, counter: u64) -> bool {
        // 2^64 - 1 is reserved by Noise and never sent.
        if counter == u64::MAX {
            return false;
        }
        if counter >= self.next {
            return true;
        }
        if self.next - counter > WINDOW {
            return false;
        }
        !self.get(counter)
    }

    /// Accepts `counter` once: returns true and marks it seen if it is new and not too
    /// old, otherwise returns false and changes nothing.
    pub fn check_and_set(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        if counter >= self.next {
            // Forget the bits of the counters that slide out of the window. They are the
            // slots of the counters from `next` up to `counter`.
            let gap = counter - self.next;
            if gap >= WINDOW {
                self.bits = [0; WORDS];
            } else {
                for (w, mask) in cleared(self.next, counter) {
                    if let Some(word) = self.bits.get_mut(w) {
                        *word &= !mask;
                    }
                }
            }
            // `counter` is below u64::MAX (checked above), so this does not overflow.
            self.next = counter + 1;
        }
        self.set(counter);
        true
    }

    fn slot(counter: u64) -> (usize, u64) {
        let i = counter % WINDOW;
        ((i / 64) as usize, 1u64 << (i % 64))
    }

    fn get(&self, counter: u64) -> bool {
        let (w, m) = Self::slot(counter);
        self.bits.get(w).is_some_and(|word| word & m != 0)
    }

    fn set(&mut self, counter: u64) {
        let (w, m) = Self::slot(counter);
        if let Some(word) = self.bits.get_mut(w) {
            *word |= m;
        }
    }
}

/// The words with the bits of the counters `from` to `to` (fewer than `WINDOW` apart), and which
/// bits of each. Whole words at once: a client that skips counters must not cost much.
fn cleared(from: u64, to: u64) -> impl Iterator<Item = (usize, u64)> {
    (from / 64..=to / 64).map(move |block| {
        let first = if block == from / 64 { from % 64 } else { 0 };
        let last = if block == to / 64 { to % 64 } else { 63 };
        let mask = (u64::MAX << first) & (u64::MAX >> (63 - last));
        ((block % WORDS as u64) as usize, mask)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn the_window_holds_16_384_counters() {
        for h in [16_383u64, 16_384, 50_000, 1 << 40] {
            let mut w = ReplayWindow::new();
            assert!(w.check_and_set(h));
            assert!(w.check_and_set(h - 16_383), "the oldest counter inside {h}");
            assert!(!w.check_and_set(h - 16_383), "and only once");
            if let Some(below) = h.checked_sub(16_384) {
                assert!(!w.check_and_set(below), "one below the window of {h}");
            }
        }
    }

    #[test]
    fn replay_window_rejects_duplicates_and_too_old() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(0));
        assert!(!w.check_and_set(0), "duplicate of the first counter");
        let h = 50_000;
        assert!(w.check_and_set(h));
        assert!(!w.check_and_set(h), "duplicate of the highest");
        // The window holds the highest and the WINDOW - 1 counters below it.
        assert!(w.check_and_set(h - (WINDOW - 1)), "oldest counter still inside");
        assert!(!w.check_and_set(h - (WINDOW - 1)), "and only once");
        assert!(!w.check_and_set(h - WINDOW), "one below the window");
        assert!(!w.check_and_set(0), "far too old");
        assert!(!w.check(u64::MAX), "the reserved counter");
        assert!(!w.check_and_set(u64::MAX));
    }

    #[test]
    fn check_does_not_mark() {
        let mut w = ReplayWindow::new();
        assert!(w.check(3));
        assert!(w.check(3));
        assert!(w.check_and_set(3));
        assert!(!w.check(3));
    }

    #[test]
    fn a_big_jump_clears_old_bits() {
        let mut w = ReplayWindow::new();
        for c in 0..WINDOW {
            assert!(w.check_and_set(c));
        }
        // Jump exactly one window ahead: the slots are reused for new counters.
        let ahead = 2 * WINDOW - 1;
        assert!(w.check_and_set(ahead));
        for c in WINDOW..ahead {
            assert!(w.check_and_set(c), "counter {c} reuses a cleared slot");
        }
        // Jump far ahead.
        assert!(w.check_and_set(1 << 59));
        assert!(w.check_and_set((1 << 59) - 1));
        assert!(!w.check_and_set(ahead));
    }

    #[test]
    fn highest_usable_counter_is_accepted_once() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(u64::MAX - 1));
        assert!(!w.check_and_set(u64::MAX - 1));
        assert!(w.check_and_set(u64::MAX - 2));
        assert!(!w.check_and_set(u64::MAX));
    }

    fn shuffled_in_windows() -> impl Strategy<Value = Vec<u64>> {
        // Each block of WINDOW counters is shuffled on its own, so every counter arrives
        // less than WINDOW after the highest counter seen before it.
        let blocks: Vec<_> = (0..2u64)
            .map(|b| Just((b * WINDOW..(b + 1) * WINDOW).collect::<Vec<u64>>()).prop_shuffle())
            .collect();
        blocks.prop_map(|v| v.concat())
    }

    proptest! {
        #[test]
        fn replay_window_accepts_reordering_within_the_window(order in shuffled_in_windows()) {
            prop_assert_eq!(order.len() as u64, 2 * WINDOW);
            let mut w = ReplayWindow::new();
            for &c in &order {
                prop_assert!(w.check_and_set(c), "counter {} refused", c);
            }
            for &c in &order {
                prop_assert!(!w.check_and_set(c), "counter {} accepted twice", c);
            }
        }

        #[test]
        fn never_accepts_a_counter_twice(
            counters in proptest::collection::vec(0..5 * WINDOW, 0..3000)
        ) {
            let mut w = ReplayWindow::new();
            let mut seen = std::collections::HashSet::new();
            let mut highest: Option<u64> = None;
            for c in counters {
                let accepted = w.check_and_set(c);
                let too_old = highest.is_some_and(|h| h >= c && h - c >= WINDOW);
                let expected = !seen.contains(&c) && !too_old;
                prop_assert_eq!(accepted, expected, "counter {}", c);
                if accepted {
                    seen.insert(c);
                    highest = Some(highest.map_or(c, |h| h.max(c)));
                }
            }
        }
    }

    /// The words of the counters `from` to `from + gap`, cleared one bit at a time (as in 0.9.1).
    fn clear_bits(bits: &mut [u64; WORDS], from: u64, gap: u64) {
        for c in from..=from + gap {
            let (w, m) = ReplayWindow::slot(c);
            bits[w] &= !m;
        }
    }

    #[test]
    fn a_step_of_16_383_touches_each_word_once() {
        for from in [0u64, 1, 63, 64, 50_001] {
            // The first word may be the last one too.
            let touched = cleared(from, from + (WINDOW - 1)).count();
            assert!(touched <= WORDS + 1, "{from}: {touched}");
        }
        assert_eq!(cleared(7, 7).collect::<Vec<_>>(), vec![(0, 1 << 7)]);
    }

    proptest! {
        #[test]
        fn clearing_words_equals_clearing_bits(
            seed in any::<u64>(),
            from in 0u64..1 << 40,
            gap in prop_oneof![0u64..200, 0..WINDOW],
        ) {
            let before: [u64; WORDS] =
                std::array::from_fn(|i| seed.rotate_left(i as u32 % 64) ^ (i as u64).wrapping_mul(seed | 1));
            let mut want = before;
            clear_bits(&mut want, from, gap);
            let mut got = before;
            for (w, m) in cleared(from, from + gap) {
                got[w] &= !m;
            }
            prop_assert!(got == want);
        }
    }
}
