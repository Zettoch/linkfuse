//! The sender's record of what it sent on each path, to work out each path's loss.
//!
//! The receiver cannot tell on which path a missing counter was sent: counters number the
//! datagrams of a whole session, across all paths. So its path report says what it got on a
//! path (`ReportEntry`: the datagrams so far and the highest counter), and the sender, which
//! knows the counters it sent on that path, counts what is missing: the counters it sent on
//! the path up to the highest one received, minus the datagrams received. Counters above the
//! highest one are still on their way, not lost.
//!
//! The record is bounded: per path the last `SENT_LOG` counters, and `MAX_PATHS` paths. A
//! report whose highest counter is older than what the record still holds gives no loss.

use std::collections::VecDeque;
use std::time::Duration;

use crate::MAX_PATHS;
use crate::control::{ReportEntry, TimedEntry};

use super::rate::ReportInterval;

/// The most counters kept per path.
pub const SENT_LOG: usize = 32_768;

/// What the sender sent on each path in the current session. Feed it every datagram sent
/// (`on_sent`) and every path report from the receiver (`on_report`).
#[derive(Debug, Default)]
pub struct SentLog {
    /// The session of the counters below. A send in another session starts over.
    session: Option<u32>,
    /// At most `MAX_PATHS`.
    paths: Vec<PathLog>,
}

#[derive(Debug)]
struct PathLog {
    path: u8,
    /// The counters sent on the path, in increasing order; at most `SENT_LOG`.
    ring: VecDeque<u64>,
    /// How many counters were pushed out of the ring.
    dropped: u64,
    /// The highest counter pushed out of the ring.
    last_dropped: Option<u64>,
    /// What the last report said, and the loss counted up to it.
    reported: Option<Reported>,
}

#[derive(Debug, Clone, Copy)]
struct Reported {
    /// The report's `packets`, as sent (it wraps).
    packets: u32,
    /// The datagrams received so far, without the wrap.
    total: u64,
    highest: u64,
    /// The datagrams missing so far.
    lost: u64,
}

impl SentLog {
    pub fn new() -> SentLog {
        SentLog::default()
    }

    /// Notes the datagram with `counter`, sealed in `session` and sent on `path`. A copy sent
    /// on two paths is noted once on each. Call in the order of sending; a counter noted twice
    /// on one path counts once.
    pub fn on_sent(&mut self, session: u32, path: u8, counter: u64) {
        if self.session != Some(session) {
            self.session = Some(session);
            self.paths.clear();
        }
        let i = match self.paths.iter().position(|p| p.path == path) {
            Some(i) => i,
            None => {
                if self.paths.len() >= MAX_PATHS {
                    // Forget the path that was used least recently.
                    let oldest = self
                        .paths
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, p)| p.ring.back().copied())
                        .map(|(i, _)| i);
                    if let Some(oldest) = oldest {
                        self.paths.swap_remove(oldest);
                    }
                }
                self.paths.push(PathLog {
                    path,
                    ring: VecDeque::new(),
                    dropped: 0,
                    last_dropped: None,
                    reported: None,
                });
                self.paths.len() - 1
            }
        };
        self.paths[i].push(counter);
    }

    /// Turns the receiver's report about one path into what the path delivered since the
    /// report before. `session` is the session of the datagram that carried the report.
    /// `None` for a report about another session or a path this side has not sent on, and for
    /// a report older than one already taken (reports can arrive out of order).
    pub fn on_report(&mut self, session: u32, entry: &ReportEntry) -> Option<ReportInterval> {
        if self.session != Some(session) {
            return None;
        }
        let log = self.paths.iter_mut().find(|p| p.path == entry.path)?;
        let (total, packets) = match log.reported {
            None => (u64::from(entry.packets), entry.packets),
            Some(r) => {
                let new = entry.packets.wrapping_sub(r.packets);
                // A count that went back (a huge step forward) is an old report.
                if entry.highest < r.highest || new > u32::MAX / 2 {
                    return None;
                }
                (r.total + u64::from(new), new)
            }
        };
        let before = log.reported.map_or(0, |r| r.lost);
        let lost = match log.sent_up_to(entry.highest) {
            Some(sent) => sent.saturating_sub(total),
            // The record no longer holds what was sent up to the highest counter: no loss
            // counted now, and the count so far stays.
            None => before,
        };
        log.reported = Some(Reported {
            packets: entry.packets,
            total,
            highest: entry.highest,
            lost,
        });
        Some(ReportInterval {
            bytes: entry.bytes,
            packets,
            lost: u32::try_from(lost.saturating_sub(before)).unwrap_or(u32::MAX),
            owd_rise_us: entry.owd_rise_us,
            span: None,
        })
    }

    /// Like `on_report`, for a report with times: the interval has the time its bytes took
    /// (`span`), unless the receiver had none (`span_us` 0). A report that brings no new datagram
    /// is one already taken: it gives no bytes and no time, so its speed never counts twice.
    pub fn on_timed_report(&mut self, session: u32, e: &TimedEntry) -> Option<ReportInterval> {
        let got = self.on_report(session, &e.entry)?;
        if got.packets == 0 {
            return Some(ReportInterval { bytes: 0, ..got });
        }
        let span = (e.span_us > 0).then(|| Duration::from_micros(u64::from(e.span_us)));
        Some(ReportInterval { span, ..got })
    }
}

impl PathLog {
    fn push(&mut self, counter: u64) {
        if self.ring.back().is_some_and(|&c| c < counter) {
            // Usually the newest: it goes at the end.
            self.ring.push_back(counter);
            self.trim();
            return;
        }
        // Its place, from the end.
        let at = self
            .ring
            .iter()
            .rposition(|&c| c <= counter)
            .map_or(0, |i| i + 1);
        if at > 0 && self.ring[at - 1] == counter {
            return;
        }
        if at == 0 && self.last_dropped.is_some_and(|d| counter <= d) {
            // Older than the ring: it would only have been pushed out again.
            self.dropped += 1;
            return;
        }
        self.ring.insert(at, counter);
        self.trim();
    }

    /// Keeps the ring at `SENT_LOG` counters: the oldest goes.
    fn trim(&mut self) {
        if self.ring.len() > SENT_LOG
            && let Some(c) = self.ring.pop_front()
        {
            self.dropped += 1;
            self.last_dropped = Some(self.last_dropped.map_or(c, |d| d.max(c)));
        }
    }

    /// How many counters were sent on the path up to and including `highest`. `None` when
    /// some counters above `highest` were pushed out of the ring.
    fn sent_up_to(&self, highest: u64) -> Option<u64> {
        if self.last_dropped.is_some_and(|d| d > highest) {
            return None;
        }
        let in_ring = self.ring.partition_point(|&c| c <= highest) as u64;
        Some(self.dropped + in_ring)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: u8, bytes: u64, packets: u32, highest: u64) -> ReportEntry {
        ReportEntry {
            path,
            bytes,
            packets,
            highest,
            owd_rise_us: 0,
        }
    }

    fn interval(bytes: u64, packets: u32, lost: u32) -> ReportInterval {
        ReportInterval {
            bytes,
            packets,
            lost,
            owd_rise_us: 0,
            span: None,
        }
    }

    fn timed(entry: ReportEntry, span_us: u32) -> TimedEntry {
        TimedEntry { entry, span_us }
    }

    /// Counters 0..n of session 1, even ones on path 0 and odd ones on path 1.
    fn alternating(n: u64) -> SentLog {
        let mut log = SentLog::new();
        for c in 0..n {
            log.on_sent(1, (c % 2) as u8, c);
        }
        log
    }

    #[test]
    fn loss_is_what_was_sent_up_to_the_highest_minus_what_arrived() {
        let mut log = alternating(10);
        // Path 0 sent 0, 2, 4, 6, 8. Four arrived, the highest 8: one lost.
        assert_eq!(
            log.on_report(1, &entry(0, 4_000, 4, 8)),
            Some(interval(4_000, 4, 1))
        );
        // Path 1 sent 1, 3, 5, 7, 9; all arrived.
        assert_eq!(
            log.on_report(1, &entry(1, 5_000, 5, 9)),
            Some(interval(5_000, 5, 0))
        );
        // Two more on path 0 (10, 12), both arrive: no new loss. Then 14 and 16 are sent,
        // only 16 arrives: one more lost.
        for c in [10, 12] {
            log.on_sent(1, 0, c);
        }
        assert_eq!(
            log.on_report(1, &entry(0, 2_000, 6, 12)),
            Some(interval(2_000, 2, 0))
        );
        for c in [14, 16] {
            log.on_sent(1, 0, c);
        }
        assert_eq!(
            log.on_report(1, &entry(0, 1_000, 7, 16)),
            Some(interval(1_000, 1, 1))
        );
    }

    #[test]
    fn counters_above_the_highest_are_on_their_way_not_lost() {
        let mut log = alternating(100);
        // Path 0 sent 50 counters; 10 arrived, the highest 18 (0..=18 has 10 even counters).
        assert_eq!(
            log.on_report(1, &entry(0, 0, 10, 18)),
            Some(interval(0, 10, 0))
        );
        // A report with nothing new: no change.
        assert_eq!(
            log.on_report(1, &entry(0, 0, 10, 18)),
            Some(interval(0, 0, 0))
        );
    }

    #[test]
    fn a_copy_counts_on_each_path_it_was_sent_on() {
        let mut log = SentLog::new();
        // Counter 5 went on both paths; the copy on path 1 was the one that arrived second
        // and was still counted there by the receiver.
        for (path, c) in [(0, 4), (0, 5), (1, 5), (1, 6)] {
            log.on_sent(1, path, c);
        }
        assert_eq!(
            log.on_report(1, &entry(0, 0, 2, 5)),
            Some(interval(0, 2, 0))
        );
        assert_eq!(
            log.on_report(1, &entry(1, 0, 2, 6)),
            Some(interval(0, 2, 0))
        );
        // Had the second copy not arrived on path 1, it would count as lost there.
        let mut log = SentLog::new();
        for (path, c) in [(0, 5), (1, 5), (1, 6)] {
            log.on_sent(1, path, c);
        }
        assert_eq!(
            log.on_report(1, &entry(1, 0, 1, 6)),
            Some(interval(0, 1, 1))
        );
    }

    #[test]
    fn the_record_is_bounded_and_stays_exact_past_its_end() {
        // The first 1,000 counters are pushed out again.
        let sent = SENT_LOG as u64 + 1_000;
        let all = u32::try_from(sent).expect("fits");
        let mut log = SentLog::new();
        for c in 0..sent {
            log.on_sent(1, 0, c);
        }
        assert!(log.paths.iter().all(|p| p.ring.len() <= SENT_LOG));
        // With the counters pushed out it still counts all of them.
        assert_eq!(
            log.on_report(1, &entry(0, 0, all - 10, sent - 1)),
            Some(interval(0, all - 10, 10))
        );
        // A first report whose highest counter is older than the ring: no loss known.
        let mut log = SentLog::new();
        for c in 0..sent {
            log.on_sent(1, 0, c);
        }
        assert_eq!(
            log.on_report(1, &entry(0, 0, 100, 100)),
            Some(interval(0, 100, 0))
        );
        // Once the highest counter is in the ring again, the loss is exact.
        assert_eq!(
            log.on_report(1, &entry(0, 0, all - 3, sent - 1)),
            Some(interval(0, all - 103, 3))
        );
        // A counter older than the ring, sent late, is counted without growing the ring.
        log.on_sent(1, 0, 3);
        assert_eq!(log.paths[0].ring.len(), SENT_LOG);
        assert_eq!(log.paths[0].dropped, 1_001);
    }

    #[test]
    fn the_received_count_wraps() {
        let mut log = SentLog::new();
        for c in 0..10 {
            log.on_sent(1, 0, c);
        }
        // The receiver's count is near the wrap (its count, not this test's sends, sets it):
        // no loss can be counted against it.
        assert_eq!(
            log.on_report(1, &entry(0, 0, u32::MAX - 2, 4)),
            Some(interval(0, u32::MAX - 2, 0))
        );
        // Ten more arrive: the count wraps to 7. That is ten new datagrams, not an old report.
        assert_eq!(
            log.on_report(1, &entry(0, 0, 7, 9)),
            Some(interval(0, 10, 0))
        );
    }

    #[test]
    fn an_old_report_is_ignored() {
        let mut log = alternating(20);
        assert_eq!(
            log.on_report(1, &entry(0, 0, 8, 16)),
            Some(interval(0, 8, 1))
        );
        // Arrives after the newer one: a lower highest counter, or fewer datagrams.
        assert_eq!(log.on_report(1, &entry(0, 0, 6, 12)), None);
        assert_eq!(log.on_report(1, &entry(0, 0, 7, 16)), None);
        // The newer state stays: the next report counts from it.
        assert_eq!(
            log.on_report(1, &entry(0, 0, 10, 18)),
            Some(interval(0, 2, 0))
        );
    }

    #[test]
    fn late_datagrams_lower_the_loss_but_never_below_zero() {
        let mut log = alternating(10);
        assert_eq!(
            log.on_report(1, &entry(0, 0, 3, 8)),
            Some(interval(0, 3, 2))
        );
        // One of the two arrived after all: no loss in this interval, not a negative one.
        assert_eq!(
            log.on_report(1, &entry(0, 0, 4, 8)),
            Some(interval(0, 1, 0))
        );
    }

    #[test]
    fn a_timed_report_gives_the_time_its_bytes_took() {
        let mut log = alternating(100);
        // The receiver's first report has no time before it: no speed.
        assert_eq!(
            log.on_timed_report(1, &timed(entry(0, 12_500, 10, 18), 0)),
            Some(interval(12_500, 10, 0))
        );
        let with_span = |i, us| {
            Some(ReportInterval {
                span: Some(Duration::from_micros(us)),
                ..i
            })
        };
        assert_eq!(
            log.on_timed_report(1, &timed(entry(0, 12_500, 20, 40), 98_765)),
            with_span(interval(12_500, 10, 1), 98_765)
        );
        // The next report is lost, with its bytes and its time. The one after it covers its
        // own time only, so bytes / span is still the line's speed.
        let got = log.on_timed_report(1, &timed(entry(0, 12_500, 40, 80), 100_000));
        assert_eq!(got, with_span(interval(12_500, 20, 0), 100_000));
        // A plain report never has a time.
        assert_eq!(
            log.on_report(1, &entry(0, 1_250, 41, 82)),
            Some(interval(1_250, 1, 0))
        );
        // Another session, or a path nothing was sent on.
        assert_eq!(log.on_timed_report(2, &timed(entry(0, 1, 50, 98), 1)), None);
        assert_eq!(log.on_timed_report(1, &timed(entry(7, 1, 50, 98), 1)), None);
    }

    #[test]
    fn a_repeated_or_old_timed_report_gives_no_speed_twice() {
        let mut log = alternating(100);
        let older = timed(entry(0, 12_500, 10, 18), 90_000);
        let newer = timed(entry(0, 12_500, 20, 38), 100_000);
        for report in [older, newer] {
            let got = log.on_timed_report(1, &report).expect("new");
            assert_eq!((got.bytes, got.packets), (12_500, 10));
            assert!(got.span.is_some());
        }
        // The same one again: nothing new, so no bytes and no time.
        assert_eq!(log.on_timed_report(1, &newer), Some(interval(0, 0, 0)));
        // One from before: refused.
        assert_eq!(log.on_timed_report(1, &older), None);
        // The next one counts from the newest: its own bytes over its own time.
        let next = timed(entry(0, 6_250, 25, 48), 50_000);
        let got = log.on_timed_report(1, &next).expect("new");
        assert_eq!((got.bytes, got.packets), (6_250, 5));
        assert_eq!(got.span, Some(Duration::from_millis(50)));
    }

    #[test]
    fn a_new_session_starts_over() {
        let mut log = alternating(10);
        // Session 2's counters start at 0 again.
        for c in 0..4 {
            log.on_sent(2, 0, c);
        }
        // A report sent in session 1 says nothing about session 2.
        assert_eq!(log.on_report(1, &entry(0, 0, 5, 8)), None);
        assert_eq!(
            log.on_report(2, &entry(0, 0, 3, 3)),
            Some(interval(0, 3, 1))
        );
        // Path 1 was not used in session 2.
        assert_eq!(log.on_report(2, &entry(1, 0, 0, 0)), None);
    }

    #[test]
    fn unknown_paths_and_sessions_give_nothing() {
        let mut log = SentLog::new();
        assert_eq!(log.on_report(1, &entry(0, 0, 1, 0)), None);
        log.on_sent(1, 3, 0);
        assert_eq!(log.on_report(1, &entry(4, 0, 1, 0)), None);
        assert_eq!(log.on_report(2, &entry(3, 0, 1, 0)), None);
    }

    #[test]
    fn at_most_max_paths_are_kept() {
        let mut log = SentLog::new();
        for c in 0..40u64 {
            log.on_sent(1, c as u8, c);
        }
        assert_eq!(log.paths.len(), MAX_PATHS);
        // The paths used last are kept.
        for path in 32..40u8 {
            assert!(
                log.on_report(1, &entry(path, 0, 1, u64::from(path)))
                    .is_some()
            );
        }
        assert_eq!(log.on_report(1, &entry(0, 0, 1, 0)), None);
    }

    #[test]
    fn counters_sent_out_of_order_are_put_in_order() {
        let mut log = SentLog::new();
        for c in [0, 2, 1, 3, 3] {
            log.on_sent(1, 0, c);
        }
        assert_eq!(log.paths[0].ring, [0, 1, 2, 3]);
        assert_eq!(
            log.on_report(1, &entry(0, 0, 2, 2)),
            Some(interval(0, 2, 1))
        );
    }

    #[test]
    fn the_interval_drives_the_path_rate() {
        use super::super::PathRate;
        use std::time::Instant;

        let t0 = Instant::now();
        let mut log = SentLog::new();
        let mut rate = PathRate::new();
        // 100 datagrams of 1,250 bytes in 100 ms on path 0: the 10 Mbit/s start rate. Ten
        // are lost: full, so the rate drops below what arrived.
        for c in 0..100 {
            log.on_sent(1, 0, c);
            rate.on_sent(1_250, t0);
        }
        let got = log
            .on_report(1, &entry(0, 90 * 1_250, 90, 99))
            .expect("an interval");
        assert_eq!(got, interval(112_500, 90, 10));
        rate.on_report(&got, t0 + Duration::from_millis(100));
        assert!(rate.is_full());
        assert_eq!(rate.rate_bps(), 8_730_000);
    }
}
