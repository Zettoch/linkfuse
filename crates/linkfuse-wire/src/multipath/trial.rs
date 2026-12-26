//! Whether one line without a cap carries the bonded downloads alone, next to other lines without a
//! cap (0.9.2). It is tried, and what arrives decides.
//!
//! TCP can't always fill a fast line: one that always loses a little, or one that is far away. Next
//! to a slower line it then sends even less, because packets wait for those on the slower line, and
//! that looks to TCP like a longer way. In the simulation 8 downloads got 175 Mbit/s over a line of
//! 310 Mbit/s with 0.1 % loss, and 105 together with a line of 50 Mbit/s.
//!
//! The estimated rates can't tell when that is so. But there is a sign: much less arrives over the
//! fastest line than its rate. When that lasts for `UNFILLED_FOR`, the line goes alone for `TRY_FOR`.
//! If `BETTER` times as much arrives in all, it stays alone, else the lines share again. A line that is
//! full is never tried, so lines that add up lose nothing. One download over a fast line often does not
//! fill it, and needs some seconds to get over a try that failed: that is the price.
//!
//! Neither answer is for ever: the next look is after `PAUSE_ALONE` or `PAUSE_SHARED`, and each time
//! that the answer is the same, the pause doubles, up to `LONGEST_PAUSE`. A line that is alone and gets full, that brings
//! less than all lines did, or that its delay limit holds, shares again at once.

use std::time::{Duration, Instant};

/// The fastest line is not filled while less than this share of its rate arrives.
const FILLED: f64 = 0.75;

/// So long must the fastest line stay unfilled, and what arrives in all stay about the same, before
/// it is tried. Downloads that still get faster would make any try look good.
const UNFILLED_FOR: Duration = Duration::from_secs(3);

/// About the same: at most so many times what arrived at the start of that time, and at least that
/// divided by it.
const SAME: f64 = 1.2;

/// The others must bring at least this share of all, or there is nothing to win.
const OTHERS_SHARE: f64 = 0.05;

/// How long a try lasts. Its last `WINDOW` counts: TCP needs a moment to get faster.
const TRY_FOR: Duration = Duration::from_secs(3);

/// A try ends early when after `HOPELESS_AFTER` less than this share of the time before arrives.
const HOPELESS_AFTER: Duration = Duration::from_millis(1_500);
const HOPELESS: f64 = 0.9;

/// So many times as much must arrive in a try. Less may be chance.
const BETTER: f64 = 1.1;

/// A line that goes alone shares again when it has been full for this long, or has brought less than
/// all lines did before.
const WORSE_FOR: Duration = Duration::from_secs(1);

/// The first pause: longer after a try that failed, because one fast download needs some seconds to
/// get over it. And the longest.
const PAUSE_ALONE: Duration = Duration::from_secs(30);
const PAUSE_SHARED: Duration = Duration::from_secs(60);
const LONGEST_PAUSE: Duration = Duration::from_secs(300);

/// Below this many bits per second in all, no download runs, and everything starts afresh.
const IDLE_BPS: u64 = 1_000_000;

/// What arrived is counted in buckets of this length. `BUCKETS` whole ones make `WINDOW`.
const BUCKET: Duration = Duration::from_millis(100);
const BUCKETS: u64 = 20;
const WINDOW: Duration = Duration::from_secs(2);

/// How fast a line brought data over the last `WINDOW`. Its size is fixed, however many reports come.
#[derive(Debug, Clone, Default)]
pub struct Arrived {
    /// The start of the first bucket.
    origin: Option<Instant>,
    /// The number of a bucket, and its bytes.
    buckets: [(u64, u64); BUCKETS as usize + 1],
}

/// What the scheduler knows about a bondable line without a cap.
#[derive(Debug, Clone, Copy)]
pub struct Line {
    pub path: u8,
    /// The estimated rate, or the delay limit if that is lower.
    pub speed_bps: u64,
    /// The estimate goes by what real load reached.
    pub found: bool,
    /// The estimate goes by a speed at which the line was full.
    pub seen_full: bool,
    /// The delay limit holds the line.
    pub held: bool,
    /// `Arrived::bps`.
    pub arrived_bps: u64,
}

#[derive(Debug, Clone, Copy)]
enum State {
    /// The lines share.
    Share(Option<Unfilled>),
    /// This line goes alone since then. Before, at most so many bits per second arrived in all.
    Try { path: u8, since: Instant, before: u64 },
    /// This line stays alone until then. It is full, or brings less than `before`, since `worse`.
    Alone { path: u8, until: Instant, before: u64, worse: Option<Instant> },
}

/// This line is the fastest and unfilled since then. So many bits per second arrived in all at first,
/// and at best.
#[derive(Debug, Clone, Copy)]
struct Unfilled {
    path: u8,
    since: Instant,
    first: u64,
    best: u64,
}

/// See the module text.
#[derive(Debug)]
pub struct Trial {
    state: State,
    /// No try before this.
    next: Option<Instant>,
    /// The last answer, and the pause that it got.
    last: Option<(bool, Duration)>,
}

impl Arrived {
    /// `bytes` arrived, as a report at `now` says.
    pub fn add(&mut self, bytes: u64, now: Instant) {
        let number = self.number(now);
        self.origin.get_or_insert(now);
        let bucket = &mut self.buckets[(number % (BUCKETS + 1)) as usize];
        if bucket.0 != number {
            *bucket = (number, 0);
        }
        bucket.1 = bucket.1.saturating_add(bytes);
    }

    /// Bits per second over the last whole buckets.
    pub fn bps(&self, now: Instant) -> u64 {
        let number = self.number(now);
        let whole = number.saturating_sub(BUCKETS)..number;
        let bytes = self.buckets.iter().filter(|b| whole.contains(&b.0)).fold(0u64, |sum, b| sum.saturating_add(b.1));
        bytes.saturating_mul(8) / WINDOW.as_secs()
    }

    fn number(&self, now: Instant) -> u64 {
        let since = self.origin.map_or(Duration::ZERO, |origin| now.saturating_duration_since(origin));
        (since.as_millis() / BUCKET.as_millis()) as u64
    }
}

impl Trial {
    pub fn new() -> Trial {
        Trial { state: State::Share(None), next: None, last: None }
    }

    /// The line that goes alone from `now` on. `lines` are all that could: one is not enough.
    pub fn update(&mut self, lines: &[Line], now: Instant) -> Option<u8> {
        let all = lines.iter().fold(0u64, |sum, line| sum.saturating_add(line.arrived_bps));
        if lines.len() < 2 || all < IDLE_BPS {
            *self = Trial::new();
            return None;
        }
        let find = |path: u8| lines.iter().find(|line| line.path == path);
        let since = |t: Instant| now.saturating_duration_since(t);
        self.state = match self.state {
            State::Share(unfilled) => match self.unfilled(lines, all, now) {
                Some(path) => match unfilled.filter(|u| u.path == path && u.is_same(all)) {
                    Some(u) if since(u.since) >= UNFILLED_FOR => {
                        State::Try { path, since: now, before: u.best.max(all) }
                    }
                    Some(u) => State::Share(Some(Unfilled { best: u.best.max(all), ..u })),
                    None => State::Share(Some(Unfilled { path, since: now, first: all, best: all })),
                },
                None => State::Share(None),
            },
            State::Try { path, since: t, before } => match find(path) {
                None => State::Share(None),
                Some(line) if line.held => self.answer(None, path, now),
                Some(_) if since(t) >= TRY_FOR => {
                    self.answer((all as f64 >= BETTER * before as f64).then_some(before), path, now)
                },
                Some(_) if since(t) >= HOPELESS_AFTER && (all as f64) < HOPELESS * before as f64 => {
                    self.answer(None, path, now)
                }
                Some(_) => self.state,
            },
            State::Alone { path, until, before, worse } => match find(path) {
                Some(line) if !line.held && now < until => {
                    let is_full = line.seen_full && line.found && line.is_filled();
                    let worse = (is_full || all < before).then(|| worse.unwrap_or(now));
                    match worse {
                        Some(t) if since(t) >= WORSE_FOR && is_full => State::Share(None),
                        Some(t) if since(t) >= WORSE_FOR => self.answer(None, path, now),
                        _ => State::Alone { path, until, before, worse },
                    }
                }
                _ => State::Share(None),
            },
        };
        match self.state {
            State::Share(_) => None,
            State::Try { path, .. } | State::Alone { path, .. } => Some(path),
        }
    }

    /// The fastest line, if it is not filled and a try makes sense now.
    fn unfilled(&self, lines: &[Line], all: u64, now: Instant) -> Option<u8> {
        if self.next.is_some_and(|next| now < next) {
            return None;
        }
        let first = lines.iter().max_by_key(|line| line.speed_bps)?;
        // A line that nobody has tried yet is not a slow one.
        let known = lines.iter().all(|line| line.found || line.path == first.path);
        let others = all - first.arrived_bps;
        let share = others as f64 >= OTHERS_SHARE * all as f64;
        (known && share && !first.held && !first.is_filled()).then_some(first.path)
    }

    /// The answer: alone or not, and until when. `better_than`: more arrives than this, which all
    /// lines brought before.
    fn answer(&mut self, better_than: Option<u64>, path: u8, now: Instant) -> State {
        let alone = better_than.is_some();
        let pause = match self.last {
            Some((last, pause)) if last == alone => (2 * pause).min(LONGEST_PAUSE),
            _ if alone => PAUSE_ALONE,
            _ => PAUSE_SHARED,
        };
        self.last = Some((alone, pause));
        self.next = (!alone).then(|| now + pause);
        match better_than {
            Some(before) => State::Alone { path, until: now + pause, before, worse: None },
            None => State::Share(None),
        }
    }
}

impl Unfilled {
    /// About as much arrives as at first.
    fn is_same(&self, all: u64) -> bool {
        let (all, first) = (all as f64, self.first as f64);
        all <= SAME * first && all >= first / SAME
    }
}

impl Line {
    fn is_filled(&self) -> bool {
        self.arrived_bps as f64 >= FILLED * self.speed_bps as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const MBIT: u64 = 1_000_000;

    fn line(path: u8, speed: u64, arrived: u64) -> Line {
        Line { path, speed_bps: speed * MBIT, found: true, seen_full: false, held: false, arrived_bps: arrived * MBIT }
    }

    /// The fast line and the slow one as in the simulation: 120 and 45 Mbit/s, 70 and 45 arrive.
    fn shared() -> [Line; 2] {
        [line(1, 120, 70), line(2, 45, 45)]
    }

    /// The fast line alone: so much arrives over it.
    fn alone(arrived: u64) -> [Line; 2] {
        [line(1, 180, arrived), line(2, 45, 0)]
    }

    struct Run {
        trial: Trial,
        now: Instant,
    }

    impl Run {
        fn new() -> Run {
            Run { trial: Trial::new(), now: Instant::now() }
        }

        /// Reports every 100 ms for `ms`. The answer must be `want` each time.
        fn hold(&mut self, ms: u32, lines: &[Line], want: Option<u8>) {
            for i in 0..ms / 100 {
                self.now += 100 * MS;
                assert_eq!(self.trial.update(lines, self.now), want, "after {} ms", (i + 1) * 100);
            }
        }

        /// Reports every 100 ms until the answer changes, for a second more than `ms` at most. Returns
        /// how many ms it took.
        fn until_change(&mut self, ms: u32, lines: &[Line], want: Option<u8>) -> u32 {
            for i in 1..=ms / 100 + 10 {
                self.now += 100 * MS;
                let got = self.trial.update(lines, self.now);
                if got == want {
                    return i * 100;
                }
            }
            panic!("no change after {ms} ms");
        }
    }

    #[test]
    fn a_fast_line_that_tcp_does_not_fill_is_tried_and_stays_alone_when_more_arrives() {
        let mut run = Run::new();
        assert_eq!(run.until_change(3_000, &shared(), Some(1)), 3_100, "unfilled for 3 s");
        // The try and the time after it.
        run.hold(3_000, &alone(175), Some(1));
        run.hold(20_000, &alone(175), Some(1));
    }

    #[test]
    fn the_lines_share_again_when_the_try_brings_no_more() {
        // 115 Mbit/s arrived before. 126 is not 1.1 times that.
        // With 100, there is no hope after half the time.
        for (arrived, ms) in [(50, 1_500), (100, 1_500), (105, 3_000), (126, 3_000)] {
            let mut run = Run::new();
            run.until_change(3_000, &shared(), Some(1));
            assert_eq!(run.until_change(3_000, &alone(arrived), None), ms, "{arrived}");
            run.hold(59_000, &shared(), None);
        }
    }

    #[test]
    fn full_lines_and_unknown_ones_are_never_tried() {
        let full = [line(1, 300, 290), line(2, 50, 45)];
        let held = [Line { held: true, ..line(1, 120, 70) }, line(2, 45, 45)];
        let unknown = [line(1, 120, 70), Line { found: false, ..line(2, 45, 45) }];
        // The other line brings nearly nothing: there is nothing to win.
        let no_use = [line(1, 120, 70), line(2, 45, 3)];
        let one = [line(1, 120, 70)];
        for lines in [&full[..], &held, &unknown, &no_use, &one] {
            Run::new().hold(20_000, lines, None);
        }
    }

    /// A moment that is filled starts the 3 s again: a burst is no reason for a try.
    #[test]
    fn the_line_must_stay_unfilled() {
        let mut run = Run::new();
        for _ in 0..10 {
            run.hold(2_900, &shared(), None);
            run.hold(100, &[line(1, 120, 110), line(2, 45, 45)], None);
        }
    }

    /// Downloads that get faster by themselves would make every try look good.
    #[test]
    fn nothing_is_tried_while_the_downloads_get_faster_or_slower() {
        // A tenth more or less each second, a little with every report.
        for factor in [1.1f64, 0.9] {
            let mut run = Run::new();
            for i in 0..150 {
                let arrived = (1000.0 * factor.powf(f64::from(i) / 10.0)) as u64;
                run.hold(100, &[line(1, 5 * arrived, 2 * arrived), line(2, arrived, arrived)], None);
            }
        }
    }

    /// The best of the time before counts, not a weak moment at its end.
    #[test]
    fn a_try_must_beat_the_best_of_the_time_before() {
        let mut run = Run::new();
        run.hold(1_500, &shared(), None);
        run.until_change(1_500, &[line(1, 120, 55), line(2, 45, 45)], Some(1));
        // 1.2 times the 100 Mbit/s of the end, not 1.1 times the 115 before.
        assert_eq!(run.until_change(3_000, &alone(120), None), 3_000);
    }

    #[test]
    fn a_line_that_brings_less_than_all_did_before_shares_again() {
        let mut run = Run::new();
        run.until_change(3_000, &shared(), Some(1));
        run.hold(5_000, &alone(175), Some(1));
        run.hold(1_000, &alone(110), Some(1));
        run.hold(10_000, &alone(120), Some(1));
        assert_eq!(run.until_change(1_000, &alone(110), None), 1_100);
        run.hold(59_000, &shared(), None);
    }

    #[test]
    fn the_pauses_double_while_the_answer_stays_the_same() {
        let mut run = Run::new();
        run.until_change(3_000, &shared(), Some(1));
        for pause in [60_000, 120_000, 240_000, 300_000, 300_000] {
            run.until_change(3_000, &alone(50), None);
            let waited = run.until_change(pause + 3_000, &shared(), Some(1));
            assert!((pause + 3_000..=pause + 3_200).contains(&waited), "{waited} ms, not {pause}");
        }
        // The other answer: from the start again, and the same way.
        run.hold(3_000, &alone(175), Some(1));
        for pause in [30_000, 60_000] {
            let waited = run.until_change(pause, &alone(175), None);
            assert!((pause - 200..=pause + 200).contains(&waited), "{waited} ms, not {pause}");
            run.until_change(3_000, &shared(), Some(1));
            run.hold(3_000, &alone(175), Some(1));
        }
    }

    #[test]
    fn a_line_that_goes_alone_shares_again_when_it_is_full_or_held() {
        let start = || {
            let mut run = Run::new();
            run.until_change(3_000, &shared(), Some(1));
            run.hold(5_000, &alone(175), Some(1));
            run
        };
        let full = [Line { seen_full: true, ..line(1, 300, 290) }, line(2, 45, 0)];
        assert_eq!(start().until_change(1_000, &full, None), 1_100);
        // Seen full, but much less than its rate arrives: some losses came together by chance.
        let by_chance = [Line { seen_full: true, ..line(1, 300, 175) }, line(2, 45, 0)];
        start().hold(10_000, &by_chance, Some(1));
        let held = [Line { held: true, ..line(1, 180, 175) }, line(2, 45, 0)];
        start().hold(100, &held, None);
        // In a try, too.
        let mut run = Run::new();
        run.until_change(3_000, &shared(), Some(1));
        run.hold(100, &held, None);
        run.hold(20_000, &shared(), None);
    }

    /// The line that goes alone leaves, or the downloads end: the next one starts afresh.
    #[test]
    fn it_starts_afresh_without_the_line_and_without_downloads() {
        for nothing in [&[line(2, 45, 45)][..], &[line(1, 180, 0), line(2, 45, 0)]] {
            let mut run = Run::new();
            run.until_change(3_000, &shared(), Some(1));
            run.until_change(3_000, &alone(50), None);
            run.hold(100, nothing, None);
            assert_eq!(run.until_change(3_000, &shared(), Some(1)), 3_100, "no pause is left");
            run.hold(100, nothing, None);
        }
    }

    #[test]
    fn what_arrived_counts_for_two_seconds() {
        let mut now = Instant::now();
        let mut arrived = Arrived::default();
        assert_eq!(arrived.bps(now), 0);
        for _ in 0..50 {
            now += 100 * MS;
            // Two reports of 625,000 bytes together in 100 ms: 50 Mbit/s.
            arrived.add(500_000, now);
            arrived.add(125_000, now + 20 * MS);
        }
        assert_eq!(arrived.bps(now), 50 * MBIT);
        assert_eq!(arrived.bps(now + 1_050 * MS), 25 * MBIT + 50 * MBIT / 20);
        assert_eq!(arrived.bps(now + 5_000 * MS), 0);
        arrived.add(u64::MAX, now + 5_000 * MS);
        arrived.add(u64::MAX, now + 5_000 * MS);
        assert!(arrived.bps(now + 5_100 * MS) > 50 * MBIT);
    }
}
