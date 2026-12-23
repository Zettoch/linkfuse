//! `DeliveryRate` against `PathRate` over a broad grid of ordinary lines and loads. Not a check:
//! it prints every case in which `DeliveryRate` is clearly worse, and how many there are. Run it
//! after each change of the rules, with `--release` (some minutes):
//! `cargo test -p linkfuse-wire --release --lib delivery_is_not_worse -- --ignored --nocapture`

use std::fmt::Debug;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// The start phases, or seeds, of a case at first. A case that looks worse runs again with
/// `AGAIN` others, and only those count.
const FIRST: usize = 3;
const AGAIN: usize = 12;

type Losses = (&'static str, fn(f64) -> f64);

/// The share of the packets that is lost at a time in ms.
const LOSSES: [Losses; 9] = [
    ("no loss", |_| 0.0),
    ("0.5 % lost", |_| 0.005),
    ("1 % lost", |_| 0.01),
    ("2 % lost", |_| 0.02),
    ("out 20 ms / 1.5 s", |ms| spell(ms, (1.5, 20.0), 1.0)),
    ("out 50 ms / 5 s", |ms| spell(ms, (5.0, 50.0), 1.0)),
    ("10 % 1 s / 4 s", |ms| spell(ms, (4.0, 1000.0), 0.1)),
    ("30 % 0.3 s / 9 s", |ms| spell(ms, (9.0, 300.0), 0.3)),
    ("0.3 % lost", |_| 0.003),
];

/// Those that every kind of line and load runs with.
const ALL_LOSSES: usize = 8;

fn spell(ms: f64, spell: Outage, share: f64) -> f64 {
    if is_out(ms / 1000.0 - 2.0, spell) { share } else { 0.0 }
}

/// The delay in ms at a time in s.
type Rise = fn(f64) -> f64;

/// What a line adds to the delay, in ms, at a time in s.
const RISES: [(&str, Rise); 6] = [
    ("quiet", |_| 0.0),
    ("jitter", |s| f64::from(PHONE_RISES[(s * 10.0) as usize % 120]) / 1000.0),
    ("8 ms later", |s| if s < 3.0 { 0.0 } else { 8.0 }),
    ("30 ms later", |s| if s < 3.0 { 0.0 } else { 30.0 }),
    // Somebody else at home loads something.
    ("60 ms 1 s / 5 s", |s| if s % 5.0 < 1.0 { 60.0 } else { 0.0 }),
    ("30 ms 0.4 s / 5 s", |s| if s % 5.0 < 0.4 { 30.0 } else { 0.0 }),
];

/// Those that every kind of line and load runs with.
const ALL_RISES: usize = 4;

/// What a case gives. Speeds in Mbit/s, times in ms.
#[derive(Debug, Clone, Copy, Default)]
struct Got {
    total: f64,
    /// On the second line.
    second: f64,
    /// The mean queue on each line.
    queues: [f64; 2],
    /// How long the traffic waits in the sender, when it is less than the lines carry: the mean
    /// and the longest.
    waits: f64,
    longest: f64,
    /// The mean time that a page takes.
    page: f64,
}

impl Got {
    fn mean(of: &[Got]) -> Got {
        Got {
            total: mean(of, |g| g.total),
            second: mean(of, |g| g.second),
            queues: [0, 1].map(|line| mean(of, |g| g.queues[line])),
            waits: mean(of, |g| g.waits),
            longest: mean(of, |g| g.longest),
            page: mean(of, |g| g.page),
        }
    }
}

trait Case: Debug + Sync {
    /// What it belongs to in the counts.
    fn group(&self) -> String;
    fn run<E: Estimator>(&self, i: usize) -> Got;
    /// The mean of what there is to send, in Mbit/s, if it is less than the lines carry.
    fn offered(&self) -> f64 {
        f64::INFINITY
    }
    /// The second line has a data cap, and the home line could carry the load alone.
    fn keeps_off_the_phone(&self) -> bool {
        false
    }
    /// The second line has a data cap, and the home line is full.
    fn overflows(&self) -> bool {
        false
    }

    /// In what `now` is clearly worse than `before`.
    fn worse(&self, before: &Got, now: &Got) -> Option<&'static str> {
        let longer = |b: f64, n: f64| n > b + 10.0 && n > 15.0;
        // More than the load is only what waited from before.
        if now.total < 0.95 * before.total.min(self.offered()) {
            Some("slower")
        } else if self.keeps_off_the_phone() && now.second > before.second + 0.1 {
            Some("phone")
        } else if self.overflows()
            && now.second < 0.9 * before.second
            && now.total < 0.98 * before.total
        {
            Some("overflow")
        } else if [0, 1].iter().any(|&i| longer(before.queues[i], now.queues[i])) {
            Some("queue")
        } else if longer(before.waits, now.waits) {
            Some("waits")
        } else {
            None
        }
    }

    /// The same for the longest wait and the pages. It counts apart from `worse`, so that the
    /// numbers of older runs can still be compared.
    fn worse_at_times(&self, before: &Got, now: &Got) -> Option<&'static str> {
        if now.longest > before.longest + 50.0 {
            Some("longest wait")
        } else if now.page > 1.1 * before.page + 20.0 {
            Some("page")
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Traffic {
    /// Packets always wait.
    Always,
    /// A share of the line.
    Steady(f64),
    /// A second at this share of the line every 5 s.
    Chunks(f64),
    /// 0.3 s at the line's speed each time so many seconds have passed, and a trickle between.
    Pages(f64),
}

/// A path that is always paced, without TCP.
#[derive(Debug, Clone, Copy)]
struct Single {
    mbit: f64,
    /// The longest queue, in ms. `None`: a policer.
    queue: Option<f64>,
    rise: usize,
    loss: usize,
    traffic: Traffic,
    /// It was full for 3 s before.
    found: bool,
    limited: bool,
}

/// A policer's bucket, in bytes: about half a second, as measured.
fn bucket(mbit: f64) -> f64 {
    20e6 * mbit / HOME
}

impl Case for Single {
    fn group(&self) -> String {
        let line = if self.queue.is_some() { "queue" } else { "policer" };
        let (rise, loss) = (RISES[self.rise].0, LOSSES[self.loss].0);
        let limit = if self.limited { "limit" } else { "no limit" };
        format!("one path, {line}, {rise}, {loss}, {:?}, {limit}", self.traffic)
    }

    fn offered(&self) -> f64 {
        match self.traffic {
            Traffic::Always => f64::INFINITY,
            Traffic::Steady(share) => share * self.mbit,
            Traffic::Chunks(share) => share * self.mbit / 5.0,
            Traffic::Pages(every) => 0.3 * self.mbit / every,
        }
    }

    fn run<E: Estimator>(&self, i: usize) -> Got {
        let line = match self.queue {
            Some(ms) => Line::queue(self.mbit, ms),
            None => Line::policer(self.mbit, bucket(self.mbit)),
        };
        let offered = |s: f64| match self.traffic {
            _ if self.found && s < 3.0 => f64::INFINITY,
            // What waits then leaves, also on the slowest line.
            _ if self.found && s < 10.0 => 0.0,
            Traffic::Always => f64::INFINITY,
            Traffic::Steady(share) => share * self.mbit,
            Traffic::Chunks(share) if s % 5.0 < 1.0 => share * self.mbit,
            Traffic::Chunks(_) => 0.0,
            Traffic::Pages(every) if s % every < 0.3 => self.mbit,
            Traffic::Pages(_) => TRICKLE,
        };
        let shift = i as f64 * 170.0;
        let steps = alone::<E>(Alone {
            line: line.with_random_loss(0.0, i as u64),
            change: &|s, line| line.random = LOSSES[self.loss].1(s * 1000.0 + shift),
            offered: &offered,
            rise: RISES[self.rise].1,
            limited: self.limited,
            seconds: 35.0,
            ..Alone::default()
        });
        let (from, to) = (10.0, 35.0);
        let total = steps.got(from, to);
        let kilobytes = mean(steps.between(from, to), |s| s.waiting);
        let longest = steps.between(from, to).iter().map(|s| s.longest);
        Got {
            total,
            queues: [steps.queue(from, to), 0.0],
            waits: match self.traffic {
                Traffic::Always => 0.0,
                _ => kilobytes * 8.0 / total.max(0.01),
            },
            longest: match self.traffic {
                Traffic::Always => 0.0,
                _ => longest.fold(0.0, f64::max),
            },
            ..Got::default()
        }
    }
}

fn singles() -> Vec<Single> {
    let mut cases = Vec::new();
    for mbit in [2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 310.0, 500.0] {
        for queue in [None, Some(50.0), Some(100.0), Some(300.0), Some(500.0)] {
            for rise in 0..ALL_RISES {
                for loss in 0..ALL_LOSSES {
                    for limited in [false, true] {
                        let mut add = |traffic, found| {
                            cases.push(Single {
                                mbit,
                                queue,
                                rise,
                                loss,
                                traffic,
                                found,
                                limited,
                            });
                        };
                        add(Traffic::Always, false);
                        // Light traffic hardly depends on the length of the queue.
                        if !matches!(queue, None | Some(100.0)) {
                            continue;
                        }
                        for found in [false, true] {
                            for share in [0.02, 0.1, 0.3, 0.6, 0.8] {
                                add(Traffic::Steady(share), found);
                            }
                            add(Traffic::Chunks(0.5), found);
                        }
                    }
                }
            }
        }
    }
    cases
}

/// What `singles` leaves out: somebody else's queue that comes and goes, pages after a trickle,
/// and speeds a little below one that the first climb reaches.
fn more_singles() -> Vec<Single> {
    let mut cases = Vec::new();
    for i in 0..4 {
        let (found, limited) = (i & 1 == 0, i & 2 == 0);
        let mut add = |mbit, queue, rise, loss, traffic| {
            cases.push(Single {
                mbit,
                queue,
                rise,
                loss,
                traffic,
                found,
                limited,
            });
        };
        for queue in [None, Some(100.0)] {
            for mbit in [10.0, 50.0, 100.0, 310.0] {
                for light in [1.0, 3.0, 10.0, 30.0] {
                    if light > 0.8 * mbit {
                        continue;
                    }
                    for rise in ALL_RISES..RISES.len() {
                        for loss in [0, 1] {
                            add(mbit, queue, rise, loss, Traffic::Steady(light / mbit));
                        }
                    }
                }
            }
            for mbit in [20.0, 100.0, 310.0] {
                for every in [5.0, 15.0] {
                    for rise in [0, 1, 4] {
                        for loss in [0, 1, 2, 4, 5, 8] {
                            add(mbit, queue, rise, loss, Traffic::Pages(every));
                        }
                    }
                }
            }
        }
        if found {
            continue;
        }
        for mbit in SPEEDS {
            for queue in [50.0, 100.0, 300.0] {
                for rise in [0, 1] {
                    add(mbit, Some(queue), rise, 0, Traffic::Always);
                }
            }
        }
    }
    cases
}

/// 0.7 to 0.8 of a rate that the first climb goes through, from 10 Mbit/s on, or of the start.
const SPEEDS: [f64; 7] = [7.0, 7.5, 15.0, 30.0, 60.0, 120.0, 240.0];

/// The home line and a second one, with the scheduler.
#[derive(Debug, Clone, Copy)]
struct Pair {
    home: f64,
    /// As `Single::queue`.
    home_queue: Option<f64>,
    home_loss: usize,
    home_rise: usize,
    /// As `Home::turns`.
    home_turns: Option<(f64, f64)>,
    second: f64,
    second_queue: f64,
    second_loss: usize,
    second_turns: Option<(f64, f64)>,
    jitter: bool,
    capped: bool,
    joins: f64,
    /// TCP downloads. 0: `steady`.
    flows: usize,
    /// The flows bring a page of 2 MB each time so many seconds have passed. A trickle comes too.
    pages: Option<f64>,
    /// A share of the home line's speed, after full load until the time in s.
    steady: (f64, f64),
    /// As `Load::bursts`.
    bursts: Option<(f64, f64)>,
    limits: bool,
}

/// The most ordinary one: eight downloads over a good line and a phone.
const PAIR: Pair = Pair {
    home: HOME,
    home_queue: None,
    home_loss: 0,
    home_rise: 0,
    home_turns: None,
    second: PHONE,
    second_queue: 100.0,
    second_loss: 0,
    second_turns: None,
    jitter: true,
    capped: true,
    joins: 0.0,
    flows: 8,
    pages: None,
    steady: (0.0, 0.0),
    bursts: None,
    limits: true,
};

impl Case for Pair {
    fn group(&self) -> String {
        let line = if self.home_queue.is_some() { "queue" } else { "policer" };
        let second = if self.capped { "capped" } else { "second" };
        let limits = if self.limits { "limits" } else { "no limits" };
        let load = match (self.flows, self.pages, self.bursts) {
            (0, _, None) => "steady",
            (0, _, _) => "bursts",
            (_, None, _) => "downloads",
            _ => "pages",
        };
        let rise = match self.home_rise {
            0 => String::new(),
            rise => format!(", home {}", RISES[rise].0),
        };
        let loss = match (self.home_loss, self.second_loss) {
            (0, 0) => "no loss".into(),
            (home, 0) => format!("home {}", LOSSES[home].0),
            (_, second) => format!("second {}", LOSSES[second].0),
        };
        let turns = match (self.home_turns, self.second_turns) {
            (None, None) => "",
            (Some(_), _) => ", home turns",
            _ => ", second turns",
        };
        format!("{line} + {second}, {load}, {limits}, {loss}{turns}{rise}")
    }

    fn run<E: Estimator>(&self, i: usize) -> Got {
        let home = Home {
            speed: self.home,
            lost: LOSSES[self.home_loss].1,
            queue: self.home_queue,
            bucket: bucket(self.home),
            turns: self.home_turns,
            rise: RISES[self.home_rise].1,
            limits: self.limits,
        };
        let second = Phone {
            speed: self.second,
            rises: if self.jitter { &PHONE_RISES } else { &[0] },
            from: i * 10,
            joins: self.joins,
            capped: self.capped,
            turns: self.second_turns,
            queue: self.second_queue,
            lost: LOSSES[self.second_loss].1,
            ..JITTERY
        };
        let mut load = Load {
            bursts: self.bursts,
            ..steady(self.steady.0 * self.home, self.steady.1)
        };
        if let Some(every) = self.pages {
            load.mbit = TRICKLE;
            let part = 2e6 / LEN as f64 / self.flows as f64;
            load.pages = Some(Pages::new(every, part.ceil()));
            load.flows = (0..self.flows).map(|_| Cubic::done()).collect();
        } else {
            load.flows = flows(self.flows).flows;
        }
        // Light traffic says enough in less time.
        let seconds = if self.flows == 0 { 30.0 } else { 40.0 };
        let light = self.flows == 0 && self.steady.0 < 1.0;
        let got = run::<E>(load, home, &second, i as f64 * 32.5, 10.0, seconds);
        Got {
            total: got.home + got.phone,
            second: got.phone,
            queues: got.queues,
            waits: if light { got.waits.0 } else { 0.0 },
            longest: if light { got.waits.1 } else { 0.0 },
            page: got.page,
        }
    }

    fn offered(&self) -> f64 {
        let share = self.bursts.map_or(1.0, |(every, on)| on / every);
        if self.flows > 0 { f64::INFINITY } else { self.steady.0 * self.home * share }
    }

    fn keeps_off_the_phone(&self) -> bool {
        self.capped && self.flows == 0 && self.steady.0 < 1.0
    }

    fn overflows(&self) -> bool {
        self.capped && self.flows > 0 && self.pages.is_none()
    }
}

fn pairs() -> Vec<Pair> {
    let mut cases = Vec::new();
    // Lines and loads.
    for home in [20.0, 50.0, 100.0, 310.0, 500.0] {
        for home_queue in [None, Some(50.0), Some(100.0), Some(300.0), Some(500.0)] {
            for second in [20.0, 50.0] {
                for flows in [1, 8, 32] {
                    for i in 0..8 {
                        cases.push(Pair {
                            home,
                            home_queue,
                            second,
                            flows,
                            jitter: i & 1 == 0,
                            capped: i & 2 == 0,
                            limits: i & 4 == 0,
                            ..PAIR
                        });
                    }
                }
            }
        }
    }
    for home in [50.0, 310.0] {
        for home_queue in [None, Some(100.0)] {
            for i in 0..4 {
                let pair = Pair {
                    home,
                    home_queue,
                    capped: i & 1 == 0,
                    limits: i & 2 == 0,
                    ..PAIR
                };
                // Loss on either line.
                for loss in 1..LOSSES.len() {
                    cases.push(Pair {
                        home_loss: loss,
                        ..pair
                    });
                    cases.push(Pair {
                        second_loss: loss,
                        ..pair
                    });
                }
                // Lines that change at 15 s.
                for by in [2.0, 0.5, 0.2] {
                    cases.push(Pair {
                        home_turns: Some((15.0, by * home)),
                        ..pair
                    });
                    cases.push(Pair {
                        second_turns: Some((15.0, by * PHONE)),
                        ..pair
                    });
                }
                // Other second lines, and one that joins later.
                for second in [5.0, 10.0, 100.0] {
                    cases.push(Pair { second, ..pair });
                }
                for second_queue in [50.0, 300.0, 500.0] {
                    cases.push(Pair {
                        second_queue,
                        ..pair
                    });
                }
                cases.push(Pair { joins: 5.0, ..pair });
            }
        }
    }
    // Loads that the home line carries alone.
    for home in [20.0, 100.0, 310.0] {
        for home_queue in [None, Some(100.0)] {
            for home_loss in [0, 2, 4, 5, 6, 7] {
                for share in [0.05, 0.3, 0.6, 0.8] {
                    for i in 0..4 {
                        cases.push(Pair {
                            home,
                            home_queue,
                            home_loss,
                            flows: 0,
                            steady: (share, if i & 1 == 0 { 0.0 } else { 4.0 }),
                            limits: i & 2 == 0,
                            ..PAIR
                        });
                    }
                }
            }
        }
    }
    cases
}

/// What `pairs` leaves out: slow home lines, jitter and somebody else's queue on the home line,
/// pages after a trickle, bursts, and a second line that is faster than the home line.
fn more_pairs() -> Vec<Pair> {
    let mut cases = Vec::new();
    for i in 0..4 {
        let pair = Pair {
            capped: i & 1 == 0,
            limits: i & 2 == 0,
            ..PAIR
        };
        for home in [5.0, 10.0].into_iter().chain(SPEEDS) {
            for home_queue in [None, Some(50.0), Some(100.0), Some(300.0)] {
                for second in [20.0, 50.0] {
                    for flows in [1, 2, 8] {
                        cases.push(Pair {
                            home,
                            home_queue,
                            second,
                            flows,
                            ..pair
                        });
                    }
                }
            }
        }
        for home_queue in [None, Some(100.0)] {
            for home in [20.0, 50.0, 100.0, 310.0] {
                for home_rise in [1, 4, 5] {
                    for flows in [1, 8, 32] {
                        cases.push(Pair {
                            home,
                            home_queue,
                            home_rise,
                            flows,
                            ..pair
                        });
                    }
                    for (light, full_until) in [
                        (1.0, 0.0),
                        (3.0, 0.0),
                        (10.0, 0.0),
                        (30.0, 0.0),
                        (1.0, 4.0),
                        (3.0, 4.0),
                        (10.0, 4.0),
                        (30.0, 4.0),
                    ] {
                        if light <= 0.6 * home {
                            cases.push(Pair {
                                home,
                                home_queue,
                                home_rise,
                                flows: 0,
                                steady: (light / home, full_until),
                                ..pair
                            });
                        }
                    }
                }
            }
            for home in [20.0, 50.0, 100.0, 147.0, 310.0] {
                for home_loss in [0, 1, 4, 5, 8] {
                    for home_rise in [0, 4] {
                        for every in [5.0, 15.0] {
                            cases.push(Pair {
                                home,
                                home_queue,
                                home_loss,
                                home_rise,
                                flows: 6,
                                pages: Some(every),
                                steady: (0.0, if every > 10.0 { 0.0 } else { 4.0 }),
                                ..pair
                            });
                        }
                    }
                    for share in [0.5, 1.2] {
                        cases.push(Pair {
                            home,
                            home_queue,
                            home_loss,
                            flows: 0,
                            steady: (share, 0.0),
                            bursts: Some((3.0, 1.0)),
                            ..pair
                        });
                    }
                }
            }
        }
        for home in [10.0, 24.0, 50.0] {
            for by in [2.0, 4.0] {
                for flows in [1, 8, 32] {
                    for jitter in [false, true] {
                        cases.push(Pair {
                            home,
                            second: by * home,
                            jitter,
                            flows,
                            ..pair
                        });
                    }
                }
            }
        }
    }
    cases
}

/// Runs `one` for each of `0..count` on all processors.
fn on_all<T: std::marker::Send>(count: usize, one: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= count {
                        break;
                    }
                    let got = one(i);
                    done.lock().expect("no panic").push((i, got));
                }
            });
        }
    });
    let mut done = done.into_inner().expect("no panic");
    done.sort_by_key(|d| d.0);
    done.into_iter().map(|d| d.1).collect()
}

/// Prints the cases in which `DeliveryRate` is clearly worse, by group. Gives how many.
fn check<C: Case>(name: &str, cases: &[C]) -> usize {
    let found = on_all(cases.len(), |i| {
        let case = &cases[i];
        let both = |runs: std::ops::Range<usize>| {
            let before: Vec<Got> = runs.clone().map(|i| case.run::<PathRate>(i)).collect();
            let now: Vec<Got> = runs.map(|i| case.run::<DeliveryRate>(i)).collect();
            (Got::mean(&before), Got::mean(&now))
        };
        let first = both(0..FIRST);
        let judges = [C::worse, C::worse_at_times];
        let mut judges = judges.into_iter().filter(|worse| worse(case, &first.0, &first.1).is_some());
        let one = judges.next()?;
        let (before, now) = both(FIRST..FIRST + AGAIN);
        let kind = one(case, &before, &now);
        let kind = kind.or_else(|| judges.next()?(case, &before, &now))?;
        Some((kind, before, now))
    });
    let mut groups: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut by_kind: std::collections::BTreeMap<&str, usize> = Default::default();
    for (case, found) in cases.iter().zip(found) {
        if let Some((kind, before, now)) = found {
            *by_kind.entry(kind).or_default() += 1;
            let line = format!("{kind}: {case:?}\n      {before:.1?}\n      {now:.1?}");
            groups.entry(case.group()).or_default().push(line);
        }
    }
    for (group, lines) in &groups {
        eprintln!("{group}: {}", lines.len());
        for line in lines {
            eprintln!("    {line}");
        }
    }
    let worse = by_kind.values().sum();
    eprintln!("== {name}: {worse} of {} worse {by_kind:?}", cases.len());
    worse
}

#[test]
#[ignore = "prints a table, some minutes with --release"]
fn delivery_is_not_worse_than_path_rate() {
    let worse = check("one path", &singles()) + check("two paths", &pairs());
    let more = check("more, one path", &more_singles()) + check("more, two paths", &more_pairs());
    eprintln!("== {worse} and {more} worse in all");
}
