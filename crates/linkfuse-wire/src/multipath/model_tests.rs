//! A model of downloads through the server's scheduler over a home line and a phone with a
//! data cap. The home line is a policer, as measured on a real fibre line: it keeps no queue,
//! lets bursts through while its bucket lasts, and drops the rest.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::rate::ReportInterval;
use super::scheduler::{PathView, Scheduler, Send};
use crate::frame::Flags;

/// The bytes of each packet.
const LEN: usize = 1400;

/// The round-trip time without any queue, in ms.
const RTT: f64 = 19.0;

/// The length of a model step, in ms.
const STEP: f64 = 0.25;

/// The home line's speed, in Mbit/s.
const HOME: f64 = 310.0;

/// The phone's speed, in Mbit/s.
const PHONE: f64 = 50.0;

/// When the reports come, in ms within each 400 ms: about every 100 ms, but unevenly.
const REPORTS: [f64; 4] = [100.0, 190.0, 310.0, 399.75];

/// The delay of a phone on mobile data above its lowest, in microseconds: 120 reports in a row,
/// measured on a real phone while it was idle. There was no queue, only jitter.
pub(super) const PHONE_RISES: [u32; 120] = [
    22_046, 16_159, 1_966, 6_289, 0, 43_868, 4_404, 489, 13_043, 11_185, 10_594, 13_053, 51_621,
    38_787, 6_900, 14_663, 14_587, 4_768, 2_553, 4_542, 23_396, 5_141, 9_370, 16_671, 1_124, 399,
    3_499, 4_678, 6_099, 5_389, 715, 2_378, 3_002, 6_793, 1_027, 2_782, 9_392, 8_207, 2_372, 5_167,
    10_088, 6_634, 3_616, 6_331, 866, 2_063, 2_081, 538, 5_038, 813, 13_727, 5_830, 4_964, 0,
    10_731, 4_119, 3_675, 1_737, 11_478, 2_598, 11_694, 2_887, 2_252, 349, 2_345, 1_296, 896,
    1_064, 916, 1_070, 1_528, 1_103, 1_171, 1_005, 1_330, 1_144, 1_103, 4_161, 10_952, 9_392,
    1_096, 1_685, 1_068, 8_488, 1_214, 10_035, 1_733, 1_334, 4_852, 1_952, 4_455, 958, 8_335,
    1_069, 9_152, 1_068, 1_729, 22_845, 4_937, 1_422, 170, 517, 11_708, 2_814, 1_739, 10_536,
    9_706, 1_704, 5_834, 11_140, 606, 2_313, 9_859, 985, 601, 5_089, 210, 8_190, 898, 1_437,
];

/// `mbit` Mbit/s in bytes per ms.
fn bytes_per_ms(mbit: f64) -> f64 {
    mbit * 125.0
}

/// What a line did with one packet.
struct Passed {
    /// When it left the line, in ms.
    at: f64,
    lost: bool,
    /// The queue it found, in ms.
    queue: f64,
}

/// What limits a line.
enum Limit {
    /// A policer: what its bucket (bytes, of `size`) has no room for is dropped, with no queue.
    Policer { bucket: f64, size: f64, filled: f64 },
    /// A queue of at most this many ms.
    Queue(f64),
}

struct Line {
    /// Bytes per ms.
    speed: f64,
    /// When the line has sent all it took, in ms.
    free: f64,
    limit: Limit,
}

impl Line {
    fn policer(mbit: f64, bucket: f64) -> Line {
        Line {
            speed: bytes_per_ms(mbit),
            free: 0.0,
            limit: Limit::Policer {
                bucket,
                size: bucket,
                filled: 0.0,
            },
        }
    }

    fn queue(mbit: f64, ms: f64) -> Line {
        Line {
            speed: bytes_per_ms(mbit),
            free: 0.0,
            limit: Limit::Queue(ms),
        }
    }

    fn pass(&mut self, now: f64) -> Passed {
        let len = LEN as f64;
        let queue = (self.free - now).max(0.0);
        let (lost, wire) = match &mut self.limit {
            Limit::Policer {
                bucket,
                size,
                filled,
            } => {
                *bucket = (*bucket + (now - *filled) * self.speed).min(*size);
                *filled = now;
                let lost = *bucket < len;
                if !lost {
                    *bucket -= len;
                }
                // The wire itself runs at 1 Gbit/s.
                (lost, bytes_per_ms(1000.0))
            }
            Limit::Queue(most) => (queue > *most, self.speed),
        };
        if !lost {
            self.free = self.free.max(now) + len / wire;
        }
        Passed {
            at: self.free.max(now),
            lost,
            queue,
        }
    }
}

/// A TCP download with cubic congestion control, in packets.
struct Cubic {
    window: f64,
    flying: f64,
    /// The window at the last loss.
    before: f64,
    /// The window Reno would have, the lowest cubic uses.
    reno: f64,
    slow_start: bool,
    /// When the window was cut last.
    cut: f64,
    /// Losses until then belong to the last cut.
    recover: f64,
}

impl Cubic {
    fn new() -> Cubic {
        Cubic {
            window: 10.0,
            flying: 0.0,
            before: 0.0,
            reno: 0.0,
            slow_start: true,
            cut: 0.0,
            recover: 0.0,
        }
    }

    /// The sender learns of one packet: it arrived after `queue` ms of waiting, or was lost.
    fn on_ack(&mut self, lost: bool, queue: f64, now: f64) {
        self.flying -= 1.0;
        if lost {
            if now > self.recover {
                self.before = self.window;
                self.window = (self.window * 0.7).max(2.0);
                self.reno = self.window;
                self.slow_start = false;
                self.cut = now;
                self.recover = now + 2.0 * RTT;
            }
        } else if self.slow_start {
            self.window += 1.0;
            if queue > 4.0 {
                // HyStart: the delay rose.
                self.slow_start = false;
                self.before = self.window;
                self.reno = self.window;
                self.cut = now;
            }
        } else if now > self.recover {
            let k = (self.before * 0.3 / 0.4).cbrt();
            let target = 0.4 * ((now - self.cut) / 1000.0 - k).powi(3) + self.before;
            self.reno += 0.529 / self.window;
            self.window = self
                .window
                .max(target.min(self.window * 1.5))
                .max(self.reno);
        }
    }
}

/// What the server has to send.
enum Load {
    Downloads(Vec<Cubic>),
    /// A steady stream, in Mbit/s, and the bytes of it that are due.
    Steady(f64, f64),
}

/// The model's packets on their way back to the sender: when, whose, lost, the wait.
type Acks = VecDeque<(f64, usize, bool, f64)>;

/// What the two lines carried after the warm-up, in Mbit/s.
#[derive(Debug)]
struct Carried {
    home: f64,
    phone: f64,
}

/// The second line: a phone with a data cap.
struct Phone {
    /// Mbit/s.
    speed: f64,
    /// From the server to the PC without a queue, in ms.
    one_way: f64,
    /// What the line adds to the delay of every packet in each report interval, in turn, in
    /// microseconds.
    rises: &'static [u32],
    /// Where in `rises` the run starts.
    from: usize,
    /// When the phone joins, in s. Before that the home line runs alone.
    joins: f64,
}

/// A phone with a quiet line.
const QUIET: Phone = Phone {
    speed: PHONE,
    one_way: RTT / 2.0,
    rises: &[0],
    from: 0,
    joins: 0.0,
};

/// A phone as measured. It joins a home line that is already full.
const JITTERY: Phone = Phone {
    speed: 30.0,
    one_way: 15.0,
    rises: &PHONE_RISES,
    from: 0,
    joins: 5.0,
};

/// Sends `load` for `seconds` over both lines, the limits on, as the server does.
fn run(mut load: Load, phone: &Phone, warm_up: f64, seconds: f64) -> Carried {
    let t0 = Instant::now();
    let at = |ms: f64| t0 + Duration::from_nanos((ms * 1e6) as u64);
    let view = |path, capped| PathView {
        path,
        alive: true,
        srtt: None,
        base_rtt: None,
        capped,
        extra_ok: true,
        copies: false,
        copies_only: false,
    };
    let mut scheduler = Scheduler::new(true);
    scheduler.set_limits(true);
    scheduler.set_paths(Some(0), &[view(0, false)], t0);
    let mut joined = false;
    let mut lines = [Line::policer(HOME, 20e6), Line::queue(phone.speed, 50.0)];
    // Per line, and one for what the server's own queue dropped.
    let mut acks: [Acks; 3] = Default::default();
    // Per line: what is on its way to the PC, and what its next report says.
    let mut arriving: [VecDeque<(usize, Passed)>; 2] = Default::default();
    let mut reports = [(0u32, 0u32, f64::MAX); 2];
    let one_way = [RTT / 2.0, phone.one_way];
    // The phone's jitter in the report interval that runs, in ms. The measured values are the
    // lowest delay of each report, so one interval has one value.
    let rise = |i: usize| f64::from(phone.rises[i % phone.rises.len()]) / 1000.0;
    let mut interval = phone.from;
    // Reports on their way back to the server: when they come, the line, what they say.
    let mut coming: VecDeque<(f64, u8, ReportInterval)> = VecDeque::new();
    let mut carried = [0.0f64; 2];
    for i in 0..(seconds * 1000.0 / STEP) as u64 {
        let now = i as f64 * STEP;
        if let Load::Downloads(flows) = &mut load {
            for queue in &mut acks {
                while let Some((_, id, lost, wait)) = queue.pop_front_if(|a| a.0 <= now) {
                    flows[id].on_ack(lost, wait, now);
                }
            }
        }
        let mut send = |id: usize| {
            let mut packet = vec![0u8; LEN];
            packet[0] = 0x45;
            packet[1] = id as u8;
            if !scheduler.enqueue(packet, Flags::BONDED, at(now)) {
                acks[2].push_back((now + RTT, id, true, 0.0));
            }
        };
        match &mut load {
            Load::Downloads(flows) => {
                for (id, flow) in flows.iter_mut().enumerate() {
                    while flow.flying + 1.0 <= flow.window {
                        flow.flying += 1.0;
                        send(id);
                    }
                }
            }
            Load::Steady(mbit, due) => {
                *due += bytes_per_ms(*mbit) * STEP;
                while *due >= LEN as f64 {
                    *due -= LEN as f64;
                    send(0);
                }
            }
        }
        while let Some((packet, _, send)) = scheduler.dequeue(at(now)) {
            let Send::One(path) = send else {
                panic!("a bonded packet goes on one path");
            };
            let line = usize::from(path);
            let passed = lines[line].pass(now);
            if !passed.lost && now >= warm_up * 1000.0 {
                carried[line] += LEN as f64;
            }
            arriving[line].push_back((usize::from(packet[1]), passed));
        }
        if !joined && now >= phone.joins * 1000.0 {
            joined = true;
            scheduler.set_paths(Some(0), &[view(0, false), view(1, true)], at(now));
        }
        while let Some((_, path, report)) = coming.pop_front_if(|r| r.0 <= now) {
            scheduler.on_report(path, &report, at(now));
        }
        let report_now = REPORTS.contains(&(now % 400.0));
        for line in 0..2 {
            let (packets, lost, queue) = &mut reports[line];
            let jitter = if line == 1 { rise(interval) } else { 0.0 };
            while let Some((id, p)) =
                arriving[line].pop_front_if(|(_, p)| p.at + one_way[line] + jitter <= now)
            {
                let queue_now = p.queue + jitter;
                acks[line].push_back((now + RTT / 2.0, id, p.lost, queue_now));
                if p.lost {
                    *lost += 1;
                } else {
                    *packets += 1;
                    *queue = queue.min(queue_now);
                }
            }
            if report_now {
                // A keep-alive goes over every path all the time.
                let rise = if *packets > 0 { *queue } else { jitter };
                let report = ReportInterval {
                    bytes: u64::from(*packets) * LEN as u64 + 48,
                    packets: *packets + 1,
                    lost: *lost,
                    owd_rise_us: (rise * 1000.0) as u32,
                    span: None,
                };
                coming.push_back((now + RTT / 2.0, line as u8, report));
                reports[line] = (0, 0, f64::MAX);
            }
        }
        interval += usize::from(report_now);
    }
    let mbit = |bytes: f64| bytes * 8.0 / 1e6 / (seconds - warm_up);
    Carried {
        home: mbit(carried[0]),
        phone: mbit(carried[1]),
    }
}

/// What 12 runs of 8 downloads carried on average, each measured from 10 s on until `seconds`.
/// One run says little: how it starts changes how much the phone gets. `phone` gives the phone
/// of run 0 to 11.
fn mean_of_starts(phone: impl Fn(usize) -> Phone + Sync, seconds: f64) -> Carried {
    let one = |i| {
        let flows = (0..8).map(|_| Cubic::new()).collect();
        run(Load::Downloads(flows), &phone(i), 10.0, seconds)
    };
    let all: Vec<Carried> = std::thread::scope(|s| {
        let runs: Vec<_> = (0..12).map(|i| s.spawn(move || one(i))).collect();
        runs.into_iter().map(|r| r.join().expect("a run")).collect()
    });
    eprintln!("{all:?}");
    let mean = |of: fn(&Carried) -> f64| all.iter().map(of).sum::<f64>() / all.len() as f64;
    Carried {
        home: mean(|c| c.home),
        phone: mean(|c| c.phone),
    }
}

#[test]
fn a_full_policed_line_overflows_to_the_phone() {
    // The phone joins at 0 to 1.1 s.
    let phone = |i| Phone {
        joins: i as f64 * 0.1,
        ..QUIET
    };
    let got = mean_of_starts(phone, 25.0);
    assert!(got.home >= 0.95 * HOME, "{got:?}");
    assert!(got.phone >= 10.0, "{got:?}");
}

#[test]
fn a_policed_line_that_is_not_full_keeps_the_phone_out() {
    let got = run(Load::Steady(80.0, 0.0), &QUIET, 3.0, 13.0);
    assert!((79.0..81.0).contains(&got.home), "{got:?}");
    assert_eq!(got.phone, 0.0, "{got:?}");
}

#[test]
fn a_phone_with_jitter_still_takes_what_the_home_line_cannot() {
    // The jitter starts at another place each time.
    let phone = |i| Phone {
        from: i * 10,
        ..JITTERY
    };
    let got = mean_of_starts(phone, 40.0);
    assert!(got.home >= 0.95 * HOME, "{got:?}");
    assert!(got.phone >= 10.0, "{got:?}");
}
