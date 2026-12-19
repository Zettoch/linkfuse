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

/// Sends `load` for `seconds` over both lines, the limits on, as the server does.
fn run(mut load: Load, warm_up: f64, seconds: f64) -> Carried {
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
    scheduler.set_paths(Some(0), &[view(0, false), view(1, true)], t0);
    let mut lines = [Line::policer(HOME, 20e6), Line::queue(PHONE, 50.0)];
    // Per line, and one for what the server's own queue dropped.
    let mut acks: [Acks; 3] = Default::default();
    // Per line: what is on its way to the PC, and what its next report says.
    let mut arriving: [VecDeque<Passed>; 2] = Default::default();
    let mut reports = [(0u32, 0u32, f64::MAX); 2];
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
            let id = usize::from(packet[1]);
            acks[line].push_back((passed.at + RTT, id, passed.lost, passed.queue));
            arriving[line].push_back(passed);
        }
        let report_now = REPORTS.contains(&(now % 400.0));
        for line in 0..2 {
            let (packets, lost, queue) = &mut reports[line];
            while let Some(p) = arriving[line].pop_front_if(|p| p.at + RTT / 2.0 <= now) {
                if p.lost {
                    *lost += 1;
                } else {
                    *packets += 1;
                    *queue = queue.min(p.queue);
                }
            }
            if report_now && *packets + *lost > 0 {
                let report = ReportInterval {
                    bytes: u64::from(*packets) * LEN as u64,
                    packets: *packets,
                    lost: *lost,
                    owd_rise_us: if *packets > 0 {
                        (*queue * 1000.0) as u32
                    } else {
                        0
                    },
                };
                scheduler.on_report(line as u8, &report, at(now));
                reports[line] = (0, 0, f64::MAX);
            }
        }
    }
    let mbit = |bytes: f64| bytes * 8.0 / 1e6 / (seconds - warm_up);
    Carried {
        home: mbit(carried[0]),
        phone: mbit(carried[1]),
    }
}

#[test]
fn a_full_policed_line_overflows_to_the_phone() {
    let flows = (0..8).map(|_| Cubic::new()).collect();
    let got = run(Load::Downloads(flows), 10.0, 25.0);
    assert!(got.home >= 0.95 * HOME, "{got:?}");
    assert!(got.phone >= 10.0, "{got:?}");
}

#[test]
fn a_policed_line_that_is_not_full_keeps_the_phone_out() {
    let got = run(Load::Steady(80.0, 0.0), 3.0, 13.0);
    assert!((79.0..81.0).contains(&got.home), "{got:?}");
    assert_eq!(got.phone, 0.0, "{got:?}");
}
