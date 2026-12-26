//! A model of downloads through the server's scheduler over a home line and a phone with a
//! data cap. The home line is a policer, as measured on a real fibre line: it keeps no queue,
//! lets bursts through while its bucket lasts, and drops the rest.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::delivery::DeliveryRate;
use super::limit::DelayLimit;
use super::rate::{PathRate, ReportInterval};
use super::scheduler::{Class, PathView, Scheduler, Send};
use crate::frame::{Flags, HEADER_LEN};
use crate::session::TAG_LEN;

mod grid;

/// The bytes of each packet, as both ends count it.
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

/// An estimator of a line's speed, so that the models can run with either.
trait Estimator {
    /// What the scheduler needs to use it (`Scheduler::set_timed`).
    const TIMED: bool;
    fn new() -> Self;
    fn on_sent(&mut self, bytes: usize, now: Instant);
    fn on_report_limited(&mut self, r: &ReportInterval, limit_bps: Option<u64>, now: Instant);
    fn rate_bps(&self) -> u64;
}

impl Estimator for PathRate {
    const TIMED: bool = false;
    fn new() -> PathRate {
        PathRate::new()
    }
    fn on_sent(&mut self, bytes: usize, now: Instant) {
        self.on_sent(bytes, now);
    }
    fn on_report_limited(&mut self, r: &ReportInterval, limit_bps: Option<u64>, now: Instant) {
        self.on_report_limited(r, limit_bps, now);
    }
    fn rate_bps(&self) -> u64 {
        self.rate_bps()
    }
}

impl Estimator for DeliveryRate {
    const TIMED: bool = true;
    fn new() -> DeliveryRate {
        DeliveryRate::new()
    }
    fn on_sent(&mut self, bytes: usize, now: Instant) {
        self.on_sent(bytes, now);
    }
    fn on_report_limited(&mut self, r: &ReportInterval, limit_bps: Option<u64>, now: Instant) {
        self.on_report_limited(r, limit_bps, now);
    }
    fn rate_bps(&self) -> u64 {
        self.rate_bps()
    }
}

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
    /// The share of the packets that is lost by chance.
    random: f64,
    /// The state of the random numbers.
    seed: u64,
    /// Nothing gets through.
    down: bool,
}

impl Line {
    fn with_random_loss(self, share: f64, seed: u64) -> Line {
        Line {
            random: share,
            seed,
            ..self
        }
    }

    /// The next random number, from 0 to 1 (splitmix64).
    fn next_random(&mut self) -> f64 {
        self.seed = self.seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) as f64 / u64::MAX as f64
    }

    fn policer(mbit: f64, bucket: f64) -> Line {
        Line {
            speed: bytes_per_ms(mbit),
            free: 0.0,
            limit: Limit::Policer {
                bucket,
                size: bucket,
                filled: 0.0,
            },
            random: 0.0,
            seed: 0,
            down: false,
        }
    }

    fn queue(mbit: f64, ms: f64) -> Line {
        Line {
            speed: bytes_per_ms(mbit),
            free: 0.0,
            limit: Limit::Queue(ms),
            random: 0.0,
            seed: 0,
            down: false,
        }
    }

    fn pass(&mut self, now: f64) -> Passed {
        let len = LEN as f64;
        let queue = (self.free - now).max(0.0);
        if self.down || (self.random > 0.0 && self.next_random() < self.random) {
            return Passed {
                at: self.free.max(now),
                lost: true,
                queue,
            };
        }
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
    /// The packets that have still to arrive.
    left: f64,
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
            left: f64::INFINITY,
        }
    }

    /// Nothing to send.
    fn done() -> Cubic {
        Cubic {
            left: 0.0,
            ..Cubic::new()
        }
    }

    /// The sender learns of one packet: it arrived after `queue` ms of waiting, or was lost.
    fn on_ack(&mut self, lost: bool, queue: f64, now: f64) {
        self.flying -= 1.0;
        self.left -= f64::from(u8::from(!lost));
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

/// What the server has to send: downloads, and a stream.
#[derive(Default)]
struct Load {
    /// Downloads without an end, or those of the pages.
    flows: Vec<Cubic>,
    pages: Option<Pages>,
    /// The stream, in Mbit/s.
    mbit: f64,
    /// Until this time in s the stream is more than any line of the models carries.
    full_until: f64,
    /// It runs only for the second time of each first one, in s. Between them there is a trickle.
    bursts: Option<(f64, f64)>,
    /// The bytes of the stream that are due.
    due: f64,
}

/// What is sent between bursts and between pages, in Mbit/s.
const TRICKLE: f64 = 0.2;

/// Web pages one after the other: every flow brings a part of each.
struct Pages {
    /// The time from one page to the next, in s. The first one starts after it.
    every: f64,
    /// The packets of each part.
    part: f64,
    /// When the last one began, in s.
    began: f64,
    loading: bool,
    /// How long each one took, in ms, with the time in s when it began.
    took: Vec<(f64, f64)>,
}

impl Pages {
    fn new(every: f64, part: f64) -> Pages {
        Pages {
            every,
            part,
            began: 0.0,
            loading: false,
            took: Vec::new(),
        }
    }
}

impl Load {
    /// The stream's speed at a time in s, in Mbit/s.
    fn stream(&self, s: f64) -> f64 {
        if s < self.full_until {
            return 600.0;
        }
        match self.bursts {
            Some((every, on)) if s % every >= on => TRICKLE,
            _ => self.mbit,
        }
    }

    /// Ends a page that is there, and starts the next one when it is due.
    fn turn_pages(&mut self, s: f64) {
        let Some(pages) = &mut self.pages else {
            return;
        };
        if pages.loading && self.flows.iter().all(|flow| flow.left <= 0.0) {
            pages.loading = false;
            pages.took.push((pages.began, (s - pages.began) * 1000.0));
        }
        if !pages.loading && s >= pages.began + pages.every {
            (pages.loading, pages.began) = (true, s);
            for flow in &mut self.flows {
                *flow = Cubic {
                    left: pages.part,
                    ..Cubic::new()
                };
            }
        }
    }
}

/// The `packet[1]` of the stream's packets.
const STREAM: usize = 255;

/// The model's packets on their way back to the sender: when, whose, lost, the wait.
type Acks = VecDeque<(f64, usize, bool, f64)>;

/// What the two lines carried after the warm-up, in Mbit/s.
#[derive(Debug, Default)]
struct Carried {
    home: f64,
    phone: f64,
    /// The mean queue that the packets found on each line, in ms.
    queues: [f64; 2],
    /// What the home line delivered in each 100 ms, from the start on, in Mbit/s.
    home_steps: Vec<f64>,
    /// How long the stream's packets waited for a path: the mean and the longest, in ms.
    waits: (f64, f64),
    /// The mean time a page took, in ms.
    page: f64,
}

/// The second line: a phone, with a data cap or without.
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
    /// It has a data cap: it carries only overflow.
    capped: bool,
    /// Its speed changes: at this time in s, to this in Mbit/s.
    turns: Option<(f64, f64)>,
    /// The longest queue it keeps, in ms.
    queue: f64,
    /// The share of the packets that is lost at a time in ms.
    lost: fn(f64) -> f64,
}

/// A phone with a quiet line.
const QUIET: Phone = Phone {
    speed: PHONE,
    one_way: RTT / 2.0,
    rises: &[0],
    from: 0,
    joins: 0.0,
    capped: true,
    turns: None,
    queue: 50.0,
    lost: |_| 0.0,
};

/// A phone as measured. It joins a home line that is already full.
const JITTERY: Phone = Phone {
    speed: 30.0,
    one_way: 15.0,
    rises: &PHONE_RISES,
    from: 0,
    joins: 5.0,
    capped: true,
    turns: None,
    queue: 50.0,
    lost: |_| 0.0,
};

/// The PC's end of a line: what its next report says.
struct Receiver {
    packets: u32,
    lost: u32,
    /// The lowest delay of the packets, in ms.
    queue: f64,
    /// When the last packet came.
    last: f64,
    /// The last packet of the report before.
    before: Option<f64>,
}

impl Receiver {
    fn new() -> Receiver {
        Receiver {
            packets: 0,
            lost: 0,
            queue: f64::MAX,
            last: 0.0,
            before: None,
        }
    }

    /// A packet came, or was lost, at `at`, with a delay of `queue` ms.
    fn take(&mut self, lost: bool, at: f64, queue: f64) {
        if lost {
            self.lost += 1;
        } else {
            self.packets += 1;
            self.queue = self.queue.min(queue);
            self.last = self.last.max(at);
        }
    }

    /// The report at `now`. Without a packet the delay is `idle` ms. A keep-alive goes over
    /// every path all the time.
    fn report(&mut self, now: f64, idle: f64) -> ReportInterval {
        let some = self.packets > 0;
        let last = if some { self.last } else { now };
        let span = self.before.map(|before| (last - before) * 1000.0);
        let rise = if some { self.queue } else { idle };
        let report = ReportInterval {
            bytes: u64::from(self.packets) * LEN as u64 + 48,
            packets: self.packets + 1,
            lost: self.lost,
            owd_rise_us: (rise * 1000.0) as u32,
            span: span
                .filter(|&us| us >= 1.0)
                .map(|us| Duration::from_micros(us as u64)),
        };
        *self = Receiver {
            before: Some(last),
            ..Receiver::new()
        };
        report
    }
}

/// The home line.
struct Home {
    /// Mbit/s.
    speed: f64,
    /// The share of the packets that is lost at a time in ms.
    lost: fn(f64) -> f64,
    /// The longest queue it keeps, in ms. `None`: it is a policer.
    queue: Option<f64>,
    /// What a policer lets through at once, in bytes.
    bucket: f64,
    /// Its speed changes, as `Phone::turns`.
    turns: Option<(f64, f64)>,
    /// What the line adds to the delay of every packet at a time in s, in ms.
    rise: fn(f64) -> f64,
    /// The server has the delay limits on.
    limits: bool,
}

impl From<f64> for Home {
    /// A policed home line that loses only what is too much.
    fn from(speed: f64) -> Home {
        Home {
            speed,
            lost: |_| 0.0,
            queue: None,
            bucket: 20e6,
            turns: None,
            rise: |_| 0.0,
            limits: true,
        }
    }
}

/// Sends `load` for `seconds` over both lines, as the server does. The reports start `phase` ms
/// into their pattern.
fn run<E: Estimator>(
    mut load: Load,
    home: impl Into<Home>,
    phone: &Phone,
    phase: f64,
    warm_up: f64,
    seconds: f64,
) -> Carried {
    let home = home.into();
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
    let mut scheduler = Scheduler::new(home.limits);
    scheduler.set_limits(home.limits);
    scheduler.set_timed(E::TIMED);
    // Timed, both ends count the whole datagram.
    let inner = LEN - if E::TIMED { HEADER_LEN + TAG_LEN } else { 0 };
    scheduler.set_paths(Some(0), &[view(0, false)], t0);
    let mut joined = false;
    let first = match home.queue {
        Some(ms) => Line::queue(home.speed, ms),
        None => Line::policer(home.speed, home.bucket),
    };
    let mut lines = [first, Line::queue(phone.speed, phone.queue)];
    // Per line, and one for what the server's own queue dropped.
    let mut acks: [Acks; 3] = Default::default();
    // Per line: what is on its way to the PC, and what its next report says.
    let mut arriving: [VecDeque<(usize, Passed)>; 2] = Default::default();
    let mut receivers = [Receiver::new(), Receiver::new()];
    let one_way = [RTT / 2.0, phone.one_way];
    // The phone's jitter in the report interval that runs, in ms. The measured values are the
    // lowest delay of each report, so one interval has one value.
    let rise = |i: usize| f64::from(phone.rises[i % phone.rises.len()]) / 1000.0;
    let mut interval = phone.from;
    // Reports on their way back to the server: when they come, the line, what they say.
    let mut coming: VecDeque<(f64, u8, ReportInterval)> = VecDeque::new();
    let mut carried = [0.0f64; 2];
    // Per line: the packets after the warm-up, and the sum of the queues they found.
    let mut queues = [(0.0f64, 0.0f64); 2];
    let mut home_steps = vec![0.0; (seconds * 10.0) as usize + 1];
    // Of the stream after the warm-up: the packets, their waits and the longest one.
    let mut waits = (0.0f64, 0.0f64, 0.0f64);
    for i in 0..(seconds * 1000.0 / STEP) as u64 {
        let now = i as f64 * STEP;
        let time = at(now);
        lines[0].random = (home.lost)(now);
        lines[1].random = (phone.lost)(now);
        for (line, turns) in lines.iter_mut().zip([home.turns, phone.turns]) {
            if let Some((from, speed)) = turns
                && now >= from * 1000.0
            {
                line.speed = bytes_per_ms(speed);
            }
        }
        for queue in &mut acks {
            while let Some((_, id, lost, wait)) = queue.pop_front_if(|a| a.0 <= now) {
                if let Some(flow) = load.flows.get_mut(id) {
                    flow.on_ack(lost, wait, now);
                }
            }
        }
        load.turn_pages(now / 1000.0);
        let mut send = |id: usize| {
            let mut packet = vec![0u8; inner];
            packet[0] = 0x45;
            packet[1] = id as u8;
            packet[100..108].copy_from_slice(&now.to_le_bytes());
            if !scheduler.enqueue(packet, Flags::BONDED, time) {
                acks[2].push_back((now + RTT, id, true, 0.0));
            }
        };
        load.due += bytes_per_ms(load.stream(now / 1000.0)) * STEP;
        while load.due >= LEN as f64 {
            load.due -= LEN as f64;
            send(STREAM);
        }
        for (id, flow) in load.flows.iter_mut().enumerate() {
            while flow.flying + 1.0 <= flow.window.min(flow.left) {
                flow.flying += 1.0;
                send(id);
            }
        }
        while let Some((packet, _, send)) = scheduler.dequeue(time) {
            let Send::One(path) = send else {
                panic!("a bonded packet goes on one path");
            };
            let line = usize::from(path);
            if now >= warm_up * 1000.0 && usize::from(packet[1]) == STREAM {
                let came = packet[100..108].try_into().expect("8 bytes");
                let wait = now - f64::from_le_bytes(came);
                waits = (waits.0 + 1.0, waits.1 + wait, waits.2.max(wait));
            }
            let passed = lines[line].pass(now);
            if now >= warm_up * 1000.0 {
                queues[line].0 += 1.0;
                queues[line].1 += passed.queue;
            }
            if !passed.lost {
                if now >= warm_up * 1000.0 {
                    carried[line] += LEN as f64;
                }
                if line == 0 {
                    home_steps[(now / 100.0) as usize] += LEN as f64 * 8.0 / 1e5;
                }
            }
            arriving[line].push_back((usize::from(packet[1]), passed));
        }
        if !joined && now >= phone.joins * 1000.0 {
            joined = true;
            scheduler.set_paths(Some(0), &[view(0, false), view(1, phone.capped)], time);
        }
        while let Some((_, path, report)) = coming.pop_front_if(|r| r.0 <= now) {
            scheduler.on_report(path, &report, time);
        }
        let report_now = REPORTS.contains(&((now + phase) % 400.0));
        for line in 0..2 {
            let jitter = match line {
                0 => (home.rise)(now / 1000.0),
                _ => rise(interval),
            };
            while let Some((id, p)) =
                arriving[line].pop_front_if(|(_, p)| p.at + one_way[line] + jitter <= now)
            {
                let queue_now = p.queue + jitter;
                acks[line].push_back((now + RTT / 2.0, id, p.lost, queue_now));
                // When the jitter falls, packets come together at the start of the step.
                let came = (p.at + one_way[line] + jitter).max(now - STEP);
                receivers[line].take(p.lost, came, queue_now);
            }
            if report_now {
                let report = receivers[line].report(now, jitter);
                coming.push_back((now + RTT / 2.0, line as u8, report));
            }
        }
        interval += usize::from(report_now);
    }
    let mbit = |bytes: f64| bytes * 8.0 / 1e6 / (seconds - warm_up);
    let mut took = Vec::new();
    if let Some(pages) = load.pages {
        took = pages.took;
        if pages.loading {
            took.push((pages.began, (seconds - pages.began) * 1000.0));
        }
        took.retain(|page| page.0 >= warm_up);
    }
    Carried {
        home: mbit(carried[0]),
        phone: mbit(carried[1]),
        queues: queues.map(|(packets, sum)| sum / packets.max(1.0)),
        home_steps,
        waits: (waits.1 / waits.0.max(1.0), waits.2),
        page: took.iter().map(|page| page.1).sum::<f64>() / took.len().max(1) as f64,
    }
}

/// What `one` gives for each of `0..runs`, each on its own thread.
fn each<T: std::marker::Send>(runs: usize, one: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let one = &one;
    std::thread::scope(|s| {
        let runs: Vec<_> = (0..runs).map(|i| s.spawn(move || one(i))).collect();
        runs.into_iter().map(|r| r.join().expect("a run")).collect()
    })
}

fn mean<T>(of: &[T], value: impl Fn(&T) -> f64) -> f64 {
    of.iter().map(value).sum::<f64>() / of.len() as f64
}

/// Eight downloads.
fn downloads() -> Load {
    flows(8)
}

fn flows(count: usize) -> Load {
    Load {
        flows: (0..count).map(|_| Cubic::new()).collect(),
        ..Load::default()
    }
}

/// What 12 runs of 8 downloads carried on average, each measured from 10 s on until `seconds`.
/// One run says little: how it starts changes how much the phone gets. `phone` gives the phone
/// of run 0 to 11.
fn mean_of_starts<E: Estimator>(phone: impl Fn(usize) -> Phone + Sync, seconds: f64) -> Carried {
    let all = each(12, |i| {
        run::<E>(downloads(), HOME, &phone(i), 0.0, 10.0, seconds)
    });
    for c in &all {
        eprintln!("home {:.1}, phone {:.1}", c.home, c.phone);
    }
    Carried {
        home: mean(&all, |c| c.home),
        phone: mean(&all, |c| c.phone),
        queues: [0, 1].map(|line| mean(&all, |c| c.queues[line])),
        ..Carried::default()
    }
}

#[test]
fn a_full_policed_line_overflows_to_the_phone() {
    // The phone joins at 0 to 1.1 s.
    let phone = |i| Phone {
        joins: i as f64 * 0.1,
        ..QUIET
    };
    let got = mean_of_starts::<PathRate>(phone, 25.0);
    assert!(got.home >= 0.95 * HOME, "{got:?}");
    assert!(got.phone >= 10.0, "{got:?}");
}

/// A steady stream of `mbit` Mbit/s, after full load until `full_until` s.
fn steady(mbit: f64, full_until: f64) -> Load {
    Load {
        mbit,
        full_until,
        ..Load::default()
    }
}

#[test]
fn a_policed_line_that_is_not_full_keeps_the_phone_out() {
    let got = run::<PathRate>(steady(80.0, 0.0), HOME, &QUIET, 0.0, 3.0, 13.0);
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
    let got = mean_of_starts::<PathRate>(phone, 40.0);
    assert!(got.home >= 0.95 * HOME, "{got:?}");
    assert!(got.phone >= 10.0, "{got:?}");
}

// From here on: the models of `DeliveryRate`. Each case is a function that runs with either
// estimator; `both_estimators` prints what they give.

/// The start phases a mean is taken over. One run says little, and four still differ by several
/// Mbit/s from another four.
const PHASES: usize = 12;

/// Where start phase `i` begins in the pattern of the reports, in ms.
fn phase(i: usize) -> f64 {
    i as f64 * 32.5
}

/// A second line without a cap, as jittery as the phone measured, in start phase `i`. Both lines
/// are there from the start.
fn second_line(i: usize) -> Phone {
    Phone {
        speed: PHONE,
        from: i * 120 / PHASES,
        joins: 0.0,
        capped: false,
        ..JITTERY
    }
}

/// Eight downloads over a policed line of `home` Mbit/s and a second line, in each start phase,
/// for `seconds`. The first 10 s don't count.
fn bonded<E: Estimator>(
    home: f64,
    second: impl Fn(usize) -> Phone + Sync,
    seconds: f64,
) -> Vec<Carried> {
    each(PHASES, |i| {
        run::<E>(downloads(), home, &second(i), phase(i), 10.0, seconds)
    })
}

/// How much more the lines carry together than the policed line of `home` Mbit/s alone.
fn gain<E: Estimator>(home: f64, second: impl Fn(usize) -> Phone + Sync) -> f64 {
    let never = Phone {
        joins: f64::INFINITY,
        ..second_line(0)
    };
    // Nothing paces a line that is alone: this is the same with every estimator.
    let alone = run::<PathRate>(downloads(), home, &never, 0.0, 10.0, 30.0).home;
    let all = bonded::<E>(home, second, 30.0);
    for c in &all {
        eprintln!("home {:.1}, second {:.1}", c.home, c.phone);
    }
    let gain = mean(&all, |c| c.home + c.phone) - alone;
    eprintln!("home alone {alone:.1}, gain {gain:.1}");
    gain
}

#[test]
fn a_policer_and_a_second_line_add_up() {
    let gain = gain::<DeliveryRate>(HOME, second_line);
    assert!(gain >= 40.0, "{gain}");
}

#[test]
fn a_faster_policer_and_a_second_line_add_up() {
    let gain = gain::<DeliveryRate>(500.0, second_line);
    assert!(gain >= 40.0, "{gain}");
}

/// A case of a home line and a second line without a cap that share downloads.
struct Shared {
    home: fn() -> Home,
    second: fn(usize) -> Phone,
    flows: usize,
}

/// 0.1 % lost at random: a real fast line did that.
fn fast_with_loss() -> Home {
    Home { lost: |_| 0.001, ..Home::from(HOME) }
}

/// 20 Mbit/s with a queue of 100 ms.
fn slow_home() -> Home {
    Home { queue: Some(100.0), ..Home::from(20.0) }
}

fn slow_second(i: usize) -> Phone {
    Phone { speed: 20.0, queue: 100.0, ..second_line(i) }
}

/// The last one has two lines of the same speed.
const SHARED: [Shared; 8] = [
    Shared { home: fast_with_loss, second: second_line, flows: 8 },
    Shared { home: fast_with_loss, second: second_line, flows: 32 },
    Shared { home: || Home::from(HOME), second: second_line, flows: 8 },
    Shared { home: || Home { lost: |_| 0.02, ..slow_home() }, second: slow_second, flows: 16 },
    Shared { home: slow_home, second: |i| Phone { lost: |_| 0.02, ..slow_second(i) }, flows: 16 },
    Shared {
        home: || Home { queue: Some(100.0), lost: |_| 0.001, ..Home::from(100.0) },
        second: second_line,
        flows: 8,
    },
    Shared { home: || Home { lost: bad_second_in_four, ..slow_home() }, second: slow_second, flows: 16 },
    Shared { home: || Home { bucket: 3e6, ..Home::from(PHONE) }, second: |i| Phone { queue: 100.0, ..second_line(i) }, flows: 8 },
];

/// 10 % lost for 1 s in every 4.
fn bad_second_in_four(ms: f64) -> f64 {
    if ms % 4000.0 < 1000.0 { 0.1 } else { 0.0 }
}

/// What the home line and the second line of case `n` carry when the second one joins at `joins`
/// (never: infinity): the mean of every start phase, from 10 to 30 s.
fn shared(n: usize, joins: f64) -> (f64, f64) {
    let case = &SHARED[n];
    let all = each(PHASES, |i| {
        let second = Phone { joins, ..(case.second)(i) };
        run::<DeliveryRate>(flows(case.flows), (case.home)(), &second, phase(i), 10.0, 30.0)
    });
    (mean(&all, |c| c.home), mean(&all, |c| c.phone))
}

/// Alone, the fast line gives 179.2 Mbit/s here. In 0.9.1 both gave 150.8: paced at what TCP sent
/// lately, the fast line got slower and slower, and the downloads waited for the second line. Now both
/// give 162.8 over the 20 s that count: it takes some seconds to find out that the fast line is better
/// alone.
#[test]
fn a_slower_line_does_not_slow_a_fast_line_with_loss() {
    let ((home, second), (alone, _)) = (shared(0, 0.0), shared(0, f64::INFINITY));
    assert!(home + second >= 0.88 * alone, "{home:.1} + {second:.1}, alone {alone:.1}");
}

/// Where the second line brings more than it costs, both carry as much as in 0.9.1.
#[test]
fn lines_that_add_up_still_do() {
    // The case, what 0.9.1 gave, and the least share of it.
    let before = [(1, 354.3, 0.97), (2, 355.2, 0.97), (3, 36.4, 0.97), (4, 36.6, 0.97), (5, 137.5, 0.95), (6, 33.9, 0.97), (7, 93.5, 0.97)];
    let mut bad = Vec::new();
    for (n, old, share) in before {
        let (home, second) = shared(n, 0.0);
        eprintln!("{n}: {home:.1} + {second:.1}, 0.9.1 {old}");
        if home + second < share * old {
            bad.push((n, home, second, old));
        }
    }
    assert!(bad.is_empty(), "{bad:.1?}");
}

#[test]
#[ignore = "prints the table of the shared lines"]
fn shared_table() {
    for n in 0..SHARED.len() {
        let ((home, second), (alone, _)) = (shared(n, 0.0), shared(n, f64::INFINITY));
        println!("TABLE {}: {home:.1} + {second:.1} = {:.1}, alone {alone:.1}", (b'A' + n as u8) as char, home + second);
    }
}

/// What `flows` downloads get from a home line and a phone with a cap and jitter, on average over
/// every fourth start phase.
fn with_a_cap<E: Estimator>(home: impl Fn() -> Home + Sync, count: usize) -> Carried {
    let all = each(PHASES / 4, |i| {
        let i = 4 * i;
        let phone = Phone {
            capped: true,
            queue: 100.0,
            ..second_line(i)
        };
        run::<E>(flows(count), home(), &phone, phase(i), 8.0, 20.0)
    });
    let got = Carried {
        home: mean(&all, |c| c.home),
        phone: mean(&all, |c| c.phone),
        queues: [0, 1].map(|line| mean(&all, |c| c.queues[line])),
        ..Carried::default()
    };
    eprintln!("{got:.1?}");
    got
}

/// The home line is full, and that is what the phone is for. `PathRate` gives 126 Mbit/s in
/// the same runs.
#[test]
fn a_phone_with_a_cap_helps_a_full_line_as_much_as_before() {
    let line = || Home {
        bucket: 20e6 * 100.0 / HOME,
        ..Home::from(100.0)
    };
    let got = with_a_cap::<DeliveryRate>(line, 8);
    assert!(got.home + got.phone >= 126.0, "{got:?}");
}

/// A fast home line that drops what is over its speed, and a phone with a cap: the phone carries no
/// less than with `PathRate`, over every start phase. That gives 11 and 30 Mbit/s here.
#[test]
fn a_phone_with_a_cap_helps_a_full_fast_line_as_much_as_before() {
    fn both<E: Estimator>(count: usize) -> (f64, f64) {
        let all = each(PHASES, |i| {
            let phone = Phone {
                capped: true,
                queue: 100.0,
                ..second_line(i)
            };
            run::<E>(flows(count), HOME, &phone, phase(i), 8.0, 28.0)
        });
        (mean(&all, |c| c.home), mean(&all, |c| c.phone))
    }
    for count in [8, 16] {
        let before = both::<PathRate>(count);
        let now = both::<DeliveryRate>(count);
        eprintln!("{count}: {before:.1?} -> {now:.1?}");
        assert!(now.0 >= 0.99 * HOME, "{count}: {now:?}");
        assert!(now.1 >= before.1, "{count}: {before:?} -> {now:?}");
        assert!(now.0 + now.1 >= before.0 + before.1, "{count}: {before:?} -> {now:?}");
    }
}

/// A home line of 50 Mbit/s that always loses 2 %.
fn bad_home() -> Home {
    Home {
        queue: Some(100.0),
        lost: |_| 0.02,
        ..Home::from(50.0)
    }
}

/// TCP can't fill a line with that loss: what it sends says nothing about the line's speed. A pace
/// taken from it holds the downloads back, and they spill over to the phone.
#[test]
fn a_phone_with_a_cap_does_not_slow_a_home_line_with_loss() {
    let alone = each(PHASES / 4, |i| {
        let never = Phone {
            joins: f64::INFINITY,
            ..second_line(4 * i)
        };
        run::<DeliveryRate>(flows(8), bad_home(), &never, phase(4 * i), 8.0, 20.0)
    });
    let alone = mean(&alone, |c| c.home);
    assert!(alone <= 40.0, "the line is not full: {alone}");
    let got = with_a_cap::<DeliveryRate>(bad_home, 8);
    assert!(got.home >= 0.97 * alone, "alone {alone}, {got:?}");
    assert!(got.phone <= 0.1, "{got:?}");
}

/// Enough downloads fill the same line, and then the phone helps. How much depends on the speed the
/// first climb reached: overflow pauses while the load fits in the rate. When this line was paced
/// from the start (896cff4), the home line gave 47 and the phone 48 Mbit/s here.
#[test]
fn a_phone_with_a_cap_helps_a_full_home_line_with_loss() {
    let got = with_a_cap::<DeliveryRate>(bad_home, 32);
    assert!(got.home >= 42.0 && got.phone >= 30.0, "{got:?}");
}

/// Nothing holds the queue of the home line, and the many downloads fill it before the path is
/// busy. The rate must not stay far over the line's speed: then the phone would never help.
#[test]
fn a_queue_without_a_limit_does_not_keep_the_phone_out() {
    let line = || Home {
        queue: Some(100.0),
        limits: false,
        ..Home::from(50.0)
    };
    let got = with_a_cap::<DeliveryRate>(line, 16);
    assert!(got.phone >= 40.0 && got.queues[0] <= 20.0, "{got:?}");
}

/// A second line that joins a full home line. Before that nothing paces the home line: its rate
/// is a guess, and far too high.
fn joins_later(i: usize) -> Phone {
    Phone {
        joins: 5.0,
        ..second_line(i)
    }
}

#[test]
fn a_second_line_that_joins_later_adds_up_too() {
    let gain = gain::<DeliveryRate>(HOME, joins_later);
    assert!(gain >= 40.0, "{gain}");
}

/// What the home line carries from 2 to 12 s after the second line broke down to 2 Mbit/s. The
/// losses there keep TCP from filling that line's rate, so none of its reports is busy.
fn after_a_breakdown<E: Estimator>() -> f64 {
    let breaks = |i| Phone {
        turns: Some((8.0, 2.0)),
        ..second_line(i)
    };
    mean(&bonded::<E>(HOME, breaks, 20.0), |c| c.home)
}

#[test]
fn a_second_line_that_breaks_down_does_not_hold_up_the_first() {
    let home = after_a_breakdown::<DeliveryRate>();
    eprintln!("home after the breakdown {home:.1}");
    assert!(home >= 0.9 * HOME, "{home}");
}

/// The mean time until the home line delivers 80 % of its speed over 300 ms, in s.
fn ramp<E: Estimator>() -> f64 {
    let all = each(PHASES, |i| {
        run::<E>(downloads(), HOME, &second_line(i), phase(i), 0.0, 8.0)
    });
    for c in &all {
        let (seconds, _) = c.home_steps.as_chunks::<10>();
        let speeds = seconds.iter().map(|s| format!("{:.0}", mean(s, |s| *s)));
        let speeds: Vec<String> = speeds.collect();
        eprintln!("home, each second: {}", speeds.join(" "));
    }
    mean(&all, |c| {
        let there = |w: &[f64]| mean(w, |s| *s) >= 0.8 * HOME;
        let steps = c.home_steps.windows(3).position(there);
        steps.map_or(f64::INFINITY, |i| (i + 3) as f64 / 10.0)
    })
}

#[test]
fn a_bonded_download_is_soon_at_full_speed() {
    let time = ramp::<DeliveryRate>();
    assert!(time <= 2.0, "{time} s");
}

/// One line with one estimator, and no TCP: packets always wait, or come at a fixed speed.
struct Alone<'a> {
    line: Line,
    /// Changes the line at a time in s.
    change: &'a dyn Fn(f64, &mut Line),
    /// What there is to send at a time in s, in Mbit/s. Infinity: packets always wait.
    offered: &'a dyn Fn(f64) -> f64,
    /// What the line adds to the delay of every packet at a time in s, in ms.
    rise: fn(f64) -> f64,
    /// How late report `i` comes, in ms. `None`: it is lost.
    late: fn(usize) -> Option<f64>,
    /// The path has a delay limit.
    limited: bool,
    seconds: f64,
}

impl Default for Alone<'_> {
    fn default() -> Self {
        Alone {
            line: Line::queue(100.0, 50.0),
            change: &|_, _| (),
            offered: &|_| f64::INFINITY,
            rise: |_| 0.0,
            late: |_| Some(0.0),
            limited: false,
            seconds: 15.0,
        }
    }
}

/// 100 ms of an `Alone`.
#[derive(Debug, Default, Clone)]
struct Step {
    /// Delivered, in Mbit/s.
    got: f64,
    /// The mean queue that the packets found, in ms.
    queue: f64,
    packets: f64,
    /// The rate at the end, in Mbit/s.
    rate: f64,
    /// What waits at the end because of the rate, in kB.
    waiting: f64,
    /// The longest a packet waited for the rate, in ms.
    longest: f64,
}

struct Steps(Vec<Step>);

impl Steps {
    fn between(&self, from: f64, to: f64) -> &[Step] {
        &self.0[(from * 10.0) as usize..(to * 10.0) as usize]
    }

    /// Delivered from `from` to `to` (s), in Mbit/s.
    fn got(&self, from: f64, to: f64) -> f64 {
        mean(self.between(from, to), |s| s.got)
    }

    /// The mean queue from `from` to `to` (s), in ms.
    fn queue(&self, from: f64, to: f64) -> f64 {
        let steps = self.between(from, to);
        let packets: f64 = steps.iter().map(|s| s.packets).sum();
        steps.iter().map(|s| s.queue).sum::<f64>() / packets.max(1.0)
    }

    /// The rate at `at` s, in Mbit/s.
    fn rate(&self, at: f64) -> f64 {
        self.between(at, at + 0.1)[0].rate
    }

    /// Seconds after `from` until `mbit` arrive, over 300 ms.
    fn time_until(&self, from: f64, mbit: f64) -> f64 {
        let steps = &self.0[(from * 10.0) as usize..];
        let found = steps.windows(3).position(|w| mean(w, |s| s.got) >= mbit);
        found.map_or(f64::INFINITY, |i| (i + 3) as f64 / 10.0)
    }
}

fn alone<E: Estimator>(mut model: Alone<'_>) -> Steps {
    let t0 = Instant::now();
    let at = |ms: f64| t0 + Duration::from_nanos((ms * 1e6) as u64);
    let mut rate = E::new();
    let mut limit = DelayLimit::new();
    let (mut tokens, mut waiting) = (0.0f64, 0.0f64);
    // Since when each packet waits.
    let mut since = VecDeque::new();
    let mut arriving: VecDeque<Passed> = VecDeque::new();
    let mut receiver = Receiver::new();
    let mut coming: VecDeque<(f64, ReportInterval)> = VecDeque::new();
    let mut reports = 0;
    // The datagrams of lost reports: the next one covers them too.
    let mut missed = (0, 0);
    let mut steps = vec![Step::default(); (model.seconds * 10.0) as usize];
    for i in 0..(model.seconds * 1000.0 / STEP) as u64 {
        let now = i as f64 * STEP;
        let step = &mut steps[(now / 100.0) as usize];
        (model.change)(now / 1000.0, &mut model.line);
        while let Some((_, report)) = coming.pop_front_if(|r| r.0 <= now) {
            rate.on_report_limited(&report, limit.limit_bps(), at(now));
            if model.limited {
                limit.on_report(&report, at(now));
            }
        }
        let speed = rate.rate_bps() as f64 / 8000.0;
        let len = LEN as f64;
        tokens = (tokens + speed * STEP).min((speed * 5.0).max(len));
        let offered = bytes_per_ms((model.offered)(now / 1000.0));
        // At most 1,024 packets wait, as in the scheduler.
        waiting = (waiting + offered * STEP).min(1024.0 * len);
        since.resize((waiting / len) as usize, now);
        while tokens >= len
            && waiting >= len
            && limit.ready_at(LEN, Class::Bulk, at(now)) <= at(now)
        {
            tokens -= len;
            waiting -= len;
            step.longest = since.pop_front().map_or(0.0, |t| now - t).max(step.longest);
            rate.on_sent(LEN, at(now));
            if model.limited {
                limit.on_sent(LEN, at(now));
            }
            let passed = model.line.pass(now);
            if !passed.lost {
                step.got += len * 8.0 / 1e5;
            }
            step.queue += passed.queue;
            step.packets += 1.0;
            arriving.push_back(passed);
        }
        step.rate = rate.rate_bps() as f64 / 1e6;
        step.waiting = waiting / 1000.0;
        let rise = (model.rise)(now / 1000.0);
        while let Some(p) = arriving.pop_front_if(|p| p.at + RTT / 2.0 + rise <= now) {
            receiver.take(p.lost, p.at + RTT / 2.0 + rise, p.queue + rise);
        }
        if REPORTS.contains(&(now % 400.0)) {
            let mut report = receiver.report(now, rise);
            // After a lost report the datagrams cover both intervals, the bytes and the time
            // only the last one, as `SentLog` gives it.
            report.packets += missed.0;
            report.lost += missed.1;
            missed = (report.packets, report.lost);
            if let Some(late) = (model.late)(reports) {
                missed = (0, 0);
                coming.push_back((now + RTT / 2.0 + late, report));
            }
            reports += 1;
        }
    }
    Steps(steps)
}

/// The mean over some seeds of what a line of 100 Mbit/s with a share of random loss delivers
/// from 5 s on.
fn with_loss<E: Estimator>(share: f64) -> f64 {
    let all = each(PHASES, |i| {
        let line = Line::queue(100.0, 50.0).with_random_loss(share, i as u64);
        let steps = alone::<E>(Alone {
            line,
            ..Alone::default()
        });
        steps.got(5.0, 15.0)
    });
    eprintln!("{share} lost: {all:.1?}");
    mean(&all, |&got| got)
}

#[test]
fn steady_loss_is_normal() {
    for share in [0.01, 0.02] {
        let got = with_loss::<DeliveryRate>(share);
        assert!(got >= 70.0, "{share}: {got}");
    }
}

/// The mean queue of a line with room for 100 ms, in ms, and its speed.
fn queue_left<E: Estimator>() -> (f64, f64) {
    let steps = alone::<E>(Alone {
        line: Line::queue(100.0, 100.0),
        ..Alone::default()
    });
    (steps.queue(5.0, 15.0), steps.got(5.0, 15.0))
}

#[test]
fn a_queue_is_not_filled() {
    let (queue, got) = queue_left::<DeliveryRate>();
    assert!(queue <= 15.0, "{queue}");
    // Nor is it bought with speed.
    assert!(got >= 90.0, "{got}");
}

/// The mean queue of a line of `mbit` with room for 300 ms and a phone's jitter, in ms, and its
/// speed. Nothing but the estimator holds the queue.
fn long_queue_left<E: Estimator>(mbit: f64) -> (f64, f64) {
    let steps = alone::<E>(Alone {
        line: Line::queue(mbit, 300.0),
        rise: |s| f64::from(PHONE_RISES[(s * 10.0) as usize % 120]) / 1000.0,
        seconds: 25.0,
        ..Alone::default()
    });
    (steps.queue(5.0, 25.0), steps.got(5.0, 25.0))
}

#[test]
fn a_long_queue_is_not_filled_again_and_again() {
    for mbit in [20.0, 100.0] {
        let (queue, got) = long_queue_left::<DeliveryRate>(mbit);
        assert!(queue <= 15.0 && got >= 0.95 * mbit, "{mbit}: {queue}, {got}");
    }
}

/// 10 s of full load, then nothing, then 2 Mbit/s, then full load again: the rate before and
/// after, and what is delivered in the second after.
fn idle<E: Estimator>() -> (f64, f64, f64) {
    let steps = alone::<E>(Alone {
        offered: &|s| match s {
            ..10.0 => f64::INFINITY,
            ..20.0 => 0.0,
            ..30.0 => 2.0,
            _ => f64::INFINITY,
        },
        seconds: 32.0,
        ..Alone::default()
    });
    (steps.rate(9.8), steps.rate(29.8), steps.got(30.0, 31.0))
}

#[test]
fn an_idle_line_keeps_its_rate() {
    let (before, after, got) = idle::<DeliveryRate>();
    assert!((90.0..=106.0).contains(&before), "{before}");
    assert!((after / before - 1.0).abs() <= 0.06, "{before} -> {after}");
    assert!(got >= 90.0, "{got}");
}

/// From 100 to 300 Mbit/s after 30 s, when the probes come far apart: the seconds until 240
/// Mbit/s arrive, and what arrives after 45 s.
fn faster<E: Estimator>() -> (f64, f64) {
    let steps = alone::<E>(Alone {
        change: &|s, line| line.speed = bytes_per_ms(if s < 30.0 { 100.0 } else { 300.0 }),
        seconds: 78.0,
        ..Alone::default()
    });
    (steps.time_until(30.0, 240.0), steps.got(75.0, 78.0))
}

#[test]
fn a_line_that_gets_faster() {
    let (time, got) = faster::<DeliveryRate>();
    assert!(time <= 45.0, "{time}");
    assert!(got >= 240.0, "{got}");
}

/// From 300 to 100 Mbit/s: the rate before, and 1 s after.
fn slower<E: Estimator>() -> (f64, f64) {
    let steps = alone::<E>(Alone {
        line: Line::queue(300.0, 50.0),
        change: &|s, line| line.speed = bytes_per_ms(if s < 10.0 { 300.0 } else { 100.0 }),
        ..Alone::default()
    });
    (steps.rate(9.9), steps.rate(10.9))
}

#[test]
fn a_line_that_gets_slower() {
    let (before, after) = slower::<DeliveryRate>();
    assert!(before >= 270.0, "{before}");
    assert!((70.0..=110.0).contains(&after), "{after}");
}

/// Nothing gets through for 2 s: the seconds after it until 80 % arrive, and what arrives 3 s
/// after it.
fn outage<E: Estimator>() -> (f64, f64) {
    let steps = alone::<E>(Alone {
        change: &|s, line| line.down = (10.0..12.0).contains(&s),
        seconds: 16.0,
        ..Alone::default()
    });
    (steps.time_until(12.0, 80.0), steps.got(15.0, 16.0))
}

#[test]
fn an_outage_of_2_s() {
    let (time, got) = outage::<DeliveryRate>();
    assert!(time <= 3.0, "{time}");
    assert!(got >= 80.0, "{got}");
}

/// The mean rate on a line of 100 Mbit/s, without lost and late reports and with them: every
/// fifth is lost, and one of three is 60 ms late.
fn bad_reports<E: Estimator>(line: fn() -> Line) -> (f64, f64) {
    let rate = |late| {
        let steps = alone::<E>(Alone {
            line: line(),
            late,
            ..Alone::default()
        });
        mean(steps.between(5.0, 15.0), |s| s.rate)
    };
    let bad = |i| (i % 5 != 4).then_some(if i % 3 == 1 { 60.0 } else { 0.0 });
    (rate(|_| Some(0.0)), rate(bad))
}

/// A line with a queue, and a policed one.
const LINES: [fn() -> Line; 2] = [|| Line::queue(100.0, 50.0), || Line::policer(100.0, 2e6)];

#[test]
fn lost_and_late_reports() {
    for line in LINES {
        let (without, with) = bad_reports::<DeliveryRate>(line);
        // The estimate itself must be right, or the share says nothing.
        assert!((90.0..=106.0).contains(&without), "{without}");
        assert!(with >= 0.95 * without, "{without} -> {with}");
    }
}

/// A short outage: how often, in s, and how long, in ms.
type Outage = (f64, f64);

/// Short outages, as Wi-Fi has them.
fn short_outages() -> Vec<Outage> {
    let often = [0.5, 1.0, 1.5, 2.5, 5.0];
    let each = |ms| often.map(|every| (every, ms));
    [each(20.0), each(50.0)].concat()
}

/// True while an outage lasts, `s` seconds after the first one began.
fn is_out(s: f64, (every, ms): Outage) -> bool {
    s >= 0.0 && s % every < ms / 1000.0
}

/// Light traffic of `mbit` Mbit/s with short outages, from 4 to 16 s, on a line of 100 Mbit/s
/// that was found before, or on a new path: the lowest rate, and what is delivered.
fn light<E: Estimator>(settled: bool, mbit: f64, outage: Outage) -> (f64, f64) {
    let steps = alone::<E>(Alone {
        change: &|s, line| line.down = is_out(s - 4.0, outage),
        offered: &|s| match s {
            ..3.0 if settled => f64::INFINITY,
            ..3.0 => 0.0,
            _ => mbit,
        },
        seconds: 16.0,
        ..Alone::default()
    });
    let lowest = steps.between(4.0, 16.0).iter().map(|s| s.rate);
    (lowest.fold(f64::INFINITY, f64::min), steps.got(4.0, 16.0))
}

#[test]
fn light_traffic_with_short_outages_keeps_its_speed() {
    let mut cases = Vec::new();
    for settled in [true, false] {
        for mbit in [2.0, 5.0] {
            cases.extend(short_outages().iter().map(|&outage| (settled, mbit, outage)));
        }
    }
    let all = each(cases.len(), |i| {
        let (settled, mbit, outage) = cases[i];
        let before = light::<PathRate>(settled, mbit, outage).1;
        (before, light::<DeliveryRate>(settled, mbit, outage))
    });
    let mut bad = 0;
    for (case, (before, (rate, got))) in cases.iter().zip(&all) {
        let good = *got >= 0.95 * before && (!case.0 || *rate >= 80.0);
        eprintln!("{case:?}: {before:.2} -> {got:.2}, rate {rate:.1}, {good}");
        bad += u32::from(!good);
    }
    assert_eq!(bad, 0);
}

/// Traffic that comes and goes on a line of 100 Mbit/s with short outages, and full load from
/// 23 s on: the seconds until 80 Mbit/s arrive.
fn after_chunks<E: Estimator>(settled: bool, page: bool, outage: Outage) -> f64 {
    let steps = alone::<E>(Alone {
        change: &|s, line| line.down = is_out(s - 4.0, outage),
        offered: &|s| match s {
            ..3.0 if settled => f64::INFINITY,
            ..3.0 => 0.0,
            23.0.. => f64::INFINITY,
            // 10 s of near silence, and one page. Or a second of 20 Mbit/s every 5 s.
            _ if page => if (20.0..21.0).contains(&s) { 20.0 } else { 0.05 },
            _ => if s % 5.0 < 1.0 { 20.0 } else { 0.0 },
        },
        seconds: 28.0,
        ..Alone::default()
    });
    steps.time_until(23.0, 80.0)
}

#[test]
fn a_full_load_after_light_traffic_is_soon_at_full_speed() {
    let mut cases = Vec::new();
    for settled in [true, false] {
        for page in [true, false] {
            cases.extend(short_outages().iter().map(|&outage| (settled, page, outage)));
        }
    }
    let all = each(cases.len(), |i| {
        let (settled, page, outage) = cases[i];
        let time = after_chunks::<DeliveryRate>(settled, page, outage);
        // A new path has only seen the light traffic. With an outage every 1.5 s or more often,
        // neither estimator finds the line's speed that soon.
        let most = match settled {
            true => 2.0,
            false => after_chunks::<PathRate>(settled, page, outage).max(2.0),
        };
        (time, most)
    });
    for (case, (time, most)) in cases.iter().zip(&all) {
        eprintln!("{case:?}: {time:.1} s, at most {most:.1}, {}", time <= most);
    }
    assert!(all.iter().all(|(time, most)| time <= most));
}

/// Light traffic of `mbit` Mbit/s from 3 s on, on a found line of 100 Mbit/s that loses `share` of
/// the packets in each spell: what is delivered from 4 s on, the mean of what waits, in kB, and
/// the lowest rate. The mean of two seeds, but the lowest rate of both.
fn spells<E: Estimator>(mbit: f64, share: f64, spell: Outage) -> (f64, f64, f64) {
    let all = [1, 2].map(|seed| {
        let steps = alone::<E>(Alone {
            line: Line::queue(100.0, 50.0).with_random_loss(0.0, seed),
            change: &|s, line| line.random = if is_out(s - 4.0, spell) { share } else { 0.0 },
            offered: &|s| if s < 3.0 { f64::INFINITY } else { mbit },
            seconds: 18.0,
            ..Alone::default()
        });
        let steps = steps.between(4.0, 18.0);
        let lowest = steps.iter().map(|s| s.rate).fold(f64::INFINITY, f64::min);
        (mean(steps, |s| s.got), mean(steps, |s| s.waiting), lowest)
    });
    (mean(&all, |a| a.0), mean(&all, |a| a.1), all[0].2.min(all[1].2))
}

#[test]
fn light_traffic_with_spells_of_loss_does_not_wait() {
    let mut cases = Vec::new();
    for mbit in [2.0, 5.0, 10.0, 20.0] {
        for share in [0.1, 0.3] {
            for ms in [300.0, 500.0, 1000.0] {
                cases.extend([4.0, 9.0].map(|every| (mbit, share, (every, ms))));
            }
        }
    }
    let all = each(cases.len(), |i| {
        let (mbit, share, spell) = cases[i];
        let before = spells::<PathRate>(mbit, share, spell);
        (before, spells::<DeliveryRate>(mbit, share, spell))
    });
    let mut bad = 0;
    for (case, (before, now)) in cases.iter().zip(&all) {
        // One packet of 1.4 kB more may wait. The rate stays far over the traffic.
        let good = now.0 >= 0.95 * before.0 && now.1 <= before.1 + 1.4 && now.2 >= 80.0;
        eprintln!("{case:?}: {before:.2?} -> {now:.2?}, {good}");
        bad += u32::from(!good);
    }
    assert_eq!(bad, 0);
}

/// Light traffic and loss on it: Mbit/s, the share lost, and how often and how long.
type Lossy = (f64, f64, Outage);

/// Light traffic with ordinary loss.
const LOSSY: [Lossy; 6] = [
    (20.0, 1.0, (1.5, 20.0)),
    (9.0, 0.1, (20.0, 1000.0)),
    (20.0, 0.1, (4.0, 1000.0)),
    (40.0, 0.1, (4.0, 1000.0)),
    (20.0, 0.1, (20.0, 1000.0)),
    (20.0, 1.0, (5.0, 20.0)),
];

/// Light traffic from the start on a new path that can carry 100 Mbit/s: what is delivered and the
/// mean of what waits, in kB, in the first and the last `part` s of `seconds`. The mean of runs
/// in which the loss begins at different times.
fn new_path<E: Estimator>(
    (mbit, share, spell): Lossy,
    part: f64,
    seconds: f64,
) -> [(f64, f64); 2] {
    let all = each(PHASES, |i| {
        let from = spell.0 * i as f64 / PHASES as f64;
        let steps = alone::<E>(Alone {
            line: Line::queue(100.0, 50.0).with_random_loss(0.0, i as u64),
            change: &|s, line| line.random = if is_out(s + from, spell) { share } else { 0.0 },
            offered: &|_| mbit,
            seconds,
            ..Alone::default()
        });
        [0.0, seconds - part].map(|from| {
            let steps = steps.between(from, from + part);
            (mean(steps, |s| s.got), mean(steps, |s| s.waiting))
        })
    });
    [0, 1].map(|i| (mean(&all, |a| a[i].0), mean(&all, |a| a[i].1)))
}

/// 60 s show the same as 4 minutes do. Those are in the table of `both_estimators`.
#[test]
fn light_traffic_with_loss_does_not_wear_a_new_path_down() {
    let mut bad = 0;
    for case in LOSSY {
        let before = new_path::<PathRate>(case, 20.0, 60.0);
        let now = new_path::<DeliveryRate>(case, 20.0, 60.0);
        // What the traffic brings in one round trip more may wait, in kB.
        let more = case.0 * RTT / 8.0;
        let good = |i: usize| now[i].0 >= 0.95 * before[i].0 && now[i].1 <= before[i].1 + more;
        let good = good(0) && good(1);
        eprintln!("{case:?}: {before:.1?} -> {now:.1?}, {good}");
        bad += u32::from(!good);
    }
    assert_eq!(bad, 0);
}

/// What a phone with a data cap carries of `mbit` Mbit/s, next to a home line that loses the share
/// `lost` of its packets at a time in ms: in the first start phase, and the mean of all. The
/// load is full until `full_until` s. The phone counts for 10 s, from 2 s after that on.
fn spills<E: Estimator>(mbit: f64, full_until: f64, lost: fn(f64) -> f64) -> (f64, f64) {
    spills_for::<E>(mbit, full_until, lost, 10.0)
}

/// The same, but the phone counts for `seconds`.
fn spills_for<E: Estimator>(
    mbit: f64,
    full_until: f64,
    lost: fn(f64) -> f64,
    seconds: f64,
) -> (f64, f64) {
    let from = full_until + 2.0;
    let all = each(PHASES, |i| {
        let home = Home {
            lost,
            ..Home::from(HOME)
        };
        run::<E>(steady(mbit, full_until), home, &QUIET, phase(i), from, from + seconds).phone
    });
    (all[0], mean(&all, |&phone| phone))
}

/// A home line that is out for 20 ms every 1.5 s, from 2 s on.
fn short_out(ms: f64) -> f64 {
    f64::from(u8::from(is_out(ms / 1000.0 - 2.0, (1.5, 20.0))))
}

/// A home line that loses a third for 0.5 s every 9 s, from 6 s on.
fn third_lost(ms: f64) -> f64 {
    f64::from(u8::from(is_out(ms / 1000.0 - 6.0, (9.0, 500.0)))) / 3.0
}

/// Checks that `DeliveryRate` puts no more on the phone than `PathRate`.
fn check_spills(full_until: f64, lost: fn(f64) -> f64) {
    for mbit in [5.0, 20.0, 80.0] {
        let before = spills::<PathRate>(mbit, full_until, lost);
        let now = spills::<DeliveryRate>(mbit, full_until, lost);
        eprintln!("{mbit}: {before:.2?} -> {now:.2?}");
        // 0.1 Mbit/s: about one packet in 100 ms.
        assert!(now.0 <= before.0 + 0.1 && now.1 <= before.1 + 0.1, "{mbit}");
    }
}

#[test]
fn short_outages_put_no_more_on_a_phone_with_a_cap() {
    check_spills(0.0, short_out);
}

#[test]
fn spells_of_loss_put_no_more_on_a_phone_with_a_cap() {
    // The home line was full before, so its speed is found.
    check_spills(4.0, third_lost);
}

/// A home line that loses a tenth for 1 s every 4 s, from 2 s on.
fn tenth_lost(ms: f64) -> f64 {
    f64::from(u8::from(is_out(ms / 1000.0 - 2.0, (4.0, 1000.0)))) / 10.0
}

/// The home line was never full. 18 s have two of the rarest spells.
#[test]
fn a_new_line_with_loss_puts_no_more_on_a_phone_with_a_cap() {
    let mut bad = 0;
    for (name, lost) in [
        ("short", short_out as fn(f64) -> f64),
        ("third", third_lost),
        ("tenth", tenth_lost),
    ] {
        for mbit in [20.0, 80.0] {
            let before = spills_for::<PathRate>(mbit, 0.0, lost, 18.0).1;
            let now = spills_for::<DeliveryRate>(mbit, 0.0, lost, 18.0).1;
            let good = now <= before + 0.1;
            eprintln!("{name} {mbit}: {before:.2} -> {now:.2}, {good}");
            bad += u32::from(!good);
        }
    }
    assert_eq!(bad, 0);
}

/// A line of `mbit` Mbit/s that carries 100 from 20 s on: the seconds until 80 arrive.
fn from_very_slow<E: Estimator>(mbit: f64) -> f64 {
    let steps = alone::<E>(Alone {
        line: Line::queue(mbit, 50.0),
        change: &|s, line| line.speed = bytes_per_ms(if s < 20.0 { mbit } else { 100.0 }),
        seconds: 68.0,
        ..Alone::default()
    });
    steps.time_until(20.0, 80.0)
}

#[test]
fn a_very_slow_line_that_gets_faster() {
    let times = each(2, |i| from_very_slow::<DeliveryRate>([1.0, 2.0][i]));
    eprintln!("from 1 and 2 Mbit/s: {times:?}");
    assert!(times.iter().all(|&time| time <= 45.0));
}

/// Light traffic of 0.5 Mbit/s for 10 s and a bit more in each phase, then full load, when the
/// delay rises by 8 ms and stays there: the lowest rate.
fn late_from_a_start<E: Estimator>(i: usize) -> f64 {
    let start = 13.0 + phase(i) / 1000.0;
    let steps = alone::<E>(Alone {
        offered: &|s| if s >= 3.0 && s < start { 0.5 } else { f64::INFINITY },
        rise: |s| if s < 3.0 { 0.0 } else { 8.0 },
        seconds: 20.0,
        ..Alone::default()
    });
    let rates = steps.between(3.0, 20.0).iter().map(|s| s.rate);
    rates.fold(f64::INFINITY, f64::min)
}

#[test]
fn a_start_after_light_traffic_is_not_a_slow_line() {
    let rates = each(PHASES, late_from_a_start::<DeliveryRate>);
    eprintln!("lowest rates {rates:.1?}");
    assert!(rates.iter().all(|&rate| rate >= 80.0));
}

/// Eight downloads next to a second line that falls to `to` Mbit/s at 8 s: what both lines carry
/// together from 2 to 12 s after that, and from 30 to 60 s after it. The mean and the lowest.
fn after_a_fall<E: Estimator>(to: f64) -> [(f64, f64); 2] {
    let falls = |i| Phone {
        turns: Some((8.0, to)),
        ..second_line(i)
    };
    [(10.0, 20.0), (38.0, 68.0)].map(|(from, until)| {
        let all = each(PHASES, |i| {
            let c = run::<E>(downloads(), HOME, &falls(i), phase(i), from, until);
            c.home + c.phone
        });
        let lowest = all.iter().copied().fold(f64::INFINITY, f64::min);
        (mean(&all, |&total| total), lowest)
    })
}

/// Not a check: prints what each estimator gives in each case.
#[test]
#[ignore = "prints a table, less than a minute"]
fn both_estimators() {
    fn all<E: Estimator>(name: &str) -> String {
        let mut rows = vec![
            format!("{name}:"),
            format!("gain at 310 + 50: {:.1}", gain::<E>(HOME, second_line)),
            format!("gain at 500 + 50: {:.1}", gain::<E>(500.0, second_line)),
            format!("gain, joins later: {:.1}", gain::<E>(HOME, joins_later)),
            format!("home after a breakdown: {:.1}", after_a_breakdown::<E>()),
            format!("s until 80 %: {:.1}", ramp::<E>()),
            format!("1 % lost: {:.1}", with_loss::<E>(0.01)),
            format!("2 % lost: {:.1}", with_loss::<E>(0.02)),
            format!("queue in ms, speed: {:.1?}", queue_left::<E>()),
            format!("idle, rate before and after, speed: {:.1?}", idle::<E>()),
            format!("faster, s and speed: {:.1?}", faster::<E>()),
            format!("slower, rate before and after: {:.1?}", slower::<E>()),
            format!("outage, s and speed: {:.1?}", outage::<E>()),
            format!("bad reports, queue: {:.1?}", bad_reports::<E>(LINES[0])),
            format!("bad reports, policer: {:.1?}", bad_reports::<E>(LINES[1])),
            format!("light, rate and speed: {:.2?}", light::<E>(true, 5.0, (1.0, 20.0))),
            format!("light, new path: {:.2?}", light::<E>(false, 5.0, (1.0, 20.0))),
            format!("phone with a cap at 5: {:.2?}", spills::<E>(5.0, 0.0, short_out)),
            format!("phone with a cap at 20: {:.2?}", spills::<E>(20.0, 0.0, short_out)),
            format!("phone with a cap at 80: {:.2?}", spills::<E>(80.0, 0.0, short_out)),
            format!("from 1 Mbit/s to 100, s: {:.1}", from_very_slow::<E>(1.0)),
            format!("from 2 Mbit/s to 100, s: {:.1}", from_very_slow::<E>(2.0)),
            format!("second line falls to 5: {:.1?}", after_a_fall::<E>(5.0)),
            format!("second line falls to 10: {:.1?}", after_a_fall::<E>(10.0)),
        ];
        rows.extend(LOSSY.map(|case| {
            let [first, fourth] = new_path::<E>(case, 60.0, 240.0);
            format!("new path {case:?}, minutes 1 and 4: {first:.1?} {fourth:.1?}")
        }));
        rows.join("\n  ")
    }
    let (old, new) = (all::<PathRate>("PathRate"), all::<DeliveryRate>("DeliveryRate"));
    eprintln!("{old}\n{new}");
}
