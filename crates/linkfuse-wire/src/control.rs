//! Control messages (0.8; the timed report is new in 0.9). Each one is the payload of one
//! datagram of kind `Control`, so it is encrypted and authenticated like data.
//!
//! The two ends find out what the other understands with `Hello`: each side sends one per
//! session, and uses a feature only once the peer's `Hello` offered it too. A 0.7 peer drops
//! the `Control` datagram as an unknown kind and never answers, so the features stay off.
//!
//! Layout: one type byte, then fixed-size fields, big-endian. A path plan or a path report
//! (plain or timed) is a count byte and that many entries. Decoding is strict: a message with a
//! wrong length, unknown bits in an entry, a counter out of range, a duplicate path or more than
//! `MAX_PATHS` entries is refused.
//! Decoding never panics and allocates only the entry list.

use std::net::Ipv4Addr;

use crate::session::REKEY_AFTER_MESSAGES;
use crate::{MAX_PATHS, is_never_tunnelled};

/// The features one side offers in its `Hello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Features(pub u8);

impl Features {
    /// Bonding: flagged datagrams, path plans and path reports.
    pub const BONDING: Features = Features(1);
    /// Send twice: copies of a datagram on two paths.
    pub const TWICE: Features = Features(2);
    /// The server measures its round-trip time to an address on request.
    pub const MEASURE: Features = Features(4);
    /// Traffic priority is on at the PC (`[tunnel] priority`). The PC sends download reports
    /// while a download comes, and the server holds its downloads on each path just under the
    /// line's speed while those reports show the delay rising (`multipath::limit`). The PC
    /// offers it only with priority on.
    pub const PRIORITY: Features = Features(8);
    /// Every feature of 0.8.
    pub const ALL_08: Features = Features(15);
    /// Path reports with the time their bytes took (`Control::TimedReport`, 0.9).
    pub const TIMED: Features = Features(16);
    /// Every feature of 0.9.
    pub const ALL_09: Features = Features(31);

    /// True when every bit of `other` is set here.
    pub const fn contains(self, other: Features) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bits of both.
    pub const fn union(self, other: Features) -> Features {
        Features(self.0 | other.0)
    }

    /// The bits set in both: what two sides can use together. A newer peer may offer bits this
    /// side does not know; they drop out here.
    pub const fn intersection(self, other: Features) -> Features {
        Features(self.0 & other.0)
    }

    /// These bits without those of `other`.
    pub const fn without(self, other: Features) -> Features {
        Features(self.0 & !other.0)
    }
}

/// One path in the PC's plan for downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanEntry {
    pub path: u8,
    /// The path's share of the bonded download, per mille. Share 0 without `overflow` means
    /// copies only: the path never carries a bonded packet.
    pub share: u16,
    /// The path may take traffic the other paths cannot carry.
    pub overflow: bool,
    /// The path may carry send-twice copies.
    pub copies: bool,
}

/// What one side received on one path. The receiver cannot tell on which path a missing
/// counter was sent, so it reports what it got, and the sender works out the loss from what
/// it sent (`multipath::SentLog`).
///
/// Every authenticated datagram counts, of any kind. A copy (`Flags::COPY`) counts on the path
/// it arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportEntry {
    pub path: u8,
    /// Bytes received on the path since the last report: whole datagrams, header and tag
    /// included.
    pub bytes: u64,
    /// Datagrams received on the path in this session so far. It wraps at 2^32.
    pub packets: u32,
    /// The highest counter received on the path in this session. Below
    /// `session::REKEY_AFTER_MESSAGES`, as every counter is.
    pub highest: u64,
    /// How much the one-way delay rose, in microseconds. 0 when the sender cannot measure it.
    pub owd_rise_us: u32,
}

/// A `ReportEntry` with the time its bytes took to arrive (0.9). `bytes / span_us` is the speed
/// the path delivered, also when the report itself is late. A lost report loses its bytes and
/// its time together, so the next one is still right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimedEntry {
    pub entry: ReportEntry,
    /// The receiver's time from the last datagram counted in its report before to the last one
    /// counted in this one, in microseconds. 0 when there was none before: this report gives no
    /// speed.
    pub span_us: u32,
}

/// A control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// The features this side offers. Sent once per session.
    Hello { features: Features },
    /// The PC's plan: which paths carry downloads, and in what share.
    PathPlan(Vec<PlanEntry>),
    /// What the sender received per path.
    PathReport(Vec<ReportEntry>),
    /// The PC asks the server to measure its round-trip time to `addr`.
    MeasureRequest { id: u16, addr: Ipv4Addr },
    /// The server's answer to the request `id`. `None`: no answer from the address.
    MeasureResult { id: u16, rtt_us: Option<u32> },
    /// `PathReport` with times. Only for a peer that offered `Features::TIMED`.
    TimedReport(Vec<TimedEntry>),
}

/// Why a control message was refused. For the local caller only; never sent to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ControlError {
    #[error("the control message is empty")]
    Empty,
    #[error("unknown control message type {0}")]
    UnknownType(u8),
    #[error("the control message ends too early")]
    Truncated,
    #[error("the control message has bytes after its end")]
    Trailing,
    #[error("the control message has {0} entries; at most {MAX_PATHS} are allowed")]
    TooManyEntries(usize),
    #[error("the path shares add up to more than 1000 per mille")]
    ShareOver1000,
    #[error("path {0} is in the control message twice")]
    DuplicatePath(u8),
    #[error("the control message has a field with a value that is not allowed")]
    Malformed,
    #[error("the address to measure is not a public address")]
    Forbidden,
}

const HELLO: u8 = 1;
const PATH_PLAN: u8 = 2;
const PATH_REPORT: u8 = 3;
const MEASURE_REQUEST: u8 = 4;
const MEASURE_RESULT: u8 = 5;
const TIMED_REPORT: u8 = 6;

/// The bits of a plan entry's last byte.
const PLAN_OVERFLOW: u8 = 0x01;
const PLAN_COPIES: u8 = 0x02;

/// The largest sum of the shares in a plan: all of the download.
const ALL_SHARES: u32 = 1000;

impl Control {
    /// Appends the encoded message to `out`. A plan or report keeps only its first
    /// `MAX_PATHS` entries; send no more than that (debug builds stop on more).
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Control::Hello { features } => out.extend_from_slice(&[HELLO, features.0]),
            Control::PathPlan(entries) => {
                debug_assert!(
                    entries.len() <= MAX_PATHS,
                    "a plan has more than MAX_PATHS entries"
                );
                let entries = &entries[..entries.len().min(MAX_PATHS)];
                out.extend_from_slice(&[PATH_PLAN, entries.len() as u8]);
                for e in entries {
                    let bits = if e.overflow { PLAN_OVERFLOW } else { 0 }
                        | if e.copies { PLAN_COPIES } else { 0 };
                    out.push(e.path);
                    out.extend_from_slice(&e.share.to_be_bytes());
                    out.push(bits);
                }
            }
            Control::PathReport(entries) => {
                debug_assert!(
                    entries.len() <= MAX_PATHS,
                    "a report has more than MAX_PATHS entries"
                );
                let entries = &entries[..entries.len().min(MAX_PATHS)];
                out.extend_from_slice(&[PATH_REPORT, entries.len() as u8]);
                for e in entries {
                    e.encode(out);
                }
            }
            Control::MeasureRequest { id, addr } => {
                out.push(MEASURE_REQUEST);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&addr.octets());
            }
            Control::MeasureResult { id, rtt_us } => {
                out.push(MEASURE_RESULT);
                out.extend_from_slice(&id.to_be_bytes());
                out.push(u8::from(rtt_us.is_some()));
                out.extend_from_slice(&rtt_us.unwrap_or(0).to_be_bytes());
            }
            Control::TimedReport(entries) => {
                debug_assert!(
                    entries.len() <= MAX_PATHS,
                    "a report has more than MAX_PATHS entries"
                );
                let entries = &entries[..entries.len().min(MAX_PATHS)];
                out.extend_from_slice(&[TIMED_REPORT, entries.len() as u8]);
                for e in entries {
                    e.entry.encode(out);
                    out.extend_from_slice(&e.span_us.to_be_bytes());
                }
            }
        }
    }

    /// Reads one whole message. Refuses anything that `encode` would not have written, and a
    /// `MeasureRequest` for an address the tunnel never carries (`NEVER_TUNNELLED`).
    pub fn decode(bytes: &[u8]) -> Result<Control, ControlError> {
        let (&kind, rest) = bytes.split_first().ok_or(ControlError::Empty)?;
        let mut r = Reader(rest);
        let message = match kind {
            HELLO => Control::Hello {
                features: Features(r.u8()?),
            },
            PATH_PLAN => {
                let count = r.count()?;
                let mut entries: Vec<PlanEntry> = Vec::with_capacity(count);
                let mut shares = 0u32;
                for _ in 0..count {
                    let path = r.u8()?;
                    let share = r.u16()?;
                    let bits = r.u8()?;
                    if bits & !(PLAN_OVERFLOW | PLAN_COPIES) != 0 {
                        return Err(ControlError::Malformed);
                    }
                    if entries.iter().any(|e| e.path == path) {
                        return Err(ControlError::DuplicatePath(path));
                    }
                    shares += u32::from(share);
                    if shares > ALL_SHARES {
                        return Err(ControlError::ShareOver1000);
                    }
                    entries.push(PlanEntry {
                        path,
                        share,
                        overflow: bits & PLAN_OVERFLOW != 0,
                        copies: bits & PLAN_COPIES != 0,
                    });
                }
                Control::PathPlan(entries)
            }
            PATH_REPORT => {
                let count = r.count()?;
                let mut entries: Vec<ReportEntry> = Vec::with_capacity(count);
                for _ in 0..count {
                    let entry = r.report_entry()?;
                    if entries.iter().any(|e| e.path == entry.path) {
                        return Err(ControlError::DuplicatePath(entry.path));
                    }
                    entries.push(entry);
                }
                Control::PathReport(entries)
            }
            MEASURE_REQUEST => {
                let id = r.u16()?;
                let addr = Ipv4Addr::from(r.u32()?);
                if is_never_tunnelled(addr) {
                    return Err(ControlError::Forbidden);
                }
                Control::MeasureRequest { id, addr }
            }
            MEASURE_RESULT => {
                let id = r.u16()?;
                let present = r.u8()?;
                let rtt = r.u32()?;
                let rtt_us = match (present, rtt) {
                    (0, 0) => None,
                    (1, rtt) => Some(rtt),
                    _ => return Err(ControlError::Malformed),
                };
                Control::MeasureResult { id, rtt_us }
            }
            TIMED_REPORT => {
                let count = r.count()?;
                let mut entries: Vec<TimedEntry> = Vec::with_capacity(count);
                for _ in 0..count {
                    let entry = r.report_entry()?;
                    let span_us = r.u32()?;
                    if entries.iter().any(|e| e.entry.path == entry.path) {
                        return Err(ControlError::DuplicatePath(entry.path));
                    }
                    entries.push(TimedEntry { entry, span_us });
                }
                Control::TimedReport(entries)
            }
            other => return Err(ControlError::UnknownType(other)),
        };
        if !r.0.is_empty() {
            return Err(ControlError::Trailing);
        }
        Ok(message)
    }
}

impl ReportEntry {
    /// The 25 bytes of an entry, in both kinds of path report.
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.path);
        out.extend_from_slice(&self.bytes.to_be_bytes());
        out.extend_from_slice(&self.packets.to_be_bytes());
        out.extend_from_slice(&self.highest.to_be_bytes());
        out.extend_from_slice(&self.owd_rise_us.to_be_bytes());
    }
}

/// Reads fixed-size big-endian fields from the front of a slice.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], ControlError> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(ControlError::Truncated)?;
        self.0 = rest;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8, ControlError> {
        self.take::<1>().map(|[b]| b)
    }

    fn u16(&mut self) -> Result<u16, ControlError> {
        self.take().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32, ControlError> {
        self.take().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64, ControlError> {
        self.take().map(u64::from_be_bytes)
    }

    /// What `ReportEntry::encode` wrote. Refuses a highest counter that no datagram can have.
    fn report_entry(&mut self) -> Result<ReportEntry, ControlError> {
        let entry = ReportEntry {
            path: self.u8()?,
            bytes: self.u64()?,
            packets: self.u32()?,
            highest: self.u64()?,
            owd_rise_us: self.u32()?,
        };
        if entry.highest >= REKEY_AFTER_MESSAGES {
            return Err(ControlError::Malformed);
        }
        Ok(entry)
    }

    /// The count byte of a plan or report, at most `MAX_PATHS`.
    fn count(&mut self) -> Result<usize, ControlError> {
        let count = usize::from(self.u8()?);
        if count > MAX_PATHS {
            return Err(ControlError::TooManyEntries(count));
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn timed(path: u8, span_us: u32) -> TimedEntry {
        TimedEntry {
            entry: ReportEntry {
                path,
                bytes: 1_250_000,
                packets: 1_000,
                highest: REKEY_AFTER_MESSAGES - 1,
                owd_rise_us: 4_321,
            },
            span_us,
        }
    }

    fn samples() -> Vec<Control> {
        vec![
            Control::Hello {
                features: Features::ALL_08,
            },
            Control::Hello {
                features: Features(0),
            },
            Control::PathPlan(vec![]),
            Control::PathPlan(vec![
                PlanEntry {
                    path: 0,
                    share: 600,
                    overflow: false,
                    copies: true,
                },
                PlanEntry {
                    path: 3,
                    share: 400,
                    overflow: true,
                    copies: false,
                },
            ]),
            Control::PathPlan(
                (0..MAX_PATHS as u8)
                    .map(|path| PlanEntry {
                        path,
                        share: 125,
                        overflow: true,
                        copies: true,
                    })
                    .collect(),
            ),
            Control::PathReport(vec![]),
            Control::PathReport(vec![
                ReportEntry {
                    path: 1,
                    bytes: u64::MAX,
                    packets: u32::MAX,
                    highest: REKEY_AFTER_MESSAGES - 1,
                    owd_rise_us: 12_345,
                },
                ReportEntry {
                    path: 255,
                    bytes: 0,
                    packets: 0,
                    highest: 0,
                    owd_rise_us: 0,
                },
            ]),
            Control::TimedReport(vec![]),
            Control::TimedReport(vec![timed(1, 98_765)]),
            Control::TimedReport(
                (0..MAX_PATHS as u8)
                    .map(|path| timed(path, u32::MAX - u32::from(path)))
                    .collect(),
            ),
            Control::MeasureRequest {
                id: 0xBEEF,
                addr: Ipv4Addr::new(1, 1, 1, 1),
            },
            Control::MeasureResult {
                id: 1,
                rtt_us: Some(23_456),
            },
            Control::MeasureResult {
                id: u16::MAX,
                rtt_us: None,
            },
            Control::MeasureResult {
                id: 2,
                rtt_us: Some(0),
            },
        ]
    }

    fn encoded(c: &Control) -> Vec<u8> {
        let mut out = Vec::new();
        c.encode(&mut out);
        out
    }

    #[test]
    fn every_message_round_trips() {
        for c in samples() {
            let bytes = encoded(&c);
            assert_eq!(Control::decode(&bytes), Ok(c.clone()), "{c:?}");
        }
    }

    #[test]
    fn encode_appends() {
        let mut out = vec![0xAA];
        Control::Hello {
            features: Features::BONDING,
        }
        .encode(&mut out);
        assert_eq!(out, [0xAA, 1, 1]);
    }

    #[test]
    fn layout_is_pinned() {
        assert_eq!(
            encoded(&Control::Hello {
                features: Features::ALL_08
            }),
            [1, 15]
        );
        assert_eq!(
            encoded(&Control::PathPlan(vec![PlanEntry {
                path: 2,
                share: 0x0102,
                overflow: true,
                copies: true,
            }])),
            [2, 1, 2, 0x01, 0x02, 0x03]
        );
        assert_eq!(
            encoded(&Control::PathReport(vec![ReportEntry {
                path: 9,
                bytes: 0x0102_0304_0506_0708,
                packets: 0x1112_1314,
                highest: 0x0A21_2223_2425_2627,
                owd_rise_us: 0x3132_3334,
            }])),
            [
                3, 1, 9, 1, 2, 3, 4, 5, 6, 7, 8, 0x11, 0x12, 0x13, 0x14, 0x0A, 0x21, 0x22, 0x23,
                0x24, 0x25, 0x26, 0x27, 0x31, 0x32, 0x33, 0x34
            ]
        );
        assert_eq!(
            encoded(&Control::MeasureRequest {
                id: 0x0102,
                addr: Ipv4Addr::new(8, 8, 4, 4),
            }),
            [4, 1, 2, 8, 8, 4, 4]
        );
        assert_eq!(
            encoded(&Control::MeasureResult {
                id: 0x0102,
                rtt_us: Some(0x0A0B_0C0D),
            }),
            [5, 1, 2, 1, 0x0A, 0x0B, 0x0C, 0x0D]
        );
        assert_eq!(
            encoded(&Control::MeasureResult {
                id: 0x0102,
                rtt_us: None,
            }),
            [5, 1, 2, 0, 0, 0, 0, 0]
        );
        // A timed entry is the 25 bytes of a plain one, then the time.
        assert_eq!(
            encoded(&Control::TimedReport(vec![TimedEntry {
                entry: ReportEntry {
                    path: 9,
                    bytes: 0x0102_0304_0506_0708,
                    packets: 0x1112_1314,
                    highest: 0x0A21_2223_2425_2627,
                    owd_rise_us: 0x3132_3334,
                },
                span_us: 0x4142_4344,
            }])),
            [
                6, 1, 9, 1, 2, 3, 4, 5, 6, 7, 8, 0x11, 0x12, 0x13, 0x14, 0x0A, 0x21, 0x22, 0x23,
                0x24, 0x25, 0x26, 0x27, 0x31, 0x32, 0x33, 0x34, 0x41, 0x42, 0x43, 0x44
            ]
        );
    }

    #[test]
    fn decode_refuses_a_bad_timed_report() {
        let two = encoded(&Control::TimedReport(vec![timed(6, 1), timed(7, 1)]));
        assert_eq!(two.len(), 2 + 2 * 29);
        // 9 entries, all there.
        let mut nine = vec![6, MAX_PATHS as u8 + 1];
        for _ in 0..=MAX_PATHS {
            nine.extend_from_slice(&two[2..31]);
        }
        assert_eq!(
            Control::decode(&nine),
            Err(ControlError::TooManyEntries(MAX_PATHS + 1))
        );
        // One path twice.
        let mut twice = two.clone();
        twice[31] = 6;
        assert_eq!(Control::decode(&twice), Err(ControlError::DuplicatePath(6)));
        // One byte more, one byte less, and no count.
        let mut long = two.clone();
        long.push(0);
        assert_eq!(Control::decode(&long), Err(ControlError::Trailing));
        assert_eq!(
            Control::decode(&two[..two.len() - 1]),
            Err(ControlError::Truncated)
        );
        assert_eq!(Control::decode(&[6]), Err(ControlError::Truncated));
        // The highest counter is below REKEY_AFTER_MESSAGES, in every entry.
        for at in [2, 31] {
            let mut high = two.clone();
            high[at + 13..at + 21].copy_from_slice(&REKEY_AFTER_MESSAGES.to_be_bytes());
            assert_eq!(Control::decode(&high), Err(ControlError::Malformed));
        }
    }

    #[test]
    fn decode_refuses() {
        // Empty.
        assert_eq!(Control::decode(&[]), Err(ControlError::Empty));
        // Unknown type byte.
        for t in [0u8, 7, 255] {
            assert_eq!(Control::decode(&[t, 0]), Err(ControlError::UnknownType(t)));
        }
        // More than MAX_PATHS entries, in a plan and in a report.
        let mut plan = vec![2, MAX_PATHS as u8 + 1];
        for path in 0..=MAX_PATHS as u8 {
            plan.extend_from_slice(&[path, 0, 0, 0]);
        }
        assert_eq!(
            Control::decode(&plan),
            Err(ControlError::TooManyEntries(MAX_PATHS + 1))
        );
        assert_eq!(
            Control::decode(&[3, 255]),
            Err(ControlError::TooManyEntries(255))
        );
        // A count past the end.
        assert_eq!(
            Control::decode(&[2, 2, 0, 0, 1, 0]),
            Err(ControlError::Truncated)
        );
        assert_eq!(Control::decode(&[3, 1, 0]), Err(ControlError::Truncated));
        // Fixed fields cut short.
        for short in [
            &[1u8][..],
            &[2],
            &[3],
            &[4, 0, 1, 8, 8, 8],
            &[5, 0, 1, 1, 0, 0, 0],
        ] {
            assert_eq!(
                Control::decode(short),
                Err(ControlError::Truncated),
                "{short:?}"
            );
        }
        // Trailing bytes after each kind of message.
        for c in samples() {
            let mut bytes = encoded(&c);
            bytes.push(0);
            assert_eq!(
                Control::decode(&bytes),
                Err(ControlError::Trailing),
                "{c:?}"
            );
        }
        // Shares above 1000 in total, and one share alone above 1000.
        let over = Control::PathPlan(vec![
            PlanEntry {
                path: 0,
                share: 600,
                overflow: false,
                copies: false,
            },
            PlanEntry {
                path: 1,
                share: 401,
                overflow: false,
                copies: false,
            },
        ]);
        assert_eq!(
            Control::decode(&encoded(&over)),
            Err(ControlError::ShareOver1000)
        );
        assert_eq!(
            Control::decode(&[2, 1, 0, 0xFF, 0xFF, 0]),
            Err(ControlError::ShareOver1000)
        );
        // Exactly 1000 is fine.
        assert!(Control::decode(&[2, 1, 0, 0x03, 0xE8, 0]).is_ok());
        // Duplicate path ids.
        assert_eq!(
            Control::decode(&[2, 2, 4, 0, 1, 0, 4, 0, 1, 0]),
            Err(ControlError::DuplicatePath(4))
        );
        let mut report = vec![3, 2];
        for _ in 0..2 {
            report.push(6);
            report.extend_from_slice(&[0; 24]);
        }
        assert_eq!(
            Control::decode(&report),
            Err(ControlError::DuplicatePath(6))
        );
        // A report's highest counter is below REKEY_AFTER_MESSAGES, as every counter is.
        let mut report = vec![3, 1, 0];
        report.extend_from_slice(&[0; 12]);
        report.extend_from_slice(&REKEY_AFTER_MESSAGES.to_be_bytes());
        report.extend_from_slice(&[0; 4]);
        assert_eq!(Control::decode(&report), Err(ControlError::Malformed));
        report[15..23].copy_from_slice(&(REKEY_AFTER_MESSAGES - 1).to_be_bytes());
        assert!(Control::decode(&report).is_ok());
        // Unknown bits in a plan entry's flag byte.
        assert_eq!(
            Control::decode(&[2, 1, 0, 0, 1, 0x04]),
            Err(ControlError::Malformed)
        );
        // A measure result's presence byte is 0 or 1; "none" carries a zero time.
        assert_eq!(
            Control::decode(&[5, 0, 1, 2, 0, 0, 0, 0]),
            Err(ControlError::Malformed)
        );
        assert_eq!(
            Control::decode(&[5, 0, 1, 0, 0, 0, 0, 1]),
            Err(ControlError::Malformed)
        );
    }

    #[test]
    fn measure_request_refuses_never_tunnelled_addresses() {
        for addr in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
        ] {
            let bytes = encoded(&Control::MeasureRequest { id: 1, addr });
            assert_eq!(
                Control::decode(&bytes),
                Err(ControlError::Forbidden),
                "{addr}"
            );
        }
        // Every range of the shared list, at its first and last address.
        for (net, prefix) in crate::NEVER_TUNNELLED {
            let first = u32::from(net);
            let last = first | (u32::MAX >> prefix);
            for addr in [first, last] {
                let addr = Ipv4Addr::from(addr);
                let bytes = encoded(&Control::MeasureRequest { id: 1, addr });
                assert_eq!(
                    Control::decode(&bytes),
                    Err(ControlError::Forbidden),
                    "{addr}"
                );
            }
        }
        // Just outside a range is allowed.
        for addr in [Ipv4Addr::new(11, 0, 0, 0), Ipv4Addr::new(9, 255, 255, 255)] {
            let c = Control::MeasureRequest { id: 1, addr };
            assert_eq!(Control::decode(&encoded(&c)), Ok(c));
        }
    }

    /// Too many entries is a bug of the caller: debug builds stop on it, release builds keep
    /// the first `MAX_PATHS` entries.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "MAX_PATHS"))]
    fn encode_report_with_too_many_entries() {
        let report = Control::PathReport(
            (0..=MAX_PATHS as u8)
                .map(|path| ReportEntry {
                    path,
                    bytes: 1,
                    packets: 1,
                    highest: 0,
                    owd_rise_us: 0,
                })
                .collect(),
        );
        let bytes = encoded(&report);
        assert_eq!(bytes[1] as usize, MAX_PATHS);
        assert_eq!(bytes.len(), 2 + MAX_PATHS * 25);
    }

    /// See `encode_report_with_too_many_entries`.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "MAX_PATHS"))]
    fn encode_timed_report_with_too_many_entries() {
        let report = Control::TimedReport((0..=MAX_PATHS as u8).map(|p| timed(p, 1)).collect());
        let bytes = encoded(&report);
        assert_eq!(bytes[1] as usize, MAX_PATHS);
        assert_eq!(bytes.len(), 2 + MAX_PATHS * 29);
    }

    /// See `encode_report_with_too_many_entries`.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "MAX_PATHS"))]
    fn encode_writes_at_most_max_paths_entries() {
        let plan = Control::PathPlan(
            (0..20u8)
                .map(|path| PlanEntry {
                    path,
                    share: 0,
                    overflow: false,
                    copies: false,
                })
                .collect(),
        );
        let bytes = encoded(&plan);
        assert_eq!(bytes[1] as usize, MAX_PATHS);
        assert_eq!(bytes.len(), 2 + MAX_PATHS * 4);
        let Ok(Control::PathPlan(entries)) = Control::decode(&bytes) else {
            panic!("decodes");
        };
        assert_eq!(entries.len(), MAX_PATHS);
    }

    #[test]
    fn features_contains_and_intersection() {
        assert_eq!(Features::PRIORITY, Features(8));
        assert_eq!(Features::ALL_08, Features(15));
        assert!(Features::ALL_08.contains(Features::BONDING));
        assert!(Features::ALL_08.contains(Features::TWICE));
        assert!(Features::ALL_08.contains(Features::MEASURE));
        assert!(Features::ALL_08.contains(Features::PRIORITY));
        assert!(!Features::BONDING.contains(Features::TWICE));
        assert_eq!(Features::TIMED, Features(16));
        assert_eq!(Features::ALL_09, Features::ALL_08.union(Features::TIMED));
        assert!(!Features::ALL_08.contains(Features::TIMED));
        assert_eq!(Features::ALL_08.without(Features::PRIORITY), Features(7));
        assert_eq!(
            Features::BONDING.without(Features::TWICE),
            Features::BONDING
        );
        // A newer peer may offer bits this side does not know: only the common ones count.
        assert_eq!(
            Features(0xF3).intersection(Features::ALL_08),
            Features::BONDING.union(Features::TWICE)
        );
        assert_eq!(Features(0).intersection(Features::ALL_08), Features(0));
        // Unknown feature bits decode as they are.
        assert_eq!(
            Control::decode(&[1, 0xFF]),
            Ok(Control::Hello {
                features: Features(0xFF)
            })
        );
    }

    proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            if let Ok(c) = Control::decode(&bytes) {
                // What decodes encodes back to the same bytes.
                prop_assert_eq!(encoded(&c), bytes);
            }
        }

        #[test]
        fn decode_never_panics_on_likely_prefixes(
            kind in 1u8..=6,
            count in 0u8..=10,
            rest in proptest::collection::vec(any::<u8>(), 0..300),
        ) {
            let mut bytes = vec![kind, count];
            bytes.extend_from_slice(&rest);
            if let Ok(c) = Control::decode(&bytes) {
                prop_assert_eq!(encoded(&c), bytes);
            }
        }
    }
}
