//! A small, bounded reader and writer for DNS messages (RFC 1035).
//!
//! It runs with administrator rights on bytes from any program on the PC and from the
//! network, so everything is bounded: messages up to [`MAX_ANSWER`] bytes, at most
//! [`MAX_RECORDS`] records looked at, names up to 255 bytes, and at most [`MAX_POINTERS`]
//! compression pointers per name (so a pointer loop can't run forever). Every read is checked;
//! a bad message is an error, never a panic.

use std::ops::Range;

/// Longest query accepted from the adapter (classic DNS over UDP).
pub const MAX_QUERY: usize = 512;
/// Longest answer accepted from an upstream server or given to a program.
pub const MAX_ANSWER: usize = 4096;
/// Most records looked at in one answer. An answer with more is passed on, but not cached.
pub const MAX_RECORDS: usize = 64;
/// Most compression pointers followed in one name.
pub const MAX_POINTERS: usize = 16;
/// Longest name in wire form, length bytes and the final zero included.
const MAX_NAME: usize = 255;

pub const HEADER_LEN: usize = 12;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;

/// Header flag bits.
pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const OPCODE_MASK: u16 = 0x7800;

/// Response codes.
pub mod rcode {
    pub const NOERROR: u8 = 0;
    pub const FORMERR: u8 = 1;
    pub const SERVFAIL: u8 = 2;
    pub const NXDOMAIN: u8 = 3;
    pub const NOTIMP: u8 = 4;
    pub const REFUSED: u8 = 5;
}

/// The message is not valid DNS (or is beyond the bounds above).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qd: u16,
    pub an: u16,
    pub ns: u16,
    pub ar: u16,
}

impl Header {
    pub fn opcode(&self) -> u16 {
        (self.flags & OPCODE_MASK) >> 11
    }

    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000f) as u8
    }
}

/// The header, or `None` if the message is shorter than a header.
pub fn header(msg: &[u8]) -> Option<Header> {
    let h = msg.get(..HEADER_LEN)?;
    let word = |i: usize| u16::from_be_bytes([h[i], h[i + 1]]);
    Some(Header { id: word(0), flags: word(2), qd: word(4), an: word(6), ns: word(8), ar: word(10) })
}

/// A name in wire form without compression, lower-cased (ASCII), ending in the zero byte.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name(Vec<u8>);

impl Name {
    /// The name as text, like `www.example.com` (lower-case, no trailing dot). `None` for the
    /// root name and for names with bytes other than `a-z`, `0-9`, `-` and `_`: those can't
    /// match a domain rule and are not recorded.
    pub fn text(&self) -> Option<String> {
        let mut out = String::new();
        let mut p = 0;
        while let Some(&len) = self.0.get(p) {
            if len == 0 {
                break;
            }
            let label = self.0.get(p + 1..p + 1 + usize::from(len))?;
            if !label.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_') {
                return None;
            }
            if !out.is_empty() {
                out.push('.');
            }
            out.extend(label.iter().map(|b| char::from(*b)));
            p += 1 + usize::from(len);
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Reads the name at `start`. Returns it and the position just after it (after the first
/// pointer, if the name uses one).
pub fn read_name(msg: &[u8], start: usize) -> Result<(Name, usize), Malformed> {
    let mut wire = Vec::new();
    let mut pos = start;
    let mut end = None;
    let mut pointers = 0;
    loop {
        let len = *msg.get(pos).ok_or(Malformed)?;
        match len & 0xc0 {
            0x00 if len == 0 => {
                wire.push(0);
                return Ok((Name(wire), end.unwrap_or(pos + 1)));
            }
            0x00 => {
                let n = usize::from(len);
                let label = msg.get(pos + 1..pos + 1 + n).ok_or(Malformed)?;
                // Room for this label and the final zero.
                if wire.len() + 1 + n + 1 > MAX_NAME {
                    return Err(Malformed);
                }
                wire.push(len);
                wire.extend(label.iter().map(u8::to_ascii_lowercase));
                pos += 1 + n;
            }
            0xc0 => {
                let low = *msg.get(pos + 1).ok_or(Malformed)?;
                let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
                pointers += 1;
                // Only backwards, and only a few: a loop ends here.
                if target >= pos || pointers > MAX_POINTERS {
                    return Err(Malformed);
                }
                end.get_or_insert(pos + 2);
                pos = target;
            }
            _ => return Err(Malformed), // the old label types 01 and 10
        }
    }
}

fn u16_at(msg: &[u8], at: usize) -> Result<u16, Malformed> {
    let b = msg.get(at..at + 2).ok_or(Malformed)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn u32_at(msg: &[u8], at: usize) -> Result<u32, Malformed> {
    let b = msg.get(at..at + 4).ok_or(Malformed)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
    /// Where the question ends: `msg[HEADER_LEN..end]` is the question as written.
    pub end: usize,
}

/// The first question (right after the header).
pub fn question(msg: &[u8]) -> Result<Question, Malformed> {
    let (name, at) = read_name(msg, HEADER_LEN)?;
    Ok(Question { name, qtype: u16_at(msg, at)?, qclass: u16_at(msg, at + 2)?, end: at + 4 })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Answer,
    Authority,
    Additional,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub section: Section,
    pub name: Name,
    pub rtype: u16,
    pub class: u16,
    /// Seconds. Values with the top bit set count as 0 (RFC 2181).
    pub ttl: u32,
    /// Where the TTL is written in the message.
    pub ttl_at: usize,
    pub rdata: Range<usize>,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub header: Header,
    pub question: Option<Question>,
    /// The first [`MAX_RECORDS`] records.
    pub records: Vec<Record>,
    /// Whether `records` holds every record of the message.
    pub complete: bool,
}

/// Reads a whole message: header, at most one question, and up to [`MAX_RECORDS`] records.
pub fn parse_message(msg: &[u8]) -> Result<Message, Malformed> {
    if msg.len() > MAX_ANSWER {
        return Err(Malformed);
    }
    let header = header(msg).ok_or(Malformed)?;
    let (question, mut at) = match header.qd {
        0 => (None, HEADER_LEN),
        1 => {
            let q = question(msg)?;
            let end = q.end;
            (Some(q), end)
        }
        _ => return Err(Malformed),
    };
    let sections = [(Section::Answer, header.an), (Section::Authority, header.ns), (Section::Additional, header.ar)];
    let total: usize = sections.iter().map(|(_, n)| usize::from(*n)).sum();
    let mut records = Vec::new();
    'all: for (section, count) in sections {
        for _ in 0..count {
            if records.len() >= MAX_RECORDS {
                break 'all;
            }
            let (name, p) = read_name(msg, at)?;
            let rtype = u16_at(msg, p)?;
            let class = u16_at(msg, p + 2)?;
            let ttl = u32_at(msg, p + 4)?;
            let rdlen = usize::from(u16_at(msg, p + 8)?);
            let start = p + 10;
            if start + rdlen > msg.len() {
                return Err(Malformed);
            }
            let ttl = if ttl > i32::MAX as u32 { 0 } else { ttl };
            records.push(Record { section, name, rtype, class, ttl, ttl_at: p + 4, rdata: start..start + rdlen });
            at = start + rdlen;
        }
    }
    Ok(Message { header, question, complete: records.len() == total, records })
}

/// Lowers the UDP answer size of the message's EDNS OPT record to at most `max`. A message
/// without OPT is left as it is (none is added).
pub fn cap_edns_size(msg: &mut [u8], max: u16) {
    let Ok(parsed) = parse_message(msg) else { return };
    for r in parsed.records.iter().filter(|r| r.section == Section::Additional && r.rtype == TYPE_OPT) {
        // The OPT record keeps the size in its class field, just before the TTL.
        if r.class > max
            && let Some(b) = r.ttl_at.checked_sub(2).and_then(|at| msg.get_mut(at..at + 2))
        {
            b.copy_from_slice(&max.to_be_bytes());
        }
    }
}

/// Writes a new message id.
pub fn set_id(msg: &mut [u8], id: u16) {
    if let Some(b) = msg.get_mut(..2) {
        b.copy_from_slice(&id.to_be_bytes());
    }
}

/// A reply to `query` with no records and response code `rc`. It has the query's id, opcode
/// and "recursion desired" flag. With `question_end`, the query's question
/// (`query[HEADER_LEN..question_end]`) is repeated. `query` must be at least a header long.
pub fn error_reply(query: &[u8], question_end: Option<usize>, rc: u8) -> Vec<u8> {
    let Some(h) = header(query) else { return Vec::new() };
    let question = question_end.and_then(|end| query.get(HEADER_LEN..end)).unwrap_or(&[]);
    let flags = FLAG_QR | (h.flags & (OPCODE_MASK | FLAG_RD)) | FLAG_RA | u16::from(rc & 0x0f);
    let mut out = Vec::with_capacity(HEADER_LEN + question.len());
    out.extend_from_slice(&h.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&u16::from(!question.is_empty()).to_be_bytes());
    out.extend_from_slice(&[0; 6]);
    out.extend_from_slice(question);
    out
}
