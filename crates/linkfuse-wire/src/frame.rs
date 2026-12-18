//! The fixed 16-byte header at the start of every tunnel datagram.
//!
//! Layout, in order: version (1 byte), kind (1), path (1), flags (1), session (4, big-endian),
//! counter (8, big-endian). The header is also the associated data of the encryption, so a
//! changed header fails to decrypt.
//!
//! The flags byte was a reserved byte, always 0, up to 0.7. A 0.7 peer refuses a datagram
//! whose byte is not 0, so flags are sent only to a peer whose `Hello` said it reads them.
//! `Header::parse` still refuses them, as 0.7 did; `Header::parse_flagged` takes the known ones.

/// The protocol version. Both ends must use the same one.
pub const VERSION: u8 = 1;

/// Length of the header in bytes.
pub const HEADER_LEN: usize = 16;

/// The largest datagram we send or accept, header included.
pub const MAX_DATAGRAM: usize = 1500;

/// What a datagram carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    HandshakeInit = 1,
    HandshakeResp = 2,
    Data = 3,
    Keepalive = 4,
    PathActive = 5,
    /// A control message (0.8, `crate::control`). A 0.7 peer drops it as an unknown kind.
    Control = 6,
}

impl Kind {
    fn from_byte(b: u8) -> Option<Kind> {
        match b {
            1 => Some(Kind::HandshakeInit),
            2 => Some(Kind::HandshakeResp),
            3 => Some(Kind::Data),
            4 => Some(Kind::Keepalive),
            5 => Some(Kind::PathActive),
            6 => Some(Kind::Control),
            _ => None,
        }
    }
}

/// The per-datagram flags in header byte 3 (0.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Flags(pub u8);

impl Flags {
    /// No flags: the header byte is 0, as in 0.7.
    pub const NONE: Flags = Flags(0);
    /// Bonded: the receiver puts it back in order before delivery.
    pub const BONDED: Flags = Flags(0x01);
    /// A send-twice copy. It never moves a path's address.
    pub const COPY: Flags = Flags(0x02);
    /// Interactive traffic (small packets, games): sent before bulk traffic.
    pub const INTERACTIVE: Flags = Flags(0x04);
    /// The flow wants copies downstream too.
    pub const TWICE: Flags = Flags(0x08);
    /// Every flag this version knows. Other bits are refused.
    pub const KNOWN: Flags = Flags(0x0F);

    /// True when every bit of `other` is set here.
    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bits of both.
    pub const fn union(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }
}

/// Why a datagram was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("the datagram is shorter than the {HEADER_LEN}-byte header")]
    TooShort,
    #[error("the datagram is longer than {MAX_DATAGRAM} bytes")]
    TooLong,
    #[error("protocol version {0} is not supported (this side speaks version {VERSION})")]
    BadVersion(u8),
    #[error("unknown datagram kind {0}")]
    BadKind(u8),
    #[error("the reserved header byte is not 0")]
    Reserved,
    #[error("the header flags {0:#04x} have bits this version does not know")]
    UnknownFlags(u8),
}

/// The header of one datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub kind: Kind,
    pub session: u32,
    pub path: u8,
    pub counter: u64,
    /// Byte 3. `Flags::NONE` in every datagram up to 0.7.
    pub flags: Flags,
}

impl Header {
    /// A header of this protocol's `VERSION`, without flags.
    pub fn new(kind: Kind, session: u32, path: u8, counter: u64) -> Header {
        Header {
            version: VERSION,
            kind,
            session,
            path,
            counter,
            flags: Flags::NONE,
        }
    }

    /// Reads the header at the start of `buf`. Returns it and the bytes after it.
    /// It does not allocate. Like 0.7, it refuses a header with flags (`Reserved`).
    pub fn parse(buf: &[u8]) -> Result<(Header, &[u8]), FrameError> {
        Header::parse_with(buf, false)
    }

    /// Like `parse`, but takes the known flags. Refuses unknown flag bits (`UnknownFlags`).
    /// Handshake messages never carry flags: on them any flag is refused (`Reserved`), as 0.7
    /// does.
    pub fn parse_flagged(buf: &[u8]) -> Result<(Header, &[u8]), FrameError> {
        Header::parse_with(buf, true)
    }

    /// `parse_flagged` when `flags_ok`, else `parse`.
    pub(crate) fn parse_with(buf: &[u8], flags_ok: bool) -> Result<(Header, &[u8]), FrameError> {
        // Check the size first, before looking at any byte.
        if buf.len() > MAX_DATAGRAM {
            return Err(FrameError::TooLong);
        }
        let (head, rest) = buf
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(FrameError::TooShort)?;
        let [version, kind, path, flags, s0, s1, s2, s3, c @ ..] = *head;
        if version != VERSION {
            return Err(FrameError::BadVersion(version));
        }
        let kind = Kind::from_byte(kind).ok_or(FrameError::BadKind(kind))?;
        let handshake = matches!(kind, Kind::HandshakeInit | Kind::HandshakeResp);
        if flags != 0 && (!flags_ok || handshake) {
            return Err(FrameError::Reserved);
        }
        if !Flags::KNOWN.contains(Flags(flags)) {
            return Err(FrameError::UnknownFlags(flags));
        }
        let header = Header {
            version,
            kind,
            session: u32::from_be_bytes([s0, s1, s2, s3]),
            path,
            counter: u64::from_be_bytes(c),
            flags: Flags(flags),
        };
        Ok((header, rest))
    }

    /// Appends the 16 header bytes to `out`.
    pub fn write(&self, out: &mut Vec<u8>) {
        // One append, not one per field: this runs for every datagram.
        let mut bytes = [0u8; HEADER_LEN];
        bytes[..4].copy_from_slice(&[self.version, self.kind as u8, self.path, self.flags.0]);
        bytes[4..8].copy_from_slice(&self.session.to_be_bytes());
        bytes[8..].copy_from_slice(&self.counter.to_be_bytes());
        out.extend_from_slice(&bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn sample() -> Header {
        Header {
            version: VERSION,
            kind: Kind::Data,
            session: 0x0102_0304,
            path: 7,
            counter: 0x1122_3344_5566_7788,
            flags: Flags::NONE,
        }
    }

    #[test]
    fn header_round_trips() {
        let mut out = Vec::new();
        sample().write(&mut out);
        assert_eq!(out.len(), HEADER_LEN);
        assert_eq!(
            out,
            [
                1, 3, 7, 0, 1, 2, 3, 4, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
            ]
        );
        out.extend_from_slice(b"payload");
        let (header, rest) = Header::parse(&out).expect("parses");
        assert_eq!(header, sample());
        assert_eq!(rest, b"payload");
    }

    #[test]
    fn every_kind_round_trips() {
        for kind in [
            Kind::HandshakeInit,
            Kind::HandshakeResp,
            Kind::Data,
            Kind::Keepalive,
            Kind::PathActive,
            Kind::Control,
        ] {
            let mut out = Vec::new();
            Header { kind, ..sample() }.write(&mut out);
            assert_eq!(Header::parse(&out).map(|(h, _)| h.kind), Ok(kind));
        }
    }

    #[test]
    fn version_mismatch_is_reported_with_the_version() {
        let mut out = Vec::new();
        sample().write(&mut out);
        out[0] = 9;
        let err = Header::parse(&out).expect_err("refused");
        assert_eq!(err, FrameError::BadVersion(9));
        assert!(err.to_string().contains('9'), "{err}");
    }

    #[test]
    fn flags_round_trip() {
        for flags in [
            Flags::BONDED,
            Flags::COPY,
            Flags::INTERACTIVE,
            Flags::TWICE,
            Flags::KNOWN,
        ] {
            let h = Header { flags, ..sample() };
            let mut out = Vec::new();
            h.write(&mut out);
            assert_eq!(out[3], flags.0);
            out.extend_from_slice(b"rest");
            let (parsed, rest) = Header::parse_flagged(&out).expect("parses");
            assert_eq!(parsed, h);
            assert_eq!(parsed.flags, flags);
            assert_eq!(rest, b"rest");
        }
        // No flags: both parsers agree.
        let mut out = Vec::new();
        sample().write(&mut out);
        assert_eq!(Header::parse_flagged(&out), Header::parse(&out));
        assert_eq!(Header::parse(&out).map(|(h, _)| h.flags), Ok(Flags::NONE));
    }

    #[test]
    fn parse_refuses_flags_like_0_7() {
        let mut out = Vec::new();
        Header {
            flags: Flags::BONDED,
            ..sample()
        }
        .write(&mut out);
        assert_eq!(out[3], 0x01);
        assert_eq!(Header::parse(&out), Err(FrameError::Reserved));
    }

    #[test]
    fn unknown_flag_bits_are_refused() {
        let mut out = Vec::new();
        sample().write(&mut out);
        for b in 0..=255u8 {
            out[3] = b;
            let got = Header::parse_flagged(&out).map(|(h, _)| h.flags);
            if b & !Flags::KNOWN.0 == 0 {
                assert_eq!(got, Ok(Flags(b)), "flags byte {b:#x}");
            } else {
                assert_eq!(got, Err(FrameError::UnknownFlags(b)), "flags byte {b:#x}");
            }
        }
        out[3] = 0x10;
        assert_eq!(
            Header::parse_flagged(&out),
            Err(FrameError::UnknownFlags(0x10))
        );
    }

    #[test]
    fn handshake_headers_never_take_flags() {
        for kind in [Kind::HandshakeInit, Kind::HandshakeResp] {
            for flags in [Flags::BONDED, Flags::COPY, Flags::KNOWN, Flags(0x10)] {
                let mut out = Vec::new();
                Header {
                    kind,
                    flags,
                    ..sample()
                }
                .write(&mut out);
                assert_eq!(Header::parse_flagged(&out), Err(FrameError::Reserved));
                assert_eq!(Header::parse(&out), Err(FrameError::Reserved));
            }
            let mut out = Vec::new();
            Header { kind, ..sample() }.write(&mut out);
            assert_eq!(Header::parse_flagged(&out).map(|(h, _)| h.kind), Ok(kind));
        }
    }

    #[test]
    fn flags_contains_and_union() {
        let both = Flags::BONDED.union(Flags::TWICE);
        assert_eq!(both, Flags(0x09));
        assert!(both.contains(Flags::BONDED));
        assert!(both.contains(Flags::TWICE));
        assert!(both.contains(Flags::NONE));
        assert!(!both.contains(Flags::COPY));
        assert!(!both.contains(Flags::BONDED.union(Flags::COPY)));
        assert!(Flags::KNOWN.contains(both));
        assert_eq!(
            Flags::BONDED
                .union(Flags::COPY)
                .union(Flags::INTERACTIVE)
                .union(Flags::TWICE),
            Flags::KNOWN
        );
        assert_eq!(Flags::default(), Flags::NONE);
    }

    #[test]
    fn bad_kind_is_refused() {
        let mut out = Vec::new();
        sample().write(&mut out);
        for k in [0u8, 7, 255] {
            out[1] = k;
            assert_eq!(Header::parse(&out), Err(FrameError::BadKind(k)));
        }
    }

    #[test]
    fn non_zero_reserved_byte_is_refused() {
        let mut out = Vec::new();
        sample().write(&mut out);
        out[3] = 1;
        assert_eq!(Header::parse(&out), Err(FrameError::Reserved));
    }

    #[test]
    fn short_and_long_datagrams_are_refused() {
        let mut out = Vec::new();
        sample().write(&mut out);
        assert_eq!(
            Header::parse(&out[..HEADER_LEN - 1]),
            Err(FrameError::TooShort)
        );
        assert_eq!(Header::parse(&[]), Err(FrameError::TooShort));
        out.resize(MAX_DATAGRAM, 0);
        assert!(Header::parse(&out).is_ok());
        out.push(0);
        assert_eq!(Header::parse(&out), Err(FrameError::TooLong));
        // Too long is checked first, even when the header is bad.
        out[0] = 9;
        assert_eq!(Header::parse(&out), Err(FrameError::TooLong));
    }

    #[test]
    fn exactly_header_length_gives_empty_payload() {
        let mut out = Vec::new();
        sample().write(&mut out);
        let (header, rest) = Header::parse(&out).expect("parses");
        assert_eq!(header, sample());
        assert!(rest.is_empty());
    }

    #[test]
    fn size_boundaries_are_exact() {
        let mut out = Vec::new();
        sample().write(&mut out);
        out.resize(MAX_DATAGRAM, 0xAB);
        let (_, rest) = Header::parse(&out).expect("1500 bytes parse");
        assert_eq!(rest.len(), MAX_DATAGRAM - HEADER_LEN);
        out.push(0xAB);
        assert_eq!(out.len(), MAX_DATAGRAM + 1);
        assert_eq!(Header::parse(&out), Err(FrameError::TooLong));
        assert_eq!(
            Header::parse(&out[..HEADER_LEN]).map(|(_, r)| r.len()),
            Ok(0)
        );
    }

    #[test]
    fn every_kind_byte_is_mapped_or_refused() {
        let mut out = Vec::new();
        sample().write(&mut out);
        for b in 0..=255u8 {
            out[1] = b;
            let got = Header::parse(&out).map(|(h, _)| h.kind);
            let want = match b {
                1 => Ok(Kind::HandshakeInit),
                2 => Ok(Kind::HandshakeResp),
                3 => Ok(Kind::Data),
                4 => Ok(Kind::Keepalive),
                5 => Ok(Kind::PathActive),
                6 => Ok(Kind::Control),
                _ => Err(FrameError::BadKind(b)),
            };
            assert_eq!(got, want, "kind byte {b}");
        }
    }

    #[test]
    fn checks_run_in_the_documented_order() {
        let mut bad = [0u8; HEADER_LEN];
        bad[0] = 9; // bad version
        bad[1] = 99; // bad kind
        bad[3] = 1; // bad reserved
        // Too short wins over everything in the header.
        assert_eq!(
            Header::parse(&bad[..HEADER_LEN - 1]),
            Err(FrameError::TooShort)
        );
        // Version before kind before reserved.
        assert_eq!(Header::parse(&bad), Err(FrameError::BadVersion(9)));
        bad[0] = VERSION;
        assert_eq!(Header::parse(&bad), Err(FrameError::BadKind(99)));
        bad[1] = Kind::Data as u8;
        assert_eq!(Header::parse(&bad), Err(FrameError::Reserved));
        // Too long wins over a bad version, kind and reserved byte together.
        let mut long = vec![0u8; MAX_DATAGRAM + 1];
        long[0] = 9;
        long[1] = 99;
        long[3] = 1;
        assert_eq!(Header::parse(&long), Err(FrameError::TooLong));
    }

    #[test]
    fn big_endian_positions_are_pinned() {
        let bytes = [
            1u8, 4, 0xEE, 0, 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0x01, 0x02,
        ];
        let (h, rest) = Header::parse(&bytes).expect("parses");
        assert_eq!(h.kind, Kind::Keepalive);
        assert_eq!(h.path, 0xEE);
        assert_eq!(h.session, 0xDEAD_BEEF);
        assert_eq!(h.counter, 0x0102);
        assert!(rest.is_empty());

        let mut out = Vec::new();
        Header {
            version: VERSION,
            kind: Kind::Keepalive,
            session: 0xDEAD_BEEF,
            path: 0xEE,
            counter: u64::MAX - 1,
            flags: Flags::NONE,
        }
        .write(&mut out);
        assert_eq!(&out[4..8], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(
            &out[8..16],
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE]
        );
    }

    #[test]
    fn payload_is_exactly_the_remainder_and_borrowed() {
        let mut out = Vec::new();
        sample().write(&mut out);
        out.extend_from_slice(&[9, 8, 7, 6, 5]);
        let (_, rest) = Header::parse(&out).expect("parses");
        assert_eq!(rest, &[9, 8, 7, 6, 5]);
        assert!(std::ptr::eq(rest.as_ptr(), out[HEADER_LEN..].as_ptr()));
    }

    #[test]
    fn write_appends_and_keeps_existing_bytes() {
        let mut out = vec![0xFF, 0xFE];
        sample().write(&mut out);
        assert_eq!(out.len(), 2 + HEADER_LEN);
        assert_eq!(&out[..2], &[0xFF, 0xFE]);
        assert_eq!(Header::parse(&out[2..]).map(|(h, _)| h), Ok(sample()));
    }

    fn any_kind() -> impl Strategy<Value = Kind> {
        prop_oneof![
            Just(Kind::HandshakeInit),
            Just(Kind::HandshakeResp),
            Just(Kind::Data),
            Just(Kind::Keepalive),
            Just(Kind::PathActive),
            Just(Kind::Control),
        ]
    }

    #[test]
    fn new_sets_the_version() {
        let h = Header::new(Kind::Data, 0x0102_0304, 7, 0x1122_3344_5566_7788);
        assert_eq!(h, sample());
        assert_eq!(h.version, VERSION);
    }

    proptest! {
        #[test]
        fn valid_headers_round_trip_with_payload(
            kind in any_kind(),
            session in any::<u32>(),
            path in any::<u8>(),
            counter in any::<u64>(),
            payload in proptest::collection::vec(any::<u8>(), 0..=MAX_DATAGRAM - HEADER_LEN),
        ) {
            let h = Header::new(kind, session, path, counter);
            let mut out = Vec::new();
            h.write(&mut out);
            out.extend_from_slice(&payload);
            let (parsed, rest) = Header::parse(&out).expect("a valid header parses");
            prop_assert_eq!(parsed, h);
            prop_assert_eq!(rest, &payload[..]);
        }

        #[test]
        fn parse_never_panics_on_random_bytes(
            bytes in proptest::collection::vec(any::<u8>(), 0..2000)
        ) {
            if let Ok((header, rest)) = Header::parse(&bytes) {
                prop_assert_eq!(rest.len(), bytes.len() - HEADER_LEN);
                let mut out = Vec::new();
                header.write(&mut out);
                prop_assert_eq!(&out[..], &bytes[..HEADER_LEN]);
            }
            if let Ok((header, rest)) = Header::parse_flagged(&bytes) {
                prop_assert_eq!(rest.len(), bytes.len() - HEADER_LEN);
                prop_assert!(Flags::KNOWN.contains(header.flags));
                let mut out = Vec::new();
                header.write(&mut out);
                prop_assert_eq!(&out[..], &bytes[..HEADER_LEN]);
            }
        }
    }
}
