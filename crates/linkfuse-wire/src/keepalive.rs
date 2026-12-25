//! The payload of a keep-alive and of its answer.
//!
//! The PC's keep-alive carries its send time (`STAMP_LEN` bytes); the server sends it back,
//! which gives the PC the path's round-trip time. That is all a 0.7 server does, and all a 0.8
//! server does for a PC without the `PRIORITY` feature.
//!
//! With `PRIORITY` (0.8), the server adds its own send time to the answer, in microseconds
//! since its own start (`STAMPED_LEN` bytes in all). The PC's receive time minus that stamp is
//! the one-way delay of the download direction plus the offset between the two clocks. The
//! offset stays the same, so how much that difference grows over the lowest of the last 10 s
//! is how much the download's queue grew: an upload's queue does not count, as it would in
//! the round trip.
//!
//! From 0.9 the server also reads the PC's stamp, with `PRIORITY` and `TIMED`: in the same way it
//! measures how much the upload's queue grew, and tells the PC in its reports. So that stamp is
//! not free to change: it is the send time in nanoseconds, on one clock that does not start over.

/// The PC's keep-alive payload: its send time in nanoseconds, big-endian.
pub const STAMP_LEN: usize = 8;

/// The server's answer with its own stamp: the PC's stamp, then the server's send time in
/// microseconds, big-endian.
pub const STAMPED_LEN: usize = STAMP_LEN + 8;

/// The server's answer to a keep-alive with `payload`, with its own send time `server_us`.
/// `None` when the payload is not one stamp: it then goes back as it came.
pub fn stamped(payload: &[u8], server_us: u64) -> Option<[u8; STAMPED_LEN]> {
    let own: [u8; STAMP_LEN] = payload.try_into().ok()?;
    let mut answer = [0u8; STAMPED_LEN];
    answer[..STAMP_LEN].copy_from_slice(&own);
    answer[STAMP_LEN..].copy_from_slice(&server_us.to_be_bytes());
    Some(answer)
}

/// The stamps of an answer: the PC's own, and the server's when it added one. `None` for an
/// answer of any other length.
pub fn read(answer: &[u8]) -> Option<(u64, Option<u64>)> {
    let own = |bytes: &[u8]| bytes.try_into().ok().map(u64::from_be_bytes);
    match answer.len() {
        STAMP_LEN => Some((own(answer)?, None)),
        STAMPED_LEN => Some((own(&answer[..STAMP_LEN])?, own(&answer[STAMP_LEN..]))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stamp_goes_round_and_comes_back_with_the_servers() {
        let pc = 1_234_567_890_123_u64.to_be_bytes();
        // Without the server's stamp: as 0.7.
        assert_eq!(read(&pc), Some((1_234_567_890_123, None)));
        let answer = stamped(&pc, 42_000_017).expect("one stamp");
        assert_eq!(answer.len(), STAMPED_LEN);
        assert_eq!(&answer[..STAMP_LEN], &pc);
        assert_eq!(read(&answer), Some((1_234_567_890_123, Some(42_000_017))));
        assert_eq!(
            read(&stamped(&[0xFF; 8], u64::MAX).expect("one stamp")),
            Some((u64::MAX, Some(u64::MAX)))
        );
    }

    #[test]
    fn other_payloads_are_not_stamped_nor_read() {
        for len in [0, 1, 7, 9, 15, 16, 17, 64] {
            let payload = vec![7u8; len];
            assert_eq!(stamped(&payload, 1), None, "{len} bytes");
        }
        for len in [0, 1, 7, 9, 15, 17, 64] {
            assert_eq!(read(&vec![7u8; len]), None, "{len} bytes");
        }
    }
}
