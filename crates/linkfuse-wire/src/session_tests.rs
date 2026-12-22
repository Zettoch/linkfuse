//! Tests of the handshake and the sessions.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::*;
use crate::frame::{Flags, FrameError, HEADER_LEN, Header, Kind};
use crate::keys::StaticKeypair;

thread_local! {
    /// The key bytes of every `AeadKey` dropped on this thread, read after the wipe.
    static DROPPED_KEYS: RefCell<Vec<[u8; 32]>> = const { RefCell::new(Vec::new()) };
}

/// Called by `AeadKey::drop` in test builds, after the key was wiped.
pub(super) fn note_dropped_key(key: &[u8; 32]) {
    DROPPED_KEYS.with(|k| k.borrow_mut().push(*key));
}

fn take_dropped_keys() -> Vec<[u8; 32]> {
    DROPPED_KEYS.with(|k| std::mem::take(&mut *k.borrow_mut()))
}

struct Pair {
    client_key: StaticKeypair,
    server_key: StaticKeypair,
    client: Session,
    server: Session,
}

fn handshake(now: Instant) -> Pair {
    let client_key = StaticKeypair::generate();
    let server_key = StaticKeypair::generate();
    let (init, msg) = Initiator::new(&client_key, &server_key.public, now).expect("init");
    let mut responder = Responder::new();
    let (server, resp) = responder
        .respond(&server_key, &client_key.public, &msg, now)
        .expect("respond");
    let client = init.finish(&resp).expect("finish");
    Pair {
        client_key,
        server_key,
        client,
        server,
    }
}

fn seal(s: &mut Session, kind: Kind, path: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    s.seal(kind, path, payload, &mut out).expect("seal");
    out
}

fn open(s: &mut Session, datagram: &[u8]) -> Result<(Kind, u8, Vec<u8>), SessionError> {
    let mut out = Vec::new();
    let (kind, path) = s.open(datagram, &mut out)?;
    Ok((kind, path, out))
}

#[test]
fn handshake_completes_and_data_flows_both_ways() {
    let now = Instant::now();
    let mut p = handshake(now);
    assert_eq!(p.client.id(), p.server.id());
    assert!(p.client.is_initiator());
    assert!(!p.server.is_initiator());

    let d = seal(&mut p.client, Kind::Data, 2, b"hello server");
    assert_eq!(d.len(), HEADER_LEN + 12 + TAG_LEN);
    assert_eq!(
        open(&mut p.server, &d),
        Ok((Kind::Data, 2, b"hello server".to_vec()))
    );

    let d = seal(&mut p.server, Kind::Keepalive, 1, b"");
    assert_eq!(
        open(&mut p.client, &d),
        Ok((Kind::Keepalive, 1, Vec::new()))
    );

    for i in 0..10u8 {
        let d = seal(&mut p.server, Kind::PathActive, i, &[i; 3]);
        assert_eq!(
            open(&mut p.client, &d),
            Ok((Kind::PathActive, i, vec![i; 3]))
        );
    }
    // The plaintext is not in the datagram.
    let d = seal(&mut p.client, Kind::Data, 0, b"secret words here");
    assert!(!d.windows(6).any(|w| w == b"secret"));
}

#[test]
fn handshake_messages_have_the_documented_sizes() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let (_, msg) = Initiator::new(&client, &server.public, Instant::now()).expect("init");
    assert_eq!(msg.len(), HANDSHAKE_INIT_LEN);
    let (h, _) = Header::parse(&msg).expect("header");
    assert_eq!(h.kind, Kind::HandshakeInit);
    let (_, resp) = Responder::new()
        .respond(&server, &client.public, &msg, Instant::now())
        .expect("respond");
    assert_eq!(resp.len(), HANDSHAKE_RESP_LEN);
    let (rh, _) = Header::parse(&resp).expect("header");
    assert_eq!(rh.kind, Kind::HandshakeResp);
    assert_eq!(rh.session, h.session);
}

/// mac1 as WireGuard computes it, written out again with the `blake2` crate directly.
fn reference_mac1(server: &PublicKey, msg: &[u8]) -> [u8; MAC_LEN] {
    use blake2::digest::consts::U16;
    use blake2::digest::{Digest, KeyInit, Mac};
    let key = blake2::Blake2s256::new()
        .chain_update(b"mac1----")
        .chain_update(server.0)
        .finalize();
    let mut mac = <blake2::Blake2sMac<U16> as KeyInit>::new_from_slice(&key).expect("key");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A known answer, computed once outside Rust, so a mistake shared by `Mac1Key` and
/// `reference_mac1` (both use the `blake2` crate) is still caught.
///
/// Computed with Python 3's hashlib (its own BLAKE2 code, not RustCrypto):
///
/// ```text
/// import hashlib
/// pk = bytes(range(32))     # server public key 00 01 .. 1f
/// msg = bytes(range(100))   # message 00 01 .. 63
/// k = hashlib.blake2s(b"mac1----" + pk, digest_size=32).digest()
/// k.hex()                                                # the mac1 key
/// hashlib.blake2s(msg, digest_size=16, key=k).hexdigest()  # mac1 of msg
/// hashlib.blake2s(b"", digest_size=16, key=k).hexdigest()  # mac1 of an empty msg
/// ```
#[test]
fn mac1_matches_a_known_answer_from_python_hashlib() {
    let mut pk = [0u8; 32];
    for (i, b) in pk.iter_mut().enumerate() {
        *b = i as u8;
    }
    let msg: Vec<u8> = (0..100u8).collect();
    let key = Mac1Key::new(&PublicKey(pk));
    assert_eq!(
        hex(&key.0),
        "4fb2527ac956001553dc1ad9b55171b7d9daa3de1cdbcd71451830170c7e6cac"
    );
    assert_eq!(hex(&key.mac(&msg)), "eb9c42cc3a932ba428e627847384fc25");
    assert_eq!(hex(&key.mac(&[])), "f3746d8804ac15d109b1d49ada51ccee");
}

#[test]
fn init_ends_with_a_mac1_over_the_rest() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let (_, msg) = Initiator::new(&client, &server.public, Instant::now()).expect("init");
    assert_eq!(HANDSHAKE_INIT_LEN, 16 + 32 + 48 + 28 + 16);
    assert_eq!(msg.len(), HANDSHAKE_INIT_LEN);
    let (body, mac) = msg.split_at(HANDSHAKE_INIT_LEN - MAC_LEN);
    assert_eq!(mac, reference_mac1(&server.public, body));
    let key = Mac1Key::new(&server.public);
    assert_eq!(key.mac(body), reference_mac1(&server.public, body));
    assert!(key.verify(&msg));
    // A mac1 for another server's key does not verify.
    let other = StaticKeypair::generate();
    assert!(!Mac1Key::new(&other.public).verify(&msg));
}

#[test]
fn init_with_a_bad_mac1_is_refused() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let (_, msg) = Initiator::new(&client, &server.public, Instant::now()).expect("init");
    let key = Mac1Key::new(&server.public);
    for i in HANDSHAKE_INIT_LEN - MAC_LEN..HANDSHAKE_INIT_LEN {
        let mut bad = msg.clone();
        bad[i] ^= 0x80;
        assert!(!key.verify(&bad), "mac byte {i}");
        let r = Responder::new().respond(&server, &client.public, &bad, Instant::now());
        assert_eq!(r.map(|_| ()), Err(HandshakeError::BadMac1), "mac byte {i}");
    }
    // A body byte changed without a new mac1 fails the mac1 check too.
    let mut bad = msg.clone();
    bad[HEADER_LEN + 40] ^= 1;
    assert!(!key.verify(&bad));
    // Short, empty and over-long inputs are refused without a panic.
    assert!(!key.verify(&[]));
    assert!(!key.verify(&msg[..MAC_LEN - 1]));
    assert!(!key.verify(&msg[..msg.len() - 1]));
    let mut long = msg.clone();
    long.push(0);
    assert!(!key.verify(&long));
    // A mac1 made for the wrong server is refused.
    let other = StaticKeypair::generate();
    let (_, wrong) = Initiator::new(&client, &other.public, Instant::now()).expect("init");
    let r = Responder::new().respond(&server, &client.public, &wrong, Instant::now());
    assert_eq!(r.map(|_| ()), Err(HandshakeError::BadMac1));
}

/// Replaces the mac1 at the end of `init` with a valid one for `server`.
fn remac(server: &PublicKey, init: &mut [u8]) {
    let n = init.len() - MAC_LEN;
    let mac = Mac1Key::new(server).mac(&init[..n]);
    init[n..].copy_from_slice(&mac);
}

#[test]
fn unknown_client_key_is_refused() {
    let client = StaticKeypair::generate();
    let other = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let (_, msg) = Initiator::new(&client, &server.public, Instant::now()).expect("init");
    let mut responder = Responder::new();
    let err = responder
        .respond(&server, &other.public, &msg, Instant::now())
        .expect_err("refused");
    assert_eq!(err, HandshakeError::UnknownPeer);
    // The refusal did not record the timestamp: the allowed key still works.
    assert!(
        responder
            .respond(&server, &client.public, &msg, Instant::now())
            .is_ok()
    );
}

#[test]
fn init_for_another_server_is_refused() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let other = StaticKeypair::generate();
    let (_, mut msg) = Initiator::new(&client, &other.public, Instant::now()).expect("init");
    let err = Responder::new()
        .respond(&server, &client.public, &msg, Instant::now())
        .expect_err("refused");
    assert_eq!(err, HandshakeError::BadMac1);
    // Even with a mac1 for this server, Noise refuses it.
    remac(&server.public, &mut msg);
    let err = Responder::new()
        .respond(&server, &client.public, &msg, Instant::now())
        .expect_err("refused");
    assert_eq!(err, HandshakeError::Crypto);
}

#[test]
fn replayed_handshake_init_is_refused() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let now = Instant::now();
    let older = tai64n(std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    let newer = tai64n(std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_001));
    let (_, old_msg) =
        Initiator::with_timestamp(&client, &server.public, now, older).expect("init");
    let (_, new_msg) =
        Initiator::with_timestamp(&client, &server.public, now, newer).expect("init");

    let mut responder = Responder::new();
    assert!(
        responder
            .respond(&server, &client.public, &new_msg, now)
            .is_ok()
    );
    // The same init again (equal timestamp) and an older one are refused.
    assert_eq!(
        responder
            .respond(&server, &client.public, &new_msg, now)
            .map(|_| ()),
        Err(HandshakeError::Replayed)
    );
    assert_eq!(
        responder
            .respond(&server, &client.public, &old_msg, now)
            .map(|_| ()),
        Err(HandshakeError::Replayed)
    );
    // A fresh init (real clock, later than 2023) is accepted.
    let (_, fresh) = Initiator::new(&client, &server.public, now).expect("init");
    assert!(
        responder
            .respond(&server, &client.public, &fresh, now)
            .is_ok()
    );
}

#[test]
fn tai64n_is_ordered_and_12_bytes() {
    // Windows keeps SystemTime in 100 ns steps.
    let t = std::time::UNIX_EPOCH + Duration::new(1_800_000_000, 500);
    let a = tai64n(t);
    let b = tai64n(t + Duration::from_nanos(100));
    let c = tai64n(t + Duration::from_secs(1));
    assert_eq!(a.len(), TIMESTAMP_LEN);
    assert!(a < b && b < c);
    assert_eq!(&a[8..], &500u32.to_be_bytes());
    assert_eq!(
        u64::from_be_bytes(a[..8].try_into().expect("8 bytes")),
        (1 << 62) + 10 + 1_800_000_000
    );
}

#[test]
fn tampered_handshake_messages_fail_without_panic() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let now = Instant::now();
    let (_, msg) = Initiator::new(&client, &server.public, now).expect("init");
    for i in 0..msg.len() {
        let mut bad = msg.clone();
        bad[i] ^= 0x01;
        assert!(
            Responder::new()
                .respond(&server, &client.public, &bad, now)
                .is_err(),
            "init byte {i}"
        );
        // With a fresh mac1 the change must still fail: Noise itself refuses it.
        if i < HANDSHAKE_INIT_LEN - MAC_LEN {
            remac(&server.public, &mut bad);
        }
        assert!(
            Responder::new()
                .respond(&server, &client.public, &bad, now)
                .is_err(),
            "init byte {i}"
        );
    }
    assert!(
        Responder::new()
            .respond(&server, &client.public, &msg[..msg.len() - 1], now)
            .is_err()
    );

    for i in 0..HANDSHAKE_RESP_LEN {
        let (init, msg) = Initiator::new(&client, &server.public, now).expect("init");
        let (_, mut resp) = Responder::new()
            .respond(&server, &client.public, &msg, now)
            .expect("respond");
        resp[i] ^= 0x01;
        assert!(init.finish(&resp).is_err(), "resp byte {i}");
    }
}

#[test]
fn response_for_another_handshake_is_refused() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let now = Instant::now();
    let (first, _) = Initiator::new(&client, &server.public, now).expect("init");
    let (_, msg2) = Initiator::new(&client, &server.public, now).expect("init");
    let (_, resp2) = Responder::new()
        .respond(&server, &client.public, &msg2, now)
        .expect("respond");
    assert!(first.finish(&resp2).is_err());
}

#[test]
fn handshake_kind_mismatch_is_refused() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let now = Instant::now();
    let (init, msg) = Initiator::new(&client, &server.public, now).expect("init");
    assert_eq!(
        init.finish(&msg).map(|_| ()),
        Err(HandshakeError::WrongKind)
    );
    let mut p = handshake(now);
    let d = seal(&mut p.client, Kind::Data, 0, b"x");
    assert_eq!(
        Responder::new()
            .respond(&p.server_key, &p.client_key.public, &d, now)
            .map(|_| ()),
        Err(HandshakeError::WrongKind)
    );
}

#[test]
fn version_mismatch_is_refused_with_a_clear_message() {
    let now = Instant::now();
    let mut p = handshake(now);
    let mut d = seal(&mut p.client, Kind::Data, 0, b"x");
    d[0] = 2;
    let err = open(&mut p.server, &d).expect_err("refused");
    assert_eq!(err, SessionError::Frame(FrameError::BadVersion(2)));
    let text = err.to_string();
    assert!(
        text.contains("version 2") && text.contains("version 1"),
        "{text}"
    );

    let (_, mut msg) = Initiator::new(&p.client_key, &p.server_key.public, now).expect("init");
    msg[0] = 2;
    let err = Responder::new()
        .respond(&p.server_key, &p.client_key.public, &msg, now)
        .map(|_| ())
        .expect_err("refused");
    assert_eq!(err, HandshakeError::Frame(FrameError::BadVersion(2)));
    assert!(err.to_string().contains("version 2"), "{err}");
}

#[test]
fn tampered_data_fails_to_open() {
    let mut p = handshake(Instant::now());
    let d = seal(&mut p.client, Kind::Data, 3, b"some payload");
    for i in 0..d.len() {
        for bit in [0x01u8, 0x80] {
            let mut bad = d.clone();
            bad[i] ^= bit;
            assert!(open(&mut p.server, &bad).is_err(), "byte {i} bit {bit:#x}");
        }
    }
    // Truncated.
    assert!(open(&mut p.server, &d[..d.len() - 1]).is_err());
    assert_eq!(
        open(&mut p.server, &d[..HEADER_LEN + TAG_LEN - 1]),
        Err(SessionError::TooShort)
    );
    // None of the failures touched the replay window: the real packet still opens.
    assert_eq!(
        open(&mut p.server, &d),
        Ok((Kind::Data, 3, b"some payload".to_vec()))
    );
}

#[test]
fn header_fields_are_authenticated() {
    let mut p = handshake(Instant::now());
    let d = seal(&mut p.client, Kind::Data, 3, b"payload");
    let (h, body) = Header::parse(&d).expect("header");
    // Another path or kind, written as a valid header, fails.
    for changed in [
        Header::new(Kind::Keepalive, h.session, h.path, h.counter),
        Header::new(Kind::Data, h.session, 4, h.counter),
        Header::new(Kind::Data, h.session, h.path, h.counter + 1),
    ] {
        let mut bad = Vec::new();
        changed.write(&mut bad);
        bad.extend_from_slice(body);
        assert_eq!(open(&mut p.server, &bad), Err(SessionError::Decrypt));
    }
    let mut bad = Vec::new();
    Header::new(Kind::Data, h.session ^ 1, h.path, h.counter).write(&mut bad);
    bad.extend_from_slice(body);
    assert_eq!(open(&mut p.server, &bad), Err(SessionError::WrongSession));
}

#[test]
fn failed_open_does_not_move_the_replay_window() {
    let mut p = handshake(Instant::now());
    let first = seal(&mut p.client, Kind::Data, 0, b"first");
    // A forged packet with a huge counter and a wrong tag.
    let mut forged = Vec::new();
    Header::new(Kind::Data, p.server.id(), 0, 1 << 40).write(&mut forged);
    forged.extend_from_slice(&[0u8; 5 + TAG_LEN]);
    assert_eq!(open(&mut p.server, &forged), Err(SessionError::Decrypt));
    assert!(open(&mut p.server, &first).is_ok());
}

#[test]
fn packets_open_out_of_order_once() {
    let mut p = handshake(Instant::now());
    let packets: Vec<Vec<u8>> = (0..100u8)
        .map(|i| seal(&mut p.client, Kind::Data, i % 2, &[i]))
        .collect();
    // Two paths: the odd ones arrive first, backwards.
    let order: Vec<usize> = (0..100)
        .filter(|i| i % 2 == 1)
        .rev()
        .chain((0..100).step_by(2))
        .collect();
    for &i in &order {
        let (_, path, payload) = open(&mut p.server, &packets[i]).expect("opens");
        assert_eq!(payload, vec![i as u8]);
        assert_eq!(path, (i % 2) as u8);
    }
    for (i, d) in packets.iter().enumerate() {
        assert_eq!(
            open(&mut p.server, d),
            Err(SessionError::Replayed),
            "packet {i}"
        );
    }
}

#[test]
fn too_old_packets_are_refused() {
    let mut p = handshake(Instant::now());
    let old = seal(&mut p.client, Kind::Data, 0, b"old");
    let mut last = Vec::new();
    for _ in 0..crate::replay::WINDOW {
        last = seal(&mut p.client, Kind::Data, 0, b"new");
    }
    assert!(open(&mut p.server, &last).is_ok());
    assert_eq!(open(&mut p.server, &old), Err(SessionError::Replayed));
}

#[test]
fn seal_refuses_a_payload_over_max_inner() {
    let mut p = handshake(Instant::now());
    let mut out = Vec::new();
    p.client
        .seal(Kind::Data, 0, &[7; MAX_INNER], &mut out)
        .expect("max fits");
    assert_eq!(out.len(), 1452);
    assert_eq!(out.len(), HEADER_LEN + MAX_INNER + TAG_LEN);
    assert!(out.len() <= crate::frame::MAX_DATAGRAM);
    assert_eq!(open(&mut p.server, &out).map(|r| r.2.len()), Ok(MAX_INNER));
    assert_eq!(
        p.client.seal(Kind::Data, 0, &[7; MAX_INNER + 1], &mut out),
        Err(SessionError::TooLong)
    );
}

#[test]
fn seal_refuses_handshake_kinds_and_open_refuses_them_too() {
    let mut p = handshake(Instant::now());
    let mut out = Vec::new();
    for kind in [Kind::HandshakeInit, Kind::HandshakeResp] {
        assert_eq!(
            p.client.seal(kind, 0, b"x", &mut out),
            Err(SessionError::WrongKind)
        );
    }
    let d = seal(&mut p.client, Kind::Data, 0, b"x");
    let mut bad = d.clone();
    bad[1] = Kind::HandshakeInit as u8;
    assert_eq!(open(&mut p.server, &bad), Err(SessionError::WrongKind));
}

#[test]
fn needs_rekey_after_120s() {
    let now = Instant::now();
    let p = handshake(now);
    for s in [&p.client, &p.server] {
        assert!(!s.needs_rekey(now));
        assert!(!s.needs_rekey(now + Duration::from_secs(119)));
        assert!(s.needs_rekey(now + Duration::from_secs(120)));
        assert!(!s.is_expired(now + Duration::from_secs(179)));
        assert!(s.is_expired(now + Duration::from_secs(180)));
    }
    // A clock that seems to go backwards does not panic.
    let earlier = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
    assert!(!p.client.needs_rekey(earlier));
}

#[test]
fn needs_rekey_and_refuses_to_seal_at_2_pow_60_messages() {
    let now = Instant::now();
    let mut p = handshake(now);
    set_next_send(&p.client, REKEY_AFTER_MESSAGES - 1);
    assert!(!p.client.needs_rekey(now));
    let d = seal(&mut p.client, Kind::Data, 0, b"last");
    assert!(p.client.needs_rekey(now));
    assert!(open(&mut p.server, &d).is_ok());
    let mut out = Vec::new();
    assert_eq!(
        p.client.seal(Kind::Data, 0, b"one more", &mut out),
        Err(SessionError::Exhausted)
    );
    assert_eq!(next_send(&p.client), REKEY_AFTER_MESSAGES);
    // A received counter at or over the limit is refused before decrypting.
    let mut forged = Vec::new();
    Header::new(Kind::Data, p.server.id(), 0, REKEY_AFTER_MESSAGES).write(&mut forged);
    forged.extend_from_slice(&[0; TAG_LEN]);
    assert_eq!(open(&mut p.server, &forged), Err(SessionError::Exhausted));
}

#[test]
fn rekey_keeps_old_session_until_new_confirmed() {
    let now = Instant::now();
    let p = handshake(now);
    let mut client = Rotating::new(p.client);
    let mut server = Rotating::new(p.server);
    let mut out = Vec::new();

    // Sent under the old keys, still in flight during the rekey.
    let mut old = Vec::new();
    for i in 0..3u8 {
        client.seal(Kind::Data, 0, &[i], &mut out).expect("seal");
        old.push(out.clone());
    }

    // Rekey: a fresh IK handshake.
    let later = now + Duration::from_secs(120);
    let (init, msg) = Initiator::new(&p.client_key, &p.server_key.public, later).expect("init");
    let mut responder = Responder::new();
    let (s2, resp) = responder
        .respond(&p.server_key, &p.client_key.public, &msg, later)
        .expect("respond");
    let old_id = server.current().id();
    server.rotate(s2);
    let c2 = init.finish(&resp).expect("finish");
    let new_id = c2.id();
    client.rotate(c2);
    assert!(server.previous().is_some());

    // Old packets still open on the server.
    let mut got = Vec::new();
    assert_eq!(server.open(&old[0], &mut got), Ok((Kind::Data, 0)));
    assert_eq!(got, [0]);
    // Until confirmed, the server keeps sending under the old keys.
    server
        .seal(Kind::Data, 1, b"reply", &mut out)
        .expect("seal");
    assert_eq!(Header::parse(&out).expect("header").0.session, old_id);
    assert_eq!(client.open(&out, &mut got), Ok((Kind::Data, 1)));
    assert!(client.previous().is_some());

    // One packet under the new keys confirms them; the old session is dropped.
    client.seal(Kind::Data, 0, b"new", &mut out).expect("seal");
    assert_eq!(Header::parse(&out).expect("header").0.session, new_id);
    assert_eq!(server.open(&out, &mut got), Ok((Kind::Data, 0)));
    assert!(server.previous().is_none());
    assert_eq!(
        server.open(&old[1], &mut got),
        Err(SessionError::WrongSession)
    );

    // Now the server sends under the new keys, and the client drops its old ones.
    server
        .seal(Kind::Data, 0, b"new reply", &mut out)
        .expect("seal");
    assert_eq!(Header::parse(&out).expect("header").0.session, new_id);
    assert_eq!(client.open(&out, &mut got), Ok((Kind::Data, 0)));
    assert_eq!(got, b"new reply");
    assert!(client.previous().is_none());
}

#[test]
fn rotating_with_equal_session_ids_tries_both() {
    let now = Instant::now();
    let a = handshake(now);
    let b = handshake(now);
    let mut sender_old = a.client;
    let mut server_old = a.server;
    let mut server_new = b.server;
    // Force a session id collision.
    server_new.set_id(server_old.id());
    sender_old.set_id(server_old.id());
    let d = seal(&mut sender_old, Kind::Data, 0, b"old");
    server_old.set_id(server_new.id());
    let mut rot = Rotating::new(server_old);
    rot.rotate(server_new);
    let mut got = Vec::new();
    assert_eq!(rot.open(&d, &mut got), Ok((Kind::Data, 0)));
    assert_eq!(got, b"old");
}

#[test]
fn session_keys_zeroised_on_drop() {
    let p = handshake(Instant::now());
    let client = p.client;
    let keys = [
        *client.sealer.key.key_for_test(),
        *client.recv.key_for_test(),
    ];
    assert!(keys.iter().all(|k| k != &[0; 32]));
    assert_ne!(keys[0], keys[1]);
    let _ = take_dropped_keys();
    drop(client);
    let dropped = take_dropped_keys();
    assert_eq!(dropped.len(), 2);
    assert!(dropped.iter().all(|k| k == &[0; 32]), "{dropped:?}");
}

#[test]
fn moving_a_session_does_not_copy_its_keys() {
    // The keys live on the heap: a move copies only pointers, so no copy of a key is left
    // behind in the old place.
    let s = Session::from_keys(1, &[1; 32], &[2; 32], true, Instant::now());
    let before = (
        std::ptr::from_ref(s.sealer.key.key_for_test()),
        std::ptr::from_ref(s.recv.key_for_test()),
    );
    let moved = Box::new(Some(s));
    let s = moved.as_ref().as_ref().expect("session");
    let after = (
        std::ptr::from_ref(s.sealer.key.key_for_test()),
        std::ptr::from_ref(s.recv.key_for_test()),
    );
    assert_eq!(before, after);
}

#[test]
fn low_order_server_key_is_refused() {
    let client = StaticKeypair::generate();
    for bad in low_order_points() {
        let err = Initiator::new(&client, &crate::keys::PublicKey(bad), Instant::now())
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(err, HandshakeError::Crypto);
    }
}

#[test]
fn low_order_ephemeral_in_init_is_refused() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let (_, msg) = Initiator::new(&client, &server.public, Instant::now()).expect("init");
    for bad in low_order_points() {
        let mut m = msg.clone();
        m[HEADER_LEN..HEADER_LEN + 32].copy_from_slice(&bad);
        // A valid mac1, so the DH itself is what refuses it.
        remac(&server.public, &mut m);
        let r = Responder::new().respond(&server, &client.public, &m, Instant::now());
        assert_eq!(r.map(|_| ()), Err(HandshakeError::Crypto));
    }
}

#[test]
fn low_order_ephemeral_in_response_is_refused() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    for bad in low_order_points() {
        let (init, msg) = Initiator::new(&client, &server.public, Instant::now()).expect("init");
        let (_, mut resp) = Responder::new()
            .respond(&server, &client.public, &msg, Instant::now())
            .expect("respond");
        resp[HEADER_LEN..HEADER_LEN + 32].copy_from_slice(&bad);
        assert_eq!(init.finish(&resp).map(|_| ()), Err(HandshakeError::Crypto));
    }
}

/// Curve25519 points of small order (from the list used by libsodium and WireGuard).
fn low_order_points() -> Vec<[u8; 32]> {
    let hex = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    hex.iter().map(|h| unhex32(h)).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn unhex32(s: &str) -> [u8; 32] {
    unhex(s).try_into().expect("32 bytes")
}

#[test]
fn noise_ik_matches_cacophony_vectors() {
    let text = include_str!("../testdata/cacophony-noise-ik-25519-chachapoly-blake2s.json");
    let v: serde_json::Value = serde_json::from_str(text).expect("json");
    let field = |name: &str| unhex(v[name].as_str().expect(name));
    assert_eq!(v["protocol_name"], crate::NOISE_PARAMS);
    let init_static = field("init_static");
    let init_eph = field("init_ephemeral");
    let resp_static = field("resp_static");
    let resp_eph = field("resp_ephemeral");
    let remote = field("init_remote_static");
    let prologue = field("init_prologue");
    assert_eq!(prologue, field("resp_prologue"));
    // Our key derivation agrees with the vector's responder public key.
    let derived = StaticKeypair::from_private(resp_static.clone().try_into().expect("32"));
    assert_eq!(derived.public.0.to_vec(), remote);

    let mut ini = builder(&prologue)
        .local_private_key(&init_static)
        .and_then(|b| b.remote_public_key(&remote))
        .expect("builder")
        .fixed_ephemeral_key_for_testing_only(&init_eph)
        .build_initiator()
        .expect("initiator");
    let mut res = builder(&prologue)
        .local_private_key(&resp_static)
        .expect("builder")
        .fixed_ephemeral_key_for_testing_only(&resp_eph)
        .build_responder()
        .expect("responder");

    let messages = v["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 6);
    let msg = |i: usize, name: &str| unhex(messages[i][name].as_str().expect(name));
    let mut buf = [0u8; 1024];
    let mut plain = [0u8; 1024];

    // Handshake: message 0 (initiator), message 1 (responder).
    let n = ini
        .write_message(&msg(0, "payload"), &mut buf)
        .expect("write 0");
    assert_eq!(
        buf[..n].to_vec(),
        msg(0, "ciphertext"),
        "handshake message 0"
    );
    let m = res.read_message(&buf[..n], &mut plain).expect("read 0");
    assert_eq!(plain[..m].to_vec(), msg(0, "payload"));
    let n = res
        .write_message(&msg(1, "payload"), &mut buf)
        .expect("write 1");
    assert_eq!(
        buf[..n].to_vec(),
        msg(1, "ciphertext"),
        "handshake message 1"
    );
    let m = ini.read_message(&buf[..n], &mut plain).expect("read 1");
    assert_eq!(plain[..m].to_vec(), msg(1, "payload"));
    assert!(ini.is_handshake_finished() && res.is_handshake_finished());
    assert_eq!(ini.get_handshake_hash(), &field("handshake_hash")[..]);
    assert_eq!(res.get_handshake_hash(), &field("handshake_hash")[..]);

    // The transport keys, taken as the session code takes them.
    let (i2r, r2i) = ini.dangerously_get_raw_split();
    assert_eq!(res.dangerously_get_raw_split(), (i2r, r2i));
    let i2r = AeadKey::new(&i2r);
    let r2i = AeadKey::new(&r2i);

    // Transport messages 2..6 alternate, starting with the initiator, with nonces 0, 0, 1, 1.
    // The vectors use empty associated data.
    for (i, message) in messages.iter().enumerate().skip(2) {
        let key = if i % 2 == 0 { &i2r } else { &r2i };
        let counter = ((i - 2) / 2) as u64;
        let payload = unhex(message["payload"].as_str().expect("payload"));
        let mut sealed = payload.clone();
        let tag = key.seal_in_place(counter, &[], &mut sealed);
        sealed.extend_from_slice(&tag);
        assert_eq!(
            sealed,
            unhex(message["ciphertext"].as_str().expect("ciphertext")),
            "transport message {i}"
        );
        let (body, tag) = sealed.split_at_mut(payload.len());
        let tag: [u8; TAG_LEN] = (&*tag).try_into().expect("tag");
        assert!(key.open_in_place(counter, &[], body, &tag));
        assert_eq!(body, &payload[..]);
    }
}

#[test]
fn header_ad_known_answer() {
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    // Fixed keys and a fixed packet, checked against two independent computations.
    let send_key = [0x42u8; 32];
    let recv_key = [0x24u8; 32];
    let mut session = Session::from_keys(0x0A0B_0C0D, &send_key, &recv_key, true, Instant::now());
    set_next_send(&session, 0x0102_0304_0506);
    let payload = b"known answer payload";
    let mut out = Vec::new();
    session
        .seal(Kind::Data, 9, payload, &mut out)
        .expect("seal");

    let mut header = Vec::new();
    Header::new(Kind::Data, 0x0A0B_0C0D, 9, 0x0102_0304_0506).write(&mut header);
    assert_eq!(&out[..HEADER_LEN], &header[..]);

    // 1. chacha20poly1305 directly, with Noise's nonce: 4 zero bytes, then the counter LE.
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&0x0102_0304_0506u64.to_le_bytes());
    let aead = chacha20poly1305::ChaCha20Poly1305::new((&send_key).into());
    let mut expected = payload.to_vec();
    let tag = aead
        .encrypt_in_place_detached((&nonce).into(), &header, &mut expected)
        .expect("encrypt");
    expected.extend_from_slice(&tag);
    assert_eq!(&out[HEADER_LEN..], &expected[..]);

    // 2. clatter's own ChaCha20-Poly1305 cipher state (its own nonce layout code).
    let mut cs =
        clatter::cipherstate::CipherState::<clatter::crypto::cipher::ChaChaPoly>::new(&send_key, 0);
    cs.set_nonce(0x0102_0304_0506);
    let mut theirs = vec![0u8; payload.len() + TAG_LEN];
    cs.encrypt_with_ad(&header, payload, &mut theirs)
        .expect("clatter encrypt");
    assert_eq!(&out[HEADER_LEN..], &theirs[..]);

    // The peer (keys swapped) opens it.
    let mut peer = Session::from_keys(0x0A0B_0C0D, &recv_key, &send_key, false, Instant::now());
    let mut got = Vec::new();
    assert_eq!(peer.open(&out, &mut got), Ok((Kind::Data, 9)));
    assert_eq!(got, payload);
}

/// RFC 8439 section 2.8.2: the AEAD test vector, as fixed bytes. The other tests compare the
/// AEAD with itself; this one checks it against known bytes, on every build. On arm64 the
/// server is built with ChaCha20's NEON code (`.cargo/config.toml`), so that code is checked
/// too when the tests run there.
#[test]
fn aead_matches_the_rfc_8439_test_vector() {
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    let key: Vec<u8> = (0x80..=0x9fu8).collect();
    let key: [u8; 32] = key.try_into().expect("32 bytes");
    let nonce = [0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
    let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip \
        for the future, sunscreen would be it.";
    assert_eq!(plaintext.len(), 114);
    let aead = chacha20poly1305::ChaCha20Poly1305::new((&key).into());
    let mut buf = plaintext.to_vec();
    let tag = aead
        .encrypt_in_place_detached((&nonce).into(), &aad, &mut buf)
        .expect("encrypt");
    assert_eq!(
        hex(&buf),
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116"
    );
    assert_eq!(hex(&tag), "1ae10b594f09e26a7e902ecbd0600691");
    aead.decrypt_in_place_detached((&nonce).into(), &aad, &mut buf, &tag)
        .expect("decrypt");
    assert_eq!(&buf[..], &plaintext[..]);
}

/// A known answer for a longer message, computed once outside Rust: 300 bytes, so ChaCha20
/// runs its 4-block code (the NEON code does 4 blocks at a time) and a short last block. It
/// goes through `AeadKey`, so Noise's nonce layout is checked against known bytes too.
///
/// Computed with OpenSSL 3.5 (its own ChaCha20 and Poly1305 code, not RustCrypto), as RFC 8439
/// section 2.8 builds the AEAD from them. The same steps give the RFC's vector above:
///
/// ```text
/// key   = 00 01 .. 1f; nonce = 00000000 || counter 0x0102030405060708 as LE u64
/// aad   = a0 a1 .. af; plaintext = 300 bytes, byte i = i % 251
/// poly  = first 32 bytes of: openssl enc -chacha20 -K key -iv 00000000||nonce (64 zero bytes)
/// ct    = openssl enc -chacha20 -K key -iv 01000000||nonce -in plaintext
/// tag   = openssl mac -macopt hexkey:poly -in (aad, pad16, ct, pad16, LE u64 lengths) POLY1305
/// ```
#[test]
fn aead_key_matches_a_known_answer_from_openssl() {
    let key: Vec<u8> = (0..32u8).collect();
    let key = AeadKey::new(&key.try_into().expect("32 bytes"));
    let aad: Vec<u8> = (0xa0..=0xafu8).collect();
    let plaintext: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
    let counter = 0x0102_0304_0506_0708;
    let mut buf = plaintext.clone();
    let tag = key.seal_in_place(counter, &aad, &mut buf);
    assert_eq!(
        hex(&buf),
        "f048afe7af3cec1f6ca220c77f756fb7f017e0d79c5153894f2cbd46f51fb9c2\
         795d229ef6172fde381d4cdbee4dce49cc8ec4bb1ba9ba2bbadeb792d548ebe1\
         6d7c230a42e2a4e2ab2acbe02916248902900a12873b45e67e4805fd9add7a98\
         03240ed77f337b2c6055c8ea7dfaeef2486136cfbbd5b0152062411b348a6dd7\
         b3313724e6709d7c01c6cc2e633cc5b215064d67c6c0e7bcbd16dcb8aa6b5683\
         d1fae64a624b61477a0516de5b9f3adc0483f3781fac9742c8e61022914a2dd6\
         0ac3b4735ed334317db7ca60a32052b98a752b270f80e942e6ba3a21e168413b\
         fd928dc3f47b97a8891a411a0120c163c46f4cd5b756b9e544aa022388a74c25\
         da0673f0c51bcd38e4730ad513e47c27c91ac4a7eb63b726cd90a03c1f7f1051\
         dc71a9f8af95a63888260dff"
    );
    assert_eq!(hex(&tag), "515b332a97e8e2e7a9926a2d46aff442");
    assert!(key.open_in_place(counter, &aad, &mut buf, &tag));
    assert_eq!(buf, plaintext);
}

/// The sealed bytes for fixed keys, as the code made them before the send half became shared
/// (captured from commit e1d4c97). The wire format must not change.
#[test]
fn session_seal_output_is_unchanged() {
    let mut session =
        Session::from_keys(0x1122_3344, &[0x07; 32], &[0x09; 32], false, Instant::now());
    let mut sealed = Vec::new();
    let mut out = Vec::new();
    for (kind, path, payload) in [
        (Kind::Data, 2, &b"first payload"[..]),
        (Kind::Keepalive, 0, &b""[..]),
        (Kind::PathActive, 7, &[0xa5; 5][..]),
    ] {
        session.seal(kind, path, payload, &mut out).expect("seal");
        sealed.push(hex(&out));
    }
    assert_eq!(
        sealed,
        [
            "0103020011223344000000000000000051ed5b7f144b749cb91e6b61ad17c45cfd9d00363e2a8cac177fca4bc4",
            "0104000011223344000000000000000116bc010ce9a7c4255a4d60329b2e1f14",
            "010507001122334400000000000000023270f65a17dbf38b26a34e45a182285954f646d0d5",
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// Header flags (0.8).
// ---------------------------------------------------------------------------------------------

/// The pinned bytes of `session_seal_output_is_unchanged`, sealed with `seal_flagged` and no
/// flags: a 0.7 peer gets exactly the bytes it got before.
#[test]
fn flagless_seal_is_unchanged() {
    let session = Session::from_keys(0x1122_3344, &[0x07; 32], &[0x09; 32], false, Instant::now());
    let sealer = session.sealer();
    let mut sealed = Vec::new();
    let mut out = Vec::new();
    for (kind, path, payload) in [
        (Kind::Data, 2, &b"first payload"[..]),
        (Kind::Keepalive, 0, &b""[..]),
        (Kind::PathActive, 7, &[0xa5; 5][..]),
    ] {
        sealer
            .seal_flagged(kind, path, Flags::NONE, payload, &mut out)
            .expect("seal");
        sealed.push(hex(&out));
    }
    assert_eq!(
        sealed,
        [
            "0103020011223344000000000000000051ed5b7f144b749cb91e6b61ad17c45cfd9d00363e2a8cac177fca4bc4",
            "0104000011223344000000000000000116bc010ce9a7c4255a4d60329b2e1f14",
            "010507001122334400000000000000023270f65a17dbf38b26a34e45a182285954f646d0d5",
        ]
    );
}

fn seal_flagged(s: &Session, kind: Kind, path: u8, flags: Flags, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    s.sealer()
        .seal_flagged(kind, path, flags, payload, &mut out)
        .expect("seal");
    out
}

#[test]
fn flags_are_authenticated() {
    let mut p = handshake(Instant::now());
    let real = seal_flagged(&p.client, Kind::Data, 1, Flags::BONDED, b"payload");
    assert_eq!(real[3], Flags::BONDED.0);
    let mut out = Vec::new();
    for other in [0x00u8, 0x03, 0x02, 0x04, 0x08, 0x0F] {
        let mut bad = real.clone();
        bad[3] = other;
        assert_eq!(
            p.server.open_flagged(&bad, &mut out, true),
            Err(SessionError::Decrypt),
            "flags {other:#x}"
        );
        assert!(out.is_empty());
    }
    // The altered copies marked nothing: the real one opens, once.
    let opened = p.server.open_flagged(&real, &mut out, true).expect("opens");
    assert_eq!(opened.flags, Flags::BONDED);
    assert_eq!(out, b"payload");
    assert_eq!(
        p.server.open_flagged(&real, &mut out, true),
        Err(SessionError::Replayed)
    );
}

#[test]
fn open_without_flags_ok_refuses_a_flagged_datagram() {
    let mut p = handshake(Instant::now());
    let flagged = seal_flagged(&p.client, Kind::Data, 0, Flags::COPY, b"copy");
    let mut out = Vec::new();
    assert_eq!(
        p.server.open_flagged(&flagged, &mut out, false),
        Err(SessionError::Frame(FrameError::Reserved))
    );
    // `open` is the 0.7 call: it refuses flags too.
    assert_eq!(
        p.server.open(&flagged, &mut out),
        Err(SessionError::Frame(FrameError::Reserved))
    );
    assert!(out.is_empty());
    // The refusals did not touch the replay window.
    let opened = p
        .server
        .open_flagged(&flagged, &mut out, true)
        .expect("opens");
    assert_eq!(opened.flags, Flags::COPY);
    // A flag-less datagram opens either way.
    let plain = seal(&mut p.client, Kind::Data, 0, b"plain");
    let opened = p
        .server
        .open_flagged(&plain, &mut out, false)
        .expect("opens");
    assert_eq!(opened.flags, Flags::NONE);
    assert_eq!(out, b"plain");
}

#[test]
fn opened_reports_counter_and_flags() {
    let mut p = handshake(Instant::now());
    let mut out = Vec::new();
    let flags = [
        Flags::NONE,
        Flags::BONDED,
        Flags::BONDED.union(Flags::INTERACTIVE),
        Flags::COPY.union(Flags::TWICE),
        Flags::KNOWN,
    ];
    let sealed: Vec<Vec<u8>> = flags
        .iter()
        .enumerate()
        .map(|(i, &f)| seal_flagged(&p.client, Kind::Data, i as u8, f, &[i as u8]))
        .collect();
    // Out of order: the counter is the sealing order, not the arrival order.
    for i in (0..flags.len()).rev() {
        let opened = p
            .server
            .open_flagged(&sealed[i], &mut out, true)
            .expect("opens");
        assert_eq!(
            opened,
            Opened {
                kind: Kind::Data,
                path: i as u8,
                flags: flags[i],
                counter: i as u64,
                session: p.client.id(),
            }
        );
        assert_eq!(out, [i as u8]);
    }
}

#[test]
fn seal_flagged_refuses_unknown_flags_and_keeps_the_counter() {
    let p = handshake(Instant::now());
    let mut out = vec![1, 2, 3];
    for bits in [0x10u8, 0x80, 0xFF] {
        assert_eq!(
            p.client
                .sealer()
                .seal_flagged(Kind::Data, 0, Flags(bits), b"x", &mut out),
            Err(SessionError::Frame(FrameError::UnknownFlags(bits)))
        );
        assert!(out.is_empty());
    }
    assert_eq!(next_send(&p.client), 0);
}

#[test]
fn control_messages_open_without_flags_ok() {
    // `Hello` goes out before the peer said what it understands, so a `Control` datagram
    // without flags opens with `flags_ok` false.
    let mut p = handshake(Instant::now());
    let d = seal(&mut p.client, Kind::Control, 0, &[1, 7]);
    let mut out = Vec::new();
    let opened = p.server.open_flagged(&d, &mut out, false).expect("opens");
    assert_eq!(opened.kind, Kind::Control);
    assert_eq!(out, [1, 7]);
}

#[test]
fn rotating_open_flagged_confirms_and_reports() {
    let now = Instant::now();
    let p = handshake(now);
    let old_client = p.client;
    let mut server = Rotating::new(p.server);
    let mut out = Vec::new();

    // Sent under the old keys, still in flight during the rekey.
    let old = seal_flagged(&old_client, Kind::Data, 1, Flags::COPY, b"old");

    let (init, msg) = Initiator::new(&p.client_key, &p.server_key.public, now).expect("init");
    let (s2, resp) = Responder::new()
        .respond(&p.server_key, &p.client_key.public, &msg, now)
        .expect("respond");
    server.rotate(s2);
    let new_client = init.finish(&resp).expect("finish");
    assert!(server.previous().is_some());

    // The previous session opens flagged datagrams too.
    let opened = server.open_flagged(&old, &mut out, true).expect("opens");
    assert_eq!(
        (opened.flags, opened.counter, opened.session),
        (Flags::COPY, 0, old_client.id())
    );
    assert_eq!(out, b"old");

    // Flags refused without `flags_ok`, and the refusal confirms nothing.
    let d = seal_flagged(&new_client, Kind::Data, 2, Flags::BONDED, b"new");
    assert_eq!(
        server.open_flagged(&d, &mut out, false),
        Err(SessionError::Frame(FrameError::Reserved))
    );
    assert!(server.previous().is_some());
    let opened = server.open_flagged(&d, &mut out, true).expect("opens");
    assert_eq!(
        opened,
        Opened {
            kind: Kind::Data,
            path: 2,
            flags: Flags::BONDED,
            counter: 0,
            session: new_client.id(),
        }
    );
    assert_eq!(out, b"new");
    // It confirmed the new session and dropped the previous one.
    assert!(server.previous().is_none());
    assert_eq!(server.sending().id(), new_client.id());
}

// ---------------------------------------------------------------------------------------------
// The shared send half.
// ---------------------------------------------------------------------------------------------

fn next_send(s: &Session) -> u64 {
    s.sealer.next.load(Ordering::Relaxed)
}

fn set_next_send(s: &Session, next: u64) {
    s.sealer.next.store(next, Ordering::Relaxed);
}

/// Opens every datagram in counter order (so none falls out of the replay window), checks
/// each payload against what was sealed, and returns the counters in that order.
fn open_in_counter_order(peer: &mut Session, sealed: Vec<(u8, Vec<u8>, Vec<u8>)>) -> Vec<u64> {
    let mut sealed: Vec<(u64, u8, Vec<u8>, Vec<u8>)> = sealed
        .into_iter()
        .map(|(path, payload, d)| {
            (
                Header::parse(&d).expect("header").0.counter,
                path,
                payload,
                d,
            )
        })
        .collect();
    sealed.sort_by_key(|s| s.0);
    for (counter, path, payload, d) in &sealed {
        assert_eq!(
            open(peer, d),
            Ok((Kind::Data, *path, payload.clone())),
            "counter {counter}"
        );
    }
    sealed.into_iter().map(|s| s.0).collect()
}

#[test]
fn two_threads_sealing_at_once_use_each_counter_once() {
    fn shareable<T: Send + Sync>() {}
    shareable::<Sealer>();
    const EACH: u32 = 10_000;
    let mut p = handshake(Instant::now());
    let sealer = p.server.sealer();
    let threads: Vec<_> = (0..2u8)
        .map(|path| {
            let sealer = Arc::clone(&sealer);
            std::thread::spawn(move || {
                let mut out = Vec::new();
                (0..EACH)
                    .map(|i| {
                        let payload = i.to_be_bytes().to_vec();
                        sealer
                            .seal(Kind::Data, path, &payload, &mut out)
                            .expect("seal");
                        (path, payload, out.clone())
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut sealed = Vec::new();
    for t in threads {
        sealed.extend(t.join().expect("thread"));
    }
    assert_eq!(sealed.len(), 2 * EACH as usize);
    let counters = open_in_counter_order(&mut p.client, sealed);
    assert_eq!(counters, (0..u64::from(2 * EACH)).collect::<Vec<_>>());
    // The session seals with the same counter.
    let d = seal(&mut p.server, Kind::Data, 0, b"after");
    assert_eq!(
        Header::parse(&d).expect("header").0.counter,
        u64::from(2 * EACH)
    );
}

#[test]
fn sealing_stops_at_the_counter_limit_under_a_race() {
    const LEFT: u64 = 50;
    const THREADS: usize = 8;
    const TRIES: usize = 100;
    let now = Instant::now();
    let mut p = handshake(now);
    set_next_send(&p.server, REKEY_AFTER_MESSAGES - LEFT);
    let sealer = p.server.sealer();
    let threads: Vec<_> = (0..THREADS)
        .map(|t| {
            let sealer = Arc::clone(&sealer);
            std::thread::spawn(move || {
                let mut out = Vec::new();
                let mut sealed = Vec::new();
                let mut refused = Vec::new();
                for i in 0..TRIES {
                    let payload = vec![t as u8, i as u8];
                    match sealer.seal(Kind::Data, 1, &payload, &mut out) {
                        Ok(()) => sealed.push((1, payload, out.clone())),
                        Err(e) => {
                            assert!(out.is_empty(), "out is cleared on error");
                            refused.push(e);
                        }
                    }
                }
                (sealed, refused)
            })
        })
        .collect();
    let mut sealed = Vec::new();
    let mut refused = Vec::new();
    for t in threads {
        let (s, r) = t.join().expect("thread");
        sealed.extend(s);
        refused.extend(r);
    }
    assert_eq!(sealed.len() as u64, LEFT);
    assert_eq!(refused.len() as u64, (THREADS * TRIES) as u64 - LEFT);
    assert!(
        refused.iter().all(|e| *e == SessionError::Exhausted),
        "{refused:?}"
    );
    let counters = open_in_counter_order(&mut p.client, sealed);
    assert_eq!(
        counters,
        (REKEY_AFTER_MESSAGES - LEFT..REKEY_AFTER_MESSAGES).collect::<Vec<_>>()
    );
    // The counter stops at the limit, so it can never wrap.
    assert_eq!(next_send(&p.server), REKEY_AFTER_MESSAGES);
    assert!(p.server.needs_rekey(now));
    let mut out = Vec::new();
    assert_eq!(
        p.server.seal(Kind::Data, 0, b"x", &mut out),
        Err(SessionError::Exhausted)
    );
}

#[test]
fn rotating_sealer_is_the_previous_until_confirmed() {
    /// The session id `Rotating::seal` uses and the one its sealer uses, which must agree.
    fn ids(r: &mut Rotating) -> (u32, u32) {
        let mut out = Vec::new();
        r.seal(Kind::Data, 0, b"seal", &mut out).expect("seal");
        let by_seal = Header::parse(&out).expect("header").0.session;
        r.sealer()
            .seal(Kind::Data, 0, b"sealer", &mut out)
            .expect("seal");
        (by_seal, Header::parse(&out).expect("header").0.session)
    }
    let now = Instant::now();
    let p = handshake(now);
    let old_id = p.server.id();
    let mut client = Rotating::new(p.client);
    let mut server = Rotating::new(p.server);
    // One session only: it is used, confirmed or not.
    assert_eq!(ids(&mut server), (old_id, old_id));
    assert!(Arc::ptr_eq(&server.sealer(), &server.current().sealer()));

    let later = now + Duration::from_secs(120);
    let (init, msg) = Initiator::new(&p.client_key, &p.server_key.public, later).expect("init");
    let (s2, resp) = Responder::new()
        .respond(&p.server_key, &p.client_key.public, &msg, later)
        .expect("respond");
    let new_id = s2.id();
    server.rotate(s2);
    // Not confirmed: the previous session's sealer.
    assert_eq!(ids(&mut server), (old_id, old_id));
    let previous = server.previous().expect("previous").sealer();
    assert!(Arc::ptr_eq(&server.sealer(), &previous));

    // The client switches at once: its new session is confirmed for it.
    client.rotate(init.finish(&resp).expect("finish"));
    assert_eq!(ids(&mut client), (new_id, new_id));
    assert!(Arc::ptr_eq(&client.sealer(), &client.current().sealer()));

    // A packet under the new keys confirms them on the server.
    let mut out = Vec::new();
    client.seal(Kind::Data, 0, b"new", &mut out).expect("seal");
    let mut got = Vec::new();
    assert!(server.open(&out, &mut got).is_ok());
    assert_eq!(ids(&mut server), (new_id, new_id));
    assert!(Arc::ptr_eq(&server.sealer(), &server.current().sealer()));
    assert!(!Arc::ptr_eq(&server.sealer(), &previous));
}

/// `sending` is the session whose send half `sealer` gives, and `has_sealer` tells the same
/// send half from an equal one, without a new `Arc`.
#[test]
fn rotating_sending_and_has_sealer_agree_with_sealer() {
    let now = Instant::now();
    let p = handshake(now);
    let mut server = Rotating::new(p.server);
    assert_eq!(server.sending().id(), server.current().id());
    assert!(server.sending().has_sealer(&server.sealer()));

    let later = now + Duration::from_secs(120);
    let (_init, msg) = Initiator::new(&p.client_key, &p.server_key.public, later).expect("init");
    let (s2, _resp) = Responder::new()
        .respond(&p.server_key, &p.client_key.public, &msg, later)
        .expect("respond");
    server.rotate(s2);
    // Not confirmed: the previous session seals.
    let previous = server.previous().expect("previous");
    assert!(std::ptr::eq(server.sending(), previous));
    assert!(server.sending().has_sealer(&server.sealer()));
    assert!(!server.current().has_sealer(&server.sealer()));

    // Same keys and id, but another send half.
    let a = Session::from_keys(5, &[1; 32], &[2; 32], false, now);
    let b = Session::from_keys(5, &[1; 32], &[2; 32], false, now);
    assert!(a.has_sealer(&a.sealer()));
    assert!(!a.has_sealer(&b.sealer()));
}

#[test]
fn the_send_key_is_wiped_when_the_last_sealer_drops() {
    let session = Session::from_keys(1, &[1; 32], &[2; 32], true, Instant::now());
    let sealer = session.sealer();
    let _ = take_dropped_keys();
    drop(session);
    // Only the receive key: the sealer still holds the send key.
    assert_eq!(take_dropped_keys(), vec![[0u8; 32]]);
    let mut out = Vec::new();
    sealer.seal(Kind::Data, 0, b"x", &mut out).expect("seal");
    drop(sealer);
    assert_eq!(take_dropped_keys(), vec![[0u8; 32]]);
}

#[test]
fn a_sealer_expires_with_its_session() {
    let now = Instant::now();
    let session = Session::from_keys(1, &[1; 32], &[2; 32], false, now);
    let sealer = session.sealer();
    for at in [
        now,
        now + REJECT_AFTER_TIME - Duration::from_millis(1),
        now + REJECT_AFTER_TIME,
        now + REJECT_AFTER_TIME + Duration::from_secs(1),
        // A clock that went back.
        now - Duration::from_secs(1),
    ] {
        assert_eq!(sealer.is_expired(at), session.is_expired(at), "{at:?}");
    }
    assert!(!sealer.is_expired(now + REJECT_AFTER_TIME - Duration::from_millis(1)));
    assert!(sealer.is_expired(now + REJECT_AFTER_TIME));
    // The session drops; its sealer keeps its own time.
    drop(session);
    assert!(sealer.is_expired(now + REJECT_AFTER_TIME));
    assert!(!sealer.is_expired(now));
}

// ---------------------------------------------------------------------------------------------
// Tester additions (task 3): security edges of the transport.
// ---------------------------------------------------------------------------------------------

/// Re-writes the header of `d` with `edit` applied, keeping the body and tag.
fn with_header(d: &[u8], edit: impl FnOnce(&mut Header)) -> Vec<u8> {
    let (mut h, body) = Header::parse(d).expect("header");
    edit(&mut h);
    let mut out = Vec::new();
    h.write(&mut out);
    out.extend_from_slice(body);
    out
}

#[test]
fn each_altered_header_field_fails_and_leaves_the_window_alone() {
    let mut p = handshake(Instant::now());
    for _ in 0..5 {
        let _ = seal(&mut p.client, Kind::Data, 0, b"skip");
    }
    let real = seal(&mut p.client, Kind::Data, 3, b"payload");
    assert_eq!(Header::parse(&real).expect("header").0.counter, 5);
    let altered = [
        ("kind", with_header(&real, |h| h.kind = Kind::Keepalive)),
        (
            "kind to PathActive",
            with_header(&real, |h| h.kind = Kind::PathActive),
        ),
        ("path", with_header(&real, |h| h.path = 4)),
        ("counter + 1", with_header(&real, |h| h.counter += 1)),
        ("counter - 1", with_header(&real, |h| h.counter -= 1)),
        ("counter 0", with_header(&real, |h| h.counter = 0)),
        ("counter large", with_header(&real, |h| h.counter = 1 << 40)),
    ];
    for (name, bad) in &altered {
        assert_eq!(
            open(&mut p.server, bad),
            Err(SessionError::Decrypt),
            "field {name}"
        );
    }
    let wrong_session = with_header(&real, |h| h.session ^= 0xdead_beef);
    assert_eq!(
        open(&mut p.server, &wrong_session),
        Err(SessionError::WrongSession)
    );
    // The altered copies marked nothing: the real packet opens, exactly once.
    assert_eq!(
        open(&mut p.server, &real),
        Ok((Kind::Data, 3, b"payload".to_vec()))
    );
    assert_eq!(open(&mut p.server, &real), Err(SessionError::Replayed));
}

#[test]
fn a_packet_cannot_be_opened_by_the_side_that_sealed_it() {
    let mut p = handshake(Instant::now());
    let from_client = seal(&mut p.client, Kind::Data, 0, b"c2s");
    let from_server = seal(&mut p.server, Kind::Data, 0, b"s2c");
    // Reflection: same session id, wrong direction key.
    assert_eq!(
        open(&mut p.client, &from_client),
        Err(SessionError::Decrypt)
    );
    assert_eq!(
        open(&mut p.server, &from_server),
        Err(SessionError::Decrypt)
    );
    // The right direction still works afterwards.
    assert_eq!(
        open(&mut p.server, &from_client).map(|r| r.2),
        Ok(b"c2s".to_vec())
    );
    assert_eq!(
        open(&mut p.client, &from_server).map(|r| r.2),
        Ok(b"s2c".to_vec())
    );
}

#[test]
fn a_packet_cannot_be_opened_by_another_session_with_the_same_id() {
    let now = Instant::now();
    let mut a = handshake(now);
    let mut b = handshake(now);
    b.server.set_id(a.client.id());
    let d = seal(&mut a.client, Kind::Data, 0, b"x");
    assert_eq!(open(&mut b.server, &d), Err(SessionError::Decrypt));
    assert!(open(&mut a.server, &d).is_ok());
}

#[test]
fn empty_and_boundary_payload_sizes_round_trip() {
    let mut p = handshake(Instant::now());
    for len in [0usize, 1, 15, 16, 17, 1419, MAX_INNER] {
        let payload = vec![0xa5u8; len];
        let mut out = Vec::new();
        p.client
            .seal(Kind::Data, 1, &payload, &mut out)
            .expect("seal");
        assert_eq!(out.len(), HEADER_LEN + len + TAG_LEN, "sealed size {len}");
        assert_eq!(open(&mut p.server, &out), Ok((Kind::Data, 1, payload)));
    }
}

#[test]
fn open_refuses_a_datagram_over_max_inner_and_refused_seal_keeps_the_counter() {
    let mut p = handshake(Instant::now());
    let mut d = Vec::new();
    Header::new(Kind::Data, p.server.id(), 0, 0).write(&mut d);
    d.extend_from_slice(&vec![0u8; MAX_INNER + 1 + TAG_LEN]);
    assert_eq!(open(&mut p.server, &d), Err(SessionError::TooLong));
    let before = next_send(&p.client);
    let mut out = vec![1, 2, 3];
    assert_eq!(
        p.client.seal(Kind::Data, 0, &[0; MAX_INNER + 1], &mut out),
        Err(SessionError::TooLong)
    );
    assert_eq!(next_send(&p.client), before);
    assert!(out.is_empty(), "out is cleared on error");
}

#[test]
fn counter_limit_is_inclusive_below_and_stays_refused() {
    let mut p = handshake(Instant::now());
    set_next_send(&p.client, REKEY_AFTER_MESSAGES - 1);
    let last = seal(&mut p.client, Kind::Data, 0, b"last");
    assert_eq!(
        Header::parse(&last).expect("header").0.counter,
        REKEY_AFTER_MESSAGES - 1
    );
    assert_eq!(
        open(&mut p.server, &last).map(|r| r.2),
        Ok(b"last".to_vec())
    );
    assert_eq!(open(&mut p.server, &last), Err(SessionError::Replayed));
    let mut out = Vec::new();
    for _ in 0..3 {
        assert_eq!(
            p.client.seal(Kind::Keepalive, 0, b"", &mut out),
            Err(SessionError::Exhausted)
        );
        assert!(out.is_empty());
    }
    assert_eq!(next_send(&p.client), REKEY_AFTER_MESSAGES);
}

#[test]
fn session_replay_counter_zero_and_window_edges() {
    let mut p = handshake(Instant::now());
    let head = crate::replay::WINDOW as usize + 51;
    let packets: Vec<Vec<u8>> = (0..=head)
        .map(|_| seal(&mut p.client, Kind::Data, 0, b"x"))
        .collect();
    assert!(open(&mut p.server, &packets[0]).is_ok());
    assert_eq!(
        open(&mut p.server, &packets[0]),
        Err(SessionError::Replayed)
    );
    // Counter 52 (= head - (WINDOW - 1)) is the oldest accepted, once; 51 is refused.
    assert!(open(&mut p.server, &packets[head]).is_ok());
    assert!(open(&mut p.server, &packets[52]).is_ok());
    assert_eq!(
        open(&mut p.server, &packets[52]),
        Err(SessionError::Replayed)
    );
    assert_eq!(
        open(&mut p.server, &packets[51]),
        Err(SessionError::Replayed)
    );
    assert!(open(&mut p.server, &packets[53]).is_ok());
    assert_eq!(
        open(&mut p.server, &packets[1]),
        Err(SessionError::Replayed)
    );
}

#[test]
fn far_jump_forward_refuses_everything_old() {
    let mut p = handshake(Instant::now());
    let early: Vec<Vec<u8>> = (0..10)
        .map(|_| seal(&mut p.client, Kind::Data, 0, b"e"))
        .collect();
    set_next_send(&p.client, (1 << 50) - 1);
    let just_below = seal(&mut p.client, Kind::Data, 0, b"below");
    let far = seal(&mut p.client, Kind::Data, 0, b"far");
    assert!(open(&mut p.server, &early[3]).is_ok());
    assert!(open(&mut p.server, &far).is_ok());
    for (i, d) in early.iter().enumerate() {
        assert_eq!(
            open(&mut p.server, d),
            Err(SessionError::Replayed),
            "early {i}"
        );
    }
    // One under the new head is inside the window.
    assert!(open(&mut p.server, &just_below).is_ok());
}

#[test]
fn a_forged_packet_with_the_current_id_does_not_confirm_or_drop_previous() {
    let now = Instant::now();
    let p = handshake(now);
    let mut client = Rotating::new(p.client);
    let mut server = Rotating::new(p.server);
    let mut out = Vec::new();
    client.seal(Kind::Data, 0, b"old", &mut out).expect("seal");
    let old = out.clone();

    let later = now + Duration::from_secs(120);
    let (init, msg) = Initiator::new(&p.client_key, &p.server_key.public, later).expect("init");
    let mut responder = Responder::new();
    let (s2, resp) = responder
        .respond(&p.server_key, &p.client_key.public, &msg, later)
        .expect("respond");
    server.rotate(s2);
    client.rotate(init.finish(&resp).expect("finish"));

    let new_id = server.current().id();
    let mut forged = Vec::new();
    Header::new(Kind::Data, new_id, 0, 0).write(&mut forged);
    forged.extend_from_slice(&[0u8; 8 + TAG_LEN]);
    let mut got = Vec::new();
    assert_eq!(server.open(&forged, &mut got), Err(SessionError::Decrypt));
    assert!(server.previous().is_some(), "a forgery must not drop it");
    let prev_id = server.previous().expect("previous").id();
    server.seal(Kind::Data, 0, b"r", &mut out).expect("seal");
    assert_eq!(Header::parse(&out).expect("header").0.session, prev_id);
    assert!(server.open(&old, &mut got).is_ok());
    client.seal(Kind::Data, 0, b"new", &mut out).expect("seal");
    assert!(server.open(&out, &mut got).is_ok());
    assert!(server.previous().is_none());
    assert_eq!(server.open(&old, &mut got), Err(SessionError::WrongSession));
}

#[test]
fn a_confirmed_session_survives_two_unconfirmed_rotations() {
    let now = Instant::now();
    let a = handshake(now);
    let old_id = a.server.id();
    let mut old_client = a.client;
    let mut rot = Rotating::new(a.server);
    let mut got = Vec::new();
    // Confirm the first session.
    let d = seal(&mut old_client, Kind::Data, 0, b"x");
    assert!(rot.open(&d, &mut got).is_ok());
    let d = seal(&mut old_client, Kind::Data, 0, b"y");
    rot.rotate(handshake(now).server);
    rot.rotate(handshake(now).server);
    // The confirmed session is kept as previous; only the unconfirmed current was replaced.
    assert_eq!(rot.previous().map(Session::id), Some(old_id));
    assert_eq!(rot.open(&d, &mut got), Ok((Kind::Data, 0)));
    assert_eq!(got, b"y");
    rot.seal(Kind::Data, 0, b"z", &mut got).expect("seal");
    assert_eq!(Header::parse(&got).expect("header").0.session, old_id);
}

#[test]
fn a_confirmed_rotation_still_replaces_previous() {
    let now = Instant::now();
    let a = handshake(now);
    let b = handshake(now);
    let mut rot = Rotating::new(a.server);
    rot.rotate(b.server);
    let mut b_client = b.client;
    let d = seal(&mut b_client, Kind::Data, 0, b"confirm b");
    let mut got = Vec::new();
    assert!(rot.open(&d, &mut got).is_ok());
    assert!(rot.previous().is_none());
    let b_id = rot.current().id();
    rot.rotate(handshake(now).server);
    assert_eq!(rot.previous().map(Session::id), Some(b_id));
}

#[test]
fn a_lost_handshake_response_does_not_cut_traffic() {
    let now = Instant::now();
    let p = handshake(now);
    let s0 = p.server.id();
    let mut client = Rotating::new(p.client);
    let mut server = Rotating::new(p.server);
    let mut out = Vec::new();
    let mut got = Vec::new();

    // The server has confirmed S0.
    client
        .seal(Kind::Data, 0, b"hello", &mut out)
        .expect("seal");
    assert!(server.open(&out, &mut got).is_ok());

    // Rekey 1: the server answers, but the response is lost.
    let t1 = now + Duration::from_secs(120);
    let (_lost, msg1) = Initiator::new(&p.client_key, &p.server_key.public, t1).expect("init");
    let mut responder = Responder::new();
    let (s1, _resp1) = responder
        .respond(&p.server_key, &p.client_key.public, &msg1, t1)
        .expect("respond");
    server.rotate(s1);

    // Rekey 2: the client tries again.
    let t2 = t1 + Duration::from_secs(5);
    let (init2, msg2) = Initiator::new(&p.client_key, &p.server_key.public, t2).expect("init");
    let (s2, resp2) = responder
        .respond(&p.server_key, &p.client_key.public, &msg2, t2)
        .expect("respond");
    let s2_id = s2.id();
    server.rotate(s2);

    // Before resp2 arrives, traffic still flows under S0 in both directions.
    client
        .seal(Kind::Data, 0, b"still S0", &mut out)
        .expect("seal");
    assert_eq!(server.open(&out, &mut got), Ok((Kind::Data, 0)));
    assert_eq!(got, b"still S0");
    server
        .seal(Kind::Data, 1, b"reply S0", &mut out)
        .expect("seal");
    assert_eq!(Header::parse(&out).expect("header").0.session, s0);
    assert_eq!(client.open(&out, &mut got), Ok((Kind::Data, 1)));
    assert_eq!(got, b"reply S0");

    // resp2 arrives: the client switches, and its first packet confirms S2 on the server.
    client.rotate(init2.finish(&resp2).expect("finish"));
    client.seal(Kind::Data, 0, b"S2", &mut out).expect("seal");
    assert_eq!(server.open(&out, &mut got), Ok((Kind::Data, 0)));
    assert!(server.previous().is_none());
    server
        .seal(Kind::Data, 0, b"reply S2", &mut out)
        .expect("seal");
    assert_eq!(Header::parse(&out).expect("header").0.session, s2_id);
    assert_eq!(client.open(&out, &mut got), Ok((Kind::Data, 0)));
    assert!(client.previous().is_none());
}

#[test]
fn expiry_is_reported_but_not_enforced_by_seal_and_open() {
    let now = Instant::now();
    let mut p = handshake(now);
    let after = now + Duration::from_secs(10_000);
    assert!(p.client.needs_rekey(after) && p.client.is_expired(after));
    // Documented: seal and open take no clock; the caller must check is_expired.
    let d = seal(&mut p.client, Kind::Data, 0, b"late");
    assert!(open(&mut p.server, &d).is_ok());
    let tick = Duration::from_nanos(1);
    assert!(!p.client.is_expired(now + Duration::from_secs(180) - tick));
    assert!(p.client.is_expired(now + Duration::from_secs(180)));
    assert!(!p.client.needs_rekey(now + Duration::from_secs(120) - tick));
}

#[test]
fn forged_responses_do_not_end_the_handshake() {
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let other = StaticKeypair::generate();
    let now = Instant::now();
    let (mut init, msg) = Initiator::new(&client, &server.public, now).expect("init");
    let (_, real) = Responder::new()
        .respond(&server, &client.public, &msg, now)
        .expect("respond");

    // A real response to another init (here: to another server), with our session id put in.
    let (_, msg2) = Initiator::new(&client, &other.public, now).expect("init");
    let (_, mut wrong) = Responder::new()
        .respond(&other, &client.public, &msg2, now)
        .expect("respond");
    wrong[4..8].copy_from_slice(&init.session_id().to_be_bytes());
    // Random bytes with the right header and length (the session id is in clear in the init).
    let mut random = Vec::new();
    Header::new(Kind::HandshakeResp, init.session_id(), 0, 0).write(&mut random);
    random.extend_from_slice(&[0x5a; HANDSHAKE_RESP_LEN - HEADER_LEN]);
    // The real response with one bit changed.
    let mut flipped = real.clone();
    flipped[HEADER_LEN + 40] ^= 0x01;

    for bad in [&wrong, &random, &flipped, &real[..10].to_vec(), &msg] {
        assert!(init.try_finish(bad).is_err());
    }
    let mut s = init.try_finish(&real).expect("the real response still works");
    assert!(s.is_initiator());
    // Used up after the success.
    assert!(init.try_finish(&real).is_err());
    let mut out = Vec::new();
    s.seal(Kind::Data, 0, b"x", &mut out).expect("seal");
}

#[test]
fn drop_expired_drops_the_previous_session_and_reports_the_current() {
    let now = Instant::now();
    let p = handshake(now);
    let mut client = Rotating::new(p.client);
    assert!(!client.drop_expired(now));

    let later = now + Duration::from_secs(120);
    let (init, msg) = Initiator::new(&p.client_key, &p.server_key.public, later).expect("init");
    let (_, resp) = Responder::new()
        .respond(&p.server_key, &p.client_key.public, &msg, later)
        .expect("respond");
    client.rotate(init.finish(&resp).expect("finish"));
    assert!(client.previous().is_some());

    let tick = Duration::from_nanos(1);
    assert!(!client.drop_expired(now + Duration::from_secs(180) - tick));
    assert!(client.previous().is_some(), "not expired yet");

    take_dropped_keys();
    assert!(!client.drop_expired(now + Duration::from_secs(180)));
    assert!(client.previous().is_none(), "the expired previous session is gone");
    assert_eq!(take_dropped_keys(), vec![[0u8; 32]; 2], "its two keys were wiped");

    assert!(!client.drop_expired(later + Duration::from_secs(180) - tick));
    assert!(client.drop_expired(later + Duration::from_secs(180)));
}

#[test]
fn session_from_a_handshake_that_saw_forgeries_still_talks_to_the_server() {
    // The forgeries must not disturb the Noise state: the keys after a refused response have
    // to be the same as without it, or the two sides would never understand each other.
    let client = StaticKeypair::generate();
    let server = StaticKeypair::generate();
    let now = Instant::now();
    let (mut init, msg) = Initiator::new(&client, &server.public, now).expect("init");
    let (mut server_session, real) = Responder::new()
        .respond(&server, &client.public, &msg, now)
        .expect("respond");

    // The server's real answer to an earlier init of the same client, relabelled with our id.
    let (_, earlier) = Initiator::new(&client, &server.public, now).expect("init");
    let (_, mut old_real) = Responder::new()
        .respond(&server, &client.public, &earlier, now)
        .expect("respond");
    old_real[4..8].copy_from_slice(&init.session_id().to_be_bytes());
    // The right header with an empty and with a too long body.
    let mut empty = Vec::new();
    Header::new(Kind::HandshakeResp, init.session_id(), 0, 0).write(&mut empty);
    let mut long = empty.clone();
    long.extend_from_slice(&[1u8; HANDSHAKE_RESP_LEN]);

    for _ in 0..3 {
        for bad in [&old_real, &empty, &long] {
            assert!(init.try_finish(bad).is_err());
        }
    }
    let mut client_session = init.try_finish(&real).expect("the real response");
    let d = seal(&mut client_session, Kind::Data, 3, b"to the server");
    assert_eq!(
        open(&mut server_session, &d),
        Ok((Kind::Data, 3, b"to the server".to_vec()))
    );
    let d = seal(&mut server_session, Kind::Data, 3, b"to the client");
    assert_eq!(
        open(&mut client_session, &d),
        Ok((Kind::Data, 3, b"to the client".to_vec()))
    );
}

fn rotate_in_a_new_session(
    r: &mut Rotating,
    keys: (&StaticKeypair, &StaticKeypair),
    at: Instant,
    initiator: bool,
) {
    let (init, msg) = Initiator::new(keys.0, &keys.1.public, at).expect("init");
    let (server, resp) = Responder::new()
        .respond(keys.1, &keys.0.public, &msg, at)
        .expect("respond");
    r.rotate(if initiator {
        init.finish(&resp).expect("finish")
    } else {
        server
    });
}

#[test]
fn drop_expired_without_a_previous_session_only_reports_the_current() {
    let now = Instant::now();
    let p = handshake(now);
    let mut r = Rotating::new(p.client);
    for secs in [0, 1, 179] {
        assert!(!r.drop_expired(now + Duration::from_secs(secs)));
    }
    assert!(r.previous().is_none());
    // Repeated calls are harmless, and an expired current session keeps being reported.
    assert!(r.drop_expired(now + Duration::from_secs(180)));
    assert!(r.drop_expired(now + Duration::from_secs(10_000)));
    // It does not remove the current session itself; the caller drops the whole Rotating.
    let mut out = Vec::new();
    r.seal(Kind::Data, 0, b"x", &mut out).expect("still there");
}

#[test]
fn drop_expired_never_drops_a_previous_session_that_is_still_valid() {
    // The current session is older than the previous one only in time of creation order: the
    // previous one (created first) expires first, the current one lives on.
    let now = Instant::now();
    let p = handshake(now);
    let mut r = Rotating::new(p.client);
    rotate_in_a_new_session(&mut r, (&p.client_key, &p.server_key), now + Duration::from_secs(100), true);
    assert!(r.previous().is_some());
    assert!(!r.drop_expired(now + Duration::from_secs(179)));
    assert!(r.previous().is_some(), "179 s old: still valid");
    assert!(!r.drop_expired(now + Duration::from_secs(180)));
    assert!(r.previous().is_none(), "180 s old: gone");
    // The current session (100 s newer) is fine until 280 s.
    assert!(!r.drop_expired(now + Duration::from_secs(279)));
    assert!(r.drop_expired(now + Duration::from_secs(280)));
}

#[test]
fn drop_expired_on_the_server_side_with_an_unconfirmed_rotation() {
    // The server's new session is unconfirmed, so it keeps sealing under the previous one;
    // once that expired, the previous one must be dropped and the current one used.
    let now = Instant::now();
    let p = handshake(now);
    let mut r = Rotating::new(p.server);
    rotate_in_a_new_session(&mut r, (&p.client_key, &p.server_key), now + Duration::from_secs(120), false);
    assert!(r.previous().is_some());
    let prev_id = r.previous().expect("previous").id();
    let cur_id = r.current().id();
    let mut out = Vec::new();
    r.seal(Kind::Data, 0, b"x", &mut out).expect("seal");
    assert_eq!(Header::parse(&out).expect("header").0.session, prev_id);

    assert!(!r.drop_expired(now + Duration::from_secs(180)));
    assert!(r.previous().is_none());
    r.seal(Kind::Data, 0, b"x", &mut out).expect("seal");
    assert_eq!(Header::parse(&out).expect("header").0.session, cur_id);
}

#[test]
fn fill_random_fills_from_the_random_source() {
    let mut a = [0u8; 16];
    let mut b = [0u8; 16];
    assert!(fill_random(&mut a));
    assert!(fill_random(&mut b));
    assert_ne!(a, [0u8; 16]);
    assert_ne!(a, b);
}
