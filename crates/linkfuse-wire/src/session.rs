//! The Noise IK handshake and the encrypted sessions that follow it.
//!
//! The client is always the initiator; the server is the responder and knows the one client
//! key it accepts. A handshake is two datagrams:
//!
//! - `HandshakeInit` = header + Noise IK message 1 + mac1. The header is mixed into the
//!   handshake as part of the prologue, so it cannot be changed. The encrypted payload is a
//!   12-byte TAI64N timestamp; the server refuses one that is not newer than the last it
//!   accepted. mac1 (as in WireGuard) is a keyed BLAKE2s-128 over everything before it, keyed
//!   with BLAKE2s-256("mac1----" || server public key). Only a sender that knows the server's
//!   public key can make it, and the server checks it before any DH, so random datagrams cost
//!   the server almost nothing.
//! - `HandshakeResp` = header + Noise IK message 2. The encrypted payload is a copy of the
//!   header, which the client compares.
//!
//! After the handshake each side has two transport keys, one per direction. Every transport
//! datagram is the 16-byte header, the ciphertext and a 16-byte tag. The header is the
//! associated data of ChaCha20-Poly1305, and its counter is the nonce (Noise's layout: 4 zero
//! bytes, then the counter as little-endian u64). Counters are explicit, so packets from
//! different paths can arrive in any order. A received counter is marked in the replay window
//! only after the packet authenticated.
//!
//! The handshake runs in `snow`. The transport does not: snow's transport has no associated
//! data and never wipes its keys. We take the two keys from snow right after the handshake
//! (`dangerously_get_raw_split`) and keep them in `AeadKey`, which wipes them on drop.
//! Known limit: snow does not wipe its own copies. Its chaining key, handshake hash, BLAKE2s
//! state, HKDF output and the temporary key copies inside `dangerously_get_raw_split` stay in
//! freed memory. See `builder`.
//!
//! Rekeying is a fresh handshake (as in WireGuard), not a ratchet. `Rotating` keeps the old
//! session until the new one is confirmed.
//!
//! The send half of a session (`Sealer`: the send key and its counter) can be shared between
//! threads. The receive half (the receive key and the replay window) cannot.
//!
//! Errors are for the local caller only. Never send them to the peer: a failed packet or
//! handshake is dropped silently, so a remote peer cannot learn which check failed.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Tag};
use snow::params::{CipherChoice, DHChoice, HashChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use zeroize::Zeroize;

use crate::NOISE_PARAMS;
use crate::frame::{Flags, FrameError, HEADER_LEN, Header, Kind, MAX_DATAGRAM};
use crate::keys::{KEY_LEN, PublicKey, StaticKeypair};
use crate::replay::ReplayWindow;

/// The largest payload of one transport datagram. A sealed datagram is at most
/// 16 + 1420 + 16 = 1452 bytes.
pub const MAX_INNER: usize = 1420;

/// Length of the authentication tag.
pub const TAG_LEN: usize = 16;

/// Length of a TAI64N timestamp.
pub const TIMESTAMP_LEN: usize = 12;

/// Start a new handshake once a session is this old.
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);

/// A session this old must no longer be used.
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

/// Start a new handshake after this many sent messages. Sealing stops here, so a counter
/// never comes near the 2^64 - 1 that Noise reserves, and never wraps.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;

/// The start of the Noise prologue. The init datagram's header follows it.
pub const PROLOGUE: &[u8] = b"LinkFuse tunnel v1";

/// Noise IK message 1: ephemeral key, encrypted static key, encrypted timestamp.
const INIT_NOISE_LEN: usize = KEY_LEN + (KEY_LEN + TAG_LEN) + (TIMESTAMP_LEN + TAG_LEN);

/// Noise IK message 2: ephemeral key, encrypted copy of the header.
const RESP_NOISE_LEN: usize = KEY_LEN + (HEADER_LEN + TAG_LEN);

/// Length of mac1 at the end of the `HandshakeInit` datagram.
pub const MAC_LEN: usize = 16;

/// Length of the `HandshakeInit` datagram.
pub const HANDSHAKE_INIT_LEN: usize = HEADER_LEN + INIT_NOISE_LEN + MAC_LEN;

/// Length of the `HandshakeResp` datagram.
pub const HANDSHAKE_RESP_LEN: usize = HEADER_LEN + RESP_NOISE_LEN;

const _: () = assert!(HEADER_LEN + MAX_INNER + TAG_LEN <= MAX_DATAGRAM);

/// A TAI64N timestamp: seconds (TAI64 label) and nanoseconds, both big-endian, so byte order
/// is time order.
pub type Timestamp = [u8; TIMESTAMP_LEN];

/// The TAI64N timestamp of `time`. Times before 1970 count as 1970.
pub fn tai64n(time: SystemTime) -> Timestamp {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = (1u64 << 62)
        .saturating_add(10)
        .saturating_add(since.as_secs());
    let mut out = [0u8; TIMESTAMP_LEN];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&since.subsec_nanos().to_be_bytes());
    out
}

/// Why a handshake failed. For the local caller only; never sent to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandshakeError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("the datagram is not the expected handshake message")]
    WrongKind,
    #[error("the handshake message has the wrong length")]
    WrongLength,
    #[error("the handshake init has a wrong mac1")]
    BadMac1,
    #[error("the handshake response belongs to another handshake")]
    WrongSession,
    #[error("the handshake failed: wrong or low-order key, or a changed message")]
    Crypto,
    #[error("the client's key is not the allowed key")]
    UnknownPeer,
    #[error("the handshake is not newer than the last accepted one (replayed?)")]
    Replayed,
}

/// Why a transport datagram could not be sealed or opened. For the local caller only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("handshake messages are not sent or read by a session")]
    WrongKind,
    #[error("the datagram belongs to another session")]
    WrongSession,
    #[error("the payload is longer than {MAX_INNER} bytes")]
    TooLong,
    #[error("the datagram is too short to hold a tag")]
    TooShort,
    #[error("the session has used up its message counter; a new handshake is needed")]
    Exhausted,
    #[error("the datagram did not authenticate")]
    Decrypt,
    #[error("the datagram was already received or is too old")]
    Replayed,
}

/// What an opened transport datagram's header said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    pub kind: Kind,
    pub path: u8,
    pub flags: Flags,
    /// The datagram's counter: the order in which the peer sealed it, across all paths.
    pub counter: u64,
    /// The id of the session that opened it. Under `Rotating` this may be the previous
    /// session's, whose counters are its own.
    pub session: u32,
}

// ---------------------------------------------------------------------------------------------
// Crypto pieces given to snow, and the transport key.
// ---------------------------------------------------------------------------------------------

/// A ChaCha20-Poly1305 key. Used by snow during the handshake (as its `Cipher`) and by the
/// sessions for the transport. The key is wiped on drop; `chacha20poly1305` wipes its own
/// short-lived copy too. The key is on the heap, so moving a `Session` copies only a pointer
/// and leaves no copy of the key behind.
#[derive(Default)]
pub(crate) struct AeadKey {
    key: Box<[u8; KEY_LEN]>,
}

impl AeadKey {
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> AeadKey {
        let mut boxed = Box::new([0u8; KEY_LEN]);
        boxed.copy_from_slice(key);
        AeadKey { key: boxed }
    }

    fn aead(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new((&*self.key).into())
    }

    /// Noise's nonce: 4 zero bytes, then the counter as little-endian u64.
    fn nonce(counter: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&counter.to_le_bytes());
        n
    }

    /// Encrypts `buf` in place and returns the tag.
    pub(crate) fn seal_in_place(&self, counter: u64, ad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN] {
        let tag = self
            .aead()
            .encrypt_in_place_detached((&Self::nonce(counter)).into(), ad, buf)
            .expect("ChaCha20-Poly1305 only fails for messages over 256 GiB");
        tag.into()
    }

    /// Checks the tag and decrypts `buf` in place. On failure `buf` is wiped.
    pub(crate) fn open_in_place(
        &self,
        counter: u64,
        ad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> bool {
        let ok = self
            .aead()
            .decrypt_in_place_detached(
                (&Self::nonce(counter)).into(),
                ad,
                buf,
                Tag::from_slice(tag),
            )
            .is_ok();
        if !ok {
            buf.zeroize();
        }
        ok
    }

    #[cfg(test)]
    pub(crate) fn key_for_test(&self) -> &[u8; KEY_LEN] {
        &self.key
    }
}

impl Drop for AeadKey {
    fn drop(&mut self) {
        self.key.zeroize();
        #[cfg(test)]
        tests::note_dropped_key(&self.key);
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadKey(<hidden>)")
    }
}

/// snow's `Cipher` for the handshake, with the same nonce layout as snow's own.
impl Cipher for AeadKey {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; KEY_LEN]) {
        self.key.copy_from_slice(key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let len = plaintext.len();
        // snow always passes an `out` of at least len + TAG_LEN bytes.
        let Some(buf) = out.get_mut(..len + TAG_LEN) else {
            return 0;
        };
        let (body, tag_out) = buf.split_at_mut(len);
        body.copy_from_slice(plaintext);
        let tag = self.seal_in_place(nonce, authtext, body);
        tag_out.copy_from_slice(&tag);
        len + TAG_LEN
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let len = ciphertext
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(snow::Error::Decrypt)?;
        let (body, tag) = ciphertext.split_at(len);
        let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| snow::Error::Decrypt)?;
        let buf = out.get_mut(..len).ok_or(snow::Error::Decrypt)?;
        buf.copy_from_slice(body);
        if self.open_in_place(nonce, authtext, buf, tag) {
            Ok(len)
        } else {
            Err(snow::Error::Decrypt)
        }
    }
}

/// snow's `Dh` for X25519, on `x25519-dalek`: the private key is wiped on drop, and a DH with
/// a low-order public key (an all-zero shared secret) fails instead of giving a key that an
/// attacker knows.
#[derive(Default)]
struct X25519 {
    secret: Option<x25519_dalek::StaticSecret>,
    public: [u8; KEY_LEN],
}

impl Dh for X25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        KEY_LEN
    }

    fn priv_len(&self) -> usize {
        KEY_LEN
    }

    fn set(&mut self, privkey: &[u8]) {
        let mut bytes = [0u8; KEY_LEN];
        let n = privkey.len().min(KEY_LEN);
        bytes[..n].copy_from_slice(&privkey[..n]);
        let secret = x25519_dalek::StaticSecret::from(bytes);
        bytes.zeroize();
        self.public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        // The old secret, if any, is wiped as it drops.
        self.secret = Some(secret);
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        let mut bytes = [0u8; KEY_LEN];
        let filled = rng.try_fill_bytes(&mut bytes);
        if filled.is_ok() {
            self.set(&bytes);
        }
        bytes.zeroize();
        filled
    }

    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn privkey(&self) -> &[u8] {
        self.secret.as_ref().map_or(&[], |s| s.as_bytes())
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        let secret = self.secret.as_ref().ok_or(snow::Error::Dh)?;
        let peer: [u8; KEY_LEN] = pubkey
            .get(..KEY_LEN)
            .and_then(|b| b.try_into().ok())
            .ok_or(snow::Error::Dh)?;
        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(snow::Error::Dh);
        }
        out.get_mut(..KEY_LEN)
            .ok_or(snow::Error::Dh)?
            .copy_from_slice(shared.as_bytes());
        Ok(())
    }
}

/// snow resolver: our X25519 and ChaCha20-Poly1305; BLAKE2s and the random source from snow.
struct Resolver;

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            DHChoice::Curve25519 => Some(Box::new(X25519::default())),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        match choice {
            CipherChoice::ChaChaPoly => Some(Box::new(AeadKey::default())),
            _ => None,
        }
    }
}

/// A snow builder for our Noise parameters and resolver.
///
/// Known limit: snow 0.10 does not wipe its handshake state. The chaining key, the handshake
/// hash, the BLAKE2s state, the HKDF output, the copy of the handshake cipher key snow keeps
/// for its rollback (0.10.3), and the temporary transport key copies inside
/// `dangerously_get_raw_split` stay in freed memory after the handshake. Our DH private keys
/// (x25519-dalek), cipher keys (`AeadKey`) and the arrays the split returns are wiped. This is
/// an accepted residual (see the 0.6 tunnel spec): snow is a mature Noise library on audited
/// primitives, not audited itself.
pub(crate) fn builder(prologue: &[u8]) -> snow::Builder<'_> {
    let params: NoiseParams = NOISE_PARAMS
        .parse()
        .expect("the built-in Noise parameters are valid");
    let builder = snow::Builder::with_resolver(params, Box::new(Resolver));
    match builder.prologue(prologue) {
        Ok(b) => b,
        Err(_) => unreachable!("a new builder has no prologue yet"),
    }
}

fn header_bytes(h: Header) -> [u8; HEADER_LEN] {
    let mut v = Vec::with_capacity(HEADER_LEN);
    h.write(&mut v);
    let mut out = [0u8; HEADER_LEN];
    out.copy_from_slice(&v);
    out
}

fn random_u32() -> Result<u32, HandshakeError> {
    let mut b = [0u8; 4];
    if !fill_random(&mut b) {
        return Err(HandshakeError::Crypto);
    }
    Ok(u32::from_le_bytes(b))
}

/// Fills `buf` from the system's random source, the one the handshakes use. False when that
/// failed.
pub fn fill_random(buf: &mut [u8]) -> bool {
    DefaultResolver
        .resolve_rng()
        .is_some_and(|mut rng| rng.try_fill_bytes(buf).is_ok())
}

/// Takes the two transport keys out of a finished handshake. The handshake state is dropped
/// right after by the caller. Returns (initiator to responder, responder to initiator).
fn split(hs: &mut snow::HandshakeState) -> Result<(AeadKey, AeadKey), HandshakeError> {
    if !hs.is_handshake_finished() {
        return Err(HandshakeError::Crypto);
    }
    let (mut i2r, mut r2i) = hs.dangerously_get_raw_split();
    let keys = (AeadKey::new(&i2r), AeadKey::new(&r2i));
    i2r.zeroize();
    r2i.zeroize();
    Ok(keys)
}

// ---------------------------------------------------------------------------------------------
// mac1.
// ---------------------------------------------------------------------------------------------

/// The key of mac1 for one server: BLAKE2s-256("mac1----" || server public key), as in
/// WireGuard. It comes from a public key, so it is not secret.
#[derive(Clone)]
pub struct Mac1Key([u8; KEY_LEN]);

impl fmt::Debug for Mac1Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mac1Key")
    }
}

impl Mac1Key {
    /// The mac1 key of the server with this public key.
    pub fn new(server: &PublicKey) -> Mac1Key {
        use blake2::Digest;
        let hash = blake2::Blake2s256::new()
            .chain_update(b"mac1----")
            .chain_update(server.0)
            .finalize();
        Mac1Key(hash.into())
    }

    fn mac_state(&self, msg: &[u8]) -> Blake2sMac128 {
        use blake2::digest::{KeyInit, Mac};
        let mut mac = <Blake2sMac128 as KeyInit>::new((&self.0).into());
        mac.update(msg);
        mac
    }

    /// mac1 of `msg` (the init datagram without its mac1).
    pub fn mac(&self, msg: &[u8]) -> [u8; MAC_LEN] {
        use blake2::digest::Mac;
        self.mac_state(msg).finalize().into_bytes().into()
    }

    /// True when `init` is exactly `HANDSHAKE_INIT_LEN` bytes and ends with a valid mac1 for
    /// the rest. The compare takes the same time wherever the bytes differ.
    pub fn verify(&self, init: &[u8]) -> bool {
        use blake2::digest::Mac;
        if init.len() != HANDSHAKE_INIT_LEN {
            return false;
        }
        let (msg, mac) = init.split_at(HANDSHAKE_INIT_LEN - MAC_LEN);
        self.mac_state(msg).verify_slice(mac).is_ok()
    }
}

/// Keyed BLAKE2s with a 16-byte output.
type Blake2sMac128 = blake2::Blake2sMac<blake2::digest::consts::U16>;

// ---------------------------------------------------------------------------------------------
// Handshake.
// ---------------------------------------------------------------------------------------------

/// The client's side of a handshake in progress.
pub struct Initiator {
    hs: snow::HandshakeState,
    session: u32,
    started: Instant,
}

impl fmt::Debug for Initiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Initiator")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl Initiator {
    /// Starts a handshake with the server. Returns the state to keep and the `HandshakeInit`
    /// datagram to send. Fails for a low-order server key.
    pub fn new(
        local: &StaticKeypair,
        server: &PublicKey,
        now: Instant,
    ) -> Result<(Initiator, Vec<u8>), HandshakeError> {
        Initiator::with_timestamp(local, server, now, tai64n(SystemTime::now()))
    }

    /// Like `new`, with a given timestamp. The server refuses a timestamp that is not newer
    /// than the last one it accepted from this client.
    pub fn with_timestamp(
        local: &StaticKeypair,
        server: &PublicKey,
        now: Instant,
        timestamp: Timestamp,
    ) -> Result<(Initiator, Vec<u8>), HandshakeError> {
        let session = random_u32()?;
        let header = header_bytes(Header::new(Kind::HandshakeInit, session, 0, 0));
        let prologue = [PROLOGUE, &header].concat();
        let mut hs = builder(&prologue)
            .local_private_key(local.private_bytes())
            .and_then(|b| b.remote_public_key(&server.0))
            .and_then(|b| b.build_initiator())
            .map_err(|_| HandshakeError::Crypto)?;
        let mut msg = [0u8; INIT_NOISE_LEN];
        let n = hs
            .write_message(&timestamp, &mut msg)
            .map_err(|_| HandshakeError::Crypto)?;
        if n != INIT_NOISE_LEN {
            return Err(HandshakeError::Crypto);
        }
        let mut datagram = Vec::with_capacity(HANDSHAKE_INIT_LEN);
        datagram.extend_from_slice(&header);
        datagram.extend_from_slice(&msg);
        let mac = Mac1Key::new(server).mac(&datagram);
        datagram.extend_from_slice(&mac);
        Ok((
            Initiator {
                hs,
                session,
                started: now,
            },
            datagram,
        ))
    }

    /// The session id this handshake will have.
    pub fn session_id(&self) -> u32 {
        self.session
    }

    /// Reads the server's `HandshakeResp` and returns the session.
    pub fn finish(mut self, resp: &[u8]) -> Result<Session, HandshakeError> {
        self.try_finish(resp)
    }

    /// Like `finish`, but a refused response leaves the handshake as it was. The caller keeps
    /// waiting for the real response until its own timeout, so one forged datagram (the session
    /// id is in clear in the init) cannot end the attempt. snow rolls its state back when a
    /// message fails to decrypt. After a success the handshake is used up: later calls fail.
    pub fn try_finish(&mut self, resp: &[u8]) -> Result<Session, HandshakeError> {
        let (header, body) = Header::parse(resp)?;
        if header.kind != Kind::HandshakeResp {
            return Err(HandshakeError::WrongKind);
        }
        if header.session != self.session {
            return Err(HandshakeError::WrongSession);
        }
        if body.len() != RESP_NOISE_LEN {
            return Err(HandshakeError::WrongLength);
        }
        let mut payload = [0u8; RESP_NOISE_LEN];
        let n = self
            .hs
            .read_message(body, &mut payload)
            .map_err(|_| HandshakeError::Crypto)?;
        if payload.get(..n) != Some(&header_bytes(header)[..]) {
            return Err(HandshakeError::Crypto);
        }
        let (i2r, r2i) = split(&mut self.hs)?;
        Ok(Session::new(self.session, i2r, r2i, true, self.started))
    }
}

/// The server's side: answers handshakes from the one allowed client. It remembers the
/// newest timestamp it accepted, so a replayed init is refused.
#[derive(Debug, Default)]
pub struct Responder {
    last: Option<Timestamp>,
}

impl Responder {
    pub fn new() -> Responder {
        Responder::default()
    }

    /// Reads a `HandshakeInit` and returns the session and the `HandshakeResp` datagram.
    /// Refuses a wrong mac1 (before any DH), any client key other than `allowed`, and a
    /// timestamp not newer than the last accepted one. Nothing is remembered from a refused
    /// init.
    pub fn respond(
        &mut self,
        local: &StaticKeypair,
        allowed: &PublicKey,
        init: &[u8],
        now: Instant,
    ) -> Result<(Session, Vec<u8>), HandshakeError> {
        let (header, body) = Header::parse(init)?;
        if header.kind != Kind::HandshakeInit {
            return Err(HandshakeError::WrongKind);
        }
        if body.len() != INIT_NOISE_LEN + MAC_LEN {
            return Err(HandshakeError::WrongLength);
        }
        if !Mac1Key::new(&local.public).verify(init) {
            return Err(HandshakeError::BadMac1);
        }
        let body = &body[..INIT_NOISE_LEN];
        let prologue = [PROLOGUE, &header_bytes(header)].concat();
        let mut hs = builder(&prologue)
            .local_private_key(local.private_bytes())
            .and_then(|b| b.build_responder())
            .map_err(|_| HandshakeError::Crypto)?;
        let mut payload = [0u8; INIT_NOISE_LEN];
        let n = hs
            .read_message(body, &mut payload)
            .map_err(|_| HandshakeError::Crypto)?;
        if hs.get_remote_static() != Some(&allowed.0[..]) {
            return Err(HandshakeError::UnknownPeer);
        }
        let timestamp: Timestamp = payload
            .get(..n)
            .and_then(|t| t.try_into().ok())
            .ok_or(HandshakeError::Crypto)?;
        if self.last.is_some_and(|last| timestamp <= last) {
            return Err(HandshakeError::Replayed);
        }

        let resp_header = header_bytes(Header::new(
            Kind::HandshakeResp,
            header.session,
            header.path,
            0,
        ));
        let mut msg = [0u8; RESP_NOISE_LEN];
        let n = hs
            .write_message(&resp_header, &mut msg)
            .map_err(|_| HandshakeError::Crypto)?;
        if n != RESP_NOISE_LEN {
            return Err(HandshakeError::Crypto);
        }
        let (i2r, r2i) = split(&mut hs)?;
        drop(hs);
        self.last = Some(timestamp);
        let mut datagram = Vec::with_capacity(HANDSHAKE_RESP_LEN);
        datagram.extend_from_slice(&resp_header);
        datagram.extend_from_slice(&msg);
        Ok((Session::new(header.session, r2i, i2r, false, now), datagram))
    }
}

// ---------------------------------------------------------------------------------------------
// Sessions.
// ---------------------------------------------------------------------------------------------

/// The send half of a session: the session id, the send key and the send counter. Several
/// threads can seal with one `Sealer` at once (share it in an `Arc`); each datagram still gets
/// its own counter. The send key is wiped when the last `Arc` drops.
pub struct Sealer {
    id: u32,
    key: AeadKey,
    /// The counter of the next sealed datagram. Never goes past `REKEY_AFTER_MESSAGES`.
    next: AtomicU64,
    created: Instant,
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer")
            .field("id", &self.id)
            .field("next", &self.next_counter())
            .finish_non_exhaustive()
    }
}

impl Sealer {
    /// The counter the next datagram would get.
    fn next_counter(&self) -> u64 {
        // Relaxed: only a hint for rekeying and for Debug; `take_counter` is what counts.
        self.next.load(Ordering::Relaxed)
    }

    /// Takes the next counter for one datagram, or `None` once the limit is reached. Each
    /// counter is returned once only, even to threads that race. The counter stops at
    /// `REKEY_AFTER_MESSAGES` and is never used there, so it never wraps.
    fn take_counter(&self) -> Option<u64> {
        // Relaxed is enough. All read-modify-writes of one atomic happen in one total order,
        // whatever the ordering, so no two callers get the same value. Nothing else is
        // published through the counter: the key does not change after the `Sealer` is made,
        // and the `Arc` that shares it makes it visible to other threads. The order in which
        // datagrams reach the peer does not matter (the replay window takes any order).
        // A compare-exchange loop rather than `fetch_add`, so a refused call never moves the
        // counter past the limit.
        self.next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < REKEY_AFTER_MESSAGES).then(|| n + 1)
            })
            .ok()
    }

    /// True once the session of this sealer is 180 s old: it must not seal any more. The same
    /// rule as `Session::is_expired`. A holder on another thread checks this itself, so it never
    /// seals under an old session while it waits for news from the session's owner.
    pub fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) >= REJECT_AFTER_TIME
    }

    /// Seals `payload` into one datagram, written to `out` (cleared first).
    pub fn seal(
        &self,
        kind: Kind,
        path: u8,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SessionError> {
        self.seal_flagged(kind, path, Flags::NONE, payload, out)
    }

    /// Like `seal`, with header flags. Send flags only to a peer that said it reads them: a 0.7
    /// peer drops a datagram with flags. Without flags the bytes are the same as `seal`'s.
    pub fn seal_flagged(
        &self,
        kind: Kind,
        path: u8,
        flags: Flags,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SessionError> {
        out.clear();
        if matches!(kind, Kind::HandshakeInit | Kind::HandshakeResp) {
            return Err(SessionError::WrongKind);
        }
        if !Flags::KNOWN.contains(flags) {
            return Err(SessionError::Frame(FrameError::UnknownFlags(flags.0)));
        }
        if payload.len() > MAX_INNER {
            return Err(SessionError::TooLong);
        }
        // The counter is used up before encrypting, so it is never used twice.
        let counter = self.take_counter().ok_or(SessionError::Exhausted)?;
        Header {
            flags,
            ..Header::new(kind, self.id, path, counter)
        }
        .write(out);
        out.extend_from_slice(payload);
        let (header, body) = out.split_at_mut(HEADER_LEN);
        let tag = self.key.seal_in_place(counter, header, body);
        out.extend_from_slice(&tag);
        Ok(())
    }
}

/// One set of transport keys from one handshake. The send half is a shared `Sealer`; the
/// receive key and the replay window belong to the session alone.
pub struct Session {
    initiator: bool,
    sealer: Arc<Sealer>,
    recv: AeadKey,
    replay: ReplayWindow,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.sealer.id)
            .field("initiator", &self.initiator)
            .field("next_send", &self.sealer.next_counter())
            .finish_non_exhaustive()
    }
}

impl Session {
    fn new(id: u32, send: AeadKey, recv: AeadKey, initiator: bool, created: Instant) -> Session {
        Session {
            initiator,
            sealer: Arc::new(Sealer {
                id,
                key: send,
                next: AtomicU64::new(0),
                created,
            }),
            recv,
            replay: ReplayWindow::new(),
        }
    }

    /// Changes the session id. Only before the sealer is shared.
    #[cfg(test)]
    pub(crate) fn set_id(&mut self, id: u32) {
        Arc::get_mut(&mut self.sealer)
            .expect("the sealer is not shared yet")
            .id = id;
    }

    #[cfg(test)]
    pub(crate) fn from_keys(
        id: u32,
        send: &[u8; KEY_LEN],
        recv: &[u8; KEY_LEN],
        initiator: bool,
        created: Instant,
    ) -> Session {
        Session::new(
            id,
            AeadKey::new(send),
            AeadKey::new(recv),
            initiator,
            created,
        )
    }

    /// The session id in every header of this session.
    pub fn id(&self) -> u32 {
        self.sealer.id
    }

    /// True on the client (the side that started the handshake).
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// The send half, to seal from another thread too. It shares the counter with `seal`.
    pub fn sealer(&self) -> Arc<Sealer> {
        Arc::clone(&self.sealer)
    }

    /// True when `sealer` is this session's send half: the same one, not just an equal one.
    /// Unlike `sealer`, this makes no new `Arc`. Taking one writes to the memory next to the
    /// send counter, which another thread that seals with it writes all the time.
    pub fn has_sealer(&self, sealer: &Sealer) -> bool {
        std::ptr::eq(&*self.sealer, sealer)
    }

    /// Seals `payload` into one datagram, written to `out` (cleared first).
    pub fn seal(
        &mut self,
        kind: Kind,
        path: u8,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SessionError> {
        self.sealer.seal(kind, path, payload, out)
    }

    /// Opens one datagram. The payload is written to `out` (cleared first); returns the kind
    /// and path. A datagram that fails any check changes nothing. Refuses header flags, as 0.7
    /// did: it is `open_flagged` with `flags_ok` false.
    pub fn open(&mut self, datagram: &[u8], out: &mut Vec<u8>) -> Result<(Kind, u8), SessionError> {
        self.open_flagged(datagram, out, false)
            .map(|o| (o.kind, o.path))
    }

    /// Opens one datagram, like `open`, and returns what its header said. With `flags_ok`
    /// false a datagram with flags is refused (`Reserved`); with it true the known flags are
    /// taken. The flags are part of the authenticated header.
    pub fn open_flagged(
        &mut self,
        datagram: &[u8],
        out: &mut Vec<u8>,
        flags_ok: bool,
    ) -> Result<Opened, SessionError> {
        out.clear();
        let (header, body) = Header::parse_with(datagram, flags_ok)?;
        if matches!(header.kind, Kind::HandshakeInit | Kind::HandshakeResp) {
            return Err(SessionError::WrongKind);
        }
        if header.session != self.id() {
            return Err(SessionError::WrongSession);
        }
        let len = body
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(SessionError::TooShort)?;
        if len > MAX_INNER {
            return Err(SessionError::TooLong);
        }
        if header.counter >= REKEY_AFTER_MESSAGES {
            return Err(SessionError::Exhausted);
        }
        // A cheap early refusal; the window is only changed after authentication.
        if !self.replay.check(header.counter) {
            return Err(SessionError::Replayed);
        }
        let (ciphertext, tag) = body.split_at(len);
        let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| SessionError::TooShort)?;
        out.extend_from_slice(ciphertext);
        let ad = &datagram[..HEADER_LEN];
        if !self.recv.open_in_place(header.counter, ad, out, tag) {
            out.clear();
            return Err(SessionError::Decrypt);
        }
        if !self.replay.check_and_set(header.counter) {
            out.zeroize();
            out.clear();
            return Err(SessionError::Replayed);
        }
        Ok(Opened {
            kind: header.kind,
            path: header.path,
            flags: header.flags,
            counter: header.counter,
            session: header.session,
        })
    }

    /// True once a new handshake is due: the session is 120 s old, or has sent 2^60 messages.
    /// The message count is read with a Relaxed load, so it may lag a little while another
    /// thread seals with the same `Sealer`. The limit itself is still kept: `take_counter`
    /// refuses the counter at the limit.
    pub fn needs_rekey(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.sealer.created) >= REKEY_AFTER_TIME
            || self.sealer.next_counter() >= REKEY_AFTER_MESSAGES
    }

    /// True once the session is 180 s old and must not be used any more.
    pub fn is_expired(&self, now: Instant) -> bool {
        self.sealer.is_expired(now)
    }
}

/// The current session and, during a rekey, the previous one.
///
/// The client switches to a new session as soon as its handshake finished. The server keeps
/// sending under the previous session until a packet authenticates under the new one (the
/// client may not have the new keys yet). That packet also drops the previous session, so
/// old packets are refused from then on.
#[derive(Debug)]
pub struct Rotating {
    current: Session,
    previous: Option<Session>,
    /// True once the peer is known to have the current keys.
    confirmed: bool,
}

impl Rotating {
    pub fn new(first: Session) -> Rotating {
        Rotating {
            confirmed: first.is_initiator(),
            current: first,
            previous: None,
        }
    }

    /// Makes `next` the current session.
    ///
    /// Normally the current session becomes the previous one (an older previous one is
    /// dropped). But while the current session is not confirmed and a previous one exists, the
    /// previous one is the last session the peer is known to have, so it is kept and only the
    /// unconfirmed current one is replaced. Otherwise a lost handshake response followed by a
    /// second handshake would drop the only working keys (WireGuard's "next keypair" slot).
    pub fn rotate(&mut self, next: Session) {
        if !self.confirmed && self.previous.is_some() {
            self.current = next;
        } else {
            let old = std::mem::replace(&mut self.current, next);
            self.previous = Some(old);
        }
        self.confirmed = self.current.is_initiator();
    }

    pub fn current(&self) -> &Session {
        &self.current
    }

    pub fn previous(&self) -> Option<&Session> {
        self.previous.as_ref()
    }

    /// Drops the previous session once it is expired, which wipes its keys. Returns true when
    /// the current session is expired too: then the caller must drop the whole `Rotating` and
    /// handshake again.
    pub fn drop_expired(&mut self, now: Instant) -> bool {
        if self.previous.as_ref().is_some_and(|p| p.is_expired(now)) {
            self.previous = None;
        }
        self.current.is_expired(now)
    }

    /// Seals under the current session, or under the previous one while the current one is
    /// not confirmed.
    pub fn seal(
        &mut self,
        kind: Kind,
        path: u8,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SessionError> {
        self.sending().sealer.seal(kind, path, payload, out)
    }

    /// The sealer `seal` uses now: the current session's, or the previous one's while the
    /// current one is not confirmed. A holder must take it again after `rotate`, after `open`
    /// confirmed a session, and after `drop_expired`.
    pub fn sealer(&self) -> Arc<Sealer> {
        Arc::clone(&self.sending().sealer)
    }

    /// The session that seals now: the one whose send half `sealer` gives.
    pub fn sending(&self) -> &Session {
        match self.previous.as_ref() {
            Some(previous) if !self.confirmed => previous,
            _ => &self.current,
        }
    }

    /// Opens with the current session, then with the previous one. A packet that opens under
    /// the current session confirms it and drops the previous one. Refuses header flags, as
    /// 0.7 did: it is `open_flagged` with `flags_ok` false.
    pub fn open(&mut self, datagram: &[u8], out: &mut Vec<u8>) -> Result<(Kind, u8), SessionError> {
        self.open_flagged(datagram, out, false)
            .map(|o| (o.kind, o.path))
    }

    /// Like `open`, and returns what the header said. `flags_ok` as in `Session::open_flagged`.
    pub fn open_flagged(
        &mut self,
        datagram: &[u8],
        out: &mut Vec<u8>,
        flags_ok: bool,
    ) -> Result<Opened, SessionError> {
        let (header, _) = Header::parse_with(datagram, flags_ok)?;
        let mut error = SessionError::WrongSession;
        if header.session == self.current.id() {
            match self.current.open_flagged(datagram, out, flags_ok) {
                Ok(r) => {
                    self.confirmed = true;
                    self.previous = None;
                    return Ok(r);
                }
                Err(e) => error = e,
            }
        }
        if let Some(previous) = self.previous.as_mut()
            && header.session == previous.id()
        {
            return previous.open_flagged(datagram, out, flags_ok);
        }
        Err(error)
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
