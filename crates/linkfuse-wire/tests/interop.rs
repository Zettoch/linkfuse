//! Our handshake and transport against a second, independent Noise implementation (clatter).
//!
//! clatter plays the other side by hand: it builds the same 16-byte headers, uses the same
//! prologue (`PROLOGUE` + the init header) and payloads (the TAI64N timestamp; the response
//! header), and seals transport packets with the header as associated data.

use std::time::{Instant, SystemTime};

use clatter::KeyPair;
use clatter::bytearray::SensitiveByteArray;
use clatter::cipherstate::CipherState;
use clatter::crypto::cipher::ChaChaPoly;
use clatter::crypto::dh::X25519;
use clatter::crypto::hash::Blake2s;
use clatter::handshakepattern::noise_ik;
use clatter::traits::Handshaker;
use clatter::{NqHandshake, transportstate::TransportState};
use linkfuse_wire::frame::{HEADER_LEN, Header, Kind};
use linkfuse_wire::keys::StaticKeypair;
use linkfuse_wire::session::{
    HandshakeError, Initiator, MAC_LEN, Mac1Key, PROLOGUE, Responder, Session, TAG_LEN, tai64n,
};

type Hs = NqHandshake<X25519, ChaChaPoly, Blake2s>;
type AttackerHs = NqHandshake<AttackerDh, ChaChaPoly, Blake2s>;

/// The secret that marks the attacker's low-order key.
const MARKER: [u8; 32] = [0xAA; 32];

/// X25519 as an attacker would run it with a low-order key: for the `MARKER` secret, the
/// public key is all zero and every DH result is all zero, which is exactly what an honest
/// peer computes against that key. Without a low-order check, the handshake would succeed.
#[derive(Clone)]
struct AttackerDh;

impl clatter::traits::CryptoComponent for AttackerDh {
    fn name() -> &'static str {
        "25519"
    }
}

impl clatter::traits::Dh for AttackerDh {
    type PrivateKey = SensitiveByteArray<[u8; 32]>;
    type PubKey = [u8; 32];
    type Output = SensitiveByteArray<[u8; 32]>;

    fn genkey_rng<R: clatter::traits::Rng>(
        rng: &mut R,
    ) -> clatter::error::DhResult<KeyPair<Self::PubKey, Self::PrivateKey>> {
        X25519::genkey_rng(rng)
    }

    fn pubkey(k: &Self::PrivateKey) -> Self::PubKey {
        if **k == MARKER {
            [0; 32]
        } else {
            X25519::pubkey(k)
        }
    }

    fn dh(k: &Self::PrivateKey, pk: &Self::PubKey) -> clatter::error::DhResult<Self::Output> {
        if **k == MARKER {
            Ok(SensitiveByteArray::new([0; 32]))
        } else {
            X25519::dh(k, pk)
        }
    }
}

/// A clatter key pair with a given public key (which may not match the secret).
fn clatter_pair(
    public: [u8; 32],
    secret: [u8; 32],
) -> KeyPair<[u8; 32], SensitiveByteArray<[u8; 32]>> {
    KeyPair {
        public,
        secret: SensitiveByteArray::new(secret),
    }
}

fn random_secret() -> [u8; 32] {
    use snow::resolvers::{CryptoResolver, DefaultResolver};
    let mut b = [0u8; 32];
    DefaultResolver
        .resolve_rng()
        .expect("rng")
        .try_fill_bytes(&mut b)
        .expect("random");
    b
}

fn real_pair(
    secret: [u8; 32],
) -> (
    KeyPair<[u8; 32], SensitiveByteArray<[u8; 32]>>,
    StaticKeypair,
) {
    let ours = StaticKeypair::from_private(secret);
    (clatter_pair(ours.public.0, secret), ours)
}

fn header_bytes(h: Header) -> Vec<u8> {
    let mut v = Vec::new();
    h.write(&mut v);
    v
}

/// Seals a transport packet with clatter's cipher state.
fn clatter_seal(
    cs: &mut CipherState<ChaChaPoly>,
    kind: Kind,
    session: u32,
    path: u8,
    counter: u64,
    payload: &[u8],
) -> Vec<u8> {
    let header = header_bytes(Header::new(kind, session, path, counter));
    cs.set_nonce(counter);
    let mut body = vec![0u8; payload.len() + TAG_LEN];
    cs.encrypt_with_ad(&header, payload, &mut body)
        .expect("encrypt");
    [header, body].concat()
}

/// Opens a transport packet with clatter's cipher state.
fn clatter_open(cs: &mut CipherState<ChaChaPoly>, datagram: &[u8]) -> (Header, Vec<u8>) {
    let (h, body) = Header::parse(datagram).expect("header");
    cs.set_nonce(h.counter);
    let mut out = vec![0u8; body.len() - TAG_LEN];
    cs.decrypt_with_ad(&datagram[..HEADER_LEN], body, &mut out)
        .expect("decrypt");
    (h, out)
}

/// clatter as the client: writes the HandshakeInit datagram.
fn clatter_init<D>(
    client: KeyPair<[u8; 32], SensitiveByteArray<[u8; 32]>>,
    server: [u8; 32],
    session: u32,
) -> (NqHandshake<D, ChaChaPoly, Blake2s>, Vec<u8>)
where
    D: clatter::traits::Dh<PubKey = [u8; 32], PrivateKey = SensitiveByteArray<[u8; 32]>>,
{
    let header = header_bytes(Header::new(Kind::HandshakeInit, session, 0, 0));
    let prologue = [PROLOGUE, &header].concat();
    let mut hs = NqHandshake::<D, ChaChaPoly, Blake2s>::new(
        noise_ik(),
        &prologue,
        true,
        Some(client),
        None,
        Some(server),
        None,
    )
    .expect("clatter initiator");
    let mut buf = [0u8; 256];
    let ts = tai64n(SystemTime::now());
    let n = hs.write_message(&ts, &mut buf).expect("write init");
    let mut init = [header, buf[..n].to_vec()].concat();
    // mac1 is outside Noise; the client adds it to the datagram.
    let mac = Mac1Key::new(&linkfuse_wire::keys::PublicKey(server)).mac(&init);
    init.extend_from_slice(&mac);
    (hs, init)
}

#[test]
fn interop_with_second_noise_implementation() {
    let now = Instant::now();

    // 1. clatter client -> our server.
    let (client_c, client_ours) = real_pair(random_secret());
    let server_ours = StaticKeypair::generate();
    let (mut hs, init) = clatter_init::<X25519>(client_c, server_ours.public.0, 0x1234_5678);
    let (mut server, resp) = Responder::new()
        .respond(&server_ours, &client_ours.public, &init, now)
        .expect("our responder accepts clatter's init");
    let (rh, body) = Header::parse(&resp).expect("header");
    assert_eq!((rh.kind, rh.session), (Kind::HandshakeResp, 0x1234_5678));
    let mut payload = [0u8; 64];
    let n = hs
        .read_message(body, &mut payload)
        .expect("clatter reads our response");
    assert_eq!(&payload[..n], &resp[..HEADER_LEN]);
    assert!(hs.is_finished());
    let ts: TransportState<ChaChaPoly, Blake2s> = hs.finalize().expect("finalize");
    let mut cs = ts.take();

    // clatter -> ours, out of order.
    let a = clatter_seal(
        &mut cs.initiator_to_responder,
        Kind::Data,
        0x1234_5678,
        1,
        5,
        b"from clatter 5",
    );
    let b = clatter_seal(
        &mut cs.initiator_to_responder,
        Kind::Data,
        0x1234_5678,
        0,
        2,
        b"from clatter 2",
    );
    let mut out = Vec::new();
    assert_eq!(server.open(&a, &mut out), Ok((Kind::Data, 1)));
    assert_eq!(out, b"from clatter 5");
    assert_eq!(server.open(&b, &mut out), Ok((Kind::Data, 0)));
    assert_eq!(out, b"from clatter 2");
    // ours -> clatter.
    server
        .seal(Kind::Data, 3, b"from linkfuse", &mut out)
        .expect("seal");
    let (h, got) = clatter_open(&mut cs.responder_to_initiator, &out);
    assert_eq!(
        (h.kind, h.path, got.as_slice()),
        (Kind::Data, 3, &b"from linkfuse"[..])
    );

    // 2. our client -> clatter server.
    let client = StaticKeypair::generate();
    let (server_c, server_ours) = real_pair(random_secret());
    let (init, msg) = Initiator::new(&client, &server_ours.public, now).expect("init");
    let (ih, body) = Header::parse(&msg).expect("header");
    // The Noise message is the body without the mac1 at its end.
    let body = &body[..body.len() - MAC_LEN];
    let prologue = [PROLOGUE, &msg[..HEADER_LEN]].concat();
    let mut hs = Hs::new(
        noise_ik(),
        &prologue,
        false,
        Some(server_c),
        None,
        None,
        None,
    )
    .expect("clatter responder");
    let mut payload = [0u8; 64];
    let n = hs
        .read_message(body, &mut payload)
        .expect("clatter reads our init");
    assert_eq!(n, 12, "the payload is the TAI64N timestamp");
    assert_eq!(hs.get_remote_static(), Some(client.public.0));
    let resp_header = header_bytes(Header::new(Kind::HandshakeResp, ih.session, 0, 0));
    let mut buf = [0u8; 256];
    let n = hs
        .write_message(&resp_header, &mut buf)
        .expect("write resp");
    let resp = [resp_header, buf[..n].to_vec()].concat();
    let mut ours: Session = init
        .finish(&resp)
        .expect("our initiator accepts clatter's response");
    let mut cs = hs.finalize().expect("finalize").take();

    ours.seal(Kind::Keepalive, 7, b"", &mut out).expect("seal");
    let (h, got) = clatter_open(&mut cs.initiator_to_responder, &out);
    assert_eq!((h.kind, h.path, got.len()), (Kind::Keepalive, 7, 0));
    ours.seal(Kind::Data, 1, b"to clatter", &mut out)
        .expect("seal");
    let (h, got) = clatter_open(&mut cs.initiator_to_responder, &out);
    assert_eq!((h.counter, got.as_slice()), (1, &b"to clatter"[..]));
    let d = clatter_seal(
        &mut cs.responder_to_initiator,
        Kind::PathActive,
        ih.session,
        2,
        0,
        b"hi",
    );
    assert_eq!(ours.open(&d, &mut out), Ok((Kind::PathActive, 2)));
    assert_eq!(out, b"hi");
}

#[test]
fn low_order_static_key_from_a_peer_is_refused() {
    let server = StaticKeypair::generate();
    // The client claims an all-zero static key (it cannot have a matching private key).
    let fake = clatter_pair([0u8; 32], MARKER);
    let (_, init) = clatter_init::<AttackerDh>(fake, server.public.0, 1);
    let allowed = linkfuse_wire::keys::PublicKey([0u8; 32]);
    let r = Responder::new().respond(&server, &allowed, &init, Instant::now());
    assert_eq!(r.map(|_| ()).expect_err("refused"), HandshakeError::Crypto);
}

#[test]
fn low_order_ephemeral_key_from_a_server_is_refused() {
    let client = StaticKeypair::generate();
    let (server_c, server_ours) = real_pair(random_secret());
    let (init, msg) = Initiator::new(&client, &server_ours.public, Instant::now()).expect("init");
    let (ih, body) = Header::parse(&msg).expect("header");
    // The Noise message is the body without the mac1 at its end.
    let body = &body[..body.len() - MAC_LEN];
    let prologue = [PROLOGUE, &msg[..HEADER_LEN]].concat();
    let bad_e = clatter_pair([0u8; 32], MARKER);
    let mut hs = AttackerHs::new(
        noise_ik(),
        &prologue,
        false,
        Some(server_c),
        Some(bad_e),
        None,
        None,
    )
    .expect("clatter responder");
    let mut payload = [0u8; 64];
    hs.read_message(body, &mut payload).expect("read init");
    let resp_header = header_bytes(Header::new(Kind::HandshakeResp, ih.session, 0, 0));
    let mut buf = [0u8; 256];
    let n = hs
        .write_message(&resp_header, &mut buf)
        .expect("write resp");
    let resp = [resp_header, buf[..n].to_vec()].concat();
    assert_eq!(
        init.finish(&resp).map(|_| ()).expect_err("refused"),
        HandshakeError::Crypto
    );
}
