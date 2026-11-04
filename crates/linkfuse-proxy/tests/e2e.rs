//! End-to-end: real proxy listeners on loopback, a loopback "link", and an echo server.

use linkfuse_core::link::LinkAddrs;
use linkfuse_core::{Config, DestPolicy, LinkKind, LinkTable};
use linkfuse_proxy::{Protocol, ProxyCtx, bind_and_serve};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// The test "internet" is loopback, so these tests opt in to loopback destinations.
fn setup() -> (Arc<LinkTable>, Arc<ProxyCtx>) {
    setup_with(Config::default(), DestPolicy { allow_loopback: true, ..DestPolicy::default() })
}

fn setup_with(cfg: Config, policy: DestPolicy) -> (Arc<LinkTable>, Arc<ProxyCtx>) {
    let table = Arc::new(LinkTable::new(cfg).with_dest_policy(policy));
    table.add_static("lo", LinkKind::Ethernet, LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None }, 1);
    let ctx = Arc::new(ProxyCtx::from_table(Arc::clone(&table)));
    (table, ctx)
}

fn with_login() -> Config {
    Config::from_toml("[proxy]\nusername = \"me\"\npassword = \"s3cret\"").expect("valid")
}

/// A fake origin server: records everything it receives in the first 300 ms, then answers.
async fn capture_server() -> (SocketAddr, tokio::sync::oneshot::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut s, _)) = l.accept().await else { return };
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
        while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
        let _ = tx.send(got);
    });
    (addr, rx)
}

async fn socks_greet(s: &mut TcpStream) {
    s.write_all(&[5, 1, 0]).await.expect("greet");
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.expect("greet reply");
    assert_eq!(r, [5, 0]);
}

async fn socks_connect_v4(s: &mut TcpStream, ip: [u8; 4], port: u16) -> u8 {
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.expect("request");
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.expect("reply");
    rep[1]
}

async fn echo_roundtrip(s: &mut TcpStream) {
    s.write_all(b"hello linkfuse").await.expect("write");
    let mut buf = [0u8; 14];
    s.read_exact(&mut buf).await.expect("read");
    assert_eq!(&buf, b"hello linkfuse");
}

#[tokio::test(flavor = "multi_thread")]
async fn socks5_end_to_end() {
    let echo = echo_server().await;
    let (table, ctx) = setup();
    let proxy = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Socks5, ctx).await.expect("serve");

    let mut s = TcpStream::connect(proxy).await.expect("connect");
    s.write_all(&[5, 1, 0]).await.expect("greet");
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.expect("greet reply");
    assert_eq!(r, [5, 0]);

    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    s.write_all(&req).await.expect("request");
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.expect("reply");
    assert_eq!(rep[1], 0, "SOCKS reply should be success");

    echo_roundtrip(&mut s).await;
    let snap = &table.snapshot()[0];
    assert_eq!(snap.total, 1);
    assert_eq!(snap.active, 1);
    assert_eq!(snap.bytes_up, 14);
    assert_eq!(snap.bytes_down, 14);

    drop(s);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(table.snapshot()[0].active, 0, "connection released after close");
}

#[tokio::test(flavor = "multi_thread")]
async fn http_connect_end_to_end() {
    let echo = echo_server().await;
    let (_table, ctx) = setup();
    let proxy = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Http, ctx).await.expect("serve");

    let mut s = TcpStream::connect(proxy).await.expect("connect");
    let req = format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: x\r\n\r\n", echo.port());
    s.write_all(req.as_bytes()).await.expect("request");
    let expected = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    let mut rep = vec![0u8; expected.len()];
    s.read_exact(&mut rep).await.expect("reply");
    assert_eq!(rep, expected);
    echo_roundtrip(&mut s).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn http_bad_request_gets_400() {
    let (_table, ctx) = setup();
    let proxy = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Http, ctx).await.expect("serve");
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    s.write_all(b"GET /nope HTTP/1.1\r\n\r\n").await.expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).await.expect("read");
    assert!(out.starts_with("HTTP/1.1 400"), "got {out:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_target_gets_socks_error() {
    let (_table, ctx) = setup();
    let proxy = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Socks5, ctx).await.expect("serve");
    // Grab a free port and close it so the connect is refused.
    let port = TcpListener::bind("127.0.0.1:0").await.expect("bind").local_addr().expect("addr").port();

    let mut s = TcpStream::connect(proxy).await.expect("connect");
    s.write_all(&[5, 1, 0]).await.expect("greet");
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.expect("greet reply");
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.expect("request");
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.expect("reply");
    assert_eq!(rep[1], linkfuse_proxy::socks5::REP_REFUSED);
}

// ---- Destination policy -------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn default_policy_blocks_loopback_via_socks_and_http() {
    let echo = echo_server().await;
    let (_t, ctx) = setup_with(Config::default(), DestPolicy::default());
    let socks = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Socks5, Arc::clone(&ctx))
        .await
        .expect("serve");
    let http = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Http, ctx).await.expect("serve");

    let mut s = TcpStream::connect(socks).await.expect("connect");
    socks_greet(&mut s).await;
    assert_eq!(socks_connect_v4(&mut s, [127, 0, 0, 1], echo.port()).await, linkfuse_proxy::socks5::REP_NOT_ALLOWED);

    let mut s = TcpStream::connect(http).await.expect("connect");
    s.write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", echo.port()).as_bytes()).await.expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).await.expect("read");
    assert!(out.starts_with("HTTP/1.1 403"), "got {out:?}");
}

// ---- Login -------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn socks_login_required_and_checked() {
    let echo = echo_server().await;
    let (_t, ctx) = setup_with(with_login(), DestPolicy { allow_loopback: true, ..DestPolicy::default() });
    let proxy = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Socks5, ctx).await.expect("serve");

    // No-auth client is refused.
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    s.write_all(&[5, 1, 0]).await.expect("greet");
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.expect("reply");
    assert_eq!(r, [5, 0xFF]);

    // Wrong password is refused (after the anti-guessing delay).
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    s.write_all(&[5, 1, 2, 1, 2, b'm', b'e', 3, b'b', b'a', b'd']).await.expect("login");
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await.expect("reply");
    assert_eq!(r, [5, 2, 1, 1], "method accepted, login failed");

    // Correct login works end to end.
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    let mut login = vec![5, 1, 2, 1, 2, b'm', b'e', 6];
    login.extend_from_slice(b"s3cret");
    s.write_all(&login).await.expect("login");
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await.expect("reply");
    assert_eq!(r, [5, 2, 1, 0]);
    assert_eq!(socks_connect_v4(&mut s, [127, 0, 0, 1], echo.port()).await, 0);
    echo_roundtrip(&mut s).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn http_login_required_and_checked() {
    let echo = echo_server().await;
    let (_t, ctx) = setup_with(with_login(), DestPolicy { allow_loopback: true, ..DestPolicy::default() });
    let proxy = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Http, ctx).await.expect("serve");
    let connect = format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n", echo.port());

    for auth in ["", "Proxy-Authorization: Basic bWU6d3Jvbmc=\r\n"] {
        let mut s = TcpStream::connect(proxy).await.expect("connect");
        s.write_all(format!("{connect}{auth}\r\n").as_bytes()).await.expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).await.expect("read");
        assert!(out.starts_with("HTTP/1.1 407"), "got {out:?}");
        assert!(out.contains("Proxy-Authenticate: Basic"), "challenge header");
    }

    // base64("me:s3cret") = bWU6czNjcmV0
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    s.write_all(format!("{connect}Proxy-Authorization: Basic bWU6czNjcmV0\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let expected = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    let mut rep = vec![0u8; expected.len()];
    s.read_exact(&mut rep).await.expect("reply");
    assert_eq!(rep, expected);
    echo_roundtrip(&mut s).await;
}

// ---- Plain-HTTP forwarding ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn http_forward_sends_one_request_with_url_host() {
    let (origin, received) = capture_server().await;
    let (_t, ctx) = setup();
    let proxy = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Http, ctx).await.expect("serve");

    let mut s = TcpStream::connect(proxy).await.expect("connect");
    // One POST with a 4-byte body, then a pipelined request (for another site, with a cookie)
    // that must never reach this origin.
    let req = format!(
        "POST http://127.0.0.1:{port}/submit HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 4\r\n\r\nbody\
         GET http://other.example/ HTTP/1.1\r\nCookie: secret=1\r\n\r\n",
        port = origin.port()
    );
    s.write_all(req.as_bytes()).await.expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).await.expect("read");
    assert!(out.starts_with("HTTP/1.1 200 OK"), "got {out:?}");
    assert!(out.ends_with("ok"));

    let got = String::from_utf8(received.await.expect("origin got data")).expect("utf8");
    assert_eq!(
        got,
        format!(
            "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
            origin.port()
        )
    );
    assert!(!got.contains("secret"), "pipelined request leaked to the wrong origin");
}
