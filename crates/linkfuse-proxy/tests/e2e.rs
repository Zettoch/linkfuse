//! End-to-end: real proxy listeners on loopback, a loopback "link", and an echo server.

use linkfuse_core::link::LinkAddrs;
use linkfuse_core::{Config, DestPolicy, LinkKind, LinkTable};
use linkfuse_proxy::{Protocol, ProxyCtx, bind_and_spawn};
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

/// Start a proxy on a free loopback port; it runs until the test ends.
async fn bind_and_serve(addr: SocketAddr, proto: Protocol, ctx: Arc<ProxyCtx>) -> std::io::Result<SocketAddr> {
    bind_and_spawn(addr, proto, ctx).await.map(|(local, _task)| local)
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


/// A fake origin server for the forwarding test: waits until the request body ("body") has
/// arrived, records what comes in the next 300 ms (the time a leaked request would need), then
/// answers.
async fn capture_server() -> (SocketAddr, tokio::sync::oneshot::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut s, _)) = l.accept().await else { return };
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        // The request can take long to arrive on a busy PC, so waiting for it is not part of the
        // 300 ms below.
        let arrival = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while !got.ends_with(b"body") {
            match tokio::time::timeout_at(arrival, s.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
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
    // The proxy sees the close a moment later: wait for it, but not for a fixed pause.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while table.snapshot()[0].active != 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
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

// ---- Refusals ------------------------------------------------------------------------------

/// Sends `req` to `proxy`, reads only after a short pause (a program is not always waiting for
/// the answer already), and returns the first `len` bytes of the answer.
async fn answer_after_a_pause(s: &mut TcpStream, req: &[u8], len: usize) -> std::io::Result<Vec<u8>> {
    s.write_all(req).await?;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut answer = vec![0u8; len];
    s.read_exact(&mut answer).await?;
    Ok(answer)
}

/// A proxy that refuses every loopback destination, so nothing is dialed.
async fn refusing_proxy(proto: Protocol) -> SocketAddr {
    let (_t, ctx) = setup_with(Config::default(), DestPolicy::default());
    bind_and_serve("127.0.0.1:0".parse().expect("addr"), proto, ctx).await.expect("serve")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_socks_command_gets_its_answer() {
    let proxy = refusing_proxy(Protocol::Socks5).await;
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    socks_greet(&mut s).await;
    // UDP ASSOCIATE: refused before its address is read.
    let rep = answer_after_a_pause(&mut s, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0], 10).await.expect("the answer arrives");
    assert_eq!(rep[1], linkfuse_proxy::socks5::REP_CMD_UNSUPPORTED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_socks_dial_with_early_data_gets_its_answer() {
    let proxy = refusing_proxy(Protocol::Socks5).await;
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    socks_greet(&mut s).await;
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1, 0, 9];
    req.extend_from_slice(b"data sent before the answer");
    let rep = answer_after_a_pause(&mut s, &req, 10).await.expect("the answer arrives");
    assert_eq!(rep[1], linkfuse_proxy::socks5::REP_NOT_ALLOWED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_post_with_a_body_gets_its_answer() {
    let proxy = refusing_proxy(Protocol::Http).await;
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    let mut req = b"POST http://127.0.0.1:9/ HTTP/1.1\r\nContent-Length: 20000\r\n\r\n".to_vec();
    req.resize(req.len() + 20_000, b'x');
    let rep = answer_after_a_pause(&mut s, &req, 12).await.expect("the answer arrives");
    assert_eq!(rep, b"HTTP/1.1 403");
}

#[tokio::test(flavor = "multi_thread")]
async fn too_large_headers_get_their_answer() {
    let proxy = refusing_proxy(Protocol::Http).await;
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    let req = format!("GET http://127.0.0.1:9/ HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(40_000));
    let rep = answer_after_a_pause(&mut s, req.as_bytes(), 12).await.expect("the answer arrives");
    assert_eq!(rep, b"HTTP/1.1 431");
}

/// The proxy waits for the program to close, but not for ever: its connection slot is free again
/// after 2 s.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_never_closes_is_let_go() {
    let mut cfg = Config::default();
    cfg.proxy.max_connections = 1;
    let (_t, ctx) = setup_with(cfg, DestPolicy::default());
    let limits = Arc::clone(&ctx.limits);
    let proxy = bind_and_serve("127.0.0.1:0".parse().expect("addr"), Protocol::Socks5, ctx).await.expect("serve");
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    socks_greet(&mut s).await;
    let start = std::time::Instant::now();
    answer_after_a_pause(&mut s, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0], 10).await.expect("the answer arrives");
    assert_eq!(limits.available_permits(), 0, "still waiting for the program to close");
    while limits.available_permits() == 0 && start.elapsed() < std::time::Duration::from_secs(10) {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let took = start.elapsed();
    assert!(took >= std::time::Duration::from_millis(1900) && took < std::time::Duration::from_secs(5), "took {took:?}");
    drop(s);
}

// ---- How a connection ends -----------------------------------------------------------------

/// The ways a program can ask for a site.
const WAYS: [&str; 3] = ["SOCKS5", "CONNECT", "plain HTTP"];

const CONNECTED: &[u8; 39] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

struct Download {
    program: TcpStream,
    site: TcpStream,
    table: Arc<LinkTable>,
    slots: Arc<tokio::sync::Semaphore>,
    proxy: tokio::task::JoinHandle<()>,
}

/// A program that asked a site for something through a proxy. The site has not answered yet.
async fn download(way: &str) -> Download {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let (table, ctx) = setup();
    let slots = Arc::clone(&ctx.limits);
    let proto = if way == "SOCKS5" { Protocol::Socks5 } else { Protocol::Http };
    let (addr, proxy) = bind_and_spawn("127.0.0.1:0".parse().expect("addr"), proto, ctx).await.expect("serve");
    let mut program = TcpStream::connect(addr).await.expect("connect");
    match way {
        "SOCKS5" => {
            socks_greet(&mut program).await;
            assert_eq!(socks_connect_v4(&mut program, [127, 0, 0, 1], port).await, 0);
        }
        "CONNECT" => {
            program.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes()).await.expect("request");
            let mut reply = [0u8; CONNECTED.len()];
            program.read_exact(&mut reply).await.expect("reply");
            assert_eq!(&reply, CONNECTED);
        }
        _ => program.write_all(format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\n\r\n").as_bytes()).await.expect("request"),
    }
    let (mut site, _) = l.accept().await.expect("accept");
    if way == "plain HTTP" {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(site.read_u8().await.expect("head"));
        }
    }
    Download { program, site, table, slots, proxy }
}

impl Download {
    /// The site sends `data`; returns when the proxy has it.
    async fn send(&mut self, data: &[u8]) {
        self.site.write_all(data).await.expect("send");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while self.table.snapshot()[0].bytes_down < data.len() as u64 {
            assert!(tokio::time::Instant::now() < deadline, "the proxy did not get the data");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

/// What the program gets until the end, and how it ends.
async fn read_all(program: &mut TcpStream) -> (Vec<u8>, std::io::Result<usize>) {
    let mut got = Vec::new();
    let end = tokio::time::timeout(std::time::Duration::from_secs(10), program.read_to_end(&mut got)).await.expect("it ends");
    (got, end)
}

fn is_reset(end: &std::io::Result<usize>) -> bool {
    matches!(end, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset)
}

// Without a length, a normal end is all that tells a program that its download is whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_that_breaks_off_does_not_look_whole() {
    for way in WAYS {
        let mut d = download(way).await;
        d.send(b"the first half").await;
        d.site.set_zero_linger().expect("reset on drop");
        drop(d.site);
        let (got, end) = read_all(&mut d.program).await;
        assert_eq!(got, b"the first half", "{way}");
        assert!(is_reset(&end), "{way}: {end:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_whole_download_ends_normally() {
    for way in WAYS {
        let mut d = download(way).await;
        d.send(b"everything").await;
        drop(d.site);
        let (got, end) = read_all(&mut d.program).await;
        assert_eq!((got.as_slice(), end.expect("a normal end")), (b"everything".as_slice(), 10), "{way}");
    }
}

// Some sites send the whole answer and then reset. Windows throws away what a program has not read
// when a reset arrives, so the reset must not come right after the answer.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_arrives_even_if_the_site_resets_right_after_it() {
    let answer = vec![b'x'; 50_000]; // fits in the socket's buffers while nobody reads
    for (way, half_close) in WAYS.into_iter().flat_map(|way| [(way, false), (way, true)]) {
        let mut d = download(way).await;
        if half_close {
            d.program.shutdown().await.expect("shutdown"); // it sends no more, but still reads
        }
        d.send(&answer).await;
        d.site.set_zero_linger().expect("reset on drop");
        drop(d.site);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await; // the program is busy
        let (got, end) = read_all(&mut d.program).await;
        assert_eq!(got.len(), answer.len(), "{way}, half closed: {half_close}");
        assert!(is_reset(&end), "{way}: {end:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_download_does_not_look_whole_when_linkfuse_stops() {
    for way in WAYS {
        let mut d = download(way).await;
        d.send(b"the first half").await;
        d.program.read_exact(&mut [0u8; 14]).await.expect("the first half");
        d.proxy.abort();
        let (_, end) = read_all(&mut d.program).await;
        assert!(is_reset(&end), "{way}: {end:?}");
    }
}

// Else the program would blame the proxy, not the site.
#[tokio::test(flavor = "multi_thread")]
async fn the_proxys_answer_arrives_even_if_the_site_resets_at_once() {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    for proto in [Protocol::Socks5, Protocol::Http] {
        let (table, ctx) = setup();
        let proxy = bind_and_serve("127.0.0.1:0".parse().expect("addr"), proto, ctx).await.expect("serve");
        let mut program = TcpStream::connect(proxy).await.expect("connect");
        let request = if proto == Protocol::Socks5 {
            socks_greet(&mut program).await;
            [&[5, 1, 0, 1, 127, 0, 0, 1][..], &port.to_be_bytes()].concat()
        } else {
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").into_bytes()
        };
        program.write_all(&request).await.expect("request");
        let (site, _) = l.accept().await.expect("accept");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while table.snapshot()[0].total == 0 {
            assert!(tokio::time::Instant::now() < deadline, "the proxy did not connect");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        site.set_zero_linger().expect("reset on drop");
        drop(site);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await; // the program is busy
        let (got, end) = read_all(&mut program).await;
        if proto == Protocol::Socks5 {
            assert_eq!((got.len(), got.get(1)), (10, Some(&0)));
        } else {
            assert_eq!(got, CONNECTED);
        }
        assert!(is_reset(&end), "{proto:?}: {end:?}");
    }
}

// A program that opens and aborts many connections must not fill the slots.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_left_does_not_keep_its_slot() {
    for (way, site_left) in WAYS.into_iter().flat_map(|way| [(way, false), (way, true)]) {
        let mut d = download(way).await;
        let all = d.slots.available_permits() + 1;
        let start = std::time::Instant::now();
        d.send(b"data").await;
        d.program.read_exact(&mut [0u8; 4]).await.expect("data");
        let mut site = Some(d.site);
        if site_left && let Some(site) = site.take() {
            site.set_zero_linger().expect("reset on drop");
            drop(site);
            // The proxy now gives the program time to read.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        d.program.set_zero_linger().expect("reset on drop");
        drop(d.program);
        while d.slots.available_permits() < all {
            if way == "plain HTTP" && let Some(site) = &mut site {
                let _ = site.write_all(b"more").await; // it notices when it sends
            }
            assert!(start.elapsed() < std::time::Duration::from_millis(900), "{way}, site left: {site_left}: still taken");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

// A site can refuse an upload halfway: it answers, ends, and resets because of what it did not read.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_answer_to_an_upload_arrives() {
    for way in ["SOCKS5", "CONNECT"] {
        let mut d = download(way).await;
        d.send(b"too large").await;
        let (mut answers, mut upload) = d.program.into_split();
        let upload = tokio::spawn(async move { while upload.write_all(&[0u8; 64 * 1024]).await.is_ok() {} });
        let pause = || tokio::time::sleep(std::time::Duration::from_millis(100));
        pause().await; // the buffers fill
        d.site.shutdown().await.expect("shutdown");
        pause().await; // the proxy passes the end on
        d.site.set_zero_linger().expect("reset on drop");
        drop(d.site);
        pause().await; // the program is busy
        let mut got = [0u8; 9];
        let limit = std::time::Duration::from_secs(10);
        let read = tokio::time::timeout(limit, answers.read_exact(&mut got)).await.expect("in time");
        read.unwrap_or_else(|e| panic!("{way}: {e}"));
        assert_eq!(&got, b"too large", "{way}");
        tokio::time::timeout(limit, upload).await.expect("in time").expect("join");
    }
}

// The program has not read everything yet, but the site's end is already on its way to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_whole_download_stays_whole_when_linkfuse_stops() {
    for way in WAYS {
        let mut d = download(way).await;
        d.send(b"everything").await;
        drop(d.site);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await; // the proxy passes the end on
        d.proxy.abort();
        assert!(d.proxy.await.expect_err("stopped").is_cancelled());
        // Its connections are closed a moment after it.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let (got, end) = read_all(&mut d.program).await;
        assert_eq!((got.as_slice(), end.expect("a normal end")), (b"everything".as_slice(), 10), "{way}");
    }
}

// Also in the time that the program still gets to read.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_breaks_off_does_not_look_whole() {
    for way in ["SOCKS5", "CONNECT"] {
        let mut d = download(way).await;
        d.send(b"go on").await;
        d.site.set_zero_linger().expect("reset on drop");
        drop(d.site);
        // More than the buffers hold.
        let upload = async {
            for _ in 0..512 {
                d.program.write_all(&[0u8; 64 * 1024]).await?;
            }
            Ok::<(), std::io::Error>(())
        };
        let sent = tokio::time::timeout(std::time::Duration::from_secs(10), upload).await.expect("it ends");
        assert!(sent.is_err(), "{way}");
    }
}
