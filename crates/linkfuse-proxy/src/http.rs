//! Minimal HTTP proxy: `CONNECT host:port` (HTTPS and anything else) and absolute-form
//! plain-HTTP requests (`GET http://host/path`).
//!
//! Plain HTTP: exactly **one** request is forwarded per client connection. The head is
//! rewritten (origin-form path, `Host` taken from the URL, hop-by-hop headers removed,
//! `Connection: close`), then exactly `Content-Length` body bytes are forwarded. Anything the
//! client sends after that (a pipelined request, possibly for another site) is never sent to
//! this upstream, so one site can't receive another site's request or cookies.

use crate::auth::FAILURE_DELAY;
use crate::{ProxyCtx, relay, with_timeout};
use linkfuse_core::Target;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum size of the request line + headers.
pub const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("request headers larger than 16 KiB")]
    TooLarge,
    #[error("not supported: {0}")]
    NotImplemented(&'static str),
    #[error("proxy login missing or wrong")]
    AuthRequired,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// Tunnel raw bytes to the target.
    Connect(Target),
    /// Forward one plain HTTP request: the rewritten head, then `body_len` body bytes.
    Forward { target: Target, head: Vec<u8>, body_len: u64 },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Parsed {
    pub req: Request,
    /// Value of the `Proxy-Authorization` header, if present.
    pub proxy_auth: Option<String>,
}

/// Read until the end of the headers. Returns (head, bytes already read past the head).
pub async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Result<(Vec<u8>, Vec<u8>), HttpError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(HttpError::Io(io::ErrorKind::UnexpectedEof.into()));
        }
        // Search only the region that can contain a new terminator.
        let from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = from + pos + 4;
            if end > MAX_HEAD {
                return Err(HttpError::TooLarge);
            }
            let rest = buf.split_off(end);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(HttpError::TooLarge);
        }
    }
}

/// Parse `host:port` / `[v6]:port` / `host` (with default port).
fn parse_authority(s: &str, default_port: Option<u16>) -> Option<Target> {
    if s.contains('@') {
        return None; // userinfo is never valid here
    }
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port?,
            None => return None,
        };
        (format!("[{h}]"), port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (s.to_string(), default_port?),
        }
    };
    Target::from_host(&host, port)
}

/// RFC 9110 token characters (valid in header names).
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Headers never forwarded to the origin: hop-by-hop ones, our own proxy headers, and `Host`
/// (always regenerated from the URL).
fn is_dropped(name: &str, connection_tokens: &[&str]) -> bool {
    [
        "host", "proxy-connection", "proxy-authorization", "proxy-authenticate", "connection",
        "keep-alive", "upgrade", "te", "trailer",
    ]
    .iter()
    .chain(connection_tokens)
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// One header: (name, trimmed value, full original line).
type Header<'a> = (&'a str, &'a str, &'a str);

pub fn parse(head: &[u8]) -> Result<Parsed, HttpError> {
    let text = std::str::from_utf8(head).map_err(|_| HttpError::BadRequest("non-UTF-8 header"))?;
    // A lone CR or LF inside a line could be read as a line break by the origin server
    // (header injection / request smuggling), so refuse it outright.
    if text.split("\r\n").any(|l| l.contains(['\r', '\n'])) {
        return Err(HttpError::BadRequest("bare CR or LF in request head"));
    }
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(HttpError::BadRequest("empty request"))?;
    let mut parts = request_line.split(' ');
    let (Some(method), Some(uri), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HttpError::BadRequest("malformed request line"));
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpError::BadRequest("unsupported HTTP version"));
    }
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(HttpError::BadRequest("invalid method"));
    }

    let mut headers: Vec<Header<'_>> = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        if headers.len() >= MAX_HEADERS {
            return Err(HttpError::BadRequest("too many headers"));
        }
        let (name, value) = line.split_once(':').ok_or(HttpError::BadRequest("malformed header"))?;
        if !is_token(name) {
            return Err(HttpError::BadRequest("malformed header name"));
        }
        headers.push((name, value.trim(), line));
    }
    fn named<'a>(headers: &'a [Header<'a>], n: &'a str) -> impl Iterator<Item = &'a Header<'a>> {
        headers.iter().filter(move |(h, _, _)| h.eq_ignore_ascii_case(n))
    }
    let named = |n: &'static str| named(&headers, n);

    let mut auth = named("proxy-authorization");
    let proxy_auth = auth.next().map(|(_, v, _)| v.to_string());
    if auth.next().is_some() {
        return Err(HttpError::BadRequest("duplicate Proxy-Authorization"));
    }

    if method == "CONNECT" {
        let target = parse_authority(uri, None).ok_or(HttpError::BadRequest("invalid CONNECT target"))?;
        return Ok(Parsed { req: Request::Connect(target), proxy_auth });
    }

    // Absolute form: http://authority[/path][?query]
    let rest = uri
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &uri[7..])
        .ok_or(HttpError::BadRequest("only http:// URLs can be proxied (use CONNECT for https)"))?;
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(split);
    let target = parse_authority(authority, Some(80)).ok_or(HttpError::BadRequest("invalid host in URL"))?;
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };

    // Body framing: only Content-Length is supported, and every copy must agree.
    if named("transfer-encoding").next().is_some() {
        return Err(HttpError::NotImplemented("Transfer-Encoding request bodies"));
    }
    let mut body_len: Option<u64> = None;
    for (_, v, _) in named("content-length") {
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpError::BadRequest("invalid Content-Length"));
        }
        let n: u64 = v.parse().map_err(|_| HttpError::BadRequest("invalid Content-Length"))?;
        if body_len.is_some_and(|b| b != n) {
            return Err(HttpError::BadRequest("conflicting Content-Length headers"));
        }
        body_len = Some(n);
    }

    // Header names listed in `Connection` are hop-by-hop too (RFC 9110 7.6.1).
    let connection_tokens: Vec<&str> = named("connection")
        .flat_map(|(_, v, _)| v.split(','))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();

    let mut out = format!("{method} {path} {version}\r\nHost: {authority}\r\n");
    for (name, _, line) in &headers {
        if !is_dropped(name, &connection_tokens) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    Ok(Parsed {
        req: Request::Forward { target, head: out.into_bytes(), body_len: body_len.unwrap_or(0) },
        proxy_auth,
    })
}

async fn respond(sock: &mut TcpStream, status: &str, extra: &str) {
    let msg = format!("HTTP/1.1 {status}\r\n{extra}Connection: close\r\nContent-Length: 0\r\n\r\n");
    let _ = sock.write_all(msg.as_bytes()).await;
}

pub async fn handle(mut sock: TcpStream, ctx: &ProxyCtx) -> Result<(), HttpError> {
    let (head, rest) = match with_timeout(ctx.handshake_timeout, read_head(&mut sock)).await {
        Ok(x) => x,
        Err(HttpError::TooLarge) => {
            respond(&mut sock, "431 Request Header Fields Too Large", "").await;
            return Err(HttpError::TooLarge);
        }
        Err(e) => return Err(e),
    };
    let parsed = match parse(&head) {
        Ok(p) => p,
        Err(e) => {
            let status = match e {
                HttpError::NotImplemented(_) => "501 Not Implemented",
                _ => "400 Bad Request",
            };
            respond(&mut sock, status, "").await;
            return Err(e);
        }
    };

    if let Some(creds) = &ctx.creds
        && !creds.check_basic(parsed.proxy_auth.as_deref())
    {
        // A missing header is a normal first attempt (the client waits for the challenge);
        // a wrong one is a failed login, which is delayed to slow down guessing.
        if parsed.proxy_auth.is_some() {
            tracing::warn!(peer = ?sock.peer_addr().ok(), "HTTP proxy login failed");
            tokio::time::sleep(FAILURE_DELAY).await;
        }
        respond(&mut sock, "407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"LinkFuse\"\r\n")
            .await;
        return Err(HttpError::AuthRequired);
    }

    let (target, forward) = match parsed.req {
        Request::Connect(t) => (t, None),
        Request::Forward { target, head, body_len } => (target, Some((head, body_len))),
    };

    let mut dialed = match ctx.table.dial(&target, ctx.connect_timeout).await {
        Ok(d) => d,
        Err(e) => {
            let status = match e.kind() {
                io::ErrorKind::PermissionDenied => "403 Forbidden",
                io::ErrorKind::TimedOut => "504 Gateway Timeout",
                _ => "502 Bad Gateway",
            };
            respond(&mut sock, status, "").await;
            return Err(e.into());
        }
    };

    match forward {
        None => {
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
            if !rest.is_empty() {
                // Early bytes (e.g. a TLS ClientHello) the client sent right after CONNECT.
                dialed.stream.write_all(&rest).await?;
                dialed.link.add_up(rest.len() as u64);
            }
            relay::run(sock, dialed, ctx.idle_timeout).await;
        }
        Some((head, body_len)) => {
            dialed.stream.write_all(&head).await?;
            // Forward only this request's body; extra bytes belong to a later request.
            let first = usize::try_from(body_len).unwrap_or(usize::MAX).min(rest.len());
            dialed.stream.write_all(&rest[..first]).await?;
            dialed.link.add_up((head.len() + first) as u64);
            if rest.len() > first {
                tracing::debug!(dropped = rest.len() - first, "discarded bytes after the request body");
            }
            relay::run_forward(sock, dialed, body_len - first as u64, ctx.idle_timeout).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fwd(req: &str) -> (Target, String, u64) {
        match parse(req.as_bytes()).expect("parse").req {
            Request::Forward { target, head, body_len } => (target, String::from_utf8(head).expect("utf8"), body_len),
            other => panic!("expected forward, got {other:?}"),
        }
    }

    #[test]
    fn connect() {
        assert_eq!(
            parse(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").expect("parse").req,
            Request::Connect(Target::Domain("example.com".into(), 443))
        );
        assert_eq!(
            parse(b"CONNECT [::1]:8443 HTTP/1.1\r\n\r\n").expect("parse").req,
            Request::Connect(Target::Addr("[::1]:8443".parse().expect("addr")))
        );
        assert!(parse(b"CONNECT example.com HTTP/1.1\r\n\r\n").is_err(), "port required");
    }

    #[test]
    fn proxy_auth_is_extracted_and_never_forwarded() {
        let p = parse(b"GET http://a.com/ HTTP/1.1\r\nProxy-Authorization: Basic abc\r\n\r\n").expect("parse");
        assert_eq!(p.proxy_auth.as_deref(), Some("Basic abc"));
        let Request::Forward { head, .. } = p.req else { panic!("forward") };
        assert!(!String::from_utf8(head).expect("utf8").to_ascii_lowercase().contains("proxy-authorization"));

        let p = parse(b"CONNECT a.com:443 HTTP/1.1\r\nProxy-Authorization: Basic xyz\r\n\r\n").expect("parse");
        assert_eq!(p.proxy_auth.as_deref(), Some("Basic xyz"));

        assert!(
            parse(b"GET http://a.com/ HTTP/1.1\r\nProxy-Authorization: a\r\nProxy-Authorization: b\r\n\r\n").is_err()
        );
    }

    #[test]
    fn forward_rewrites_to_origin_form() {
        let (t, head, len) = fwd(
            "GET http://example.com/a/b?x=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\
             Proxy-Authorization: Basic abc\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n",
        );
        assert_eq!(t, Target::Domain("example.com".into(), 80));
        assert_eq!(len, 0);
        assert_eq!(
            head,
            "GET /a/b?x=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn host_header_always_comes_from_url() {
        let (t, head, _) =
            fwd("GET http://api.example.com/ HTTP/1.1\r\nHost: evil.example.org\r\nHost: other\r\nAccept: */*\r\n\r\n");
        assert_eq!(t, Target::Domain("api.example.com".into(), 80));
        assert_eq!(head, "GET / HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    }

    #[test]
    fn forward_adds_host_and_default_path() {
        let (t, head, _) = fwd("GET http://example.com:8080 HTTP/1.0\r\n\r\n");
        assert_eq!(t, Target::Domain("example.com".into(), 8080));
        assert_eq!(head, "GET / HTTP/1.0\r\nHost: example.com:8080\r\nConnection: close\r\n\r\n");
        let (_, head, _) = fwd("GET http://example.com?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert!(head.starts_with("GET /?q=1 HTTP/1.1\r\n"));
    }

    #[test]
    fn hop_by_hop_and_connection_listed_headers_are_dropped() {
        let (_, head, _) = fwd(
            "GET http://a.com/ HTTP/1.1\r\nConnection: Upgrade, X-Secret\r\nUpgrade: websocket\r\n\
             X-Secret: 1\r\nTE: trailers\r\nKeep-Alive: 5\r\nX-Keep: y\r\n\r\n",
        );
        assert_eq!(head, "GET / HTTP/1.1\r\nHost: a.com\r\nX-Keep: y\r\nConnection: close\r\n\r\n");
    }

    #[test]
    fn body_framing() {
        let (_, _, len) = fwd("POST http://a.com/ HTTP/1.1\r\nContent-Length: 42\r\n\r\n");
        assert_eq!(len, 42);
        let (_, _, len) = fwd("POST http://a.com/ HTTP/1.1\r\nContent-Length: 7\r\ncontent-length: 7\r\n\r\n");
        assert_eq!(len, 7);
        for bad in [
            "POST http://a.com/ HTTP/1.1\r\nContent-Length: 7\r\nContent-Length: 8\r\n\r\n",
            "POST http://a.com/ HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
            "POST http://a.com/ HTTP/1.1\r\nContent-Length: 1, 1\r\n\r\n",
            "POST http://a.com/ HTTP/1.1\r\nContent-Length: \r\n\r\n",
            "POST http://a.com/ HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\n",
        ] {
            assert!(matches!(parse(bad.as_bytes()), Err(HttpError::BadRequest(_))), "{bad:?}");
        }
        assert!(matches!(
            parse(b"POST http://a.com/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(HttpError::NotImplemented(_))
        ));
    }

    #[test]
    fn rejects_bad_requests() {
        for bad in [
            "GET /relative HTTP/1.1\r\n\r\n",
            "GET https://example.com/ HTTP/1.1\r\n\r\n",
            "GET http://user:pw@example.com/ HTTP/1.1\r\n\r\n",
            "GET http://exa mple.com/ HTTP/1.1\r\n\r\n",
            "GET http://example.com/ HTTP/2\r\n\r\n",
            "GET http://example.com/ HTTP/1.2\r\n\r\n",
            "get http://example.com/ HTTP/1.1\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nBad Header\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nBad Name: x\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nBad(Name): x\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\n: x\r\n\r\n",
            "GET  http://example.com/ HTTP/1.1\r\n\r\n",
            "CONNECT example.com:0 HTTP/1.1\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nX: a\nInjected: b\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nX: a\rInjected: b\r\n\r\n",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "should reject: {bad:?}");
        }
    }

    #[test]
    fn rejects_too_many_headers() {
        let mut req = String::from("GET http://example.com/ HTTP/1.1\r\n");
        for i in 0..=MAX_HEADERS {
            req.push_str(&format!("X-{i}: y\r\n"));
        }
        req.push_str("\r\n");
        assert!(parse(req.as_bytes()).is_err());
    }

    #[tokio::test]
    async fn read_head_splits_body_and_limits_size() {
        let mut input: &[u8] = b"POST http://a.com/ HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody";
        let (head, rest) = read_head(&mut input).await.expect("head");
        assert!(head.ends_with(b"\r\n\r\n"));
        assert_eq!(rest, b"body");

        let big = vec![b'a'; MAX_HEAD + 10];
        let mut input: &[u8] = &big;
        assert!(matches!(read_head(&mut input).await, Err(HttpError::TooLarge)));

        let mut input: &[u8] = b"GET http://a.com/ HTTP/1.1\r\n";
        assert!(matches!(read_head(&mut input).await, Err(HttpError::Io(_))));
    }
}
