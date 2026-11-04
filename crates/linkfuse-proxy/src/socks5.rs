//! Minimal SOCKS5 server (RFC 1928): CONNECT only, IPv4/IPv6/domain targets.
//!
//! Without a configured login it accepts "no authentication"; it then only listens on loopback,
//! so only programs on this computer can use it. With a login configured, every client must use
//! username/password authentication (RFC 1929).

use crate::auth::{Credentials, FAILURE_DELAY};
use crate::{ProxyCtx, relay, with_timeout};
use linkfuse_core::Target;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const VER: u8 = 5;
const METHOD_NONE: u8 = 0x00;
const METHOD_USERPASS: u8 = 0x02;
const METHOD_REJECT: u8 = 0xFF;
const USERPASS_VER: u8 = 1;
const CMD_CONNECT: u8 = 1;
const ATYP_V4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_V6: u8 = 4;

pub const REP_OK: u8 = 0x00;
pub const REP_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_NET_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_REFUSED: u8 = 0x05;
pub const REP_CMD_UNSUPPORTED: u8 = 0x07;
pub const REP_ATYP_UNSUPPORTED: u8 = 0x08;

#[derive(Debug, thiserror::Error)]
pub enum SocksError {
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    #[error("unsupported SOCKS version {0}")]
    Version(u8),
    #[error("client offered no acceptable auth method")]
    NoAcceptableAuth,
    #[error("wrong username or password")]
    AuthFailed,
    #[error("unsupported SOCKS command {0}")]
    Command(u8),
    #[error("unsupported address type {0}")]
    AddrType(u8),
    #[error("invalid destination host")]
    BadHost,
}

/// Run the SOCKS5 greeting, authentication and request; returns the requested target.
/// On protocol errors an error reply is sent before returning. A failed login returns
/// `AuthFailed` *before* the failure reply is sent, so the caller can delay it.
pub async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    creds: Option<&Credentials>,
) -> Result<Target, SocksError> {
    let ver = s.read_u8().await?;
    if ver != VER {
        return Err(SocksError::Version(ver));
    }
    let n = usize::from(s.read_u8().await?);
    let mut methods = [0u8; 255];
    s.read_exact(&mut methods[..n]).await?;
    let wanted = if creds.is_some() { METHOD_USERPASS } else { METHOD_NONE };
    if !methods[..n].contains(&wanted) {
        s.write_all(&[VER, METHOD_REJECT]).await?;
        return Err(SocksError::NoAcceptableAuth);
    }
    s.write_all(&[VER, wanted]).await?;

    if let Some(creds) = creds {
        // RFC 1929: VER(1)=1 ULEN(1) UNAME PLEN(1) PASSWD
        let v = s.read_u8().await?;
        if v != USERPASS_VER {
            return Err(SocksError::Version(v));
        }
        let mut user = vec![0u8; usize::from(s.read_u8().await?)];
        s.read_exact(&mut user).await?;
        let mut pass = vec![0u8; usize::from(s.read_u8().await?)];
        s.read_exact(&mut pass).await?;
        if !creds.check(&user, &pass) {
            return Err(SocksError::AuthFailed);
        }
        s.write_all(&[USERPASS_VER, 0]).await?;
    }

    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    let [ver, cmd, _rsv, atyp] = hdr;
    if ver != VER {
        return Err(SocksError::Version(ver));
    }
    if cmd != CMD_CONNECT {
        reply(s, REP_CMD_UNSUPPORTED, None).await?;
        return Err(SocksError::Command(cmd));
    }

    let target = match atyp {
        ATYP_V4 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            let port = s.read_u16().await?;
            Target::from_host(&Ipv4Addr::from(a).to_string(), port)
        }
        ATYP_V6 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            let port = s.read_u16().await?;
            Target::from_host(&Ipv6Addr::from(a).to_string(), port)
        }
        ATYP_DOMAIN => {
            let len = usize::from(s.read_u8().await?);
            let mut d = vec![0u8; len];
            s.read_exact(&mut d).await?;
            let port = s.read_u16().await?;
            String::from_utf8(d).ok().and_then(|h| Target::from_host(&h, port))
        }
        other => {
            reply(s, REP_ATYP_UNSUPPORTED, None).await?;
            return Err(SocksError::AddrType(other));
        }
    };
    match target {
        Some(t) => Ok(t),
        None => {
            reply(s, REP_HOST_UNREACHABLE, None).await?;
            Err(SocksError::BadHost)
        }
    }
}

/// Send a SOCKS5 reply with the given code and bound address.
pub async fn reply<S: AsyncWrite + Unpin>(s: &mut S, rep: u8, bound: Option<SocketAddr>) -> io::Result<()> {
    let bound = bound.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&[VER, rep, 0]);
    match bound.ip() {
        IpAddr::V4(v) => {
            out.push(ATYP_V4);
            out.extend_from_slice(&v.octets());
        }
        IpAddr::V6(v) => {
            out.push(ATYP_V6);
            out.extend_from_slice(&v.octets());
        }
    }
    out.extend_from_slice(&bound.port().to_be_bytes());
    s.write_all(&out).await
}

/// Map a connect error to a SOCKS5 reply code.
pub fn rep_for(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::PermissionDenied => REP_NOT_ALLOWED,
        io::ErrorKind::ConnectionRefused => REP_REFUSED,
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::NotConnected => REP_NET_UNREACHABLE,
        io::ErrorKind::TimedOut | io::ErrorKind::HostUnreachable | io::ErrorKind::NotFound => REP_HOST_UNREACHABLE,
        _ => REP_FAILURE,
    }
}

pub async fn handle(mut sock: TcpStream, ctx: &ProxyCtx) -> Result<(), SocksError> {
    let target = match with_timeout(ctx.handshake_timeout, negotiate(&mut sock, ctx.creds.as_ref())).await {
        Ok(t) => t,
        Err(SocksError::AuthFailed) => {
            tracing::warn!(peer = ?sock.peer_addr().ok(), "SOCKS5 login failed");
            tokio::time::sleep(FAILURE_DELAY).await;
            let _ = sock.write_all(&[USERPASS_VER, 1]).await;
            return Err(SocksError::AuthFailed);
        }
        Err(e) => return Err(e),
    };
    match ctx.table.dial(&target, ctx.connect_timeout).await {
        Ok(dialed) => {
            let bound = dialed.stream.local_addr().ok();
            reply(&mut sock, REP_OK, bound).await?;
            relay::run(sock, dialed, ctx.idle_timeout).await;
            Ok(())
        }
        Err(e) => {
            // Best effort: the client may already be gone.
            let _ = reply(&mut sock, rep_for(&e), None).await;
            Err(e.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    async fn run(input: &[u8]) -> (Result<Target, SocksError>, Vec<u8>) {
        run_with(input, None).await
    }

    async fn run_with(input: &[u8], creds: Option<&Credentials>) -> (Result<Target, SocksError>, Vec<u8>) {
        let (mut client, mut server) = duplex(1024);
        client.write_all(input).await.expect("write");
        client.shutdown().await.expect("shutdown");
        let res = negotiate(&mut server, creds).await;
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.expect("read");
        (res, out)
    }

    #[tokio::test]
    async fn connect_domain() {
        let mut req = vec![5, 1, 0, 5, 1, 0, 3, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&443u16.to_be_bytes());
        let (res, out) = run(&req).await;
        assert_eq!(res.expect("ok"), Target::Domain("example.com".into(), 443));
        assert_eq!(out, vec![5, 0]);
    }

    #[tokio::test]
    async fn connect_ipv4_and_ipv6() {
        let (res, _) = run(&[5, 1, 0, 5, 1, 0, 1, 1, 2, 3, 4, 0, 80]).await;
        assert_eq!(res.expect("ok"), Target::Addr("1.2.3.4:80".parse().expect("addr")));

        let mut req = vec![5, 1, 0, 5, 1, 0, 4];
        req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        req.extend_from_slice(&[0x01, 0xBB]);
        let (res, _) = run(&req).await;
        assert_eq!(res.expect("ok"), Target::Addr("[::1]:443".parse().expect("addr")));
    }

    #[tokio::test]
    async fn rejects_wrong_version() {
        let (res, out) = run(&[4, 1, 0]).await;
        assert!(matches!(res, Err(SocksError::Version(4))));
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn rejects_auth_only_clients() {
        let (res, out) = run(&[5, 1, 2]).await; // offers only username/password
        assert!(matches!(res, Err(SocksError::NoAcceptableAuth)));
        assert_eq!(out, vec![5, 0xFF]);
    }

    #[tokio::test]
    async fn rejects_bind_and_udp() {
        let (res, out) = run(&[5, 1, 0, 5, 2, 0, 1, 1, 2, 3, 4, 0, 80]).await;
        assert!(matches!(res, Err(SocksError::Command(2))));
        assert_eq!(out[2..4], [5, REP_CMD_UNSUPPORTED]);
    }

    #[tokio::test]
    async fn rejects_bad_domain_and_port_zero() {
        let mut req = vec![5, 1, 0, 5, 1, 0, 3, 7];
        req.extend_from_slice(b"bad dom");
        req.extend_from_slice(&80u16.to_be_bytes());
        let (res, _) = run(&req).await;
        assert!(matches!(res, Err(SocksError::BadHost)));

        let (res, _) = run(&[5, 1, 0, 5, 1, 0, 1, 1, 2, 3, 4, 0, 0]).await;
        assert!(matches!(res, Err(SocksError::BadHost)));
    }

    fn userpass(user: &[u8], pass: &[u8]) -> Vec<u8> {
        let mut v = vec![5, 1, METHOD_USERPASS, USERPASS_VER, user.len() as u8];
        v.extend_from_slice(user);
        v.push(pass.len() as u8);
        v.extend_from_slice(pass);
        v
    }

    #[tokio::test]
    async fn login_required_when_configured() {
        let creds = Credentials::new("me", "pw");
        // Client offering only "no auth" is rejected.
        let (res, out) = run_with(&[5, 1, 0], Some(&creds)).await;
        assert!(matches!(res, Err(SocksError::NoAcceptableAuth)));
        assert_eq!(out, vec![5, 0xFF]);

        // Correct login, then a CONNECT.
        let mut req = userpass(b"me", b"pw");
        req.extend_from_slice(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80]);
        let (res, out) = run_with(&req, Some(&creds)).await;
        assert_eq!(res.expect("ok"), Target::Addr("1.2.3.4:80".parse().expect("addr")));
        assert_eq!(out, vec![5, METHOD_USERPASS, USERPASS_VER, 0]);

        // Wrong password: AuthFailed, and no success reply was sent.
        let (res, out) = run_with(&userpass(b"me", b"nope"), Some(&creds)).await;
        assert!(matches!(res, Err(SocksError::AuthFailed)));
        assert_eq!(out, vec![5, METHOD_USERPASS]);
    }

    #[tokio::test]
    async fn no_auth_mode_rejects_userpass_only_clients() {
        let (res, _) = run(&[5, 1, METHOD_USERPASS]).await;
        assert!(matches!(res, Err(SocksError::NoAcceptableAuth)));
    }

    #[tokio::test]
    async fn truncated_input_is_an_error_not_a_hang() {
        let (res, _) = run(&[5, 3, 0]).await; // says 3 methods, sends 1
        assert!(matches!(res, Err(SocksError::Io(_))));
    }
}
