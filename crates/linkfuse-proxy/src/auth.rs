//! Proxy login (SOCKS5 username/password, RFC 1929, and HTTP `Proxy-Authorization: Basic`).

use std::time::Duration;

/// Delay before answering a failed login, to slow down password guessing.
pub const FAILURE_DELAY: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct Credentials {
    user: Vec<u8>,
    pass: Vec<u8>,
    /// base64("user:pass"), compared against the HTTP Basic token.
    basic: Vec<u8>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(***)")
    }
}

impl Credentials {
    pub fn new(user: &str, pass: &str) -> Self {
        let basic = base64(format!("{user}:{pass}").as_bytes()).into_bytes();
        Self { user: user.as_bytes().to_vec(), pass: pass.as_bytes().to_vec(), basic }
    }

    /// Check a SOCKS5 username/password pair.
    pub fn check(&self, user: &[u8], pass: &[u8]) -> bool {
        // Evaluate both comparisons (no short-circuit) so timing doesn't reveal which failed.
        let u = ct_eq(user, &self.user);
        let p = ct_eq(pass, &self.pass);
        u & p
    }

    /// Check an HTTP `Proxy-Authorization` header value (`Basic <token>`).
    pub fn check_basic(&self, header: Option<&str>) -> bool {
        let Some(v) = header else { return false };
        let v = v.trim();
        let Some((scheme, token)) = v.split_once(' ') else { return false };
        scheme.eq_ignore_ascii_case("basic") && ct_eq(token.trim().as_bytes(), &self.basic)
    }
}

/// Constant-time comparison for equal-length inputs (length itself is not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Standard base64 with padding (RFC 4648).
fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_vectors() {
        // RFC 4648 section 10 test vectors.
        for (i, o) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(i.as_bytes()), o);
        }
        assert_eq!(base64(b"Aladdin:open sesame"), "QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
    }

    #[test]
    fn checks() {
        let c = Credentials::new("Aladdin", "open sesame");
        assert!(c.check(b"Aladdin", b"open sesame"));
        assert!(!c.check(b"Aladdin", b"open sesamE"));
        assert!(!c.check(b"aladdin", b"open sesame"));
        assert!(!c.check(b"", b""));
        assert!(c.check_basic(Some("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")));
        assert!(c.check_basic(Some("basic  QWxhZGRpbjpvcGVuIHNlc2FtZQ== ")));
        assert!(!c.check_basic(Some("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ")));
        assert!(!c.check_basic(Some("Bearer QWxhZGRpbjpvcGVuIHNlc2FtZQ==")));
        assert!(!c.check_basic(None));
        assert!(!format!("{c:?}").contains("sesame"));
    }
}
