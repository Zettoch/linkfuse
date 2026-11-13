//! Static X25519 keys for the tunnel, and their base64 text form.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use snow::resolvers::{CryptoResolver, DefaultResolver};
use zeroize::Zeroize;

/// Length of a key in bytes.
pub const KEY_LEN: usize = 32;

/// Length of a key as base64 text, with padding.
const BASE64_LEN: usize = 44;

/// Why a key was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("the key is not valid base64")]
    BadBase64,
    #[error("the key is not {KEY_LEN} bytes long")]
    WrongLength,
}

/// A public key: 32 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey(pub [u8; KEY_LEN]);

impl PublicKey {
    /// Standard base64 with padding (44 characters).
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    /// Reads a key written by `to_base64`. Whitespace is refused, also at the ends.
    pub fn from_base64(s: &str) -> Result<PublicKey, KeyError> {
        // Check the length first, so a huge input is never decoded.
        if s.len() != BASE64_LEN {
            return Err(if s.bytes().all(is_base64_byte) {
                KeyError::WrongLength
            } else {
                KeyError::BadBase64
            });
        }
        let mut out = [0u8; KEY_LEN + 1];
        let n = STANDARD
            .decode_slice(s, &mut out)
            .map_err(|_| KeyError::BadBase64)?;
        let bytes: [u8; KEY_LEN] = out
            .get(..n)
            .and_then(|b| b.try_into().ok())
            .ok_or(KeyError::WrongLength)?;
        Ok(PublicKey(bytes))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_base64())
    }
}

fn is_base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

/// A key pair. This struct's copy of the private key is wiped from memory on drop.
/// It cannot wipe copies that other code made (for example a moved-from stack value).
pub struct StaticKeypair {
    pub public: PublicKey,
    private: [u8; KEY_LEN],
}

impl StaticKeypair {
    /// A new random key pair. The private key comes from the system's random source,
    /// read through `snow`'s resolver.
    pub fn generate() -> StaticKeypair {
        let mut rng = DefaultResolver
            .resolve_rng()
            .expect("the default resolver has a random source");
        let mut private = [0u8; KEY_LEN];
        rng.try_fill_bytes(&mut private)
            .expect("the system's random source works");
        let keypair = StaticKeypair::from_private(private);
        private.zeroize();
        keypair
    }

    /// The key pair for a stored private key. The public key is derived from it.
    pub fn from_private(mut bytes: [u8; KEY_LEN]) -> StaticKeypair {
        // x25519-dalek wipes its copy of the private key when `secret` is dropped.
        let secret = x25519_dalek::StaticSecret::from(bytes);
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        drop(secret);
        let pair = StaticKeypair {
            public: PublicKey(public),
            private: bytes,
        };
        // Wipe this function's copy. The caller wipes its own.
        bytes.zeroize();
        pair
    }

    /// The private key, for the handshake in this crate.
    pub(crate) fn private_bytes(&self) -> &[u8; KEY_LEN] {
        &self.private
    }
}

impl Drop for StaticKeypair {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

impl fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticKeypair")
            .field("public", &self.public)
            .field("private", &"<hidden>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_round_trips_through_base64() {
        let key = StaticKeypair::generate().public;
        let text = key.to_base64();
        assert_eq!(text.len(), 44);
        assert!(text.ends_with('='));
        assert_eq!(PublicKey::from_base64(&text).ok(), Some(key));

        let fixed = PublicKey([7; 32]);
        assert_eq!(
            fixed.to_base64(),
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
        );
    }

    #[test]
    fn bad_base64_and_wrong_length_are_refused() {
        let good = PublicKey([7; 32]).to_base64();
        let bad = [
            "",
            "not base64!",
            // 31 and 33 bytes.
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==",
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH",
            // No padding.
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            // Whitespace inside, before and after.
            "BwcHBwcHBwcHBwcHBwcH BwcHBwcHBwcHBwcHBwcHBwc=",
            "BwcHBwcHBwcHBwcHBwcH\nBwcHBwcHBwcHBwcHBwcHBwc=",
            " BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= ",
            // URL-safe alphabet.
            "_wcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
            // Unused low bits set (not canonical).
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwd=",
        ];
        assert!(PublicKey::from_base64(&good).is_ok());
        for text in bad {
            assert!(PublicKey::from_base64(text).is_err(), "accepted {text:?}");
        }
    }

    #[test]
    fn debug_does_not_show_the_private_key() {
        let pair = StaticKeypair::from_private([0xAB; 32]);
        let shown = format!("{pair:?} {pair:#?}");
        assert!(!shown.contains("171"), "{shown}");
        assert!(!shown.to_lowercase().contains("abab"), "{shown}");
        assert!(!shown.contains("q6ur"), "{shown}");
        assert!(shown.contains(&pair.public.to_base64()), "{shown}");
    }

    #[test]
    fn generated_keys_differ() {
        let a = StaticKeypair::generate();
        let b = StaticKeypair::generate();
        assert_ne!(a.public, b.public);
        assert_ne!(a.private, b.private);
        assert_ne!(a.private, [0; 32]);
    }

    #[test]
    fn from_private_derives_the_same_public_key() {
        let a = StaticKeypair::generate();
        let b = StaticKeypair::from_private(a.private);
        assert_eq!(a.public, b.public);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn from_private_matches_the_rfc_7748_vector() {
        // RFC 7748 section 6.1, Alice.
        let private: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let pair = StaticKeypair::from_private(private);
        assert_eq!(
            hex(&pair.public.0),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    #[test]
    fn error_kinds_match_the_cause() {
        let fixed = PublicKey([7; 32]).to_base64();
        // Valid base64 of the wrong size: WrongLength.
        assert_eq!(PublicKey::from_base64(""), Err(KeyError::WrongLength));
        assert_eq!(
            PublicKey::from_base64("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw=="),
            Err(KeyError::WrongLength)
        );
        assert_eq!(
            PublicKey::from_base64(&format!("{fixed}AAAA")),
            Err(KeyError::WrongLength)
        );
        // Right text length, not base64: BadBase64.
        assert_eq!(
            PublicKey::from_base64(&fixed.replace('B', " ")),
            Err(KeyError::BadBase64)
        );
        // Whitespace anywhere is BadBase64.
        assert_eq!(
            PublicKey::from_base64(&format!("{fixed} ")),
            Err(KeyError::BadBase64)
        );
        assert_eq!(
            PublicKey::from_base64(&format!("\t{fixed}")),
            Err(KeyError::BadBase64)
        );
    }

    #[test]
    fn url_safe_alphabet_is_refused_but_equals_standard_for_plain_text() {
        // 0xfb 0xff... encodes with '+' and '/' in standard, '-' and '_' in URL-safe.
        let key = PublicKey([0xfb; 32]);
        let standard = key.to_base64();
        assert!(standard.contains('+') || standard.contains('/'));
        assert_eq!(PublicKey::from_base64(&standard), Ok(key));
        let url_safe = standard.replace('+', "-").replace('/', "_");
        assert_ne!(url_safe, standard);
        assert_eq!(PublicKey::from_base64(&url_safe), Err(KeyError::BadBase64));
    }

    #[test]
    fn unpadded_and_misplaced_padding_are_refused() {
        let good = PublicKey([7; 32]).to_base64();
        let unpadded = good.trim_end_matches('=');
        assert_eq!(unpadded.len(), 43);
        assert!(PublicKey::from_base64(unpadded).is_err());
        // 44 characters, but padding in the wrong place.
        let mut mid = good.clone();
        mid.replace_range(10..11, "=");
        assert!(PublicKey::from_base64(&mid).is_err());
        assert!(PublicKey::from_base64(&"=".repeat(44)).is_err());
    }

    #[test]
    fn non_ascii_and_control_bytes_are_refused_without_panic() {
        // 44 bytes long in UTF-8, but not base64.
        let mut multibyte = "\u{e9}".repeat(22);
        assert_eq!(multibyte.len(), 44);
        assert!(PublicKey::from_base64(&multibyte).is_err());
        multibyte.push('x');
        assert!(PublicKey::from_base64(&multibyte).is_err());
        let nul = format!("{}\0", &PublicKey([7; 32]).to_base64()[..43]);
        assert!(PublicKey::from_base64(&nul).is_err());
        assert!(PublicKey::from_base64(&"A".repeat(1_000_000)).is_err());
    }

    #[test]
    fn all_byte_values_round_trip() {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(8).wrapping_add(3);
        }
        for key in [PublicKey([0; 32]), PublicKey([0xff; 32]), PublicKey(bytes)] {
            assert_eq!(PublicKey::from_base64(&key.to_base64()), Ok(key));
        }
    }

    #[test]
    fn debug_of_a_random_keypair_hides_the_private_key_in_every_encoding() {
        let pair = StaticKeypair::generate();
        let shown = format!("{pair:?}|{pair:#?}");
        let private = pair.private;
        assert!(!shown.contains(&STANDARD.encode(private)), "{shown}");
        assert!(!shown.contains(&hex(&private)), "{shown}");
        assert!(!shown.contains(&hex(&private).to_uppercase()), "{shown}");
        assert!(!shown.contains(&format!("{private:?}")), "{shown}");
        assert!(shown.contains("<hidden>"), "{shown}");
        // The public key is meant to be visible.
        assert!(shown.contains(&pair.public.to_base64()), "{shown}");
    }
}
