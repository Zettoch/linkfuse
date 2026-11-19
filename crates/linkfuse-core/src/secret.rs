//! Keeping a small secret (the tunnel's private key) encrypted for the current Windows user.
//!
//! One of the small places in LinkFuse that use `unsafe` (with `iface/windows.rs`, `clock`,
//! `desktop`, `hardening` and `procinfo`), in the private `imp` module only. It calls Windows'
//! DPAPI (`CryptProtectData`, `CryptUnprotectData`) for the current user, with no prompts and a
//! fixed LinkFuse value mixed in. Only your Windows user account can decrypt the result (with
//! a roaming profile, that account may also do so on other PCs). Windows allocates the output;
//! it is always freed with `LocalFree`, and the decrypted copy is wiped first.

use std::io;

use zeroize::Zeroizing;

/// The most plain data `protect` takes. A key is 32 bytes.
pub const MAX_DATA: usize = 1024;

/// The largest encrypted blob `unprotect` takes. The blob of [`MAX_DATA`] bytes is a few hundred
/// bytes larger, so it fits with room to spare (also for a file header).
pub const MAX_BLOB: usize = 4096;

/// Mixed into every encryption, so other programs' DPAPI data can't be passed off as ours.
const ENTROPY: &[u8] = b"LinkFuse tunnel key v1";

/// Encrypts `data` for the current Windows user. At most [`MAX_DATA`] bytes.
pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
    check_len(data, MAX_DATA)?;
    imp::protect(data, ENTROPY)
}

/// Decrypts what [`protect`] made, for the same Windows user account. Fails for data that was
/// changed, made by another account, or made by another program. The result is
/// wiped from memory when dropped.
/// At most [`MAX_BLOB`] bytes.
pub fn unprotect(blob: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    check_len(blob, MAX_BLOB)?;
    imp::unprotect(blob, ENTROPY)
}

fn check_len(data: &[u8], max: usize) -> io::Result<()> {
    if data.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("more than {max} bytes")));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::io;

    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use windows::core::PCWSTR;
    use zeroize::{Zeroize, Zeroizing};

    /// A blob that Windows allocated for its output. Freed with `LocalFree` on drop, on every
    /// path. With `wipe`, the bytes are wiped first (decrypted data).
    struct Output {
        blob: CRYPT_INTEGER_BLOB,
        wipe: bool,
    }

    impl Output {
        fn new(wipe: bool) -> Output {
            Output { blob: CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() }, wipe }
        }

        /// The bytes Windows wrote, or an empty slice if it wrote none.
        fn bytes(&self) -> &[u8] {
            if self.blob.pbData.is_null() {
                return &[];
            }
            // SAFETY: after a successful call, Windows set `pbData` to a buffer of `cbData`
            // bytes it allocated, which stays valid until `LocalFree` in `drop`.
            unsafe { std::slice::from_raw_parts(self.blob.pbData, self.blob.cbData as usize) }
        }
    }

    impl Drop for Output {
        fn drop(&mut self) {
            if self.blob.pbData.is_null() {
                return;
            }
            if self.wipe {
                // SAFETY: as in `bytes`; the buffer is ours to change until it is freed.
                let bytes = unsafe { std::slice::from_raw_parts_mut(self.blob.pbData, self.blob.cbData as usize) };
                bytes.zeroize();
            }
            // SAFETY: `pbData` came from Windows' DPAPI output and is freed only here, once.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.blob.pbData.cast()))) };
        }
    }

    /// A blob that points at our own bytes, for Windows to read. Windows doesn't change it.
    fn input(data: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
        let len = u32::try_from(data.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(CRYPT_INTEGER_BLOB { cbData: len, pbData: data.as_ptr().cast_mut() })
    }

    pub fn protect(data: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
        let data_in = input(data)?;
        let entropy = input(entropy)?;
        let mut out = Output::new(false);
        // SAFETY: `data_in` and `entropy` point to our own slices, which outlive the call and
        // which Windows only reads. No description, no prompt, no reserved pointer. Windows
        // writes the output blob into `out.blob`, which `Output` frees.
        unsafe {
            CryptProtectData(
                &raw const data_in,
                PCWSTR::null(),
                Some(&raw const entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out.blob,
            )
        }
        .map_err(|e| io::Error::other(format!("Windows could not encrypt the key: {e}")))?;
        Ok(out.bytes().to_vec())
    }

    pub fn unprotect(blob: &[u8], entropy: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let data_in = input(blob)?;
        let entropy = input(entropy)?;
        let mut out = Output::new(true);
        // SAFETY: as in `protect`. The description is not asked for (`None`), so Windows
        // allocates nothing else.
        unsafe {
            CryptUnprotectData(
                &raw const data_in,
                None,
                Some(&raw const entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out.blob,
            )
        }
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Windows could not decrypt it: {e}")))?;
        // The copy is wiped on drop; Windows' buffer is wiped and freed when `out` drops.
        Ok(Zeroizing::new(out.bytes().to_vec()))
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;

    use zeroize::Zeroizing;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "keeping secrets needs Windows (DPAPI)")
    }

    pub fn protect(_data: &[u8], _entropy: &[u8]) -> io::Result<Vec<u8>> {
        Err(unsupported())
    }

    pub fn unprotect(_blob: &[u8], _entropy: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        Err(unsupported())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn protect_round_trips() {
        let data = [0x5Au8; 32];
        let blob = protect(&data).expect("protect");
        assert!(blob.len() > data.len());
        // The plain bytes don't appear in the encrypted form.
        assert!(!blob.windows(data.len()).any(|w| w == data));
        assert_eq!(unprotect(&blob).expect("unprotect").as_slice(), data);
        // Empty data works too.
        let empty = protect(&[]).expect("protect empty");
        assert!(unprotect(&empty).expect("unprotect empty").is_empty());
    }

    #[test]
    fn tampered_blob_fails() {
        let blob = protect(&[7u8; 32]).expect("protect");
        // Flip a byte near the end (inside the encrypted data or its check value).
        for at in [blob.len() - 1, blob.len() - 20, blob.len() / 2] {
            let mut bad = blob.clone();
            bad[at] ^= 0x01;
            assert!(unprotect(&bad).is_err(), "accepted a change at {at}");
        }
        assert!(unprotect(&blob[..blob.len() - 1]).is_err());
        assert!(unprotect(&[]).is_err());
        assert!(unprotect(&[0u8; 64]).is_err());
    }

    #[test]
    fn wrong_entropy_or_other_data_fails() {
        let blob = imp::protect(&[9u8; 32], b"another program").expect("protect");
        assert!(unprotect(&blob).is_err(), "decrypted another program's data");
        let ours = protect(&[9u8; 32]).expect("protect");
        assert!(imp::unprotect(&ours, b"another program").is_err());
        assert!(imp::unprotect(&ours, b"").is_err());
        assert_eq!(imp::unprotect(&ours, ENTROPY).expect("ours").as_slice(), [9u8; 32]);
    }

    #[test]
    fn too_large_input_is_refused() {
        assert_eq!(protect(&vec![0u8; MAX_DATA + 1]).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
        assert_eq!(unprotect(&vec![0u8; MAX_BLOB + 1]).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
        assert!(protect(&vec![1u8; MAX_DATA]).is_ok());
    }
}

#[cfg(all(test, windows))]
mod extra_tests {
    use super::*;

    #[test]
    fn sizes_at_the_limit() {
        // Exactly MAX_DATA in is accepted; one more is refused.
        let at = vec![0xA5u8; MAX_DATA];
        let blob = protect(&at).expect("1 KiB is accepted");
        assert_eq!(protect(&vec![0u8; MAX_DATA + 1]).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
        // The blob of the largest input fits what `unprotect` takes, with room for a key file
        // header (the key file is read with a 4 KiB bound), so it can always be read back.
        assert!(blob.len() > MAX_DATA);
        assert!(blob.len() + 64 <= MAX_BLOB, "blob of {} bytes", blob.len());
        let back = unprotect(&blob).expect("what protect made can be unprotected");
        assert_eq!(back.as_slice(), at.as_slice());
    }

    #[test]
    fn blob_truncated_at_every_length_fails() {
        let blob = protect(&[0x11u8; 32]).expect("protect");
        for n in 0..blob.len() {
            assert!(unprotect(&blob[..n]).is_err(), "accepted a blob cut to {n} bytes");
        }
        assert!(unprotect(&blob).is_ok());
    }

    #[test]
    fn every_flipped_bit_is_noticed_or_harmless() {
        let data = [0x22u8; 32];
        let blob = protect(&data).expect("protect");
        let mut accepted_wrong = Vec::new();
        for byte in 0..blob.len() {
            for bit in 0..8 {
                let mut bad = blob.clone();
                bad[byte] ^= 1 << bit;
                if let Ok(v) = unprotect(&bad)
                    && v.as_slice() != data
                {
                    accepted_wrong.push((byte, bit));
                }
            }
        }
        // A flip may be accepted only if the result is the same key (e.g. in a description
        // field); it must never give different bytes.
        assert!(accepted_wrong.is_empty(), "flips that gave other plaintext: {accepted_wrong:?}");
    }

    #[test]
    fn trailing_bytes_after_the_blob_do_not_give_other_data() {
        let data = [0x33u8; 32];
        let mut blob = protect(&data).expect("protect");
        blob.extend_from_slice(&[0, 1, 2, 3]);
        if let Ok(v) = unprotect(&blob) {
            assert_eq!(v.as_slice(), data);
        }
    }

    #[test]
    fn garbage_never_panics() {
        // A small deterministic generator; lengths around the limits.
        let mut x: u64 = 0x1234_5678_9abc_def1;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for len in [0usize, 1, 3, 4, 7, 8, 15, 16, 28, 31, 32, 33, 100, 255, 256, 1000, MAX_DATA, 4095, MAX_BLOB] {
            for _ in 0..4 {
                let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                let _ = unprotect(&bytes);
            }
        }
        // Something that looks like a DPAPI header (version 1, provider GUID) but is cut.
        let mut head = vec![1u8, 0, 0, 0, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97, 0xEB];
        head.extend(std::iter::repeat_n(0xFFu8, 200));
        let _ = unprotect(&head);
        // A huge length field.
        let mut huge = vec![0u8; 100];
        huge[0..4].copy_from_slice(&1u32.to_le_bytes());
        for b in &mut huge[20..] {
            *b = 0xFF;
        }
        let _ = unprotect(&huge);
    }

    #[test]
    fn empty_input_round_trips_and_blob_has_no_plaintext_marker() {
        let blob = protect(&[]).expect("protect empty");
        assert!(!blob.is_empty());
        assert!(unprotect(&blob).expect("unprotect").is_empty());
        let secret = b"SECRET-MARKER-SECRET-MARKER-1234";
        let blob = protect(secret).expect("protect");
        assert!(!blob.windows(8).any(|w| w == &secret[..8]));
    }

    #[test]
    fn two_protects_of_the_same_data_differ() {
        let a = protect(&[5u8; 32]).expect("a");
        let b = protect(&[5u8; 32]).expect("b");
        assert_ne!(a, b, "same blob twice: no salt");
    }
}
