//! Locating and verifying `wintun.dll` before it is loaded.
//!
//! - Only `wintun.dll` in the same folder as `linkfuse.exe` is used, by absolute path. Loading by
//!   bare name would let Windows search other folders (including the current one), a classic
//!   DLL-hijacking hole.
//! - The file's SHA-256 must equal the pinned hash of the official, WireGuard-LLC-signed
//!   Wintun 0.14.1 amd64 build (from wintun-0.14.1.zip, whose hash matches the one published
//!   on wintun.net). Any other file is refused.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

/// SHA-256 of `wintun/bin/amd64/wintun.dll` from the official wintun-0.14.1.zip
/// (zip SHA-256 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51;
/// Authenticode: WireGuard LLC, DigiCert EV Code Signing CA).
pub const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
pub const WINTUN_VERSION: &str = "0.14.1";
/// The real DLL is ~430 KiB; refuse anything absurdly large before hashing.
const MAX_DLL_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum DllError {
    #[error("cannot find LinkFuse's own folder: {0}")]
    ExeDir(std::io::Error),
    #[error(
        "wintun.dll not found at {0}. Download wintun-{WINTUN_VERSION}.zip from https://www.wintun.net, \
         and copy wintun/bin/amd64/wintun.dll next to linkfuse.exe"
    )]
    Missing(PathBuf),
    #[error("cannot read {path}: {err}")]
    Read { path: PathBuf, err: std::io::Error },
    #[error("{0} is larger than 8 MiB; it is not the real wintun.dll")]
    TooLarge(PathBuf),
    #[error(
        "{path} is not the official Wintun {WINTUN_VERSION} amd64 DLL (SHA-256 {actual}); refusing to load it. \
         Replace it with wintun/bin/amd64/wintun.dll from wintun-{WINTUN_VERSION}.zip (https://www.wintun.net)"
    )]
    HashMismatch { path: PathBuf, actual: String },
}

/// `wintun.dll` next to the running executable.
pub fn expected_path() -> Result<PathBuf, DllError> {
    let exe = std::env::current_exe().map_err(DllError::ExeDir)?;
    let dir = exe
        .parent()
        .ok_or_else(|| DllError::ExeDir(std::io::Error::other("executable has no parent folder")))?;
    Ok(dir.join("wintun.dll"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Check that `path` is exactly the pinned Wintun DLL.
pub fn verify(path: &Path) -> Result<(), DllError> {
    let meta = match std::fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return Err(DllError::Missing(path.to_path_buf())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(DllError::Missing(path.to_path_buf())),
        Err(err) => return Err(DllError::Read { path: path.to_path_buf(), err }),
    };
    if meta.len() > MAX_DLL_BYTES {
        return Err(DllError::TooLarge(path.to_path_buf()));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_DLL_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|err| DllError::Read { path: path.to_path_buf(), err })?;
    let actual = sha256_hex(&bytes);
    if actual != WINTUN_SHA256 {
        return Err(DllError::HashMismatch { path: path.to_path_buf(), actual });
    }
    Ok(())
}

/// Find and verify the DLL; returns its absolute path.
pub fn locate_verified() -> Result<PathBuf, DllError> {
    let path = expected_path()?;
    verify(&path)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-dll-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir.join("wintun.dll")
    }

    #[test]
    fn sha256_known_vector() {
        // FIPS 180-2 test vector for "abc".
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn missing_file_is_reported() {
        let p = tmp("missing");
        let _ = std::fs::remove_file(&p);
        assert!(matches!(verify(&p), Err(DllError::Missing(_))));
    }

    #[test]
    fn wrong_file_is_refused() {
        let p = tmp("wrong");
        std::fs::write(&p, b"MZ not really wintun").expect("write");
        let err = verify(&p).expect_err("must refuse");
        assert!(matches!(err, DllError::HashMismatch { .. }));
        assert!(err.to_string().contains("refusing to load"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn directory_is_not_a_dll() {
        let p = tmp("dir");
        let _ = std::fs::remove_file(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        assert!(matches!(verify(&p), Err(DllError::Missing(_))));
        let _ = std::fs::remove_dir(&p);
    }

    /// Runs only when the verified DLL has been placed in third_party/ (it is not committed).
    #[test]
    fn real_dll_matches_pin_if_present() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/wintun/wintun.dll");
        if p.is_file() {
            verify(&p).expect("third_party/wintun/wintun.dll must match the pinned hash");
        }
    }
}
