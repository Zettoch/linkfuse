//! Key file edge cases from the outside. Temp dirs only.

use std::fs;
use std::path::{Path, PathBuf};

use linkfuse_server::keyfile::{self, KeyFileError};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "linkfuse-server-tester-key-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// Writes a key file as `keyfile::create` would leave it: on Unix, for the owner only (0600).
/// Otherwise `keyfile::read` refuses it as too open before it looks at the content.
fn write_key_file(path: &Path, content: &str) {
    fs::write(path, content).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
}

#[test]
fn garbage_key_files_give_a_clear_error_that_never_shows_the_content() {
    let dir = temp_dir("garbage");
    let path = dir.join("server.key");
    let wrong_len = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==";
    for content in ["SUPERSECRETGARBAGETEXT-0123456789", wrong_len, "not base64 !!! SUPERSECRET", ""] {
        write_key_file(&path, content);
        let err = keyfile::read(&path).expect_err("refused");
        assert!(matches!(err, KeyFileError::BadKey(_)), "{content:?}: {err:?}");
        let shown = format!("{err} | {err:?}");
        assert!(shown.contains("valid key"), "message should be clear: {shown}");
        for piece in ["SUPERSECRET", "BwcHBwcH", "GARBAGE"] {
            assert!(!shown.contains(piece), "leaked {piece}: {shown}");
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_without_force_keeps_the_old_key_and_force_replaces_it() {
    let dir = temp_dir("force");
    let path = dir.join("server.key");
    let a = keyfile::create(&path, false).expect("first");
    let bytes_a = fs::read(&path).expect("read");
    assert!(matches!(keyfile::create(&path, false), Err(KeyFileError::Exists(_))));
    assert_eq!(fs::read(&path).expect("read"), bytes_a);
    let b = keyfile::create(&path, true).expect("force");
    assert_ne!(a.public, b.public);
    assert_ne!(fs::read(&path).expect("read"), bytes_a);
    assert_eq!(keyfile::read(&path).expect("read").public, b.public);
    let err = keyfile::create(&path, false).expect_err("exists").to_string();
    let private = keyfile::read(&path).expect("read").private_to_base64();
    assert!(!err.contains(&private[..16]), "{err}");
    assert!(err.contains("--force"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_key_file_holds_the_private_key_not_the_public_key() {
    let dir = temp_dir("content");
    let path = dir.join("server.key");
    let pair = keyfile::create(&path, false).expect("created");
    let text = fs::read_to_string(&path).expect("read");
    assert_eq!(text.lines().count(), 1);
    assert_ne!(text.trim_end(), pair.public.to_base64());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_directory_or_missing_path_is_refused_not_panicked() {
    let dir = temp_dir("dir");
    assert!(matches!(keyfile::read(&dir), Err(KeyFileError::NotAFile)));
    assert!(matches!(keyfile::read(&dir.join("nope")), Err(KeyFileError::Io(_))));
    let _ = fs::remove_dir_all(&dir);
}
