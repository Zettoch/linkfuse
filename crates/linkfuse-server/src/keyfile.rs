//! The server's private key file: the key as base64 and a newline.
//!
//! It is created only when there is none (an existing key is replaced only with `--force`,
//! because the PC must then be paired again; the new file keeps the old file's owner). On Unix
//! its mode is 0600, a key file that others can read is refused, and a link is never followed.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use linkfuse_wire::keys::{KeyError, StaticKeypair};
use zeroize::Zeroizing;

use crate::config::sibling;

/// A bigger key file is refused. The key itself is 45 bytes.
const MAX_KEY_FILE_BYTES: u64 = 1024;

/// Why the key file could not be made or read. The messages never contain key material.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error(
        "a key already exists at {0}. Use --force to replace it; the PC must then be paired again"
    )]
    Exists(String),
    #[error("could not use the key file: {0}")]
    Io(#[from] io::Error),
    #[error("the key file does not hold a valid key: {0}")]
    BadKey(KeyError),
    #[error("could not make a key: {0}")]
    Generate(KeyError),
    #[error("the key file is not a regular file")]
    NotAFile,
    #[error("others can read the key file. Run: chmod 600 {0}")]
    TooOpen(String),
}

/// Makes a new key pair and writes it to `path`. Fails with `Exists` when the file exists,
/// unless `force` is set; then the old key is replaced in one step (new file, then rename), and
/// on Unix the new file gets the old file's owner and group.
pub fn create(path: &Path, force: bool) -> Result<StaticKeypair, KeyFileError> {
    let keypair = StaticKeypair::try_generate().map_err(KeyFileError::Generate)?;
    let mut text = keypair.private_to_base64();
    text.push('\n');
    if !force {
        return match write_new(path, text.as_bytes(), None) {
            Ok(()) => Ok(keypair),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Err(KeyFileError::Exists(path.display().to_string()))
            }
            Err(e) => Err(e.into()),
        };
    }
    let owner = match fs::symlink_metadata(path) {
        Ok(old) if !old.file_type().is_file() => return Err(KeyFileError::NotAFile),
        Ok(old) => owner_of(&old),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let temp = sibling(path, ".new")?;
    match fs::remove_file(&temp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let result =
        write_new(&temp, text.as_bytes(), owner).and_then(|()| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result?;
    Ok(keypair)
}

/// A file's owner and group (user id, group id).
type Owner = (u32, u32);

/// The owner and group of a file on Unix. Elsewhere there is nothing to keep.
#[cfg(unix)]
fn owner_of(meta: &fs::Metadata) -> Option<Owner> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.uid(), meta.gid()))
}

#[cfg(not(unix))]
fn owner_of(_meta: &fs::Metadata) -> Option<Owner> {
    None
}

/// Creates `path` (never an existing file or link), mode 0600 on Unix, with `bytes`. On Unix
/// the file gets `owner` (owner and group) before the key is written to it.
fn write_new(path: &Path, bytes: &[u8], owner: Option<Owner>) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::fchown(&file, Some(uid), Some(gid)).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("could not give the new key file the old one's owner ({e}). Run this as root"),
            )
        })?;
    }
    #[cfg(not(unix))]
    let _ = owner;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Opens `path` for reading. On Unix a link is never followed (`O_NOFOLLOW`, so nothing can
/// swap in a link between a check and the open), and a FIFO does not block (`O_NONBLOCK`).
fn open_no_follow(path: &Path) -> Result<File, KeyFileError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    match options.open(path) {
        Ok(file) => Ok(file),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(KeyFileError::NotAFile),
        Err(e) => Err(e.into()),
    }
}

/// Reads the key pair from `path`. Refuses a link, a file over 1 KiB, and on Unix a file that
/// the group or others can read or write.
pub fn read(path: &Path) -> Result<StaticKeypair, KeyFileError> {
    // A clear error for a folder or a link. The open below is what makes it safe.
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(KeyFileError::NotAFile);
    }
    let file = open_no_follow(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(KeyFileError::NotAFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(KeyFileError::TooOpen(path.display().to_string()));
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(64));
    file.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(KeyFileError::BadKey(KeyError::WrongLength));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| KeyFileError::BadKey(KeyError::BadBase64))?;
    // One trailing newline is allowed (written by `create`, or by an editor).
    let text = text
        .strip_suffix('\n')
        .map(|t| t.strip_suffix('\r').unwrap_or(t))
        .unwrap_or(text);
    StaticKeypair::from_private_base64(text).map_err(KeyFileError::BadKey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "linkfuse-server-key-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn key_file_is_created_once_and_never_overwritten_without_force() {
        let dir = temp_dir("once");
        let path = dir.join("server.key");
        let first = create(&path, false).expect("created");
        let written = fs::read_to_string(&path).expect("read");
        assert_eq!(written.len(), 45);
        assert!(written.ends_with('\n'));
        assert_eq!(read(&path).expect("read").public, first.public);

        // A second init without --force fails and leaves the key as it was.
        let err = create(&path, false).expect_err("exists");
        assert!(matches!(err, KeyFileError::Exists(_)), "{err:?}");
        assert_eq!(fs::read_to_string(&path).expect("read"), written);

        // With --force the key is replaced.
        let second = create(&path, true).expect("replaced");
        assert_ne!(second.public, first.public);
        assert_eq!(read(&path).expect("read").public, second.public);
        assert!(!sibling(&path, ".new").expect("name").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn error_messages_do_not_contain_the_key() {
        let dir = temp_dir("msg");
        let path = dir.join("server.key");
        let pair = create(&path, false).expect("created");
        let private = pair.private_to_base64();
        let err = create(&path, false).expect_err("exists");
        assert!(!err.to_string().contains(&private[..20]), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_key_files_are_refused() {
        let dir = temp_dir("bad");
        let path = dir.join("server.key");
        for content in [
            &b""[..],
            b"not a key\n",
            b"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==\n",
            b"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n\n",
            b" BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
            b"\xff\xfe",
        ] {
            let _ = fs::remove_file(&path);
            write_new(&path, content, None).expect("write");
            assert!(
                matches!(read(&path), Err(KeyFileError::BadKey(_))),
                "{content:?}"
            );
        }
        let _ = fs::remove_file(&path);
        write_new(&path, &vec![b'A'; 2000], None).expect("write");
        assert!(matches!(read(&path), Err(KeyFileError::BadKey(_))));

        // Without and with a trailing newline (also CRLF), a good key is read.
        for content in [
            &b"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="[..],
            b"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n",
            b"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\r\n",
        ] {
            let _ = fs::remove_file(&path);
            write_new(&path, content, None).expect("write");
            let pair = read(&path).expect("good");
            assert_eq!(pair.public, StaticKeypair::from_private([7; 32]).public);
        }

        assert!(matches!(read(&dir), Err(KeyFileError::NotAFile)));
        assert!(matches!(
            read(&dir.join("missing")),
            Err(KeyFileError::Io(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_mode_is_0600_and_open_files_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("mode");
        let path = dir.join("server.key");
        create(&path, false).expect("created");
        let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("chmod");
        assert!(matches!(read(&path), Err(KeyFileError::TooOpen(_))));
        create(&path, true).expect("replaced");
        let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_never_followed_and_force_keeps_the_owner() {
        use std::os::unix::fs::MetadataExt;
        let dir = temp_dir("link");
        let path = dir.join("server.key");
        create(&path, false).expect("created");
        let before = fs::metadata(&path).expect("meta");
        create(&path, true).expect("replaced");
        let after = fs::metadata(&path).expect("meta");
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));

        let link = dir.join("link.key");
        std::os::unix::fs::symlink(&path, &link).expect("link");
        assert!(matches!(read(&link), Err(KeyFileError::NotAFile)));
        assert!(matches!(open_no_follow(&link), Err(KeyFileError::NotAFile)));
        assert!(matches!(create(&link, true), Err(KeyFileError::NotAFile)));
        let _ = fs::remove_dir_all(&dir);
    }
}
