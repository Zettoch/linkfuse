//! This PC's key pair for the tunnel, kept in `%APPDATA%\LinkFuse\tunnel-key.bin`.
//!
//! The file holds a short header (`LFTK` and a version byte) and the 32-byte private key,
//! encrypted with Windows DPAPI for the current user (see [`linkfuse_core::secret`]). It is
//! never in `linkfuse.toml`. A file that can't be read (damaged, or copied from another
//! Windows user or PC) is an error and is never replaced by itself: the user replaces it with
//! `linkfuse server pair --new-key`, which keeps the old one as `tunnel-key.bin.old`.

use std::io;
use std::path::{Path, PathBuf};

use linkfuse_core::{safe_write, secret};
use linkfuse_wire::keys::{KEY_LEN, StaticKeypair};
use zeroize::Zeroizing;

/// The start of the file: `LFTK` and the format version.
const HEADER: [u8; 5] = *b"LFTK\x01";

/// The file is never larger than this.
const MAX_FILE: u64 = 4096;

/// Why the key file can't be used, with what to do about it.
fn unreadable(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "the tunnel key file {} can't be used: {why}. It may be damaged, or copied from another \
             Windows user or PC. LinkFuse did not replace it. To make a new key, run \
             `linkfuse server pair --new-key`, then give the server the new public key",
            path.display()
        ),
    )
}

/// The key pair in `path`, or `None` when there is no file.
pub fn load_key(path: &Path) -> io::Result<Option<StaticKeypair>> {
    let bytes = match safe_write::read_bounded(path, MAX_FILE) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::FileTooLarge => return Err(unreadable(path, "it is too large")),
        Err(e) => return Err(e),
    };
    let Some(blob) = bytes.strip_prefix(HEADER.as_slice()) else {
        return Err(unreadable(path, "it is not a LinkFuse key file of this version"));
    };
    let plain = secret::unprotect(blob).map_err(|_| unreadable(path, "Windows could not decrypt it"))?;
    let private = Zeroizing::new(
        <[u8; KEY_LEN]>::try_from(plain.as_slice()).map_err(|_| unreadable(path, "the key inside has the wrong length"))?,
    );
    Ok(Some(StaticKeypair::from_private(*private)))
}

/// The key pair in `path`; a new one is made and saved when there is no file. A file that
/// can't be used is an error (see the module notes).
///
/// When another LinkFuse saves a key at the same moment, its key is kept and returned: a key
/// file is never replaced here.
pub fn load_or_create_key(path: &Path) -> io::Result<StaticKeypair> {
    match load_key(path)? {
        Some(pair) => Ok(pair),
        None => create_with(path, || {}),
    }
}

/// Makes a new key pair and saves it in `path`. An existing file is first renamed to
/// `<name>.old` (an older `.old` is replaced).
pub fn replace_key(path: &Path) -> io::Result<StaticKeypair> {
    replace_key_with(path, seal)
}

/// [`replace_key`] with the step that makes the new key and its file bytes given.
fn replace_key_with(path: &Path, seal: impl FnOnce() -> io::Result<(StaticKeypair, Vec<u8>)>) -> io::Result<StaticKeypair> {
    // The new key first: if it can't be made, the old file stays where it is.
    let (pair, file) = seal()?;
    if std::fs::symlink_metadata(path).is_ok() {
        let old = old_path(path);
        // A folder with the name `.old` is not going to go away: fail at once.
        let tries = if old.is_dir() { 1 } else { RENAME_TRIES };
        rename_to_old(path, &old, tries, RENAME_PAUSE, |from, to| std::fs::rename(from, to))?;
    }
    safe_write::write_atomic(path, &file)?;
    Ok(pair)
}

/// Renames the key file `path` to `old`, trying again after "access denied" (see
/// [`retry_denied`]). Renaming a fixed name is safe only while the folder is not a link, so that
/// is checked again before every try: a program that holds `.old` open to cause retries can't
/// swap the folder in that time. A link at the key's name is renamed itself, as `--new-key`
/// always did; a folder there stops the retries. `rename` is the last step (given for the tests).
fn rename_to_old(
    path: &Path,
    old: &Path,
    tries: u32,
    pause: std::time::Duration,
    mut rename: impl FnMut(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    retry_denied(tries, pause, || {
        if let Some(dir) = path.parent() {
            safe_write::check_folder(dir)?;
        }
        // A file or a link is renamed itself (a link's target is not touched). A folder in its
        // place won't go away: stop.
        if std::fs::symlink_metadata(path)?.is_dir() {
            return Err(io::Error::other(format!("{} is a folder, not a key file", path.display())));
        }
        rename(path, old)
    })
}

/// Tries of the rename to `.old`, and the pause between them (3 s in all). In a test run on a
/// busy PC the file stayed blocked for up to about 1.2 s.
const RENAME_TRIES: u32 = 30;
const RENAME_PAUSE: std::time::Duration = std::time::Duration::from_millis(100);

/// Runs `op`, and again after `pause` if Windows says "access denied" or "sharing violation", up
/// to `tries` times in all. A virus scanner or the search indexer can hold a file that was just
/// written or read for a moment (seen: up to about a second), and Windows then refuses to
/// replace or move it. Other errors are returned at once.
fn retry_denied(tries: u32, pause: std::time::Duration, mut op: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let mut left = tries.max(1);
    loop {
        left -= 1;
        match op() {
            Err(e) if is_busy(&e) && left > 0 => std::thread::sleep(pause),
            other => return other,
        }
    }
}

/// ERROR_SHARING_VIOLATION: another program has the file open without sharing it.
const ERROR_SHARING_VIOLATION: i32 = 32;

/// Whether `e` can be a file held by another program for a moment.
fn is_busy(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
}

/// A new key pair and the key file's bytes for it.
fn seal() -> io::Result<(StaticKeypair, Vec<u8>)> {
    let pair = StaticKeypair::try_generate().map_err(io::Error::other)?;
    let blob = secret::protect(pair.private_to_bytes().as_slice())?;
    Ok((pair, [HEADER.as_slice(), &blob].concat()))
}

/// A new key pair, saved in `path` only if nothing has that name; otherwise the key already
/// there is loaded and returned. `before_save` runs just before the file is put in place (for
/// the tests).
///
/// The file is written to a temp file of this process (`<name>.<pid>.tmp`), created new without
/// following a link, then given its real name with a hard link, which fails if the name exists
/// (also a link). So a key file that appeared in between is never replaced.
fn create_with(path: &Path, before_save: impl FnOnce()) -> io::Result<StaticKeypair> {
    let (pair, file) = seal()?;
    let Some(tmp) = pid_temp_path(path) else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a file path"));
    };
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
        safe_write::check_folder(dir)?;
    }
    // Left over from a crash, or planted. A link is removed, not the file it points to.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let written = safe_write::create_new(&tmp).and_then(|mut f| {
        io::Write::write_all(&mut f, &file)?;
        f.sync_all()
    });
    before_save();
    let linked = written.and_then(|()| std::fs::hard_link(&tmp, path).map_err(|e| link_error(path, e)));
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(pair),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // Another LinkFuse saved its key first: use that one.
            drop(pair);
            load_key(path)?.ok_or_else(|| io::Error::other("the tunnel key file appeared and vanished; try again"))
        }
        Err(e) => Err(e),
    }
}

/// This process's temp file for a new key: `<name>.<pid>.tmp` next to `path`. `None` when
/// `path` has no file name. (The uninstall script removes these names too.)
fn pid_temp_path(path: &Path) -> Option<PathBuf> {
    let mut name = path.file_name()?.to_os_string();
    name.push(format!(".{}.tmp", std::process::id()));
    Some(path.with_file_name(name))
}

/// The error for a hard link to `path` that failed. A drive that has no hard links (FAT32,
/// exFAT, some network drives) gets a clear text; other errors are kept as they are.
fn link_error(path: &Path, e: io::Error) -> io::Error {
    // ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED.
    let unsupported = e.kind() == io::ErrorKind::Unsupported || matches!(e.raw_os_error(), Some(1 | 50));
    if !unsupported {
        return e;
    }
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "can't save the tunnel key file {}: its drive can't make a hard link ({e}), which \
             LinkFuse needs to save the key safely. Keep %APPDATA% on an NTFS drive",
            path.display()
        ),
    )
}

/// `<name>.old` next to `path`.
pub fn old_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".old");
    PathBuf::from(name)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-tunnel-key-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn key_file_round_trips_in_a_temp_dir() {
        let dir = tmp_dir("round-trip");
        let path = dir.join("tunnel-key.bin");
        assert!(load_key(&path).expect("no file is fine").is_none());
        let made = load_or_create_key(&path).expect("created");
        let bytes = std::fs::read(&path).expect("file");
        assert!(bytes.starts_with(&HEADER));
        let private = made.private_to_bytes();
        assert!(!bytes.windows(KEY_LEN).any(|w| w == private.as_slice()), "the private key is in the file");
        let loaded = load_key(&path).expect("loads").expect("present");
        assert_eq!(loaded.public, made.public);
        assert_eq!(*loaded.private_to_bytes(), *private);
        // A second call loads the same key instead of making a new one.
        assert_eq!(load_or_create_key(&path).expect("loads").public, made.public);
        assert!(!safe_write::temp_path(&path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_key_file_is_an_error_not_replaced() {
        let dir = tmp_dir("damaged");
        let path = dir.join("tunnel-key.bin");
        let good = load_or_create_key(&path).expect("created");
        let original = std::fs::read(&path).expect("file");
        let mut flipped = original.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        let short_secret = [&HEADER[..], &secret::protect(&[1u8; 31]).expect("protect")].concat();
        let cases: [(&str, Vec<u8>); 7] = [
            ("empty", Vec::new()),
            ("bad magic", [b"XXXX\x01".as_slice(), &original[5..]].concat()),
            ("unknown version", [b"LFTK\x02".as_slice(), &original[5..]].concat()),
            ("header only", HEADER.to_vec()),
            ("changed byte", flipped),
            ("wrong length inside", short_secret),
            ("too large", vec![0u8; MAX_FILE as usize + 1]),
        ];
        for (what, bytes) in cases {
            std::fs::write(&path, &bytes).expect("write");
            let err = load_key(&path).expect_err(what);
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{what}: {err}");
            let text = err.to_string();
            assert!(text.contains("--new-key") && text.contains("did not replace"), "{what}: {text}");
            let err = load_or_create_key(&path).expect_err(what);
            assert!(err.to_string().contains("--new-key"), "{what}");
            // Not replaced.
            assert_eq!(std::fs::read(&path).expect("file"), bytes, "{what}");
        }
        assert!(!old_path(&path).exists());
        drop(good);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_key_replaces_and_keeps_old() {
        let dir = tmp_dir("replace");
        let path = dir.join("tunnel-key.bin");
        // With no file there is nothing to keep.
        let first = replace_key(&path).expect("new");
        assert!(!old_path(&path).exists());
        let first_file = std::fs::read(&path).expect("file");
        let second = replace_key(&path).expect("replaced");
        assert_ne!(first.public, second.public);
        assert_eq!(std::fs::read(old_path(&path)).expect("old kept"), first_file);
        assert_eq!(load_key(&path).expect("loads").expect("present").public, second.public);
        // A damaged file is replaced on request and kept as .old.
        std::fs::write(&path, b"junk").expect("write");
        let third = replace_key(&path).expect("replaced");
        assert_eq!(std::fs::read(old_path(&path)).expect("old kept"), b"junk");
        assert_eq!(load_key(&path).expect("loads").expect("present").public, third.public);
        assert_eq!(old_path(&path), dir.join("tunnel-key.bin.old"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_file_made_at_the_same_moment_is_kept() {
        let dir = tmp_dir("race");
        let path = dir.join("tunnel-key.bin");
        // Another LinkFuse saves its key after this one found no file, before it saves its own.
        let (other, other_file) = seal().expect("sealed");
        let got = create_with(&path, || std::fs::write(&path, &other_file).expect("other key")).expect("created");
        assert_eq!(got.public, other.public, "the key already saved is used");
        assert_eq!(std::fs::read(&path).expect("file"), other_file, "the file is not replaced");
        // No temp file is left behind.
        let left: Vec<_> = std::fs::read_dir(&dir).expect("dir").filter_map(|e| e.ok()).map(|e| e.file_name()).collect();
        assert_eq!(left, [std::ffi::OsString::from("tunnel-key.bin")], "{left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_keeps_the_old_file_when_the_new_key_cant_be_made() {
        let dir = tmp_dir("replace-fail");
        let path = dir.join("tunnel-key.bin");
        let first = load_or_create_key(&path).expect("created");
        let before = std::fs::read(&path).expect("file");
        let err = replace_key_with(&path, || Err(io::Error::other("encryption failed"))).expect_err("fails");
        assert!(err.to_string().contains("encryption failed"), "{err}");
        assert_eq!(std::fs::read(&path).expect("still there"), before);
        assert!(!old_path(&path).exists(), "nothing renamed");
        assert_eq!(load_key(&path).expect("loads").expect("present").public, first.public);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_of_the_loaded_key_hides_the_private_key() {
        let dir = tmp_dir("debug");
        let path = dir.join("tunnel-key.bin");
        let made = load_or_create_key(&path).expect("created");
        let loaded = load_key(&path).expect("loads");
        let shown = format!("{loaded:?} {made:#?}");
        let private = made.private_to_bytes();
        let hex: String = private.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!shown.contains(&hex), "{shown}");
        assert!(!shown.contains(&format!("{:?}", *private)), "{shown}");
        assert!(shown.contains(&made.public.to_base64()), "{shown}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, windows))]
mod extra_tests {
    use super::*;

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-tunnel-key-x-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// A test that cannot make a link skips, but fails in CI (GitHub Actions).
    fn skip_or_fail(why: &str) {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "in CI: {why}");
        eprintln!("skipped: {why}");
    }

    #[test]
    fn missing_file_and_missing_folder_are_none() {
        let dir = tmp_dir("missing");
        assert!(load_key(&dir.join("nope.bin")).expect("ok").is_none());
        assert!(load_key(&dir.join("no-folder").join("k.bin")).expect("ok").is_none());
        let p = dir.join("no-folder").join("k.bin");
        let made = load_or_create_key(&p).expect("created");
        assert_eq!(load_key(&p).expect("ok").expect("present").public, made.public);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn huge_and_boundary_sized_files_are_refused_unchanged() {
        let dir = tmp_dir("huge");
        let path = dir.join("tunnel-key.bin");
        for len in [MAX_FILE as usize + 1, 1_000_000, 5_000_000] {
            let bytes = vec![b'L'; len];
            std::fs::write(&path, &bytes).expect("write");
            let err = load_key(&path).expect_err("too large");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{len}: {err}");
            assert!(err.to_string().contains("too large"), "{err}");
            assert!(load_or_create_key(&path).is_err());
            assert_eq!(std::fs::metadata(&path).expect("meta").len() as usize, len, "not replaced");
        }
        // Exactly 4096 bytes: read, then fails to decrypt (not "too large").
        let mut exact = HEADER.to_vec();
        exact.resize(MAX_FILE as usize, 7);
        std::fs::write(&path, &exact).expect("write");
        let err = load_key(&path).expect_err("garbage");
        assert!(!err.to_string().contains("too large"), "{err}");
        assert_eq!(std::fs::read(&path).expect("file"), exact);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_cut_at_every_length_are_errors_and_untouched() {
        let dir = tmp_dir("short");
        let path = dir.join("tunnel-key.bin");
        let made = load_or_create_key(&path).expect("created");
        let good = std::fs::read(&path).expect("file");
        for n in 0..good.len() {
            std::fs::write(&path, &good[..n]).expect("write");
            let err = load_key(&path).expect_err("cut file");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "cut to {n}");
            assert_eq!(std::fs::read(&path).expect("file").len(), n, "replaced at {n}");
        }
        std::fs::write(&path, &good).expect("write");
        assert_eq!(load_key(&path).expect("ok").expect("present").public, made.public);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trailing_junk_after_the_blob_does_not_give_another_key() {
        let dir = tmp_dir("trail");
        let path = dir.join("tunnel-key.bin");
        let made = load_or_create_key(&path).expect("created");
        let mut bytes = std::fs::read(&path).expect("file");
        bytes.extend_from_slice(b"junk");
        std::fs::write(&path, &bytes).expect("write");
        match load_key(&path) {
            Ok(Some(k)) => assert_eq!(k.public, made.public),
            Ok(None) => panic!("file exists"),
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidData),
        }
        assert_eq!(std::fs::read(&path).expect("file"), bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_at_the_key_path_is_an_error() {
        let dir = tmp_dir("folder-at-path");
        let path = dir.join("tunnel-key.bin");
        std::fs::create_dir_all(&path).expect("mkdir");
        assert!(load_key(&path).is_err());
        assert!(load_or_create_key(&path).is_err());
        assert!(path.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_link_at_the_path_is_refused() {
        let dir = tmp_dir("filelink");
        let real = dir.join("real.bin");
        let path = dir.join("tunnel-key.bin");
        let made = load_or_create_key(&real).expect("created");
        let real_bytes = std::fs::read(&real).expect("file");
        if let Err(e) = std::os::windows::fs::symlink_file(&real, &path) {
            skip_or_fail(&format!("can't make a file link here ({e}); needs Developer Mode or admin"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert!(load_key(&path).is_err(), "a link was followed");
        assert!(load_or_create_key(&path).is_err(), "a link was followed");
        assert_eq!(std::fs::read(&real).expect("file"), real_bytes, "target changed");
        // --new-key moves the link itself aside; the target is not written through.
        let new = replace_key(&path).expect("replaced");
        assert_ne!(new.public, made.public);
        assert_eq!(std::fs::read(&real).expect("file"), real_bytes, "target changed");
        assert_eq!(load_key(&path).expect("ok").expect("present").public, new.public);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_junction_as_the_folder_is_refused_for_writes() {
        use std::os::windows::process::CommandExt;
        let dir = tmp_dir("junction");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).expect("mkdir");
        let link = dir.join("link");
        let made = std::process::Command::new(linkfuse_core::hardening::system_dir().join("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0800_0000)
            .status();
        if !matches!(made, Ok(s) if s.success()) {
            skip_or_fail(&format!("can't make a junction here ({made:?})"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let path = link.join("tunnel-key.bin");
        assert!(load_or_create_key(&path).is_err(), "created a key through a junction");
        assert!(replace_key(&path).is_err(), "created a key through a junction");
        assert!(!real.join("tunnel-key.bin").exists(), "a key was written in the target");
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_new_key_overwrites_old_and_keeps_the_previous_key() {
        let dir = tmp_dir("two-new-keys");
        let path = dir.join("tunnel-key.bin");
        let first = load_or_create_key(&path).expect("first");
        let second = replace_key(&path).expect("second");
        assert_eq!(load_key(&old_path(&path)).expect("ok").expect("present").public, first.public);
        let third = replace_key(&path).expect("third");
        assert_eq!(load_key(&old_path(&path)).expect("ok").expect("present").public, second.public);
        assert_eq!(load_key(&path).expect("ok").expect("present").public, third.public);
        assert!(!safe_write::temp_path(&path).exists());
        let all: Vec<_> = std::fs::read_dir(&dir).expect("dir").map(|e| e.expect("e").file_name()).collect();
        assert_eq!(all.len(), 2, "{all:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_denied_rename_is_tried_again_a_few_times_and_other_errors_are_not() {
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        let pause = std::time::Duration::ZERO;
        let mut calls = 0;
        let ok = retry_denied(5, pause, || {
            calls += 1;
            if calls < 3 { Err(denied()) } else { Ok(()) }
        });
        assert!(ok.is_ok() && calls == 3, "calls: {calls}");

        let mut calls = 0;
        let err = retry_denied(5, pause, || {
            calls += 1;
            Err(denied())
        });
        assert_eq!(err.expect_err("gives up").kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls, 5, "the last error comes back after the last try");

        let mut calls = 0;
        let err = retry_denied(5, pause, || {
            calls += 1;
            Err(io::Error::from(io::ErrorKind::NotFound))
        });
        assert_eq!(err.expect_err("fails").kind(), io::ErrorKind::NotFound);
        assert_eq!(calls, 1, "no retry for other errors");
    }

    #[test]
    fn a_sharing_violation_is_tried_again_too() {
        let mut calls = 0;
        let ok = retry_denied(5, std::time::Duration::ZERO, || {
            calls += 1;
            if calls < 2 { Err(io::Error::from_raw_os_error(32)) } else { Ok(()) }
        });
        assert!(ok.is_ok() && calls == 2, "calls: {calls}");
    }

    #[test]
    fn the_folder_and_the_key_file_are_checked_again_before_every_try() {
        let dir = tmp_dir("recheck");
        let path = dir.join("tunnel-key.bin");
        let old = old_path(&path);
        std::fs::write(&path, b"key").expect("write");

        // The first try is denied; before the second the key file becomes a folder: no more tries.
        let mut renames = 0;
        let err = rename_to_old(&path, &old, 5, std::time::Duration::ZERO, |_, _| {
            renames += 1;
            std::fs::remove_file(&path).expect("remove");
            std::fs::create_dir(&path).expect("folder in its place");
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .expect_err("stopped");
        assert_eq!(renames, 1, "the swapped name was not renamed: {err}");
        assert!(path.is_dir() && !old.exists());

        // A plain file is renamed, once.
        std::fs::remove_dir(&path).expect("rmdir");
        std::fs::write(&path, b"key").expect("write");
        let mut renames = 0;
        rename_to_old(&path, &old, 5, std::time::Duration::ZERO, |from, to| {
            renames += 1;
            std::fs::rename(from, to)
        })
        .expect("renamed");
        assert_eq!(renames, 1);
        assert!(old.is_file() && !path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_blocked_old_name_fails_before_the_key_is_lost() {
        let dir = tmp_dir("old-blocked");
        let path = dir.join("tunnel-key.bin");
        let first = load_or_create_key(&path).expect("first");
        std::fs::create_dir_all(old_path(&path)).expect("a folder named .old");
        assert!(replace_key(&path).is_err());
        assert_eq!(load_key(&path).expect("ok").expect("still there").public, first.public);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_planted_temp_link_does_not_write_its_target() {
        let dir = tmp_dir("tmplink");
        let path = dir.join("tunnel-key.bin");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"victim").expect("write");
        // Both temp names: this process's own (a new key) and the shared one (a replaced key).
        let pid_tmp = pid_temp_path(&path).expect("a file name");
        assert_eq!(pid_tmp, dir.join(format!("tunnel-key.bin.{}.tmp", std::process::id())));
        for tmp in [pid_tmp, safe_write::temp_path(&path)] {
            if let Err(e) = std::os::windows::fs::symlink_file(&victim, tmp) {
                skip_or_fail(&format!("can't make a file link here ({e}); needs Developer Mode or admin"));
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
        }
        let made = load_or_create_key(&path).expect("created");
        assert_eq!(std::fs::read(&victim).expect("read"), b"victim");
        assert_eq!(load_key(&path).expect("ok").expect("present").public, made.public);
        let replaced = replace_key(&path).expect("replaced");
        assert_eq!(std::fs::read(&victim).expect("read"), b"victim");
        assert_eq!(load_key(&path).expect("ok").expect("present").public, replaced.public);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_drive_without_hard_links_gets_a_clear_error() {
        let path = Path::new(r"C:\Users\someone\AppData\Roaming\LinkFuse\tunnel-key.bin");
        // ERROR_INVALID_FUNCTION (FAT32, exFAT) and ERROR_NOT_SUPPORTED (some network drives).
        for code in [1, 50] {
            let e = link_error(path, io::Error::from_raw_os_error(code));
            let text = e.to_string();
            assert!(text.contains("hard link") && text.contains("NTFS"), "{text}");
            assert!(text.contains("tunnel-key.bin"), "{text}");
        }
        // Other errors keep their kind; "already exists" is how a key saved at the same moment
        // is noticed.
        let e = link_error(path, io::Error::from(io::ErrorKind::AlreadyExists));
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        let e = link_error(path, io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn keys_differ_between_files_and_reload_the_same() {
        let dir = tmp_dir("same");
        let a = dir.join("a.bin");
        let b = dir.join("b.bin");
        let ka = load_or_create_key(&a).expect("a");
        let kb = load_or_create_key(&b).expect("b");
        assert_ne!(ka.public, kb.public);
        assert_ne!(std::fs::read(&a).expect("a"), std::fs::read(&b).expect("b"));
        for _ in 0..3 {
            assert_eq!(load_key(&a).expect("ok").expect("present").public, ka.public);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_never_shows_the_private_key_in_any_form() {
        let dir = tmp_dir("debug2");
        let path = dir.join("tunnel-key.bin");
        let made = load_or_create_key(&path).expect("created");
        let loaded = load_key(&path).expect("ok").expect("present");
        let shown = format!("{made:?}|{made:#?}|{loaded:?}|{loaded:#?}|{:?}", load_key(&path));
        let private = loaded.private_to_bytes();
        let hex: String = private.iter().map(|b| format!("{b:02x}")).collect();
        for form in [
            loaded.private_to_base64().to_string(),
            hex.clone(),
            hex.to_uppercase(),
            format!("{:?}", *private),
        ] {
            assert!(!shown.contains(&form), "private key form {form} in {shown}");
        }
        assert!(shown.contains("<hidden>"), "{shown}");
        std::fs::write(&path, b"LFTK\x01junk").expect("write");
        let err = load_key(&path).expect_err("damaged").to_string();
        assert!(!err.contains(&hex), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, windows))]
mod junction_at_path_tests {
    use super::*;
    use std::os::windows::process::CommandExt;

    #[test]
    fn a_junction_at_the_key_path_is_refused_not_followed() {
        let dir = std::env::temp_dir().join(format!("linkfuse-tunnel-key-jp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let real = dir.join("real");
        std::fs::create_dir_all(&real).expect("mkdir");
        let path = dir.join("tunnel-key.bin");
        let made = std::process::Command::new(linkfuse_core::hardening::system_dir().join("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&path)
            .arg(&real)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0800_0000)
            .status();
        if !matches!(made, Ok(s) if s.success()) {
            assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "in CI: no junction");
            eprintln!("skipped: no junction");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert!(load_key(&path).is_err());
        assert!(load_or_create_key(&path).is_err());
        assert!(std::fs::read_dir(&real).expect("dir").next().is_none(), "something was written in the target");
        let _ = std::fs::remove_dir(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Task 16a (tester): the per-PID temp name and the hard-link error.
#[cfg(test)]
mod pid_temp_tests {
    use super::*;

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-tunnel-key-t16a-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn the_pid_temp_name_sits_next_to_the_key_and_has_digits_only() {
        let p = pid_temp_path(Path::new(r"C:\a\b\tunnel-key.bin")).expect("name");
        let name = p.file_name().and_then(|n| n.to_str()).expect("utf8").to_string();
        assert_eq!(p.parent(), Some(Path::new(r"C:\a\b")));
        // The uninstall script matches `^tunnel-key\.bin\.[0-9]+\.tmp$`.
        let digits = name.strip_prefix("tunnel-key.bin.").and_then(|r| r.strip_suffix(".tmp")).expect(&name);
        assert!(!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()), "{name}");
        assert_eq!(digits, std::process::id().to_string());
        // Never the shared temp name or the old name.
        assert_ne!(p, safe_write::temp_path(Path::new(r"C:\a\b\tunnel-key.bin")));
        assert_ne!(p, old_path(Path::new(r"C:\a\b\tunnel-key.bin")));
    }

    #[test]
    fn a_path_without_a_file_name_has_no_temp_name() {
        assert!(pid_temp_path(Path::new(r"C:\")).is_none());
        assert!(pid_temp_path(Path::new("..")).is_none());
        assert!(pid_temp_path(Path::new("")).is_none());
    }

    #[test]
    fn the_hard_link_error_names_the_cause_and_other_codes_pass_through() {
        let path = Path::new(r"D:\LinkFuse\tunnel-key.bin");
        let e = link_error(path, io::Error::from(io::ErrorKind::Unsupported));
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        let text = e.to_string();
        assert!(text.contains(r"D:\LinkFuse\tunnel-key.bin") && text.contains("NTFS") && text.contains("%APPDATA%"), "{text}");
        // The underlying Windows text is kept in the message.
        let e = link_error(path, io::Error::from_raw_os_error(1));
        assert!(e.to_string().contains(&io::Error::from_raw_os_error(1).to_string()), "{e}");
        // Access denied (5), sharing violation (32), already exists (183), disk full (112): kept as they are.
        for code in [5, 32, 112, 183] {
            let e = link_error(path, io::Error::from_raw_os_error(code));
            assert_eq!(e.raw_os_error(), Some(code), "{e}");
            assert!(!e.to_string().contains("NTFS"), "{e}");
        }
    }

    #[test]
    fn a_new_key_leaves_no_temp_file_and_replaces_a_stale_one_from_a_crash() {
        let dir = tmp_dir("stale");
        let path = dir.join("tunnel-key.bin");
        // A leftover of this PID (a plain file, as a crash leaves it).
        let stale = pid_temp_path(&path).expect("name");
        std::fs::write(&stale, b"junk from a crash").expect("write");
        let made = load_or_create_key(&path).expect("created");
        assert_eq!(load_key(&path).expect("ok").expect("present").public, made.public);
        let names: Vec<_> = std::fs::read_dir(&dir).expect("dir").map(|e| e.expect("e").file_name()).collect();
        assert_eq!(names, ["tunnel-key.bin"], "no temp file stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_at_the_temp_name_fails_without_a_key_or_a_removed_folder() {
        let dir = tmp_dir("tmpdir");
        let path = dir.join("tunnel-key.bin");
        let tmp = pid_temp_path(&path).expect("name");
        std::fs::create_dir_all(&tmp).expect("folder at the temp name");
        assert!(load_or_create_key(&path).is_err());
        assert!(!path.exists(), "no key was made");
        assert!(tmp.is_dir(), "the folder stays");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
