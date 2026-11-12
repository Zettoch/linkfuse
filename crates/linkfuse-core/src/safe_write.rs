//! Writing and reading LinkFuse's own files in folders that any program running as you can change.
//!
//! LinkFuse runs as administrator but keeps its settings and data use in `%APPDATA%\LinkFuse`
//! and its logs in `%LOCALAPPDATA%\LinkFuse`. A program running as you could put a link in such a
//! folder, at the name LinkFuse writes to, and so make LinkFuse write over another file.
//! Redirection Guard (see [`crate::hardening`]) stops junctions, not file symbolic links, which
//! you can make without administrator rights in Developer Mode. So [`write_atomic`] never follows
//! a link:
//!
//! - It refuses a folder that is itself a link (or another reparse point).
//! - It removes an old `<name>.tmp` first. Removing a link removes the link, not its target.
//! - It creates `<name>.tmp` as a new file, without following a link that appears in between.
//! - It renames the temp file onto the target. A link at the target is replaced, not followed.
//!
//! [`read_bounded`] reads such a file with a size limit and refuses a link. [`create_new`] and
//! [`open_no_follow`] are for files that stay open (the log, the single-instance lock).

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link itself, never the file it points to.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// `FILE_ATTRIBUTE_REPARSE_POINT`: links, junctions and other reparse points.
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// `<name>.tmp` next to `path`.
pub fn temp_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Write `bytes` to `path` atomically: a crash leaves the old file or the new one, never half of
/// one. The folder is created if missing. Links are never followed (see the module notes).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if path.file_name().is_none() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a file path"));
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
        check_folder(dir)?;
    }
    let tmp = temp_path(path);
    // Left over from a crash, or planted. A link is removed, not the file it points to.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut file = create_new(&tmp)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    // On disk before the rename, so a power cut can't leave an empty file in its place.
    let result = written.and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Create `path` as a new file, open for writing. Fails if anything has that name, including a
/// link. The caller checks the folder first (see [`check_folder`]).
pub fn create_new(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // Without this flag Windows would follow a link that appeared since the caller removed the
    // name (to a missing target, `create_new` would make the target). Elsewhere `create_new`
    // (O_EXCL) already never follows a link.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, FILE_FLAG_OPEN_REPARSE_POINT);
    options.open(path)
}

/// Open `path` with `options` without following a link: a link (or another reparse point) at
/// that name is opened as itself, found, and refused with an error. With `create(true)`, a link
/// to a missing file doesn't make that file.
///
/// A hard link is an ordinary second name of a file, so it is opened like any file. Callers that
/// write must not change what is already in the file (use [`write_atomic`] for that).
pub fn open_no_follow(path: &Path, options: &OpenOptions) -> io::Result<File> {
    let mut options = options.clone();
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, FILE_FLAG_OPEN_REPARSE_POINT);
    #[cfg(not(windows))]
    let _ = &mut options;
    let file = options.open(path)?;
    // Checked on the open file, so nothing can swap the name in between.
    if is_reparse(&file.metadata()?) {
        return Err(io::Error::other(format!("{} is a link; LinkFuse does not open files through links", path.display())));
    }
    Ok(file)
}

/// Read the whole file at `path`, refusing a link (see [`open_no_follow`]) and a file larger
/// than `max` bytes (`ErrorKind::FileTooLarge`). A missing file is `ErrorKind::NotFound`.
pub fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let file = open_no_follow(path, OpenOptions::new().read(true))?;
    // Bounded read: the file may be large, or grow while it is read.
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("{} is larger than {max} bytes", path.display()),
        ));
    }
    Ok(bytes)
}

/// An error if `dir` is a link, a junction or another reparse point, or not a folder.
pub fn check_folder(dir: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    if is_reparse(&meta) {
        return Err(io::Error::other(format!("{} is a link; LinkFuse does not write through links", dir.display())));
    }
    if !meta.is_dir() {
        return Err(io::Error::other(format!("{} is not a folder", dir.display())));
    }
    Ok(())
}

/// Whether the name `path` itself is a link, a junction or another reparse point (not followed).
/// False if there is nothing at `path`.
pub fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| is_reparse(&m))
}

/// Whether `meta` (of a name, not followed) is a link, a junction or another reparse point.
fn is_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    let reparse = std::os::windows::fs::MetadataExt::file_attributes(meta) & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    #[cfg(not(windows))]
    let reparse = false;
    meta.file_type().is_symlink() || reparse
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A test that can't make a link skips, but fails in CI (GitHub Actions), where links can be made.
    pub(crate) fn skip_or_fail(why: &str) {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "in CI: {why}");
        eprintln!("skipped: {why}");
    }

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-safe-write-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn writes_and_replaces_a_file() {
        let dir = tmp_dir("normal");
        let p = dir.join("sub").join("a.toml");
        write_atomic(&p, b"one").expect("write");
        assert_eq!(std::fs::read(&p).expect("read"), b"one");
        write_atomic(&p, b"two").expect("write again");
        assert_eq!(std::fs::read(&p).expect("read"), b"two");
        assert!(!temp_path(&p).exists(), "temp file renamed away");
        assert!(temp_path(&p).ends_with("a.toml.tmp"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stale_temp_file_is_replaced() {
        let dir = tmp_dir("stale");
        let p = dir.join("a.toml");
        std::fs::write(temp_path(&p), b"left over from a crash, and longer than the new text").expect("write");
        write_atomic(&p, b"new").expect("write");
        assert_eq!(std::fs::read(&p).expect("read"), b"new");
        assert!(!temp_path(&p).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_at_the_temp_name_is_an_error_and_the_file_is_kept() {
        let dir = tmp_dir("tmpdir");
        let p = dir.join("a.toml");
        std::fs::write(&p, b"old").expect("write");
        std::fs::create_dir_all(temp_path(&p)).expect("mkdir");
        assert!(write_atomic(&p, b"new").is_err());
        assert_eq!(std::fs::read(&p).expect("read"), b"old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_planted_hard_link_does_not_write_its_target() {
        // Hard links need no special rights. A link at the temp name or at the target itself
        // must not pass the write on to the other name.
        let dir = tmp_dir("hardlink");
        let p = dir.join("a.toml");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"victim").expect("write");
        std::fs::hard_link(&victim, temp_path(&p)).expect("hard link at the temp name");
        write_atomic(&p, b"new").expect("write");
        assert_eq!(std::fs::read(&victim).expect("read"), b"victim");
        assert_eq!(std::fs::read(&p).expect("read"), b"new");

        let q = dir.join("b.toml");
        std::fs::hard_link(&victim, &q).expect("hard link at the target");
        write_atomic(&q, b"other").expect("write");
        assert_eq!(std::fs::read(&victim).expect("read"), b"victim", "the name is replaced, not written through");
        assert_eq!(std::fs::read(&q).expect("read"), b"other");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Make a junction at `link` to the folder `real`, for tests. A junction needs no special
    /// rights; Windows' own `mklink` makes one. Says so and returns false if it can't.
    #[cfg(windows)]
    pub(crate) fn make_junction(link: &Path, real: &Path) -> bool {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let made = std::process::Command::new(crate::hardening::system_dir().join("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(real)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let ok = matches!(made, Ok(s) if s.success());
        if !ok {
            skip_or_fail(&format!("can't make a junction here ({made:?})"));
        }
        ok
    }

    #[cfg(windows)]
    #[test]
    fn a_junction_folder_is_refused() {
        let dir = tmp_dir("junction");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).expect("mkdir");
        let link = dir.join("link");
        if !make_junction(&link, &real) {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert!(write_atomic(&link.join("a.toml"), b"new").is_err());
        assert!(!real.join("a.toml").exists() && !real.join("a.toml.tmp").exists(), "nothing written");
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_planted_temp_link_does_not_write_its_target() {
        let dir = tmp_dir("tmplink");
        let p = dir.join("a.toml");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"victim").expect("write");
        if let Err(e) = std::os::windows::fs::symlink_file(&victim, temp_path(&p)) {
            skip_or_fail(&format!("can't make a file link here ({e}); needs Developer Mode or admin"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        write_atomic(&p, b"new").expect("write");
        assert_eq!(std::fs::read(&victim).expect("read"), b"victim", "the link's target is unchanged");
        assert_eq!(std::fs::read(&p).expect("read"), b"new");
        assert!(!std::fs::symlink_metadata(&p).expect("meta").file_type().is_symlink());

        // A link to a file that doesn't exist yet: the target is not created.
        let missing = dir.join("missing.txt");
        std::os::windows::fs::symlink_file(&missing, temp_path(&p)).expect("second link");
        write_atomic(&p, b"newer").expect("write");
        assert!(!missing.exists(), "the link's target was not created");
        assert_eq!(std::fs::read(&p).expect("read"), b"newer");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_linked_folder_is_refused() {
        let dir = tmp_dir("dirlink");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).expect("mkdir");
        let link = dir.join("link");
        if let Err(e) = std::os::windows::fs::symlink_dir(&real, &link) {
            skip_or_fail(&format!("can't make a folder link here ({e}); needs Developer Mode or admin"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert!(write_atomic(&link.join("a.toml"), b"new").is_err());
        assert!(!real.join("a.toml").exists() && !real.join("a.toml.tmp").exists(), "nothing written");
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_bounded_reads_up_to_the_limit() {
        let dir = tmp_dir("read");
        let p = dir.join("a.toml");
        assert_eq!(read_bounded(&p, 10).expect_err("missing").kind(), io::ErrorKind::NotFound);
        std::fs::write(&p, b"0123456789").expect("write");
        assert_eq!(read_bounded(&p, 10).expect("read"), b"0123456789");
        assert_eq!(read_bounded(&p, 9).expect_err("too large").kind(), io::ErrorKind::FileTooLarge);
        assert!(read_bounded(&dir, 10).is_err(), "a folder is not read");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_new_refuses_a_name_that_is_taken() {
        let dir = tmp_dir("create-new");
        let p = dir.join("a.log");
        create_new(&p).expect("create").write_all(b"one").expect("write");
        assert!(create_new(&p).is_err());
        assert_eq!(std::fs::read(&p).expect("read"), b"one", "the file is unchanged");
        assert!(check_folder(&dir).is_ok());
        assert!(check_folder(&p).is_err(), "a file is not a folder");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_file_link_is_not_read_or_opened() {
        let dir = tmp_dir("readlink");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"secret").expect("write");
        let p = dir.join("a.toml");
        if let Err(e) = std::os::windows::fs::symlink_file(&victim, &p) {
            skip_or_fail(&format!("can't make a file link here ({e}); needs Developer Mode or admin"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert!(read_bounded(&p, 1024).is_err(), "a link is refused");
        let mut lock = OpenOptions::new();
        lock.create(true).truncate(false).write(true);
        assert!(open_no_follow(&p, &lock).is_err());
        assert_eq!(std::fs::read(&victim).expect("read"), b"secret");

        // A link to a missing file: opening with `create` doesn't make the file.
        let missing = dir.join("missing.txt");
        let q = dir.join("b.lock");
        std::os::windows::fs::symlink_file(&missing, &q).expect("second link");
        assert!(open_no_follow(&q, &lock).is_err());
        assert!(!missing.exists(), "the link's target was not created");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
