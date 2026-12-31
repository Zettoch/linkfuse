//! The pairing record: the tunnel's server address and server key, kept where only
//! administrators can write.
//!
//! `linkfuse.toml` can be changed by any program that runs as the user. Such a program could
//! point the tunnel (run by the elevated window) at another server. So the pairing is also kept
//! in `HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse\Pairing` ([`RegistryStore`]), one record per config
//! file, written only when the user pairs or confirms a pairing as administrator. Each start of
//! the tunnel compares the config with the record ([`check`]). A missing record counts as a
//! mismatch too: otherwise such a program could pair a PC that has no record yet.
//!
//! Each record also keeps the Windows user it was written for (the user's SID). Such a program
//! could copy `%APPDATA%\LinkFuse` elsewhere and point `APPDATA` there: the copy has no record.
//! When this user has a record for another config file, the check says so
//! ([`PairingCheck::OtherFile`]), and confirming the copy is refused: only pairing again works.
//! When Windows can't say who the user is, a config file without a record can't be checked,
//! and no record is saved: both are errors ([`UNKNOWN_USER_TEXT`]), so the tunnel stays off.
//!
//! The engine reads the record through a [`PairingStore`], so tests use a [`MemoryStore`] and
//! never touch the real registry.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use linkfuse_core::config::TunnelConfig;
use linkfuse_wire::keys::PublicKey;

/// Why the tunnel stays off when the config's pairing has no record yet (as after an update
/// from 0.6). Console wording; the window says where to confirm.
pub const MISSING_TEXT: &str =
    "the pairing isn't confirmed yet. Run `linkfuse server confirm`, or pair again with `linkfuse server pair`";

/// Why the tunnel stays off when the config's pairing differs from the record.
pub const CHANGED_TEXT: &str = "the pairing was changed outside LinkFuse. Pair again";

/// How every text about [`PairingCheck::OtherFile`] starts.
pub const OTHER_FILE_LEAD: &str = "LinkFuse has a confirmed pairing for another settings file";

/// Why the tunnel stays off when the config file has no record but this Windows user has one
/// for the config file at `other`. Console wording, as [`MISSING_TEXT`].
pub fn other_file_text(other: &Path) -> String {
    format!(
        "{OTHER_FILE_LEAD} ({}). Don't confirm this one unless you moved your settings. If you did, pair again \
         with `linkfuse server pair`",
        other.display()
    )
}

/// Why a pairing record can't be checked or saved when Windows can't say who this user is
/// (`whoami` failed, or its answer wasn't understood).
pub const UNKNOWN_USER_TEXT: &str = "the Windows user couldn't be found";

/// What to tell the user when the Windows user couldn't be found. Pairing again does not help:
/// no record is saved until the user is found.
pub const UNKNOWN_USER_ADVICE: &str =
    "LinkFuse couldn't find your Windows user. Try again later or restart LinkFuse.";

/// [`UNKNOWN_USER_ADVICE`] when `why` (an error's text) says the Windows user couldn't be found.
pub fn unknown_user_advice(why: &str) -> Option<&'static str> {
    why.contains(UNKNOWN_USER_TEXT).then_some(UNKNOWN_USER_ADVICE)
}

/// The error for a check that needs this Windows user while it isn't known.
fn unknown_user() -> io::Error {
    io::Error::other(UNKNOWN_USER_TEXT)
}

/// The error for a record that would be saved without this Windows user.
fn unsaved_without_user() -> io::Error {
    io::Error::other(format!("{UNKNOWN_USER_TEXT}, and a pairing record is only saved with it"))
}

/// A pairing as the record keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingRecord {
    pub server: SocketAddr,
    pub server_key: PublicKey,
}

impl PairingRecord {
    /// The pairing in `cfg`; `None` when it has no server, no server key, or a key that isn't
    /// valid.
    pub fn from_config(cfg: &TunnelConfig) -> Option<PairingRecord> {
        let server = cfg.server?;
        let server_key = PublicKey::from_base64(cfg.server_key.as_deref()?).ok()?;
        Some(PairingRecord { server, server_key })
    }
}

/// Where pairing records are kept, one per config file, each with the Windows user it was
/// written for.
pub trait PairingStore: Send + Sync {
    /// The record for the config file at `config`; `None` when there is none.
    fn read(&self, config: &Path) -> io::Result<Option<PairingRecord>>;
    /// Keeps `record` for the config file at `config`, for this Windows user (replaces an older
    /// one). An error when this user isn't known: a record is never saved without it. After any
    /// other error the record may be damaged: then `read` is an error until a write succeeds.
    fn write(&self, config: &Path, record: &PairingRecord) -> io::Result<()>;
    /// The config file of a record this Windows user has for another config file than
    /// `config`; `None` when there is none. A record without a user (written by a 0.7 build
    /// before records had one) is no one's. An error ([`UNKNOWN_USER_TEXT`]) when this user
    /// isn't known: then LinkFuse can't tell whether the settings were copied (fail closed).
    fn other_file(&self, config: &Path) -> io::Result<Option<PathBuf>>;
}

/// How the config's pairing compares with the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingCheck {
    /// The same server address and server key.
    Confirmed,
    /// There is no record.
    Missing,
    /// There is no record for this config file, but this Windows user has one for the config
    /// file at `path`. The settings may have been copied by another program: never confirmed,
    /// only paired again (see the module notes).
    OtherFile { path: PathBuf },
    /// The record has another server or key (or the config's pairing isn't complete).
    Changed,
}

/// Compares the config's pairing with `record`: the parsed address and key bytes, not their
/// text, so `1.2.3.4` and `1.2.3.4:443` are the same server. Never [`PairingCheck::OtherFile`]
/// (see [`look_up`]).
pub fn check(cfg: &TunnelConfig, record: Option<&PairingRecord>) -> PairingCheck {
    let Some(record) = record else {
        return PairingCheck::Missing;
    };
    match PairingRecord::from_config(cfg) {
        Some(own) if own == *record => PairingCheck::Confirmed,
        _ => PairingCheck::Changed,
    }
}

/// Reads the record for the config file at `config` from `store` and compares it with the
/// config's pairing `cfg` (see [`check`]). Without a record, a record this Windows user has
/// for another config file makes it [`PairingCheck::OtherFile`]. Also returns the record.
pub fn look_up(
    store: &dyn PairingStore,
    config: &Path,
    cfg: &TunnelConfig,
) -> io::Result<(PairingCheck, Option<PairingRecord>)> {
    let record = store.read(config)?;
    let found = match check(cfg, record.as_ref()) {
        PairingCheck::Missing => match store.other_file(config)? {
            Some(path) => PairingCheck::OtherFile { path },
            None => PairingCheck::Missing,
        },
        other => other,
    };
    Ok((found, record))
}

/// Whether two SIDs are the same user (Windows writes them in capitals; case is ignored).
fn same_user(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The record's name for the config file at `config`: lower-case hex of the BLAKE2s-128 hash
/// of the file's full path in lower case. Windows paths ignore case, so `C:\Users\A` and
/// `c:\users\a` get the same name. The path already differs per Windows user, so each user
/// (and each test setup with temp folders) has its own record.
///
/// Only the text is compared, so names and files don't always match one to one (audit 4, I2).
/// Rust's Unicode lower case is not quite NTFS's own case rules (a few letters differ), so two
/// files can share a name, or one file can have two. A short 8.3 name, a `\\?\` path or an
/// administrative share also spell the same file in other ways. The worst this does: a record
/// looks missing ([`PairingCheck::Missing`] or [`PairingCheck::OtherFile`], so the tunnel stays
/// off), or, for two files that share a name, one file's pairing looks "changed outside
/// LinkFuse" ([`PairingCheck::Changed`], tunnel off) or is confirmed by the very server and key
/// the user confirmed for the other. Pairing or confirming one of them then replaces the other's
/// record. It never confirms another server: a record only confirms the exact server and key it
/// holds.
pub fn record_name(config: &Path) -> String {
    use blake2::Digest;
    use blake2::digest::consts::U16;

    let full = std::path::absolute(config).unwrap_or_else(|_| config.to_path_buf());
    let text = full.to_string_lossy().to_lowercase();
    let hash = blake2::Blake2s::<U16>::digest(text.as_bytes());
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// A record as a [`MemoryStore`] keeps it.
#[derive(Debug, Clone)]
struct Kept {
    record: PairingRecord,
    /// The config file's full path.
    config: PathBuf,
    /// The Windows user it was written for; `None`: no one's.
    user: Option<String>,
}

/// The Windows user of a [`MemoryStore::new`] store: a made-up SID.
pub const TEST_USER: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

/// Records in memory, by [`record_name`]: for tests, and where there is no registry.
#[derive(Debug)]
pub struct MemoryStore {
    /// The Windows user records are written for; `None`: not known.
    user: Option<String>,
    records: Mutex<BTreeMap<String, Kept>>,
}

impl Default for MemoryStore {
    fn default() -> MemoryStore {
        MemoryStore::new()
    }
}

impl MemoryStore {
    /// A store whose records are written for the made-up Windows user [`TEST_USER`].
    pub fn new() -> MemoryStore {
        MemoryStore::for_user(TEST_USER)
    }

    /// A store whose records are written for the Windows user `sid`.
    pub fn for_user(sid: &str) -> MemoryStore {
        MemoryStore { user: Some(sid.to_string()), records: Mutex::default() }
    }

    /// A store that can't find out the Windows user, as when `whoami` fails: like
    /// [`RegistryStore`], it can't tell whether the settings were copied, and saves nothing.
    pub fn unknown_user() -> MemoryStore {
        MemoryStore { user: None, records: Mutex::default() }
    }

    /// Keeps `record` for the config file at `config` as written for the Windows user `user`
    /// (`None`: as a 0.7 build before records had a user wrote it). For tests.
    pub fn write_as(&self, config: &Path, record: &PairingRecord, user: Option<&str>) {
        let full = std::path::absolute(config).unwrap_or_else(|_| config.to_path_buf());
        let kept = Kept { record: *record, config: full, user: user.map(str::to_string) };
        self.records.lock().unwrap_or_else(PoisonError::into_inner).insert(record_name(config), kept);
    }
}

impl PairingStore for MemoryStore {
    fn read(&self, config: &Path) -> io::Result<Option<PairingRecord>> {
        let records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(records.get(&record_name(config)).map(|k| k.record))
    }

    fn write(&self, config: &Path, record: &PairingRecord) -> io::Result<()> {
        let user = self.user.as_deref().ok_or_else(unsaved_without_user)?;
        self.write_as(config, record, Some(user));
        Ok(())
    }

    fn other_file(&self, config: &Path) -> io::Result<Option<PathBuf>> {
        let user = self.user.as_deref().ok_or_else(unknown_user)?;
        let own = record_name(config);
        let records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        let other = records
            .iter()
            .find(|(name, k)| **name != own && k.user.as_deref().is_some_and(|u| same_user(u, user)))
            .map(|(_, k)| k.config.clone());
        Ok(other)
    }
}

/// The registry key under `HKEY_LOCAL_MACHINE` that holds the records, one subkey each.
pub const REGISTRY_KEY: &str = r"SOFTWARE\LinkFuse\Pairing";

/// The most records [`RegistryStore::other_file`] looks at.
#[cfg(windows)]
const MAX_RECORDS: usize = 1024;

/// Records in `HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse\Pairing\<record name>` (see
/// [`record_name`]), with the values `Config` (the config file's full path), `Server`
/// (`ip:port`), `ServerKey` (base64) and `User` (the Windows user's SID, from
/// `linkfuse_core::hardening::current_user_sid`). Only administrators can write there; anyone
/// can read. Tests never touch the real registry or run `whoami`: the cases that fail before
/// the registry is opened are tested with a made-up user lookup
/// ([`RegistryStore::with_lookup`]), and how a record is written and read with a key in memory.
#[cfg(windows)]
#[derive(Debug)]
pub struct RegistryStore {
    user: UserSid,
}

#[cfg(windows)]
impl Default for RegistryStore {
    fn default() -> RegistryStore {
        RegistryStore::with_lookup(linkfuse_core::hardening::current_user_sid)
    }
}

#[cfg(windows)]
impl RegistryStore {
    /// A store that finds out the Windows user with `lookup` (`None`: it can't). The real one
    /// is [`linkfuse_core::hardening::current_user_sid`]. The window passes its own, which
    /// reads the answer of a `whoami` it ran on another thread: then the store never runs
    /// `whoami` on the window's thread.
    pub fn with_lookup(lookup: impl Fn() -> Option<String> + Send + Sync + 'static) -> RegistryStore {
        RegistryStore { user: UserSid { lookup: Box::new(lookup), sid: std::sync::OnceLock::new() } }
    }

    fn path(config: &Path) -> String {
        format!(r"{REGISTRY_KEY}\{}", record_name(config))
    }
}

/// This Windows user's SID, asked the first time it is needed (never when the store is made, so
/// tests that only make a store never run `whoami`). Only an answer is kept: when Windows
/// can't tell, it is asked again the next time.
#[cfg(windows)]
struct UserSid {
    lookup: Box<dyn Fn() -> Option<String> + Send + Sync>,
    sid: std::sync::OnceLock<String>,
}

#[cfg(windows)]
impl std::fmt::Debug for UserSid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserSid").field("sid", &self.sid).finish_non_exhaustive()
    }
}

#[cfg(windows)]
impl UserSid {
    fn get(&self) -> io::Result<&str> {
        if let Some(sid) = self.sid.get() {
            return Ok(sid);
        }
        let sid = (self.lookup)().ok_or_else(unknown_user)?;
        Ok(self.sid.get_or_init(|| sid))
    }
}

/// A registry result as an `io::Result`, with the Win32 code so the error's kind is right
/// (`NotFound`, `PermissionDenied`).
#[cfg(windows)]
pub(crate) fn reg<T>(r: windows_registry::Result<T>) -> io::Result<T> {
    r.map_err(|e| {
        let code = e.code().0 as u32;
        if code & 0xFFFF_0000 == 0x8007_0000 {
            io::Error::from_raw_os_error((code & 0xFFFF) as i32)
        } else {
            io::Error::other(e)
        }
    })
}

/// The error for a record whose `what` is missing, isn't text or doesn't parse, with the way out.
#[cfg(windows)]
fn damaged(what: &str) -> io::Error {
    let text = format!("the pairing record's {what} is damaged; pairing again replaces it");
    io::Error::new(io::ErrorKind::InvalidData, text)
}

/// A record's key: the few things [`write_record`] and [`read_record`] do with its values. The
/// tests have one in memory.
#[cfg(windows)]
trait RecordKey {
    fn get(&self, name: &str) -> io::Result<String>;
    fn set(&self, name: &str, value: &str) -> io::Result<()>;
    fn remove(&self, name: &str) -> io::Result<()>;
}

#[cfg(windows)]
impl RecordKey for windows_registry::Key {
    fn get(&self, name: &str) -> io::Result<String> {
        reg(self.get_string(name))
    }

    fn set(&self, name: &str, value: &str) -> io::Result<()> {
        reg(self.set_string(name, value))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        reg(self.remove_value(name))
    }
}

/// Writes `record` in `key`, for the config file at `config` and the Windows user `user`.
/// `Server` marks the record as whole: it goes first and comes back last. A write that breaks
/// off in between leaves a record without it, which [`read_record`] calls damaged, so the tunnel
/// stays off. It never reads as the older record or as a mix of the two. An error stops the
/// write at once, and nothing is put back.
///
/// Two writes at the same time can leave a mix of two pairings. That is safe: the user confirmed
/// both, and a server without the private half of the key can't answer.
#[cfg(windows)]
fn write_record(key: &impl RecordKey, config: &Path, record: &PairingRecord, user: &str) -> io::Result<()> {
    let full = std::path::absolute(config).unwrap_or_else(|_| config.to_path_buf());
    match key.remove("Server") {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    key.set("Config", &full.to_string_lossy())?;
    key.set("ServerKey", &record.server_key.to_base64())?;
    key.set("User", user)?;
    key.set("Server", &record.server.to_string())
}

/// The errors `Key::get_string` gives for a value that isn't text (`ERROR_INVALID_DATA`), and for
/// text that isn't valid UTF-16 (`ERROR_NO_UNICODE_TRANSLATION`).
#[cfg(windows)]
const NOT_TEXT: [i32; 2] = [13, 1113];

/// The record in `key`. A value that is missing, isn't text or doesn't parse is damaged:
/// LinkFuse didn't write it, or [`write_record`] didn't finish.
/// `Server` is read first: during a write, a new server never comes with an old key.
#[cfg(windows)]
fn read_record(key: &impl RecordKey) -> io::Result<PairingRecord> {
    let value = |name: &str, what: &str| match key.get(name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(damaged(what)),
        Err(e) if e.raw_os_error().is_some_and(|code| NOT_TEXT.contains(&code)) => Err(damaged(what)),
        other => other,
    };
    let server = value("Server", "server address")?;
    let server_key = value("ServerKey", "server key")?;
    let server = server.parse::<SocketAddr>().map_err(|_| damaged("server address"))?;
    let server_key = PublicKey::from_base64(&server_key).map_err(|_| damaged("server key"))?;
    Ok(PairingRecord { server, server_key })
}

#[cfg(windows)]
impl PairingStore for RegistryStore {
    fn read(&self, config: &Path) -> io::Result<Option<PairingRecord>> {
        let key = match reg(windows_registry::LOCAL_MACHINE.open(Self::path(config))) {
            Ok(key) => key,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        read_record(&key).map(Some)
    }

    /// Without a registry transaction: on some PCs Windows has those turned off (error 6801).
    /// The order in [`write_record`] keeps a half-written record from being used. Never without
    /// this Windows user: that is asked first, before the registry is opened.
    fn write(&self, config: &Path, record: &PairingRecord) -> io::Result<()> {
        let user = self.user.get().map_err(|_| unsaved_without_user())?;
        let key = reg(windows_registry::LOCAL_MACHINE.create(Self::path(config)))?;
        write_record(&key, config, record, user)
    }

    fn other_file(&self, config: &Path) -> io::Result<Option<PathBuf>> {
        // Fail closed: without the user, LinkFuse can't tell whether the settings were copied.
        let user = self.user.get()?;
        let root = match reg(windows_registry::LOCAL_MACHINE.open(REGISTRY_KEY)) {
            Ok(key) => key,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let own = record_name(config);
        for name in reg(root.keys())?.take(MAX_RECORDS) {
            if name.eq_ignore_ascii_case(&own) {
                continue;
            }
            // A value or key that is gone (removed meanwhile, or never written) counts for no one.
            let missing = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
            let key = match reg(root.open(&name)) {
                Ok(key) => key,
                Err(e) if missing(&e) => continue,
                Err(e) => return Err(e),
            };
            let owner = match reg(key.get_string("User")) {
                Ok(owner) => owner,
                Err(e) if missing(&e) => continue,
                Err(e) => return Err(e),
            };
            if !same_user(&owner, user) {
                continue;
            }
            match reg(key.get_string("Config")) {
                Ok(path) => return Ok(Some(PathBuf::from(path))),
                Err(e) if missing(&e) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::config::{TunnelMode, parse_tunnel_server};

    const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    fn paired(server: &str, key: &str) -> TunnelConfig {
        TunnelConfig {
            mode: TunnelMode::All,
            server: Some(server.parse().expect("addr")),
            server_key: Some(key.into()),
            ..TunnelConfig::default()
        }
    }

    #[test]
    fn same_pairing_written_differently_is_confirmed() {
        // The record was written from `server pair 203.0.113.9` (the default port), the config
        // spells the port out; the key is the same 32 bytes.
        let record = PairingRecord {
            server: parse_tunnel_server("203.0.113.9").expect("addr"),
            server_key: PublicKey([7; 32]),
        };
        let cfg = paired("203.0.113.9:443", KEY);
        assert_eq!(check(&cfg, Some(&record)), PairingCheck::Confirmed);
        assert_eq!(PairingRecord::from_config(&cfg), Some(record));

        // The config path in other letter case is the same record.
        let a = Path::new(r"C:\Users\Someone\AppData\Roaming\LinkFuse\linkfuse.toml");
        let b = Path::new(r"c:\users\someone\appdata\roaming\linkfuse\LINKFUSE.TOML");
        assert_eq!(record_name(a), record_name(b));
        let name = record_name(a);
        assert_eq!(name.len(), 32, "BLAKE2s-128 as hex: {name}");
        assert!(name.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "{name}");
        // Another file, or another user's, has its own record.
        assert_ne!(name, record_name(Path::new(r"C:\Users\Other\AppData\Roaming\LinkFuse\linkfuse.toml")));
        assert_ne!(name, record_name(Path::new(r"C:\Temp\lf\linkfuse.toml")));

        // A store finds it under either spelling.
        let store = MemoryStore::new();
        store.write(a, &record).expect("write");
        assert_eq!(store.read(b).expect("read"), Some(record));
        assert_eq!(check(&cfg, store.read(b).expect("read").as_ref()), PairingCheck::Confirmed);
    }

    #[test]
    fn no_record_is_missing() {
        let cfg = paired("203.0.113.9:443", KEY);
        assert_eq!(check(&cfg, None), PairingCheck::Missing);
        let store = MemoryStore::new();
        let file = Path::new(r"C:\Temp\lf\linkfuse.toml");
        assert_eq!(store.read(file).expect("read"), None);
        assert_eq!(check(&cfg, store.read(file).expect("read").as_ref()), PairingCheck::Missing);
    }

    #[test]
    fn another_server_or_key_is_changed() {
        let record = PairingRecord { server: "203.0.113.9:443".parse().expect("addr"), server_key: PublicKey([7; 32]) };
        let other_key = "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=";
        for cfg in [
            paired("203.0.113.10:443", KEY),
            paired("203.0.113.9:8443", KEY),
            paired("203.0.113.9:443", other_key),
            paired("203.0.113.66:51820", other_key),
        ] {
            assert_eq!(check(&cfg, Some(&record)), PairingCheck::Changed, "{cfg:?}");
        }
        // A config whose pairing is incomplete or damaged never matches a record.
        let mut no_key = paired("203.0.113.9:443", KEY);
        no_key.server_key = None;
        let mut bad_key = paired("203.0.113.9:443", KEY);
        bad_key.server_key = Some("not a key".into());
        let mut no_server = paired("203.0.113.9:443", KEY);
        no_server.server = None;
        for cfg in [no_key, bad_key, no_server] {
            assert_eq!(check(&cfg, Some(&record)), PairingCheck::Changed, "{cfg:?}");
        }
    }

    // ---- the record's Windows user (final review, item 2) ----

    const ME: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
    const SOMEONE_ELSE: &str = "S-1-5-21-1004336348-1177238915-682003330-1002";

    fn own_file() -> &'static Path {
        Path::new(r"C:\Users\Someone\AppData\Roaming\LinkFuse\linkfuse.toml")
    }

    fn copied_file() -> &'static Path {
        Path::new(r"C:\Users\Someone\AppData\Local\Temp\x\LinkFuse\linkfuse.toml")
    }

    fn record_for(server: &str) -> PairingRecord {
        PairingRecord { server: server.parse().expect("addr"), server_key: PublicKey([7; 32]) }
    }

    #[test]
    fn a_record_of_this_user_for_another_file_is_other_file() {
        // The user paired their own settings file; another program copied it elsewhere and
        // pointed it at its own server. The copy has no record.
        let store = MemoryStore::for_user(ME);
        store.write(own_file(), &record_for("203.0.113.9:443")).expect("write");
        let copy = paired("198.51.100.66:443", KEY);
        let (found, record) = look_up(&store, copied_file(), &copy).expect("look up");
        assert_eq!(found, PairingCheck::OtherFile { path: own_file().to_path_buf() });
        assert_eq!(record, None);
        // Also with the same pairing as the record (settings moved by hand): still not confirmed.
        let moved = paired("203.0.113.9:443", KEY);
        assert_eq!(
            look_up(&store, copied_file(), &moved).expect("look up").0,
            PairingCheck::OtherFile { path: own_file().to_path_buf() }
        );
        // The user's own file is still confirmed, and a changed one still changed.
        assert_eq!(look_up(&store, own_file(), &moved).expect("look up").0, PairingCheck::Confirmed);
        assert_eq!(look_up(&store, own_file(), &copy).expect("look up").0, PairingCheck::Changed);
        // Another spelling of the own file is the own file.
        let upper = Path::new(r"C:\USERS\SOMEONE\APPDATA\ROAMING\LINKFUSE\LINKFUSE.TOML");
        assert_eq!(store.other_file(upper).expect("other"), None);
    }

    #[test]
    fn another_users_record_or_one_without_a_user_is_not_other_file() {
        let copy = paired("198.51.100.66:443", KEY);
        // Another Windows user's record (their own settings file).
        let store = MemoryStore::for_user(ME);
        store.write_as(own_file(), &record_for("203.0.113.9:443"), Some(SOMEONE_ELSE));
        assert_eq!(look_up(&store, copied_file(), &copy).expect("look up").0, PairingCheck::Missing);
        // A record written by a 0.7 build before records had a user: no one's.
        let old = MemoryStore::for_user(ME);
        old.write_as(own_file(), &record_for("203.0.113.9:443"), None);
        assert_eq!(look_up(&old, copied_file(), &copy).expect("look up").0, PairingCheck::Missing);
        // No records at all (as after an update from 0.6): missing.
        let empty = MemoryStore::for_user(ME);
        assert_eq!(look_up(&empty, own_file(), &copy).expect("look up").0, PairingCheck::Missing);
        // The SID's letter case doesn't matter.
        let lower = MemoryStore::for_user(ME);
        lower.write_as(own_file(), &record_for("203.0.113.9:443"), Some(&ME.to_lowercase()));
        assert!(matches!(look_up(&lower, copied_file(), &copy).expect("look up").0, PairingCheck::OtherFile { .. }));
    }

    // ---- an unknown Windows user fails closed (audit 4, L1) ----

    #[test]
    fn an_unknown_user_fails_closed() {
        // `whoami` failed: LinkFuse can't tell whether the settings were copied.
        let store = MemoryStore::unknown_user();
        store.write_as(own_file(), &record_for("203.0.113.9:443"), Some(ME));
        let copy = paired("198.51.100.66:443", KEY);
        let err = look_up(&store, copied_file(), &copy).expect_err("can't tell: an error, not Missing");
        assert_eq!(err.to_string(), UNKNOWN_USER_TEXT);
        assert!(store.other_file(copied_file()).is_err());
        // Also without any record (as after an update from 0.6).
        assert!(look_up(&MemoryStore::unknown_user(), own_file(), &copy).is_err());
        // Nothing is saved without the user, and the error says why.
        let err = store.write(copied_file(), &record_for("198.51.100.66:443")).expect_err("not saved");
        assert!(err.to_string().starts_with(UNKNOWN_USER_TEXT), "{err}");
        assert!(err.to_string().contains("only saved with it"), "{err}");
        assert_eq!(store.read(copied_file()).expect("read"), None);
        // A record that holds the file's pairing doesn't need the user: still confirmed.
        let own = paired("203.0.113.9:443", KEY);
        assert_eq!(look_up(&store, own_file(), &own).expect("look up").0, PairingCheck::Confirmed);
        assert_eq!(look_up(&store, own_file(), &copy).expect("look up").0, PairingCheck::Changed);
        // A store that knows its user (the default for tests) saves records with it.
        let known = MemoryStore::new();
        known.write(own_file(), &record_for("203.0.113.9:443")).expect("write");
        assert_eq!(MemoryStore::for_user(TEST_USER).other_file(copied_file()).expect("other"), None);
        assert_eq!(known.other_file(copied_file()).expect("other"), Some(own_file().to_path_buf()));
    }

    #[test]
    fn an_unknown_user_gets_advice_that_is_not_pair_again() {
        assert_eq!(
            UNKNOWN_USER_ADVICE,
            "LinkFuse couldn't find your Windows user. Try again later or restart LinkFuse."
        );
        let store = MemoryStore::unknown_user();
        let read = store.other_file(copied_file()).expect_err("fail closed").to_string();
        let write = store.write(copied_file(), &record_for("198.51.100.66:443")).expect_err("not saved").to_string();
        for why in [read, write] {
            assert_eq!(unknown_user_advice(&why), Some(UNKNOWN_USER_ADVICE), "{why}");
        }
        assert_eq!(unknown_user_advice("access denied"), None);
        assert!(!UNKNOWN_USER_ADVICE.to_lowercase().contains("pair"));
    }

    #[cfg(windows)]
    #[test]
    fn a_registry_store_without_its_user_fails_before_the_registry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn fails() -> Option<String> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            None
        }
        // The user is asked for before the registry is opened, so this never touches it.
        let store = RegistryStore::with_lookup(fails);
        let err = store.other_file(copied_file()).expect_err("fail closed");
        assert_eq!(err.to_string(), UNKNOWN_USER_TEXT);
        let err = store.write(copied_file(), &record_for("198.51.100.66:443")).expect_err("not saved");
        assert!(err.to_string().starts_with(UNKNOWN_USER_TEXT), "{err}");
        assert!(store.other_file(copied_file()).is_err());
        assert_eq!(ASKED.load(Ordering::SeqCst), 3, "a failure is never kept: asked again each time");
    }

    #[cfg(windows)]
    #[test]
    fn the_user_is_kept_once_found() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn found() -> Option<String> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            Some(ME.into())
        }
        let store = RegistryStore::with_lookup(found);
        for _ in 0..3 {
            assert_eq!(store.user.get().expect("found"), ME);
        }
        assert_eq!(ASKED.load(Ordering::SeqCst), 1);
    }

    // ---- a write without a registry transaction (K99) ----

    /// A record's key in memory. It counts the changes, the first as 1. From number `fails_at` on
    /// they fail and change nothing. Its values are read as `Key::get_string` reads them. While
    /// `denied`, reading fails.
    #[cfg(windows)]
    #[derive(Default)]
    struct FakeKey {
        values: std::cell::RefCell<BTreeMap<String, windows_registry::Value>>,
        denied: std::cell::Cell<bool>,
        changes: std::cell::RefCell<Vec<String>>,
        fails_at: std::cell::Cell<Option<usize>>,
    }

    #[cfg(windows)]
    impl FakeKey {
        fn change(&self, what: String) -> io::Result<()> {
            self.changes.borrow_mut().push(what);
            match self.fails_at.get() {
                Some(n) if self.changes.borrow().len() >= n => Err(io::ErrorKind::PermissionDenied.into()),
                _ => Ok(()),
            }
        }

        /// The changes since the last call.
        fn taken(&self) -> Vec<String> {
            self.changes.take()
        }
    }

    #[cfg(windows)]
    impl RecordKey for FakeKey {
        fn get(&self, name: &str) -> io::Result<String> {
            if self.denied.get() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let value = self.values.borrow().get(name).cloned();
            reg(value.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?.try_into())
        }

        fn set(&self, name: &str, value: &str) -> io::Result<()> {
            self.change(format!("set {name}"))?;
            self.values.borrow_mut().insert(name.into(), value.into());
            Ok(())
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.change(format!("remove {name}"))?;
            self.values.borrow_mut().remove(name).map(drop).ok_or_else(|| io::ErrorKind::NotFound.into())
        }
    }

    /// An empty key, and one with an older record: another server, key, file and user.
    #[cfg(windows)]
    fn keys_to_write() -> [(FakeKey, Option<PairingRecord>); 2] {
        let older = PairingRecord { server: "198.51.100.66:8443".parse().expect("addr"), server_key: PublicKey([8; 32]) };
        let key = FakeKey::default();
        write_record(&key, copied_file(), &older, SOMEONE_ELSE).expect("written");
        key.taken();
        [(FakeKey::default(), None), (key, Some(older))]
    }

    #[cfg(windows)]
    #[test]
    fn a_written_record_reads_back() {
        let record = record_for("203.0.113.9:443");
        for (key, older) in keys_to_write() {
            write_record(&key, own_file(), &record, ME).expect("written");
            assert_eq!(read_record(&key).expect("whole"), record, "over {older:?}");
            assert_eq!(key.get("Config").expect("config"), own_file().display().to_string());
            assert_eq!(key.get("User").expect("user"), ME);
            // `Server` marks the record as whole: it goes first and comes back last.
            let changes = ["remove Server", "set Config", "set ServerKey", "set User", "set Server"];
            assert_eq!(key.taken(), changes, "over {older:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_write_that_breaks_off_leaves_no_record_to_use() {
        let record = record_for("203.0.113.9:443");
        for step in 1..=5 {
            for (key, older) in keys_to_write() {
                let before = key.values.borrow().clone();
                key.fails_at.set(Some(step));
                let err = write_record(&key, own_file(), &record, ME).expect_err("broken off");
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "the error as it came");
                assert_eq!(key.taken().len(), step, "it stops at once");
                let read = read_record(&key);
                match older {
                    // `Server` could not be removed: the older record is as it was.
                    Some(older) if step == 1 => {
                        assert_eq!(read.expect("the older one"), older);
                        assert_eq!(*key.values.borrow(), before);
                    }
                    _ => {
                        let err = read.expect_err("never a record");
                        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "step {step} over {older:?}: {err}");
                        assert!(err.to_string().contains("damaged"), "{err}");
                    }
                }
                // Pairing again overwrites it.
                key.fails_at.set(None);
                write_record(&key, own_file(), &record, ME).expect("written");
                assert_eq!(read_record(&key).expect("whole"), record, "step {step} over {older:?}");
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_damaged_record_names_the_way_out() {
        // `server confirm` and `tunnel status` show this text and add nothing to it.
        let key = FakeKey::default();
        let missing = read_record(&key).expect_err("no values").to_string();
        assert!(missing.contains("server address is damaged") && missing.contains("pairing again replaces it"), "{missing}");
        key.set("Server", "203.0.113.9:443").expect("set");
        let missing = read_record(&key).expect_err("no key").to_string();
        assert!(missing.contains("server key is damaged") && missing.contains("pairing again replaces it"), "{missing}");
    }

    #[cfg(windows)]
    #[test]
    fn a_value_of_another_type_is_damaged_and_other_errors_stay() {
        let record = record_for("203.0.113.9:443");
        // Text, but not valid UTF-16: half of a pair.
        let mut half = windows_registry::Value::from([0x00, 0xD8, 0, 0]);
        half.set_ty(windows_registry::Type::String);
        for (name, what) in [("Server", "server address"), ("ServerKey", "server key")] {
            for other in [windows_registry::Value::from(7u32), [1u8, 2].into(), half.clone()] {
                let key = FakeKey::default();
                write_record(&key, own_file(), &record, ME).expect("written");
                key.values.borrow_mut().insert(name.into(), other);
                let err = read_record(&key).expect_err("not text");
                assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{name}: {err}");
                assert_eq!(err.to_string(), damaged(what).to_string());
                // Pairing again replaces it.
                write_record(&key, own_file(), &record, ME).expect("written");
                assert_eq!(read_record(&key).expect("whole"), record, "{name}");
                // Access denied says nothing about the record.
                key.denied.set(true);
                let err = read_record(&key).expect_err("denied");
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
                assert!(!err.to_string().contains("damaged"), "{err}");
            }
        }
    }

    #[test]
    fn the_texts_are_console_worded() {
        assert!(MISSING_TEXT.contains("`linkfuse server confirm`") && MISSING_TEXT.contains("`linkfuse server pair`"));
        assert!(!MISSING_TEXT.contains("Settings"), "{MISSING_TEXT}");
        let text = other_file_text(own_file());
        assert!(text.starts_with(OTHER_FILE_LEAD), "{text}");
        assert!(text.contains(&own_file().display().to_string()), "{text}");
        assert!(text.contains("Don't confirm this one unless you moved your settings"), "{text}");
        assert!(text.contains("`linkfuse server pair`"), "{text}");
    }
}
