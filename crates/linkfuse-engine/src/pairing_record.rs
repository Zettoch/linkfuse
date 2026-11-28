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
//! The engine reads the record through a [`PairingStore`], so tests use a [`MemoryStore`] and
//! never touch the real registry.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use linkfuse_core::config::TunnelConfig;
use linkfuse_wire::keys::PublicKey;

/// Why the tunnel stays off when the config's pairing has no record yet (as after an update
/// from 0.6).
pub const MISSING_TEXT: &str = "the pairing isn't confirmed yet. Confirm it in Settings → Tunnel, or pair again";

/// Why the tunnel stays off when the config's pairing differs from the record.
pub const CHANGED_TEXT: &str = "the pairing was changed outside LinkFuse. Pair again";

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

/// Where pairing records are kept, one per config file.
pub trait PairingStore: Send + Sync {
    /// The record for the config file at `config`; `None` when there is none.
    fn read(&self, config: &Path) -> io::Result<Option<PairingRecord>>;
    /// Keeps `record` for the config file at `config` (replaces an older one).
    fn write(&self, config: &Path, record: &PairingRecord) -> io::Result<()>;
}

/// How the config's pairing compares with the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCheck {
    /// The same server address and server key.
    Confirmed,
    /// There is no record.
    Missing,
    /// The record has another server or key (or the config's pairing isn't complete).
    Changed,
}

/// Compares the config's pairing with `record`: the parsed address and key bytes, not their
/// text, so `1.2.3.4` and `1.2.3.4:443` are the same server.
pub fn check(cfg: &TunnelConfig, record: Option<&PairingRecord>) -> PairingCheck {
    let Some(record) = record else {
        return PairingCheck::Missing;
    };
    match PairingRecord::from_config(cfg) {
        Some(own) if own == *record => PairingCheck::Confirmed,
        _ => PairingCheck::Changed,
    }
}

/// The record's name for the config file at `config`: lower-case hex of the BLAKE2s-128 hash
/// of the file's full path in lower case. Windows paths ignore case, so `C:\Users\A` and
/// `c:\users\a` get the same name. The path already differs per Windows user, so each user
/// (and each test setup with temp folders) has its own record.
pub fn record_name(config: &Path) -> String {
    use blake2::Digest;
    use blake2::digest::consts::U16;

    let full = std::path::absolute(config).unwrap_or_else(|_| config.to_path_buf());
    let text = full.to_string_lossy().to_lowercase();
    let hash = blake2::Blake2s::<U16>::digest(text.as_bytes());
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Records in memory, by [`record_name`]: for tests, and where there is no registry.
#[derive(Debug, Default)]
pub struct MemoryStore {
    records: Mutex<BTreeMap<String, PairingRecord>>,
}

impl MemoryStore {
    pub fn new() -> MemoryStore {
        MemoryStore::default()
    }
}

impl PairingStore for MemoryStore {
    fn read(&self, config: &Path) -> io::Result<Option<PairingRecord>> {
        let records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(records.get(&record_name(config)).copied())
    }

    fn write(&self, config: &Path, record: &PairingRecord) -> io::Result<()> {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        records.insert(record_name(config), *record);
        Ok(())
    }
}

/// The registry key under `HKEY_LOCAL_MACHINE` that holds the records, one subkey each.
pub const REGISTRY_KEY: &str = r"SOFTWARE\LinkFuse\Pairing";

/// Records in `HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse\Pairing\<record name>` (see
/// [`record_name`]), with the values `Config` (the config file's path, for people reading the
/// registry), `Server` (`ip:port`) and `ServerKey` (base64). Only administrators can write
/// there; anyone can read. Not tested automatically: tests never touch the real registry.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, Default)]
pub struct RegistryStore;

#[cfg(windows)]
impl RegistryStore {
    fn path(config: &Path) -> String {
        format!(r"{REGISTRY_KEY}\{}", record_name(config))
    }
}

/// A registry result as an `io::Result`, with the Win32 code so the error's kind is right
/// (`NotFound`, `PermissionDenied`).
#[cfg(windows)]
fn reg<T>(r: windows_registry::Result<T>) -> io::Result<T> {
    r.map_err(|e| {
        let code = e.code().0 as u32;
        if code & 0xFFFF_0000 == 0x8007_0000 {
            io::Error::from_raw_os_error((code & 0xFFFF) as i32)
        } else {
            io::Error::other(e)
        }
    })
}

#[cfg(windows)]
fn damaged(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("the pairing record's {what} is damaged"))
}

#[cfg(windows)]
impl PairingStore for RegistryStore {
    fn read(&self, config: &Path) -> io::Result<Option<PairingRecord>> {
        let key = match reg(windows_registry::LOCAL_MACHINE.open(Self::path(config))) {
            Ok(key) => key,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        // A record key without its values was not written by LinkFuse (it writes all of them in
        // one transaction): damaged, like a value that doesn't parse.
        let value = |name: &str, what: &str| match reg(key.get_string(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(damaged(what)),
            other => other,
        };
        let server = value("Server", "server address")?;
        let server_key = value("ServerKey", "server key")?;
        let server = server.parse::<SocketAddr>().map_err(|_| damaged("server address"))?;
        let server_key = PublicKey::from_base64(&server_key).map_err(|_| damaged("server key"))?;
        Ok(Some(PairingRecord { server, server_key }))
    }

    /// In one registry transaction, so a record is never left half written.
    fn write(&self, config: &Path, record: &PairingRecord) -> io::Result<()> {
        let tx = reg(windows_registry::Transaction::new())?;
        let key = reg(
            windows_registry::LOCAL_MACHINE.options().read().write().create().transaction(&tx).open(Self::path(config)),
        )?;
        let full = std::path::absolute(config).unwrap_or_else(|_| config.to_path_buf());
        reg(key.set_string("Config", full.to_string_lossy()))?;
        reg(key.set_string("Server", record.server.to_string()))?;
        reg(key.set_string("ServerKey", record.server_key.to_base64()))?;
        drop(key);
        reg(tx.commit())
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
}
