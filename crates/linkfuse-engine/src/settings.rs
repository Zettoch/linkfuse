//! Changing the settings the GUI controls, in `linkfuse.toml`, without disturbing anything else.
//!
//! Only these keys are touched: `system.ipv6`, `game.enabled`, `links.auto_weights`,
//! `links.data_saver`, `links.exclude`, `notifications.enabled` and the entries of
//! `[links.data_caps]`. Comments, ordering and every other setting are kept (`toml_edit`). The
//! result must pass [`Config::from_toml`] before it is written; the file is written atomically
//! (temp file + rename) and the previous version is kept as `.bak`.

use anyhow::{Context, Result, anyhow, bail};
use linkfuse_core::Config;
use linkfuse_core::config::Ipv6Mode;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use toml_edit::{Array, DocumentMut, Item, TableLike, Value};

/// Refuse to edit config files larger than this (the loader has the same limit).
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// The settings the GUI edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub ipv6: Ipv6Mode,
    pub game_enabled: bool,
    pub auto_weights: bool,
    /// Links with a daily cap are used only when the others are busy (`links.data_saver`).
    pub data_saver: bool,
    /// Daily caps in MiB by adapter name.
    pub data_caps: BTreeMap<String, u64>,
    /// Adapters LinkFuse must not use (`links.exclude`).
    pub excluded: BTreeSet<String>,
    /// Windows notifications from the LinkFuse window.
    pub notifications: bool,
}

impl Settings {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            ipv6: cfg.system.ipv6,
            game_enabled: cfg.game.enabled,
            auto_weights: cfg.links.auto_weights,
            data_saver: cfg.links.data_saver,
            data_caps: cfg.links.data_caps.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            excluded: cfg.links.exclude.iter().cloned().collect(),
            notifications: cfg.notifications.enabled,
        }
    }

    /// Whether `name` is switched off (case-insensitive, like the config's own lookup).
    pub fn is_excluded(&self, name: &str) -> bool {
        self.excluded.iter().any(|n| n.eq_ignore_ascii_case(name))
    }

    /// Switch an adapter on or off.
    pub fn set_excluded(&mut self, name: &str, off: bool) {
        self.excluded.retain(|n| !n.eq_ignore_ascii_case(name));
        if off {
            self.excluded.insert(name.to_string());
        }
    }

    /// Give the daily cap of adapter `from` to adapter `to` (a phone that Windows renamed).
    /// Returns false, changing nothing, if `from` has no cap or `to` already has one.
    pub fn move_cap(&mut self, from: &str, to: &str) -> bool {
        let Some(key) = self.data_caps.keys().find(|k| k.eq_ignore_ascii_case(from)).cloned() else { return false };
        if self.data_caps.keys().any(|k| k.eq_ignore_ascii_case(to)) {
            return false;
        }
        let Some(mib) = self.data_caps.remove(&key) else { return false };
        self.data_caps.insert(to.to_string(), mib);
        true
    }
}

/// Move a daily cap to another adapter name in the config file at `path` (see
/// [`Settings::move_cap`]). The comments above and beside the cap move with it. Returns whether
/// the file changed.
pub fn move_cap(path: &Path, from: &str, to: &str) -> Result<bool> {
    let original = read(path)?.with_context(|| format!("{} does not exist", path.display()))?;
    let cfg = Config::from_toml(&original).with_context(|| format!("reading {}", path.display()))?;
    let mut s = Settings::from_config(&cfg);
    if !s.move_cap(from, to) {
        return Ok(false);
    }
    let text = match rename_cap_key(&original, from, to) {
        // Only if the result is exactly the wanted settings; otherwise the plain way below.
        Some(text) if Config::from_toml(&text).is_ok_and(|c| Settings::from_config(&c) == s) => text,
        _ => apply(&original, &s)?,
    };
    write(path, &text)?;
    Ok(true)
}

/// Rename the key `from` in `[links.data_caps]` to `to`, keeping its comments and value. `None`
/// if the file doesn't have it in that form (for example an inline table).
fn rename_cap_key(original: &str, from: &str, to: &str) -> Option<String> {
    let mut doc: DocumentMut = original.parse().ok()?;
    let caps = doc.get_mut("links")?.get_mut("data_caps")?.as_table_mut()?;
    let old = caps.iter().map(|(k, _)| k.to_string()).find(|k| k.eq_ignore_ascii_case(from))?;
    let decor = caps.key(&old)?.leaf_decor().clone();
    let item = caps.remove(&old)?;
    caps.insert_formatted(&toml_edit::Key::new(to).with_leaf_decor(decor), item);
    Some(doc.to_string())
}

/// The config file's text, or `None` if there is no file.
fn read(path: &Path) -> Result<Option<String>> {
    match std::fs::metadata(path) {
        Ok(m) if m.len() > MAX_FILE_BYTES => bail!("{} is larger than 1 MiB", path.display()),
        Ok(_) => std::fs::read_to_string(path).map(Some).with_context(|| format!("reading {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Set `table.key = v` under the document root, giving `table` its own header if needed.
fn set_root_value(root: &mut dyn TableLike, table: &str, key: &str, v: Value) -> Result<()> {
    child_table(root, table)?;
    make_explicit(root, table);
    set_value(child_table(root, table)?, key, v);
    Ok(())
}

fn ipv6_text(m: Ipv6Mode) -> &'static str {
    match m {
        Ipv6Mode::Block => "block",
        Ipv6Mode::Pass => "pass",
        Ipv6Mode::Route => "route",
    }
}

/// A table under `parent`, created if missing. Errors (never panics) if the key holds something
/// that isn't a table, e.g. a hand-edited `system = 5`.
fn child_table<'a>(parent: &'a mut dyn TableLike, key: &str) -> Result<&'a mut dyn TableLike> {
    if parent.get(key).is_none() {
        parent.insert(key, toml_edit::table());
    }
    parent
        .get_mut(key)
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| anyhow!("`{key}` in the config file is not a table; fix or remove it first"))
}

/// Set `key` to `v`. An existing value keeps its comments and spacing (`TableLike::insert`
/// would reset them).
fn set_value(t: &mut dyn TableLike, key: &str, v: Value) {
    if let Some(Item::Value(old)) = t.get_mut(key) {
        let decor = old.decor().clone();
        *old = v;
        *old.decor_mut() = decor;
    } else {
        t.insert(key, Item::Value(v));
    }
}

/// Before writing a value into a table that so far only existed through its sub-tables (e.g. a
/// file with `[links.data_caps]` but no `[links]`), give it a header where its first sub-table
/// is, taking over that sub-table's leading comments, so it isn't printed at the top of the file.
fn make_explicit(parent: &mut dyn TableLike, key: &str) {
    let Some(t) = parent.get_mut(key).and_then(Item::as_table_mut) else { return };
    if !t.is_implicit() {
        return;
    }
    let first_child = t
        .iter_mut()
        .filter_map(|(_, item)| item.as_table_mut())
        .filter(|c| c.position().is_some())
        .min_by_key(|c| c.position());
    if let Some(child) = first_child {
        let pos = child.position();
        let prefix = child.decor().prefix().cloned();
        child.decor_mut().set_prefix("\n");
        t.set_position(pos);
        if let Some(prefix) = prefix {
            t.decor_mut().set_prefix(prefix);
        }
    }
    t.set_implicit(false);
}

/// Apply `s` to the config text and return the new text (validated). Settings that already have
/// the wanted value aren't written, so an untouched file stays byte-for-byte the same.
pub fn apply(original: &str, s: &Settings) -> Result<String> {
    let mut doc: DocumentMut = original.parse().context("the config file is not valid TOML")?;
    let current = Config::from_toml(original).ok().map(|c| Settings::from_config(&c));
    let changed = |f: &dyn Fn(&Settings) -> bool| current.as_ref().is_none_or(|c| !f(c));
    let root = doc.as_table_mut() as &mut dyn TableLike;

    if changed(&|c| c.ipv6 == s.ipv6) {
        set_root_value(root, "system", "ipv6", ipv6_text(s.ipv6).into())?;
    }
    if changed(&|c| c.game_enabled == s.game_enabled) {
        set_root_value(root, "game", "enabled", s.game_enabled.into())?;
    }
    if changed(&|c| c.auto_weights == s.auto_weights) {
        set_root_value(root, "links", "auto_weights", s.auto_weights.into())?;
    }
    if changed(&|c| c.data_saver == s.data_saver) {
        set_root_value(root, "links", "data_saver", s.data_saver.into())?;
    }
    if changed(&|c| c.excluded == s.excluded) {
        let list: Array = s.excluded.iter().map(String::as_str).collect();
        set_root_value(root, "links", "exclude", Value::Array(list))?;
    }
    if changed(&|c| c.notifications == s.notifications) {
        set_root_value(root, "notifications", "enabled", s.notifications.into())?;
    }
    if changed(&|c| c.data_caps == s.data_caps) {
        let caps = child_table(child_table(root, "links")?, "data_caps")?;
        // Remove caps that are no longer wanted (case-insensitive, like the config's own lookup)…
        let existing: Vec<String> = caps.iter().map(|(k, _)| k.to_string()).collect();
        for k in existing {
            if !s.data_caps.keys().any(|w| w.eq_ignore_ascii_case(&k)) {
                caps.remove(&k);
            }
        }
        // …then set the wanted ones, reusing an existing key's spelling so it isn't duplicated.
        for (name, mib) in &s.data_caps {
            let mib = i64::try_from(*mib).map_err(|_| anyhow!("data cap for {name:?} is too large"))?;
            let key = caps.iter().map(|(k, _)| k.to_string()).find(|k| k.eq_ignore_ascii_case(name));
            set_value(caps, key.as_deref().unwrap_or(name), mib.into());
        }
    }

    let text = doc.to_string();
    Config::from_toml(&text).context("the new settings are not valid")?;
    Ok(text)
}

/// Apply `s` to the config file at `path` (created if missing). Keeps the previous file as
/// `<name>.bak`. Returns the new config.
pub fn save(path: &Path, s: &Settings) -> Result<Config> {
    let original = read(path)?
        .unwrap_or_else(|| "# LinkFuse settings. Edited by the LinkFuse window; comments are kept.\n".to_string());
    let text = apply(&original, s)?;
    write(path, &text)?;
    Config::from_toml(&text).context("re-reading the saved config")
}

/// Write the config file atomically (temp file + rename), keeping the previous one as `.bak`.
fn write(path: &Path, text: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    if path.is_file() {
        std::fs::copy(path, path.with_extension("toml.bak")).context("keeping a backup of the config")?;
    }
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER_FILE: &str = "# My LinkFuse settings\n\n[links.data_caps]\n# phone\n\"Ethernet 3\" = 1024 # mobile\n\n[proxy]\nsocks_listen = \"127.0.0.1:1080\" # keep\n";

    fn wanted() -> Settings {
        Settings {
            ipv6: Ipv6Mode::Route,
            game_enabled: false,
            auto_weights: false,
            data_saver: false,
            data_caps: BTreeMap::from([("ethernet 3".to_string(), 2048), ("Wi-Fi".to_string(), 500)]),
            excluded: BTreeSet::new(),
            notifications: true,
        }
    }

    #[test]
    fn switching_links_off_and_notifications() {
        let mut s = wanted();
        s.set_excluded("Wi-Fi", true);
        s.set_excluded("wi-fi", true); // same adapter, any case: listed once
        s.notifications = false;
        assert!(s.is_excluded("WI-FI") && s.excluded.len() == 1);
        let out = apply(USER_FILE, &s).expect("apply");
        let cfg = Config::from_toml(&out).expect("valid");
        assert!(!cfg.links.allows("Wi-Fi") && cfg.links.allows("Ethernet 3"));
        assert!(!cfg.notifications.enabled);
        let back = Settings::from_config(&cfg);
        assert_eq!((back.excluded, back.notifications), (s.excluded.clone(), false), "round trip");
        assert!(out.contains("# phone"), "comments kept");

        s.set_excluded("Wi-Fi", false);
        let out = apply(&out, &s).expect("apply");
        assert!(Config::from_toml(&out).expect("valid").links.allows("Wi-Fi"), "switched back on");
    }

    #[test]
    fn keeps_comments_and_other_settings() {
        let out = apply(USER_FILE, &wanted()).expect("apply");
        for comment in ["# My LinkFuse settings", "# phone", "# mobile", "# keep"] {
            assert!(out.contains(comment), "{comment} lost:\n{out}");
        }
        assert!(out.starts_with("# My LinkFuse settings\n\n[links]\nauto_weights = false"), "{out}");
        assert!(out.contains("socks_listen = \"127.0.0.1:1080\""));
        let cfg = Config::from_toml(&out).expect("valid");
        assert_eq!(cfg.system.ipv6, Ipv6Mode::Route);
        assert!(!cfg.game.enabled);
        assert!(!cfg.links.data_saver);
        // Existing key spelling reused (no duplicate "ethernet 3"), new cap added.
        assert_eq!(cfg.links.data_caps.len(), 2);
        assert_eq!(cfg.links.data_cap_bytes("Ethernet 3"), Some(2048 * 1024 * 1024));
        assert!(out.contains("\"Ethernet 3\" = 2048"));
        assert_eq!(cfg.links.data_cap_bytes("Wi-Fi"), Some(500 * 1024 * 1024));
    }

    #[test]
    fn removing_a_cap_and_round_trip() {
        let mut s = wanted();
        s.data_caps.clear();
        let out = apply(USER_FILE, &s).expect("apply");
        let cfg = Config::from_toml(&out).expect("valid");
        assert!(cfg.links.data_caps.is_empty());
        assert_eq!(Settings::from_config(&cfg), s, "what we wrote is what we read back");
    }

    #[test]
    fn unchanged_settings_leave_the_file_byte_for_byte() {
        let cfg = Config::from_toml(USER_FILE).expect("valid");
        assert_eq!(apply(USER_FILE, &Settings::from_config(&cfg)).expect("apply"), USER_FILE);
    }

    #[test]
    fn works_from_an_empty_file() {
        let out = apply("", &wanted()).expect("apply");
        assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")).ipv6, Ipv6Mode::Route);
    }

    #[test]
    fn invalid_values_and_broken_files_are_refused_not_written() {
        let mut s = wanted();
        s.data_caps.insert("Phone".into(), 0); // caps must be >= 1
        assert!(apply(USER_FILE, &s).is_err());
        assert!(apply("system = 5", &wanted()).is_err(), "no panic on a non-table");
        assert!(apply("[links\nbroken", &wanted()).is_err());
    }

    #[test]
    fn save_is_atomic_and_keeps_a_backup() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-test-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        // Creates the file when missing.
        save(&path, &wanted()).expect("save");
        assert!(path.is_file() && !path.with_extension("toml.tmp").exists());
        // Second save keeps the first as .bak.
        let mut s = wanted();
        s.ipv6 = Ipv6Mode::Block;
        let cfg = save(&path, &s).expect("save");
        assert_eq!(cfg.system.ipv6, Ipv6Mode::Block);
        let bak = std::fs::read_to_string(path.with_extension("toml.bak")).expect("backup");
        assert!(bak.contains("\"route\""));
        // A failed save leaves the file untouched.
        let before = std::fs::read_to_string(&path).expect("read");
        s.data_caps.insert("x".into(), 0);
        assert!(save(&path, &s).is_err());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cap_moves_to_the_phones_new_name() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-move-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(move_cap(&path, "Ethernet 3", "Ethernet 4").is_err(), "no file: nothing to move");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(&path, USER_FILE).expect("write");

        assert!(move_cap(&path, "ethernet 3", "Ethernet 4").expect("move"));
        let text = std::fs::read_to_string(&path).expect("read");
        let cfg = Config::from_toml(&text).expect("valid");
        assert_eq!(cfg.links.data_cap_bytes("Ethernet 3"), None);
        assert_eq!(cfg.links.data_cap_bytes("Ethernet 4"), Some(1024 * 1024 * 1024));
        assert!(text.contains("# My LinkFuse settings") && text.contains("# keep"), "other comments kept:\n{text}");
        assert!(
            text.contains("[links.data_caps]\n# phone\n\"Ethernet 4\" = 1024 # mobile\n"),
            "the cap's own comments moved with it:\n{text}"
        );

        // Already moved (or the user changed it meanwhile): nothing to do.
        assert!(!move_cap(&path, "Ethernet 3", "Ethernet 4").expect("move"));
        // The new name has a cap of its own: it stays.
        let mut s = Settings::from_config(&cfg);
        s.data_caps.insert("Ethernet 3".into(), 10);
        assert!(!s.move_cap("Ethernet 3", "ETHERNET 4"));
        assert_eq!(s.data_caps.get("Ethernet 4"), Some(&1024));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
