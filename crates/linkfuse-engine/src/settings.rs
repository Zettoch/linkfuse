//! Changing the settings the GUI controls, in `linkfuse.toml`, without disturbing anything else.
//!
//! Only these keys are touched: `system.ipv6`, `system.keep_apps_inside`, `system.outside_apps`,
//! `game.enabled`, `links.auto_weights`,
//! `links.data_saver`, `links.exclude`, `notifications.enabled`, the entries of
//! `[links.data_caps]`, `tunnel.mode`, `tunnel.server`, `tunnel.server_key`, `tunnel.apps`,
//! `tunnel.domains` and `tunnel.priority`, and the keys of `[bonding]` and `[games]` (0.8).
//! Comments, ordering and every other setting are kept (`toml_edit`). The
//! result must pass [`Config::from_toml`] before it is written; the file is written atomically
//! (temp file + rename, without following links) and the previous version is kept as `.bak`.

use anyhow::{Context, Result, anyhow, bail};
use linkfuse_core::Config;
use linkfuse_core::config::{BondingConfig, DataSaver, GameEntry, GamesConfig, Ipv6Mode, TunnelMode};
use linkfuse_core::safe_write;
use linkfuse_core::tunnel_rules::SUGGESTED_DIRECT_DOMAINS;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use toml_edit::{Array, DocumentMut, Item, TableLike, Value};

/// Refuse to edit config files larger than this (the loader has the same limit).
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// The first line of a config file that [`save`] creates.
const NEW_FILE_HEADER: &str = "# LinkFuse settings. Edited by the LinkFuse window; comments are kept.";

/// The comment above a `[tunnel]` table that [`apply`] creates.
const TUNNEL_COMMENT: &str = "\n# Encrypted tunnel to your own server (whole-system mode only). See linkfuse.example.toml.\n";

/// The settings the GUI edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub ipv6: Ipv6Mode,
    /// Apps can't go around LinkFuse (`system.keep_apps_inside`).
    pub keep_apps_inside: bool,
    /// Programs that may go around it, as full paths (`system.outside_apps`).
    pub outside_apps: Vec<String>,
    pub game_enabled: bool,
    pub auto_weights: bool,
    /// When links with a daily cap are used (`links.data_saver`).
    pub data_saver: DataSaver,
    /// Daily caps in MiB by adapter name.
    pub data_caps: BTreeMap<String, u64>,
    /// Adapters LinkFuse must not use (`links.exclude`).
    pub excluded: BTreeSet<String>,
    /// Windows notifications from the LinkFuse window.
    pub notifications: bool,
    /// Which new flows use the tunnel (`tunnel.mode`).
    pub tunnel_mode: TunnelMode,
    /// The tunnel server's IPv4 address and port (`tunnel.server`). Set by pairing.
    pub tunnel_server: Option<SocketAddr>,
    /// The tunnel server's public key in base64 (`tunnel.server_key`). Set by pairing.
    pub tunnel_server_key: Option<String>,
    /// Programs the tunnel mode's list names (`tunnel.apps`), lower-case.
    pub tunnel_apps: Vec<String>,
    /// Domains the tunnel mode's list names (`tunnel.domains`), lower-case.
    pub tunnel_domains: Vec<String>,
    /// Interactive packets go first in the tunnel (`tunnel.priority`).
    pub tunnel_priority: bool,
    /// `[bonding]`.
    pub bonding: BondingConfig,
    /// `[games]`.
    pub games: GamesConfig,
}

impl Settings {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            ipv6: cfg.system.ipv6,
            keep_apps_inside: cfg.system.keep_apps_inside,
            outside_apps: cfg.system.outside_apps.clone(),
            game_enabled: cfg.game.enabled,
            auto_weights: cfg.links.auto_weights,
            data_saver: cfg.links.data_saver,
            data_caps: cfg.links.data_caps.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            excluded: cfg.links.exclude.iter().cloned().collect(),
            notifications: cfg.notifications.enabled,
            tunnel_mode: cfg.tunnel.mode,
            tunnel_server: cfg.tunnel.server,
            tunnel_server_key: cfg.tunnel.server_key.clone(),
            tunnel_apps: cfg.tunnel.apps.clone(),
            tunnel_domains: cfg.tunnel.domains.clone(),
            tunnel_priority: cfg.tunnel.priority,
            bonding: cfg.bonding.clone(),
            games: cfg.games.clone(),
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
    /// Returns false, changing nothing, if `from` has no cap or `to` already has one. Its entry
    /// in `bonding.capped_links`, if any, follows it (and goes if `to` is already listed).
    pub fn move_cap(&mut self, from: &str, to: &str) -> bool {
        let Some(key) = self.data_caps.keys().find(|k| k.eq_ignore_ascii_case(from)).cloned() else { return false };
        if self.data_caps.keys().any(|k| k.eq_ignore_ascii_case(to)) {
            return false;
        }
        let Some(mib) = self.data_caps.remove(&key) else { return false };
        self.data_caps.insert(to.to_string(), mib);
        let links = &mut self.bonding.capped_links;
        if let Some(i) = links.iter().position(|n| n.eq_ignore_ascii_case(from)) {
            if links.iter().any(|n| n.eq_ignore_ascii_case(to)) {
                links.remove(i);
            } else {
                links[i] = to.to_string();
            }
        }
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
        Some(text) if Config::from_toml(&text).is_ok_and(|c| Settings::from_config(&c) == s) => {
            if uses_crlf(&original) { with_crlf(&text) } else { text }
        }
        _ => apply(&original, &s)?,
    };
    write(path, Some(&original), &text)?;
    Ok(true)
}

/// Rename the key `from` in `[links.data_caps]` to `to`, keeping its comments and value, and its
/// entry in `bonding.capped_links` (see [`Settings::move_cap`]). `None` if the file doesn't have
/// them in that form (for example an inline table).
fn rename_cap_key(original: &str, from: &str, to: &str) -> Option<String> {
    let mut doc: DocumentMut = original.parse().ok()?;
    let caps = doc.get_mut("links")?.get_mut("data_caps")?.as_table_mut()?;
    let old = caps.iter().map(|(k, _)| k.to_string()).find(|k| k.eq_ignore_ascii_case(from))?;
    let decor = caps.key(&old)?.leaf_decor().clone();
    let item = caps.remove(&old)?;
    caps.insert_formatted(&toml_edit::Key::new(to).with_leaf_decor(decor), item);
    let listed = doc.get_mut("bonding").and_then(|b| b.get_mut("capped_links")).and_then(Item::as_array_mut);
    if let Some(links) = listed {
        let is = |v: &Value, name: &str| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(name));
        let at = links.iter().position(|v| is(v, from));
        if let Some(i) = at {
            let listed = links.iter().any(|v| is(v, to));
            if listed {
                links.remove(i);
            } else if let Some(v) = links.get_mut(i) {
                let decor = v.decor().clone();
                *v = Value::from(to);
                *v.decor_mut() = decor;
            }
        }
    }
    Some(doc.to_string())
}

/// The settings in the config file at `path`, or `None` if there is no file. A file that can't
/// be read or isn't a valid config is an error.
pub fn load(path: &Path) -> Result<Option<Settings>> {
    let Some(text) = read(path)? else { return Ok(None) };
    let cfg = Config::from_toml(&text).with_context(|| format!("reading {}", path.display()))?;
    Ok(Some(Settings::from_config(&cfg)))
}

/// The config file's text, or `None` if there is no file. Reads at most 1 MiB, and not through a
/// link (see [`safe_write::read_bounded`]).
fn read(path: &Path) -> Result<Option<String>> {
    let bytes = match safe_write::read_bounded(path, MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::FileTooLarge => bail!("{} is larger than 1 MiB", path.display()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    String::from_utf8(bytes).map(Some).with_context(|| format!("{} is not UTF-8 text", path.display()))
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
///
/// A new table starts implicit: it gets no header of its own while it only holds sub-tables
/// (no empty `[links]` above `[links.data_caps]`). It is printed once it has keys.
fn child_table<'a>(parent: &'a mut dyn TableLike, key: &str) -> Result<&'a mut dyn TableLike> {
    if parent.get(key).is_none() {
        let mut t = toml_edit::Table::new();
        t.set_implicit(true);
        parent.insert(key, Item::Table(t));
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
/// the wanted value aren't written, so an untouched file stays byte-for-byte the same. A file
/// with CRLF line endings (as Windows editors write) keeps them.
pub fn apply(original: &str, s: &Settings) -> Result<String> {
    let text = apply_lf(original, s)?;
    if !uses_crlf(original) {
        return Ok(text);
    }
    let text = with_crlf(&text);
    Config::from_toml(&text).context("the new settings are not valid")?;
    Ok(text)
}

/// Whether `text` ends its lines with CRLF (its first line does).
fn uses_crlf(text: &str) -> bool {
    text.find('\n').is_some_and(|i| text[..i].ends_with('\r'))
}

/// `text` with every line ending CRLF.
fn with_crlf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// [`apply`], with LF line endings: toml_edit writes LF, also for a CRLF file.
fn apply_lf(original: &str, s: &Settings) -> Result<String> {
    let mut doc: DocumentMut = original.parse().context("the config file is not valid TOML")?;
    if doc.as_table().is_empty() && !original.trim().is_empty() {
        // Only comments (a new file has its header): toml_edit keeps them as the text after the
        // last table, so they would end up below the tables. Keep them at the top instead.
        let tables = apply_lf("", s)?;
        if tables.trim().is_empty() {
            return Ok(original.to_string());
        }
        let text = format!("{}\n\n{}", original.trim_end(), tables.trim_start());
        Config::from_toml(&text).context("the new settings are not valid")?;
        return Ok(text);
    }
    let current = Config::from_toml(original).ok().map(|c| Settings::from_config(&c));
    let changed = |f: &dyn Fn(&Settings) -> bool| current.as_ref().is_none_or(|c| !f(c));
    let root = doc.as_table_mut() as &mut dyn TableLike;

    if changed(&|c| c.ipv6 == s.ipv6) {
        set_root_value(root, "system", "ipv6", ipv6_text(s.ipv6).into())?;
    }
    if changed(&|c| c.keep_apps_inside == s.keep_apps_inside) {
        set_root_value(root, "system", "keep_apps_inside", s.keep_apps_inside.into())?;
    }
    if changed(&|c| c.outside_apps == s.outside_apps) {
        set_root_value(root, "system", "outside_apps", Value::Array(string_list(&s.outside_apps)))?;
    }
    if changed(&|c| c.game_enabled == s.game_enabled) {
        set_root_value(root, "game", "enabled", s.game_enabled.into())?;
    }
    if changed(&|c| c.auto_weights == s.auto_weights) {
        set_root_value(root, "links", "auto_weights", s.auto_weights.into())?;
    }
    if changed(&|c| c.data_saver == s.data_saver) {
        set_root_value(root, "links", "data_saver", s.data_saver.as_str().into())?;
    }
    if changed(&|c| c.excluded == s.excluded) {
        let list: Array = s.excluded.iter().map(String::as_str).collect();
        set_root_value(root, "links", "exclude", Value::Array(list))?;
    }
    if changed(&|c| c.notifications == s.notifications) {
        set_root_value(root, "notifications", "enabled", s.notifications.into())?;
    }
    if changed(&|c| c.data_caps == s.data_caps) {
        let links = child_table(root, "links")?;
        child_table(links, "data_caps")?;
        make_explicit(links, "data_caps");
        let caps = child_table(links, "data_caps")?;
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
    apply_tunnel(root, s, current.as_ref())?;
    apply_bonding(root, s, current.as_ref())?;
    apply_games(root, s, current.as_ref())?;

    let text = doc.to_string();
    Config::from_toml(&text).context("the new settings are not valid")?;
    Ok(text)
}

/// Lists longer than this are written one entry per line.
const ONE_LINE_LIST_MAX: usize = 3;

/// A list as a TOML array: on one line when short, else one entry per line.
fn string_list(entries: &[String]) -> Array {
    let mut a: Array = entries.iter().map(String::as_str).collect();
    if entries.len() > ONE_LINE_LIST_MAX {
        for v in a.iter_mut() {
            v.decor_mut().set_prefix("\n    ");
            v.decor_mut().set_suffix("");
        }
        a.set_trailing_comma(true);
        a.set_trailing("\n");
    }
    a
}

/// Write the `[tunnel]` keys whose setting differs from `current` (all of them if `None`). A new
/// table and new keys get a short comment.
fn apply_tunnel(root: &mut dyn TableLike, s: &Settings, current: Option<&Settings>) -> Result<()> {
    let changed = |f: &dyn Fn(&Settings) -> bool| current.is_none_or(|c| !f(c));
    let list = |v: &[String]| Some(Value::Array(string_list(v)));
    // (key, new value or `None` to remove it, comment for a new key)
    let mut edits: Vec<(&str, Option<Value>, &str)> = Vec::new();
    if changed(&|c| c.tunnel_mode == s.tunnel_mode) {
        let comment = "# Which new flows use the tunnel: \"off\", \"all\", \"only_listed\" or \"all_except\".";
        edits.push(("mode", Some(s.tunnel_mode.as_str().into()), comment));
    }
    if changed(&|c| c.tunnel_server == s.tunnel_server) {
        let comment = "# The server's IPv4 address and UDP port. Set by pairing.";
        edits.push(("server", s.tunnel_server.map(|a| a.to_string().into()), comment));
    }
    if changed(&|c| c.tunnel_server_key == s.tunnel_server_key) {
        let comment = "# The server's public key. Set by pairing.";
        edits.push(("server_key", s.tunnel_server_key.as_deref().map(Value::from), comment));
    }
    if changed(&|c| c.tunnel_apps == s.tunnel_apps) {
        edits.push(("apps", list(&s.tunnel_apps), "# Programs by file name, like \"discord.exe\"."));
    }
    if changed(&|c| c.tunnel_domains == s.tunnel_domains) {
        let comment = "# Domains, like \"klikbca.com\". \"*.go.id\" matches names below go.id, not go.id itself.";
        edits.push(("domains", list(&s.tunnel_domains), comment));
    }
    if changed(&|c| c.tunnel_priority == s.tunnel_priority) {
        let comment = "# Small and interactive packets (and listed games) go before bulk traffic in the tunnel.";
        edits.push(("priority", Some(s.tunnel_priority.into()), comment));
    }
    apply_table(root, "tunnel", TUNNEL_COMMENT, edits)
}

/// The comment above a `[bonding]` table that [`apply`] creates.
const BONDING_COMMENT: &str =
    "\n# Bonding: one connection through the tunnel over several links at once. See linkfuse.example.toml.\n";
/// The comment above a `[games]` table that [`apply`] creates.
const GAMES_COMMENT: &str = "\n# Listed games: their own route, and first in the tunnel. See linkfuse.example.toml.\n";

/// Write the `[bonding]` keys whose setting differs from `current` (all of them if `None`).
fn apply_bonding(root: &mut dyn TableLike, s: &Settings, current: Option<&Settings>) -> Result<()> {
    let (b, old) = (&s.bonding, current.map(|c| &c.bonding));
    let changed = |f: &dyn Fn(&BondingConfig) -> bool| old.is_none_or(|o| !f(o));
    let mut edits: Vec<(&str, Option<Value>, &str)> = Vec::new();
    if changed(&|o| o.enabled == b.enabled) {
        let comment = "# Bonding (whole-system mode with the tunnel, needs a LinkFuse 0.8 server). Off by default.";
        edits.push(("enabled", Some(b.enabled.into()), comment));
    }
    if changed(&|o| o.scope == b.scope) {
        let comment = "# Which tunnelled connections are bonded: \"all\", or \"listed\" (only the programs in apps).";
        edits.push(("scope", Some(b.scope.as_str().into()), comment));
    }
    if changed(&|o| o.apps == b.apps) {
        edits.push(("apps", Some(Value::Array(string_list(&b.apps))), "# Programs bonded with scope = \"listed\"."));
    }
    if changed(&|o| o.capped_links == b.capped_links) {
        let comment = "# Connections with a daily cap that may carry bonded traffic and second copies, by name.";
        edits.push(("capped_links", Some(Value::Array(string_list(&b.capped_links))), comment));
    }
    apply_table(root, "bonding", BONDING_COMMENT, edits)
}

/// Write the `[games]` keys whose setting differs from `current` (all of them if `None`).
fn apply_games(root: &mut dyn TableLike, s: &Settings, current: Option<&Settings>) -> Result<()> {
    let (g, old) = (&s.games, current.map(|c| &c.games));
    let changed = |f: &dyn Fn(&GamesConfig) -> bool| old.is_none_or(|o| !f(o));
    let mut edits: Vec<(&str, Option<Value>, &str)> = Vec::new();
    if changed(&|o| o.apps == g.apps) {
        let comment = "# Games by file name, each with its route: \"auto\", \"direct\" or \"server\".";
        edits.push(("apps", Some(Value::Array(games_list(&g.apps))), comment));
    }
    if changed(&|o| o.send_twice == g.send_twice) {
        let comment = "# Send every listed game's packets over two links at once (always through the server).";
        edits.push(("send_twice", Some(g.send_twice.into()), comment));
    }
    apply_table(root, "games", GAMES_COMMENT, edits)
}

/// `games.apps` as a TOML array of inline tables, laid out like [`string_list`].
fn games_list(games: &[GameEntry]) -> Array {
    let mut a = Array::new();
    for g in games {
        let mut t = toml_edit::InlineTable::new();
        t.insert("name", g.name.as_str().into());
        t.insert("route", g.route.as_str().into());
        a.push(t);
    }
    if games.len() > ONE_LINE_LIST_MAX {
        for v in a.iter_mut() {
            v.decor_mut().set_prefix("\n    ");
            v.decor_mut().set_suffix("");
        }
        a.set_trailing_comma(true);
        a.set_trailing("\n");
    }
    a
}

/// Apply `edits` (key, new value or `None` to remove it, comment for a new key) to the table
/// `name`, made with `table_comment` above it if missing. A new key gets its comment above it.
fn apply_table(
    root: &mut dyn TableLike,
    name: &str,
    table_comment: &str,
    edits: Vec<(&str, Option<Value>, &str)>,
) -> Result<()> {
    if edits.is_empty() || (edits.iter().all(|(_, v, _)| v.is_none()) && root.get(name).is_none()) {
        return Ok(());
    }
    if root.get(name).is_none() {
        let mut t = toml_edit::Table::new();
        t.decor_mut().set_prefix(table_comment);
        root.insert(name, Item::Table(t));
    }
    make_explicit(root, name);
    let t = child_table(root, name)?;
    for (key, v, comment) in edits {
        match v {
            None => {
                t.remove(key);
            }
            Some(v) if t.get(key).is_none() => {
                t.insert(key, Item::Value(v));
                if let Some(mut k) = t.key_mut(key) {
                    k.leaf_decor_mut().set_prefix(format!("{comment}\n"));
                }
            }
            Some(v) => set_value(t, key, v),
        }
    }
    Ok(())
}

/// The text of the config file after pairing with a tunnel server: sets `tunnel.server` and
/// `tunnel.server_key`. On the first pairing (no `tunnel.mode` in the file yet) it also sets
/// `mode = "all_except"` and, if there is no `tunnel.domains` yet, the suggested direct domains.
/// A mode or list already in the file (even `"off"` or an empty list) is kept.
pub fn apply_pairing(original: &str, server: SocketAddr, server_key: &str) -> Result<String> {
    let cfg = Config::from_toml(original).context("the config file is not valid")?;
    let doc: DocumentMut = original.parse().context("the config file is not valid TOML")?;
    let tunnel = doc.get("tunnel").and_then(Item::as_table_like);
    let has = |key: &str| tunnel.is_some_and(|t| t.contains_key(key));
    let mut s = Settings::from_config(&cfg);
    s.tunnel_server = Some(server);
    s.tunnel_server_key = Some(server_key.to_string());
    if !has("mode") {
        s.tunnel_mode = TunnelMode::AllExcept;
        if !has("domains") {
            s.tunnel_domains = SUGGESTED_DIRECT_DOMAINS.iter().map(|d| d.to_string()).collect();
        }
    }
    apply(original, &s)
}

/// [`apply_pairing`] on the config file at `path` (created if missing), written like [`save`].
/// Returns the new config.
pub fn save_pairing(path: &Path, server: SocketAddr, server_key: &str) -> Result<Config> {
    let existing = read(path)?;
    let original = existing.clone().unwrap_or_else(|| format!("{NEW_FILE_HEADER}\n"));
    let text = apply_pairing(&original, server, server_key)?;
    write(path, existing.as_deref(), &text)?;
    Config::from_toml(&text).context("re-reading the saved config")
}

/// Apply `s` to the config file at `path` (created if missing, starting with a header comment).
/// Keeps the previous file as `<name>.bak`. Returns the new config.
pub fn save(path: &Path, s: &Settings) -> Result<Config> {
    let existing = read(path)?;
    let original = existing.clone().unwrap_or_else(|| format!("{NEW_FILE_HEADER}\n"));
    let text = apply(&original, s)?;
    write(path, existing.as_deref(), &text)?;
    Config::from_toml(&text).context("re-reading the saved config")
}

/// `s`, but with the file's value (`file`) for every setting that `s` has as `loaded` had it:
/// the user didn't change those. The tunnel's server and key always come from `file`: only
/// pairing changes them.
fn merge_changes(file: &Settings, loaded: &Settings, s: &Settings) -> Settings {
    fn pick<T: Clone + PartialEq>(file: &T, loaded: &T, s: &T) -> T {
        if s == loaded { file.clone() } else { s.clone() }
    }
    Settings {
        ipv6: pick(&file.ipv6, &loaded.ipv6, &s.ipv6),
        keep_apps_inside: pick(&file.keep_apps_inside, &loaded.keep_apps_inside, &s.keep_apps_inside),
        outside_apps: pick(&file.outside_apps, &loaded.outside_apps, &s.outside_apps),
        game_enabled: pick(&file.game_enabled, &loaded.game_enabled, &s.game_enabled),
        auto_weights: pick(&file.auto_weights, &loaded.auto_weights, &s.auto_weights),
        data_saver: pick(&file.data_saver, &loaded.data_saver, &s.data_saver),
        data_caps: pick(&file.data_caps, &loaded.data_caps, &s.data_caps),
        excluded: pick(&file.excluded, &loaded.excluded, &s.excluded),
        notifications: pick(&file.notifications, &loaded.notifications, &s.notifications),
        tunnel_mode: pick(&file.tunnel_mode, &loaded.tunnel_mode, &s.tunnel_mode),
        tunnel_server: file.tunnel_server,
        tunnel_server_key: file.tunnel_server_key.clone(),
        tunnel_apps: pick(&file.tunnel_apps, &loaded.tunnel_apps, &s.tunnel_apps),
        tunnel_domains: pick(&file.tunnel_domains, &loaded.tunnel_domains, &s.tunnel_domains),
        tunnel_priority: pick(&file.tunnel_priority, &loaded.tunnel_priority, &s.tunnel_priority),
        bonding: BondingConfig {
            enabled: pick(&file.bonding.enabled, &loaded.bonding.enabled, &s.bonding.enabled),
            scope: pick(&file.bonding.scope, &loaded.bonding.scope, &s.bonding.scope),
            apps: pick(&file.bonding.apps, &loaded.bonding.apps, &s.bonding.apps),
            capped_links: pick(&file.bonding.capped_links, &loaded.bonding.capped_links, &s.bonding.capped_links),
        },
        games: GamesConfig {
            send_twice: pick(&file.games.send_twice, &loaded.games.send_twice, &s.games.send_twice),
            apps: pick(&file.games.apps, &loaded.games.apps, &s.games.apps),
        },
    }
}

/// [`save`] for a settings form that was filled from `loaded`: only the settings in `s` that
/// differ from `loaded` are written. The rest stay as the file has them now, so a form loaded
/// before another program changed the file (`linkfuse server pair`, a mode set by hand) can't undo
/// that. The tunnel's server and key always stay as the file has them. With no file, all of `s`
/// is written. Returns the new config.
///
/// The daily caps (`links.data_caps`), the connections not to use (`links.exclude`) and the
/// tunnel's apps and sites each count as one setting: when the user changed one cap (or one
/// entry), the whole table (or list) is written as the form has it, and a change made to
/// another cap (or entry) outside the window meanwhile is lost.
pub fn save_changes(path: &Path, loaded: &Settings, s: &Settings) -> Result<Config> {
    let existing = read(path)?;
    let merged = match &existing {
        Some(text) => {
            let cfg = Config::from_toml(text).with_context(|| format!("reading {}", path.display()))?;
            merge_changes(&Settings::from_config(&cfg), loaded, s)
        }
        None => Settings { tunnel_server: None, tunnel_server_key: None, ..s.clone() },
    };
    let original = existing.clone().unwrap_or_else(|| format!("{NEW_FILE_HEADER}\n"));
    let text = apply(&original, &merged)?;
    write(path, existing.as_deref(), &text)?;
    Config::from_toml(&text).context("re-reading the saved config")
}

/// Write the config file atomically (temp file + rename), keeping `previous` (the file as it was
/// read; `None` if there was none) as `.bak`. Both are written by [`safe_write::write_atomic`],
/// which never follows a link: the folder is one that programs running as you can change.
fn write(path: &Path, previous: Option<&str>, text: &str) -> Result<()> {
    if let Some(previous) = previous {
        safe_write::write_atomic(&path.with_extension("toml.bak"), previous.as_bytes())
            .context("keeping a backup of the config")?;
    }
    safe_write::write_atomic(path, text.as_bytes()).with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logfile::tests::skip_or_fail;
    use linkfuse_core::config::{BondingScope, GameRouteChoice};

    const USER_FILE: &str = "# My LinkFuse settings\n\n[links.data_caps]\n# phone\n\"Ethernet 3\" = 1024 # mobile\n\n[proxy]\nsocks_listen = \"127.0.0.1:1080\" # keep\n";

    #[test]
    fn settings_rewrites_bool_data_saver_as_string() {
        let src = "# mine\n[links]\n# keep me\ndata_saver = true\n";
        let mut s = Settings::from_config(&Config::from_toml(src).expect("valid"));
        s.data_saver = DataSaver::Backup;
        let out = apply(src, &s).expect("applies");
        assert!(out.contains("# keep me\ndata_saver = \"backup\"\n"), "{out}");
        assert_eq!(out.matches("data_saver").count(), 1, "{out}");
    }

    fn wanted() -> Settings {
        Settings {
            ipv6: Ipv6Mode::Route,
            keep_apps_inside: true,
            outside_apps: Vec::new(),
            game_enabled: false,
            auto_weights: false,
            data_saver: DataSaver::Off,
            data_caps: BTreeMap::from([("ethernet 3".to_string(), 2048), ("Wi-Fi".to_string(), 500)]),
            excluded: BTreeSet::new(),
            notifications: true,
            tunnel_mode: TunnelMode::Off,
            tunnel_server: None,
            tunnel_server_key: None,
            tunnel_apps: Vec::new(),
            tunnel_domains: Vec::new(),
            tunnel_priority: true,
            bonding: BondingConfig::default(),
            games: GamesConfig::default(),
        }
    }

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const OTHER_KEY: &str = "HwECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    fn server() -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 7], 443))
    }

    const TUNNEL_FILE: &str = "# mine\n\n[tunnel]\n# my server\nmode = \"all_except\" # was all\n\
        server = \"203.0.113.7:443\"\nserver_key = \"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\"\n\
        apps = [\"discord.exe\"] # chat\n# banks\ndomains = [ \"klikbca.com\",  \"*.go.id\" ]\n";

    #[test]
    fn settings_round_trip_keeps_comments() {
        let cfg = Config::from_toml(TUNNEL_FILE).expect("valid");
        let same = Settings::from_config(&cfg);
        assert_eq!(same.tunnel_mode, TunnelMode::AllExcept);
        assert_eq!(same.tunnel_server, Some(server()));
        assert_eq!(same.tunnel_server_key.as_deref(), Some(KEY));
        assert_eq!(same.tunnel_apps, ["discord.exe"]);
        assert_eq!(same.tunnel_domains, ["klikbca.com", "*.go.id"]);
        assert_eq!(apply(TUNNEL_FILE, &same).expect("apply"), TUNNEL_FILE, "unchanged: byte for byte");

        // Change the mode and the apps only: those two values are rewritten, nothing else.
        let mut s = same.clone();
        s.tunnel_mode = TunnelMode::OnlyListed;
        s.tunnel_apps.push("steam.exe".into());
        let out = apply(TUNNEL_FILE, &s).expect("apply");
        assert!(out.contains("# my server\nmode = \"only_listed\" # was all\n"), "{out}");
        assert!(out.contains("apps = [\"discord.exe\", \"steam.exe\"] # chat\n"), "{out}");
        assert!(out.contains("# banks\ndomains = [ \"klikbca.com\",  \"*.go.id\" ]\n"), "untouched:\n{out}");
        assert!(out.contains("server = \"203.0.113.7:443\"\n"), "{out}");
        assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")), s);

        // Each mode is written as its string; a new key and server replace the old ones.
        for mode in [TunnelMode::Off, TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept] {
            let mut s = same.clone();
            s.tunnel_mode = mode;
            let out = apply(TUNNEL_FILE, &s).expect("apply");
            assert!(out.contains(&format!("mode = \"{}\"", mode.as_str())), "{out}");
            assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")), s);
        }
        let mut s = same.clone();
        s.tunnel_server = Some(SocketAddr::from(([198, 51, 100, 2], 51820)));
        s.tunnel_server_key = Some(OTHER_KEY.into());
        let out = apply(TUNNEL_FILE, &s).expect("apply");
        assert!(out.contains("server = \"198.51.100.2:51820\"\n") && out.contains(OTHER_KEY), "{out}");
        assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")), s);

        // Clearing the server and key removes them; clearing a list leaves an empty one.
        let mut s = same.clone();
        s.tunnel_server = None;
        s.tunnel_server_key = None;
        s.tunnel_domains.clear();
        let out = apply(TUNNEL_FILE, &s).expect("apply");
        assert!(!out.contains("server =") && !out.contains("server_key") && out.contains("domains = []"), "{out}");
        assert!(out.contains("# my server") && out.contains("# chat"), "{out}");
        assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")), s);

        // A bad entry is refused, not written.
        let mut s = same.clone();
        s.tunnel_domains.push("not a domain".into());
        assert!(apply(TUNNEL_FILE, &s).is_err());
    }

    #[test]
    fn a_new_tunnel_section_gets_comments() {
        let mut s = wanted();
        s.tunnel_mode = TunnelMode::All;
        s.tunnel_apps = vec!["discord.exe".into()];
        let out = apply(&format!("{NEW_FILE_HEADER}\n"), &s).expect("apply");
        assert!(out.starts_with(&format!("{NEW_FILE_HEADER}\n\n[")), "{out}");
        let tunnel = out.get(out.find("[tunnel]").expect("a [tunnel] table")..).expect("slice");
        assert!(out[..out.find("[tunnel]").expect("table")].trim_end().ends_with(TUNNEL_COMMENT.trim_end()), "{out}");
        assert!(tunnel.contains("mode = \"all\""), "{out}");
        assert!(tunnel.contains("# Which new flows use the tunnel: \"off\", \"all\", \"only_listed\" or \"all_except\".\nmode"), "{out}");
        assert!(tunnel.contains("apps = [\"discord.exe\"]"), "{out}");
        assert!(!tunnel.contains("domains"), "unchanged lists are not written:\n{out}");
        assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")), s);
    }

    #[test]
    fn first_pairing_on_a_fresh_file_writes_all_except_and_the_suggested_list() {
        for original in [String::new(), format!("{NEW_FILE_HEADER}\n"), USER_FILE.to_string()] {
            let out = apply_pairing(&original, server(), KEY).expect("pair");
            let cfg = Config::from_toml(&out).expect("valid");
            assert_eq!(cfg.tunnel.mode, TunnelMode::AllExcept, "{out}");
            assert_eq!(cfg.tunnel.server, Some(server()));
            assert_eq!(cfg.tunnel.server_key.as_deref(), Some(KEY));
            assert_eq!(cfg.tunnel.domains, SUGGESTED_DIRECT_DOMAINS, "{out}");
            assert!(cfg.tunnel.apps.is_empty());
            assert!(out.contains(TUNNEL_COMMENT.trim()), "{out}");
        }
        // A copy of the example file counts as fresh too: it leaves mode and domains out.
        let example = include_str!("../../../linkfuse.example.toml");
        let cfg = Config::from_toml(&apply_pairing(example, server(), KEY).expect("pair")).expect("valid");
        assert_eq!(cfg.tunnel.mode, TunnelMode::AllExcept);
        assert_eq!(cfg.tunnel.domains, SUGGESTED_DIRECT_DOMAINS);
        // In the example, the new keys come after its explanation, not above it.
        let out = apply_pairing(example, server(), KEY).expect("pair");
        let tunnel = &out[out.find("[tunnel]").expect("table")..];
        let at = |s: &str| tunnel.find(s).unwrap_or_else(|| panic!("{s} missing:\n{tunnel}"));
        assert!(at("# Domain names") < at("\nmode = \"all_except\""), "{tunnel}");
        assert!(at("apps = []") < at("\nmode = \"all_except\""), "{tunnel}");
        assert!(tunnel.trim_end().ends_with(']'), "nothing left below the new keys:\n{tunnel}");
        let kept = apply_pairing(USER_FILE, server(), KEY).expect("pair");
        assert!(kept.contains("# phone") && kept.contains("# keep"), "{kept}");
    }

    #[test]
    fn a_long_list_is_written_one_entry_per_line() {
        let out = apply_pairing("", server(), KEY).expect("pair");
        let lines: String = SUGGESTED_DIRECT_DOMAINS.iter().map(|d| format!("    \"{d}\",\n")).collect();
        assert!(out.contains(&format!("domains = [\n{lines}]\n")), "{out}");
        // Short lists stay on one line.
        let mut s = Settings::from_config(&Config::default());
        s.tunnel_apps = vec!["a.exe".into(), "b.exe".into(), "c.exe".into()];
        assert!(apply("", &s).expect("apply").contains("apps = [\"a.exe\", \"b.exe\", \"c.exe\"]\n"));
    }

    #[test]
    fn first_pairing_keeps_an_existing_mode_and_list() {
        // A mode the user chose (even "off") and the lists stay; only server and key change.
        let file = "[tunnel]\nmode = \"off\" # not yet\ndomains = [\"example.com\"]\n";
        let out = apply_pairing(file, server(), KEY).expect("pair");
        let cfg = Config::from_toml(&out).expect("valid");
        assert_eq!(cfg.tunnel.mode, TunnelMode::Off);
        assert_eq!(cfg.tunnel.domains, ["example.com"]);
        assert!(out.contains("mode = \"off\" # not yet"), "{out}");
        assert_eq!((cfg.tunnel.server, cfg.tunnel.server_key.as_deref()), (Some(server()), Some(KEY)));

        // No mode yet but a list: the mode is set, the list is kept (even an empty one).
        for (file, want) in [
            ("[tunnel]\ndomains = [\"example.com\"]\n", vec!["example.com"]),
            ("[tunnel]\ndomains = []\n", vec![]),
        ] {
            let cfg = Config::from_toml(&apply_pairing(file, server(), KEY).expect("pair")).expect("valid");
            assert_eq!(cfg.tunnel.mode, TunnelMode::AllExcept);
            assert_eq!(cfg.tunnel.domains, want);
        }

        // Pairing again with a new server keeps everything the user set meanwhile.
        let paired = apply_pairing("", server(), KEY).expect("pair");
        let mut s = Settings::from_config(&Config::from_toml(&paired).expect("valid"));
        s.tunnel_mode = TunnelMode::All;
        s.tunnel_domains.retain(|d| d != "*.go.id");
        let edited = apply(&paired, &s).expect("apply");
        let again = Config::from_toml(&apply_pairing(&edited, server(), OTHER_KEY).expect("pair")).expect("valid");
        assert_eq!(again.tunnel.mode, TunnelMode::All);
        assert_eq!(again.tunnel.domains, s.tunnel_domains);
        assert_eq!(again.tunnel.server_key.as_deref(), Some(OTHER_KEY));

        assert!(apply_pairing("", server(), "not a key").is_err(), "a bad key is refused");
    }

    #[test]
    fn save_pairing_writes_the_file() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-pair-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = save_pairing(&path, server(), KEY).expect("save");
        assert_eq!(cfg.tunnel.mode, TunnelMode::AllExcept);
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.starts_with(NEW_FILE_HEADER), "{text}");
        assert_eq!(Config::from_toml(&text).expect("valid").tunnel, cfg.tunnel);
        let cfg = save_pairing(&path, server(), OTHER_KEY).expect("save again");
        assert_eq!(cfg.tunnel.server_key.as_deref(), Some(OTHER_KEY));
        assert!(std::fs::read_to_string(path.with_extension("toml.bak")).expect("bak").contains(KEY));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_changes_takes_the_server_and_key_from_the_file() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-keep-pair-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        // No file: no pairing, whatever the settings say.
        let mut s = wanted();
        s.tunnel_server = Some(server());
        s.tunnel_server_key = Some(KEY.into());
        let loaded = s.clone();
        let cfg = save_changes(&path, &loaded, &s).expect("save");
        assert_eq!((cfg.tunnel.server, cfg.tunnel.server_key), (None, None));
        assert_eq!(cfg.game.enabled, s.game_enabled, "with no file, all of the settings are written");
        // Paired in the file (elsewhere): kept, and the other settings are saved.
        save_pairing(&path, server(), OTHER_KEY).expect("paired");
        s.tunnel_server = None;
        s.tunnel_server_key = Some(KEY.into());
        s.game_enabled = !s.game_enabled;
        let cfg = save_changes(&path, &loaded, &s).expect("save");
        assert_eq!((cfg.tunnel.server, cfg.tunnel.server_key.as_deref()), (Some(server()), Some(OTHER_KEY)));
        assert_eq!(cfg.game.enabled, s.game_enabled);
        assert_eq!(Config::from_toml(&std::fs::read_to_string(&path).expect("read")).expect("valid").tunnel, cfg.tunnel);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_changes_writes_only_what_differs_from_the_loaded_settings() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-changes-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        save(&path, &wanted()).expect("first save");
        let loaded = Settings::from_config(&Config::load(&path).expect("valid"));
        // Another program changes a cap, the mode and a list.
        let mut outside = loaded.clone();
        outside.data_caps.insert("Phone".into(), 77);
        outside.tunnel_mode = TunnelMode::All;
        outside.tunnel_apps = vec!["a.exe".into()];
        save(&path, &outside).expect("outside");
        // The form changes only game mode.
        let mut edit = loaded.clone();
        edit.game_enabled = !edit.game_enabled;
        let cfg = save_changes(&path, &loaded, &edit).expect("save");
        let now = Settings::from_config(&cfg);
        assert_eq!(now.game_enabled, edit.game_enabled);
        assert_eq!((now.tunnel_mode, now.tunnel_apps.as_slice()), (TunnelMode::All, &["a.exe".to_string()][..]));
        assert_eq!(now.data_caps.get("Phone"), Some(&77));
        // A setting the form did change wins over the file.
        edit.tunnel_mode = TunnelMode::OnlyListed;
        let cfg = save_changes(&path, &loaded, &edit).expect("save");
        assert_eq!(cfg.tunnel.mode, TunnelMode::OnlyListed);
        let _ = std::fs::remove_dir_all(&dir);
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
        assert_eq!(cfg.links.data_saver, DataSaver::Off);
        // Existing key spelling reused (no duplicate "ethernet 3"), new cap added.
        assert_eq!(cfg.links.data_caps.len(), 2);
        assert_eq!(cfg.links.data_cap_bytes("Ethernet 3"), Some(2048 * 1024 * 1024));
        assert!(out.contains("\"Ethernet 3\" = 2048"));
        assert_eq!(cfg.links.data_cap_bytes("Wi-Fi"), Some(500 * 1024 * 1024));
    }

    #[test]
    fn keep_apps_inside_is_written_only_when_changed() {
        let file = "[system]\n# mine\nipv6 = \"pass\" # why\noutside_apps = ['C:\\VPN\\vpn.exe'] # my VPN\n";
        let loaded = Settings::from_config(&Config::from_toml(file).expect("valid"));
        assert!(loaded.keep_apps_inside);
        assert_eq!(loaded.outside_apps, [r"C:\VPN\vpn.exe"]);
        assert_eq!(apply(file, &loaded).expect("apply"), file);

        let mut s = loaded.clone();
        s.keep_apps_inside = false;
        s.outside_apps.push(r"D:\Ünï\b.exe".into());
        let out = apply(file, &s).expect("apply");
        assert!(out.starts_with("[system]\n# mine\nipv6 = \"pass\" # why\n") && out.contains("# my VPN"), "{out}");
        assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")), s, "round trip");

        // Saving another setting keeps a list that was edited outside the window meanwhile.
        let mut form = loaded.clone();
        form.game_enabled = !form.game_enabled;
        let merged = merge_changes(&s, &loaded, &form);
        assert_eq!((merged.keep_apps_inside, &merged.outside_apps), (false, &s.outside_apps));
        // And the form's own change wins.
        form.outside_apps.clear();
        assert!(merge_changes(&s, &loaded, &form).outside_apps.is_empty());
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
    fn a_crlf_file_keeps_its_line_endings() {
        // Notepad and other Windows editors write CRLF.
        let crlf = USER_FILE.replace('\n', "\r\n");
        let cfg = Config::from_toml(&crlf).expect("valid");
        assert_eq!(apply(&crlf, &Settings::from_config(&cfg)).expect("apply"), crlf, "unchanged: byte for byte");

        // A change (new keys, a new table, a long list) is written with CRLF too.
        let mut s = wanted();
        s.tunnel_domains = SUGGESTED_DIRECT_DOMAINS.iter().map(|d| d.to_string()).collect();
        let out = apply(&crlf, &s).expect("apply");
        assert_ne!(out, crlf);
        assert!(out.contains("\r\n") && !out.replace("\r\n", "").contains('\n'), "only CRLF: {out:?}");
        assert!(out.starts_with("# My LinkFuse settings\r\n\r\n"), "{out:?}");
        assert!(out.contains("[links.data_caps]\r\n# phone\r\n"), "{out:?}");
        // The same edit as on the LF file, only with CRLF.
        assert_eq!(out, apply(USER_FILE, &s).expect("apply").replace('\n', "\r\n"));

        // A comments-only file (as made by `save`) too.
        let header = format!("{NEW_FILE_HEADER}\r\n");
        let out = apply(&header, &wanted()).expect("apply");
        assert!(out.starts_with(&header) && !out.replace("\r\n", "").contains('\n'), "{out:?}");

        // An LF file stays LF.
        let out = apply(USER_FILE, &s).expect("apply");
        assert!(!out.contains('\r'), "{out:?}");
    }

    #[test]
    fn a_crlf_file_keeps_its_line_endings_when_a_cap_moves() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-crlf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("linkfuse.toml");
        std::fs::write(&path, USER_FILE.replace('\n', "\r\n")).expect("write");
        assert!(move_cap(&path, "Ethernet 3", "Ethernet 4").expect("move"));
        let out = std::fs::read_to_string(&path).expect("read");
        assert_eq!(out, USER_FILE.replace("Ethernet 3", "Ethernet 4").replace('\n', "\r\n"));
        let _ = std::fs::remove_dir_all(&dir);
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
    fn save_replaces_a_stale_temp_file_and_backup() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-stale-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(&path, USER_FILE).expect("write");
        std::fs::write(path.with_extension("toml.tmp"), "left over").expect("write");
        std::fs::write(path.with_extension("toml.bak"), "an older backup, longer than the file is now ...").expect("write");
        save(&path, &wanted()).expect("save");
        assert_eq!(std::fs::read_to_string(path.with_extension("toml.bak")).expect("bak"), USER_FILE);
        assert!(!path.with_extension("toml.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hard_link_at_the_backup_name_is_not_written_through() {
        // Copying onto the backup name used to write through such a link into another file.
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-hardlink-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(&path, USER_FILE).expect("write");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim").expect("write");
        std::fs::hard_link(&victim, path.with_extension("toml.bak")).expect("hard link");
        save(&path, &wanted()).expect("save");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim");
        assert_eq!(std::fs::read_to_string(path.with_extension("toml.bak")).expect("bak"), USER_FILE);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn planted_links_at_the_backup_and_temp_names_are_not_followed() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-links-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(&path, USER_FILE).expect("write");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim").expect("write");
        if let Err(e) = std::os::windows::fs::symlink_file(&victim, path.with_extension("toml.bak")) {
            skip_or_fail(&format!("can't make a file link here ({e}); needs Developer Mode or admin"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        std::os::windows::fs::symlink_file(&victim, path.with_extension("toml.tmp")).expect("second link");
        save(&path, &wanted()).expect("save");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "victim", "the links' target is unchanged");
        assert_eq!(std::fs::read_to_string(path.with_extension("toml.bak")).expect("bak"), USER_FILE);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_link_at_the_settings_file_is_not_read() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-readlink-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let victim = dir.join("victim.toml");
        std::fs::write(&victim, USER_FILE).expect("write");
        if let Err(e) = std::os::windows::fs::symlink_file(&victim, &path) {
            skip_or_fail(&format!("can't make a file link here ({e}); needs Developer Mode or admin"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert!(load(&path).is_err(), "a link is an error, not read");
        assert!(save(&path, &wanted()).is_err(), "and not saved over");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), USER_FILE);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_file_starts_with_its_header_comment() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-header-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        save(&path, &wanted()).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.starts_with(&format!("{NEW_FILE_HEADER}\n\n[")), "header first, then the tables:\n{text}");
        assert_eq!(text.matches(NEW_FILE_HEADER).count(), 1, "{text}");
        assert_eq!(Settings::from_config(&Config::from_toml(&text).expect("valid")), wanted());
        // Saving again (a new table too) keeps the header at the top.
        let mut s = wanted();
        s.ipv6 = Ipv6Mode::Block;
        s.notifications = false;
        save(&path, &s).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.starts_with(&format!("{NEW_FILE_HEADER}\n\n[")), "{text}");
        assert_eq!(text.matches(NEW_FILE_HEADER).count(), 1, "{text}");
        assert_eq!(Settings::from_config(&Config::from_toml(&text).expect("valid")), s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn only_a_cap() -> Settings {
        let mut s = Settings::from_config(&Config::default());
        s.data_caps.insert("Ethernet 4".into(), 1024);
        s
    }

    fn header_lines(text: &str, header: &str) -> usize {
        text.lines().filter(|l| l.trim_end() == header).count()
    }

    #[test]
    fn a_new_file_with_only_a_cap_has_no_empty_links_header() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-implicit-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        save(&path, &only_a_cap()).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.starts_with(&format!("{NEW_FILE_HEADER}\n\n[links.data_caps]\n")), "{text}");
        assert_eq!(header_lines(&text, "[links]"), 0, "{text}");
        assert!(text.contains("\"Ethernet 4\" = 1024"), "{text}");
        assert_eq!(Settings::from_config(&Config::from_toml(&text).expect("valid")), only_a_cap());

        // Turning data saver off later gives `[links]` its key, printed once.
        let mut s = only_a_cap();
        s.data_saver = DataSaver::Off;
        save(&path, &s).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.starts_with(&format!("{NEW_FILE_HEADER}\n\n[links]\ndata_saver = \"off\"\n")), "{text}");
        assert_eq!(header_lines(&text, "[links]"), 1, "{text}");
        assert_eq!(text.matches("data_saver").count(), 1, "{text}");
        assert_eq!(header_lines(&text, "[links.data_caps]"), 1, "{text}");
        assert_eq!(Settings::from_config(&Config::from_toml(&text).expect("valid")), s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_file_with_a_links_key_and_a_cap() {
        let mut s = only_a_cap();
        s.data_saver = DataSaver::Off;
        let out = apply(&format!("{NEW_FILE_HEADER}\n"), &s).expect("apply");
        assert!(out.starts_with(&format!("{NEW_FILE_HEADER}\n\n[links]\ndata_saver = \"off\"\n")), "{out}");
        assert_eq!(header_lines(&out, "[links]"), 1, "{out}");
        let at = |h: &str| out.find(h).unwrap_or(usize::MAX);
        assert!(at("data_saver = \"off\"") < at("[links.data_caps]"), "{out}");
        assert!(out.contains("\"Ethernet 4\" = 1024"), "{out}");
        assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")), s);
    }

    #[test]
    fn an_explicit_empty_links_header_is_kept() {
        let file = "# mine\n\n[links]\n\n[links.data_caps]\n\"Ethernet 4\" = 1024\n";
        let same = Settings::from_config(&Config::from_toml(file).expect("valid"));
        assert_eq!(apply(file, &same).expect("apply"), file);
        // Changing a cap keeps it too.
        let mut s = same.clone();
        s.data_caps.insert("Ethernet 4".into(), 2048);
        let out = apply(file, &s).expect("apply");
        assert_eq!(out, file.replace("1024", "2048"));
    }

    #[test]
    fn a_file_with_only_comments_keeps_them_at_the_top() {
        // Finish in the first-run setup with no changes writes only the header.
        let header_only = format!("{NEW_FILE_HEADER}\n");
        let defaults = Settings::from_config(&Config::default());
        assert_eq!(apply(&header_only, &defaults).expect("apply"), header_only, "nothing to write");
        let out = apply(&header_only, &wanted()).expect("apply");
        assert!(out.starts_with(&format!("{NEW_FILE_HEADER}\n\n[")), "{out}");
        assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")), wanted());
        let mine = "# mine\n\n# second comment\n";
        let out = apply(mine, &wanted()).expect("apply");
        assert!(out.starts_with("# mine\n\n# second comment\n\n["), "{out}");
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

    /// A 0.7.1 file: no `[bonding]`, no `[games]`, no `tunnel.priority`.
    const OLD_FILE: &str = "# mine\n\n[links.data_caps]\n# phone\n\"Ethernet 3\" = 1024 # mobile\n\n\
        [tunnel]\n# my server\nmode = \"all_except\"\napps = [\"discord.exe\"] # chat\n";

    fn game_entries(list: &[(&str, GameRouteChoice)]) -> Vec<GameEntry> {
        list.iter().map(|(n, r)| GameEntry { name: n.to_string(), route: *r }).collect()
    }

    #[test]
    fn settings_editor_keeps_comments_for_new_keys() {
        for crlf in [false, true] {
            let original = if crlf { OLD_FILE.replace('\n', "\r\n") } else { OLD_FILE.to_string() };
            let same = Settings::from_config(&Config::from_toml(&original).expect("valid"));
            assert!(same.tunnel_priority, "priority on by default");
            assert_eq!((&same.bonding, &same.games), (&BondingConfig::default(), &GamesConfig::default()));
            assert_eq!(apply(&original, &same).expect("apply"), original, "unchanged: byte for byte");

            let mut s = same.clone();
            s.tunnel_priority = false;
            s.bonding = BondingConfig {
                enabled: true,
                scope: BondingScope::Listed,
                apps: vec!["idman.exe".into()],
                capped_links: vec!["Ethernet 3".into()],
            };
            s.games = GamesConfig {
                send_twice: true,
                apps: game_entries(&[("cs2.exe", GameRouteChoice::Auto), ("valorant.exe", GameRouteChoice::Server)]),
            };
            let out = apply(&original, &s).expect("apply");
            assert_eq!(Settings::from_config(&Config::from_toml(&out).expect("valid")), s, "{out}");
            let lf = out.replace("\r\n", "\n");
            if crlf {
                assert!(!out.replace("\r\n", "").contains('\n'), "only CRLF: {out:?}");
            } else {
                assert!(!out.contains('\r'), "{out:?}");
            }
            // The old comments stay.
            assert!(lf.starts_with("# mine\n\n[links.data_caps]\n# phone\n\"Ethernet 3\" = 1024 # mobile\n"), "{lf}");
            assert!(lf.contains("[tunnel]\n# my server\nmode = \"all_except\"\n"), "{lf}");
            assert!(lf.contains("apps = [\"discord.exe\"] # chat\n"), "{lf}");
            // The new keys and tables come with a short comment each.
            for (key, comment) in [
                ("priority = false", "# Small and interactive packets"),
                ("enabled = true", "# Bonding"),
                ("scope = \"listed\"", "# Which tunnelled connections are bonded"),
                ("apps = [\"idman.exe\"]", "# Programs bonded"),
                ("capped_links = [\"Ethernet 3\"]", "# Connections with a daily cap"),
                ("send_twice = true", "# Send every listed game's packets"),
            ] {
                let at = lf.find(key).unwrap_or_else(|| panic!("{key} missing:\n{lf}"));
                let before = &lf[..at];
                let line_start = before.trim_end_matches('\n').rfind('\n').map_or(0, |i| i + 1);
                assert!(before[line_start..].starts_with(comment), "{key} has its comment:\n{lf}");
            }
            assert!(lf.contains("[bonding]") && lf.contains("[games]"), "{lf}");
            assert!(
                lf.contains("{ name = \"cs2.exe\", route = \"auto\" }")
                    && lf.contains("{ name = \"valorant.exe\", route = \"server\" }"),
                "{lf}"
            );
            // Applying the same settings again changes nothing.
            assert_eq!(apply(&out, &s).expect("apply"), out);

            // Changing one value keeps the comments that are now there.
            let mut s2 = s.clone();
            s2.bonding.scope = BondingScope::All;
            s2.games.apps.push(GameEntry { name: "dota2.exe".into(), route: GameRouteChoice::Direct });
            let out2 = apply(&out, &s2).expect("apply");
            assert_eq!(Settings::from_config(&Config::from_toml(&out2).expect("valid")), s2);
            let lf2 = out2.replace("\r\n", "\n");
            assert!(lf2.contains("# Which tunnelled connections are bonded"), "{lf2}");
            assert!(lf2.contains("scope = \"all\""), "{lf2}");
            assert_eq!(lf2.matches("[bonding]").count(), 1);

            // Bad entries are refused, not written.
            let mut bad = s.clone();
            bad.games.apps.push(GameEntry { name: "not a program".into(), route: GameRouteChoice::Auto });
            assert!(apply(&original, &bad).is_err());
            let mut bad = s.clone();
            bad.bonding.capped_links.push(" padded".into());
            assert!(apply(&original, &bad).is_err());
        }
    }

    #[test]
    fn save_changes_keeps_bonding_and_games_changed_elsewhere() {
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-bonding-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("linkfuse.toml");
        std::fs::write(&path, OLD_FILE).expect("write");
        let loaded = load(&path).expect("load").expect("some");
        // Meanwhile the engine renamed a capped link (a phone moved) in the file.
        let mut elsewhere = loaded.clone();
        elsewhere.bonding.capped_links = vec!["Ethernet 4".into()];
        save(&path, &elsewhere).expect("save");
        // The form only turns send twice on.
        let mut s = loaded.clone();
        s.games.send_twice = true;
        let cfg = save_changes(&path, &loaded, &s).expect("save");
        assert!(cfg.games.send_twice);
        assert_eq!(cfg.bonding.capped_links, ["Ethernet 4"], "the change made elsewhere stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_moved_cap_takes_its_capped_link_entry_along() {
        let file = "[links.data_caps]\n\"Ethernet 3\" = 1024\n\n\
            [bonding]\n# phones\ncapped_links = [\"ethernet 3\", \"Wi-Fi\"] # ok\n";
        let dir = std::env::temp_dir().join(format!("linkfuse-settings-move-bonding-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("linkfuse.toml");
        for crlf in [false, true] {
            let original = if crlf { file.replace('\n', "\r\n") } else { file.to_string() };
            std::fs::write(&path, &original).expect("write");
            assert!(move_cap(&path, "Ethernet 3", "Ethernet 4").expect("move"));
            let out = std::fs::read_to_string(&path).expect("read");
            let want = file.replace("\"Ethernet 3\" = ", "\"Ethernet 4\" = ");
            let want = want.replace("\"ethernet 3\"", "\"Ethernet 4\"");
            let want = if crlf { want.replace('\n', "\r\n") } else { want };
            assert_eq!(out, want, "only the names changed");
        }
        // The new name already listed: the old entry goes.
        let mut s = Settings::from_config(&Config::from_toml(file).expect("valid"));
        s.bonding.capped_links.push("Ethernet 4".into());
        assert!(s.move_cap("Ethernet 3", "Ethernet 4"));
        assert_eq!(s.bonding.capped_links, ["Wi-Fi", "Ethernet 4"]);
        // An unlisted link's cap moves alone.
        let mut s = Settings::from_config(&Config::from_toml(USER_FILE).expect("valid"));
        assert!(s.move_cap("Ethernet 3", "Ethernet 4"));
        assert!(s.bonding.capped_links.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
