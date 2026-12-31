//! The Settings screen's Tunnel card: the tunnel mode, pairing this PC with your server, and the
//! lists of apps and sites.
//!
//! The mode and the lists are part of the form and saved from the save bar, like every other
//! setting; a running LinkFuse then applies them to new connections without a restart. Pairing
//! and a new key for this PC are saved at once (see `LinkFuseApp::tunnel_action`).
//!
//! Pairing also saves the pairing record, which only an administrator can write (see
//! `linkfuse_engine::pairing_record`). A pairing without a record (as after an update from
//! 0.6) is shown with Confirm; one that differs from its record offers to pair again. So does
//! one without a record when this Windows user confirmed another settings file: never Confirm.

use super::{LinkFuseApp, SettingsForm};
use crate::controller::{Command, Phase, Shared, lock};
use crate::theme::*;
use crate::widgets::{self, ButtonStyle, Tone};
use eframe::egui::{self, Align, Id, Layout, RichText, Ui};
use linkfuse_core::config::{
    BondingScope, GameEntry, GameRouteChoice, MAX_GAMES, MAX_OUTSIDE_APPS, MAX_TUNNEL_ENTRIES, TunnelConfig, TunnelMode,
    normalize_program_path,
};
use linkfuse_core::game_routes::{GameRoute, Learned};
use linkfuse_core::tunnel_rules::{normalize_app, normalize_domain};
use linkfuse_engine::pairing::{self, PublicKey, fingerprint};
use linkfuse_engine::pairing_record::{self, PairingCheck, PairingRecord, PairingStore};
use linkfuse_engine::settings::{self, Settings};
use linkfuse_engine::{Features, TunnelState, paths, tunnel_key};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::Instant;

/// The longest text the address, key and list fields take (longer is never valid).
const MAX_FIELD_CHARS: usize = 300;
/// An entry quoted in a message is cut to this many characters.
const MAX_SHOWN_CHARS: usize = 40;

/// The modes, as the segmented control shows them.
const MODES: [(TunnelMode, &str); 4] = [
    (TunnelMode::Off, "Off"),
    (TunnelMode::All, "All"),
    (TunnelMode::OnlyListed, "Only listed"),
    (TunnelMode::AllExcept, "All except listed"),
];

/// The line under the mode control.
pub(super) fn mode_help(mode: TunnelMode) -> &'static str {
    match mode {
        TunnelMode::Off => "Everything uses your connections directly.",
        TunnelMode::All => "Everything goes through your server, except local network traffic. The lists below are not used.",
        TunnelMode::OnlyListed => "Only the apps and sites below go through your server.",
        TunnelMode::AllExcept => "Everything goes through your server, except the apps and sites below.",
    }
}

/// Whether the settings name a server and its key.
pub(super) fn is_paired(s: &Settings) -> bool {
    s.tunnel_server.is_some() && s.tunnel_server_key.is_some()
}

/// Whether the mode control can be used, and the line under it. Until the PC is paired the
/// control is greyed out and says why.
pub(super) fn mode_control(s: &Settings) -> (bool, &'static str) {
    if is_paired(s) {
        (true, mode_help(s.tunnel_mode))
    } else {
        (false, "Pair this PC with your server first (see Server below).")
    }
}

/// A message from the shared checks as a sentence: a capital first letter and a full stop.
pub(super) fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let mut out: String = chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default();
    if !out.is_empty() && !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// The banner for why a running LinkFuse couldn't start the tunnel (Overview and this card).
pub(super) fn problem_text(why: &str) -> String {
    format!("The tunnel can't start: {}", sentence(why))
}

/// What was wrong with the pairing fields, per field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct PairingErrors {
    pub(super) address: Option<String>,
    pub(super) key: Option<String>,
}

/// The pairing fields, checked with the same rules as `linkfuse server pair`. `own`: this PC's
/// public key.
pub(super) fn check_pairing(address: &str, key: &str, own: &PublicKey) -> Result<(SocketAddr, PublicKey), PairingErrors> {
    let address = pairing::check_server_address(address);
    let key = pairing::check_server_key(key, own);
    match (address, key) {
        (Ok(a), Ok(k)) => Ok((a, k)),
        (a, k) => Err(PairingErrors {
            address: a.err().map(|e| window_message(&e)),
            key: k.err().map(|e| window_message(&e)),
        }),
    }
}

/// A message from the shared pairing checks, for the window: the config key it starts with
/// (`tunnel.server 0.0.0.0:443: …`, as the CLI says it) is left out, since the field already
/// says what it is about; the value goes in brackets at the end. Then made a sentence.
fn window_message(msg: &str) -> String {
    for key in ["tunnel.server_key ", "tunnel.server "] {
        if let Some(rest) = msg.strip_prefix(key) {
            return match rest.split_once(": ") {
                Some((value, why)) => sentence(&format!("{why} ({value})")),
                None => sentence(rest),
            };
        }
    }
    sentence(msg)
}

/// Which list an entry goes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListKind {
    Apps,
    Sites,
    /// The apps bonding is limited to (`bonding.apps`).
    BondingApps,
    /// The programs that may go around LinkFuse, as full paths (`system.outside_apps`; in the
    /// Traffic card).
    Programs,
}

impl ListKind {
    /// `text` in the form the settings file stores, or what is wrong with it.
    fn normalize(self, text: &str) -> Result<String, String> {
        match self {
            ListKind::Apps | ListKind::BondingApps => normalize_app(text),
            ListKind::Sites => normalize_domain(text),
            ListKind::Programs => normalize_program_path(text),
        }
    }

    /// The most entries the list holds.
    fn most(self) -> usize {
        if self == ListKind::Programs { MAX_OUTSIDE_APPS } else { MAX_TUNNEL_ENTRIES }
    }
}

/// Whether `list` has `entry` (stored form). Only paths can differ in the case of their letters.
fn has_entry(list: &[String], entry: &str) -> bool {
    list.iter().any(|e| e.to_lowercase() == entry.to_lowercase())
}

/// `text` as a message quotes it: cut to a few words.
fn shown(text: &str) -> String {
    match text.char_indices().nth(MAX_SHOWN_CHARS) {
        Some((cut, _)) => format!("\"{}…\"", &text[..cut]),
        None => format!("\"{text}\""),
    }
}

/// Add `text` (spaces around it ignored) to `list` in its stored form. Refused, with the message
/// to show under the field: an empty field, an entry the settings file would refuse (the same
/// checks), one already listed, or a full list.
pub(super) fn add_entry(list: &mut Vec<String>, text: &str, kind: ListKind) -> Result<(), String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(match kind {
            ListKind::Apps | ListKind::BondingApps => "Type a program's file name first, like discord.exe.".into(),
            ListKind::Sites => "Type a site first, like example.com.".into(),
            ListKind::Programs => "Type a program's full path first.".into(),
        });
    }
    let entry = kind.normalize(text).map_err(|why| format!("{} {why}.", shown(text)))?;
    if has_entry(list, &entry) {
        return Err(format!("{entry} is already in the list."));
    }
    let most = kind.most();
    if list.len() >= most {
        return Err(format!("The list is full: it can hold {most} entries. Remove one first."));
    }
    list.push(entry);
    Ok(())
}

/// Add the text typed in a list's field but not added yet, as Add would, and clear the field.
/// Spaces only, or an entry already listed: the field is just cleared. Refused: the text stays,
/// `error` says why, and the result is false.
fn add_pending(list: &mut Vec<String>, text: &mut String, error: &mut Option<String>, kind: ListKind) -> bool {
    let typed = text.trim();
    let listed = kind.normalize(typed).is_ok_and(|entry| has_entry(list, &entry));
    if typed.is_empty() || listed {
        text.clear();
        *error = None;
        return true;
    }
    match add_entry(list, text, kind) {
        Ok(()) => {
            text.clear();
            *error = None;
            true
        }
        Err(e) => {
            *error = Some(e);
            false
        }
    }
}

/// Add the game typed as `text` (spaces around it ignored) to `games` in its stored form, with
/// the route Automatic. Refused, with the message to show under the field: as [`add_entry`]
/// for apps, with [`MAX_GAMES`] the most.
pub(super) fn add_game(games: &mut Vec<GameEntry>, text: &str) -> Result<(), String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Type a game's file name first, like cs2.exe.".into());
    }
    let name = normalize_app(text).map_err(|why| format!("{} {why}.", shown(text)))?;
    if games.iter().any(|g| g.name == name) {
        return Err(format!("{name} is already in the list."));
    }
    if games.len() >= MAX_GAMES {
        return Err(format!("The list is full: it can hold {MAX_GAMES} games. Remove one first."));
    }
    games.push(GameEntry { name, route: GameRouteChoice::Auto });
    Ok(())
}

/// [`add_pending`] for the Games field.
fn add_pending_game(games: &mut Vec<GameEntry>, text: &mut String, error: &mut Option<String>) -> bool {
    let typed = text.trim();
    let listed = normalize_app(typed).is_ok_and(|name| games.iter().any(|g| g.name == name));
    let result = if typed.is_empty() || listed { Ok(()) } else { add_game(games, typed) };
    match result {
        Ok(()) => {
            text.clear();
            *error = None;
            true
        }
        Err(e) => {
            *error = Some(e);
            false
        }
    }
}

/// Whether `links` (`bonding.capped_links`) lists `name`, ignoring case.
pub(super) fn bonding_link(links: &[String], name: &str) -> bool {
    links.iter().any(|l| l.eq_ignore_ascii_case(name))
}

/// "Use for bonding" for the capped link `name`: list it once (`on`), or take it out in any
/// spelling.
pub(super) fn set_bonding_link(links: &mut Vec<String>, name: &str, on: bool) {
    if on {
        if !bonding_link(links, name) {
            links.push(name.to_string());
        }
    } else {
        links.retain(|l| !l.eq_ignore_ascii_case(name));
    }
}

/// The tunnel's live state, for the notes in the Bonding block and the Games card.
#[derive(Debug, Clone, Default)]
pub(super) struct TunnelLive {
    /// The client's state; `None` without a running tunnel.
    pub(super) state: Option<TunnelState>,
    /// What was learned for the Automatic games (see `Shared::game_routes`).
    pub(super) game_routes: Vec<GameRoute>,
    /// The Automatic games that ran but could not be measured (see `Shared::unanswered_games`).
    pub(super) unanswered_games: Vec<String>,
}

impl TunnelLive {
    /// From the controller's shared state.
    pub(super) fn take(s: &Shared) -> Self {
        Self {
            state: s.status.as_ref().and_then(|st| st.tunnel.as_ref()).and_then(|t| t.state.clone()),
            game_routes: s.game_routes.clone(),
            unanswered_games: s.unanswered_games.clone(),
        }
    }
}

/// What the window says where bonding and send twice are when the server can't do them.
pub(super) const SERVER_NOTICE: &str = "Update your server to use bonding and send twice.";

/// [`SERVER_NOTICE`] once the tunnel is up and its server is known to lack bonding or send
/// twice. Not while the server's answer may still come (a few seconds after each new
/// session): it would flash on a server that has them.
pub(super) fn server_notice(state: Option<&TunnelState>) -> Option<&'static str> {
    match state {
        Some(TunnelState::Up { features, features_known: true, .. })
            if !features.contains(Features::BONDING.union(Features::TWICE)) =>
        {
            Some(SERVER_NOTICE)
        }
        _ => None,
    }
}

/// The note next to a listed game: for an Automatic one, the last result, or why there is none.
/// `unanswered`: it ran, but could not be measured. `None` for a fixed route.
pub(super) fn game_note(choice: GameRouteChoice, learned: Option<&GameRoute>, unanswered: bool) -> Option<String> {
    if choice != GameRouteChoice::Auto {
        return None;
    }
    let Some(r) = learned else {
        let why = if unanswered { "can't measure" } else { "not measured yet" };
        return Some(format!("{why}, going direct"));
    };
    let (name, chosen, other) = match r.route {
        Learned::Server => ("through the server", r.via, r.direct),
        Learned::Direct => ("direct", r.direct, r.via),
    };
    let faster = other.saturating_sub(chosen).as_millis();
    Some(if faster >= 1 { format!("{name}: {faster} ms faster") } else { format!("{name}: about the same") })
}

/// Whether listed games would go direct now: they need the tunnel on (paired, a mode other
/// than Off, whole-system mode).
pub(super) fn games_need_tunnel(s: &Settings, system: bool) -> bool {
    !(system && is_paired(s) && s.tunnel_mode != TunnelMode::Off)
}

/// What the line under this PC's public key says.
const GIVE_KEY_TEXT: &str =
    "On your server, run: sudo linkfuse-server set-client <this key>, then sudo systemctl restart linkfuse-server.";

/// This PC's tunnel key, as the card knows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) enum PcKey {
    /// Not looked at (the PC isn't paired and the pairing fields were never opened).
    #[default]
    Unknown,
    /// There is no key file.
    Missing,
    /// The key loads; its public half.
    Ready(PublicKey),
    /// The key file can't be used (damaged, or copied from another Windows user or PC).
    Damaged,
    /// The key could not be read or made, for another reason.
    Failed(String),
}

/// What the card says about a damaged key file.
const DAMAGED_TEXT: &str = "This PC's tunnel key can't be used. The file may be damaged, or copied from another Windows \
                            user or PC. LinkFuse did not replace it. Make a new key, then give your server the new \
                            public key.";

impl PcKey {
    /// Look at the key file at `path`; make a new key if there is none and `create` (the user
    /// opened the pairing fields). A key file that can't be used is never replaced here.
    pub(super) fn look(path: Option<&Path>, create: bool) -> PcKey {
        let Some(path) = path else {
            return PcKey::Failed("%APPDATA% is not set to a plain full path, so there is no place for this PC's tunnel key.".into());
        };
        let found = if create { tunnel_key::load_or_create_key(path).map(Some) } else { tunnel_key::load_key(path) };
        match found {
            Ok(Some(pair)) => PcKey::Ready(pair.public),
            Ok(None) => PcKey::Missing,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => PcKey::Damaged,
            Err(e) => PcKey::Failed(format!("This PC's tunnel key could not be read: {e}.")),
        }
    }
}

/// Why Pair and Confirm can't be used: the window doesn't run as administrator.
pub(super) const ADMIN_TEXT: &str = "Run LinkFuse as administrator to pair: open it from its desktop shortcut.";

/// What `whoami` says about the window's Windows user: whether the window runs as
/// administrator, and the user's SID (which pairing records count as this user's). Asked on a
/// thread of its own, never on the window's: `whoami` takes a moment (and is stopped after 5 s,
/// see `linkfuse_core::hardening`). The window asks when it opens, and again when Settings
/// opens while the user is still unknown or the window not known to run as administrator.
#[derive(Debug, Default)]
pub(super) struct WindowsUser {
    /// Whether the window runs as administrator; `None` until the first answer.
    elevated: Option<bool>,
    /// The user's SID once found. The window's pairing store reads it (see [`Self::lookup`]).
    sid: Arc<OnceLock<String>>,
    /// The question under way: (administrator, SID).
    job: Option<mpsc::Receiver<(bool, Option<String>)>>,
}

impl WindowsUser {
    /// The Windows user for the window's pairing store: the SID once found, else `None` (the
    /// store then fails closed). Never runs `whoami`, so never waits.
    pub(super) fn lookup(&self) -> impl Fn() -> Option<String> + Send + Sync + 'static {
        let sid = Arc::clone(&self.sid);
        move || sid.get().cloned()
    }

    /// Ask on a thread of its own with `ask`, unless a question is under way, or the user is
    /// known and the window runs as administrator (nothing more to learn). A window that isn't
    /// known to run as administrator asks again: until an answer says it does, it counts as not.
    /// `done` runs on that thread after the answer is sent (to wake the window).
    pub(super) fn ask(
        &mut self,
        ask: impl FnOnce() -> (bool, Option<String>) + Send + 'static,
        done: impl FnOnce() + Send + 'static,
    ) {
        if self.job.is_some() || (self.known() && self.elevated()) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new().name("whoami".into()).spawn(move || {
            let _ = tx.send(ask());
            done();
        });
        match spawned {
            Ok(_) => self.job = Some(rx),
            Err(e) => tracing::warn!("could not ask Windows who the user is: {e}"),
        }
    }

    /// Takes the answer if it has come: true then (the card should look at the record again).
    pub(super) fn poll(&mut self) -> bool {
        let Some(rx) = &self.job else { return false };
        let (elevated, sid) = match rx.try_recv() {
            Ok(answer) => answer,
            Err(mpsc::TryRecvError::Empty) => return false,
            // The job ended without an answer: still unknown, asked again later.
            Err(mpsc::TryRecvError::Disconnected) => {
                self.job = None;
                return false;
            }
        };
        self.job = None;
        self.elevated = Some(elevated);
        if let Some(sid) = sid {
            let _ = self.sid.set(sid);
        }
        true
    }

    /// Whether the first question is still under way: no answer has come yet. The card then
    /// says it is checking, instead of "not administrator" or "user unknown".
    pub(super) fn asking(&self) -> bool {
        self.job.is_some() && self.elevated.is_none()
    }

    /// Whether the window runs as administrator: `false` until known (Pair and Confirm wait).
    pub(super) fn elevated(&self) -> bool {
        self.elevated == Some(true)
    }

    /// Whether the user's SID is known.
    pub(super) fn known(&self) -> bool {
        self.sid.get().is_some()
    }
}

/// The pairing record for the settings file, as the card knows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) enum RecordState {
    /// Not looked at, or the settings are not paired.
    #[default]
    Unknown,
    /// The record holds the settings file's pairing.
    Confirmed,
    /// There is no record (as after an update from 0.6). The settings file's full path.
    Missing { config: Option<PathBuf> },
    /// There is no record for the settings file (`config`, its full path), but this Windows
    /// user confirmed a pairing for the one at `other`. Another program may have copied the
    /// settings: never confirmed, only paired again. `confirmed`: the pairing in `other`'s
    /// record (the one the user confirmed); `None` when it can't be read.
    OtherFile { config: PathBuf, other: PathBuf, confirmed: Option<PairingRecord> },
    /// The record holds another pairing: the settings file was changed outside LinkFuse. The
    /// record's pairing (the one the user confirmed).
    Changed(PairingRecord),
    /// The record can't be read or saved; why.
    Failed(String),
}

impl RecordState {
    /// Look at the record for the settings file at `path` and its pairing `cfg`. `store`:
    /// where records are kept (`None`: nowhere on this system).
    pub(super) fn look(store: Option<&dyn PairingStore>, path: Option<&Path>, cfg: &TunnelConfig) -> RecordState {
        if !cfg.is_paired() {
            return RecordState::Unknown;
        }
        let Some(store) = store else {
            return RecordState::Failed("there is no place for it on this system".into());
        };
        let Some(path) = path else { return RecordState::Missing { config: None } };
        let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        match pairing_record::look_up(store, path, cfg) {
            Err(e) => RecordState::Failed(e.to_string()),
            Ok(found) => match found {
                (PairingCheck::Confirmed, _) => RecordState::Confirmed,
                (PairingCheck::Changed, Some(r)) => RecordState::Changed(r),
                (PairingCheck::OtherFile { path: other }, _) => {
                    let confirmed = store.read(&other).ok().flatten();
                    RecordState::OtherFile { config: full, other, confirmed }
                }
                _ => RecordState::Missing { config: Some(full) },
            },
        }
    }
}

/// A button in the Server row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RowButton {
    pub(super) label: &'static str,
    pub(super) action: TunnelAction,
    pub(super) enabled: bool,
}

/// What the Server row shows while the pairing fields are closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ServerRow {
    /// The server's address; `None`: not paired yet.
    pub(super) server: Option<String>,
    /// A warning about the pairing record.
    pub(super) banner: Option<String>,
    /// From the right.
    pub(super) buttons: Vec<RowButton>,
    /// Why a button can't be used.
    pub(super) note: Option<&'static str>,
    /// A neutral line, shown while the window still asks Windows who the user is.
    pub(super) status: Option<&'static str>,
}

/// What the Server row says while the window still asks Windows who the user is.
pub(super) const CHECKING_USER_TEXT: &str = "Checking your Windows user…";

/// The Server row the card shows: [`server_row`], or, while the window still asks Windows who
/// the user is ([`WindowsUser::asking`]), the server with a neutral line and no buttons. The
/// answer decides what can be done; until then nothing claims the user is unknown or not an
/// administrator.
pub(super) fn card_row(saved: &Settings, t: &TunnelForm) -> ServerRow {
    if t.checking_user {
        let server = saved.tunnel_server.filter(|_| is_paired(saved)).map(|a| a.to_string());
        return ServerRow { server, banner: None, buttons: Vec::new(), note: None, status: Some(CHECKING_USER_TEXT) };
    }
    server_row(saved, &t.record, t.elevated)
}

/// The Server row for the saved settings, their pairing record, and whether the window runs as
/// administrator. Shows the server's address and its key's fingerprint before anything is
/// confirmed, never the whole key.
pub(super) fn server_row(saved: &Settings, record: &RecordState, elevated: bool) -> ServerRow {
    let open = |label| RowButton { label, action: TunnelAction::OpenPairing, enabled: true };
    let Some(addr) = saved.tunnel_server.filter(|_| is_paired(saved)) else {
        let buttons = vec![open("Pair with a server…")];
        return ServerRow { server: None, banner: None, buttons, note: None, status: None };
    };
    let key = |k: Option<&str>| k.and_then(|k| PublicKey::from_base64(k).ok()).map_or_else(|| "not valid".into(), |k| fingerprint(&k));
    let fp = key(saved.tunnel_server_key.as_deref());
    let (banner, buttons, note) = match record {
        RecordState::Unknown | RecordState::Confirmed => (None, vec![open("Change…")], None),
        RecordState::Missing { config } => (
            Some(format!(
                "This pairing{} isn't confirmed yet, so the tunnel stays off: server {addr}, key {fp}. If this is \
                 your server, press Confirm. If not, pair again.",
                config.as_ref().map(|c| format!(" in {}", c.display())).unwrap_or_default(),
            )),
            vec![RowButton { label: "Confirm", action: TunnelAction::Confirm, enabled: elevated }, open("Change…")],
            (!elevated).then_some(ADMIN_TEXT),
        ),
        RecordState::OtherFile { .. } => (other_file_banner(record, &addr.to_string(), &fp), vec![open("Pair again…")], None),
        RecordState::Changed(r) => (
            Some(format!(
                "The pairing was changed outside LinkFuse, so the tunnel stays off. The settings file names {addr} \
                 (key {fp}), but you confirmed {} (key {}). Pair again: the fields start with the pairing you confirmed.",
                r.server,
                fingerprint(&r.server_key),
            )),
            vec![open("Pair again…")],
            None,
        ),
        // Pairing again can't save a record until the Windows user is found: no button then.
        RecordState::Failed(why) => match pairing_record::unknown_user_advice(why) {
            Some(advice) => (Some(advice.to_string()), Vec::new(), None),
            None => (
                Some(format!("The pairing record can't be used ({why}), so the tunnel stays off. Pair again.")),
                vec![open("Pair again…")],
                None,
            ),
        },
    };
    ServerRow { server: Some(addr.to_string()), banner, buttons, note, status: None }
}

/// The warning about another settings file: `addr` and `fp` are the server and key fingerprint
/// in this one. `None` for every other record state.
fn other_file_banner(record: &RecordState, addr: &str, fp: &str) -> Option<String> {
    let RecordState::OtherFile { config, other, confirmed } = record else { return None };
    let then = if confirmed.is_some() { ": the fields start with the pairing you confirmed" } else { "" };
    Some(format!(
        "{} ({}). Don't confirm this one unless you moved your settings. This one ({}) names server {addr}, key \
         {fp}, and the tunnel stays off. If you moved your settings, pair again{then}.",
        pairing_record::OTHER_FILE_LEAD,
        other.display(),
        config.display(),
    ))
}

/// The warning shown while the pairing fields are open: the one about another settings file,
/// so it stays in sight while the user pairs again. `None` for every other record state.
pub(super) fn pairing_banner(saved: &Settings, record: &RecordState) -> Option<String> {
    let addr = saved.tunnel_server.map(|a| a.to_string()).unwrap_or_else(|| "none".into());
    let fp = saved.tunnel_server_key.as_deref().and_then(|k| PublicKey::from_base64(k).ok());
    other_file_banner(record, &addr, &fp.map_or_else(|| "not valid".into(), |k| fingerprint(&k)))
}

/// Whether the pairing fields' Pair button can be used, and why not.
pub(super) fn pair_button(t: &TunnelForm) -> (bool, Option<&'static str>) {
    // Not known yet whether the window runs as administrator: wait, without saying it doesn't.
    if t.checking_user {
        return (false, Some(CHECKING_USER_TEXT));
    }
    if !t.elevated {
        return (false, Some(ADMIN_TEXT));
    }
    (matches!(t.pc_key, PcKey::Ready(_)), None)
}

/// The engine's reason the tunnel can't start (as the window words it), unless the Server row
/// already says it (a pairing that isn't confirmed, is for another settings file, or was
/// changed).
pub(super) fn shown_problem<'a>(problem: Option<&'a str>, record: &RecordState) -> Option<&'a str> {
    let told = matches!(
        record,
        RecordState::Missing { .. } | RecordState::OtherFile { .. } | RecordState::Changed(_) | RecordState::Failed(_)
    );
    problem.filter(|p| {
        !(told
            && (p.contains("the pairing isn't confirmed yet")
                || p.contains(pairing_record::OTHER_FILE_LEAD)
                || p.contains(pairing_record::CHANGED_TEXT)
                || p.contains(pairing_record::UNKNOWN_USER_ADVICE)
                || p.contains("pairing record")))
    })
}

/// The Tunnel card's own state: what isn't a setting (the pairing fields, the text being typed
/// into the lists, messages).
#[derive(Debug, Clone, Default)]
pub(super) struct TunnelForm {
    pub(super) pc_key: PcKey,
    /// The pairing record for the settings file.
    pub(super) record: RecordState,
    /// The window runs as administrator (needed to pair or confirm).
    pub(super) elevated: bool,
    /// The window still asks Windows who the user is (see [`WindowsUser::asking`]).
    pub(super) checking_user: bool,
    /// The pairing fields are open.
    pub(super) pairing: bool,
    pub(super) address: String,
    pub(super) server_key: String,
    pub(super) errors: PairingErrors,
    /// "Make a new key" was pressed; waiting for the second press.
    pub(super) confirm_new_key: bool,
    pub(super) new_app: String,
    pub(super) new_site: String,
    pub(super) app_error: Option<String>,
    pub(super) site_error: Option<String>,
    /// Typed into the bonded apps' field (Bonding, only listed apps).
    pub(super) new_bonding_app: String,
    pub(super) bonding_app_error: Option<String>,
    /// Text typed for the programs that may go around LinkFuse (in the Traffic card).
    pub(super) new_outside_app: String,
    pub(super) outside_app_error: Option<String>,
    /// Typed into the Games card's field.
    pub(super) new_game: String,
    pub(super) game_error: Option<String>,
    /// The last pairing or key change: (ok, text). A success fades like the save message.
    pub(super) note: Option<(bool, String)>,
    /// When `note` came (`None`: just now).
    pub(super) note_at: Option<Instant>,
}

impl TunnelForm {
    pub(super) fn set_note(&mut self, ok: bool, text: String) {
        self.note = Some((ok, text));
        self.note_at = Some(Instant::now());
    }

    /// The note and how visible it is at `now`; a success that has faded is dropped.
    pub(super) fn shown_note(&mut self, now: Instant) -> Option<(bool, String, f32)> {
        let (ok, text) = self.note.clone()?;
        let age = self.note_at.map_or(0.0, |at| now.saturating_duration_since(at).as_secs_f32());
        let opacity = super::settings_page::fade(ok, age);
        if opacity <= 0.0 {
            self.note = None;
            self.note_at = None;
            return None;
        }
        Some((ok, text, opacity))
    }

    /// The card's state when the Settings screen is read again: what was typed stays, old
    /// messages go.
    pub(super) fn carried_over(mut self) -> Self {
        self.note = None;
        self.note_at = None;
        self.errors = PairingErrors::default();
        self.app_error = None;
        self.site_error = None;
        self.bonding_app_error = None;
        self.outside_app_error = None;
        self.game_error = None;
        self
    }

    /// Open the pairing fields, filled with the server now set (if any). When the settings file
    /// was changed outside LinkFuse, or is another one than the user confirmed, filled with the
    /// pairing the user confirmed instead (empty if that record can't be read, or the record
    /// can't be used at all): never with a pairing no one confirmed. Already open (a new key was
    /// just made): what was typed stays.
    pub(super) fn open_pairing(&mut self, saved: &Settings, key_path: Option<&Path>) {
        if !self.pairing {
            self.pairing = true;
            (self.address, self.server_key) = match &self.record {
                RecordState::Changed(r) | RecordState::OtherFile { confirmed: Some(r), .. } => {
                    (r.server.to_string(), r.server_key.to_base64())
                }
                // A pairing no one confirmed: not the settings file's own, and nothing to start from.
                RecordState::OtherFile { confirmed: None, .. } | RecordState::Failed(_) => {
                    (String::new(), String::new())
                }
                _ => (
                    saved.tunnel_server.map(|a| a.to_string()).unwrap_or_default(),
                    saved.tunnel_server_key.clone().unwrap_or_default(),
                ),
            };
            self.errors = PairingErrors::default();
            self.note = None;
            self.note_at = None;
        }
        // A key that can't be used stays as it is: the card offers a new one.
        if self.pc_key != PcKey::Damaged {
            self.pc_key = PcKey::look(key_path, true);
        }
    }

    pub(super) fn close_pairing(&mut self) {
        self.pairing = false;
        self.errors = PairingErrors::default();
        self.confirm_new_key = false;
    }
}

/// The warning after Pair when the settings file was saved but its pairing record was not;
/// `None` when the record is fine.
fn pairing_saved_note(record: &RecordState) -> Option<String> {
    let RecordState::Failed(why) = record else { return None };
    if let Some(advice) = pairing_record::unknown_user_advice(why) {
        return Some(advice.to_string());
    }
    Some(format!(
        "Saved in the settings file, but the pairing record could not be saved ({why}), so the tunnel stays off. \
         Pair again."
    ))
}

/// What changed in the tunnel's settings, for a running LinkFuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TunnelEdit {
    /// The mode or a list: new rules for new connections, the same tunnel.
    Rules,
    /// The server or its key: the tunnel starts again.
    Server,
}

/// What changed in the tunnel's settings from `before` to `after`, if anything.
pub(super) fn tunnel_change(before: &Settings, after: &Settings) -> Option<TunnelEdit> {
    if before.tunnel_server != after.tunnel_server || before.tunnel_server_key != after.tunnel_server_key {
        Some(TunnelEdit::Server)
    } else if before.tunnel_mode != after.tunnel_mode
        || before.tunnel_apps != after.tunnel_apps
        || before.tunnel_domains != after.tunnel_domains
        // The engine starts a new client for it (a running one keeps its priority).
        || before.tunnel_priority != after.tunnel_priority
    {
        Some(TunnelEdit::Rules)
    } else {
        None
    }
}

/// Whether `[bonding]` or `[games]` changed from `before` to `after`: a running LinkFuse
/// applies them to new connections at once (`Command::SetBondingAndGames`).
pub(super) fn bonding_or_games_changed(before: &Settings, after: &Settings) -> bool {
    before.bonding != after.bonding || before.games != after.games
}

/// The `[tunnel]` section the settings stand for.
pub(super) fn tunnel_config(s: &Settings) -> TunnelConfig {
    TunnelConfig {
        mode: s.tunnel_mode,
        server: s.tunnel_server,
        server_key: s.tunnel_server_key.clone(),
        apps: s.tunnel_apps.clone(),
        domains: s.tunnel_domains.clone(),
        priority: s.tunnel_priority,
    }
}

impl SettingsForm {
    /// Pair at once: save the server and its key in the settings file at `path` (a first
    /// pairing also sets the mode and the suggested sites, see `settings::save_pairing`), then
    /// in the pairing record for that file (in `store`). The form takes the file's new tunnel
    /// settings; a mode or list edited but not saved yet stays as edited. Returns the saved
    /// `[tunnel]`. Whether the record was saved is in `self.tunnel.record`.
    pub(super) fn save_pairing(
        &mut self,
        path: &Path,
        server: SocketAddr,
        key: &PublicKey,
        store: Option<&dyn PairingStore>,
    ) -> anyhow::Result<TunnelConfig> {
        let cfg = settings::save_pairing(path, server, &key.to_base64())?;
        self.tunnel.record = match store {
            None => RecordState::Failed("there is no place for it on this system".into()),
            Some(store) => match store.write(path, &PairingRecord { server, server_key: *key }) {
                Ok(()) => RecordState::Confirmed,
                Err(e) => RecordState::Failed(e.to_string()),
            },
        };
        let new = Settings::from_config(&cfg);
        let (edit, saved) = (&mut self.edit, &mut self.saved);
        edit.tunnel_server = new.tunnel_server;
        edit.tunnel_server_key.clone_from(&new.tunnel_server_key);
        if edit.tunnel_mode == saved.tunnel_mode {
            edit.tunnel_mode = new.tunnel_mode;
        }
        if edit.tunnel_apps == saved.tunnel_apps {
            edit.tunnel_apps.clone_from(&new.tunnel_apps);
        }
        if edit.tunnel_domains == saved.tunnel_domains {
            edit.tunnel_domains.clone_from(&new.tunnel_domains);
        }
        saved.tunnel_mode = new.tunnel_mode;
        saved.tunnel_server = new.tunnel_server;
        saved.tunnel_server_key = new.tunnel_server_key;
        saved.tunnel_apps = new.tunnel_apps;
        saved.tunnel_domains = new.tunnel_domains;
        Ok(cfg.tunnel)
    }

    /// Confirm: save the pairing the card shows (the saved settings) in the pairing record for
    /// the settings file at `path`. Only a pairing without a record: the record is looked at
    /// again first, and one that holds another pairing is never replaced. Returns the
    /// `[tunnel]` to start the tunnel with, or why not.
    pub(super) fn confirm_pairing(&mut self, path: &Path, store: Option<&dyn PairingStore>) -> Result<TunnelConfig, String> {
        if !self.tunnel.elevated {
            return Err(ADMIN_TEXT.into());
        }
        let cfg = tunnel_config(&self.saved);
        let Some(record) = PairingRecord::from_config(&cfg) else {
            return Err("The pairing isn't complete. Pair again.".into());
        };
        let Some(store) = store else {
            return Err("There is no place for the pairing record on this system.".into());
        };
        match RecordState::look(Some(store), Some(path), &cfg) {
            RecordState::Missing { .. } => {}
            RecordState::Confirmed => {
                self.tunnel.record = RecordState::Confirmed;
                return Ok(cfg);
            }
            other @ RecordState::OtherFile { .. } => {
                self.tunnel.record = other;
                return Err(format!("{}. See the message above.", pairing_record::OTHER_FILE_LEAD));
            }
            other @ RecordState::Failed(_) => {
                self.tunnel.record = other;
                return Err("The pairing record can't be used. See the message above.".into());
            }
            other => {
                self.tunnel.record = other;
                return Err("The pairing record changed. See the message above.".into());
            }
        }
        if let Err(e) = store.write(path, &record) {
            // The write may have broken off halfway: then only pairing again helps.
            self.tunnel.record = RecordState::look(Some(store), Some(path), &cfg);
            return Err(format!("The pairing record could not be saved: {e}."));
        }
        self.tunnel.record = RecordState::Confirmed;
        Ok(cfg)
    }

    /// Whether text was typed in a list's field (Apps, Sites, bonded apps, Games, programs that
    /// may go around LinkFuse) and not added yet. The last one only shows, and counts, while
    /// apps are kept on LinkFuse.
    pub(super) fn has_pending_entries(&self) -> bool {
        let t = &self.tunnel;
        [&t.new_app, &t.new_site, &t.new_bonding_app, &t.new_game].iter().any(|s| !s.trim().is_empty())
            || self.edit.keep_apps_inside && !t.new_outside_app.trim().is_empty()
    }

    /// On Save: add the text typed in the list fields but not added yet, with the same checks as
    /// Add, so it is never dropped quietly. False if any is refused (its field then says why,
    /// and the form must not be saved).
    pub(super) fn add_pending_entries(&mut self) -> bool {
        let t = &mut self.tunnel;
        let apps = add_pending(&mut self.edit.tunnel_apps, &mut t.new_app, &mut t.app_error, ListKind::Apps);
        let sites = add_pending(&mut self.edit.tunnel_domains, &mut t.new_site, &mut t.site_error, ListKind::Sites);
        let bonded = add_pending(
            &mut self.edit.bonding.apps,
            &mut t.new_bonding_app,
            &mut t.bonding_app_error,
            ListKind::BondingApps,
        );
        let game = add_pending_game(&mut self.edit.games.apps, &mut t.new_game, &mut t.game_error);
        let program = !self.edit.keep_apps_inside
            || add_pending(
                &mut self.edit.outside_apps,
                &mut t.new_outside_app,
                &mut t.outside_app_error,
                ListKind::Programs,
            );
        apps && sites && bonded && game && program
    }

    /// Discard: the text typed in the list fields goes too.
    pub(super) fn discard_pending_entries(&mut self) {
        let t = &mut self.tunnel;
        t.new_app.clear();
        t.new_site.clear();
        t.new_bonding_app.clear();
        t.new_outside_app.clear();
        t.new_game.clear();
        t.app_error = None;
        t.site_error = None;
        t.bonding_app_error = None;
        t.outside_app_error = None;
        t.game_error = None;
    }
}

/// Whether confirming `tunnel` makes a running LinkFuse restart (dropping every connection):
/// whole-system mode runs without the tunnel set up (it wasn't confirmed at start), it didn't
/// refuse the tunnel at start, and the mode isn't Off. Then the engine asks for a restart
/// ([`linkfuse_engine::TunnelChange::RestartNeeded`]).
pub(super) fn confirm_restarts(s: &Shared, tunnel: &TunnelConfig) -> bool {
    s.phase == Phase::Running
        && s.info.as_ref().is_some_and(|i| i.system && !i.tunnel_refused)
        && s.status.as_ref().is_some_and(|st| st.tunnel.is_none())
        && tunnel.effective_mode() != TunnelMode::Off
}

/// The note after Confirm. `restarts`: see [`confirm_restarts`].
pub(super) fn confirmed_note(server: &str, restarts: bool) -> String {
    let then = if restarts { " LinkFuse restarts to start the tunnel." } else { "" };
    format!("Confirmed the pairing with {server}.{then}")
}

/// What the user asked the card for that needs more than the form: saving or a new key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TunnelAction {
    OpenPairing,
    /// Check the pairing fields and save them.
    Pair,
    /// Save the pairing shown in the pairing record.
    Confirm,
    /// Replace this PC's key (confirmed).
    NewKey,
}

impl LinkFuseApp {
    /// Carry out what the Tunnel card asked for. Pairing, confirming and a new key are saved at
    /// once, and a running LinkFuse starts its tunnel again with them. The pairing record is
    /// kept for `paths::config_path()`: the file the window saves, and the one the engine reads.
    pub(super) fn tunnel_action(&mut self, action: TunnelAction) {
        let key_path = paths::tunnel_key_path();
        let store = self.pairing.as_deref();
        let Some(form) = &mut self.form else { return };
        let mut command = None;
        match action {
            TunnelAction::OpenPairing => form.tunnel.open_pairing(&form.saved, key_path.as_deref()),
            TunnelAction::Pair => {
                let PcKey::Ready(own) = form.tunnel.pc_key.clone() else { return };
                if !form.tunnel.elevated {
                    return;
                }
                match check_pairing(&form.tunnel.address, &form.tunnel.server_key, &own) {
                    Err(errors) => form.tunnel.errors = errors,
                    Ok((server, key)) => {
                        let saved = match paths::config_path() {
                            Some(p) => form.save_pairing(&p, server, &key, store),
                            None => Err(anyhow::anyhow!("%APPDATA% is not set to a plain full path")),
                        };
                        match saved {
                            Ok(tunnel) => {
                                tracing::info!(key = %fingerprint(&key), "paired with a tunnel server");
                                form.tunnel.close_pairing();
                                match pairing_saved_note(&form.tunnel.record) {
                                    Some(note) => form.tunnel.set_note(false, note),
                                    None => form.tunnel.set_note(
                                        true,
                                        format!("Paired with {server}. The tunnel runs in whole-system mode."),
                                    ),
                                }
                                command = Some(Command::RestartTunnel(tunnel));
                            }
                            Err(e) => form.tunnel.set_note(false, format!("Not saved: {e:#}")),
                        }
                    }
                }
            }
            TunnelAction::Confirm => {
                let confirmed = match paths::config_path() {
                    Some(p) => form.confirm_pairing(&p, store),
                    None => Err("%APPDATA% is not set to a plain full path.".into()),
                };
                match confirmed {
                    Ok(tunnel) => {
                        let key = tunnel.server_key.as_deref().and_then(|k| PublicKey::from_base64(k).ok());
                        tracing::info!(key = %key.map(|k| fingerprint(&k)).unwrap_or_default(), "confirmed the tunnel pairing");
                        let server = tunnel.server.map(|a| a.to_string()).unwrap_or_default();
                        let restarts = confirm_restarts(&lock(&self.shared), &tunnel);
                        form.tunnel.set_note(true, confirmed_note(&server, restarts));
                        command = Some(Command::RestartTunnel(tunnel));
                    }
                    Err(why) => form.tunnel.set_note(false, format!("Not confirmed: {why}")),
                }
            }
            TunnelAction::NewKey => {
                let Some(path) = key_path else {
                    form.tunnel.pc_key = PcKey::look(None, false);
                    return;
                };
                // In the rare "access denied" case this can block the window for up to 3 s.
                match tunnel_key::replace_key(&path) {
                    Ok(pair) => {
                        tracing::info!("made a new tunnel key for this PC");
                        form.tunnel.pc_key = PcKey::Ready(pair.public);
                        drop(pair);
                        // Show the new public key, with Copy.
                        form.tunnel.open_pairing(&form.saved, Some(&path));
                        let old = tunnel_key::old_path(&path);
                        let old = old.file_name().map_or_else(|| old.display().to_string(), |n| n.to_string_lossy().into_owned());
                        form.tunnel.set_note(
                            true,
                            format!("Made a new key for this PC (the old key file is kept as {old}). Give your server the new public key below."),
                        );
                        if is_paired(&form.saved) {
                            command = Some(Command::RestartTunnel(tunnel_config(&form.saved)));
                        }
                    }
                    Err(e) => form.tunnel.set_note(false, format!("Could not make a new key: {e}.")),
                }
            }
        }
        if let Some(c) = command {
            let _ = self.commands.send(c);
            self.refresh_saved(true); // the tray shows the new settings at once
        }
    }
}

/// The whole card. `system`: whole-system mode is (or will be) used. `problem`: why a running
/// LinkFuse couldn't apply the last tunnel change. `live`: the running tunnel, for its notes.
pub(super) fn tunnel_card(
    ui: &mut Ui,
    form: &mut SettingsForm,
    system: bool,
    problem: Option<&str>,
    live: &TunnelLive,
) -> Option<TunnelAction> {
    let mut action = None;
    widgets::card(ui, Id::unique("set-tunnel"), |ui| {
        widgets::section_label(ui, "Tunnel");
        ui.label(
            RichText::new(
                "An encrypted tunnel to your own server. Traffic through it leaves from the server's address. \
                 Whole-system mode only.",
            )
            .small()
            .color(TEXT_FAINT),
        );
        ui.add_space(4.0);
        if let Some(why) = shown_problem(problem, &form.tunnel.record) {
            widgets::banner(ui, Tone::Warning, &problem_text(why), 1.0);
            ui.add_space(6.0);
        }
        mode_row(ui, &mut form.edit, system);
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        action = server_rows(ui, form);
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        let t = &mut form.tunnel;
        list_editor(ui, ListKind::Apps, &mut form.edit.tunnel_apps, &mut t.new_app, &mut t.app_error);
        ui.add_space(8.0);
        list_editor(ui, ListKind::Sites, &mut form.edit.tunnel_domains, &mut t.new_site, &mut t.site_error);
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        bonding_block(ui, form, live);
    });
    action
}

/// Bonding: on or off, for all tunnel traffic or only listed apps, and those apps.
fn bonding_block(ui: &mut Ui, form: &mut SettingsForm, live: &TunnelLive) {
    let b = &mut form.edit.bonding;
    widgets::toggle_row(
        ui,
        "Bonding",
        "Traffic through the tunnel uses several of your connections at once, so one download can be faster than any \
         single connection.",
        &mut b.enabled,
        true,
    );
    if let Some(notice) = server_notice(live.state.as_ref()) {
        ui.add_space(4.0);
        widgets::banner(ui, Tone::Warning, notice, 1.0);
    }
    if !b.enabled {
        return;
    }
    ui.add_space(6.0);
    let scopes = [(BondingScope::All, "All tunnel traffic"), (BondingScope::Listed, "Only listed apps")];
    widgets::segmented(ui, Id::unique("bonding-scope"), &scopes, &mut b.scope, true);
    let capped = "Connections with a daily cap join only when Use for bonding is on for them, under Daily data caps.";
    ui.label(RichText::new(capped).small().color(TEXT_DIM));
    if b.scope == BondingScope::Listed {
        ui.add_space(6.0);
        let t = &mut form.tunnel;
        list_editor(ui, ListKind::BondingApps, &mut b.apps, &mut t.new_bonding_app, &mut t.bonding_app_error);
    }
}

/// The game route choices, as the segmented control shows them.
const GAME_ROUTES: [(GameRouteChoice, &str); 3] = [
    (GameRouteChoice::Auto, "Automatic"),
    (GameRouteChoice::Direct, "Always direct"),
    (GameRouteChoice::Server, "Always through the server"),
];

/// The Games card: the listed games with their routes and last results, a field to add one,
/// and Send twice. `system` and `live` as for [`tunnel_card`].
pub(super) fn games_card(ui: &mut Ui, form: &mut SettingsForm, system: bool, live: &TunnelLive) {
    widgets::card(ui, Id::unique("set-games"), |ui| {
        widgets::section_label(ui, "Games");
        ui.label(
            RichText::new(
                "Each listed game takes the faster route, direct or through your server, and goes first in the tunnel. \
                 Automatic measures both.",
            )
            .small()
            .color(TEXT_FAINT),
        );
        if games_need_tunnel(&form.edit, system) {
            ui.label(RichText::new("Games need the tunnel on. Until it is, they go direct.").small().color(AMBER));
        }
        if let Some(notice) = server_notice(live.state.as_ref()) {
            ui.add_space(4.0);
            widgets::banner(ui, Tone::Warning, notice, 1.0);
        }
        ui.add_space(6.0);
        let games = &mut form.edit.games;
        ui.label(RichText::new(format!("Listed games ({} of {MAX_GAMES})", games.apps.len())).color(TEXT));
        if games.apps.is_empty() {
            ui.label(RichText::new("None yet.").small().color(TEXT_FAINT));
        }
        let mut remove = None;
        for (i, game) in games.apps.iter_mut().enumerate() {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(chip_name(&game.name)).font(mono(13.0)).color(TEXT));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::button(ui, "Remove", ButtonStyle::Ghost, true).clicked() {
                        remove = Some(i);
                    }
                });
            });
            widgets::segmented(ui, Id::unique(("game-route", game.name.as_str())), &GAME_ROUTES, &mut game.route, true);
            let learned = live.game_routes.iter().find(|r| r.game == game.name);
            let unanswered = live.unanswered_games.contains(&game.name);
            if let Some(note) = game_note(game.route, learned, unanswered) {
                ui.label(RichText::new(note).small().color(TEXT_DIM));
            }
        }
        if let Some(i) = remove {
            games.apps.remove(i);
            form.tunnel.game_error = None;
        }
        let t = &mut form.tunnel;
        let full = games.apps.len() >= MAX_GAMES;
        // A fixed route has no note under it: keep the field away from its route choice.
        let fixed_last = games.apps.last().is_some_and(|g| g.route != GameRouteChoice::Auto);
        ui.add_space(if fixed_last { 14.0 } else { 4.0 });
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 90.0).max(120.0);
            let edit = ui.add_enabled(
                !full,
                egui::TextEdit::singleline(&mut t.new_game)
                    .hint_text("cs2.exe")
                    .char_limit(MAX_FIELD_CHARS)
                    .desired_width(width),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if edit.changed() {
                t.game_error = None;
            }
            let can_add = !full && !t.new_game.trim().is_empty();
            let clicked = widgets::button(ui, "Add", ButtonStyle::Secondary, can_add).clicked();
            if (clicked || enter) && !full {
                match add_game(&mut games.apps, &t.new_game) {
                    Ok(()) => {
                        t.new_game.clear();
                        t.game_error = None;
                    }
                    Err(e) => t.game_error = Some(e),
                }
            }
        });
        if full {
            ui.label(RichText::new(format!("The list is full: it can hold {MAX_GAMES} games.")).small().color(AMBER));
        }
        if let Some(e) = &t.game_error {
            ui.label(RichText::new(e.as_str()).small().color(RED));
        }
        ui.label(RichText::new("Games are matched by file name, for example cs2.exe.").small().color(TEXT_FAINT));
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        widgets::toggle_row(
            ui,
            "Send twice",
            "Game traffic goes out on two connections at once, so one lost packet doesn't cause lag. Send twice goes \
             through your server, whatever the route above says.",
            &mut games.send_twice,
            true,
        );
    });
}

/// A game's name as its row shows it: cut like a list entry's chip.
fn chip_name(name: &str) -> String {
    match name.char_indices().nth(MAX_SHOWN_CHARS) {
        Some((cut, _)) => format!("{}…", &name[..cut]),
        None => name.to_string(),
    }
}

fn mode_row(ui: &mut Ui, edit: &mut Settings, system: bool) {
    ui.label(RichText::new("Mode").color(TEXT));
    let (enabled, help) = mode_control(edit);
    let mut mode = if enabled { edit.tunnel_mode } else { TunnelMode::Off };
    if widgets::segmented(ui, Id::unique("tunnel-mode"), &MODES, &mut mode, enabled) {
        edit.tunnel_mode = mode;
    }
    ui.label(RichText::new(help).small().color(TEXT_DIM));
    if enabled && !system {
        ui.label(RichText::new("Proxy mode doesn't use the tunnel. Switch to whole-system mode on the Overview.").small().color(AMBER));
    }
}

/// The server, this PC's key and the pairing fields.
fn server_rows(ui: &mut Ui, form: &mut SettingsForm) -> Option<TunnelAction> {
    let mut action = None;
    let paired = is_paired(&form.saved);
    let t = &mut form.tunnel;
    ui.label(RichText::new("Server").color(TEXT));
    if !t.pairing {
        let row = card_row(&form.saved, t);
        ui.horizontal(|ui| {
            let text = match &row.server {
                Some(addr) => RichText::new(addr).font(mono(13.0)).color(TEXT),
                None => RichText::new("Not paired yet.").color(TEXT_DIM),
            };
            ui.label(text);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                for b in &row.buttons {
                    let style =
                        if b.action == TunnelAction::Confirm { ButtonStyle::Primary(GREEN) } else { ButtonStyle::Secondary };
                    if widgets::button(ui, b.label, style, b.enabled).clicked() {
                        action = Some(b.action);
                    }
                }
            });
        });
        if let Some(text) = &row.banner {
            ui.add_space(4.0);
            widgets::banner(ui, Tone::Warning, text, 1.0);
        }
        if let Some(note) = row.note {
            ui.label(RichText::new(note).small().color(AMBER));
        }
        if let Some(status) = row.status {
            ui.label(RichText::new(status).small().color(TEXT_DIM));
        }
        if !paired {
            ui.label(
                RichText::new("You need your own server with the LinkFuse server installed. Its install script prints its key.")
                    .small()
                    .color(TEXT_FAINT),
            );
        }
    } else if let Some(text) = pairing_banner(&form.saved, &t.record) {
        // Another settings file was confirmed: the warning stays while the user pairs again.
        ui.add_space(4.0);
        widgets::banner(ui, Tone::Warning, &text, 1.0);
    }
    match &t.pc_key {
        PcKey::Damaged => {
            ui.add_space(4.0);
            widgets::banner(ui, Tone::Error, DAMAGED_TEXT, 1.0);
            ui.add_space(4.0);
            if new_key_buttons(ui, &mut t.confirm_new_key) {
                action = Some(TunnelAction::NewKey);
            }
        }
        PcKey::Failed(why) => {
            ui.add_space(4.0);
            widgets::banner(ui, Tone::Error, why, 1.0);
        }
        PcKey::Missing if paired && !t.pairing => {
            ui.add_space(4.0);
            widgets::banner(ui, Tone::Warning, "This PC has no tunnel key. Press Change… to make one and pair again.", 1.0);
        }
        _ => {}
    }
    if t.pairing
        && let Some(a) = pairing_fields(ui, t, paired)
    {
        action = Some(a);
    }
    if let Some((ok, text, opacity)) = t.shown_note(Instant::now()) {
        ui.add_space(4.0);
        widgets::banner(ui, if ok { Tone::Success } else { Tone::Error }, &text, opacity);
        if ok {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
        }
    }
    action
}

/// "Make a new key", then a second press to confirm. True once confirmed.
fn new_key_buttons(ui: &mut Ui, confirm: &mut bool) -> bool {
    let mut confirmed = false;
    ui.horizontal(|ui| {
        if !*confirm {
            if widgets::button(ui, "Make a new key", ButtonStyle::Secondary, true).clicked() {
                *confirm = true;
            }
        } else {
            ui.label(RichText::new("Your server must then get this PC's new public key.").small().color(TEXT_DIM));
            if widgets::button(ui, "Make the new key", ButtonStyle::Primary(AMBER), true).clicked() {
                *confirm = false;
                confirmed = true;
            }
            if widgets::button(ui, "Cancel", ButtonStyle::Ghost, true).clicked() {
                *confirm = false;
            }
        }
    });
    confirmed
}

/// This PC's public key with Copy, the address and key fields, and Pair. Returns Pair, or
/// NewKey when a new key for this PC was confirmed.
fn pairing_fields(ui: &mut Ui, t: &mut TunnelForm, paired: bool) -> Option<TunnelAction> {
    let mut action = None;
    if let PcKey::Ready(own) = &t.pc_key {
        let text = own.to_base64();
        ui.add_space(4.0);
        ui.label(RichText::new("This PC's public key").small().color(TEXT_FAINT));
        ui.horizontal(|ui| {
            ui.label(RichText::new(&text).font(mono(13.0)).color(TEXT));
            if widgets::button(ui, "Copy", ButtonStyle::Secondary, true).clicked() {
                ui.ctx().copy_text(text.clone());
                t.set_note(true, "Copied this PC's public key.".into());
            }
        });
        ui.label(RichText::new(GIVE_KEY_TEXT).small().color(TEXT_FAINT));
        if new_key_buttons(ui, &mut t.confirm_new_key) {
            action = Some(TunnelAction::NewKey);
        }
    }
    let (ready, why_not) = pair_button(t);
    ui.add_space(6.0);
    field(ui, "Server address", "ip or ip:port (port 443 if left out)", &mut t.address, t.errors.address.as_deref());
    field(ui, "Server's public key", "44 characters, printed by the server's install script", &mut t.server_key, t.errors.key.as_deref());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if widgets::button(ui, "Pair", ButtonStyle::Primary(GREEN), ready).clicked() {
            action = Some(TunnelAction::Pair);
        }
        if widgets::button(ui, "Cancel", ButtonStyle::Ghost, true).clicked() {
            t.close_pairing();
        }
    });
    if let Some(note) = why_not {
        ui.label(RichText::new(note).small().color(AMBER));
    }
    if !paired {
        ui.label(
            RichText::new("Pairing saves the server at once and sets the mode to All except listed.")
                .small()
                .color(TEXT_FAINT),
        );
    }
    action
}

/// A labelled one-line text field with its error under it.
fn field(ui: &mut Ui, title: &str, hint: &str, text: &mut String, error: Option<&str>) {
    ui.label(RichText::new(title).small().color(TEXT_DIM));
    ui.add(egui::TextEdit::singleline(text).hint_text(hint).char_limit(MAX_FIELD_CHARS).desired_width(f32::INFINITY));
    if let Some(e) = error {
        ui.label(RichText::new(e).small().color(RED));
    }
}

/// One list: its entries (each with a remove button), a field to add one, and a note.
pub(super) fn list_editor(
    ui: &mut Ui,
    kind: ListKind,
    list: &mut Vec<String>,
    text: &mut String,
    error: &mut Option<String>,
) {
    let (title, hint, note) = match kind {
        ListKind::Apps => (
            "Apps",
            "discord.exe",
            "Apps are matched by file name, for example discord.exe. Their DNS lookups follow the Sites list.",
        ),
        ListKind::Sites => (
            "Sites",
            "example.com or *.example.com",
            "List both example.com and *.example.com to cover a site and its subdomains.",
        ),
        ListKind::BondingApps => (
            "Bonded apps",
            "chrome.exe",
            "Only flows through the tunnel are bonded. A listed app whose traffic goes direct is not.",
        ),
        ListKind::Programs => (
            "Programs that may go around it",
            r"C:\Program Files\WireGuard\wireguard.exe",
            "For a program that must use one connection itself, such as another VPN. Enter its full path.",
        ),
    };
    let most = kind.most();
    ui.label(RichText::new(format!("{title} ({} of {most})", list.len())).color(TEXT));
    let mut remove = None;
    if list.is_empty() {
        ui.label(RichText::new("None yet.").small().color(TEXT_FAINT));
    } else {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
            for (i, entry) in list.iter().enumerate() {
                if widgets::chip(ui, Id::unique(("tunnel-entry", title, entry.as_str())), entry) {
                    remove = Some(i);
                }
            }
        });
    }
    if let Some(i) = remove {
        list.remove(i);
        *error = None;
    }
    let full = list.len() >= most;
    ui.horizontal(|ui| {
        let width = (ui.available_width() - 90.0).max(120.0);
        let edit = ui.add_enabled(
            !full,
            egui::TextEdit::singleline(text).hint_text(hint).char_limit(MAX_FIELD_CHARS).desired_width(width),
        );
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if edit.changed() {
            *error = None;
        }
        let clicked = widgets::button(ui, "Add", ButtonStyle::Secondary, !full && !text.trim().is_empty()).clicked();
        if (clicked || enter) && !full {
            match add_entry(list, text, kind) {
                Ok(()) => {
                    text.clear();
                    *error = None;
                }
                Err(e) => *error = Some(e),
            }
        }
    });
    if full {
        ui.label(RichText::new(format!("The list is full: it can hold {most} entries.")).small().color(AMBER));
    }
    if let Some(e) = error {
        ui.label(RichText::new(e.as_str()).small().color(RED));
    }
    ui.label(RichText::new(note).small().color(TEXT_FAINT));
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use linkfuse_engine::pairing::{check_server_address, check_server_key};

    fn key(b: u8) -> PublicKey {
        PublicKey([b; 32])
    }

    fn unpaired() -> Settings {
        Settings::from_config(&linkfuse_core::Config::default())
    }

    fn paired(mode: TunnelMode) -> Settings {
        Settings {
            tunnel_mode: mode,
            tunnel_server: Some("203.0.113.9:443".parse().expect("addr")),
            tunnel_server_key: Some(key(4).to_base64()),
            ..unpaired()
        }
    }

    #[test]
    fn pairing_form_validates_like_the_cli() {
        let own = key(3);
        let server = key(4).to_base64();
        let addresses = ["203.0.113.7", " 203.0.113.7:51820 ", "", "  ", "server.example.com", "2001:db8::1", "203.0.113.4:0",
            "0.0.0.0", "1.2.3", "203.0.113.4:65536"];
        let keys = [server.clone(), format!("  {server}\r\n"), server[..40].to_string(), String::new(), own.to_base64(),
            format!("!{}", &server[1..]), "not a key".into()];
        for a in addresses {
            for k in &keys {
                let cli_a = check_server_address(a);
                let cli_k = check_server_key(k, &own);
                match check_pairing(a, k, &own) {
                    Ok((addr, got)) => {
                        assert_eq!(Ok(addr), cli_a, "{a:?}");
                        assert_eq!(Ok(got), cli_k, "{k:?}");
                    }
                    Err(e) => {
                        assert!(cli_a.is_err() || cli_k.is_err(), "{a:?} {k:?}: the CLI takes both");
                        assert_eq!(e.address, cli_a.err().map(|m| window_message(&m)), "{a:?}");
                        assert_eq!(e.key, cli_k.err().map(|m| window_message(&m)), "{k:?}");
                    }
                }
            }
        }
        // The messages read as sentences.
        let e = check_pairing("", &own.to_base64(), &own).expect_err("both wrong");
        assert_eq!(e.address.as_deref(), Some("No address given."));
        assert!(e.key.as_deref().is_some_and(|k| k.starts_with("That is this PC's own public key")), "{e:?}");
        let (addr, k) = check_pairing("203.0.113.7", &server, &own).expect("valid");
        assert_eq!((addr.to_string(), k), ("203.0.113.7:443".to_string(), key(4)));
    }

    #[test]
    fn list_editor_refuses_bad_entries_with_the_message() {
        let mut apps = Vec::new();
        assert_eq!(add_entry(&mut apps, " Discord.EXE ", ListKind::Apps), Ok(()));
        assert_eq!(apps, ["discord.exe"], "stored like the settings file stores it");
        let why = normalize_app("discord").expect_err("no .exe");
        assert_eq!(add_entry(&mut apps, "discord", ListKind::Apps), Err(format!("\"discord\" {why}.")));
        let why = normalize_app(r"C:\Games\x.exe").expect_err("a folder");
        assert_eq!(add_entry(&mut apps, r"C:\Games\x.exe", ListKind::Apps), Err(format!("\"C:\\Games\\x.exe\" {why}.")));
        assert_eq!(add_entry(&mut apps, "DISCORD.exe", ListKind::Apps), Err("discord.exe is already in the list.".into()));
        assert!(add_entry(&mut apps, "  ", ListKind::Apps).expect_err("empty").contains("discord.exe"));

        let mut sites = Vec::new();
        assert_eq!(add_entry(&mut sites, "*.Example.com.", ListKind::Sites), Ok(()));
        assert_eq!(sites, ["*.example.com"]);
        for bad in ["example", "1.2.3.4", "exa mple.com", "*", "-a.com"] {
            let why = normalize_domain(bad).expect_err(bad);
            assert_eq!(add_entry(&mut sites, bad, ListKind::Sites), Err(format!("\"{bad}\" {why}.")), "{bad}");
        }
        let long = "a".repeat(300);
        let msg = add_entry(&mut sites, &long, ListKind::Sites).expect_err("long");
        assert!(msg.starts_with(&format!("\"{}…\"", "a".repeat(MAX_SHOWN_CHARS))), "cut: {msg}");
        assert_eq!(sites, ["*.example.com"], "nothing bad was added");

        // A full list says so.
        let mut full: Vec<String> = (0..MAX_TUNNEL_ENTRIES).map(|i| format!("a{i}.exe")).collect();
        let msg = add_entry(&mut full, "one-more.exe", ListKind::Apps).expect_err("full");
        assert!(msg.contains("256"), "{msg}");
        assert_eq!(full.len(), MAX_TUNNEL_ENTRIES);
    }

    #[test]
    fn paired_state_enables_the_mode_control() {
        let (enabled, why) = mode_control(&unpaired());
        assert!(!enabled);
        assert!(why.contains("Pair this PC"), "{why}");
        // A server without its key (or the other way round) is not paired.
        let half = Settings { tunnel_server_key: None, ..paired(TunnelMode::All) };
        assert!(!mode_control(&half).0);
        let half = Settings { tunnel_server: None, ..paired(TunnelMode::All) };
        assert!(!mode_control(&half).0);
        for (mode, _) in MODES {
            let (enabled, help) = mode_control(&paired(mode));
            assert!(enabled, "{mode:?}");
            assert_eq!(help, mode_help(mode));
        }
        assert_eq!(mode_help(TunnelMode::Off), "Everything uses your connections directly.");
        assert_eq!(mode_help(TunnelMode::OnlyListed), "Only the apps and sites below go through your server.");
        assert_eq!(mode_help(TunnelMode::AllExcept), "Everything goes through your server, except the apps and sites below.");
    }

    #[test]
    fn pairing_saves_at_once_and_keeps_unsaved_edits() {
        let dir = std::env::temp_dir().join(format!("linkfuse-gui-pairing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("linkfuse.toml");
        std::fs::write(&path, "# mine\n[tunnel]\napps = [\"steam.exe\"]\n").expect("write");
        let saved = Settings::from_config(&linkfuse_core::Config::load(&path).expect("valid"));
        let mut form = SettingsForm {
            edit: saved.clone(),
            saved: saved.clone(),
            message: None,
            message_at: std::time::Instant::now(),
            pairing_message: None,
            adapters: Vec::new(),
            include: Vec::new(),
            suggest: Vec::new(),
            tunnel: TunnelForm::default(),
        };
        form.edit.tunnel_apps.push("discord.exe".into()); // not saved yet
        let server: SocketAddr = "203.0.113.9:443".parse().expect("addr");
        let tunnel = form.save_pairing(&path, server, &key(4), None).expect("paired");

        // The file: server, key, and (first pairing) the mode and the suggested sites.
        assert_eq!((tunnel.server, tunnel.server_key.clone()), (Some(server), Some(key(4).to_base64())));
        assert_eq!(tunnel.mode, TunnelMode::AllExcept);
        assert_eq!(tunnel.apps, ["steam.exe"], "the unsaved edit is not written by pairing");
        assert!(std::fs::read_to_string(&path).expect("read").contains("# mine"), "comments kept");
        assert_eq!(tunnel_config(&form.saved), tunnel, "the saved copy is the file");
        // The edited copy keeps the unsaved app and takes the rest.
        assert_eq!(form.edit.tunnel_apps, ["steam.exe", "discord.exe"]);
        assert_eq!(form.edit.tunnel_mode, TunnelMode::AllExcept);
        assert_eq!(form.edit.tunnel_domains, form.saved.tunnel_domains);
        assert!(is_paired(&form.edit) && is_paired(&form.saved));
        assert_eq!(tunnel_change(&saved, &form.saved), Some(TunnelEdit::Server));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_changes_are_told_apart() {
        let a = paired(TunnelMode::All);
        assert_eq!(tunnel_change(&a, &a), None);
        assert_eq!(tunnel_change(&a, &Settings { tunnel_mode: TunnelMode::Off, ..a.clone() }), Some(TunnelEdit::Rules));
        assert_eq!(tunnel_change(&a, &Settings { tunnel_apps: vec!["x.exe".into()], ..a.clone() }), Some(TunnelEdit::Rules));
        assert_eq!(tunnel_change(&a, &Settings { tunnel_domains: vec!["a.com".into()], ..a.clone() }), Some(TunnelEdit::Rules));
        assert_eq!(tunnel_change(&a, &Settings { tunnel_server_key: Some(key(5).to_base64()), ..a.clone() }), Some(TunnelEdit::Server));
        assert_eq!(tunnel_change(&a, &unpaired()), Some(TunnelEdit::Server));
        assert_eq!(tunnel_change(&a, &Settings { game_enabled: !a.game_enabled, ..a.clone() }), None);
    }

    #[test]
    fn pairing_messages_leave_out_the_config_key() {
        let own = key(3);
        let good = key(4).to_base64();
        let shown = |a: &str| check_pairing(a, &good, &own).expect_err(a).address.expect("address error");
        assert_eq!(shown("0.0.0.0:443"), "Not a normal unicast IPv4 address (0.0.0.0:443).");
        assert_eq!(shown("203.0.113.4:0"), "Port 0 is not allowed (203.0.113.4:0).");
        assert_eq!(
            shown("[2001:db8::1]:443"),
            "The tunnel only works over IPv4; use the server's IPv4 address ([2001:db8::1]:443)."
        );
        for a in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "203.0.113.4:0", "::1", "[2001:db8::1]:443"] {
            let msg = shown(a);
            assert!(!msg.to_lowercase().contains("tunnel.server"), "{a}: {msg}");
            // The CLI keeps its text, key and all.
            assert!(check_server_address(a).expect_err(a).starts_with("tunnel.server "), "{a}");
        }
        // Messages without a key are only made sentences.
        assert_eq!(window_message("no key given"), "No key given.");
        assert_eq!(window_message("tunnel.server_key x: is odd"), "Is odd (x).");
        assert_eq!(window_message("tunnel.server oops"), "Oops.");
    }

    #[test]
    fn messages_become_sentences() {
        assert_eq!(sentence("no key given"), "No key given.");
        assert_eq!(sentence("done."), "Done.");
        assert_eq!(sentence(""), "");
    }

    // ---- tester additions (Task 15) ----

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-gui-card-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    pub(in crate::app) fn blank_form(s: Settings) -> SettingsForm {
        SettingsForm {
            edit: s.clone(),
            saved: s,
            message: None,
            message_at: std::time::Instant::now(),
            pairing_message: None,
            adapters: Vec::new(),
            include: Vec::new(),
            suggest: Vec::new(),
            tunnel: TunnelForm::default(),
        }
    }

    #[test]
    fn pairing_errors_are_told_per_field() {
        let own = key(3);
        let good_key = key(4).to_base64();
        // Only the address is wrong: the key field stays clean, and the other way round.
        let e = check_pairing("server.example.com", &good_key, &own).expect_err("bad address");
        assert_eq!(e.address.as_deref(), Some("\"server.example.com\" is not an IPv4 address or ip:port."));
        assert_eq!(e.key, None);
        let e = check_pairing("203.0.113.7", "abc", &own).expect_err("bad key");
        assert_eq!(e.address, None);
        assert_eq!(e.key.as_deref(), Some("That is not a public key: it must be 44 characters (32 bytes), this is 3."));
        let e = check_pairing("203.0.113.7", &format!("!{}", &good_key[1..]), &own).expect_err("not base64");
        assert!(e.key.expect("key error").contains("base64"));
        // Both empty.
        let e = check_pairing("", "", &own).expect_err("both empty");
        assert_eq!((e.address.as_deref(), e.key.as_deref()), (Some("No address given."), Some("No key given.")));
        // Refused addresses: IPv6, unspecified, multicast, broadcast, port 0.
        for bad in ["[2001:db8::1]:443", "2001:db8::1", "::1", "0.0.0.0", "0.0.0.0:443", "224.0.0.1", "255.255.255.255", "203.0.113.4:0"] {
            let e = check_pairing(bad, &good_key, &own).expect_err(bad);
            let msg = e.address.unwrap_or_else(|| panic!("{bad} should be refused"));
            assert!(msg.ends_with('.') && msg.chars().next().is_some_and(char::is_uppercase), "{bad}: {msg}");
            assert_eq!(e.key, None, "{bad}");
        }
        // No port: 443. With a port: as typed.
        assert_eq!(check_pairing("203.0.113.7", &good_key, &own).expect("ok").0.port(), 443);
        assert_eq!(check_pairing(" 203.0.113.7:51820 ", &good_key, &own).expect("ok").0.port(), 51820);
        // Own key pasted by mistake.
        let e = check_pairing("203.0.113.7", &own.to_base64(), &own).expect_err("own");
        assert!(e.key.expect("key error").starts_with("That is this PC's own public key"));
    }

    #[test]
    fn list_entries_are_added_once_in_stored_form() {
        let mut sites = Vec::new();
        assert_eq!(add_entry(&mut sites, "Example.COM", ListKind::Sites), Ok(()));
        // The same site in another spelling, with a trailing dot, with spaces: already there.
        for again in ["example.com", "EXAMPLE.com", "example.com.", "  Example.Com.  "] {
            assert_eq!(add_entry(&mut sites, again, ListKind::Sites), Err("example.com is already in the list.".into()), "{again}");
        }
        // `example.com` and `*.example.com` are two different entries.
        assert_eq!(add_entry(&mut sites, "*.example.com", ListKind::Sites), Ok(()));
        assert_eq!(add_entry(&mut sites, "*.EXAMPLE.com", ListKind::Sites), Err("*.example.com is already in the list.".into()));
        assert_eq!(sites, ["example.com", "*.example.com"]);
        // International names in their xn-- form are fine.
        assert_eq!(add_entry(&mut sites, "xn--bcher-kva.example", ListKind::Sites), Ok(()));
        let mut apps = vec!["discord.exe".to_string()];
        for again in ["Discord.exe", "DISCORD.EXE", "discord.exe"] {
            assert_eq!(add_entry(&mut apps, again, ListKind::Apps), Err("discord.exe is already in the list.".into()), "{again}");
        }
        assert_eq!(add_entry(&mut apps, "my app.exe", ListKind::Apps), Ok(()));
        assert_eq!(apps, ["discord.exe", "my app.exe"]);
    }

    #[test]
    fn bad_entries_never_change_the_list_and_give_the_task_nine_message() {
        let mut apps = vec!["steam.exe".to_string()];
        for bad in [".exe", "discord", "discord.com", "a/b.exe", "a\\b.exe", "c:x.exe", "a?.exe", "a*.exe", "a\"b.exe", "tab\there.exe", "\u{7}.exe"] {
            let why = normalize_app(bad).expect_err(bad);
            let got = add_entry(&mut apps, bad, ListKind::Apps).expect_err(bad);
            assert_eq!(got, format!("{} {why}.", shown(bad.trim())), "{bad:?}");
        }
        let mut sites = vec!["example.com".to_string()];
        for bad in ["example", "com.", "*.com", "*", "*.*.example.com", "a..com", "-a.com", "a-.com", "1.2.3.4", "a.b.1", "exa mple.com",
            "http://example.com", "example.com/path", "example.com:443", "\u{e9}xample.com", "*.example.com.."]
        {
            let why = normalize_domain(bad).expect_err(bad);
            let got = add_entry(&mut sites, bad, ListKind::Sites).expect_err(bad);
            assert_eq!(got, format!("{} {why}.", shown(bad.trim())), "{bad:?}");
        }
        assert_eq!(apps, ["steam.exe"]);
        assert_eq!(sites, ["example.com"]);
        // Empty or spaces only: its own message, per list.
        assert!(add_entry(&mut apps, "", ListKind::Apps).expect_err("empty").contains(".exe"));
        assert!(add_entry(&mut sites, " \t", ListKind::Sites).expect_err("empty").contains("example.com"));
    }

    #[test]
    fn a_long_or_odd_entry_is_quoted_cut_at_a_character() {
        let mut sites = Vec::new();
        // Multi-byte characters around the cut point must not panic or split a character.
        for text in ["\u{e9}".repeat(100), format!("{}\u{1F600}x.com", "a".repeat(39)), "\u{1F600}".repeat(60)] {
            let msg = add_entry(&mut sites, &text, ListKind::Sites).expect_err("not a site");
            assert!(msg.chars().count() < 160, "short enough to show: {}", msg.chars().count());
        }
        let mut apps = Vec::new();
        let msg = add_entry(&mut apps, &format!("{}.exe", "a".repeat(300)), ListKind::Apps).expect_err("too long");
        assert!(msg.contains("longer than"), "{msg}");
        assert!(apps.is_empty() && sites.is_empty());
    }

    #[test]
    fn the_list_limit_is_exactly_256() {
        let mut apps: Vec<String> = (0..MAX_TUNNEL_ENTRIES - 1).map(|i| format!("a{i}.exe")).collect();
        assert_eq!(add_entry(&mut apps, "last.exe", ListKind::Apps), Ok(()), "the 256th entry fits");
        assert_eq!(apps.len(), 256);
        let full = add_entry(&mut apps, "one-more.exe", ListKind::Apps).expect_err("257th");
        assert!(full.contains("256") && full.to_lowercase().contains("full"), "{full}");
        assert_eq!(apps.len(), 256);
        // A bad entry in a full list says what is wrong with it; a duplicate says it is there.
        assert!(add_entry(&mut apps, "bad", ListKind::Apps).expect_err("bad").contains("must be a program file name"));
        assert!(add_entry(&mut apps, "LAST.exe", ListKind::Apps).expect_err("dup").contains("already in the list"));
        // The same for sites.
        let mut sites: Vec<String> = (0..MAX_TUNNEL_ENTRIES).map(|i| format!("a{i}.example.com")).collect();
        assert!(add_entry(&mut sites, "new.example.com", ListKind::Sites).expect_err("full").contains("256"));
        // And lists of 256 entries are accepted by the file's own check.
        let cfg = TunnelConfig { apps: apps.clone(), domains: sites.clone(), ..TunnelConfig::default() };
        assert!(cfg.normalized().is_ok());
    }

    #[test]
    fn this_pcs_key_is_looked_at_without_being_made_unless_asked() {
        let dir = tmp("pckey");
        let path = dir.join("tunnel-key.bin");
        assert!(matches!(PcKey::look(None, false), PcKey::Failed(_)));
        assert!(matches!(PcKey::look(None, true), PcKey::Failed(_)));
        assert_eq!(PcKey::look(Some(&path), false), PcKey::Missing);
        assert!(!path.exists(), "looking never makes the key");
        let PcKey::Ready(public) = PcKey::look(Some(&path), true) else { panic!("made") };
        assert!(path.exists());
        assert_eq!(PcKey::look(Some(&path), false), PcKey::Ready(public), "the same key");
        assert_eq!(PcKey::look(Some(&path), true), PcKey::Ready(public), "never replaced by asking again");
        // A file that is not a key: damaged, and never replaced.
        let junk = dir.join("junk.bin");
        std::fs::write(&junk, b"not a key").expect("write");
        for create in [false, true] {
            assert_eq!(PcKey::look(Some(&junk), create), PcKey::Damaged, "create={create}");
            assert_eq!(std::fs::read(&junk).expect("read"), b"not a key", "left as it was");
        }
        // A folder where the file should be: some error, no panic, not a key.
        let folder = dir.join("folder");
        std::fs::create_dir_all(&folder).expect("dir");
        assert!(matches!(PcKey::look(Some(&folder), false), PcKey::Failed(_) | PcKey::Damaged));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn opening_the_pairing_fields_fills_them_and_makes_the_key_only_then() {
        let dir = tmp("open");
        let path = dir.join("tunnel-key.bin");
        let mut form = blank_form(paired(TunnelMode::All));
        form.tunnel.errors = PairingErrors { address: Some("old".into()), key: Some("old".into()) };
        form.tunnel.note = Some((false, "old".into()));
        form.tunnel.open_pairing(&form.saved, Some(&path));
        let t = &form.tunnel;
        assert!(t.pairing && t.errors == PairingErrors::default() && t.note.is_none());
        assert_eq!(t.address, "203.0.113.9:443");
        assert_eq!(t.server_key, key(4).to_base64());
        assert!(matches!(t.pc_key, PcKey::Ready(_)) && path.exists());
        // Unpaired: empty fields.
        let mut unpaired_form = blank_form(unpaired());
        unpaired_form.tunnel.open_pairing(&unpaired_form.saved, Some(&path));
        assert_eq!((unpaired_form.tunnel.address.as_str(), unpaired_form.tunnel.server_key.as_str()), ("", ""));
        // Cancel closes and forgets the errors and a pending "make a new key" confirmation.
        form.tunnel.confirm_new_key = true;
        form.tunnel.errors.key = Some("x".into());
        form.tunnel.close_pairing();
        assert!(!form.tunnel.pairing && !form.tunnel.confirm_new_key && form.tunnel.errors == PairingErrors::default());
        // A damaged key stays damaged when the fields open, and the file stays as it was.
        let junk = dir.join("junk.bin");
        std::fs::write(&junk, b"junk").expect("write");
        let mut f = blank_form(paired(TunnelMode::All));
        f.tunnel.pc_key = PcKey::Damaged;
        f.tunnel.open_pairing(&f.saved, Some(&junk));
        assert_eq!(f.tunnel.pc_key, PcKey::Damaged);
        assert_eq!(std::fs::read(&junk).expect("read"), b"junk");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_note_fades_when_it_went_well_and_goes_on_a_reload() {
        let mut t = TunnelForm::default();
        t.set_note(true, "Copied this PC's public key.".into());
        let at = t.note_at.expect("time");
        let shown = t.shown_note(at).expect("shown at first");
        assert_eq!((shown.0, shown.1.as_str(), shown.2), (true, "Copied this PC's public key.", 1.0));
        assert!(t.shown_note(at + std::time::Duration::from_secs(3)).is_some(), "still there");
        assert_eq!(t.shown_note(at + std::time::Duration::from_secs(5)), None, "faded");
        assert_eq!(t.note, None, "and dropped");
        // An error stays until the form is read again.
        t.set_note(false, "Not saved: nope".into());
        let at = t.note_at.expect("time");
        assert_eq!(t.shown_note(at + std::time::Duration::from_secs(3600)).map(|n| n.2), Some(1.0));
        t.address = "typed".into();
        t.errors.address = Some("old".into());
        let t = t.carried_over();
        assert_eq!((t.note.clone(), t.note_at, t.errors.clone()), (None, None, PairingErrors::default()));
        assert_eq!(t.address, "typed", "what was typed stays");
    }

    #[test]
    fn a_new_key_keeps_what_was_typed_in_the_open_fields() {
        let dir = tmp("typed");
        let path = dir.join("tunnel-key.bin");
        let mut form = blank_form(paired(TunnelMode::All));
        form.tunnel.open_pairing(&form.saved, Some(&path));
        form.tunnel.address = "198.51.100.4:8443".into();
        form.tunnel.server_key = "typed but not saved".into();
        // "Make a new key" opens the fields again to show the new key.
        form.tunnel.open_pairing(&form.saved, Some(&path));
        assert_eq!(form.tunnel.address, "198.51.100.4:8443");
        assert_eq!(form.tunnel.server_key, "typed but not saved");
        assert!(form.tunnel.pairing && matches!(form.tunnel.pc_key, PcKey::Ready(_)));
        // Closed and opened again: filled from the saved settings.
        form.tunnel.close_pairing();
        form.tunnel.open_pairing(&form.saved, Some(&path));
        assert_eq!(form.tunnel.address, "203.0.113.9:443");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pairing_again_keeps_the_mode_and_lists_and_changes_the_server() {
        let dir = tmp("repair");
        let path = dir.join("linkfuse.toml");
        let text = format!(
            "# mine\n[tunnel]\nmode = \"only_listed\"\nserver = \"203.0.113.9:443\"\nserver_key = \"{}\"\napps = [\"steam.exe\"]\ndomains = [\"example.com\"]\n",
            key(4).to_base64()
        );
        std::fs::write(&path, text).expect("write");
        let saved = Settings::from_config(&linkfuse_core::Config::load(&path).expect("valid"));
        let mut form = blank_form(saved.clone());
        let new_server: SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        let cfg = form.save_pairing(&path, new_server, &key(9), None).expect("paired again");
        assert_eq!((cfg.mode, cfg.server, cfg.server_key.clone()), (TunnelMode::OnlyListed, Some(new_server), Some(key(9).to_base64())));
        assert_eq!((cfg.apps.as_slice(), cfg.domains.as_slice()), (&["steam.exe".to_string()][..], &["example.com".to_string()][..]));
        assert_eq!(tunnel_change(&saved, &form.saved), Some(TunnelEdit::Server));
        assert_eq!(form.edit, form.saved, "nothing was edited, so both copies are the file");
        assert!(std::fs::read_to_string(&path).expect("read").contains("# mine"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pairing_into_a_broken_file_changes_nothing() {
        let dir = tmp("broken");
        let path = dir.join("linkfuse.toml");
        std::fs::write(&path, "[tunnel\nthis is not toml").expect("write");
        let mut form = blank_form(unpaired());
        let before = (form.edit.clone(), form.saved.clone());
        let server: SocketAddr = "203.0.113.9:443".parse().expect("addr");
        assert!(form.save_pairing(&path, server, &key(4), None).is_err());
        assert_eq!((form.edit.clone(), form.saved.clone()), before, "the form still shows what the file had");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "[tunnel\nthis is not toml", "the file was not touched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_key_line_gives_the_server_commands() {
        assert!(GIVE_KEY_TEXT.contains("sudo linkfuse-server set-client <this key>"), "{GIVE_KEY_TEXT}");
        assert!(GIVE_KEY_TEXT.contains("sudo systemctl restart linkfuse-server"), "{GIVE_KEY_TEXT}");
        assert!(!GIVE_KEY_TEXT.contains("install script"), "the script prints the command, it doesn't ask");
    }

    #[test]
    fn a_typed_path_is_added_on_save() {
        let mut form = blank_form(unpaired());
        form.tunnel.new_outside_app = " \"C:/VPN/vpn.exe\" ".into();
        assert!(form.has_pending_entries() && form.add_pending_entries());
        assert_eq!(form.edit.outside_apps, [r"C:\VPN\vpn.exe"]);
        assert!(!form.has_pending_entries());
        // The same file in other letters is not added twice.
        form.tunnel.new_outside_app = r"c:\vpn\VPN.EXE".into();
        assert!(form.add_pending_entries());
        assert_eq!(form.edit.outside_apps.len(), 1);
        assert!(add_entry(&mut form.edit.outside_apps, r"c:\vpn\VPN.EXE", ListKind::Programs).is_err());
        // The list is full at 64.
        let mut full: Vec<String> = (0..MAX_OUTSIDE_APPS).map(|i| format!(r"C:\{i}.exe")).collect();
        let why = add_entry(&mut full, r"C:\more.exe", ListKind::Programs).expect_err("full");
        assert!(why.contains("64"), "{why}");
    }

    #[test]
    fn a_bad_path_saves_nothing() {
        let mut form = blank_form(unpaired());
        form.tunnel.new_outside_app = "vpn.exe".into();
        assert!(!form.add_pending_entries());
        assert!(form.edit.outside_apps.is_empty());
        let why = form.tunnel.outside_app_error.clone().expect("why");
        assert!(why.starts_with("\"vpn.exe\" must be a full path"), "{why}");
        // Switched off, the field doesn't show: what is in it holds up nothing.
        form.edit.keep_apps_inside = false;
        assert!(!form.has_pending_entries() && form.add_pending_entries());
        form.edit.keep_apps_inside = true;
        form.discard_pending_entries();
        assert!(!form.has_pending_entries() && form.tunnel.outside_app_error.is_none());
    }

    #[test]
    fn a_full_list_refuses_typed_text_on_save() {
        let mut form = blank_form(unpaired());
        form.edit.tunnel_apps = (0..MAX_TUNNEL_ENTRIES).map(|i| format!("a{i}.exe")).collect();
        form.tunnel.new_app = "one-more.exe".into();
        assert!(!form.add_pending_entries());
        assert_eq!(form.edit.tunnel_apps.len(), MAX_TUNNEL_ENTRIES);
        assert!(form.tunnel.app_error.as_deref().is_some_and(|e| e.contains("full")), "{:?}", form.tunnel.app_error);
        // An entry already in the full list is fine: nothing to add.
        form.tunnel.new_app = "A0.exe".into();
        assert!(form.add_pending_entries());
        assert!(form.tunnel.new_app.is_empty() && form.tunnel.app_error.is_none());
        // Discard clears the typed text and its message.
        form.tunnel.new_site = "bad site".into();
        assert!(!form.add_pending_entries() && form.tunnel.site_error.is_some());
        form.discard_pending_entries();
        assert!(!form.has_pending_entries() && form.tunnel.site_error.is_none());
    }

    #[test]
    fn mode_help_has_one_short_plain_line_per_mode() {
        let mut seen = std::collections::HashSet::new();
        for (mode, _) in MODES {
            let help = mode_help(mode);
            assert!(seen.insert(help), "{mode:?} repeats a line");
            assert!(help.ends_with('.') && !help.contains("  ") && help.len() < 120, "{help}");
        }
        assert_eq!(MODES.map(|(_, label)| label), ["Off", "All", "Only listed", "All except listed"]);
        // The unpaired line points at the Server row.
        assert!(mode_control(&unpaired()).1.contains("Server"));
    }

    /// Draw the card for two frames without a window; the action it asked for, if any.
    fn draw(form: &mut SettingsForm, system: bool, problem: Option<&str>) -> Option<TunnelAction> {
        draw_live(form, system, problem, &TunnelLive::default())
    }

    /// [`draw`] with the tunnel's live state.
    fn draw_live(
        form: &mut SettingsForm,
        system: bool,
        problem: Option<&str>,
        live: &TunnelLive,
    ) -> Option<TunnelAction> {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut action = None;
        for _ in 0..2 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 1400.0))),
                ..Default::default()
            };
            ctx.run_ui(input, |ui| action = tunnel_card(ui, form, system, problem, live)).textures_delta.clear();
        }
        action
    }

    #[test]
    fn the_card_draws_in_every_state_and_asks_for_nothing_by_itself() {
        // Unpaired, paired, in proxy mode, with a problem.
        for (settings, system, problem) in [
            (unpaired(), false, None),
            (unpaired(), true, None),
            (paired(TunnelMode::AllExcept), true, None),
            (paired(TunnelMode::OnlyListed), false, Some("this PC has no tunnel key. Run `linkfuse server pair`")),
        ] {
            let mut form = blank_form(settings);
            assert_eq!(draw(&mut form, system, problem), None);
            // The unpaired mode control never changes the setting by being drawn.
            assert_eq!(form.edit, form.saved);
        }
        // Pairing fields open, with errors, with each kind of key state.
        for pc_key in [
            PcKey::Unknown,
            PcKey::Missing,
            PcKey::Ready(key(3)),
            PcKey::Damaged,
            PcKey::Failed("could not be read".into()),
        ] {
            let mut form = blank_form(paired(TunnelMode::All));
            form.tunnel.pc_key = pc_key.clone();
            form.tunnel.pairing = true;
            form.tunnel.address = "x".repeat(MAX_FIELD_CHARS);
            form.tunnel.errors = PairingErrors { address: Some("Bad address.".into()), key: Some("Bad key.".into()) };
            form.tunnel.note = Some((false, "Not saved: nope".into()));
            form.tunnel.confirm_new_key = true;
            assert_eq!(draw(&mut form, true, None), None, "{pc_key:?}");
        }
        // Full lists of long entries.
        let mut form = blank_form(paired(TunnelMode::AllExcept));
        form.edit.tunnel_apps = (0..MAX_TUNNEL_ENTRIES).map(|i| format!("a-long-program-name-{i}.exe")).collect();
        form.edit.tunnel_domains = (0..MAX_TUNNEL_ENTRIES).map(|i| format!("a-long-site-name-{i}.example.com")).collect();
        form.tunnel.app_error = Some("An error.".into());
        assert_eq!(draw(&mut form, true, None), None);
    }

    // ---- the pairing record (Task 11b) ----

    use linkfuse_engine::pairing_record::MemoryStore;

    fn saved_record() -> PairingRecord {
        PairingRecord { server: "203.0.113.9:443".parse().expect("addr"), server_key: key(4) }
    }

    /// A paired settings file in a temp folder and a form that read it.
    fn paired_file(name: &str) -> (std::path::PathBuf, std::path::PathBuf, SettingsForm) {
        let dir = tmp(name);
        let path = dir.join("linkfuse.toml");
        settings::save_pairing(&path, "203.0.113.9:443".parse().expect("addr"), &key(4).to_base64()).expect("paired");
        let saved = Settings::from_config(&linkfuse_core::Config::load(&path).expect("valid"));
        (dir, path, blank_form(saved))
    }

    #[test]
    fn card_shows_confirm_for_a_missing_record() {
        let (dir, path, mut form) = paired_file("confirm");
        let store = MemoryStore::new();
        form.tunnel.record = RecordState::look(Some(&store), Some(&path), &tunnel_config(&form.saved));
        assert_eq!(form.tunnel.record, RecordState::Missing { config: Some(path.clone()) });

        // The row shows the server and the key's fingerprint, never the whole key, and Confirm.
        let row = server_row(&form.saved, &form.tunnel.record, true);
        assert_eq!(row.server.as_deref(), Some("203.0.113.9:443"));
        assert_eq!(row.buttons[0], RowButton { label: "Confirm", action: TunnelAction::Confirm, enabled: true });
        assert!(row.buttons.iter().any(|b| b.label == "Change…" && b.action == TunnelAction::OpenPairing));
        let banner = row.banner.expect("banner");
        assert!(banner.contains("203.0.113.9:443") && banner.contains(&fingerprint(&key(4))), "{banner}");
        assert!(!banner.contains(&key(4).to_base64()), "{banner}");
        assert_eq!(row.note, None);
        // The engine's reason is not shown twice.
        let why = format!("The tunnel can't start: {}", pairing_record::MISSING_TEXT);
        assert_eq!(shown_problem(Some(&why), &form.tunnel.record), None);
        assert_eq!(shown_problem(Some("the server didn't answer"), &form.tunnel.record), Some("the server didn't answer"));
        assert_eq!(shown_problem(Some(&why), &RecordState::Confirmed), Some(why.as_str()));

        // Confirm writes the record for that file, and gives the tunnel to start.
        form.tunnel.elevated = true;
        let tunnel = form.confirm_pairing(&path, Some(&store)).expect("confirmed");
        assert_eq!(tunnel, tunnel_config(&form.saved));
        assert_eq!(store.read(&path).expect("read"), Some(saved_record()));
        assert_eq!(form.tunnel.record, RecordState::Confirmed);
        assert_eq!(RecordState::look(Some(&store), Some(&path), &tunnel), RecordState::Confirmed);
        // Then the row is the usual one.
        let row = server_row(&form.saved, &form.tunnel.record, true);
        assert_eq!((row.banner, row.buttons.len(), row.buttons[0].label), (None, 1, "Change…"));
        assert_eq!(draw(&mut form, true, None), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn card_shows_pair_again_for_a_changed_record() {
        let (dir, path, mut form) = paired_file("changed");
        let store = MemoryStore::new();
        let confirmed = PairingRecord { server: "198.51.100.5:8443".parse().expect("addr"), server_key: key(9) };
        store.write(&path, &confirmed).expect("write");
        form.tunnel.record = RecordState::look(Some(&store), Some(&path), &tunnel_config(&form.saved));
        assert_eq!(form.tunnel.record, RecordState::Changed(confirmed));

        let row = server_row(&form.saved, &form.tunnel.record, true);
        assert_eq!(row.buttons, [RowButton { label: "Pair again…", action: TunnelAction::OpenPairing, enabled: true }]);
        let banner = row.banner.expect("banner");
        assert!(banner.contains("changed outside LinkFuse"), "{banner}");
        assert!(banner.contains("203.0.113.9:443") && banner.contains("198.51.100.5:8443"), "{banner}");
        assert!(banner.contains(&fingerprint(&key(4))) && banner.contains(&fingerprint(&key(9))), "{banner}");
        let why = format!("The tunnel can't start: {}", pairing_record::CHANGED_TEXT);
        assert_eq!(shown_problem(Some(&why), &form.tunnel.record), None);

        // Pair again starts with the pairing the user confirmed, not the file's.
        form.tunnel.open_pairing(&form.saved, Some(&dir.join("tunnel-key.bin")));
        assert_eq!(form.tunnel.address, "198.51.100.5:8443");
        assert_eq!(form.tunnel.server_key, key(9).to_base64());

        // Confirm never replaces a record with another pairing.
        form.tunnel.elevated = true;
        assert!(form.confirm_pairing(&path, Some(&store)).is_err());
        assert_eq!(store.read(&path).expect("read"), Some(confirmed));
        assert_eq!(form.tunnel.record, RecordState::Changed(confirmed));

        // A record that can't be read: also pair again.
        let row = server_row(&form.saved, &RecordState::Failed("damaged".into()), true);
        assert_eq!(row.buttons[0].label, "Pair again…");
        assert!(row.banner.is_some_and(|b| b.contains("damaged")));
        assert_eq!(draw(&mut form, true, None), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pair_is_disabled_without_admin() {
        let mut t = TunnelForm { pc_key: PcKey::Ready(key(3)), ..TunnelForm::default() };
        let (enabled, why) = pair_button(&t);
        assert!(!enabled);
        assert!(why.is_some_and(|w| w.contains("Run LinkFuse as administrator to pair")), "{why:?}");
        t.elevated = true;
        assert_eq!(pair_button(&t), (true, None));
        t.pc_key = PcKey::Missing;
        assert_eq!(pair_button(&t), (false, None), "no key yet");

        // Confirm is shown but can't be used, and says why.
        let (dir, path, mut form) = paired_file("noadmin");
        let row = server_row(&form.saved, &RecordState::Missing { config: None }, false);
        assert_eq!(row.buttons[0], RowButton { label: "Confirm", action: TunnelAction::Confirm, enabled: false });
        assert_eq!(row.note, Some(ADMIN_TEXT));
        assert!(ADMIN_TEXT.contains("Run LinkFuse as administrator to pair"));
        // Opening the fields (to see this PC's key) still works.
        assert!(server_row(&blank_form(unpaired()).saved, &RecordState::Unknown, false).buttons.iter().all(|b| b.enabled));
        // And nothing is written without administrator rights.
        let store = MemoryStore::new();
        form.tunnel.record = RecordState::Missing { config: Some(path.clone()) };
        assert_eq!(form.confirm_pairing(&path, Some(&store)), Err(ADMIN_TEXT.to_string()));
        assert_eq!(store.read(&path).expect("read"), None);
        assert_eq!(draw(&mut form, false, None), None);
        form.tunnel.pairing = true;
        form.tunnel.pc_key = PcKey::Ready(key(3));
        assert_eq!(draw(&mut form, false, None), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- final review: another settings file, the path, the restart (items 2 and 4) ----

    const ME: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

    #[test]
    fn card_offers_only_pair_again_when_another_settings_file_is_confirmed() {
        // This Windows user confirmed their own settings file; the window now reads a copy
        // (APPDATA pointed elsewhere by another program) that has no record.
        // The copy names another server (203.0.113.9:443, key 4) than the one the user confirmed.
        let (dir, path, mut form) = paired_file("other-file");
        let own = dir.join("own").join("linkfuse.toml");
        let store = MemoryStore::for_user(ME);
        let confirmed = PairingRecord { server: "198.51.100.5:8443".parse().expect("addr"), server_key: key(9) };
        store.write(&own, &confirmed).expect("write");
        form.tunnel.record = RecordState::look(Some(&store), Some(&path), &tunnel_config(&form.saved));
        assert_eq!(
            form.tunnel.record,
            RecordState::OtherFile { config: path.clone(), other: own.clone(), confirmed: Some(confirmed) }
        );

        // No Confirm, whether or not the window runs as administrator: only Pair again.
        let pair_again = RowButton { label: "Pair again…", action: TunnelAction::OpenPairing, enabled: true };
        for elevated in [true, false] {
            let row = server_row(&form.saved, &form.tunnel.record, elevated);
            assert_eq!(row.buttons, [pair_again]);
            assert_eq!(row.note, None);
            let banner = row.banner.expect("banner");
            assert!(
                banner.starts_with(&format!(
                    "LinkFuse has a confirmed pairing for another settings file ({}). Don't confirm this one unless \
                     you moved your settings.",
                    own.display()
                )),
                "{banner}"
            );
            assert!(banner.contains(&path.display().to_string()), "this file's path: {banner}");
            assert!(banner.contains("203.0.113.9:443") && banner.contains(&fingerprint(&key(4))), "{banner}");
        }
        // The engine's reason (as the window words it) isn't shown twice.
        let why = crate::controller::tunnel_problem_text(&pairing_record::other_file_text(&own));
        assert_eq!(shown_problem(Some(&why), &form.tunnel.record), None);

        // Confirm is refused, and writes nothing.
        form.tunnel.elevated = true;
        let err = form.confirm_pairing(&path, Some(&store)).expect_err("refused");
        assert!(err.starts_with(pairing_record::OTHER_FILE_LEAD), "{err}");
        assert_eq!(store.read(&path).expect("read"), None);
        assert!(matches!(form.tunnel.record, RecordState::OtherFile { .. }));
        assert_eq!(draw(&mut form, true, Some(&why)), None);

        // Pair again starts with the pairing the user confirmed (for the other file), never
        // with this file's, which no one confirmed (audit 4, M1).
        let key_path = dir.join("tunnel-key.bin");
        form.tunnel.open_pairing(&form.saved, Some(&key_path));
        assert_eq!(form.tunnel.address, "198.51.100.5:8443");
        assert_eq!(form.tunnel.server_key, key(9).to_base64());
        // The warning stays in sight while the fields are open.
        let shown = pairing_banner(&form.saved, &form.tunnel.record).expect("the warning, with the fields open");
        assert!(shown.starts_with(pairing_record::OTHER_FILE_LEAD), "{shown}");
        assert!(shown.contains(&path.display().to_string()) && shown.contains("203.0.113.9:443"), "{shown}");
        assert!(shown.contains("the fields start with the pairing you confirmed"), "{shown}");
        assert_eq!(draw(&mut form, true, Some(&why)), None);
        // No other state has a warning above the open fields.
        for other in [
            RecordState::Unknown,
            RecordState::Confirmed,
            RecordState::Missing { config: Some(path.clone()) },
            RecordState::Changed(confirmed),
            RecordState::Failed("damaged".into()),
        ] {
            assert_eq!(pairing_banner(&form.saved, &other), None, "{other:?}");
        }

        // When the other file's record can't be read, the fields start empty.
        form.tunnel.close_pairing();
        form.tunnel.record = RecordState::OtherFile { config: path.clone(), other: own.clone(), confirmed: None };
        form.tunnel.open_pairing(&form.saved, Some(&key_path));
        assert_eq!((form.tunnel.address.as_str(), form.tunnel.server_key.as_str()), ("", ""));
        let shown = pairing_banner(&form.saved, &form.tunnel.record).expect("the warning");
        assert!(!shown.contains("the fields start with"), "{shown}");

        // Pairing writes this file's record.
        form.tunnel.close_pairing();
        let server: SocketAddr = "203.0.113.9:443".parse().expect("addr");
        form.save_pairing(&path, server, &key(4), Some(&store)).expect("paired");
        assert_eq!(RecordState::look(Some(&store), Some(&path), &tunnel_config(&form.saved)), RecordState::Confirmed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store whose `read` fails for one config file.
    struct ReadFails(MemoryStore, std::path::PathBuf);

    impl PairingStore for ReadFails {
        fn read(&self, config: &Path) -> std::io::Result<Option<PairingRecord>> {
            if config == self.1 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "damaged"));
            }
            self.0.read(config)
        }
        fn write(&self, config: &Path, record: &PairingRecord) -> std::io::Result<()> {
            self.0.write(config, record)
        }
        fn other_file(&self, config: &Path) -> std::io::Result<Option<std::path::PathBuf>> {
            self.0.other_file(config)
        }
    }

    #[test]
    fn pairing_again_gets_past_a_damaged_record() {
        let (dir, path, mut form) = paired_file("damaged");
        // As after a write that broke off: the record for this file can't be read.
        let damaged = ReadFails(MemoryStore::for_user(ME), path.clone());
        form.tunnel.elevated = true;
        form.tunnel.record = RecordState::look(Some(&damaged), Some(&path), &tunnel_config(&form.saved));
        assert_eq!(form.tunnel.record, RecordState::Failed("damaged".into()));
        // The row says so and offers the way out; Confirm is refused.
        let row = server_row(&form.saved, &form.tunnel.record, true);
        assert!(row.banner.is_some_and(|b| b.contains("damaged") && b.contains("Pair again")));
        assert_eq!(row.buttons, [RowButton { label: "Pair again…", action: TunnelAction::OpenPairing, enabled: true }]);
        assert!(form.confirm_pairing(&path, Some(&damaged)).is_err());
        assert_eq!(damaged.0.read(&path).expect("read"), None, "nothing written");
        // Pair writes the record without reading the damaged one.
        form.tunnel.open_pairing(&form.saved, Some(&dir.join("tunnel-key.bin")));
        form.save_pairing(&path, "203.0.113.9:443".parse().expect("addr"), &key(4), Some(&damaged)).expect("paired");
        assert_eq!(form.tunnel.record, RecordState::Confirmed);
        assert_eq!(pairing_saved_note(&form.tunnel.record), None);
        assert_eq!(damaged.0.read(&path).expect("read"), Some(saved_record()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store without records whose writes fail. `halfway`: they leave a damaged record.
    struct WriteFails {
        halfway: bool,
        damaged: std::sync::atomic::AtomicBool,
    }

    impl PairingStore for WriteFails {
        fn read(&self, _: &Path) -> std::io::Result<Option<PairingRecord>> {
            if self.damaged.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "damaged"));
            }
            Ok(None)
        }
        fn write(&self, _: &Path, _: &PairingRecord) -> std::io::Result<()> {
            self.damaged.store(self.halfway, std::sync::atomic::Ordering::SeqCst);
            Err(std::io::ErrorKind::PermissionDenied.into())
        }
        fn other_file(&self, _: &Path) -> std::io::Result<Option<std::path::PathBuf>> {
            Ok(None)
        }
    }

    #[test]
    fn a_confirm_that_cant_be_saved_offers_what_still_works() {
        let (dir, path, mut form) = paired_file("confirm-fails");
        form.tunnel.elevated = true;
        // Nothing was written: Confirm can be tried again. Broken off halfway: only pairing
        // again helps, so the row must not say "press Confirm".
        for (halfway, button) in [(false, "Confirm"), (true, "Pair again…")] {
            let store = WriteFails { halfway, damaged: false.into() };
            form.tunnel.record = RecordState::look(Some(&store), Some(&path), &tunnel_config(&form.saved));
            let err = form.confirm_pairing(&path, Some(&store)).expect_err("not saved");
            assert!(err.contains("could not be saved"), "{err}");
            let row = server_row(&form.saved, &form.tunnel.record, true);
            assert_eq!(row.buttons[0].label, button, "halfway={halfway}: {:?}", row.banner);
        }
        // After Pair the note says to pair again, never to confirm.
        let store = WriteFails { halfway: true, damaged: false.into() };
        form.save_pairing(&path, "203.0.113.9:443".parse().expect("addr"), &key(4), Some(&store)).expect("the file is saved");
        let note = pairing_saved_note(&form.tunnel.record).expect("a warning");
        assert!(note.contains("Pair again") && !note.to_lowercase().contains("confirm"), "{note}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn another_settings_files_record_that_cant_be_read_fills_nothing() {
        let (dir, path, mut form) = paired_file("other-file-unreadable");
        let own = dir.join("own").join("linkfuse.toml");
        let store = ReadFails(MemoryStore::for_user(ME), own.clone());
        store.write(&own, &PairingRecord { server: "198.51.100.5:8443".parse().expect("addr"), server_key: key(9) })
            .expect("write");
        form.tunnel.record = RecordState::look(Some(&store), Some(&path), &tunnel_config(&form.saved));
        assert_eq!(form.tunnel.record, RecordState::OtherFile { config: path.clone(), other: own, confirmed: None });
        form.tunnel.open_pairing(&form.saved, Some(&dir.join("tunnel-key.bin")));
        assert_eq!((form.tunnel.address.as_str(), form.tunnel.server_key.as_str()), ("", ""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unknown_windows_user_offers_no_pair_again_and_saves_no_record() {
        // `whoami` failed: LinkFuse can't tell whether the settings were copied (audit 4, L1).
        let (dir, path, mut form) = paired_file("unknown-user");
        let store = MemoryStore::unknown_user();
        form.tunnel.record = RecordState::look(Some(&store), Some(&path), &tunnel_config(&form.saved));
        assert!(
            matches!(&form.tunnel.record, RecordState::Failed(why) if why.contains(pairing_record::UNKNOWN_USER_TEXT)),
            "{:?}",
            form.tunnel.record
        );
        // No button: pairing again can't save a record until the user is found.
        for elevated in [true, false] {
            let row = server_row(&form.saved, &form.tunnel.record, elevated);
            assert_eq!(row.buttons, [], "elevated={elevated}");
            assert_eq!(row.note, None);
        }
        let row = server_row(&form.saved, &form.tunnel.record, true);
        // Another record that can't be used still offers Pair again.
        let damaged = server_row(&form.saved, &RecordState::Failed("damaged".into()), true);
        let pair_again = RowButton { label: "Pair again…", action: TunnelAction::OpenPairing, enabled: true };
        assert_eq!(damaged.buttons, [pair_again]);
        // The text says what helps: pairing again can't save until the user is found.
        let banner = row.banner.expect("banner");
        assert_eq!(banner, pairing_record::UNKNOWN_USER_ADVICE);
        assert!(!banner.contains("Pair again"), "{banner}");
        // The engine's reason isn't shown twice.
        assert_eq!(shown_problem(Some(pairing_record::UNKNOWN_USER_ADVICE), &form.tunnel.record), None);

        // Confirm is refused and writes nothing.
        form.tunnel.elevated = true;
        let err = form.confirm_pairing(&path, Some(&store)).expect_err("refused");
        assert!(!err.contains("changed"), "{err}");
        assert_eq!(store.read(&path).expect("read"), None);
        // Pairing saves the settings file, but not the record, and says why.
        let server: SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        form.save_pairing(&path, server, &key(9), Some(&store)).expect("the file is saved");
        assert!(
            matches!(&form.tunnel.record, RecordState::Failed(why) if why.contains(pairing_record::UNKNOWN_USER_TEXT)),
            "{:?}",
            form.tunnel.record
        );
        assert_eq!(store.read(&path).expect("read"), None);
        // The note after Pair says the same, not "Pair again".
        assert_eq!(pairing_saved_note(&form.tunnel.record), Some(pairing_record::UNKNOWN_USER_ADVICE.to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_that_cant_be_used_fills_nothing() {
        // The settings file's own pairing is not confirmed, so Pair again never starts with it.
        let (dir, _path, mut form) = paired_file("failed-fills-nothing");
        assert!(form.saved.tunnel_server.is_some() && form.saved.tunnel_server_key.is_some());
        form.tunnel.record = RecordState::Failed("damaged".into());
        form.tunnel.open_pairing(&form.saved, Some(&dir.join("tunnel-key.bin")));
        assert_eq!((form.tunnel.address.as_str(), form.tunnel.server_key.as_str()), ("", ""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn another_users_record_or_an_old_one_still_offers_confirm() {
        let (dir, path, form) = paired_file("other-user");
        let own = dir.join("own").join("linkfuse.toml");
        for user in [Some("S-1-5-21-1004336348-1177238915-682003330-1002"), None] {
            let store = MemoryStore::for_user(ME);
            store.write_as(&own, &saved_record(), user);
            let record = RecordState::look(Some(&store), Some(&path), &tunnel_config(&form.saved));
            assert_eq!(record, RecordState::Missing { config: Some(path.clone()) }, "{user:?}");
            assert_eq!(server_row(&form.saved, &record, true).buttons[0].label, "Confirm", "{user:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_missing_banner_names_the_settings_file() {
        let (dir, path, form) = paired_file("missing-path");
        let record = RecordState::look(Some(&MemoryStore::new()), Some(&path), &tunnel_config(&form.saved));
        let banner = server_row(&form.saved, &record, true).banner.expect("banner");
        assert!(banner.contains(&path.display().to_string()), "{banner}");
        assert!(banner.contains("press Confirm"), "{banner}");
        // A relative path is shown in full.
        let relative = std::path::Path::new(r"some-folder\linkfuse.toml");
        let record = RecordState::look(Some(&MemoryStore::new()), Some(relative), &tunnel_config(&form.saved));
        let full = std::path::absolute(relative).expect("absolute");
        assert_eq!(record, RecordState::Missing { config: Some(full.clone()) });
        assert!(server_row(&form.saved, &record, true).banner.is_some_and(|b| b.contains(&full.display().to_string())));
        // The engine's reason, as the window words it, isn't shown twice.
        let why = crate::controller::tunnel_problem_text(pairing_record::MISSING_TEXT);
        assert_eq!(shown_problem(Some(&why), &record), None);
        assert_eq!(shown_problem(Some(&why), &RecordState::Confirmed), Some(why.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirming_says_when_linkfuse_restarts() {
        use crate::controller::{Phase, RunInfo, Shared};
        let tunnel = tunnel_config(&paired(TunnelMode::All));
        assert_eq!(confirmed_note("203.0.113.9:443", false), "Confirmed the pairing with 203.0.113.9:443.");
        assert_eq!(
            confirmed_note("203.0.113.9:443", true),
            "Confirmed the pairing with 203.0.113.9:443. LinkFuse restarts to start the tunnel."
        );
        // Whole-system mode runs without the tunnel (it wasn't confirmed at start): a restart.
        let status = |tunnel| linkfuse_engine::EngineStatus {
            links: Vec::new(),
            game_link: None,
            cap_unclear: None,
            host_notice: None,
            month_saved: Default::default(),
            backup: None,
            tunnel,
        };
        let shared = |phase, system, with_tunnel: bool| Shared {
            phase,
            info: Some(RunInfo {
                listening: Vec::new(),
                system,
                config: linkfuse_core::Config::default(),
                tunnel_refused: false,
            }),
            status: Some(status(with_tunnel.then(|| linkfuse_engine::TunnelStatus {
                state: None,
                server: "203.0.113.9:443".parse().expect("addr"),
                bytes_up: 0,
                bytes_down: 0,
                month_bytes: 0,
            }))),
            ..Shared::default()
        };
        assert!(confirm_restarts(&shared(Phase::Running, true, false), &tunnel));
        // The tunnel is set up, proxy mode, stopped, or the mode is Off: no restart.
        assert!(!confirm_restarts(&shared(Phase::Running, true, true), &tunnel));
        assert!(!confirm_restarts(&shared(Phase::Running, false, false), &tunnel));
        assert!(!confirm_restarts(&shared(Phase::Stopped, true, false), &tunnel));
        assert!(!confirm_restarts(&shared(Phase::Running, true, false), &tunnel_config(&paired(TunnelMode::Off))));
        assert!(!confirm_restarts(&Shared::default(), &tunnel));
        // Whole-system mode refused the tunnel at start (its address, say): the engine asks for no
        // restart, since one would refuse it again. So the note doesn't promise one.
        let mut refused = shared(Phase::Running, true, false);
        if let Some(info) = &mut refused.info {
            info.tunnel_refused = true;
        }
        assert!(!confirm_restarts(&refused, &tunnel));
    }

    // ---- 0.7.1: whoami off the window's thread (audit 4, I4) ----

    /// Asks with `answer` on the job's thread; returns once the answer was sent, and that thread.
    fn ask_and_wait(user: &mut WindowsUser, answer: (bool, Option<String>)) -> std::thread::ThreadId {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (asked_tx, asked_rx) = std::sync::mpsc::channel();
        user.ask(
            move || {
                let _ = asked_tx.send(std::thread::current().id());
                answer
            },
            move || {
                let _ = done_tx.send(());
            },
        );
        done_rx.recv().expect("the job ends");
        asked_rx.recv().expect("asked")
    }

    #[test]
    fn the_windows_user_is_asked_on_another_thread_once_found() {
        let mut user = WindowsUser::default();
        let lookup = user.lookup();
        // Before the answer: not administrator, no user (both fail closed), and nothing waits.
        assert!(!user.elevated() && !user.known());
        assert_eq!(lookup(), None);
        assert!(!user.poll(), "no job yet");

        let thread = ask_and_wait(&mut user, (true, Some(ME.into())));
        assert_ne!(thread, std::thread::current().id(), "never on the window's thread");
        assert!(user.poll(), "the answer came");
        assert!(user.elevated() && user.known());
        assert_eq!(lookup().as_deref(), Some(ME), "the store's lookup sees it");
        assert!(!user.poll(), "nothing more");

        // Known: not asked again.
        user.ask(|| panic!("asked again"), || {});
        assert!(!user.poll());
        assert_eq!(lookup().as_deref(), Some(ME));
    }

    #[test]
    fn an_unknown_windows_user_is_asked_again_and_a_late_answer_counts() {
        let mut user = WindowsUser::default();
        let lookup = user.lookup();
        // `whoami` failed or took too long: unknown (fails closed).
        ask_and_wait(&mut user, (false, None));
        assert!(user.poll());
        assert!(!user.elevated() && !user.known());
        assert_eq!(lookup(), None);
        // The next ask (Settings opened again) runs a new job; its answer counts.
        ask_and_wait(&mut user, (true, Some(ME.into())));
        assert!(user.poll());
        assert!(user.elevated());
        assert_eq!(lookup().as_deref(), Some(ME));

        // A job that panicked gives no answer: still unknown, and asked again later.
        let mut user = WindowsUser::default();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        user.ask(
            move || {
                let _done = done_tx;
                panic!("whoami job failed on purpose")
            },
            || {},
        );
        let _ = done_rx.recv(); // ends when the job's thread drops its sender
        while user.job.is_some() {
            assert!(!user.poll());
        }
        assert!(!user.elevated() && !user.known());
    }

    #[test]
    fn while_the_first_question_runs_the_row_says_it_is_checking_and_offers_nothing() {
        let (dir, path, mut form) = paired_file("checking-user");
        let mut user = WindowsUser::default();
        assert!(!user.asking(), "no job yet");
        // A job that waits until the test lets it answer.
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        user.ask(
            move || {
                let _ = go_rx.recv();
                (true, Some(ME.into()))
            },
            move || {
                let _ = done_tx.send(());
            },
        );
        assert!(user.asking());
        assert!(!user.poll(), "no answer yet");
        assert!(user.asking());

        // The card as the window sets it then: the user's record can't be looked at yet.
        let store = MemoryStore::unknown_user();
        form.tunnel.record = RecordState::look(Some(&store), Some(&path), &tunnel_config(&form.saved));
        form.tunnel.elevated = user.elevated();
        form.tunnel.checking_user = user.asking();
        let row = card_row(&form.saved, &form.tunnel);
        assert_eq!(row.server.as_deref(), Some("203.0.113.9:443"));
        assert_eq!(row.status, Some(CHECKING_USER_TEXT));
        assert_eq!((row.banner, row.note, row.buttons), (None, None, Vec::new()), "no advice, no ADMIN_TEXT");
        form.tunnel.pc_key = PcKey::Ready(key(3));
        assert_eq!(pair_button(&form.tunnel), (false, Some(CHECKING_USER_TEXT)), "not ADMIN_TEXT");
        // Unpaired: no Pair with a server… either.
        let mut blank = blank_form(unpaired());
        blank.tunnel.checking_user = true;
        let row = card_row(&blank.saved, &blank.tunnel);
        assert_eq!((row.server, row.buttons, row.status), (None, Vec::new(), Some(CHECKING_USER_TEXT)));
        assert_eq!(draw(&mut form, true, None), None);

        // The answer comes: no longer checking, and the usual row.
        go_tx.send(()).expect("go");
        done_rx.recv().expect("done");
        assert!(user.poll());
        assert!(!user.asking());
        form.tunnel.checking_user = user.asking();
        form.tunnel.record = RecordState::Missing { config: Some(path.clone()) };
        form.tunnel.elevated = user.elevated();
        let row = card_row(&form.saved, &form.tunnel);
        assert_eq!(row, server_row(&form.saved, &form.tunnel.record, true));
        assert_eq!(row.status, None);
        assert_eq!(row.buttons[0].label, "Confirm");

        // A later question (the answer said "not administrator") is not "checking": the card
        // keeps what the last answer said.
        let mut user = WindowsUser::default();
        ask_and_wait(&mut user, (false, Some(ME.into())));
        assert!(user.poll());
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        user.ask(
            move || {
                let _ = go_rx.recv();
                (false, Some(ME.into()))
            },
            || {},
        );
        assert!(user.job.is_some() && !user.asking());
        drop(go_tx);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_window_not_known_to_run_as_administrator_asks_again_even_with_the_user_known() {
        let mut user = WindowsUser::default();
        let lookup = user.lookup();
        // `whoami /groups` failed or took too long; `/user` answered.
        ask_and_wait(&mut user, (false, Some(ME.into())));
        assert!(user.poll());
        assert!(user.known() && !user.elevated(), "fails closed");
        // The next ask (Settings opened again) asks again; an answer that says so counts.
        ask_and_wait(&mut user, (true, Some(ME.into())));
        assert!(user.poll());
        assert!(user.elevated());
        assert_eq!(lookup().as_deref(), Some(ME));
        // Known and administrator: nothing more to ask.
        user.ask(|| panic!("asked again"), || {});
        assert!(user.job.is_none());
    }

    #[test]
    fn pairing_writes_the_record_after_the_settings_file() {
        let dir = tmp("pair-record");
        let path = dir.join("linkfuse.toml");
        let store = MemoryStore::new();
        let mut form = blank_form(unpaired());
        let server: SocketAddr = "203.0.113.9:443".parse().expect("addr");
        let tunnel = form.save_pairing(&path, server, &key(4), Some(&store)).expect("paired");
        assert_eq!(store.read(&path).expect("read"), Some(saved_record()));
        assert_eq!(form.tunnel.record, RecordState::Confirmed);
        assert_eq!(pairing_record::check(&tunnel, Some(&saved_record())), PairingCheck::Confirmed);
        // Without a place for records: the file is saved, the card says the record isn't.
        let mut form = blank_form(unpaired());
        form.save_pairing(&path, server, &key(4), None).expect("file saved");
        assert!(matches!(form.tunnel.record, RecordState::Failed(_)));
        // A broken settings file: neither is saved.
        let broken = dir.join("broken.toml");
        std::fs::write(&broken, "[tunnel\nnot toml").expect("write");
        assert!(blank_form(unpaired()).save_pairing(&broken, server, &key(4), Some(&store)).is_err());
        assert_eq!(store.read(&broken).expect("read"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 0.8: bonding, games and the server notice (Task 10) ----

    use linkfuse_core::config::{BondingScope, GameEntry, GameRouteChoice};
    use linkfuse_core::game_routes::{GameRoute, Learned};
    use linkfuse_engine::TunnelState;
    use linkfuse_tun::tunnel::Features;
    use std::time::Duration;

    fn up(features: Features, features_known: bool) -> TunnelState {
        TunnelState::Up { path: "Ethernet 2".into(), rtt_ms: 20, features, features_known, bonding: Vec::new() }
    }

    #[test]
    fn server_notice_without_features() {
        assert_eq!(SERVER_NOTICE, "Update your server to use bonding and send twice.");
        // A 0.7 server: once its Hello settled without an answer.
        assert_eq!(server_notice(Some(&up(Features(0), true))), Some(SERVER_NOTICE));
        // While the answer may still come (up to 5 s after each full handshake): nothing, so the
        // notice never flashes on a 0.8 server.
        assert_eq!(server_notice(Some(&up(Features(0), false))), None);
        // A 0.8 server.
        assert_eq!(server_notice(Some(&up(Features::ALL_08, true))), None);
        // One that has only one of the two.
        assert_eq!(server_notice(Some(&up(Features::BONDING.union(Features::MEASURE), true))), Some(SERVER_NOTICE));
        assert_eq!(server_notice(Some(&up(Features::TWICE, true))), Some(SERVER_NOTICE));
        // No tunnel up: nothing is known about the server.
        let unavailable = TunnelState::Unavailable { since: std::time::Instant::now() };
        for state in [None, Some(TunnelState::Connecting), Some(unavailable)] {
            assert_eq!(server_notice(state.as_ref()), None, "{state:?}");
        }
    }

    fn learned(route: Learned, direct_ms: u64, via_ms: u64) -> GameRoute {
        GameRoute {
            game: "cs2.exe".into(),
            route,
            direct: Duration::from_millis(direct_ms),
            via: Duration::from_millis(via_ms),
        }
    }

    #[test]
    fn each_automatic_game_says_its_last_result() {
        let auto = GameRouteChoice::Auto;
        let note = |r: Learned, direct: u64, via: u64| game_note(auto, Some(&learned(r, direct, via)), false);
        assert_eq!(game_note(auto, None, false).as_deref(), Some("not measured yet, going direct"));
        assert_eq!(game_note(auto, None, true).as_deref(), Some("can't measure, going direct"));
        assert_eq!(note(Learned::Server, 50, 38).as_deref(), Some("through the server: 12 ms faster"));
        assert_eq!(note(Learned::Direct, 20, 45).as_deref(), Some("direct: 25 ms faster"));
        // Within the margin the route stays as it was: no "faster" for the slower one.
        assert_eq!(note(Learned::Server, 30, 31).as_deref(), Some("through the server: about the same"));
        assert_eq!(note(Learned::Direct, 30, 30).as_deref(), Some("direct: about the same"));
        // A fixed route says nothing more.
        for fixed in [GameRouteChoice::Direct, GameRouteChoice::Server] {
            assert_eq!(game_note(fixed, None, true), None);
            assert_eq!(game_note(fixed, Some(&learned(Learned::Server, 50, 38)), false), None);
        }
    }

    #[test]
    fn games_are_added_once_in_stored_form_and_checked_like_apps() {
        let mut games = Vec::new();
        assert_eq!(add_game(&mut games, " CS2.exe "), Ok(()));
        assert_eq!(games, [GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Auto }]);
        assert_eq!(add_game(&mut games, "cs2.EXE"), Err("cs2.exe is already in the list.".into()));
        assert!(add_game(&mut games, "").expect_err("empty").contains("like cs2.exe"));
        assert!(add_game(&mut games, "C:\\Games\\cs2.exe").expect_err("folder").contains("without a folder"));
        let mut full: Vec<GameEntry> = (0..linkfuse_core::config::MAX_GAMES)
            .map(|i| GameEntry { name: format!("g{i}.exe"), route: GameRouteChoice::Auto })
            .collect();
        assert!(add_game(&mut full, "new.exe").expect_err("full").contains("64"));
    }

    #[test]
    fn use_for_bonding_lists_a_link_once_in_any_case() {
        let mut links = vec!["Ethernet 3".to_string()];
        set_bonding_link(&mut links, "ETHERNET 3", true);
        assert_eq!(links, ["Ethernet 3"]);
        set_bonding_link(&mut links, "Wi-Fi", true);
        assert_eq!(links, ["Ethernet 3", "Wi-Fi"]);
        assert!(bonding_link(&links, "wi-fi"));
        set_bonding_link(&mut links, "ethernet 3", false);
        assert_eq!(links, ["Wi-Fi"]);
        assert!(!bonding_link(&links, "Ethernet 3"));
    }

    #[test]
    fn priority_is_a_rules_change_and_bonding_and_games_are_their_own() {
        let a = paired(TunnelMode::All);
        assert_eq!(tunnel_change(&a, &Settings { tunnel_priority: false, ..a.clone() }), Some(TunnelEdit::Rules));
        let mut b = a.clone();
        b.bonding.enabled = true;
        assert_eq!(tunnel_change(&a, &b), None);
        assert!(bonding_or_games_changed(&a, &b));
        let mut g = a.clone();
        g.games.send_twice = true;
        assert!(bonding_or_games_changed(&a, &g));
        assert!(!bonding_or_games_changed(&a, &Settings { tunnel_priority: false, ..a.clone() }));
    }

    #[test]
    fn games_need_the_tunnel_on() {
        assert!(!games_need_tunnel(&paired(TunnelMode::All), true));
        assert!(!games_need_tunnel(&paired(TunnelMode::OnlyListed), true));
        assert!(games_need_tunnel(&paired(TunnelMode::Off), true), "mode Off");
        assert!(games_need_tunnel(&unpaired(), true), "not paired");
        assert!(games_need_tunnel(&paired(TunnelMode::All), false), "proxy mode");
    }

    fn draw_games(form: &mut SettingsForm, system: bool, live: &TunnelLive) {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        for _ in 0..2 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 1400.0))),
                ..Default::default()
            };
            ctx.run_ui(input, |ui| games_card(ui, form, system, live)).textures_delta.clear();
        }
    }

    #[test]
    fn the_bonding_block_and_the_games_card_draw_in_every_state_and_change_nothing_by_themselves() {
        let lives = [
            TunnelLive::default(),
            TunnelLive {
                state: Some(up(Features(0), true)),
                game_routes: Vec::new(),
                unanswered_games: vec!["cs2.exe".into()],
            },
            TunnelLive {
                state: Some(up(Features::ALL_08, true)),
                game_routes: vec![learned(Learned::Server, 50, 38)],
                unanswered_games: Vec::new(),
            },
        ];
        for live in &lives {
            for settings in [unpaired(), paired(TunnelMode::Off), paired(TunnelMode::All)] {
                let mut s = settings;
                s.bonding.enabled = true;
                s.bonding.scope = BondingScope::Listed;
                s.bonding.apps = vec!["chrome.exe".into()];
                s.games.send_twice = true;
                s.games.apps = vec![
                    GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Auto },
                    GameEntry { name: "x".repeat(200) + ".exe", route: GameRouteChoice::Server },
                ];
                for system in [true, false] {
                    let mut form = blank_form(s.clone());
                    form.tunnel.game_error = Some("An error.".into());
                    assert_eq!(draw_live(&mut form, system, None, live), None);
                    draw_games(&mut form, system, live);
                    assert_eq!(form.edit, form.saved);
                }
            }
        }
    }
}
