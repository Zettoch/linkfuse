//! The tunnel to the user's own server, as the engine runs it (whole-system mode only).
//!
//! At start ([`prepare`]): in whole-system mode with a server and server key set (paired),
//! the pairing is checked against its record (see [`crate::pairing_record`]) and this PC's key
//! is loaded (never created here). A missing or changed record, or a missing or damaged key, is
//! a warning, and whole-system mode starts without the tunnel (fail-open). The engine keeps it
//! ([`Engine::tunnel_warning`]) for the window and the tray. In proxy mode there is no tunnel,
//! and the record isn't read.
//!
//! While running, the tunnel can change without restarting whole-system mode:
//!
//! - [`Engine::set_tunnel_rules`]: mode and list edits. The live rules are swapped; a change
//!   between Off and another mode also stops or starts the client. A client keeps the
//!   `tunnel.priority` it started with, so a priority change starts a new one.
//! - [`Engine::set_bonding_and_games`]: `[bonding]` and `[games]` edits. The live rules are
//!   swapped, and the capped links that may carry bonded traffic change for the running client.
//! - [`Engine::restart_tunnel`]: server or key edits. The record and the key are read again
//!   and the client replaced (only the client: the adapter, routes and connections stay). A
//!   client that already uses the same server and keys keeps running, unless it is unavailable.
//!
//! The adapter's MTU (1420) and its DNS server (LinkFuse) are set when whole-system mode
//! starts, and only when the PC is paired then (also with the mode Off, so a later mode change
//! needs no restart). When whole-system mode runs without the tunnel and a restart would start
//! it (paired, the record holds the pairing, this PC's key loads, mode not Off), both calls
//! answer [`TunnelChange::RestartNeeded`]: the caller restarts the engine. When the record or
//! the key doesn't allow it, they answer [`TunnelChange::Unavailable`] instead, so an edit
//! doesn't restart for nothing.
//!
//! The tunnel's bytes go to the usage tracker's own counter (see `linkfuse_core::usage`),
//! never to a link: they are already counted on the link that carried them.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use linkfuse_core::config::{BondingConfig, Config, GamesConfig, TunnelConfig, TunnelMode};
use linkfuse_core::game_routes::{GameRoute, GameRoutes, SharedGameRoutes};
use linkfuse_core::tunnel_rules::{LiveRules, TunnelRules};
use linkfuse_core::usage::Tracker;
use linkfuse_core::LinkTable;
use linkfuse_tun::tunnel::{ClientOptions, TunnelParams, TunnelSlot, TunnelState};
use linkfuse_tun::{TunnelSetup, default_client_options};
use linkfuse_wire::keys::PublicKey;

use crate::pairing_record::{self, PairingCheck, PairingStore};
use crate::{Engine, tunnel_key};

/// The tunnel, for displays: present whenever whole-system mode runs with the tunnel set up
/// (paired at start), also while the mode is Off. `bytes_up`/`bytes_down`: IP bytes into and out
/// of the tunnel since whole-system mode started. `month_bytes`: both ways, this month
/// (finished days and today).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelStatus {
    /// The client's state; `None` while no client runs (the mode is Off, or the key can't be
    /// used any more: see the log).
    pub state: Option<TunnelState>,
    /// The server the client uses, else the configured one.
    pub server: SocketAddr,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub month_bytes: u64,
}

/// What a live tunnel change did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelChange {
    /// Done (or nothing to do, as in proxy mode or with the mode Off).
    Applied,
    /// The PC is paired (with a record) and its key loads, but whole-system mode was started
    /// without the tunnel (the adapter's MTU and DNS server are set at start): restart the
    /// engine to use it.
    RestartNeeded,
    /// The tunnel stays off: this PC's key (or the server key) can't be used, or the pairing
    /// record is missing or holds another pairing. Why, with what to do (also logged as a
    /// warning). Connections go direct; no restart helps until it is fixed.
    Unavailable(String),
}

/// The engine's part of the tunnel. Empty in proxy mode and without the tunnel.
#[derive(Debug, Default)]
pub(crate) struct TunnelPart {
    /// The rules the splitter and the DNS service read.
    pub(crate) rules: Option<Arc<LiveRules>>,
    /// Where the client runs.
    pub(crate) slot: Option<Arc<TunnelSlot>>,
    /// This PC's key file, read again for each new client.
    pub(crate) key_path: Option<PathBuf>,
    /// Where the pairing record is read, again for each new client.
    pub(crate) record: RecordSource,
    /// Why whole-system mode refused the tunnel at start (see `SystemMode::tunnel_refused`).
    /// The `[system]` settings only change with a restart. A restart refuses a bad address
    /// again; after a lookup thread that couldn't start, it may help (the text says so).
    pub(crate) refused: Option<String>,
    /// Why the tunnel was asked for at start but isn't used (see [`start_warning`]).
    pub(crate) warning: Option<String>,
    /// What the tunnel's traffic needs beyond the rules (0.8); with the slot.
    pub(crate) traffic: Option<Traffic>,
}

/// The tunnel's 0.8 parts that live as long as whole-system mode: what each new client gets,
/// and the routes learned for games.
#[derive(Debug)]
pub(crate) struct Traffic {
    /// `tunnel.priority` for the next client (a running one keeps its own).
    pub(crate) priority: Arc<AtomicBool>,
    /// The priority of the client started last (the one running, if any). The engine starts
    /// a new client when the settings ask for another one.
    pub(crate) client_priority: AtomicBool,
    /// The routes learned for games set to "auto": the splitter reads them, the measuring task
    /// (`crate::game_routes`) records and saves them.
    pub(crate) game_routes: SharedGameRoutes,
    /// Where they are saved (`game-routes.toml`). `None`: not kept.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) game_routes_path: Option<PathBuf>,
}

/// The routes learned for games, from `path` (empty without one, or when it is missing or
/// damaged).
pub(crate) fn load_game_routes(path: Option<&Path>) -> SharedGameRoutes {
    Arc::new(RwLock::new(path.map(GameRoutes::load).unwrap_or_default()))
}

/// Gives `setup` the full rules (`[tunnel]`, `[bonding]` and `[games]` of `config`), the
/// options of each new client, and the learned game routes. A client's capped links that may
/// carry bonded traffic are asked from `table` at each use, so a settings change (or a cap that
/// followed a phone) reaches a running client. Its priority is fixed when it starts: a change
/// starts a new client (see [`Engine::set_tunnel_rules`]).
pub(crate) fn with_traffic(
    setup: &mut TunnelSetup,
    config: &Config,
    table: &Arc<LinkTable>,
    game_routes: SharedGameRoutes,
    game_routes_path: Option<PathBuf>,
) -> Traffic {
    setup.rules = Arc::new(LiveRules::new(rules_for(&config.tunnel, &config.bonding, &config.games)));
    let priority = Arc::new(AtomicBool::new(config.tunnel.priority));
    let (links, wanted) = (Arc::clone(table), Arc::clone(&priority));
    setup.client_options = Arc::new(move || {
        let links = Arc::clone(&links);
        ClientOptions {
            bonding_links: Arc::new(move |name: &str| links.bonding_allowed(name)),
            priority: wanted.load(Ordering::Relaxed),
        }
    });
    setup.game_routes = Arc::clone(&game_routes);
    // Whole-system mode starts the first client with these options.
    let client_priority = AtomicBool::new(config.tunnel.priority);
    Traffic { priority, client_priority, game_routes, game_routes_path }
}

/// Why a whole-system start runs without the tunnel it was asked for: `why` from [`prepare`]
/// (the pairing record, or this PC's key), else why whole-system mode refused it.
pub(crate) fn start_warning(why: Option<String>, refused: Option<&str>) -> Option<String> {
    why.or_else(|| refused.map(str::to_string))
}

impl TunnelPart {
    /// `configured`: the server in the engine's config, shown while no client runs.
    pub(crate) fn status(&self, tracker: &Tracker, configured: Option<SocketAddr>) -> Option<TunnelStatus> {
        let slot = self.slot.as_ref()?;
        let (state, server) = match slot.status() {
            Some((state, server)) => (Some(state), server),
            None => (None, configured?),
        };
        Some(TunnelStatus {
            state,
            server,
            bytes_up: slot.counters().up(),
            bytes_down: slot.counters().down(),
            month_bytes: tracker.tunnel_month(),
        })
    }
}

/// Where the pairing record is read: the store, and the config file it is kept for. Without a
/// store there is no tunnel (as without a key path).
#[derive(Clone, Default)]
pub(crate) struct RecordSource {
    pub(crate) store: Option<Arc<dyn PairingStore>>,
    /// The config file; without one there can be no record (counts as missing).
    pub(crate) config: Option<PathBuf>,
}

impl fmt::Debug for RecordSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordSource")
            .field("store", &self.store.as_ref().map(|_| "..."))
            .field("config", &self.config)
            .finish()
    }
}

impl RecordSource {
    /// `Ok` when the record holds the pairing in `cfg`; else why not, with what to do.
    fn confirm(&self, cfg: &TunnelConfig) -> Result<(), String> {
        let Some(store) = &self.store else {
            return Err("there is no pairing record to check it against".into());
        };
        let found = match &self.config {
            Some(config) => {
                pairing_record::look_up(store.as_ref(), config, cfg)
                    .map_err(|e| {
                        let why = e.to_string();
                        // Pairing again can't help until the Windows user is found.
                        pairing_record::unknown_user_advice(&why)
                            .map_or_else(|| format!("the pairing record can't be read ({why}). Pair again"), Into::into)
                    })?
                    .0
            }
            None => PairingCheck::Missing,
        };
        match found {
            PairingCheck::Confirmed => Ok(()),
            PairingCheck::Missing => Err(pairing_record::MISSING_TEXT.into()),
            PairingCheck::OtherFile { path } => Err(pairing_record::other_file_text(&path)),
            PairingCheck::Changed => Err(pairing_record::CHANGED_TEXT.into()),
        }
    }
}

/// The rules of `cfg` with the mode that applies (Off until paired), with bonding and games.
fn rules_for(cfg: &TunnelConfig, bonding: &BondingConfig, games: &GamesConfig) -> TunnelRules {
    TunnelRules::new(&TunnelConfig { mode: cfg.effective_mode(), ..cfg.clone() }, bonding, games)
}

/// How to reach the server: its address and key from `cfg` (when `record` holds the same),
/// this PC's key from `key_path`. `Err` says why not, with what to do.
fn load_params(cfg: &TunnelConfig, record: &RecordSource, key_path: Option<&Path>) -> Result<TunnelParams, String> {
    let (Some(server), Some(server_key)) = (cfg.server, cfg.server_key.as_deref()) else {
        return Err("no tunnel server is set. Run `linkfuse server pair`".into());
    };
    let server_key = PublicKey::from_base64(server_key)
        .map_err(|_| "tunnel.server_key is not a valid public key. Run `linkfuse server pair` again".to_string())?;
    record.confirm(cfg)?;
    let Some(path) = key_path else {
        return Err("APPDATA is not set to a plain full path, so this PC's tunnel key can't be found".into());
    };
    match tunnel_key::load_key(path) {
        Ok(Some(keypair)) => Ok(TunnelParams { server, server_key, keypair }),
        Ok(None) => Err(format!("this PC has no tunnel key ({} is missing). Run `linkfuse server pair`", path.display())),
        Err(e) => Err(e.to_string()),
    }
}

/// Runs `work` on tokio's threads for blocking work, never on the runtime's own threads. The
/// pairing check reads the registry and, the first time, runs `whoami` (up to 5 s; see
/// `linkfuse_core::hardening`), and this PC's key is decrypted: none of that may hold up the
/// engine's runtime (audit 4, I4). A panic in `work` goes on as before. `cancelled`: the answer
/// when `work` never ran (only while the runtime shuts down).
async fn off_runtime<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static, cancelled: T) -> T {
    match tokio::task::spawn_blocking(work).await {
        Ok(done) => done,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(_) => cancelled,
    }
}

/// Why the tunnel stays off when its check never ran (see [`off_runtime`]).
const CHECK_CANCELLED: &str = "LinkFuse is stopping";

/// [`load_params`] off the runtime's threads (see [`off_runtime`]).
async fn load_params_off_runtime(
    cfg: &TunnelConfig,
    record: &RecordSource,
    key_path: Option<&Path>,
) -> Result<TunnelParams, String> {
    let (cfg, record, key_path) = (cfg.clone(), record.clone(), key_path.map(Path::to_path_buf));
    off_runtime(move || load_params(&cfg, &record, key_path.as_deref()), Err(CHECK_CANCELLED.into())).await
}

/// The tunnel for a start: `Some` in whole-system mode when paired, the pairing record holds
/// the same pairing, and this PC's key can be loaded (with no client while the mode is Off).
/// The second value is why the tunnel was asked for but can't be used, with what to do (as in
/// [`TunnelChange::Unavailable`]). Logs once in proxy mode when paired.
pub(crate) fn prepare(
    cfg: &TunnelConfig,
    system: bool,
    record: &RecordSource,
    key_path: Option<&Path>,
    day_bytes: Arc<AtomicU64>,
) -> (Option<TunnelSetup>, Option<String>) {
    if !cfg.is_paired() {
        return (None, None);
    }
    if !system {
        tracing::info!("the tunnel works in whole-system mode only; proxy mode doesn't use it");
        return (None, None);
    }
    match load_params(cfg, record, key_path) {
        Ok(params) => {
            let server = Some(params.server);
            let params = (cfg.effective_mode() != TunnelMode::Off).then_some(params);
            // The `[tunnel]` rules alone; `with_traffic` adds bonding and games.
            let rules = Arc::new(LiveRules::new(rules_for(cfg, &BondingConfig::default(), &GamesConfig::default())));
            let setup = TunnelSetup {
                params,
                server,
                rules,
                day_bytes: Some(day_bytes),
                client_options: default_client_options(),
                game_routes: SharedGameRoutes::default(),
            };
            (Some(setup), None)
        }
        Err(why) => (None, Some(why)),
    }
}

/// [`prepare`] off the runtime's threads (see [`off_runtime`]), for `Engine::start`.
pub(crate) async fn prepare_off_runtime(
    cfg: &TunnelConfig,
    system: bool,
    record: &RecordSource,
    key_path: Option<&Path>,
    day_bytes: Arc<AtomicU64>,
) -> (Option<TunnelSetup>, Option<String>) {
    let (cfg, record, key_path) = (cfg.clone(), record.clone(), key_path.map(Path::to_path_buf));
    let work = move || prepare(&cfg, system, &record, key_path.as_deref(), day_bytes);
    off_runtime(work, (None, Some(CHECK_CANCELLED.into()))).await
}

impl Engine {
    /// Why this whole-system run doesn't use the tunnel it was asked for (the PC is paired; also
    /// with the mode Off), as found at start, with what to do. Console wording, as logged; the
    /// window rewords it. `None` when the tunnel was set up, or wasn't asked for.
    pub fn tunnel_warning(&self) -> Option<&str> {
        self.tunnel.warning.as_deref()
    }

    /// Whether whole-system mode refused the tunnel at start (see `SystemMode::tunnel_refused`).
    /// Then no live change asks for a restart: a restart alone would refuse it again,
    /// unless another program freed the address (the warning says so).
    pub fn tunnel_refused(&self) -> bool {
        self.tunnel.refused.is_some()
    }

    /// What was learned for the listed game `game` (its file name, any case) set to "auto":
    /// the route and the last times measured. `None` when it was never measured (it goes direct;
    /// the server can't measure, or the game hasn't run yet), and without the tunnel.
    pub fn game_route(&self, game: &str) -> Option<GameRoute> {
        let traffic = self.tunnel.traffic.as_ref()?;
        let routes = traffic.game_routes.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        routes.get(game).cloned()
    }

    /// Whether the listed game `game` (its file name, any case) ran since the start, but could
    /// not be measured: its servers don't answer ping, or the server can't measure.
    pub fn game_unanswered(&self, game: &str) -> bool {
        let Some(traffic) = self.tunnel.traffic.as_ref() else { return false };
        traffic.game_routes.read().unwrap_or_else(std::sync::PoisonError::into_inner).unanswered(game)
    }

    /// Tunnel mode or list edits, applied to new connections at once (see the module notes).
    /// Also keeps `cfg` as the engine's tunnel config. A `tunnel.priority` change starts a new
    /// client (a running one keeps the priority it started with): the connections through the
    /// tunnel start again, as after a server change.
    pub async fn set_tunnel_rules(&mut self, cfg: &TunnelConfig) -> TunnelChange {
        self.config.tunnel = cfg.clone();
        let Some(slot) = self.live_slot(cfg) else {
            return self.without_slot(cfg).await;
        };
        let want = cfg.effective_mode() != TunnelMode::Off;
        if want && (!slot.has_client() || self.priority_changed(cfg)) {
            return self.start_client(&slot, cfg).await;
        } else if !want && slot.has_client() {
            slot.set(None).await;
            tracing::info!("tunnel mode is off: the tunnel client stopped, new connections go direct");
        }
        TunnelChange::Applied
    }

    /// Server or key edits: the key file is read again and the tunnel client replaced (or
    /// stopped, when the mode is Off or the key can't be used: fail-open). A client that
    /// already uses the same server and keys is kept. Whole-system mode keeps running. Also
    /// swaps the rules.
    pub async fn restart_tunnel(&mut self, cfg: &TunnelConfig) -> TunnelChange {
        self.config.tunnel = cfg.clone();
        let Some(slot) = self.live_slot(cfg) else {
            return self.without_slot(cfg).await;
        };
        if cfg.effective_mode() == TunnelMode::Off {
            slot.set(None).await;
            TunnelChange::Applied
        } else {
            self.start_client(&slot, cfg).await
        }
    }

    /// Bonding and games edits (`[bonding]`, `[games]`), applied to new connections at once: a
    /// running connection keeps its route and treatment. The capped links that may carry
    /// bonded traffic change for the running client too. Without the tunnel they are only
    /// kept, for the next start. Also keeps them as the engine's config.
    ///
    /// They are checked as the settings file checks them, and kept in the same stored form.
    /// `Err` says what is wrong (as the file's check says it); then nothing changes.
    ///
    /// Pass the values from the settings file (or the form just saved), not from
    /// [`Engine::config`]: that copy keeps a capped link's old name after its cap followed a
    /// phone to a new one.
    pub fn set_bonding_and_games(&mut self, bonding: &BondingConfig, games: &GamesConfig) -> Result<(), String> {
        let checked = bonding.clone().normalized().and_then(|b| Ok((b, games.clone().normalized()?)));
        let (bonding, games) = match checked {
            Ok(both) => both,
            Err(why) => {
                tracing::warn!("bonding and games settings not applied: {why}");
                return Err(why);
            }
        };
        self.table.set_bonding_links(&bonding.capped_links);
        if let Some(rules) = &self.tunnel.rules {
            rules.replace(rules_for(&self.config.tunnel, &bonding, &games));
        }
        self.config.bonding = bonding;
        self.config.games = games;
        Ok(())
    }

    /// Whether the running client works with another priority than `cfg` asks for. It keeps the
    /// one it started with, so a change needs a new client.
    fn priority_changed(&self, cfg: &TunnelConfig) -> bool {
        self.tunnel.traffic.as_ref().is_some_and(|t| t.client_priority.load(Ordering::Relaxed) != cfg.priority)
    }

    /// The slot, with the rules swapped to `cfg` (and the engine's bonding and games) and its
    /// priority kept for the next client; `None` without the tunnel.
    fn live_slot(&self, cfg: &TunnelConfig) -> Option<Arc<TunnelSlot>> {
        let slot = self.tunnel.slot.clone()?;
        if let Some(rules) = &self.tunnel.rules {
            rules.replace(rules_for(cfg, &self.config.bonding, &self.config.games));
        }
        if let Some(traffic) = &self.tunnel.traffic {
            traffic.priority.store(cfg.priority, Ordering::Relaxed);
        }
        Some(slot)
    }

    /// Whole-system mode runs without the tunnel, or proxy mode runs. A restart only when it
    /// would start the tunnel: paired, mode not Off, not refused by whole-system mode at start,
    /// the record holds the pairing, and the key loads now.
    async fn without_slot(&self, cfg: &TunnelConfig) -> TunnelChange {
        if !self.system || cfg.effective_mode() == TunnelMode::Off {
            return TunnelChange::Applied;
        }
        if let Some(why) = &self.tunnel.refused {
            tracing::warn!("{why}");
            return TunnelChange::Unavailable(why.clone());
        }
        match load_params_off_runtime(cfg, &self.tunnel.record, self.tunnel.key_path.as_deref()).await {
            Ok(_) => {
                tracing::info!("the tunnel needs whole-system mode to start again");
                TunnelChange::RestartNeeded
            }
            Err(why) => {
                tracing::warn!("the tunnel can't start: {why}. New connections go direct");
                TunnelChange::Unavailable(why)
            }
        }
    }

    /// A new client in `slot` (the old one stops first); none when the record doesn't hold the
    /// pairing or the key can't be loaded.
    /// A running client that already uses the same server, server key and key of this PC
    /// keeps running, with its connections: as when the window saves the pairing the engine
    /// already read from the file (after `linkfuse server pair` and a restart). Not when it is
    /// unavailable: then a new client tries the server at once, instead of after the old one's
    /// wait between tries (up to 30 s). Its connections close then, as with a new server: they
    /// were only waiting for the server. Nor when it runs with another priority than `cfg`'s.
    async fn start_client(&self, slot: &TunnelSlot, cfg: &TunnelConfig) -> TunnelChange {
        let unavailable = matches!(slot.state(), Some(TunnelState::Unavailable { .. }));
        let priority_changed = slot.has_client() && self.priority_changed(cfg);
        match load_params_off_runtime(cfg, &self.tunnel.record, self.tunnel.key_path.as_deref()).await {
            Ok(params) if !unavailable && !priority_changed && slot.runs_with(&params) => {
                tracing::debug!("the tunnel client already uses this server and key: it keeps running");
                TunnelChange::Applied
            }
            Ok(params) => {
                if priority_changed {
                    tracing::info!(priority = cfg.priority, "tunnel priority changed: the tunnel client starts again");
                }
                slot.set(Some(params)).await;
                if let Some(traffic) = &self.tunnel.traffic {
                    // `live_slot` stored it for the client just started.
                    traffic.client_priority.store(cfg.priority, Ordering::Relaxed);
                }
                TunnelChange::Applied
            }
            Err(why) => {
                tracing::warn!("the tunnel can't start: {why}. New connections go direct");
                slot.set(None).await;
                TunnelChange::Unavailable(why)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Engine;
    use crate::pairing_record::{CHANGED_TEXT, MISSING_TEXT, MemoryStore, PairingRecord};
    use linkfuse_core::config::{BondingScope, Config, GameEntry, GameRouteChoice, TunnelMode};
    use linkfuse_core::clock::Date;
    use linkfuse_core::{LinkTable, clock, usage};
    use linkfuse_tun::tunnel::{SlotClient, StartClient, TunnelCounters, TunnelDown, TunnelSlot};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const SERVER_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-engine-tunnel-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn paired(mode: TunnelMode, domains: &[&str]) -> TunnelConfig {
        TunnelConfig {
            mode,
            server: Some("203.0.113.9:443".parse().expect("addr")),
            server_key: Some(SERVER_KEY.into()),
            apps: Vec::new(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            priority: true,
        }
    }

    /// A key file in a temp folder (encrypted for the user running the tests, as the real one).
    fn key_in(dir: &Path) -> PathBuf {
        let path = dir.join("tunnel-key.bin");
        crate::tunnel_key::load_or_create_key(&path).expect("key");
        path
    }

    /// A store with no record yet, for a config file that is never read (the store is in
    /// memory; the real registry is never touched).
    fn no_record() -> RecordSource {
        RecordSource {
            store: Some(Arc::new(MemoryStore::new())),
            config: Some(PathBuf::from(r"C:\LinkFuse-test\linkfuse.toml")),
        }
    }

    /// Keeps the record for `cfg`'s pairing, as pairing as administrator does.
    fn confirm(record: &RecordSource, cfg: &TunnelConfig) {
        let r = PairingRecord::from_config(cfg).expect("a complete pairing");
        let config = record.config.as_deref().expect("a config file");
        record.store.as_ref().expect("a store").write(config, &r).expect("write");
    }

    /// A store with the record for `cfg`.
    fn confirmed(cfg: &TunnelConfig) -> RecordSource {
        let record = no_record();
        confirm(&record, cfg);
        record
    }

    /// Fake clients: count starts and stops, and report "up" on "home".
    #[derive(Default)]
    struct Fakes {
        started: AtomicUsize,
        stopped: AtomicUsize,
        down: AtomicBool,
    }

    struct Fake(Arc<Fakes>);

    impl SlotClient for Fake {
        fn send(&self, _: &[u8], _: linkfuse_core::Treatment) -> Result<(), TunnelDown> {
            Ok(())
        }
        fn is_up(&self) -> bool {
            !self.0.down.load(Ordering::SeqCst)
        }
        fn state(&self) -> TunnelState {
            if self.is_up() {
                TunnelState::Up {
                    path: "home".into(),
                    rtt_ms: 21,
                    features: Default::default(),
                    features_known: false,
                    bonding: Vec::new(),
                }
            } else {
                TunnelState::Unavailable { since: Instant::now() }
            }
        }
        fn is_running(&self) -> bool {
            true
        }
        fn shutdown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async move {
                self.0.stopped.fetch_add(1, Ordering::SeqCst);
            })
        }
    }

    /// A whole-system engine (without the adapter) with a tunnel slot of fake clients, as
    /// `Engine::start` would leave it for `cfg` (with its pairing record).
    async fn engine(cfg: &TunnelConfig, key_path: Option<PathBuf>, tracker: usage::Tracker) -> (Engine, Arc<Fakes>) {
        let fakes = Arc::new(Fakes::default());
        let f = Arc::clone(&fakes);
        let start: StartClient = Box::new(move |_params, _counters| {
            f.started.fetch_add(1, Ordering::SeqCst);
            Box::new(Fake(Arc::clone(&f)))
        });
        let slot = Arc::new(TunnelSlot::new(start, Arc::new(TunnelCounters::new(Some(tracker.tunnel_counter())))));
        let record = confirmed(cfg);
        let (setup, why) = prepare(cfg, true, &record, key_path.as_deref(), tracker.tunnel_counter());
        assert!(why.is_none(), "{why:?}");
        let mut setup = setup.expect("a tunnel setup");
        let config = Config { tunnel: cfg.clone(), ..Config::default() };
        let table = Arc::new(LinkTable::new(config.clone()));
        let traffic = with_traffic(&mut setup, &config, &table, SharedGameRoutes::default(), None);
        slot.set(setup.params).await;
        let mut e = Engine::bare(table, tracker);
        e.system = true;
        e.tunnel = TunnelPart {
            rules: Some(setup.rules),
            slot: Some(slot),
            key_path,
            record,
            refused: None,
            warning: None,
            traffic: Some(traffic),
        };
        (e, fakes)
    }

    fn bonding_all(capped_links: &[&str]) -> BondingConfig {
        BondingConfig {
            enabled: true,
            scope: BondingScope::All,
            apps: Vec::new(),
            capped_links: capped_links.iter().map(|n| n.to_string()).collect(),
        }
    }

    fn one_game() -> GamesConfig {
        GamesConfig { send_twice: true, apps: vec![GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Auto }] }
    }

    #[test]
    fn the_setup_gets_bonding_games_priority_and_the_learned_routes() {
        let dir = tmp_dir("traffic");
        let cfg = paired(TunnelMode::All, &[]);
        let (setup, _) = prepare(&cfg, true, &confirmed(&cfg), Some(&key_in(&dir)), Arc::default());
        let mut setup = setup.expect("a setup");
        let config = Config {
            tunnel: TunnelConfig { priority: false, ..cfg.clone() },
            bonding: bonding_all(&["Ethernet 3"]),
            games: one_game(),
            ..Config::default()
        };
        let table = Arc::new(LinkTable::new(config.clone()));
        let routes = SharedGameRoutes::default();
        let path = dir.join("game-routes.toml");
        let traffic = with_traffic(&mut setup, &config, &table, Arc::clone(&routes), Some(path.clone()));

        // The rules know bonding and the games.
        let rules = setup.rules.get();
        assert!(rules.treatment(Some("chrome.exe")).bonded);
        assert_eq!(rules.game("CS2.exe"), Some(GameRouteChoice::Auto));
        assert!(rules.send_twice());
        // The splitter reads the same learned routes; Task 9 records and saves them there.
        assert!(Arc::ptr_eq(&setup.game_routes, &routes));
        assert!(Arc::ptr_eq(&traffic.game_routes, &routes));
        assert_eq!(traffic.game_routes_path.as_deref(), Some(path.as_path()));

        // Each client start asks for its options: priority from the settings, and the capped
        // links that may carry bonded traffic, live from the link table.
        let options = (setup.client_options)();
        assert!(!options.priority);
        assert!((options.bonding_links)("ETHERNET 3"), "any case");
        assert!(!(options.bonding_links)("Wi-Fi"));
        table.set_bonding_links(&["Wi-Fi".to_string()]);
        assert!((options.bonding_links)("wi-fi"), "a settings change reaches a running client");
        assert!(!(options.bonding_links)("Ethernet 3"));
        traffic.priority.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!((setup.client_options)().priority, "the next client gets the new priority");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_or_missing_routes_file_starts_empty_and_a_saved_one_loads() {
        let dir = tmp_dir("routes-load");
        let path = dir.join("game-routes.toml");
        assert!(load_game_routes(Some(&path)).read().expect("lock").is_empty(), "missing");
        assert!(load_game_routes(None).read().expect("lock").is_empty(), "no path");
        std::fs::write(&path, "not toml [").expect("write");
        assert!(load_game_routes(Some(&path)).read().expect("lock").is_empty(), "damaged");
        let mut learned = linkfuse_core::game_routes::GameRoutes::default();
        learned.record("cs2.exe", std::time::Duration::from_millis(50), std::time::Duration::from_millis(20));
        learned.save(&path).expect("save");
        let loaded = load_game_routes(Some(&path));
        assert_eq!(loaded.read().expect("lock").route("cs2.exe"), linkfuse_core::game_routes::Learned::Server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bonding_and_games_change_live_and_keep_with_tunnel_edits() {
        let dir = tmp_dir("bonding-live");
        let cfg = paired(TunnelMode::All, &[]);
        let (mut e, fakes) = engine(&cfg, Some(key_in(&dir)), tracker()).await;
        let rules = Arc::clone(e.tunnel.rules.as_ref().expect("rules"));
        assert!(!rules.get().treatment(None).bonded, "off by default");

        assert_eq!(e.set_bonding_and_games(&bonding_all(&["Ethernet 3"]), &one_game()), Ok(()));
        assert!(rules.get().treatment(None).bonded, "new flows are bonded at once");
        assert_eq!(rules.get().game("cs2.exe"), Some(GameRouteChoice::Auto));
        assert!(e.table().bonding_allowed("ethernet 3"));
        assert_eq!(e.config().bonding, bonding_all(&["Ethernet 3"]));
        assert_eq!(e.config().games, one_game());

        // A tunnel edit keeps them.
        let listed = paired(TunnelMode::AllExcept, &["klikbca.com"]);
        assert_eq!(e.set_tunnel_rules(&listed).await, TunnelChange::Applied);
        assert!(rules.get().treatment(None).bonded);
        assert!(rules.get().send_twice());
        assert_eq!(fakes.started.load(Ordering::SeqCst), 1, "no new client for a rules edit");

        // Off again.
        assert_eq!(e.set_bonding_and_games(&BondingConfig::default(), &GamesConfig::default()), Ok(()));
        assert!(!rules.get().treatment(None).bonded && !rules.get().has_games());
        assert!(!e.table().bonding_allowed("Ethernet 3"));
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bonding_and_games_are_checked_and_a_bad_list_changes_nothing() {
        let dir = tmp_dir("bonding-checked");
        let (mut e, _) = engine(&paired(TunnelMode::All, &[]), Some(key_in(&dir)), tracker()).await;
        let rules = Arc::clone(e.tunnel.rules.as_ref().expect("rules"));
        // Stored the way the file stores them: lower-case programs, one entry per name.
        let mut bonding = bonding_all(&["Ethernet 3", "ETHERNET 3"]);
        bonding.scope = BondingScope::Listed;
        bonding.apps = vec!["Chrome.EXE".into()];
        let games = GamesConfig {
            send_twice: false,
            apps: vec![
                GameEntry { name: "CS2.exe".into(), route: GameRouteChoice::Server },
                GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Direct },
            ],
        };
        assert_eq!(e.set_bonding_and_games(&bonding, &games), Ok(()));
        assert_eq!(e.config().bonding.apps, ["chrome.exe"]);
        assert_eq!(e.config().bonding.capped_links, ["Ethernet 3"]);
        assert_eq!(e.config().games.apps, [GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Server }]);
        assert!(rules.get().treatment(Some("chrome.exe")).bonded);

        // A name that isn't a program, or a link name with spaces around it: refused, with why,
        // and nothing changes (the rules, the capped links, the engine's config).
        let mut bad = bonding_all(&["Wi-Fi"]);
        bad.apps = vec!["not a program".into()];
        let why = e.set_bonding_and_games(&bad, &GamesConfig::default()).expect_err("refused");
        assert!(why.contains("bonding.apps"), "{why}");
        let bad_link = bonding_all(&[" padded"]);
        let why = e.set_bonding_and_games(&bad_link, &GamesConfig::default()).expect_err("refused");
        assert!(why.contains("bonding.capped_links"), "{why}");
        let bad_game =
            GamesConfig {
                send_twice: true,
                apps: vec![GameEntry { name: "x/y.exe".into(), route: GameRouteChoice::Auto }],
            };
        let why = e.set_bonding_and_games(&BondingConfig::default(), &bad_game).expect_err("refused");
        assert!(why.contains("games.apps"), "{why}");
        assert_eq!(e.config().bonding.apps, ["chrome.exe"]);
        assert!(e.table().bonding_allowed("Ethernet 3") && !e.table().bonding_allowed("Wi-Fi"));
        assert!(rules.get().treatment(Some("chrome.exe")).bonded && !rules.get().send_twice());
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_priority_change_starts_a_new_client_with_it() {
        // A running client keeps the priority it started with, so a change needs a new one,
        // even with the same server and keys.
        let dir = tmp_dir("priority");
        let cfg = paired(TunnelMode::All, &[]);
        let (mut e, fakes) = engine(&cfg, Some(key_in(&dir)), tracker()).await;
        let counts = || (fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst));
        let quiet = TunnelConfig { priority: false, ..cfg.clone() };
        assert_eq!(e.set_tunnel_rules(&quiet).await, TunnelChange::Applied);
        assert_eq!(counts(), (2, 1), "a new client");
        let traffic = e.tunnel.traffic.as_ref().expect("traffic");
        assert!(!traffic.priority.load(std::sync::atomic::Ordering::Relaxed), "the new client gets it");
        // The same again, or another rules edit: the client stays.
        assert_eq!(e.set_tunnel_rules(&quiet).await, TunnelChange::Applied);
        let listed = TunnelConfig { priority: false, ..paired(TunnelMode::AllExcept, &["a.com"]) };
        assert_eq!(e.set_tunnel_rules(&listed).await, TunnelChange::Applied);
        assert_eq!(counts(), (2, 1));
        // Through a pairing restart with the same server and keys: also a new client.
        assert_eq!(e.restart_tunnel(&cfg).await, TunnelChange::Applied);
        assert_eq!(counts(), (3, 2));
        assert_eq!(e.restart_tunnel(&cfg).await, TunnelChange::Applied);
        assert_eq!(counts(), (3, 2), "and then it is kept");
        // Mode Off: no client to change; the next one gets the priority.
        let off = TunnelConfig { priority: false, ..paired(TunnelMode::Off, &[]) };
        assert_eq!(e.set_tunnel_rules(&off).await, TunnelChange::Applied);
        assert_eq!(counts(), (3, 3));
        assert_eq!(e.set_tunnel_rules(&quiet).await, TunnelChange::Applied);
        assert_eq!(counts(), (4, 3), "started for the mode, with the new priority");
        assert_eq!(e.set_tunnel_rules(&quiet).await, TunnelChange::Applied);
        assert_eq!(counts(), (4, 3));
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_window_can_tell_a_game_never_measured() {
        use linkfuse_core::game_routes::Learned;
        let dir = tmp_dir("measured");
        let (e, _) = engine(&paired(TunnelMode::All, &[]), Some(key_in(&dir)), tracker()).await;
        assert!(e.game_route("cs2.exe").is_none(), "never measured: it goes direct");
        let routes = Arc::clone(&e.tunnel.traffic.as_ref().expect("traffic").game_routes);
        routes.write().expect("lock").record("cs2.exe", Duration::from_millis(50), Duration::from_millis(20));
        let learned = e.game_route("CS2.exe").expect("measured");
        assert_eq!((learned.route, learned.via), (Learned::Server, Duration::from_millis(20)));
        drop(e);
        // Without the tunnel there is nothing to tell.
        assert!(Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker()).game_route("cs2.exe").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bonding_and_games_without_the_tunnel_are_kept_for_the_next_start() {
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        assert_eq!(e.set_bonding_and_games(&bonding_all(&["Ethernet 3"]), &one_game()), Ok(()));
        assert_eq!(e.config().bonding, bonding_all(&["Ethernet 3"]));
        assert!(e.table().bonding_allowed("Ethernet 3"));
    }

    fn tracker() -> usage::Tracker {
        usage::Tracker::new(clock::today(), None, None)
    }

    #[tokio::test]
    async fn tunnel_rules_swap_without_restart() {
        let dir = tmp_dir("swap");
        let cfg = paired(TunnelMode::AllExcept, &["klikbca.com"]);
        let (mut e, fakes) = engine(&cfg, Some(key_in(&dir)), tracker()).await;
        let rules = Arc::clone(e.tunnel.rules.as_ref().expect("rules"));
        assert!(!rules.get().wants_tunnel(None, Some("klikbca.com")));
        assert!(rules.get().wants_tunnel(None, Some("example.com")));

        // A list edit: the live rules change at once; the client keeps running.
        let edited = paired(TunnelMode::AllExcept, &["example.com"]);
        assert_eq!(e.set_tunnel_rules(&edited).await, TunnelChange::Applied);
        assert!(rules.get().wants_tunnel(None, Some("klikbca.com")));
        assert!(!rules.get().wants_tunnel(None, Some("example.com")));
        // A mode edit between two "on" modes: the same.
        let only = paired(TunnelMode::OnlyListed, &["example.com"]);
        assert_eq!(e.set_tunnel_rules(&only).await, TunnelChange::Applied);
        assert_eq!(rules.get().mode(), TunnelMode::OnlyListed);
        assert!(!rules.get().wants_tunnel(None, Some("klikbca.com")));
        assert_eq!(fakes.started.load(Ordering::SeqCst), 1, "no new client");
        assert_eq!(fakes.stopped.load(Ordering::SeqCst), 0);
        assert_eq!(e.config().tunnel, only, "the engine's config follows");
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mode_off_stops_the_client_and_on_starts_it() {
        let dir = tmp_dir("off-on");
        let (mut e, fakes) = engine(&paired(TunnelMode::All, &[]), Some(key_in(&dir)), tracker()).await;
        let rules = Arc::clone(e.tunnel.rules.as_ref().expect("rules"));
        assert_eq!(e.set_tunnel_rules(&paired(TunnelMode::Off, &[])).await, TunnelChange::Applied);
        assert_eq!(fakes.stopped.load(Ordering::SeqCst), 1);
        assert_eq!(rules.get().mode(), TunnelMode::Off);
        let off = e.status().tunnel.expect("still shown while Off");
        assert_eq!(off.state, None, "no client runs");
        assert_eq!(off.server, "203.0.113.9:443".parse().expect("addr"));

        assert_eq!(e.set_tunnel_rules(&paired(TunnelMode::All, &[])).await, TunnelChange::Applied);
        assert_eq!(fakes.started.load(Ordering::SeqCst), 2, "a new client");
        assert!(e.status().tunnel.expect("tunnel").state.is_some());

        // Unpaired (server removed): the mode that applies is Off.
        let mut unpaired = paired(TunnelMode::All, &[]);
        unpaired.server = None;
        assert_eq!(e.set_tunnel_rules(&unpaired).await, TunnelChange::Applied);
        assert_eq!(fakes.stopped.load(Ordering::SeqCst), 2);
        assert_eq!(rules.get().mode(), TunnelMode::Off, "rules built from the mode that applies");
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restart_tunnel_replaces_only_the_client() {
        let dir = tmp_dir("restart");
        let key = key_in(&dir);
        let (mut e, fakes) = engine(&paired(TunnelMode::All, &[]), Some(key.clone()), tracker()).await;
        let mut moved = paired(TunnelMode::All, &[]);
        moved.server = Some("203.0.113.10:8443".parse().expect("addr"));
        confirm(&e.tunnel.record, &moved);
        assert_eq!(e.restart_tunnel(&moved).await, TunnelChange::Applied);
        assert_eq!((fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst)), (2, 1));
        assert_eq!(e.status().tunnel.map(|t| t.server), moved.server, "the new server");

        // The key file is read again: without it, the tunnel stops (fail-open), nothing fails.
        std::fs::remove_file(&key).expect("remove key");
        let TunnelChange::Unavailable(why) = e.restart_tunnel(&moved).await else { panic!("the tunnel stays off") };
        assert!(why.contains("linkfuse server pair"), "{why}");
        assert_eq!(fakes.stopped.load(Ordering::SeqCst), 2);
        assert_eq!(e.status().tunnel.expect("still paired").state, None);
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restart_tunnel_keeps_a_client_that_already_uses_the_same_server_and_keys() {
        // As after `linkfuse server pair` and an engine restart: the engine runs the file's
        // pairing, and a Save in the window then asks for the same one again.
        let dir = tmp_dir("restart-same");
        let key = key_in(&dir);
        let b = paired(TunnelMode::All, &[]);
        let (mut e, fakes) = engine(&b, Some(key.clone()), tracker()).await;
        let slot = Arc::clone(e.tunnel.slot.as_ref().expect("slot"));
        let forgotten = Arc::new(AtomicUsize::new(0));
        let f = Arc::clone(&forgotten);
        slot.set_on_stop(Box::new(move || {
            f.fetch_add(1, Ordering::SeqCst);
        }));
        let counts = || (fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst));
        assert_eq!(counts(), (1, 0));

        // The same server and keys: the same client keeps running; its flows stay.
        assert_eq!(e.restart_tunnel(&b).await, TunnelChange::Applied);
        assert_eq!(counts(), (1, 0), "no new client");
        assert_eq!(forgotten.load(Ordering::SeqCst), 0, "no on_stop");
        // The mode and lists still apply.
        let rules = Arc::clone(e.tunnel.rules.as_ref().expect("rules"));
        let listed = paired(TunnelMode::OnlyListed, &["example.com"]);
        assert_eq!(e.restart_tunnel(&listed).await, TunnelChange::Applied);
        assert_eq!(counts(), (1, 0));
        assert_eq!(rules.get().mode(), TunnelMode::OnlyListed);
        assert!(rules.get().wants_tunnel(None, Some("example.com")));
        assert!(!rules.get().wants_tunnel(None, Some("klikbca.com")));
        assert_eq!(e.config().tunnel, listed);

        // Another server: a restart.
        let mut c = paired(TunnelMode::All, &[]);
        c.server = Some("203.0.113.10:8443".parse().expect("addr"));
        confirm(&e.tunnel.record, &c);
        assert_eq!(e.restart_tunnel(&c).await, TunnelChange::Applied);
        assert_eq!(counts(), (2, 1));
        assert_eq!(forgotten.load(Ordering::SeqCst), 1);
        assert_eq!(e.status().tunnel.map(|t| t.server), c.server);

        // Another server key: a restart.
        let mut d = c.clone();
        d.server_key = Some("CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=".into());
        confirm(&e.tunnel.record, &d);
        assert_eq!(e.restart_tunnel(&d).await, TunnelChange::Applied);
        assert_eq!(counts(), (3, 2));

        // A new key for this PC (the Tunnel card's "new key"): a restart with the same server.
        crate::tunnel_key::replace_key(&key).expect("new key");
        assert_eq!(e.restart_tunnel(&d).await, TunnelChange::Applied);
        assert_eq!(counts(), (4, 3));
        assert_eq!(e.restart_tunnel(&d).await, TunnelChange::Applied);
        assert_eq!(counts(), (4, 3), "and then it runs with it");
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- tester additions (release polish: B8) ----

    #[tokio::test]
    async fn only_a_pairing_restart_replaces_an_unavailable_client_a_rules_change_does_not() {
        // A plain Save sends `set_tunnel_rules`: the stuck client stays (and keeps its flows).
        let dir = tmp_dir("unavailable-rules");
        let b = paired(TunnelMode::All, &[]);
        let (mut e, fakes) = engine(&b, Some(key_in(&dir)), tracker()).await;
        let counts = || (fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst));
        fakes.down.store(true, Ordering::SeqCst);
        let listed = paired(TunnelMode::AllExcept, &["example.com"]);
        assert_eq!(e.set_tunnel_rules(&listed).await, TunnelChange::Applied);
        assert_eq!(e.set_tunnel_rules(&b).await, TunnelChange::Applied);
        assert_eq!(counts(), (1, 0), "rules edits never replace the client");
        assert!(matches!(e.status().tunnel.and_then(|t| t.state), Some(TunnelState::Unavailable { .. })));
        // Each pairing restart while it is still down is a new client (a new try at once).
        assert_eq!(e.restart_tunnel(&b).await, TunnelChange::Applied);
        assert_eq!(counts(), (2, 1));
        assert_eq!(e.restart_tunnel(&b).await, TunnelChange::Applied);
        assert_eq!(counts(), (3, 2));
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_pairing_restart_with_the_mode_off_or_a_lost_key_starts_no_client_even_when_unavailable() {
        let dir = tmp_dir("unavailable-off");
        let key = key_in(&dir);
        let b = paired(TunnelMode::All, &[]);
        let (mut e, fakes) = engine(&b, Some(key.clone()), tracker()).await;
        let counts = || (fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst));
        fakes.down.store(true, Ordering::SeqCst);
        // The key file is gone: as before, the client stops and the change says why.
        std::fs::remove_file(&key).expect("remove key");
        assert!(matches!(e.restart_tunnel(&b).await, TunnelChange::Unavailable(_)));
        assert_eq!(counts(), (1, 1), "stopped, no new client");
        // Mode Off: stays stopped.
        assert_eq!(e.restart_tunnel(&paired(TunnelMode::Off, &[])).await, TunnelChange::Applied);
        assert_eq!(counts(), (1, 1));
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restart_tunnel_replaces_an_unavailable_client_even_with_the_same_pairing() {
        // The server was down, then fixed: pairing again with the same server reconnects at once
        // instead of waiting for the old client's next try (up to 30 s).
        let dir = tmp_dir("restart-unavailable");
        let b = paired(TunnelMode::All, &[]);
        let (mut e, fakes) = engine(&b, Some(key_in(&dir)), tracker()).await;
        let counts = || (fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst));
        fakes.down.store(true, Ordering::SeqCst);
        assert!(matches!(e.status().tunnel.and_then(|t| t.state), Some(TunnelState::Unavailable { .. })));
        assert_eq!(e.restart_tunnel(&b).await, TunnelChange::Applied);
        assert_eq!(counts(), (2, 1), "a new client");
        // Up again: the same pairing keeps the client, as before.
        fakes.down.store(false, Ordering::SeqCst);
        assert_eq!(e.restart_tunnel(&b).await, TunnelChange::Applied);
        assert_eq!(counts(), (2, 1), "kept");
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pairing_while_running_without_the_tunnel_needs_a_restart() {
        // Whole-system mode started unpaired: no slot (no MTU 1420, no DNS service).
        let dir = tmp_dir("paired-later");
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        e.system = true;
        e.tunnel.key_path = Some(dir.join("tunnel-key.bin"));
        let cfg = paired(TunnelMode::AllExcept, &[]);
        e.tunnel.record = confirmed(&cfg);

        // Paired, but the key is missing: a restart wouldn't start the tunnel, so none.
        for change in [e.restart_tunnel(&cfg).await, e.set_tunnel_rules(&cfg).await] {
            let TunnelChange::Unavailable(why) = change else { panic!("no restart: {change:?}") };
            assert!(why.contains("linkfuse server pair"), "{why}");
        }
        assert!(e.status().tunnel.is_none(), "running without the tunnel");

        // The key is there now: a restart starts it.
        key_in(&dir);
        assert_eq!(e.restart_tunnel(&cfg).await, TunnelChange::RestartNeeded);
        assert_eq!(e.set_tunnel_rules(&cfg).await, TunnelChange::RestartNeeded);
        // Unpaired, or paired with the mode Off: nothing to do.
        assert_eq!(e.set_tunnel_rules(&TunnelConfig::default()).await, TunnelChange::Applied);
        assert_eq!(
            e.set_tunnel_rules(&paired(TunnelMode::Off, &[])).await,
            TunnelChange::Applied,
            "Off: a restart would start no tunnel; the next change to another mode asks for it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_tunnel_refused_at_start_asks_for_no_restart() {
        // Paired with a good key, but whole-system mode refused the tunnel at start (here: the
        // adapter's address is outside 198.18.0.0/30). The address only changes with the
        // `[system]` settings, so a restart would refuse it again.
        let dir = tmp_dir("refused");
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        e.system = true;
        e.tunnel.key_path = Some(key_in(&dir));
        assert!(!e.tunnel_refused());
        e.tunnel.refused = Some("the tunnel needs [system] address = \"198.18.0.1\" ... (inside 198.18.0.0/30)".into());
        // The window reads this, so Confirm doesn't promise a restart.
        assert!(e.tunnel_refused());
        let cfg = paired(TunnelMode::AllExcept, &[]);
        for change in [e.restart_tunnel(&cfg).await, e.set_tunnel_rules(&cfg).await] {
            let TunnelChange::Unavailable(why) = change else { panic!("no restart: {change:?}") };
            assert!(why.contains("198.18.0.0/30"), "{why}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_lookup_thread_failure_reaches_the_window_with_its_restart_advice_intact() {
        // The text from `linkfuse_tun::system` for a lookup thread that couldn't start ends with
        // the advice; the engine passes it on word for word (the window shows it as it is).
        let dir = tmp_dir("refused-lookup");
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        e.system = true;
        e.tunnel.key_path = Some(key_in(&dir));
        let text = "cannot start the program lookup (out of threads); running without the tunnel. Restart LinkFuse to try again.";
        e.tunnel.refused = Some(text.into());
        let cfg = paired(TunnelMode::AllExcept, &[]);
        for change in [e.restart_tunnel(&cfg).await, e.set_tunnel_rules(&cfg).await] {
            assert_eq!(change, TunnelChange::Unavailable(text.into()));
        }
        // Mode Off asks for nothing, whatever was refused at start.
        assert_eq!(e.set_tunnel_rules(&paired(TunnelMode::Off, &[])).await, TunnelChange::Applied);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn status_reports_tunnel_state() {
        let dir = tmp_dir("status");
        let (e, fakes) = engine(&paired(TunnelMode::All, &[]), Some(key_in(&dir)), tracker()).await;
        let slot = Arc::clone(e.tunnel.slot.as_ref().expect("slot"));
        slot.counters().add_up(1_000);
        slot.counters().add_down(5_000);
        let t = e.status().tunnel.expect("a tunnel");
        let up = TunnelState::Up {
            path: "home".into(),
            rtt_ms: 21,
            features: Default::default(),
            features_known: false,
            bonding: Vec::new(),
        };
        assert_eq!(t.state, Some(up));
        assert_eq!(t.server, "203.0.113.9:443".parse().expect("addr"));
        assert_eq!((t.bytes_up, t.bytes_down, t.month_bytes), (1_000, 5_000, 6_000));
        fakes.down.store(true, Ordering::SeqCst);
        assert!(matches!(e.status().tunnel.expect("a tunnel").state, Some(TunnelState::Unavailable { .. })));
        drop(e);

        // Proxy mode, or whole-system mode without the tunnel: none.
        let e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        assert!(e.status().tunnel.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn month_total_accumulates() {
        use linkfuse_core::usage_history;
        let dir = tmp_dir("month");
        let history = dir.join("usage-history.toml");
        let today = clock::today();
        // Yesterday, a finished day: in this month's total, but not on the 1st.
        let yesterday = today.add_days(-1);
        usage_history::append_day(
            &history,
            yesterday,
            &[(usage_history::TUNNEL.to_string(), 700u64), ("phone".to_string(), 9u64)].into_iter().collect(),
        )
        .expect("append");
        let table = LinkTable::new(Config::default());
        let tracker = usage::Tracker::start(&table, today, None, Some(history));
        let saved = if (yesterday.year, yesterday.month) == (today.year, today.month) { 700 } else { 0 };
        let (e, _) = engine(&paired(TunnelMode::All, &[]), Some(key_in(&dir)), tracker).await;
        let slot = Arc::clone(e.tunnel.slot.as_ref().expect("slot"));
        assert_eq!(e.status().tunnel.expect("tunnel").month_bytes, saved);
        slot.counters().add_up(30);
        slot.counters().add_down(12);
        assert_eq!(e.status().tunnel.expect("tunnel").month_bytes, saved + 42);
        assert!(!e.status().month_saved.contains_key(usage_history::TUNNEL), "not a connection");
        // With the mode Off, the month total is still shown.
        let mut e = e;
        assert_eq!(e.set_tunnel_rules(&paired(TunnelMode::Off, &[])).await, TunnelChange::Applied);
        let off = e.status().tunnel.expect("shown while Off");
        assert_eq!((off.state, off.month_bytes), (None, saved + 42));
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_key_starts_without_tunnel() {
        let dir = tmp_dir("missing");
        let cfg = paired(TunnelMode::AllExcept, &[]);
        let record = confirmed(&cfg);
        let day = Arc::new(AtomicU64::new(0));
        let (setup, why) = prepare(&cfg, true, &record, Some(&dir.join("tunnel-key.bin")), Arc::clone(&day));
        assert!(setup.is_none(), "no tunnel");
        let why = why.expect("a warning");
        assert!(why.contains("linkfuse server pair"), "{why}");
        assert!(!dir.join("tunnel-key.bin").exists(), "never created here");

        // A damaged key file: the same, with the key module's hint.
        std::fs::write(dir.join("tunnel-key.bin"), b"not a key").expect("write");
        let (setup, why) = prepare(&cfg, true, &record, Some(&dir.join("tunnel-key.bin")), Arc::clone(&day));
        assert!(setup.is_none());
        assert!(why.expect("a warning").contains("linkfuse server pair"));
        // No place for the key at all (APPDATA not set).
        let (setup, why) = prepare(&cfg, true, &record, None, Arc::clone(&day));
        assert!(setup.is_none() && why.is_some());

        // With the key: a setup, with a client unless the mode is Off.
        let key = key_in(&dir.join("good"));
        let (setup, why) = prepare(&cfg, true, &record, Some(&key), Arc::clone(&day));
        assert!(why.is_none());
        assert!(setup.expect("setup").params.is_some());
        let (setup, _) = prepare(&paired(TunnelMode::Off, &[]), true, &record, Some(&key), day);
        let setup = setup.expect("set up anyway: MTU and DNS stay ready for a later mode change");
        assert!(setup.params.is_none(), "no client while Off");
        assert_eq!(setup.rules.get().mode(), TunnelMode::Off);
        // The server goes direct also while the mode is Off.
        assert_eq!(setup.server, Some("203.0.113.9:443".parse().expect("addr")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn proxy_mode_never_starts_a_tunnel() {
        let dir = tmp_dir("proxy");
        let key = key_in(&dir);
        let day = Arc::new(AtomicU64::new(0));
        // Proxy mode doesn't need the pairing record: none here, and no warning about it.
        let (setup, why) = prepare(&paired(TunnelMode::All, &[]), false, &no_record(), Some(&key), Arc::clone(&day));
        assert!(setup.is_none() && why.is_none());
        let (setup, why) = prepare(&TunnelConfig::default(), true, &no_record(), Some(&key), day);
        assert!(setup.is_none() && why.is_none(), "not paired: no tunnel, nothing to warn about");

        // Live changes in proxy mode change the config only.
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        let cfg = paired(TunnelMode::All, &[]);
        assert_eq!(e.set_tunnel_rules(&cfg).await, TunnelChange::Applied);
        assert_eq!(e.restart_tunnel(&cfg).await, TunnelChange::Applied);
        assert!(e.status().tunnel.is_none());
        assert_eq!(e.config().tunnel, cfg);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- tester additions (Task 14) ----

    #[tokio::test]
    async fn off_to_on_with_a_missing_key_stays_off_and_does_not_start() {
        let dir = tmp_dir("off-on-nokey");
        let key = key_in(&dir);
        let (mut e, fakes) = engine(&paired(TunnelMode::Off, &[]), Some(key.clone()), tracker()).await;
        assert_eq!(fakes.started.load(Ordering::SeqCst), 0, "no client while Off");
        assert!(e.status().tunnel.expect("shown").state.is_none());
        std::fs::remove_file(&key).expect("rm");
        let change = e.set_tunnel_rules(&paired(TunnelMode::All, &[])).await;
        let TunnelChange::Unavailable(why) = change else { panic!("{change:?}") };
        assert!(why.contains("linkfuse server pair"));
        assert_eq!(fakes.started.load(Ordering::SeqCst), 0);
        assert!(!e.tunnel.slot.as_ref().expect("slot").has_client());
        assert_eq!(e.tunnel.rules.as_ref().expect("rules").get().mode(), TunnelMode::All, "rules still follow");
        // Key back: the same edit now starts the client.
        crate::tunnel_key::load_or_create_key(&key).expect("key");
        assert_eq!(e.set_tunnel_rules(&paired(TunnelMode::All, &[])).await, TunnelChange::Applied);
        assert_eq!(fakes.started.load(Ordering::SeqCst), 1);
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_mode_change_between_two_on_modes_does_not_read_the_key() {
        let dir = tmp_dir("no-key-read");
        let key = key_in(&dir);
        let (mut e, fakes) = engine(&paired(TunnelMode::All, &[]), Some(key.clone()), tracker()).await;
        std::fs::remove_file(&key).expect("rm");
        assert_eq!(e.set_tunnel_rules(&paired(TunnelMode::AllExcept, &["a.com"])).await, TunnelChange::Applied);
        assert_eq!(e.set_tunnel_rules(&paired(TunnelMode::OnlyListed, &["a.com"])).await, TunnelChange::Applied);
        assert_eq!((fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst)), (1, 0));
        // A server edit through set_tunnel_rules is not a restart: the client keeps its server.
        let mut moved = paired(TunnelMode::OnlyListed, &["a.com"]);
        moved.server = Some("203.0.113.77:1".parse().expect("addr"));
        assert_eq!(e.set_tunnel_rules(&moved).await, TunnelChange::Applied);
        assert_eq!(fakes.started.load(Ordering::SeqCst), 1);
        assert_eq!(e.status().tunnel.expect("t").server, "203.0.113.9:443".parse().expect("addr"));
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restart_tunnel_with_mode_off_or_unpaired_stops_without_reading_the_key() {
        let dir = tmp_dir("restart-off");
        let key = key_in(&dir);
        let (mut e, fakes) = engine(&paired(TunnelMode::All, &[]), Some(key.clone()), tracker()).await;
        std::fs::remove_file(&key).expect("rm");
        assert_eq!(e.restart_tunnel(&paired(TunnelMode::Off, &[])).await, TunnelChange::Applied);
        assert_eq!(fakes.stopped.load(Ordering::SeqCst), 1);
        assert_eq!(e.restart_tunnel(&paired(TunnelMode::Off, &[])).await, TunnelChange::Applied);
        assert_eq!((fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst)), (1, 1));
        // Unpaired with a mode set: the mode that applies is Off.
        let mut unpaired = paired(TunnelMode::All, &[]);
        unpaired.server = None;
        assert_eq!(e.restart_tunnel(&unpaired).await, TunnelChange::Applied);
        assert_eq!(e.tunnel.rules.as_ref().expect("rules").get().mode(), TunnelMode::Off);
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_bad_server_key_is_unavailable_with_a_hint() {
        let dir = tmp_dir("bad-server-key");
        let (mut e, fakes) = engine(&paired(TunnelMode::All, &[]), Some(key_in(&dir)), tracker()).await;
        let mut bad = paired(TunnelMode::All, &[]);
        bad.server_key = Some("not base64!".into());
        let change = e.restart_tunnel(&bad).await;
        let TunnelChange::Unavailable(why) = change else { panic!("{change:?}") };
        assert!(why.contains("server_key") && why.contains("pair"), "{why}");
        assert_eq!(fakes.stopped.load(Ordering::SeqCst), 1, "fail-open: the old client is gone");
        assert_eq!(fakes.started.load(Ordering::SeqCst), 1);
        // And at start: no setup, a warning.
        let (setup, why) = prepare(&bad, true, &e.tunnel.record, Some(&key_in(&dir)), Arc::default());
        assert!(setup.is_none() && why.is_some());
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn byte_counters_are_monotonic_across_restarts_and_days() {
        use linkfuse_core::usage_history;
        let dir = tmp_dir("bytes-days");
        let history = dir.join("usage-history.toml");
        let today = Date { year: 2026, month: 11, day: 29 };
        let table = LinkTable::new(Config::default());
        let tracker = usage::Tracker::start(&table, today, None, Some(history.clone()));
        let (mut e, fakes) = engine(&paired(TunnelMode::All, &[]), Some(key_in(&dir)), tracker).await;
        let slot = Arc::clone(e.tunnel.slot.as_ref().expect("slot"));
        slot.counters().add_up(100);
        slot.counters().add_down(50);
        let a = e.status().tunnel.expect("t");
        assert_eq!((a.bytes_up, a.bytes_down, a.month_bytes), (100, 50, 150));

        // A client restart (a new server) keeps the totals since whole-system mode started.
        let mut moved = paired(TunnelMode::All, &[]);
        moved.server = Some("203.0.113.10:8443".parse().expect("addr"));
        confirm(&e.tunnel.record, &moved);
        assert_eq!(e.restart_tunnel(&moved).await, TunnelChange::Applied);
        assert_eq!(fakes.started.load(Ordering::SeqCst), 2, "a new client");
        slot.counters().add_down(1);
        let b = e.status().tunnel.expect("t");
        assert!(b.bytes_up >= a.bytes_up && b.bytes_down >= a.bytes_down && b.month_bytes >= a.month_bytes);
        assert_eq!((b.bytes_up, b.bytes_down, b.month_bytes), (100, 51, 151));

        // The day changes: the session counters stay, the month keeps the finished day.
        let tr = Arc::clone(&e.tracker);
        let t = Arc::clone(&e.table);
        tr.tick(&t, today.add_days(1)).expect("tick");
        slot.counters().add_up(9);
        let c = e.status().tunnel.expect("t");
        assert_eq!((c.bytes_up, c.bytes_down, c.month_bytes), (109, 51, 160));
        assert_eq!(usage_history::load(&history).expect("h").days[&today][usage_history::TUNNEL], 151);

        // A new month: only today's bytes; the session counters still run on.
        tr.tick(&t, Date { year: 2026, month: 12, day: 1 }).expect("tick");
        let d = e.status().tunnel.expect("t");
        assert_eq!((d.bytes_up, d.bytes_down, d.month_bytes), (109, 51, 0));
        assert!(e.status().month_saved.is_empty());
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_real_proxy_mode_engine_has_no_tunnel_even_when_paired() {
        let t = LinkTable::new(Config::default());
        if t.refresh().is_err() || t.links().is_empty() {
            eprintln!("skipped: no network link that LinkFuse would use on this machine");
            return;
        }
        let dir = tmp_dir("proxy-real");
        let mut cfg =
            Config::from_toml("[proxy]\nsocks_listen = \"127.0.0.1:0\"\nhttp_listen = \"127.0.0.1:0\"").expect("valid");
        cfg.tunnel = paired(TunnelMode::All, &[]);
        let opts = crate::EngineOptions { tunnel_key_path: Some(key_in(&dir)), ..crate::EngineOptions::default() };
        let mut e = Engine::start(cfg.clone(), "test".into(), opts).await.expect("start");
        assert!(e.status().tunnel.is_none());
        assert_eq!(e.set_tunnel_rules(&cfg.tunnel).await, TunnelChange::Applied, "never RestartNeeded in proxy mode");
        assert_eq!(e.restart_tunnel(&cfg.tunnel).await, TunnelChange::Applied);
        assert!(e.status().tunnel.is_none());
        e.stop("test");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_come_from_the_effective_mode_at_start() {
        let dir = tmp_dir("effective");
        let key = key_in(&dir);
        let cfg = paired(TunnelMode::OnlyListed, &["a.com"]);
        let (setup, _) = prepare(&cfg, true, &confirmed(&cfg), Some(&key), Arc::default());
        let setup = setup.expect("setup");
        assert_eq!(setup.rules.get().mode(), TunnelMode::OnlyListed);
        assert!(setup.rules.get().wants_tunnel(None, Some("a.com")));
        assert!(!setup.rules.get().wants_tunnel(None, Some("b.com")));
        let mut unpaired = paired(TunnelMode::All, &[]);
        unpaired.server_key = None;
        assert_eq!(rules_for(&unpaired, &BondingConfig::default(), &GamesConfig::default()).mode(), TunnelMode::Off);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- the pairing record (0.7, spec item 11) ----

    #[tokio::test]
    async fn a_missing_record_keeps_the_tunnel_off_with_its_text() {
        let dir = tmp_dir("record-missing");
        let key = key_in(&dir);
        let cfg = paired(TunnelMode::All, &[]);
        // At start: no tunnel (fail-open), and the warning says what to do. No config file
        // to keep a record for counts as missing too.
        for record in [no_record(), RecordSource { config: None, ..no_record() }] {
            let (setup, why) = prepare(&cfg, true, &record, Some(&key), Arc::default());
            assert!(setup.is_none(), "no tunnel");
            let why = why.expect("a warning");
            assert!(why.contains(MISSING_TEXT), "{why}");
        }
        // No store at all (as with the default options): no tunnel either.
        let (setup, why) = prepare(&cfg, true, &RecordSource::default(), Some(&key), Arc::default());
        assert!(setup.is_none() && why.is_some());

        // Paired while running without the tunnel: a restart wouldn't start it, so none.
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        e.system = true;
        e.tunnel.key_path = Some(key);
        e.tunnel.record = no_record();
        for change in [e.restart_tunnel(&cfg).await, e.set_tunnel_rules(&cfg).await] {
            assert_eq!(change, TunnelChange::Unavailable(MISSING_TEXT.into()));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_changed_record_keeps_the_tunnel_off_with_its_text() {
        let dir = tmp_dir("record-changed");
        let key = key_in(&dir);
        let b = paired(TunnelMode::All, &[]);
        let mut other = b.clone();
        other.server = Some("198.51.100.7:443".parse().expect("addr"));

        // At start: the config names another server than the record.
        let (setup, why) = prepare(&other, true, &confirmed(&b), Some(&key), Arc::default());
        assert!(setup.is_none(), "no tunnel");
        let why = why.expect("a warning");
        assert!(why.contains(CHANGED_TEXT), "{why}");

        // While running: the file now names another server, or another server key, without a
        // record for it. The client stops (fail-open) and none starts.
        let (mut e, fakes) = engine(&b, Some(key), tracker()).await;
        let counts = || (fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst));
        assert_eq!(e.restart_tunnel(&other).await, TunnelChange::Unavailable(CHANGED_TEXT.into()));
        assert_eq!(counts(), (1, 1));
        let mut other_key = b.clone();
        other_key.server_key = Some("CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=".into());
        assert_eq!(e.restart_tunnel(&other_key).await, TunnelChange::Unavailable(CHANGED_TEXT.into()));
        assert_eq!(e.set_tunnel_rules(&other_key).await, TunnelChange::Unavailable(CHANGED_TEXT.into()));
        assert_eq!(counts(), (1, 1), "no new client");
        assert_eq!(e.status().tunnel.expect("still shown").state, None);
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_record_for_another_settings_file_keeps_the_tunnel_off_with_its_text() {
        // This Windows user confirmed a pairing for their own settings file; the engine now
        // reads a copy elsewhere (APPDATA pointed at another folder) that has no record.
        const ME: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
        let dir = tmp_dir("record-other-file");
        let key = key_in(&dir);
        let cfg = paired(TunnelMode::All, &[]);
        let own = PathBuf::from(r"C:\LinkFuse-test\own\linkfuse.toml");
        let store = Arc::new(MemoryStore::for_user(ME));
        store.write(&own, &PairingRecord::from_config(&cfg).expect("pairing")).expect("write");
        let copy = PathBuf::from(r"C:\LinkFuse-test\copy\linkfuse.toml");
        let record = RecordSource { store: Some(store), config: Some(copy) };
        let (setup, why) = prepare(&cfg, true, &record, Some(&key), Arc::default());
        assert!(setup.is_none(), "no tunnel");
        let full = std::path::absolute(&own).expect("absolute");
        assert_eq!(why, Some(crate::pairing_record::other_file_text(&full)));

        // While running without the tunnel: no restart, the same text.
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        e.system = true;
        e.tunnel.key_path = Some(key);
        e.tunnel.record = record;
        for change in [e.restart_tunnel(&cfg).await, e.set_tunnel_rules(&cfg).await] {
            assert_eq!(change, TunnelChange::Unavailable(crate::pairing_record::other_file_text(&full)));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_unknown_windows_user_keeps_the_tunnel_off() {
        // `whoami` failed, and the config file has no record: LinkFuse can't tell whether the
        // settings were copied, so the tunnel stays off (fail closed), and the text says why.
        let dir = tmp_dir("record-unknown-user");
        let key = key_in(&dir);
        let cfg = paired(TunnelMode::All, &[]);
        let record = RecordSource { store: Some(Arc::new(MemoryStore::unknown_user())), ..no_record() };
        let (setup, why) = prepare(&cfg, true, &record, Some(&key), Arc::default());
        assert!(setup.is_none(), "no tunnel");
        let why = why.expect("a warning");
        // Pairing again can't help until the user is found, so the text doesn't say so.
        assert_eq!(why, crate::pairing_record::UNKNOWN_USER_ADVICE);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_start_warning_is_the_reason_itself_and_the_engine_keeps_it() {
        // `prepare` gives the reason as the window shows it, without the log's frame.
        let dir = tmp_dir("start-warning");
        let key = key_in(&dir);
        let (_, why) = prepare(&paired(TunnelMode::All, &[]), true, &no_record(), Some(&key), Arc::default());
        assert_eq!(why.as_deref(), Some(MISSING_TEXT));
        // The engine keeps it for the window and the tray; none without one.
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        assert_eq!(e.tunnel_warning(), None);
        e.tunnel.warning = why;
        assert_eq!(e.tunnel_warning(), Some(MISSING_TEXT));
        // A stop forgets it (the next start finds its own).
        e.stop_inner(false);
        assert_eq!(e.tunnel_warning(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store whose `read` waits until `open` is set, by a task on the test's own runtime. That
    /// task only runs while the runtime's one thread is free: a read on that thread waits in vain
    /// (up to 10 s, then fails).
    struct Gated {
        inner: MemoryStore,
        open: Arc<AtomicBool>,
    }

    impl PairingStore for Gated {
        fn read(&self, config: &Path) -> std::io::Result<Option<PairingRecord>> {
            for _ in 0..1000 {
                if self.open.load(Ordering::SeqCst) {
                    return self.inner.read(config);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(std::io::Error::other("read on the runtime's own thread"))
        }
        fn write(&self, config: &Path, record: &PairingRecord) -> std::io::Result<()> {
            self.inner.write(config, record)
        }
        fn other_file(&self, config: &Path) -> std::io::Result<Option<PathBuf>> {
            self.inner.other_file(config)
        }
    }

    /// A task on the current runtime that opens `gate` as soon as the runtime's thread is free.
    fn open_later(gate: &Arc<AtomicBool>) {
        gate.store(false, Ordering::SeqCst);
        let gate = Arc::clone(gate);
        tokio::spawn(async move { gate.store(true, Ordering::SeqCst) });
    }

    #[tokio::test]
    async fn the_pairing_check_never_blocks_the_runtime() {
        // The record is read from the registry, and the first check runs `whoami`: blocking work
        // that must not hold up the engine's runtime (audit 4, I4). This runtime has one thread.
        let dir = tmp_dir("off-runtime");
        let key = key_in(&dir);
        let cfg = paired(TunnelMode::All, &[]);
        let gate = Arc::new(AtomicBool::new(false));
        let store = Gated { inner: MemoryStore::new(), open: Arc::clone(&gate) };
        let record = RecordSource { store: Some(Arc::new(store)), ..no_record() };
        confirm(&record, &cfg);

        // At start.
        open_later(&gate);
        let (setup, why) = prepare_off_runtime(&cfg, true, &record, Some(&key), Arc::default()).await;
        assert!(why.is_none(), "{why:?}");
        assert!(setup.expect("a tunnel").params.is_some());

        // A live pairing change: the client is replaced.
        let (mut e, fakes) = engine(&cfg, Some(key.clone()), tracker()).await;
        e.tunnel.record = record.clone();
        let mut moved = cfg.clone();
        moved.server = Some("203.0.113.10:8443".parse().expect("addr"));
        confirm(&record, &moved);
        open_later(&gate);
        assert_eq!(e.restart_tunnel(&moved).await, TunnelChange::Applied);
        assert_eq!(fakes.started.load(Ordering::SeqCst), 2);
        drop(e);

        // Paired while running without the tunnel: the check that asks for a restart.
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        e.system = true;
        e.tunnel.key_path = Some(key.clone());
        e.tunnel.record = record.clone();
        open_later(&gate);
        assert_eq!(e.set_tunnel_rules(&moved).await, TunnelChange::RestartNeeded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_start_warning_is_the_record_or_key_reason_else_why_whole_system_mode_refused_it() {
        assert_eq!(start_warning(Some("a".into()), Some("b")), Some("a".to_string()));
        assert_eq!(start_warning(None, Some("b")), Some("b".to_string()));
        assert_eq!(start_warning(None, None), None);
    }

    #[tokio::test]
    async fn a_confirmed_record_starts_the_tunnel() {
        let dir = tmp_dir("record-confirmed");
        let key = key_in(&dir);
        let cfg = paired(TunnelMode::All, &[]);
        // The record was written from `server pair 203.0.113.9` (the default port); the file
        // spells the port out. The same pairing.
        let record = no_record();
        let written = PairingRecord {
            server: linkfuse_core::config::parse_tunnel_server("203.0.113.9").expect("addr"),
            server_key: PublicKey::from_base64(SERVER_KEY).expect("key"),
        };
        record.store.as_ref().expect("store").write(record.config.as_deref().expect("file"), &written).expect("write");
        let (setup, why) = prepare(&cfg, true, &record, Some(&key), Arc::default());
        assert!(why.is_none(), "{why:?}");
        assert!(setup.expect("a tunnel").params.is_some(), "a client");

        // Paired while running without the tunnel: a restart starts it.
        let mut e = Engine::bare(Arc::new(LinkTable::new(Config::default())), tracker());
        e.system = true;
        e.tunnel.key_path = Some(key.clone());
        e.tunnel.record = record;
        assert_eq!(e.restart_tunnel(&cfg).await, TunnelChange::RestartNeeded);
        drop(e);

        // Paired again with another server (the record is written first): a new client.
        let (mut e, fakes) = engine(&cfg, Some(key), tracker()).await;
        let mut moved = cfg.clone();
        moved.server = Some("203.0.113.10:8443".parse().expect("addr"));
        confirm(&e.tunnel.record, &moved);
        assert_eq!(e.restart_tunnel(&moved).await, TunnelChange::Applied);
        assert_eq!((fakes.started.load(Ordering::SeqCst), fakes.stopped.load(Ordering::SeqCst)), (2, 1));
        assert_eq!(e.status().tunnel.map(|t| t.server), moved.server);
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
