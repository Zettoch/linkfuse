//! LinkFuse engine: everything needed to run LinkFuse, shared by the CLI and the GUI.
//!
//! [`Engine::start`] discovers links, restores today's data usage, starts the background tasks
//! (health checks, automatic weights, public-IP checks, usage saving), the local proxies and,
//! optionally, whole-system mode. [`Engine::stop`] saves usage, removes the routes and virtual
//! adapter, and stops every task and listener, so it can be started again in the same process.
#![forbid(unsafe_code)]

pub mod crash;
pub mod format;
mod game_routes;
mod host_notes;
pub mod logfile;
#[cfg(windows)]
mod netsetup;
pub mod pairing;
pub mod pairing_record;
pub mod paths;
pub mod settings;
pub mod tunnel;
pub mod tunnel_key;

pub use linkfuse_tun::tunnel::{Features, TunnelState};
pub use tunnel::{TunnelChange, TunnelStatus};

use anyhow::{Context, Result, bail};
use linkfuse_core::backup::{BackupEpisode, BackupEvent};
use linkfuse_core::config::{Ipv6Mode, SystemConfig};
use linkfuse_core::{CapMove, Config, LinkSnapshot, LinkTable, clock, health, publicip, rates, usage};
use linkfuse_proxy::{Protocol, ProxyCtx, bind_and_spawn};
use linkfuse_tun::strong_host::{self, HostNotes, Notice, StrongHost};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

/// The window's log filter, and the console program's when `RUST_LOG` isn't set (the window doesn't
/// use that variable). ipstack, the TCP/IP stack under whole-system mode, reports harmless races (a
/// late packet for a connection that has just closed) as warnings and errors. They mean nothing to
/// users, so they stay out of the log unless `RUST_LOG` asks the console program for them, for
/// example `RUST_LOG=info,ipstack=debug`.
pub const DEFAULT_LOG_FILTER: &str = "info,ipstack=off";

/// Options that aren't part of the config file. The default uses no files at all (for tests);
/// the apps use [`EngineOptions::with_user_files`].
#[derive(Clone, Default)]
pub struct EngineOptions {
    /// Whole-system mode (virtual adapter; needs administrator rights).
    pub system: bool,
    /// `usage.toml`: today's data use, restored at start and saved every 5 s. `None`: not kept.
    pub usage_path: Option<PathBuf>,
    /// `usage-history.toml`: data use of earlier days. `None`: not kept.
    pub history_path: Option<PathBuf>,
    /// The config file that caps which followed a phone are saved in. `None`: not saved.
    pub config_path: Option<PathBuf>,
    /// `tunnel-key.bin`: this PC's tunnel key, read (never created) when whole-system mode
    /// starts paired. `None`: no tunnel.
    pub tunnel_key_path: Option<PathBuf>,
    /// Where the pairing record for `config_path` is read, each time the tunnel starts (see
    /// [`pairing_record`]). `None`: no tunnel.
    pub pairing: Option<Arc<dyn pairing_record::PairingStore>>,
    /// `game-routes.toml`: the routes learned for games set to "auto", read when whole-system
    /// mode starts with the tunnel. `None`: not kept (games go direct until measured).
    pub game_routes_path: Option<PathBuf>,
    /// Where whole-system mode notes the adapter settings it turned off (see
    /// [`linkfuse_tun::strong_host`]). `None`: not kept for after a crash.
    pub host_notes: Option<Arc<dyn HostNotes>>,
}

impl std::fmt::Debug for EngineOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineOptions")
            .field("system", &self.system)
            .field("usage_path", &self.usage_path)
            .field("history_path", &self.history_path)
            .field("config_path", &self.config_path)
            .field("tunnel_key_path", &self.tunnel_key_path)
            .field("pairing", &self.pairing.as_ref().map(|_| "..."))
            .field("game_routes_path", &self.game_routes_path)
            .field("host_notes", &self.host_notes.as_ref().map(|_| "..."))
            .finish()
    }
}

impl EngineOptions {
    /// The user's own files (see [`paths`]). Caps that follow a phone are saved in the file the
    /// config was loaded from (none with the built-in defaults). The pairing record is read
    /// from the registry (Windows only).
    pub fn with_user_files(system: bool, source: &ConfigSource) -> EngineOptions {
        EngineOptions {
            system,
            usage_path: paths::usage_path(),
            history_path: paths::usage_history_path(),
            config_path: source.path.clone(),
            tunnel_key_path: paths::tunnel_key_path(),
            pairing: user_pairing_store(),
            game_routes_path: paths::game_routes_path(),
            #[cfg(windows)]
            host_notes: Some(Arc::new(host_notes::RegistryNotes)),
            #[cfg(not(windows))]
            host_notes: None,
        }
    }
}

/// The pairing records the apps use: in the registry on Windows, none elsewhere. One store for
/// the whole program, so its Windows user, once found, is asked for only once (each engine
/// start used to ask again).
pub fn user_pairing_store() -> Option<Arc<dyn pairing_record::PairingStore>> {
    #[cfg(windows)]
    {
        static STORE: std::sync::OnceLock<Arc<pairing_record::RegistryStore>> = std::sync::OnceLock::new();
        let store: Arc<dyn pairing_record::PairingStore> = STORE.get_or_init(Arc::default).clone();
        Some(store)
    }
    #[cfg(not(windows))]
    None
}

/// The pairing records as [`user_pairing_store`] has them, but the Windows user comes from
/// `lookup` (`None`: not known, which fails closed). For the window: it asks `whoami` on a thread
/// of its own, so the store never runs it on the window's thread.
pub fn user_pairing_store_with(
    lookup: impl Fn() -> Option<String> + Send + Sync + 'static,
) -> Option<Arc<dyn pairing_record::PairingStore>> {
    #[cfg(windows)]
    return Some(Arc::new(pairing_record::RegistryStore::with_lookup(lookup)));
    #[cfg(not(windows))]
    {
        drop(lookup);
        None
    }
}

/// Where the config came from: a file, or the built-in defaults. Shown as the path, or as
/// "built-in defaults".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigSource {
    /// The file; `None` for the built-in defaults.
    pub path: Option<PathBuf>,
}

impl std::fmt::Display for ConfigSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.path {
            Some(p) => write!(f, "{}", p.display()),
            None => f.write_str("built-in defaults"),
        }
    }
}

/// A running LinkFuse.
pub struct Engine {
    table: Arc<LinkTable>,
    config: Config,
    source: String,
    system: bool,
    listening: Vec<String>,
    /// Knows which day the data use counters belong to; finishes the day on stop.
    tracker: Arc<usage::Tracker>,
    /// Caps that followed a phone to a new name and were saved, for the window to announce.
    cap_moves: Arc<Mutex<Vec<CapMove>>>,
    /// Background tasks and proxy listeners, by name; aborted on stop. Each runs as long as
    /// LinkFuse does, so one that has ended has failed (see [`Engine::stopped_task`]).
    tasks: Vec<(&'static str, JoinHandle<()>)>,
    /// The tunnel's rules and client (whole-system mode, paired); see [`tunnel`].
    tunnel: tunnel::TunnelPart,
    /// What to tell the user about the adapters' settings (see [`EngineStatus::host_notice`]).
    host_notice: Notice,
    /// The same about apps that can go around LinkFuse.
    inside_notice: Notice,
    #[cfg(windows)]
    system_mode: Option<linkfuse_tun::SystemMode>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").field("system", &self.system).field("listening", &self.listening).finish_non_exhaustive()
    }
}

/// A point-in-time view for displays.
#[derive(Debug, Clone)]
pub struct EngineStatus {
    pub links: Vec<LinkSnapshot>,
    pub game_link: Option<usize>,
    /// A daily cap's adapter is missing and a phone without a cap is connected, but which phone
    /// has which cap isn't clear: what to tell the user.
    pub cap_unclear: Option<String>,
    /// An adapter has (or had, before whole-system mode turned it off) a Windows setting that sends
    /// connections out over the wrong adapter, or apps can go around LinkFuse although they
    /// shouldn't: what to tell the user.
    pub host_notice: Option<String>,
    /// Data use of this month's finished days, per connection name, from the history file
    /// (today's use is in `links`). Names are spelled as in the history file, which may differ in
    /// case from an adapter's name now: match them without regard to case.
    pub month_saved: BTreeMap<String, u64>,
    /// "backup" mode: the backup (a link with a cap) is in use now, since when and why.
    pub backup: Option<BackupEpisode>,
    /// The tunnel, whenever whole-system mode runs with it set up (paired with a usable key at
    /// start), also while the mode is Off (then its `state` is `None`). `None` in proxy mode and
    /// when whole-system mode runs without the tunnel.
    pub tunnel: Option<TunnelStatus>,
}

/// Another LinkFuse already has the virtual adapter.
#[derive(Debug)]
pub struct AlreadyRunning;

impl std::fmt::Display for AlreadyRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkFuse is already running")
    }
}
impl std::error::Error for AlreadyRunning {}

/// A proxy port is taken (by another LinkFuse or another program).
#[derive(Debug)]
pub struct PortInUse(pub SocketAddr);

impl std::fmt::Display for PortInUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "port {} is already in use (by another LinkFuse, or another program)", self.0)
    }
}
impl std::error::Error for PortInUse {}

/// Start failures that need a specific hint for the user (each app words it its own way).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    AlreadyRunning,
    NeedsAdmin,
    PortInUse(SocketAddr),
    Other,
}

/// Classify an error returned by [`Engine::start`].
pub fn problem(err: &anyhow::Error) -> Problem {
    for cause in err.chain() {
        if cause.is::<AlreadyRunning>() {
            return Problem::AlreadyRunning;
        }
        if let Some(PortInUse(addr)) = cause.downcast_ref::<PortInUse>() {
            return Problem::PortInUse(*addr);
        }
        if matches!(cause.downcast_ref::<linkfuse_tun::SystemError>(), Some(linkfuse_tun::SystemError::NotElevated)) {
            return Problem::NeedsAdmin;
        }
    }
    Problem::Other
}

impl Engine {
    /// Start LinkFuse. Must be called inside a tokio runtime.
    pub async fn start(config: Config, source: String, opts: EngineOptions) -> Result<Engine> {
        let EngineOptions {
            system, usage_path, history_path, config_path, tunnel_key_path, pairing, game_routes_path,
            host_notes,
        } = opts;
        config.validate()?;
        #[cfg(windows)]
        if system && another_instance_running() {
            return Err(AlreadyRunning.into());
        }
        let table = Arc::new(LinkTable::new(config.clone()));
        // Before discovery, so links pick up today's usage at once. An older day in usage.toml
        // goes to the history file.
        let tracker = Arc::new(usage::Tracker::start(&table, clock::today(), usage_path, history_path));
        table.refresh().context("listing network adapters")?;
        if table.links().is_empty() {
            bail!("no usable internet connection found. Run `linkfuse list --all` to see why.");
        }

        // From here on, anything started is owned by `engine`, so an error below stops it again.
        let mut engine = Engine {
            table: Arc::clone(&table),
            config: config.clone(),
            source,
            system,
            listening: Vec::new(),
            tracker: Arc::clone(&tracker),
            cap_moves: Arc::default(),
            tasks: Vec::new(),
            tunnel: tunnel::TunnelPart::default(),
            host_notice: Notice::default(),
            inside_notice: Notice::default(),
            #[cfg(windows)]
            system_mode: None,
        };
        // Runs even without files: it also starts a new day at midnight.
        engine.tasks.push(("saving data use", usage::spawn(Arc::clone(&table), Arc::clone(&tracker))));
        let record = tunnel::RecordSource { store: pairing, config: config_path.clone() };
        let cap_saver = spawn_cap_saver(Arc::clone(&table), config_path, tracker, Arc::clone(&engine.cap_moves));
        engine.tasks.push(("saving moved data caps", cap_saver));
        engine.tasks.push(("checking the connections", health::spawn(Arc::clone(&table))));
        engine.tasks.push(("measuring speeds", rates::spawn(Arc::clone(&table))));
        if let Some(t) = publicip::spawn(Arc::clone(&table)) {
            engine.tasks.push(("checking public IPs", t));
        }

        let ctx = Arc::new(ProxyCtx::from_table(Arc::clone(&table)));
        let proxies = [
            (config.proxy.socks_addr()?, Protocol::Socks5, "SOCKS5", "the SOCKS5 proxy"),
            (config.proxy.http_addr()?, Protocol::Http, "HTTP", "the HTTP proxy"),
        ];
        for (addr, proto, label, task_name) in proxies {
            let Some(addr) = addr else { continue };
            match bind_and_spawn(addr, proto, Arc::clone(&ctx)).await {
                Ok((local, task)) => {
                    engine.tasks.push((task_name, task));
                    engine.listening.push(format!("{label} {local}"));
                }
                Err(e) => {
                    engine.stop_inner(false);
                    if e.kind() == std::io::ErrorKind::AddrInUse {
                        return Err(PortInUse(addr).into());
                    }
                    return Err(anyhow::Error::new(e)).with_context(|| format!("starting the {label} proxy on {addr}"));
                }
            }
        }

        // The key file and the pairing record are read again at every start. The server and
        // rules come from `config`, the settings this start was given. The window reads the
        // file again for every start (its watchdog's too), so a restart there picks up a new
        // pairing. The CLI's watchdog restarts with the settings read at launch: there only a
        // new key (or record) is picked up. Off the runtime's threads: it reads the registry and
        // may run `whoami`.
        let day_bytes = engine.tracker.tunnel_counter();
        let (setup, why) =
            tunnel::prepare_off_runtime(&config.tunnel, system, &record, tunnel_key_path.as_deref(), day_bytes).await;
        if let Some(why) = &why {
            tracing::warn!("the tunnel can't start: {why}. Running without the tunnel");
        }
        let mut setup = setup;
        // Bonding, games, priority and the learned game routes (a small file, read at once).
        let traffic = setup.as_mut().map(|s| {
            let routes = tunnel::load_game_routes(game_routes_path.as_deref());
            tunnel::with_traffic(s, &config, &table, routes, game_routes_path)
        });
        let rules = setup.as_ref().map(|s| Arc::clone(&s.rules));
        #[cfg(not(windows))]
        drop((setup, rules, why, traffic));
        if system {
            #[cfg(windows)]
            match linkfuse_tun::start(Arc::clone(&table), setup, host_notes).await {
                Ok(s) => {
                    engine.host_notice = s.host_notice();
                    engine.inside_notice = s.inside_notice();
                    // No slot when whole-system mode refused the tunnel (warned; kept, so a live
                    // edit doesn't restart for nothing). The key path and the record also
                    // without it: a live pairing checks both before asking for a restart.
                    let slot = s.tunnel();
                    let (rules, traffic) = if slot.is_some() { (rules, traffic) } else { (None, None) };
                    let refused = s.tunnel_refused().map(str::to_string);
                    // Kept for the window and the tray, which show why.
                    let warning = tunnel::start_warning(why, refused.as_deref());
                    engine.tunnel = tunnel::TunnelPart {
                        rules,
                        slot,
                        key_path: tunnel_key_path,
                        record,
                        refused,
                        warning,
                        traffic,
                    };
                    // Learns the faster route of each running "auto" game (with the tunnel only).
                    if let Some(task) = game_routes::start(&table, &engine.tunnel, s.game_destinations()) {
                        engine.tasks.push(("measuring game routes", task));
                    }
                    engine.system_mode = Some(s);
                }
                Err(e) => {
                    engine.stop_inner(false);
                    let e = netsetup::explain(e, netsetup::start_type);
                    return Err(anyhow::Error::new(e)).context("starting whole-system mode");
                }
            }
            #[cfg(not(windows))]
            {
                drop(host_notes);
                engine.stop_inner(false);
                bail!("whole-system mode is only available on Windows");
            }
        } else {
            // Proxy mode can't change the adapters' settings, only say that they do harm.
            let host = StrongHost::warning_only();
            engine.host_notice = host.notice();
            let host = Arc::new(Mutex::new(host));
            strong_host::check_now(&table, &host);
            engine.tasks.push(("checking the adapters' settings", tokio::spawn(strong_host::watch(Arc::clone(&table), host))));
        }
        tracing::info!(
            listening = ?engine.listening,
            links = table.links().len(),
            config = %engine.source,
            system,
            "LinkFuse running"
        );
        Ok(engine)
    }

    pub fn status(&self) -> EngineStatus {
        // In one step, so a day finishing now can't show a reset counter with the old month.
        let (links, month_saved) = self.tracker.month_saved_with(|| self.table.snapshot());
        EngineStatus {
            links,
            game_link: self.table.game_link(),
            cap_unclear: self.table.cap_unclear(),
            host_notice: self.host_notice(),
            month_saved,
            backup: self.table.backup_episode(),
            tunnel: self.tunnel.status(&self.tracker, self.config.tunnel.server),
        }
    }

    /// Daily caps that followed a phone to a new adapter name since the last call; already in
    /// effect and saved in the config file (for the window to tell the user).
    pub fn take_cap_moves(&self) -> Vec<CapMove> {
        std::mem::take(&mut *self.cap_moves.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Backup episodes started or ended since the last call (for the window to announce).
    pub fn take_backup_events(&self) -> Vec<BackupEvent> {
        self.table.take_backup_events()
    }

    pub fn table(&self) -> &Arc<LinkTable> {
        &self.table
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    /// See [`EngineStatus::host_notice`].
    pub fn host_notice(&self) -> Option<String> {
        joined([self.host_notice.get(), self.inside_notice.get()])
    }
    /// `system.keep_apps_inside` and `system.outside_apps`, applied at once in whole-system mode;
    /// in proxy mode only kept. Checked as the settings file checks them: `Err` says what is
    /// wrong, and then nothing changes. Returns when Windows' filters have changed.
    pub async fn set_keep_inside(&mut self, on: bool, apps: &[String]) -> Result<(), String> {
        let wanted = SystemConfig { keep_apps_inside: on, outside_apps: apps.to_vec(), ..self.config.system.clone() };
        self.config.system = wanted.normalized()?;
        #[cfg(windows)]
        if let Some(keep) = self.system_mode.as_ref().map(linkfuse_tun::SystemMode::keep_inside) {
            let choice = (&self.config.system).into();
            let change = linkfuse_tun::keep_inside::set_choice(&keep, choice);
            change.await.map_err(|e| format!("changing which apps may go around LinkFuse failed: {e}"))?;
        }
        Ok(())
    }
    /// Where the config came from (a path, or "built-in defaults").
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn system(&self) -> bool {
        self.system
    }
    /// The proxies' addresses, e.g. "SOCKS5 127.0.0.1:1080".
    pub fn listening(&self) -> &[String] {
        &self.listening
    }

    /// Save today's usage now. If the day has changed since the last save (a stop just after
    /// midnight), the old day goes to the history first and the counters start again from zero.
    pub fn save_usage(&self) {
        match self.tracker.tick(&self.table, clock::today()) {
            Ok(()) => tracing::info!("data usage saved"),
            Err(e) => tracing::warn!(error = %e, "could not save data usage"),
        }
    }

    /// Stop everything: save usage, remove routes and the virtual adapter, stop background tasks
    /// and close the proxy listeners. Blocks until Windows has removed the adapter (normally well
    /// under a second), so LinkFuse can start again right away.
    pub fn stop(mut self, reason: &str) {
        tracing::info!(reason, "stopping LinkFuse");
        #[cfg(windows)]
        let had_adapter = self.system_mode.is_some();
        self.stop_inner(true);
        // Windows removes the virtual adapter a moment after LinkFuse lets go of it (once the
        // stopped tasks have let go too). Starting again before that would find the adapter and
        // take it for another LinkFuse, so wait until it's gone.
        #[cfg(windows)]
        if had_adapter {
            let started = Instant::now();
            if wait_until(ADAPTER_REMOVAL_LIMIT, || !another_instance_running()) {
                tracing::info!(ms = started.elapsed().as_millis() as u64, "virtual adapter removed");
            } else {
                tracing::warn!(
                    "the virtual adapter was still there {} s after stopping",
                    ADAPTER_REMOVAL_LIMIT.as_secs()
                );
            }
        }
        tracing::info!("LinkFuse stopped cleanly");
    }

    fn stop_inner(&mut self, save: bool) {
        if save {
            self.save_usage();
        }
        // The tunnel client first, at once: dropping it aborts its task (the slot itself may
        // live on for a moment in tasks that are being aborted).
        if let Some(slot) = &self.tunnel.slot {
            slot.clear();
        }
        self.tunnel = tunnel::TunnelPart::default();
        #[cfg(windows)]
        drop(self.system_mode.take()); // removes the routes, then the virtual adapter
        for (_, t) in self.tasks.drain(..) {
            t.abort();
        }
    }

    /// A part of LinkFuse that should run as long as it does, but has ended (it panicked, or
    /// the virtual adapter stopped answering): its name. Checked by the watchdog in the window
    /// and the console app (see [`Watchdog`]).
    pub fn stopped_task(&self) -> Option<&'static str> {
        if let Some((name, _)) = self.tasks.iter().find(|(_, t)| t.is_finished()) {
            return Some(name);
        }
        #[cfg(windows)]
        if let Some(name) = self.system_mode.as_ref().and_then(linkfuse_tun::SystemMode::stopped_task) {
            return Some(name);
        }
        None
    }

    /// An engine with nothing running and no files, for tests: proxy mode, the table's config.
    #[cfg(test)]
    fn bare(table: Arc<LinkTable>, tracker: usage::Tracker) -> Engine {
        Engine {
            config: table.config().clone(),
            table,
            source: "test".into(),
            system: false,
            listening: Vec::new(),
            tracker: Arc::new(tracker),
            cap_moves: Arc::default(),
            tasks: Vec::new(),
            tunnel: tunnel::TunnelPart::default(),
            host_notice: Notice::default(),
            inside_notice: Notice::default(),
            #[cfg(windows)]
            system_mode: None,
        }
    }

    /// Add a task that panics at once, as a stand-in for a failing part (tests only).
    #[cfg(test)]
    fn add_failing_task(&mut self) {
        self.tasks.push(("a test task", tokio::spawn(async { panic!("a test task failed on purpose") })));
    }
}

/// What there is to tell the user, in one text.
fn joined(notices: [Option<String>; 2]) -> Option<String> {
    let texts: Vec<String> = notices.into_iter().flatten().collect();
    (!texts.is_empty()).then(|| texts.join(" "))
}

/// How long after an automatic restart a second failure stops LinkFuse instead of restarting it
/// again (no restart loop).
pub const RESTART_WINDOW: Duration = Duration::from_secs(10 * 60);

/// What to do when a part of LinkFuse has stopped (see [`Engine::stopped_task`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Restart LinkFuse once.
    Restart,
    /// It failed again soon after a restart: stop and tell the user.
    GiveUp,
}

/// Restarts LinkFuse once when a part of it stops, and gives up on a second failure within
/// [`RESTART_WINDOW`].
#[derive(Debug, Default)]
pub struct Watchdog {
    last_restart: Option<Instant>,
}

impl Watchdog {
    pub fn failed(&mut self, now: Instant) -> Verdict {
        if self.last_restart.is_some_and(|t| now.saturating_duration_since(t) < RESTART_WINDOW) {
            Verdict::GiveUp
        } else {
            self.last_restart = Some(now);
            Verdict::Restart
        }
    }
}

impl Drop for Engine {
    /// Safety net: if an `Engine` is dropped without `stop`, still remove routes/adapter and stop
    /// tasks (usage was saved within the last 5 s by the background task).
    fn drop(&mut self) {
        self.stop_inner(false);
    }
}

/// Once a second, save caps that followed a phone to its new adapter name (see
/// [`apply_cap_move`]), then hand them to the window.
fn spawn_cap_saver(
    table: Arc<LinkTable>,
    config_path: Option<PathBuf>,
    tracker: Arc<usage::Tracker>,
    moved: Arc<Mutex<Vec<CapMove>>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let moves = table.take_cap_moves();
            if moves.is_empty() {
                continue;
            }
            for m in &moves {
                apply_cap_move(config_path.as_deref(), &tracker, m);
            }
            moved.lock().unwrap_or_else(PoisonError::into_inner).extend(moves);
        }
    })
}

/// Save a cap that followed a phone under the phone's new name: in the config file at
/// `config_path` (so it stays after a restart and the Settings screen shows it; without a file
/// there are no caps to save), and in the data use history (so earlier days count for the new
/// name). A failure is logged; one doesn't stop the other.
fn apply_cap_move(config_path: Option<&Path>, tracker: &usage::Tracker, m: &CapMove) {
    if let Some(path) = config_path {
        match settings::move_cap(path, &m.from, &m.to) {
            Ok(true) => tracing::info!(from = %m.from, to = %m.to, "the cap's new name is saved in the settings"),
            Ok(false) => {}
            Err(e) => tracing::warn!(from = %m.from, to = %m.to, "could not save the cap's new name: {e:#}"),
        }
    }
    if let Err(e) = tracker.rename(&m.from, &m.to) {
        tracing::warn!(from = %m.from, to = %m.to, error = %e, "could not move the data use history to the new name");
    }
}

/// How long [`Engine::stop`] waits for Windows to remove the virtual adapter.
#[cfg(windows)]
const ADAPTER_REMOVAL_LIMIT: Duration = Duration::from_secs(10);

/// Check `done` every 50 ms until it is true (returns true) or `limit` has passed (returns false).
#[cfg_attr(not(windows), allow(dead_code))]
fn wait_until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether a LinkFuse virtual adapter already exists (another instance is in system mode).
#[cfg(windows)]
fn another_instance_running() -> bool {
    linkfuse_core::iface::list()
        .map(|all| all.iter().any(|i| i.name.eq_ignore_ascii_case(linkfuse_tun::ADAPTER_NAME)))
        .unwrap_or(false)
}

/// One line describing system mode, for headers and status displays.
pub fn mode_text(cfg: &Config, system: bool) -> &'static str {
    match (system, cfg.system.ipv6) {
        (false, _) => "Proxy mode: apps set to use the local proxy go through LinkFuse",
        (true, Ipv6Mode::Block) => "System mode: ON - every app's traffic goes through LinkFuse (IPv6 refused, apps use IPv4)",
        (true, Ipv6Mode::Pass) => "System mode: ON - every app's IPv4 traffic goes through LinkFuse (IPv6 bypasses it)",
        (true, Ipv6Mode::Route) => {
            "System mode: ON - every app's traffic goes through LinkFuse (IPv6 via links that have it)"
        }
    }
}

/// Load the config: an explicit path, else `%APPDATA%\LinkFuse\linkfuse.toml` if it exists, else
/// defaults. Returns the config, where it came from, and an optional note to show the user.
pub fn load_config(explicit: Option<PathBuf>) -> Result<(Config, ConfigSource, Option<String>)> {
    let path = explicit.or_else(|| paths::config_path().filter(|p| p.is_file()));
    let note = (PathBuf::from("linkfuse.toml").is_file() && path.as_deref() != Some(std::path::Path::new("linkfuse.toml")))
        .then(|| {
            format!(
                "note: ignoring ./linkfuse.toml in the current folder. Move it to {} or pass --config.",
                paths::config_path().map_or_else(|| "%APPDATA%\\LinkFuse\\".into(), |p| p.display().to_string())
            )
        });
    match path {
        Some(p) => {
            let cfg = Config::load(&p).with_context(|| format!("loading {}", p.display()))?;
            Ok((cfg, ConfigSource { path: Some(p) }, note))
        }
        None => Ok((Config::default(), ConfigSource::default(), note)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Proxy mode on ephemeral loopback ports: no admin rights needed.
    fn test_config() -> Config {
        Config::from_toml("[proxy]\nsocks_listen = \"127.0.0.1:0\"\nhttp_listen = \"127.0.0.1:0\"").expect("valid")
    }

    /// Starting the engine needs a network link LinkFuse would use. Machines without one, like
    /// the virtual machines GitHub Actions runs on (LinkFuse leaves Hyper-V adapters alone), skip
    /// the tests that start it, and say so.
    fn no_usable_link() -> bool {
        let t = LinkTable::new(Config::default());
        let none = t.refresh().is_err() || t.links().is_empty();
        if none {
            eprintln!("skipped: no network link that LinkFuse would use on this machine");
        }
        none
    }

    /// A fresh, empty folder for one test's files.
    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-engine-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn two_notices_show_together() {
        let some = |s: &str| Some(s.to_string());
        assert_eq!(joined([None, None]), None);
        assert_eq!(joined([some("One."), None]), some("One."));
        assert_eq!(joined([None, some("Two.")]), some("Two."));
        assert_eq!(joined([some("One."), some("Two.")]), some("One. Two."));
    }

    #[tokio::test]
    async fn set_keep_inside_checks_the_list() {
        let table = Arc::new(LinkTable::new(Config::default()));
        let mut e = Engine::bare(table, usage::Tracker::new(clock::today(), None, None));
        let vpn = r"C:\VPN\vpn.exe";
        assert_eq!(e.set_keep_inside(false, &["C:/VPN/vpn.exe".into(), vpn.into()]).await, Ok(()));
        assert_eq!((e.config().system.keep_apps_inside, e.config().system.outside_apps.as_slice()), (false, &[vpn.to_string()][..]));
        let why = e.set_keep_inside(true, &["vpn.exe".into()]).await.expect_err("refused");
        assert!(why.contains("system.outside_apps"), "{why}");
        assert_eq!((e.config().system.keep_apps_inside, e.config().system.outside_apps.len()), (false, 1), "nothing changed");
    }

    #[test]
    fn the_default_options_use_no_files() {
        let o = EngineOptions::default();
        assert!(!o.system && o.usage_path.is_none() && o.history_path.is_none() && o.config_path.is_none());
        assert!(o.tunnel_key_path.is_none(), "no tunnel key in tests");
        assert!(o.pairing.is_none(), "no pairing record in tests: the real registry is never read");
        assert!(o.host_notes.is_none(), "nor written");
        let dir = tmp_dir("options");
        let file = dir.join("linkfuse.toml");
        std::fs::write(&file, "").expect("write");
        let source = ConfigSource { path: Some(file.clone()) };
        assert_eq!(source.to_string(), file.display().to_string());
        assert_eq!(EngineOptions::with_user_files(true, &source).config_path, Some(file));
        // The apps (CLI `run` and the window) read the user's tunnel key from its fixed place.
        assert_eq!(EngineOptions::with_user_files(true, &source).tunnel_key_path, paths::tunnel_key_path());
        // A file named "built-in defaults" in the current folder is never taken for the config.
        let defaults = ConfigSource::default();
        assert_eq!(defaults.to_string(), "built-in defaults");
        assert!(EngineOptions::with_user_files(false, &defaults).config_path.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn start_stop_start_again_in_one_process() {
        if no_usable_link() {
            return;
        }
        // Files in a temp folder, never the user's own.
        let dir = tmp_dir("start-stop");
        let opts = EngineOptions {
            usage_path: Some(dir.join("usage.toml")),
            history_path: Some(dir.join("usage-history.toml")),
            ..EngineOptions::default()
        };
        let e = Engine::start(test_config(), "test".into(), opts.clone()).await.expect("start");
        assert_eq!(e.listening().len(), 2);
        let socks: std::net::SocketAddr = e.listening()[0].trim_start_matches("SOCKS5 ").parse().expect("addr");
        assert!(tokio::net::TcpStream::connect(socks).await.is_ok(), "proxy is listening");
        assert!(!e.status().links.is_empty());
        e.stop("test");
        assert!(dir.join("usage.toml").is_file(), "today's use is saved where the options say");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(tokio::net::TcpStream::connect(socks).await.is_err(), "listener closed after stop");
        // A second start in the same process works (nothing left behind).
        let e2 = Engine::start(test_config(), "test".into(), opts).await.expect("restart");
        e2.stop("test");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Needs the internet: `cargo test -p linkfuse-engine -- --ignored public_ips`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the internet"]
    async fn public_ips_are_known_within_seconds_of_starting() {
        let e = Engine::start(test_config(), "test".into(), EngineOptions::default()).await.expect("start");
        let started = std::time::Instant::now();
        loop {
            let links = e.status().links;
            let up: Vec<_> = links.iter().filter(|l| l.up).collect();
            if !up.is_empty() && up.iter().all(|l| l.public_ip.is_some()) {
                let names: Vec<_> = up.iter().map(|l| l.name.as_str()).collect();
                println!("links up, with their public IP: {names:?}");
                break;
            }
            let known: Vec<_> = links.iter().map(|l| (l.name.as_str(), l.up, l.public_ip.is_some())).collect();
            assert!(started.elapsed() < Duration::from_secs(5), "not known after 5 s (name, up, known): {known:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!("public IPs of every link that is up known after {:?}", started.elapsed());
        e.stop("test");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_taken_port_is_a_clear_error() {
        if no_usable_link() {
            return; // the start fails earlier, before the port is tried
        }
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = taken.local_addr().expect("addr").port();
        let cfg = Config::from_toml(&format!("[proxy]\nsocks_listen = \"127.0.0.1:{port}\"\nhttp_listen = \"\"")).expect("valid");
        let err = Engine::start(cfg, "test".into(), EngineOptions::default()).await.expect_err("port in use");
        assert_eq!(problem(&err), Problem::PortInUse(format!("127.0.0.1:{port}").parse().expect("addr")));
        assert!(err.to_string().contains("already in use"), "{err:#}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_part_that_stops_is_noticed() {
        // An engine with one real background task and nothing else, so no network link is needed.
        let table = Arc::new(LinkTable::new(Config::default()));
        let mut e = Engine::bare(Arc::clone(&table), usage::Tracker::new(clock::today(), None, None));
        e.tasks.push(("measuring speeds", rates::spawn(table)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(e.stopped_task(), None, "everything runs");
        e.add_failing_task();
        let started = Instant::now();
        while e.stopped_task().is_none() {
            assert!(started.elapsed() < Duration::from_secs(5), "not noticed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(e.stopped_task(), Some("a test task"));
        e.stop("test");
    }

    #[test]
    fn a_stop_after_midnight_saves_the_old_day_to_the_history() {
        use linkfuse_core::LinkKind;
        use linkfuse_core::link::LinkAddrs;
        use linkfuse_core::usage_history;

        let dir = std::env::temp_dir().join(format!("linkfuse-engine-stop-day-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (usage_file, history_file) = (dir.join("usage.toml"), dir.join("usage-history.toml"));
        // The counters belong to yesterday: midnight has passed, but the 5 s task hasn't run yet.
        let yesterday = clock::today().add_days(-1);
        let table = Arc::new(LinkTable::new(Config::default()));
        let link = table.add_static("phone", LinkKind::Usb, LinkAddrs::default(), 1);
        link.add_down(8_000);
        let tracker = usage::Tracker::new(yesterday, Some(usage_file.clone()), Some(history_file.clone()));
        let e = Engine::bare(table, tracker);
        e.stop("test");

        let history = usage_history::load(&history_file).expect("history");
        assert_eq!(history.days.get(&yesterday).and_then(|d| d.get("phone")), Some(&8_000));
        let saved = usage::load(&usage_file).expect("usage.toml");
        assert_ne!(saved.date, yesterday.to_string(), "saved under the new day");
        assert!(saved.used.is_empty(), "nothing of yesterday under the new date: {saved:?}");
        assert_eq!(link.used_today(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const D: clock::Date = clock::Date { year: 2026, month: 11, day: 5 };

    fn names(items: &[(&str, u64)]) -> BTreeMap<String, u64> {
        items.iter().map(|(n, b)| (n.to_string(), *b)).collect()
    }

    #[test]
    fn a_cap_move_renames_the_config_key_and_the_history() {
        use linkfuse_core::usage_history;

        let dir = tmp_dir("cap-move");
        let (config, history) = (dir.join("linkfuse.toml"), dir.join("usage-history.toml"));
        let text = "# My settings\n\n[links.data_caps]\n# phone\n\"Ethernet 3\" = 1024 # mobile\n";
        std::fs::write(&config, text).expect("write");
        let day = D.add_days(-1);
        usage_history::append_day(&history, day, &names(&[("Ethernet 3", 100), ("Ethernet 4", 5)])).expect("append");
        usage_history::append_day(&history, D.add_days(-2), &names(&[("ETHERNET 3", 7)])).expect("append");
        let table = LinkTable::new(Config::default());
        let tracker = usage::Tracker::start(&table, D, None, Some(history.clone()));

        let m = CapMove { from: "Ethernet 3".into(), to: "Ethernet 4".into(), mib_per_day: 1024 };
        apply_cap_move(Some(&config), &tracker, &m);

        let text = std::fs::read_to_string(&config).expect("read");
        assert!(text.starts_with("# My settings"), "{text}");
        assert!(text.contains("[links.data_caps]\n# phone\n\"Ethernet 4\" = 1024 # mobile\n"), "comments kept:\n{text}");
        assert!(!text.contains("Ethernet 3"), "{text}");
        let h = usage_history::load(&history).expect("history");
        assert_eq!(h.days[&day], names(&[("Ethernet 4", 105)]), "moved and summed");
        assert_eq!(h.days[&D.add_days(-2)], names(&[("Ethernet 4", 7)]));
        assert_eq!(tracker.month_saved_with(|| ()).1, names(&[("Ethernet 4", 112)]), "the month follows");

        // Without a config file only the history changes.
        let back = CapMove { from: "Ethernet 4".into(), to: "Ethernet 5".into(), mib_per_day: 1024 };
        apply_cap_move(None, &tracker, &back);
        assert_eq!(std::fs::read_to_string(&config).expect("read"), text, "config untouched");
        assert_eq!(tracker.month_saved_with(|| ()).1, names(&[("Ethernet 5", 112)]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_status_carries_the_months_saved_use() {
        use linkfuse_core::usage_history;

        let dir = tmp_dir("status-month");
        let history = dir.join("usage-history.toml");
        usage_history::append_day(&history, D.add_days(-1), &names(&[("phone", 300)])).expect("append");
        usage_history::append_day(&history, D.add_days(-30), &names(&[("phone", 9)])).expect("append");
        let table = Arc::new(LinkTable::new(Config::default()));
        let tracker = usage::Tracker::start(&table, D, None, Some(history));
        let e = Engine::bare(table, tracker);
        assert_eq!(e.status().month_saved, names(&[("phone", 300)]), "only this month");
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_watchdog_restarts_once_then_gives_up() {
        let mut w = Watchdog::default();
        let t0 = Instant::now();
        assert_eq!(w.failed(t0), Verdict::Restart);
        assert_eq!(w.failed(t0 + Duration::from_secs(60)), Verdict::GiveUp, "again within 10 minutes");
        let later = t0 + RESTART_WINDOW + Duration::from_secs(1);
        assert_eq!(w.failed(later), Verdict::Restart, "a failure long after the last restart");
        assert_eq!(w.failed(later + Duration::from_secs(1)), Verdict::GiveUp);
    }

    #[test]
    fn waiting_ends_when_done_or_at_the_limit() {
        // Done at once: checked one time, and no sleep. (Counted, not timed: a slow PC can't fail it.)
        let mut checks = 0;
        assert!(wait_until(Duration::from_secs(5), || {
            checks += 1;
            true
        }));
        assert_eq!(checks, 1, "done at once: no waiting");
        let mut checks = 0;
        assert!(wait_until(Duration::from_secs(5), || {
            checks += 1;
            checks == 3
        }));
        assert_eq!(checks, 3);
        let start = Instant::now();
        assert!(!wait_until(Duration::from_millis(120), || false));
        assert!(start.elapsed() >= Duration::from_millis(120), "waits until the limit");
    }

    #[test]
    fn problems_are_found_anywhere_in_the_error_chain() {
        let wrapped = anyhow::Error::new(linkfuse_tun::SystemError::NotElevated).context("starting whole-system mode");
        assert_eq!(problem(&wrapped), Problem::NeedsAdmin);
        assert_eq!(problem(&anyhow::Error::new(AlreadyRunning)), Problem::AlreadyRunning);
        assert_eq!(problem(&anyhow::anyhow!("no usable internet connection found")), Problem::Other);
    }

    #[test]
    fn mode_texts() {
        let mut cfg = Config::default();
        assert!(mode_text(&cfg, false).starts_with("Proxy mode"));
        assert!(mode_text(&cfg, true).contains("IPv6 refused"));
        cfg.system.ipv6 = Ipv6Mode::Pass;
        assert!(mode_text(&cfg, true).contains("bypasses"));
        cfg.system.ipv6 = Ipv6Mode::Route;
        assert!(mode_text(&cfg, true).contains("links that have it"));
    }
}
