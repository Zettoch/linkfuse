//! Runs the engine on the tokio runtime and shares its state with the window.
//!
//! The window sends [`Command`]s; one controller task owns the [`Engine`], so start/stop never
//! overlap. State the window shows is kept in [`Shared`] behind a mutex and updated twice a second.

use crate::history::History;
use crate::notify::{Toasts, Watcher, episode_message};
use linkfuse_core::config::{BondingConfig, GamesConfig, TunnelConfig};
use linkfuse_core::game_routes::GameRoute;
use linkfuse_core::{CapMove, Config};
use linkfuse_engine::{
    Engine, EngineOptions, EngineStatus, Problem, TunnelChange, Verdict, Watchdog, load_config, problem,
};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const TICK: Duration = crate::history::SAMPLE_EVERY;

/// The notification that confirms notifications were switched on.
const NOTIFICATIONS_ON: &str = "Notifications are on. LinkFuse will tell you when a connection stops working, comes \
                                back, or reaches its daily data cap, and when the tunnel to your server is down.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Stopped,
    Starting,
    Running,
    Stopping,
}

/// Facts about the running engine that don't change while it runs.
#[derive(Debug, Clone)]
pub struct RunInfo {
    pub listening: Vec<String>,
    pub system: bool,
    pub config: Config,
    /// Whole-system mode refused the tunnel at start ([`Engine::tunnel_refused`]): no tunnel
    /// change asks for a restart while it runs.
    pub tunnel_refused: bool,
}

#[derive(Debug)]
pub struct Shared {
    pub phase: Phase,
    pub error: Option<String>,
    pub info: Option<RunInfo>,
    pub status: Option<EngineStatus>,
    pub history: History,
    /// Caps that followed a phone to a new name (already saved), for the Settings screen to
    /// take over so it doesn't write the old name back.
    pub cap_moves: Vec<CapMove>,
    /// Why the tunnel doesn't run, with what to do: found at start ([`Engine::tunnel_warning`]),
    /// or by the last tunnel change ([`TunnelChange::Unavailable`]). Cleared by the next change
    /// that works, and at each stop; replaced at each start.
    pub tunnel_problem: Option<String>,
    /// Why the last bonding and games change was not applied (the settings were saved). The
    /// Settings screen shows it. Cleared by the next change that works (the screen also sends
    /// the file's settings again when it reads the file), and at each stop (the next start
    /// reads the file).
    pub apply_error: Option<String>,
    /// The same for the last change of which apps may go around LinkFuse.
    pub inside_error: Option<String>,
    /// What was learned for the listed games set to Automatic (none for a game never
    /// measured), from the running engine.
    pub game_routes: Vec<GameRoute>,
    /// The listed games set to Automatic that ran but could not be measured.
    pub unanswered_games: Vec<String>,
}

impl Shared {
    /// Whole-system mode runs paired with a mode other than Off, but no tunnel client runs: it
    /// didn't start, or it was stopped (see `tunnel_problem` for why).
    pub fn tunnel_off(&self) -> bool {
        let wanted = self.info.as_ref().is_some_and(|i| {
            i.system && i.config.tunnel.effective_mode() != linkfuse_core::config::TunnelMode::Off
        });
        let client = self.status.as_ref().and_then(|s| s.tunnel.as_ref()).is_some_and(|t| t.state.is_some());
        self.phase == Phase::Running && wanted && !client
    }
}

impl Shared {
    /// Why saved settings were not applied, if any were refused.
    pub fn refused(&self) -> Option<String> {
        let whys: Vec<&str> = [&self.apply_error, &self.inside_error].into_iter().flatten().map(String::as_str).collect();
        (!whys.is_empty()).then(|| whys.join("; "))
    }
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            phase: Phase::Stopped,
            error: None,
            info: None,
            status: None,
            history: History::default(),
            cap_moves: Vec::new(),
            tunnel_problem: None,
            apply_error: None,
            inside_error: None,
            game_routes: Vec::new(),
            unanswered_games: Vec::new(),
        }
    }
}

pub type SharedState = Arc<Mutex<Shared>>;

/// Lock, recovering from a poisoned mutex (the state is plain data, always usable).
pub fn lock(s: &SharedState) -> MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
pub enum Command {
    Start { system: bool },
    Stop,
    /// Stop (if running) and start again, e.g. after saving settings.
    Restart { system: bool },
    /// Windows notifications on or off (applies at once; no restart needed). `announce`: the user
    /// just switched them on, so show one saying so.
    SetNotifications { on: bool, announce: bool },
    /// Stop and end the controller; `done` is signalled once everything is cleaned up.
    Quit { done: std::sync::mpsc::Sender<()> },
    /// Tunnel mode or list edits (already saved): applied to new connections at once, without a
    /// restart.
    SetTunnelRules(TunnelConfig),
    /// Tunnel server or key edits (already saved): only the tunnel restarts. When whole-system
    /// mode runs without the tunnel (it wasn't paired at start), LinkFuse restarts instead,
    /// reading the saved settings.
    RestartTunnel(TunnelConfig),
    /// Bonding and games edits (already saved), as the settings file has them now: applied to
    /// new connections at once, without a restart.
    SetBondingAndGames { bonding: BondingConfig, games: GamesConfig },
    /// Which apps may go around LinkFuse (`system.keep_apps_inside` and `system.outside_apps`,
    /// already saved), as the settings file has it now: applied at once, without a restart.
    SetKeepInside { on: bool, apps: Vec<String> },
}

/// The controller task. `repaint` asks the window to redraw.
pub async fn run(mut rx: mpsc::UnboundedReceiver<Command>, shared: SharedState, repaint: impl Fn()) {
    let mut engine: Option<Engine> = None;
    let toasts = Toasts::spawn();
    let mut watcher = Watcher::default();
    // Whether to show notifications: the config's setting at each start, then the window's choice.
    let mut notify = false;
    // Restarts LinkFuse once if a part of it stops; reset whenever the user starts it.
    let mut watchdog = Watchdog::default();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(cmd) = cmd else {
                    stop(&mut engine, &shared, "LinkFuse quit", &repaint);
                    return;
                };
                match cmd {
                    Command::Start { system } => {
                        if engine.is_none() {
                            engine = start(system, &shared, &repaint).await;
                            watcher = Watcher::default();
                            watchdog = Watchdog::default();
                            notify = engine.as_ref().is_some_and(|e| e.config().notifications.enabled);
                        }
                    }
                    Command::Stop => stop(&mut engine, &shared, "stopped by the user", &repaint),
                    Command::Restart { system } => {
                        stop(&mut engine, &shared, "restarting with new settings", &repaint);
                        engine = start(system, &shared, &repaint).await;
                        watcher = Watcher::default();
                        watchdog = Watchdog::default();
                        notify = engine.as_ref().is_some_and(|e| e.config().notifications.enabled);
                    }
                    Command::SetNotifications { on, announce } => {
                        if on && !notify {
                            // Start fresh: no messages about what changed while they were off.
                            watcher = Watcher::default();
                        }
                        notify = on;
                        if on && announce {
                            toasts.show("LinkFuse".into(), NOTIFICATIONS_ON.into());
                        }
                    }
                    Command::Quit { done } => {
                        stop(&mut engine, &shared, "LinkFuse quit", &repaint);
                        let _ = done.send(());
                        return;
                    }
                    Command::SetTunnelRules(cfg) | Command::RestartTunnel(cfg) if engine.is_none() => {
                        // Stopped: the next start reads the saved settings.
                        tracing::debug!(server = ?cfg.server, "tunnel settings change while stopped");
                    }
                    Command::SetTunnelRules(cfg) => {
                        if let Some(system) = change_tunnel(&mut engine, &shared, &cfg, false).await {
                            stop(&mut engine, &shared, "restarting to start the tunnel", &repaint);
                            engine = start(system, &shared, &repaint).await;
                            watcher = Watcher::default();
                            notify = engine.as_ref().is_some_and(|e| e.config().notifications.enabled);
                        }
                    }
                    Command::RestartTunnel(cfg) => {
                        if let Some(system) = change_tunnel(&mut engine, &shared, &cfg, true).await {
                            stop(&mut engine, &shared, "restarting to start the tunnel", &repaint);
                            engine = start(system, &shared, &repaint).await;
                            watcher = Watcher::default();
                            notify = engine.as_ref().is_some_and(|e| e.config().notifications.enabled);
                        }
                    }
                    Command::SetBondingAndGames { bonding, games } => {
                        // Stopped: the next start reads the saved settings.
                        change_bonding_and_games(&mut engine, &shared, &bonding, &games);
                        repaint();
                    }
                    Command::SetKeepInside { on, apps } => {
                        change_keep_inside(&mut engine, &shared, on, &apps).await;
                        repaint();
                    }
                }
            }
            _ = tick.tick() => {
                // Watchdog: a part that should run as long as LinkFuse does has ended.
                if let Some(part) = engine.as_ref().and_then(Engine::stopped_task) {
                    let system = engine.as_ref().is_some_and(Engine::system);
                    tracing::error!(part, "a part of LinkFuse stopped working");
                    match watchdog.failed(Instant::now()) {
                        Verdict::Restart => {
                            stop(&mut engine, &shared, "a part of it stopped working", &repaint);
                            engine = start(system, &shared, &repaint).await;
                            watcher = Watcher::default();
                            notify = engine.as_ref().is_some_and(|e| e.config().notifications.enabled);
                            if notify {
                                toasts.show(
                                    "LinkFuse restarted itself".into(),
                                    format!("A part of it ({part}) stopped working. The log has the details."),
                                );
                            }
                        }
                        Verdict::GiveUp => {
                            stop(&mut engine, &shared, "a part of it stopped working again", &repaint);
                            let text = format!(
                                "LinkFuse stopped: a part of it ({part}) stopped working again soon after LinkFuse \
                                 restarted itself. The log and crash.log (in %LOCALAPPDATA%\\LinkFuse) have the \
                                 details. Press Start to try again."
                            );
                            if notify {
                                toasts.show("LinkFuse stopped".into(), text.clone());
                            }
                            lock(&shared).error = Some(text);
                            repaint();
                        }
                    }
                    continue;
                }
                if let Some(e) = &engine {
                    let status = e.status();
                    let now = Instant::now();
                    let moves = e.take_cap_moves();
                    let episodes = e.take_backup_events();
                    let (game_routes, unanswered_games) = (learned_routes(e), unanswered_games(e));
                    if notify {
                        watcher.set_backup_home(status.backup.as_ref().map(|b| b.home.clone()));
                        for (title, text) in watcher.observe(&status.links, now) {
                            toasts.show(title, text);
                        }
                        let tunnel = status.tunnel.as_ref().and_then(|t| t.state.as_ref());
                        if let Some((title, text)) = watcher.observe_tunnel(tunnel, now) {
                            toasts.show(title, text);
                        }
                        for ev in &episodes {
                            let (title, text) = episode_message(ev);
                            toasts.show(title, text);
                        }
                        for m in &moves {
                            toasts.show(
                                format!("{}: daily cap moved", m.to),
                                format!(
                                    "Your phone is now called {}. Its {} MiB daily cap (set for {}), today's \
                                     data use and its history moved with it.",
                                    m.to, m.mib_per_day, m.from
                                ),
                            );
                        }
                    }
                    let mut s = lock(&shared);
                    s.cap_moves.extend(moves);
                    s.history.push(&status.links, now);
                    s.status = Some(status);
                    s.game_routes = game_routes;
                    s.unanswered_games = unanswered_games;
                    drop(s);
                    repaint();
                }
            }
        }
    }
}

async fn start(system: bool, shared: &SharedState, repaint: &impl Fn()) -> Option<Engine> {
    {
        let mut s = lock(shared);
        s.phase = Phase::Starting;
        s.error = None;
    }
    repaint();
    let result = async {
        // Always the per-user config file (or defaults): never a file in the current folder.
        let (cfg, source, note) = load_config(None)?;
        if let Some(n) = note {
            tracing::warn!("{n}");
        }
        let opts = EngineOptions::with_user_files(system, &source);
        Engine::start(cfg, source.to_string(), opts).await
    }
    .await;
    // Read before taking the lock, as in the update loop: the window waits on this lock.
    let status = result.as_ref().ok().map(Engine::status);
    let mut s = lock(shared);
    s.tunnel_problem = None;
    let engine = match result {
        Ok(e) => {
            // Why the tunnel didn't start, for the Overview, the Tunnel card and the tray.
            s.tunnel_problem = start_problem(e.tunnel_warning());
            s.phase = Phase::Running;
            s.info = Some(RunInfo {
                listening: e.listening().to_vec(),
                system: e.system(),
                config: e.config().clone(),
                tunnel_refused: e.tunnel_refused(),
            });
            s.history = History::default();
            if let Some(status) = status {
                s.history.push(&status.links, Instant::now());
                s.status = Some(status);
            }
            Some(e)
        }
        Err(e) => {
            tracing::error!("could not start LinkFuse: {e:#}");
            s.phase = Phase::Stopped;
            s.error = Some(explain(&e));
            None
        }
    };
    drop(s);
    repaint();
    engine
}

/// Applies tunnel settings to the running engine: the rules only, or (`restart`) a new tunnel
/// client too. `Some(system)` when the whole engine must restart instead (see
/// [`TunnelChange::RestartNeeded`]).
async fn change_tunnel(engine: &mut Option<Engine>, shared: &SharedState, cfg: &TunnelConfig, restart: bool) -> Option<bool> {
    let e = engine.as_mut()?;
    let change = if restart { e.restart_tunnel(cfg).await } else { e.set_tunnel_rules(cfg).await };
    // Read before taking the lock, as in the update loop: the window waits on this lock.
    let tunnel = e.status().tunnel;
    let mut s = lock(shared);
    if let Some(info) = &mut s.info {
        info.config.tunnel = cfg.clone();
    }
    // With the new mode, so the card doesn't show the old client's state (a stopped client
    // after Off → All) until the next update.
    set_tunnel_status(&mut s.status, tunnel);
    // The window shows why the tunnel stays off (the engine has logged it too, as it is).
    s.tunnel_problem = match &change {
        TunnelChange::Unavailable(why) => Some(tunnel_problem_text(why)),
        TunnelChange::Applied | TunnelChange::RestartNeeded => None,
    };
    drop(s);
    (change == TunnelChange::RestartNeeded).then(|| e.system())
}

/// Applies saved bonding and games settings to the running engine, at once (nothing without
/// one: the next start reads the file). The window's copy of the running settings follows;
/// when the engine refuses them, the window gets why.
fn change_bonding_and_games(
    engine: &mut Option<Engine>,
    shared: &SharedState,
    bonding: &BondingConfig,
    games: &GamesConfig,
) {
    let Some(e) = engine.as_mut() else { return };
    let result = e.set_bonding_and_games(bonding, games);
    // The engine's stored form (lower-case programs), as the window shows it.
    let (bonding, games) = (e.config().bonding.clone(), e.config().games.clone());
    let mut s = lock(shared);
    match result {
        Ok(()) => {
            if let Some(info) = &mut s.info {
                info.config.bonding = bonding;
                info.config.games = games;
            }
            s.apply_error = None;
        }
        Err(why) => s.apply_error = Some(why),
    }
}

/// Applies which apps may go around LinkFuse to the running engine, like
/// [`change_bonding_and_games`].
async fn change_keep_inside(engine: &mut Option<Engine>, shared: &SharedState, on: bool, apps: &[String]) {
    let Some(e) = engine.as_mut() else { return };
    let result = e.set_keep_inside(on, apps).await;
    let system = e.config().system.clone();
    let mut s = lock(shared);
    s.inside_error = result.err();
    if let Some(info) = &mut s.info {
        info.config.system = system;
    }
}

/// The names of the running settings' Automatic games, in their order.
fn automatic_games(e: &Engine) -> impl Iterator<Item = &str> {
    use linkfuse_core::config::GameRouteChoice;
    e.config().games.apps.iter().filter(|g| g.route == GameRouteChoice::Auto).map(|g| g.name.as_str())
}

/// What the engine learned for the running settings' Automatic games, in their order.
fn learned_routes(e: &Engine) -> Vec<GameRoute> {
    automatic_games(e).filter_map(|g| e.game_route(g)).collect()
}

/// The running settings' Automatic games that ran but could not be measured.
fn unanswered_games(e: &Engine) -> Vec<String> {
    automatic_games(e).filter(|g| e.game_unanswered(g)).map(str::to_string).collect()
}

/// Puts the engine's tunnel status into the window's status, leaving the rest for the next
/// update. Nothing while there is no status yet: the next update brings all of it.
fn set_tunnel_status(status: &mut Option<EngineStatus>, tunnel: Option<linkfuse_engine::TunnelStatus>) {
    if let Some(s) = status {
        s.tunnel = tunnel;
    }
}

/// The window's tunnel problem for an engine that started with `warning` (see
/// [`Engine::tunnel_warning`]).
fn start_problem(warning: Option<&str>) -> Option<String> {
    warning.map(tunnel_problem_text)
}

/// Why the tunnel can't start, as the engine says it (for the log and the console), reworded
/// for the window: where the console says to run `linkfuse server pair` or `linkfuse server
/// confirm`, the window points to its own Tunnel card.
pub(crate) fn tunnel_problem_text(why: &str) -> String {
    why.replace(
        "Run `linkfuse server confirm`, or pair again with `linkfuse server pair`",
        "Confirm it in Settings > Tunnel, or pair again",
    )
    .replace("pair again with `linkfuse server pair`", "pair again in Settings > Tunnel")
    .replace("run `linkfuse server pair --new-key`", "press Make a new key in Settings > Tunnel")
        .replace("Run `linkfuse server pair` again", "Pair this PC again in Settings > Tunnel")
        .replace("Run `linkfuse server pair`", "Pair this PC in Settings > Tunnel")
        .replace("`linkfuse server pair --new-key`", "Make a new key in Settings > Tunnel")
        .replace("`linkfuse server pair`", "pairing in Settings > Tunnel")
}

fn stop(engine: &mut Option<Engine>, shared: &SharedState, reason: &str, repaint: &impl Fn()) {
    let Some(e) = engine.take() else { return };
    lock(shared).phase = Phase::Stopping;
    repaint();
    // Removing routes and the adapter runs Windows commands and waits until Windows has removed
    // the adapter (normally well under a second), so a restart can start at once.
    tokio::task::block_in_place(|| e.stop(reason));
    let mut s = lock(shared);
    s.phase = Phase::Stopped;
    s.info = None;
    s.status = None;
    s.tunnel_problem = None;
    s.inside_error = None;
    s.apply_error = None;
    s.history = History::default();
    drop(s);
    repaint();
}

/// What the window says when LinkFuse can't start.
fn explain(err: &anyhow::Error) -> String {
    match problem(err) {
        // Another window can't be the cause (only one runs at a time), so it's the console app.
        Problem::AlreadyRunning => "LinkFuse is already running in a console window (linkfuse.exe). Stop it there \
                                   (Ctrl+C), then press Start."
            .to_string(),
        Problem::NeedsAdmin => "Whole-system mode needs administrator rights. Start LinkFuse from its desktop shortcut \
                                (it runs as administrator), or untick \"Whole-system mode\" to use proxy mode only."
            .to_string(),
        Problem::PortInUse(addr) => format!(
            "Another program is using {addr}, which LinkFuse's proxy needs. Quit that program (or a LinkFuse \
             running in a console window), then press Start."
        ),
        Problem::Other => format!("{err:#}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_problems_get_a_hint_others_their_message() {
        let admin = anyhow::Error::new(linkfuse_tun::SystemError::NotElevated).context("starting whole-system mode");
        assert!(explain(&admin).contains("desktop shortcut"));
        assert!(explain(&anyhow::Error::new(linkfuse_engine::AlreadyRunning)).contains("console window"));
        let port = anyhow::Error::new(linkfuse_engine::PortInUse("127.0.0.1:1080".parse().expect("addr")));
        assert!(explain(&port).contains("127.0.0.1:1080"));
        assert_eq!(explain(&anyhow::anyhow!("no usable internet connection found")), "no usable internet connection found");
    }

    // ---- tester additions (Task 14) ----

    fn tunnel_cfg(mode: linkfuse_core::config::TunnelMode) -> TunnelConfig {
        TunnelConfig {
            mode,
            server: Some("203.0.113.9:443".parse().expect("addr")),
            server_key: Some("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".into()),
            apps: Vec::new(),
            domains: Vec::new(),
            priority: true,
        }
    }

    #[tokio::test]
    async fn change_tunnel_without_an_engine_does_nothing() {
        let shared: SharedState = Arc::default();
        let mut engine = None;
        for restart in [false, true] {
            assert_eq!(change_tunnel(&mut engine, &shared, &tunnel_cfg(linkfuse_core::config::TunnelMode::All), restart).await, None);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn change_tunnel_in_proxy_mode_applies_and_never_asks_for_a_restart() {
        let t = linkfuse_core::LinkTable::new(Config::default());
        if t.refresh().is_err() || t.links().is_empty() {
            eprintln!("skipped: no network link that LinkFuse would use on this machine");
            return;
        }
        let toml = "[proxy]\nsocks_listen = \"127.0.0.1:0\"\nhttp_listen = \"127.0.0.1:0\"";
        let cfg = Config::from_toml(toml).expect("valid");
        let e = Engine::start(cfg.clone(), "test".into(), EngineOptions::default()).await.expect("start");
        let shared: SharedState = Arc::default();
        lock(&shared).info = Some(RunInfo { listening: Vec::new(), system: false, config: cfg, tunnel_refused: false });
        let mut engine = Some(e);
        let new = tunnel_cfg(linkfuse_core::config::TunnelMode::AllExcept);
        for restart in [false, true] {
            assert_eq!(change_tunnel(&mut engine, &shared, &new, restart).await, None, "restart={restart}");
            assert_eq!(lock(&shared).info.as_ref().expect("info").config.tunnel, new, "the window's copy follows");
            assert_eq!(lock(&shared).tunnel_problem, None, "nothing to show in proxy mode");
        }
        assert_eq!(engine.as_ref().expect("engine").config().tunnel, new);
        engine.take().expect("engine").stop("test");
    }

    #[test]
    fn the_notifications_on_toast_mentions_the_tunnel() {
        assert!(NOTIFICATIONS_ON.contains("daily data cap") && NOTIFICATIONS_ON.contains("tunnel to your server"));
        assert!(!NOTIFICATIONS_ON.contains("  "), "{NOTIFICATIONS_ON:?}");
    }

    #[test]
    fn tunnel_problems_tell_window_users_where_to_pair() {
        let key_file = r"C:\Users\me\AppData\Roaming\LinkFuse\tunnel-key.bin";
        let settings_file = r"C:\Users\me\AppData\Roaming\LinkFuse\linkfuse.toml";
        let cases = [
            ("no tunnel server is set. Run `linkfuse server pair`", "no tunnel server is set. Pair this PC in Settings > Tunnel"),
            (
                "tunnel.server_key is not a valid public key. Run `linkfuse server pair` again",
                "tunnel.server_key is not a valid public key. Pair this PC again in Settings > Tunnel",
            ),
            (
                &format!("this PC has no tunnel key ({key_file} is missing). Run `linkfuse server pair`") as &str,
                &format!("this PC has no tunnel key ({key_file} is missing). Pair this PC in Settings > Tunnel") as &str,
            ),
            (
                &format!(
                    "the tunnel key file {key_file} can't be used: it is too large. It may be damaged, or copied from \
                     another Windows user or PC. LinkFuse did not replace it. To make a new key, run `linkfuse server \
                     pair --new-key`, then give the server the new public key"
                ) as &str,
                &format!(
                    "the tunnel key file {key_file} can't be used: it is too large. It may be damaged, or copied from \
                     another Windows user or PC. LinkFuse did not replace it. To make a new key, press Make a new key in \
                     Settings > Tunnel, then give the server the new public key"
                ) as &str,
            ),
            // Nothing to say about pairing: as it is.
            ("the adapter's address is outside 198.18.0.0/30", "the adapter's address is outside 198.18.0.0/30"),
            // The pairing record's texts.
            (
                linkfuse_engine::pairing_record::MISSING_TEXT,
                "the pairing isn't confirmed yet. Confirm it in Settings > Tunnel, or pair again",
            ),
            (
                &linkfuse_engine::pairing_record::other_file_text(std::path::Path::new(settings_file)) as &str,
                "LinkFuse has a confirmed pairing for another settings file (C:\\Users\\me\\AppData\\Roaming\\\
                 LinkFuse\\linkfuse.toml). Don't confirm this one unless you moved your settings. If you did, pair \
                 again in Settings > Tunnel",
            ),
        ];
        for (engine, window) in cases {
            assert_eq!(tunnel_problem_text(engine), window);
            assert!(!tunnel_problem_text(engine).contains("linkfuse server"), "{engine}");
        }
    }

    // ---- tester additions (Task 15) ----

    #[tokio::test]
    async fn change_tunnel_without_an_engine_leaves_the_problem_alone() {
        let shared: SharedState = Arc::default();
        lock(&shared).tunnel_problem = Some("kept".into());
        let mut engine = None;
        for restart in [false, true] {
            assert_eq!(change_tunnel(&mut engine, &shared, &tunnel_cfg(linkfuse_core::config::TunnelMode::All), restart).await, None);
            assert_eq!(lock(&shared).tunnel_problem.as_deref(), Some("kept"), "restart={restart}");
        }
    }

    // ---- Task 16a follow-up: the tunnel's status follows a change at once ----

    fn engine_status(tunnel: Option<linkfuse_engine::TunnelStatus>) -> EngineStatus {
        EngineStatus {
            links: Vec::new(),
            game_link: None,
            cap_unclear: None,
            host_notice: None,
            month_saved: Default::default(),
            backup: None,
            tunnel,
        }
    }

    fn tunnel_status(state: Option<linkfuse_engine::TunnelState>) -> linkfuse_engine::TunnelStatus {
        linkfuse_engine::TunnelStatus {
            state,
            server: "203.0.113.9:443".parse().expect("addr"),
            bytes_up: 1,
            bytes_down: 2,
            month_bytes: 3,
        }
    }

    #[test]
    fn a_tunnel_change_replaces_only_the_tunnel_part_of_the_status() {
        // Off → All: the window showed a stopped client; the engine now has one connecting.
        let mut status = Some(engine_status(Some(tunnel_status(None))));
        status.as_mut().expect("status").game_link = Some(1);
        set_tunnel_status(&mut status, Some(tunnel_status(Some(linkfuse_engine::TunnelState::Connecting))));
        let s = status.as_ref().expect("status");
        assert_eq!(s.tunnel.as_ref().and_then(|t| t.state.clone()), Some(linkfuse_engine::TunnelState::Connecting));
        assert_eq!(s.game_link, Some(1), "the rest waits for the next update");
        // No tunnel any more (proxy mode, or whole-system mode without it).
        set_tunnel_status(&mut status, None);
        assert!(status.as_ref().expect("status").tunnel.is_none());
        // No status yet (just started): nothing to update; the next update fills it.
        let mut none = None;
        set_tunnel_status(&mut none, Some(tunnel_status(None)));
        assert!(none.is_none());
    }

    #[test]
    fn the_start_warning_becomes_the_windows_tunnel_problem() {
        use linkfuse_engine::pairing_record::MISSING_TEXT;
        assert_eq!(start_problem(None), None);
        assert_eq!(
            start_problem(Some(MISSING_TEXT)).as_deref(),
            Some("the pairing isn't confirmed yet. Confirm it in Settings > Tunnel, or pair again")
        );
        // Whole-system mode's own reasons go as they are.
        assert_eq!(start_problem(Some("the adapter refused it")).as_deref(), Some("the adapter refused it"));
    }

    fn running(
        system: bool,
        mode: linkfuse_core::config::TunnelMode,
        tunnel: Option<linkfuse_engine::TunnelStatus>,
    ) -> Shared {
        let config = Config { tunnel: tunnel_cfg(mode), ..Config::default() };
        Shared {
            phase: Phase::Running,
            info: Some(RunInfo { listening: Vec::new(), system, config, tunnel_refused: false }),
            status: Some(engine_status(tunnel)),
            ..Shared::default()
        }
    }

    #[test]
    fn the_tunnel_is_off_when_whole_system_mode_runs_paired_without_it() {
        use linkfuse_core::config::TunnelMode;
        // Started without the tunnel (no status), or its client stopped.
        assert!(running(true, TunnelMode::All, None).tunnel_off());
        assert!(running(true, TunnelMode::AllExcept, Some(tunnel_status(None))).tunnel_off());
        // Running, connecting or down (it keeps trying): not off.
        let down = linkfuse_engine::TunnelState::Unavailable { since: Instant::now() };
        for state in [linkfuse_engine::TunnelState::Connecting, down] {
            assert!(!running(true, TunnelMode::All, Some(tunnel_status(Some(state)))).tunnel_off());
        }
        // Mode Off, proxy mode, not paired, not running: nothing to say.
        assert!(!running(true, TunnelMode::Off, None).tunnel_off());
        assert!(!running(false, TunnelMode::All, None).tunnel_off());
        let mut unpaired = running(true, TunnelMode::All, None);
        if let Some(info) = &mut unpaired.info {
            info.config.tunnel.server = None;
        }
        assert!(!unpaired.tunnel_off());
        let mut stopped = running(true, TunnelMode::All, None);
        stopped.phase = Phase::Stopped;
        assert!(!stopped.tunnel_off());
        assert!(!Shared::default().tunnel_off());
    }

    #[test]
    fn a_new_shared_state_has_no_tunnel_problem() {
        assert_eq!(Shared::default().tunnel_problem, None);
        let shared: SharedState = Arc::default();
        assert_eq!(lock(&shared).tunnel_problem, None);
    }

    /// A change that works clears an old problem, and stopping clears it too. Proxy mode keeps this
    /// off the real network (it binds 127.0.0.1:0) but needs a usable link, so it skips without.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_that_works_and_a_stop_clear_the_tunnel_problem() {
        let t = linkfuse_core::LinkTable::new(Config::default());
        if t.refresh().is_err() || t.links().is_empty() {
            eprintln!("skipped: no network link that LinkFuse would use on this machine");
            return;
        }
        let toml = "[proxy]\nsocks_listen = \"127.0.0.1:0\"\nhttp_listen = \"127.0.0.1:0\"";
        let cfg = Config::from_toml(toml).expect("valid");
        let e = Engine::start(cfg.clone(), "test".into(), EngineOptions::default()).await.expect("start");
        let shared: SharedState = Arc::default();
        {
            let mut s = lock(&shared);
            s.info = Some(RunInfo { listening: Vec::new(), system: false, config: cfg, tunnel_refused: false });
            s.phase = Phase::Running;
            s.tunnel_problem = Some("old problem".into());
            // A stale tunnel line: the engine (proxy mode) has none.
            s.status = Some(engine_status(Some(tunnel_status(None))));
        }
        let mut engine = Some(e);
        let new = tunnel_cfg(linkfuse_core::config::TunnelMode::All);
        assert_eq!(change_tunnel(&mut engine, &shared, &new, false).await, None);
        assert_eq!(lock(&shared).tunnel_problem, None, "a change that works clears it");
        let tunnel = lock(&shared).status.as_ref().map(|s| s.tunnel.is_some());
        assert_eq!(tunnel, Some(false), "the tunnel's status is read from the engine at once");
        // Stopping clears it, and the rest of the window's state with it.
        lock(&shared).tunnel_problem = Some("another".into());
        lock(&shared).apply_error = Some("refused".into());
        stop(&mut engine, &shared, "test", &|| {});
        let s = lock(&shared);
        assert_eq!(s.apply_error, None);
        assert_eq!((s.phase, s.tunnel_problem.clone(), s.info.is_none(), s.status.is_none()), (Phase::Stopped, None, true, true));
    }

    // ---- 0.8: bonding and games (Task 10) ----

    #[tokio::test]
    async fn bonding_and_games_without_an_engine_do_nothing() {
        let shared: SharedState = Arc::default();
        let mut engine = None;
        change_bonding_and_games(&mut engine, &shared, &BondingConfig::default(), &GamesConfig::default());
        assert_eq!(lock(&shared).apply_error, None);
    }

    /// Proxy mode keeps this off the real network (it binds 127.0.0.1:0) but needs a usable
    /// link, so it skips without.
    #[tokio::test(flavor = "multi_thread")]
    async fn bonding_and_games_apply_live_or_say_why_not() {
        use linkfuse_core::config::{GameEntry, GameRouteChoice};
        let t = linkfuse_core::LinkTable::new(Config::default());
        if t.refresh().is_err() || t.links().is_empty() {
            eprintln!("skipped: no network link that LinkFuse would use on this machine");
            return;
        }
        let toml = "[proxy]\nsocks_listen = \"127.0.0.1:0\"\nhttp_listen = \"127.0.0.1:0\"";
        let cfg = Config::from_toml(toml).expect("valid");
        let e = Engine::start(cfg.clone(), "test".into(), EngineOptions::default()).await.expect("start");
        let shared: SharedState = Arc::default();
        lock(&shared).info = Some(RunInfo { listening: Vec::new(), system: false, config: cfg, tunnel_refused: false });
        let mut engine = Some(e);
        let bonding =
            BondingConfig { enabled: true, capped_links: vec!["Ethernet 3".into()], ..BondingConfig::default() };
        let games = GamesConfig {
            send_twice: true,
            apps: vec![GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Auto }],
        };
        change_bonding_and_games(&mut engine, &shared, &bonding, &games);
        {
            let s = lock(&shared);
            assert_eq!(s.apply_error, None);
            let info = s.info.as_ref().expect("info");
            assert_eq!((&info.config.bonding, &info.config.games), (&bonding, &games), "the window's copy follows");
        }
        assert!(engine.as_ref().expect("engine").table().bonding_allowed("ethernet 3"), "applied live");
        // Refused: the window says why; nothing changes.
        let bad = BondingConfig { apps: vec!["not a program".into()], ..bonding.clone() };
        change_bonding_and_games(&mut engine, &shared, &bad, &games);
        let why = lock(&shared).apply_error.clone().expect("why");
        assert!(why.contains("bonding.apps"), "{why}");
        assert_eq!(lock(&shared).info.as_ref().expect("info").config.bonding, bonding);
        // The next change that works clears it.
        change_bonding_and_games(&mut engine, &shared, &bonding, &GamesConfig::default());
        assert_eq!(lock(&shared).apply_error, None);
        engine.take().expect("engine").stop("test");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_engine_that_refuses_the_list_is_told() {
        let t = linkfuse_core::LinkTable::new(Config::default());
        if t.refresh().is_err() || t.links().is_empty() {
            eprintln!("skipped: no network link that LinkFuse would use on this machine");
            return;
        }
        let toml = "[proxy]\nsocks_listen = \"127.0.0.1:0\"\nhttp_listen = \"127.0.0.1:0\"";
        let cfg = Config::from_toml(toml).expect("valid");
        let shared: SharedState = Arc::default();
        let mut engine = None;
        change_keep_inside(&mut engine, &shared, true, &["vpn.exe".into()]).await;
        assert_eq!(lock(&shared).refused(), None, "stopped: the next start reads the file");

        engine = Some(Engine::start(cfg.clone(), "test".into(), EngineOptions::default()).await.expect("start"));
        lock(&shared).info = Some(RunInfo { listening: Vec::new(), system: false, config: cfg, tunnel_refused: false });
        lock(&shared).apply_error = Some("bonding".into());
        change_keep_inside(&mut engine, &shared, true, &["vpn.exe".into()]).await;
        let why = lock(&shared).refused().expect("why");
        assert!(why.starts_with("bonding; ") && why.contains("system.outside_apps"), "{why}");
        // The next change that works clears its own error only, and the window's copy follows.
        change_keep_inside(&mut engine, &shared, false, &[r"C:\vpn.exe".into()]).await;
        {
            let s = lock(&shared);
            assert_eq!(s.refused().as_deref(), Some("bonding"));
            let system = &s.info.as_ref().expect("info").config.system;
            assert_eq!((system.keep_apps_inside, system.outside_apps.as_slice()), (false, &[r"C:\vpn.exe".to_string()][..]));
        }
        lock(&shared).inside_error = Some("refused".into());
        stop(&mut engine, &shared, "test", &|| {});
        assert_eq!(lock(&shared).refused(), None);
    }
}
