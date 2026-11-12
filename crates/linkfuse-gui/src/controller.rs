//! Runs the engine on the tokio runtime and shares its state with the window.
//!
//! The window sends [`Command`]s; one controller task owns the [`Engine`], so start/stop never
//! overlap. State the window shows is kept in [`Shared`] behind a mutex and updated twice a second.

use crate::history::History;
use crate::notify::{Toasts, Watcher, episode_message};
use linkfuse_core::{CapMove, Config};
use linkfuse_engine::{Engine, EngineOptions, EngineStatus, Problem, Verdict, Watchdog, load_config, problem};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const TICK: Duration = crate::history::SAMPLE_EVERY;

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
                            toasts.show(
                                "LinkFuse".into(),
                                "Notifications are on. LinkFuse will tell you when a connection stops working, \
                                 comes back, or reaches its daily data cap."
                                    .into(),
                            );
                        }
                    }
                    Command::Quit { done } => {
                        stop(&mut engine, &shared, "LinkFuse quit", &repaint);
                        let _ = done.send(());
                        return;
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
                    if notify {
                        watcher.set_backup_home(status.backup.as_ref().map(|b| b.home.clone()));
                        for (title, text) in watcher.observe(&status.links, now) {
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
    let engine = match result {
        Ok(e) => {
            s.phase = Phase::Running;
            s.info = Some(RunInfo {
                listening: e.listening().to_vec(),
                system: e.system(),
                config: e.config().clone(),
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
}