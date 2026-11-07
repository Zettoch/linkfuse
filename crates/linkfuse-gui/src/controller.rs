//! Runs the engine on the tokio runtime and shares its state with the window.
//!
//! The window sends [`Command`]s; one controller task owns the [`Engine`], so start/stop never
//! overlap. State the window shows is kept in [`Shared`] behind a mutex and updated twice a second.

use crate::history::History;
use linkfuse_core::Config;
use linkfuse_engine::{Engine, EngineOptions, EngineStatus, load_config, mode_text};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const TICK: Duration = Duration::from_millis(500);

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
    pub mode: &'static str,
    pub listening: Vec<String>,
    pub source: String,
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
}

impl Default for Shared {
    fn default() -> Self {
        Self { phase: Phase::Stopped, error: None, info: None, status: None, history: History::default() }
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
    /// Stop and end the controller; `done` is signalled once everything is cleaned up.
    Quit { done: std::sync::mpsc::Sender<()> },
}

/// The controller task. `repaint` asks the window to redraw.
pub async fn run(mut rx: mpsc::UnboundedReceiver<Command>, shared: SharedState, repaint: impl Fn()) {
    let mut engine: Option<Engine> = None;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(cmd) = cmd else {
                    stop(&mut engine, &shared, "window closed", &repaint);
                    return;
                };
                match cmd {
                    Command::Start { system } => {
                        if engine.is_none() {
                            engine = start(system, &shared, &repaint).await;
                        }
                    }
                    Command::Stop => stop(&mut engine, &shared, "stopped from the window", &repaint),
                    Command::Restart { system } => {
                        stop(&mut engine, &shared, "restarting with new settings", &repaint);
                        engine = start(system, &shared, &repaint).await;
                    }
                    Command::Quit { done } => {
                        stop(&mut engine, &shared, "window closed", &repaint);
                        let _ = done.send(());
                        return;
                    }
                }
            }
            _ = tick.tick() => {
                if let Some(e) = &engine {
                    let status = e.status();
                    let mut s = lock(&shared);
                    s.history.push(&status.links, Instant::now());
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
        Engine::start(cfg, source, EngineOptions { system }).await
    }
    .await;
    let mut s = lock(shared);
    let engine = match result {
        Ok(e) => {
            s.phase = Phase::Running;
            s.info = Some(RunInfo {
                mode: mode_text(e.config(), e.system()),
                listening: e.listening().to_vec(),
                source: e.source().to_string(),
                system: e.system(),
                config: e.config().clone(),
            });
            s.history = History::default();
            let status = e.status();
            s.history.push(&status.links, Instant::now());
            s.status = Some(status);
            Some(e)
        }
        Err(e) => {
            tracing::error!("could not start LinkFuse: {e:#}");
            s.phase = Phase::Stopped;
            s.error = Some(explain(&format!("{e:#}"), system));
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
    // Removing routes and the adapter runs Windows commands (well under a second).
    tokio::task::block_in_place(|| e.stop(reason));
    let mut s = lock(shared);
    s.phase = Phase::Stopped;
    s.info = None;
    s.status = None;
    s.history = History::default();
    drop(s);
    repaint();
}

/// Add a hint for the errors people are likely to hit.
fn explain(err: &str, system: bool) -> String {
    let lower = err.to_ascii_lowercase();
    if lower.contains("already running") {
        "LinkFuse is already running. Look for its icon next to the clock (click ^ if you don't see it) \
         and choose Show LinkFuse, or Quit LinkFuse before starting it here."
            .to_string()
    } else if system && (lower.contains("access is denied") || lower.contains("administrator") || lower.contains("os error 5)")) {
        "Whole-system mode needs administrator rights. Start LinkFuse from its desktop shortcut (it runs as administrator), \
         or untick \"Whole-system mode\" to use proxy mode only."
            .to_string()
    } else {
        err.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_hint_only_for_system_mode_permission_errors() {
        assert!(explain("starting whole-system mode: Access is denied. (os error 5)", true).contains("administrator rights"));
        assert!(!explain("starting whole-system mode: Access is denied. (os error 5)", false).contains("administrator rights"));
        assert_eq!(explain("no usable internet connection found", true), "no usable internet connection found");
        assert!(explain("LinkFuse is already running (its virtual adapter exists).", true).contains("next to the clock"));
    }
}
