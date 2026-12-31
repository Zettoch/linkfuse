//! `linkfuse-gui`: the LinkFuse desktop window.
//!
//! The window runs on the main thread; LinkFuse itself runs on a tokio runtime, driven by one
//! controller task (see `controller`). The window's X hides it to the tray; the tray's Quit
//! stops LinkFuse cleanly. Only one window runs at a time (see `instance`).
#![forbid(unsafe_code)]
// No console window behind the app (release builds; debug builds keep it for panics).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod autostart;
mod charts;
mod controller;
mod history;
mod instance;
mod logbuf;
mod notify;
mod setup;
mod theme;
mod tray;
mod update;
mod widgets;

use anyhow::{Context, Result};
use eframe::egui;
use linkfuse_engine::logfile::LogFile;
use linkfuse_engine::{DEFAULT_LOG_FILTER, paths};
use std::sync::Arc;

/// Log times in the user's own time zone (what the clock on the taskbar shows).
struct LocalTime;

impl tracing_subscriber::fmt::time::FormatTime for LocalTime {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        write!(w, "{}", linkfuse_core::clock::now_local())
    }
}

fn main() -> Result<()> {
    // First: LinkFuse uses only the environment variables it needs.
    let current_folder = linkfuse_core::hardening::clean_environment();
    // Then, before touching any file: don't follow junctions that a non-administrator planted
    // (see `hardening`). Logged once the log is open.
    let redirection_guard = linkfuse_core::hardening::enable_redirection_guard();
    // Before anything else (even the log file): if a LinkFuse window is already running, ask it
    // to come to the front and stop here.
    let _instance_lock = match instance::acquire(paths::gui_lock_path().as_deref()) {
        instance::Instance::First(lock) => lock,
        instance::Instance::Second => {
            instance::request_show(paths::show_request_path().as_deref());
            return Ok(());
        }
    };
    // A request left over from an earlier run must not pop the window up.
    instance::take_show_request(paths::show_request_path().as_deref());

    // `--proxy`: start in proxy mode only (no administrator rights needed).
    // `--tray`: start with the window hidden (used by "Start when I log in").
    // Other arguments are ignored.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = app::StartOptions { system: !args.iter().any(|a| a == "--proxy"), tray_only: args.iter().any(|a| a == "--tray") };
    let lines = logbuf::LogLines::default();
    let file = paths::gui_log_path().and_then(|p| LogFile::create(&p).ok());
    tracing_subscriber::fmt()
        .with_writer(logbuf::Tee { file, lines: lines.clone() })
        .with_timer(LocalTime)
        .with_ansi(false)
        // Not RUST_LOG: the window can switch to whole-system mode while it runs.
        .with_env_filter(DEFAULT_LOG_FILTER)
        .init();
    // Crashes go to the log and to crash.log (there is no console to show them).
    linkfuse_engine::crash::install(paths::crash_log_path(), "linkfuse-gui");
    if let Err(e) = current_folder {
        tracing::warn!(error = %e, "Windows still looks for DLLs in the current folder too");
    }
    if let Err(e) = redirection_guard {
        tracing::warn!(error = %e, "Redirection Guard is not available on this version of Windows");
    }
    for problem in paths::problems() {
        tracing::warn!("{problem}");
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("linkfuse")
        .build()
        .context("starting the async runtime")?;
    let shared = controller::SharedState::default();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

    let mut viewport = egui::ViewportBuilder::default();
    if opts.tray_only {
        // eframe always shows the window after its first frame. For a quiet start that happens
        // off-screen; the app hides it right after and centres it when it's first shown.
        viewport = viewport.with_position([-30_000.0, -30_000.0]);
    }
    let options = eframe::NativeOptions {
        viewport: viewport
            .with_title("LinkFuse")
            // Title bar, taskbar and Alt+Tab (eframe scales it to the sizes Windows asks for:
            // at most 128 px, at 400% display scale).
            .with_icon(Arc::new(egui::IconData { rgba: linkfuse_icon::app_rgba(128), width: 128, height: 128 }))
            .with_inner_size([940.0, 760.0])
            .with_min_inner_size([640.0, 520.0])
            .with_visible(!opts.tray_only),
        ..Default::default()
    };
    let rt = runtime.handle().clone();
    let result = eframe::run_native(
        "LinkFuse",
        options,
        Box::new(move |cc| {
            let ctx = cc.egui_ctx.clone();
            rt.spawn(controller::run(rx, Arc::clone(&shared), move || ctx.request_repaint()));
            Ok(Box::new(app::LinkFuseApp::new(&cc.egui_ctx, tx, shared, lines, opts)))
        }),
    );
    if let Err(e) = &result {
        tracing::error!("the window could not be shown: {e}");
    }
    // Normally the controller already stopped LinkFuse in `on_exit`. If the window failed, dropping
    // the runtime drops the engine, which still removes routes and the adapter.
    runtime.shutdown_timeout(std::time::Duration::from_secs(10));
    tracing::info!("LinkFuse window closed");
    result.map_err(|e| anyhow::anyhow!("the window could not be shown: {e}"))
}
