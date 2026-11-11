//! The LinkFuse window (Overview, Settings and Log) and its tray icon.
//!
//! This module holds the window's state and everything around the screens: the header, the bar
//! that offers to save changed settings, the tray, "Start when I log in", and coming to the front
//! when LinkFuse is opened again. The screens themselves are in the child modules.

mod log_page;
mod overview;
mod settings_page;

use crate::autostart;
use crate::controller::{Command, Phase, SharedState, lock};
use crate::instance;
use crate::logbuf::LogLines;
use crate::theme::{self, *};
use crate::tray::{Tray, TrayAction, TrayInput, TrayModel, connection_items};
use crate::widgets::{self, ButtonStyle};
use anyhow::Context as _;
use eframe::egui::{self, Align, Color32, Layout, Margin, Rect, RichText, Sense, pos2, vec2};
use linkfuse_core::config::Ipv6Mode;
use linkfuse_core::{desktop, iface};
use linkfuse_engine::settings::{self, Settings};
use linkfuse_engine::{load_config, paths};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::mpsc::UnboundedSender;

/// How often the window looks for a "show yourself" request from a second copy.
const SHOW_REQUEST_CHECK: Duration = Duration::from_millis(500);
/// How often the tray re-checks the settings file (when it changed) and the taskbar's theme…
const TRAY_REFRESH: Duration = Duration::from_secs(2);
/// …and the list of network adapters (its Connections menu).
const ADAPTERS_REFRESH: Duration = Duration::from_secs(5);
/// How long a screen takes to fade in.
const SCREEN_FADE: f32 = 0.22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Overview,
    Settings,
    Log,
}

/// The Settings screen's working copy.
struct SettingsForm {
    edit: Settings,
    /// What the file held when loaded, to tell whether anything changed.
    saved: Settings,
    /// The result of the last save (ok, text) and when it came.
    message: Option<(bool, String)>,
    message_at: Instant,
    /// Connections Windows has now that could carry internet traffic.
    adapters: Vec<String>,
    /// `links.include` from the file: when set, only these adapters can be used.
    include: Vec<String>,
}

/// Whether going from `saved` to `edit` needs a running LinkFuse to restart (notifications
/// switch at once; everything else is read at start).
fn needs_restart(edit: &Settings, saved: &Settings) -> bool {
    let mut edit = edit.clone();
    edit.notifications = saved.notifications;
    edit != *saved
}

/// A finished background job on "Start when I log in": the change's result (if it was a change)
/// and the status afterwards.
type AutostartDone = (Option<Result<(), String>>, autostart::Status);

/// How long a start from the tray at login keeps retrying (the network may not be up yet).
const LOGIN_RETRY_FOR: Duration = Duration::from_secs(180);
const LOGIN_RETRY_EVERY: Duration = Duration::from_secs(5);

pub struct LinkFuseApp {
    commands: UnboundedSender<Command>,
    shared: SharedState,
    log: LogLines,
    screen: Screen,
    /// When the screen last changed (it fades in).
    screen_since: Instant,
    /// Whole-system mode (every app) instead of proxy mode only.
    system: bool,
    form: Option<SettingsForm>,
    form_error: Option<String>,
    /// The icon next to the clock; `None` if Windows refused it (then X stops LinkFuse).
    tray: Option<Tray>,
    /// Set by the tray's Quit: let the window close (and stop LinkFuse) instead of hiding.
    quitting: bool,
    /// The window was started hidden but there is no tray icon: show it on the first pass.
    must_show: bool,
    /// Tray start: keep hiding the window until then (eframe shows it after its first frame),
    /// unless the user asks for it first.
    hide_until: Option<Instant>,
    /// Tray start: the window was placed off-screen; centre it the first time it's shown.
    offscreen: bool,
    /// Started from the tray at login: retry a failed start until then.
    retry_until: Option<Instant>,
    next_retry: Instant,
    /// "Start when I log in", as last checked (in the background: it runs Windows tools).
    autostart: Option<autostart::Status>,
    autostart_message: Option<(bool, String)>,
    /// A check or change of "Start when I log in" under way.
    autostart_job: Option<Receiver<AutostartDone>>,
    next_show_check: Instant,
    /// The settings file as last read, for the tray: the settings and `links.include`, or why the
    /// file can't be read. Read again when the file's time or size changes.
    saved: Result<(Settings, Vec<String>), String>,
    saved_stamp: Option<(Option<SystemTime>, u64)>,
    /// Usable network adapters Windows has now (the tray's Connections menu).
    adapters: Vec<String>,
    /// The taskbar's theme, for the tray icon's colours.
    light_taskbar: bool,
    next_tray_refresh: Instant,
    next_adapters_refresh: Instant,
    /// The LinkFuse icon (header) and mark (the stopped screen).
    brand: egui::TextureHandle,
    mark: egui::TextureHandle,
}

/// How the window was started.
#[derive(Debug, Clone, Copy)]
pub struct StartOptions {
    /// Whole-system mode (default) or proxy mode only (`--proxy`).
    pub system: bool,
    /// Started at login (`--tray`): window hidden, retry while the network comes up.
    pub tray_only: bool,
}

fn texture(ctx: &egui::Context, name: &str, size: u32, rgba: &[u8]) -> egui::TextureHandle {
    let image = egui::ColorImage::from_rgba_unmultiplied([size as usize, size as usize], rgba);
    ctx.load_texture(name, image, egui::TextureOptions::LINEAR)
}

impl LinkFuseApp {
    pub fn new(
        ctx: &egui::Context,
        commands: UnboundedSender<Command>,
        shared: SharedState,
        log: LogLines,
        opts: StartOptions,
    ) -> Self {
        theme::install(ctx);
        let tray = match Tray::new(ctx) {
            Ok(t) => {
                tracing::info!("tray icon ready");
                Some(t)
            }
            Err(e) => {
                tracing::warn!("no tray icon: {e:#}");
                None
            }
        };
        // Start right away, like the old desktop shortcut did.
        let _ = commands.send(Command::Start { system: opts.system });
        let now = Instant::now();
        let mut app = Self {
            commands,
            shared,
            log,
            screen: Screen::Overview,
            screen_since: now,
            system: opts.system,
            form: None,
            form_error: None,
            must_show: opts.tray_only && tray.is_none(),
            hide_until: (opts.tray_only && tray.is_some()).then(|| now + Duration::from_secs(5)),
            offscreen: opts.tray_only,
            tray,
            quitting: false,
            retry_until: opts.tray_only.then(|| now + LOGIN_RETRY_FOR),
            next_retry: now + LOGIN_RETRY_EVERY,
            autostart: None,
            autostart_message: None,
            autostart_job: None,
            next_show_check: now,
            saved: Err("not read yet".into()),
            saved_stamp: None,
            adapters: Vec::new(),
            light_taskbar: false,
            next_tray_refresh: now,
            next_adapters_refresh: now,
            brand: texture(ctx, "linkfuse-icon", 64, &linkfuse_icon::app_rgba(64)),
            mark: texture(ctx, "linkfuse-mark", 128, &linkfuse_icon::mark_rgba(128, linkfuse_icon::Rgb(255, 255, 255))),
        };
        app.refresh_saved(true);
        app.start_autostart_job(ctx, None);
        app
    }

    /// Bring the window to the front (centred, after a start off-screen in the tray).
    fn reveal(&mut self, ctx: &egui::Context) {
        self.hide_until = None;
        if std::mem::take(&mut self.offscreen) {
            centre(ctx);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    fn switch_to(&mut self, ctx: &egui::Context, screen: Screen) {
        if screen == Screen::Settings && self.form.as_ref().is_none_or(|f| f.edit == f.saved) {
            self.load_form();
            self.start_autostart_job(ctx, None);
        }
        if screen != self.screen {
            self.screen = screen;
            self.screen_since = Instant::now();
        }
    }

    fn load_form(&mut self) {
        self.autostart_message = None;
        match load_config(None) {
            Ok((cfg, _, _)) => {
                let s = Settings::from_config(&cfg);
                // Every connection that could be used (switched off ones included), by name.
                let adapters = iface::list()
                    .map(|all| all.into_iter().filter(|i| i.is_usable()).map(|i| i.name).collect())
                    .unwrap_or_default();
                self.form = Some(SettingsForm {
                    edit: s.clone(),
                    saved: s,
                    message: None,
                    message_at: Instant::now(),
                    adapters,
                    include: cfg.links.include.clone(),
                });
                self.form_error = None;
            }
            Err(e) => {
                self.form = None;
                self.form_error = Some(format!(
                    "{e:#}\n\nFix the file (or rename it to start from the defaults), then press Reload."
                ));
            }
        }
    }

    /// Open the Settings screen, keeping any changes not saved yet.
    fn show_settings(&mut self, ctx: &egui::Context) {
        self.switch_to(ctx, Screen::Settings);
        self.reveal(ctx);
    }

    /// Save the Settings screen's changes; a running LinkFuse restarts if `restart`.
    fn save_settings(&mut self, restart: bool, phase: Phase) {
        let Some(form) = &mut self.form else { return };
        let restart_needed = needs_restart(&form.edit, &form.saved);
        let was_on = form.saved.notifications;
        let result = match paths::config_path() {
            Some(p) => settings::save(&p, &form.edit).map(|_| ()),
            None => Err(anyhow::anyhow!("%APPDATA% is not set")),
        };
        form.message_at = Instant::now();
        form.message = Some(match result {
            Ok(()) => {
                form.saved = form.edit.clone();
                let on = form.saved.notifications;
                let _ = self.commands.send(Command::SetNotifications { on, announce: on && !was_on });
                if restart && phase == Phase::Running {
                    let _ = self.commands.send(Command::Restart { system: self.system });
                    (true, "Saved. LinkFuse is restarting with the new settings.".into())
                } else if phase == Phase::Running && restart_needed {
                    (true, "Saved. The new settings apply the next time LinkFuse starts.".into())
                } else {
                    (true, "Saved.".into())
                }
            }
            Err(e) => (false, format!("Not saved: {e:#}")),
        });
        self.refresh_saved(true); // the tray shows the new settings at once
    }

    /// A cap followed the phone to its new name and LinkFuse saved that: the Settings screen shows
    /// the same, so saving it later doesn't put the old name back.
    fn take_cap_moves(&mut self) {
        let moves = std::mem::take(&mut lock(&self.shared).cap_moves);
        if moves.is_empty() {
            return;
        }
        if let Some(form) = &mut self.form {
            for m in &moves {
                form.saved.move_cap(&m.from, &m.to);
                form.edit.move_cap(&m.from, &m.to);
            }
        }
        self.refresh_saved(true);
    }

    /// Read the settings file again for the tray if it changed since the last read (or `force`).
    fn refresh_saved(&mut self, force: bool) {
        let stamp = paths::config_path().and_then(|p| std::fs::metadata(p).ok()).map(|m| (m.modified().ok(), m.len()));
        if !force && stamp == self.saved_stamp {
            return;
        }
        self.saved_stamp = stamp;
        self.saved = load_config(None)
            .map(|(cfg, _, _)| (Settings::from_config(&cfg), cfg.links.include.clone()))
            .map_err(|e| format!("{e:#}"));
    }

    fn refresh_adapters(&mut self) {
        if let Ok(all) = iface::list() {
            self.adapters = all.into_iter().filter(|i| i.is_usable()).map(|i| i.name).collect();
        }
    }

    /// Check (`change: None`) or switch on/off "Start when I log in" in the background: it runs
    /// Windows tools that take a moment.
    fn start_autostart_job(&mut self, ctx: &egui::Context, change: Option<bool>) {
        if self.autostart_job.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new().name("autostart".into()).spawn(move || {
            let result = change.map(|on| (if on { autostart::enable() } else { autostart::disable() }).map_err(|e| format!("{e:#}")));
            let _ = tx.send((result, autostart::status()));
            ctx.request_repaint();
        });
        match spawned {
            Ok(_) => self.autostart_job = Some(rx),
            Err(e) => tracing::warn!("could not check \"Start when I log in\": {e}"),
        }
    }

    fn poll_autostart_job(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.autostart_job else { return };
        let (result, status) = match rx.try_recv() {
            Ok(done) => done,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                self.autostart_job = None;
                return;
            }
        };
        self.autostart_job = None;
        let on = status == autostart::Status::On;
        self.autostart = Some(status);
        match result {
            None => {}
            Some(Ok(())) => {
                self.autostart_message = Some(if on {
                    (true, "On: LinkFuse will start in the tray after you log in.".into())
                } else {
                    (true, "Off: LinkFuse won't start by itself.".into())
                });
            }
            Some(Err(e)) => {
                // Refused (changed from the tray or the Settings screen): show why.
                self.show_settings(ctx);
                self.autostart_message = Some((false, e));
            }
        }
    }

    /// What the tray shows now.
    fn tray_model(&self) -> TrayModel {
        let s = lock(&self.shared);
        let up = s.status.as_ref().map_or(0, |st| st.links.iter().filter(|l| l.present && l.up).count());
        let (settings, include) = match &self.saved {
            Ok((st, include)) => (Some(st), include.as_slice()),
            Err(_) => (None, &[][..]),
        };
        TrayModel::new(&TrayInput {
            phase: s.phase,
            failed: s.error.is_some(),
            running: s.info.as_ref().map(|i| (i.system, up)),
            system: self.system,
            settings,
            include,
            adapters: &self.adapters,
            autostart: self.autostart.as_ref(),
            autostart_busy: self.autostart_job.is_some(),
        })
    }

    /// Start or stop LinkFuse (the window's power button and the tray's Start/Stop).
    fn start_or_stop(&mut self, phase: Phase) {
        match phase {
            Phase::Stopped => {
                let _ = self.commands.send(Command::Start { system: self.system });
            }
            Phase::Running => {
                let _ = self.commands.send(Command::Stop);
            }
            Phase::Starting | Phase::Stopping => {}
        }
    }

    fn on_tray(&mut self, ctx: &egui::Context, action: TrayAction) {
        let phase = lock(&self.shared).phase;
        match action {
            TrayAction::Show => self.reveal(ctx),
            TrayAction::ShowSettings => self.show_settings(ctx),
            TrayAction::Start if phase == Phase::Stopped => self.start_or_stop(phase),
            TrayAction::Stop if phase == Phase::Running => self.start_or_stop(phase),
            TrayAction::ToggleSystem if phase == Phase::Stopped => self.system = !self.system,
            TrayAction::ToggleAutostart => {
                let on = self.autostart != Some(autostart::Status::On);
                self.start_autostart_job(ctx, Some(on));
            }
            TrayAction::Quit => {
                // Gone at once: the tray icon and the window disappear now, and LinkFuse finishes
                // stopping (routes, adapter, usage) behind them.
                self.quitting = true;
                self.tray = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            // Start, Stop and the mode while LinkFuse is busy (their items are greyed out then).
            TrayAction::Start | TrayAction::Stop | TrayAction::ToggleSystem => {}
            setting => self.change_setting(ctx, phase, &setting),
        }
    }

    /// A settings item in the tray: change that one setting in the file, starting from what the
    /// file holds now. A running LinkFuse restarts to use it (notifications apply at once).
    fn change_setting(&mut self, ctx: &egui::Context, phase: Phase, action: &TrayAction) {
        if !matches!(phase, Phase::Running | Phase::Stopped) {
            return; // greyed out while LinkFuse starts or stops
        }
        let adapters = &self.adapters;
        let result = (|| -> anyhow::Result<Option<Change>> {
            let path = paths::config_path().context("%APPDATA% is not set")?;
            let (cfg, _, _) = load_config(None)?;
            let now = Settings::from_config(&cfg);
            let Some(change) = Change::from_action(action, &now, adapters, &cfg.links.include) else {
                return Ok(None);
            };
            let mut wanted = now;
            change.apply(&mut wanted);
            settings::save(&path, &wanted)?;
            Ok(Some(change))
        })();
        match result {
            Ok(None) => {}
            Ok(Some(change)) => {
                tracing::info!("tray: {}", change.describe());
                // The Settings screen shows the same, and won't write the old value back.
                if let Some(form) = &mut self.form {
                    change.apply(&mut form.saved);
                    change.apply(&mut form.edit);
                }
                self.refresh_saved(true);
                match change {
                    Change::Notifications(on) => {
                        let _ = self.commands.send(Command::SetNotifications { on, announce: on });
                    }
                    _ if phase == Phase::Running => {
                        let _ = self.commands.send(Command::Restart { system: self.system });
                    }
                    _ => {}
                }
            }
            Err(e) => {
                tracing::warn!("tray: the setting could not be changed: {e:#}");
                self.show_settings(ctx);
                if let Some(form) = &mut self.form {
                    form.message = Some((false, format!("Not saved: {e:#}")));
                    form.message_at = Instant::now();
                }
            }
        }
    }

    /// The bar across the top: icon and name, the screens, and LinkFuse's state.
    fn header(&mut self, ui: &mut egui::Ui, phase: Phase) {
        let ctx = ui.ctx().clone();
        let brand = self.brand.id();
        let frame = egui::Frame::new().fill(BG_RAISED).inner_margin(Margin::symmetric(20, 12));
        egui::Panel::top("header").frame(frame).show(ui, |ui| {
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(28.0, 28.0), Sense::hover());
                ui.painter().image(brand, rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE);
                ui.label(RichText::new("LinkFuse").font(theme::semibold(17.0)).color(TEXT));
                ui.add_space(14.0);
                let mut screen = self.screen;
                let tabs = [(Screen::Overview, "Overview"), (Screen::Settings, "Settings"), (Screen::Log, "Log")];
                if widgets::segmented(ui, egui::Id::unique("screens"), &tabs, &mut screen, true) {
                    self.switch_to(&ctx, screen);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (text, color, busy) = match phase {
                        Phase::Running => ("Running", GREEN, false),
                        Phase::Starting => ("Starting…", AMBER, true),
                        Phase::Stopping => ("Stopping…", AMBER, true),
                        Phase::Stopped => ("Off", TEXT_DIM, false),
                    };
                    widgets::pill(ui, text, color, true, busy);
                });
            });
        });
    }

    /// The bar that slides up from the bottom while the Settings screen has unsaved changes.
    fn save_bar(&mut self, ui: &mut egui::Ui, phase: Phase) {
        let Some(form) = &self.form else { return };
        let mut open = form.edit != form.saved;
        let restart = phase == Phase::Running && needs_restart(&form.edit, &form.saved);
        let mut action = None;
        let frame = egui::Frame::new().fill(BG_RAISED).inner_margin(Margin::symmetric(24, 12));
        egui::Panel::bottom("save-bar").frame(frame).resizable(false).show_collapsible(ui, &mut open, |ui| {
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(vec2(10.0, 20.0), Sense::hover());
                ui.painter().circle_filled(dot.center(), 4.0, AMBER);
                ui.label(RichText::new("You have unsaved changes").color(TEXT));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if restart && widgets::button(ui, "Save and restart", ButtonStyle::Primary(GREEN), true).clicked() {
                        action = Some(Some(true));
                    }
                    let style = if restart { ButtonStyle::Secondary } else { ButtonStyle::Primary(GREEN) };
                    if widgets::button(ui, "Save", style, true).clicked() {
                        action = Some(Some(false));
                    }
                    if widgets::button(ui, "Discard", ButtonStyle::Ghost, true).clicked() {
                        action = Some(None);
                    }
                });
            });
        });
        match action {
            Some(Some(restart)) => self.save_settings(restart, phase),
            Some(None) => {
                if let Some(form) = &mut self.form {
                    form.edit = form.saved.clone();
                    form.message = None;
                }
            }
            None => {}
        }
    }
}

/// One setting changed from the tray.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Change {
    Notifications(bool),
    Game(bool),
    AutoWeights(bool),
    DataSaver(bool),
    Ipv6(Ipv6Mode),
    Link { name: String, on: bool },
}

impl Change {
    /// What a tray click asks for, given the settings now (a check item flips its setting).
    /// `None` if nothing would change, or for switching off the last connection in use.
    fn from_action(action: &TrayAction, now: &Settings, adapters: &[String], include: &[String]) -> Option<Change> {
        Some(match action {
            TrayAction::ToggleNotifications => Change::Notifications(!now.notifications),
            TrayAction::ToggleGame => Change::Game(!now.game_enabled),
            TrayAction::ToggleAutoWeights => Change::AutoWeights(!now.auto_weights),
            TrayAction::ToggleDataSaver => Change::DataSaver(!now.data_saver),
            TrayAction::Ipv6(mode) if *mode != now.ipv6 => Change::Ipv6(*mode),
            TrayAction::ToggleLink(name) => {
                let item = connection_items(adapters, now, include).into_iter().find(|l| l.name.eq_ignore_ascii_case(name))?;
                if !item.enabled {
                    return None;
                }
                Change::Link { name: item.name, on: !item.on }
            }
            _ => return None,
        })
    }

    fn apply(&self, s: &mut Settings) {
        match self {
            Change::Notifications(on) => s.notifications = *on,
            Change::Game(on) => s.game_enabled = *on,
            Change::AutoWeights(on) => s.auto_weights = *on,
            Change::DataSaver(on) => s.data_saver = *on,
            Change::Ipv6(mode) => s.ipv6 = *mode,
            Change::Link { name, on } => s.set_excluded(name, !on),
        }
    }

    fn describe(&self) -> String {
        let onoff = |on: bool| if on { "on" } else { "off" };
        match self {
            Change::Notifications(on) => format!("notifications {}", onoff(*on)),
            Change::Game(on) => format!("game mode {}", onoff(*on)),
            Change::AutoWeights(on) => format!("automatic weights {}", onoff(*on)),
            Change::DataSaver(on) => format!("data saver {}", onoff(*on)),
            Change::Ipv6(mode) => format!("IPv6 {mode:?}"),
            Change::Link { name, on } => format!("connection {name} {}", onoff(*on)),
        }
    }
}

/// The tray icon's size in pixels: 16 at 100% display scale, 24 at 150%, 32 at 200%...
fn tray_icon_size(ctx: &egui::Context) -> u32 {
    let ppp = ctx.input(|i| i.viewport().native_pixels_per_point).unwrap_or(1.0);
    ((16.0 * ppp).round() as u32).clamp(16, 64)
}

impl eframe::App for LinkFuseApp {
    /// Runs before every frame, and also while the window is hidden (tray clicks and the
    /// controller's status updates wake it).
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if std::mem::take(&mut self.must_show) {
            self.reveal(ctx);
        }
        // The desktop shortcut was opened again while this window runs: come to the front.
        let now = Instant::now();
        if now >= self.next_show_check {
            self.next_show_check = now + SHOW_REQUEST_CHECK;
            if instance::take_show_request(paths::show_request_path().as_deref()) {
                self.reveal(ctx);
            }
        }
        // Keep looking even while hidden and idle (nothing else would wake the window).
        ctx.request_repaint_after(SHOW_REQUEST_CHECK);
        if let Some(until) = self.hide_until {
            if Instant::now() >= until {
                self.hide_until = None;
            } else {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                ctx.request_repaint_after(Duration::from_millis(200));
            }
        }
        self.poll_autostart_job(ctx);
        self.take_cap_moves();
        if self.tray.is_some() {
            // What the tray shows: the settings file, the taskbar's theme and the adapters can
            // change at any time (also outside LinkFuse), so look again every few seconds.
            if now >= self.next_tray_refresh {
                self.next_tray_refresh = now + TRAY_REFRESH;
                self.refresh_saved(false);
                self.light_taskbar = desktop::taskbar_is_light().unwrap_or(false);
            }
            if now >= self.next_adapters_refresh {
                self.next_adapters_refresh = now + ADAPTERS_REFRESH;
                self.refresh_adapters();
            }
            let actions = self.tray.as_mut().map(Tray::actions).unwrap_or_default();
            for action in actions {
                self.on_tray(ctx, action);
            }
            let (model, size, light) = (self.tray_model(), tray_icon_size(ctx), self.light_taskbar);
            if let Some(tray) = &mut self.tray {
                tray.show(&model, light, size);
            }
        }
        // X hides the window to the tray; only the tray's Quit stops LinkFuse. Without a tray
        // icon there'd be no way back, so then X quits as before.
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting && self.tray.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        // Started at login: the network may not be ready yet, so keep trying for a while.
        if let Some(until) = self.retry_until {
            let now = Instant::now();
            let (phase, failed) = {
                let s = lock(&self.shared);
                (s.phase, s.error.is_some())
            };
            if phase == Phase::Running || now >= until {
                self.retry_until = None;
            } else if phase == Phase::Stopped && failed && now >= self.next_retry {
                self.next_retry = now + LOGIN_RETRY_EVERY;
                let _ = self.commands.send(Command::Start { system: self.system });
            } else {
                ctx.request_repaint_after(LOGIN_RETRY_EVERY);
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let phase = lock(&self.shared).phase;
        self.header(ui, phase);
        if self.screen == Screen::Settings {
            self.save_bar(ui, phase);
        }
        let fade = widgets::appear(ui, self.screen_since, 0.0, SCREEN_FADE);
        egui::CentralPanel::default().frame(egui::Frame::new().fill(BG)).show(ui, |ui| {
            ui.multiply_opacity(fade);
            match self.screen {
                Screen::Log => self.log_ui(ui),
                screen => {
                    egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                        egui::Frame::new().inner_margin(Margin::symmetric(24, 20)).show(ui, |ui| {
                            if screen == Screen::Overview {
                                self.overview_ui(ui, phase);
                            } else {
                                self.settings_ui(ui, phase);
                            }
                        });
                    });
                }
            }
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Quitting stops LinkFuse: wait (bounded) until routes and the adapter are
        // removed and usage is saved.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        if self.commands.send(Command::Quit { done: done_tx }).is_ok() {
            let _ = done_rx.recv_timeout(Duration::from_secs(20));
        }
    }
}

/// Move the window to the middle of the screen (after a start off-screen).
fn centre(ctx: &egui::Context) {
    match egui::ViewportCommand::center_on_screen(ctx) {
        Some(cmd) => ctx.send_viewport_cmd(cmd),
        None => ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(120.0, 120.0))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn s() -> Settings {
        Settings {
            ipv6: Ipv6Mode::Route,
            game_enabled: true,
            auto_weights: true,
            data_saver: true,
            data_caps: BTreeMap::new(),
            excluded: BTreeSet::new(),
            notifications: true,
        }
    }

    #[test]
    fn only_notifications_change_without_a_restart() {
        let saved = s();
        let mut edit = s();
        edit.notifications = false;
        assert!(!needs_restart(&edit, &saved));
        edit.game_enabled = false;
        assert!(needs_restart(&edit, &saved));
        let mut caps = s();
        caps.data_caps.insert("Ethernet 3".into(), 512);
        assert!(needs_restart(&caps, &saved));
    }

    #[test]
    fn tray_toggles_flip_what_the_file_holds() {
        let now = s();
        assert_eq!(Change::from_action(&TrayAction::ToggleGame, &now, &[], &[]), Some(Change::Game(false)));
        assert_eq!(Change::from_action(&TrayAction::ToggleDataSaver, &now, &[], &[]), Some(Change::DataSaver(false)));
        assert_eq!(Change::from_action(&TrayAction::Ipv6(Ipv6Mode::Route), &now, &[], &[]), None, "already Route");
        assert_eq!(Change::from_action(&TrayAction::Ipv6(Ipv6Mode::Block), &now, &[], &[]), Some(Change::Ipv6(Ipv6Mode::Block)));
        let adapters = ["Ethernet 2".to_string(), "Ethernet 3".to_string()];
        let off = Change::from_action(&TrayAction::ToggleLink("ethernet 3".into()), &now, &adapters, &[]);
        assert_eq!(off, Some(Change::Link { name: "Ethernet 3".into(), on: false }));
        let mut one_left = s();
        one_left.set_excluded("Ethernet 3", true);
        assert_eq!(
            Change::from_action(&TrayAction::ToggleLink("Ethernet 2".into()), &one_left, &adapters, &[]),
            None,
            "the last connection in use stays on"
        );
    }
}
