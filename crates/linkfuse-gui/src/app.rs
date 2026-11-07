//! The LinkFuse window: Status, Settings and Log screens.

use crate::controller::{Command, Phase, SharedState, lock};
use crate::history::{History, Rate};
use crate::logbuf::LogLines;
use crate::autostart;
use crate::instance;
use crate::tray::{Tray, TrayAction, TrayState};
use eframe::egui::{self, Color32, RichText, Sense, Stroke, Vec2, pos2};
use linkfuse_core::config::{Ipv6Mode, MAX_DATA_CAP_MIB};
use linkfuse_core::{LinkSnapshot, iface, publicip};
use linkfuse_engine::format::{human_bytes, human_rate, latency_text, mib, state_text};
use linkfuse_engine::settings::{self, Settings};
use linkfuse_engine::{load_config, paths};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedSender;

const GREEN: Color32 = Color32::from_rgb(56, 170, 90);
const RED: Color32 = Color32::from_rgb(210, 70, 60);
const ORANGE: Color32 = Color32::from_rgb(225, 140, 40);
const DOWN_COLOR: Color32 = Color32::from_rgb(70, 150, 230);
const UP_COLOR: Color32 = Color32::from_rgb(230, 120, 60);
/// How often the window looks for a "show yourself" request from a second copy.
const SHOW_REQUEST_CHECK: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Status,
    Settings,
    Log,
}

/// The Settings screen's working copy.
struct SettingsForm {
    edit: Settings,
    /// What the file held when loaded, to tell whether anything changed.
    saved: Settings,
    message: Option<(bool, String)>,
    /// Connections Windows has now that could carry internet traffic.
    adapters: Vec<String>,
    /// `links.include` from the file: when set, only these adapters can be used.
    include: Vec<String>,
}

/// How long a start from the tray at login keeps retrying (the network may not be up yet).
const LOGIN_RETRY_FOR: Duration = Duration::from_secs(180);
const LOGIN_RETRY_EVERY: Duration = Duration::from_secs(5);

pub struct LinkFuseApp {
    commands: UnboundedSender<Command>,
    shared: SharedState,
    log: LogLines,
    screen: Screen,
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
    /// "Start when I log in" (read when the Settings screen opens).
    autostart: Option<autostart::Status>,
    autostart_message: Option<(bool, String)>,
    next_show_check: Instant,
}

/// How the window was started.
#[derive(Debug, Clone, Copy)]
pub struct StartOptions {
    /// Whole-system mode (default) or proxy mode only (`--proxy`).
    pub system: bool,
    /// Started at login (`--tray`): window hidden, retry while the network comes up.
    pub tray_only: bool,
}

impl LinkFuseApp {
    pub fn new(
        ctx: &egui::Context,
        commands: UnboundedSender<Command>,
        shared: SharedState,
        log: LogLines,
        opts: StartOptions,
    ) -> Self {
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
        Self {
            commands,
            shared,
            log,
            screen: Screen::Status,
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
            next_show_check: now,
        }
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

    fn load_form(&mut self) {
        self.autostart = Some(autostart::status());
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
        let actions = self.tray.as_ref().map(Tray::actions).unwrap_or_default();
        for action in actions {
            match action {
                TrayAction::Show => self.reveal(ctx),
                TrayAction::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        if let Some(tray) = &mut self.tray {
            let (state, tip) = {
                let s = lock(&self.shared);
                let up = s.status.as_ref().map_or(0, |st| st.links.iter().filter(|l| l.present && l.up).count());
                match s.phase {
                    Phase::Running => (TrayState::Running, format!("LinkFuse: running, {up} link(s) up")),
                    Phase::Starting => (TrayState::Busy, "LinkFuse: starting…".to_string()),
                    Phase::Stopping => (TrayState::Busy, "LinkFuse: stopping…".to_string()),
                    Phase::Stopped if s.error.is_some() => {
                        (TrayState::Stopped, "LinkFuse: stopped (error, click to see)".to_string())
                    }
                    Phase::Stopped => (TrayState::Stopped, "LinkFuse: stopped".to_string()),
                }
            };
            tray.show_state(state, &tip);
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
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("LinkFuse");
                ui.add_space(12.0);
                for (s, label) in [(Screen::Status, "Status"), (Screen::Settings, "Settings"), (Screen::Log, "Log")] {
                    if ui.selectable_value(&mut self.screen, s, label).clicked() && s == Screen::Settings {
                        self.load_form();
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (text, color) = match phase {
                        Phase::Running => ("Running", GREEN),
                        Phase::Starting => ("Starting…", ORANGE),
                        Phase::Stopping => ("Stopping…", ORANGE),
                        Phase::Stopped => ("Stopped", RED),
                    };
                    ui.label(RichText::new(text).color(color).strong());
                    // A status dot (drawn: the built-in font has no "●").
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                    ui.painter().circle_filled(rect.center(), 5.0, color);
                });
            });
            ui.add_space(4.0);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match self.screen {
                Screen::Status => self.status_ui(ui, phase),
                Screen::Settings => self.settings_ui(ui, phase),
                Screen::Log => log_ui(ui, &self.log),
            });
        });
        if self.screen == Screen::Log {
            // New log lines aren't otherwise a reason to redraw.
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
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

impl LinkFuseApp {
    fn status_ui(&mut self, ui: &mut egui::Ui, phase: Phase) {
        let shared = lock(&self.shared);
        let commands = &self.commands;
        let system = &mut self.system;
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let big = Vec2::new(120.0, 34.0);
            match phase {
                Phase::Stopped => {
                    if ui.add(egui::Button::new(RichText::new("Start").size(18.0)).min_size(big)).clicked() {
                        let _ = commands.send(Command::Start { system: *system });
                    }
                }
                Phase::Running => {
                    if ui.add(egui::Button::new(RichText::new("Stop").size(18.0)).min_size(big)).clicked() {
                        let _ = commands.send(Command::Stop);
                    }
                }
                Phase::Starting | Phase::Stopping => {
                    ui.add_enabled(false, egui::Button::new(RichText::new("…").size(18.0)).min_size(big));
                }
            }
            ui.add_space(10.0);
            ui.add_enabled_ui(phase == Phase::Stopped, |ui| {
                ui.checkbox(system, "Whole-system mode (all apps)")
                    .on_hover_text("Every app's traffic goes through LinkFuse. Needs administrator rights.\nOff: only apps set to use the local proxy (SOCKS5/HTTP).");
            });
        });
        if let Some(err) = &shared.error {
            ui.add_space(6.0);
            ui.colored_label(RED, err);
        }
        let (Some(info), Some(status)) = (&shared.info, &shared.status) else {
            if phase == Phase::Stopped && shared.error.is_none() {
                ui.add_space(6.0);
                ui.label("LinkFuse is stopped. Press Start.");
            }
            return;
        };
        ui.add_space(6.0);
        ui.label(info.mode);
        if info.system && info.config.game.enabled {
            ui.label("Game mode: ON - game traffic uses the lowest-latency link (marked GAME)");
        }
        ui.small(format!("Proxy: {}   ·   Config: {}", info.listening.join(", "), info.source));
        let total = shared.history.combined();
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Combined").strong());
            ui.label(RichText::new(format!("Down {}", human_rate(total.down))).color(DOWN_COLOR).strong());
            ui.label(RichText::new(format!("Up {}", human_rate(total.up))).color(UP_COLOR).strong());
        });
        ui.add_space(4.0);
        for s in &status.links {
            link_card(ui, s, &shared.history, status.game_link == Some(s.id));
        }
        for s in status.links.iter().filter(|s| s.present && s.capped) {
            ui.colored_label(
                ORANGE,
                format!(
                    "{} reached its daily cap ({} MiB). It's used only if other links go down; the count resets at midnight.",
                    s.name,
                    s.data_cap.map(mib).unwrap_or(0)
                ),
            );
        }
        for w in publicip::shared_line_warnings(&status.links) {
            ui.colored_label(ORANGE, w);
        }
    }

    fn settings_ui(&mut self, ui: &mut egui::Ui, phase: Phase) {
        ui.add_space(6.0);
        let path = paths::config_path();
        ui.small(format!(
            "Settings file: {}",
            path.as_ref().map_or_else(|| "(unknown: %APPDATA% is not set)".into(), |p| p.display().to_string())
        ));
        if let Some(e) = &self.form_error {
            ui.colored_label(RED, e);
            if ui.button("Reload").clicked() {
                self.load_form();
            }
            return;
        }
        if self.form.is_none() {
            self.load_form();
        }
        // Link names to offer caps for: links seen now, plus any already capped in the file.
        let seen: Vec<String> = lock(&self.shared)
            .status
            .as_ref()
            .map(|s| s.links.iter().filter(|l| l.present).map(|l| l.name.clone()).collect())
            .unwrap_or_default();
        let Some(form) = &mut self.form else { return };

        ui.add_space(8.0);
        ui.label(RichText::new("IPv6 internet traffic (whole-system mode)").strong());
        let ipv6 = [
            (Ipv6Mode::Block, "Block", "Refuse IPv6 so apps use IPv4, which LinkFuse balances and counts. Most reliable."),
            (Ipv6Mode::Route, "Route", "Carry IPv6 through LinkFuse over the links that have it (counted toward their caps). If none is up, apps use IPv4."),
            (Ipv6Mode::Pass, "Pass", "Leave IPv6 alone: it uses Windows' normal route and bypasses LinkFuse (not balanced, not counted)."),
        ];
        for (mode, name, help) in ipv6 {
            ui.horizontal(|ui| {
                ui.radio_value(&mut form.edit.ipv6, mode, name);
                ui.small(help);
            });
        }

        ui.add_space(8.0);
        ui.label(RichText::new("Connections").strong());
        ui.small("Untick a connection to keep LinkFuse off it (for example Wi-Fi that shares a line with your Ethernet).");
        connections_ui(ui, form);

        ui.add_space(8.0);
        ui.label(RichText::new("Balancing").strong());
        ui.checkbox(&mut form.edit.game_enabled, "Game mode: game traffic uses the lowest-latency link");
        ui.checkbox(&mut form.edit.auto_weights, "Automatic weights: faster links get more connections");

        ui.add_space(8.0);
        ui.label(RichText::new("Notifications").strong());
        ui.checkbox(
            &mut form.edit.notifications,
            "Tell me when a connection stops working, comes back, or reaches its daily cap",
        );

        ui.add_space(8.0);
        ui.label(RichText::new("Daily data caps").strong());
        ui.small("For links that cost money per GB (e.g. phone tethering). Once reached, the link is used only if the others are down.");
        let mut names: Vec<String> = form.edit.data_caps.keys().cloned().collect();
        for n in &seen {
            if !names.iter().any(|k| k.eq_ignore_ascii_case(n)) {
                names.push(n.clone());
            }
        }
        names.sort_by_key(|n| n.to_lowercase());
        if names.is_empty() {
            ui.small("(No links seen yet: start LinkFuse to list them.)");
        }
        egui::Grid::new("caps").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
            for name in names {
                let key = form.edit.data_caps.keys().find(|k| k.eq_ignore_ascii_case(&name)).cloned();
                let mut on = key.is_some();
                let label = if seen.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                    name.clone()
                } else {
                    format!("{name} (not connected)")
                };
                if ui.checkbox(&mut on, label).changed() {
                    if on {
                        form.edit.data_caps.insert(name.clone(), 1024);
                    } else if let Some(k) = &key {
                        form.edit.data_caps.remove(k);
                    }
                }
                if let Some(v) = key.as_ref().and_then(|k| form.edit.data_caps.get_mut(k)) {
                    ui.add(egui::DragValue::new(v).range(1..=MAX_DATA_CAP_MIB).speed(16.0).suffix(" MiB per day"));
                } else {
                    ui.label("");
                }
                ui.end_row();
            }
        });

        ui.add_space(12.0);
        let changed = form.edit != form.saved;
        let mut action = None;
        ui.horizontal(|ui| {
            if ui.add_enabled(changed, egui::Button::new("Save")).clicked() {
                action = Some(false);
            }
            if phase == Phase::Running && ui.add_enabled(changed, egui::Button::new("Save and restart LinkFuse")).clicked() {
                action = Some(true);
            }
            if ui.add_enabled(changed, egui::Button::new("Undo changes")).clicked() {
                form.edit = form.saved.clone();
                form.message = None;
            }
        });
        if let Some(restart) = action {
            form.message = Some(match path.as_deref().map(|p| settings::save(p, &form.edit)) {
                Some(Ok(_)) => {
                    form.saved = form.edit.clone();
                    if restart {
                        let _ = self.commands.send(Command::Restart { system: self.system });
                        (true, "Saved. LinkFuse is restarting with the new settings.".into())
                    } else if phase == Phase::Running {
                        (true, "Saved. The new settings apply the next time LinkFuse starts.".into())
                    } else {
                        (true, "Saved.".into())
                    }
                }
                Some(Err(e)) => (false, format!("Not saved: {e:#}")),
                None => (false, "Not saved: %APPDATA% is not set.".into()),
            });
        }
        if let Some((ok, msg)) = &form.message {
            ui.colored_label(if *ok { GREEN } else { RED }, msg);
        }
        self.startup_ui(ui);
    }

    /// "Start when I log in": a Windows task, changed at once (not part of Save).
    fn startup_ui(&mut self, ui: &mut egui::Ui) {
        ui.add_space(16.0);
        ui.separator();
        ui.label(RichText::new("Startup").strong());
        let status = self.autostart.get_or_insert_with(autostart::status).clone();
        match &status {
            autostart::Status::Unavailable(why) => {
                ui.add_enabled(false, egui::Checkbox::new(&mut false, "Start LinkFuse when I log in"));
                ui.small(why);
            }
            _ => {
                let mut on = status == autostart::Status::On;
                let response = ui.checkbox(&mut on, "Start LinkFuse when I log in (in the tray, whole-system mode)");
                if status == autostart::Status::OtherTarget {
                    ui.small("A LinkFuse startup task exists but starts another program or copy. Tick to point it at this copy.");
                }
                if response.changed() {
                    let result = if on { autostart::enable() } else { autostart::disable() };
                    self.autostart_message = Some(match result {
                        Ok(()) if on => (true, "On: LinkFuse will start in the tray after you log in.".into()),
                        Ok(()) => (true, "Off: LinkFuse won't start by itself.".into()),
                        Err(e) => (false, format!("{e:#}")),
                    });
                    self.autostart = Some(autostart::status());
                }
            }
        }
        if let Some((ok, msg)) = &self.autostart_message {
            ui.colored_label(if *ok { GREEN } else { RED }, msg);
        }
    }
}

/// One "use this connection" checkbox per adapter. The last connection in use can't be switched
/// off (LinkFuse would have nothing to send traffic through).
fn connections_ui(ui: &mut egui::Ui, form: &mut SettingsForm) {
    let mut names = form.adapters.clone();
    for n in &form.edit.excluded {
        if !names.iter().any(|a| a.eq_ignore_ascii_case(n)) {
            names.push(n.clone());
        }
    }
    names.sort_by_key(|n| n.to_lowercase());
    if names.is_empty() {
        ui.small("(No connections found.)");
        return;
    }
    let included = |n: &str| form.include.is_empty() || form.include.iter().any(|i| i.eq_ignore_ascii_case(n));
    let in_use = names.iter().filter(|n| included(n) && !form.edit.is_excluded(n)).count();
    for name in names {
        let connected = form.adapters.iter().any(|a| a.eq_ignore_ascii_case(&name));
        let mut on = !form.edit.is_excluded(&name);
        let label = if connected { name.clone() } else { format!("{name} (not connected)") };
        if !included(&name) {
            ui.add_enabled(false, egui::Checkbox::new(&mut false, label))
                .on_disabled_hover_text("Your settings file limits LinkFuse to the connections in links.include.");
            continue;
        }
        let last = on && in_use <= 1;
        let response = ui
            .add_enabled(!last, egui::Checkbox::new(&mut on, label))
            .on_disabled_hover_text("LinkFuse needs at least one connection.");
        if response.changed() {
            form.edit.set_excluded(&name, !on);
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

fn link_card(ui: &mut egui::Ui, s: &LinkSnapshot, history: &History, game: bool) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let state = state_text(s);
        let checking = state == "DOWN" && s.rtt_ms.is_none() && s.latency.is_none();
        let (state, color) = match state {
            "UP" => ("UP", GREEN),
            "CAPPED" => ("CAPPED", ORANGE),
            _ if checking => ("checking…", ORANGE),
            other => (other, RED),
        };
        ui.horizontal(|ui| {
            if game {
                ui.label(RichText::new("GAME").color(ORANGE).strong()).on_hover_text("Used for game traffic (lowest, most stable latency)");
            }
            ui.label(RichText::new(&s.name).strong().size(16.0));
            ui.label(RichText::new(s.kind.to_string()).weak());
            ui.label(RichText::new(state).color(color).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(s.public_ip.map_or_else(|| "public IP: checking…".into(), |ip| format!("public IP {ip}")));
            });
        });
        let now = history.current(s.id);
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Down {}", human_rate(now.down))).color(DOWN_COLOR));
            ui.label(RichText::new(format!("Up {}", human_rate(now.up))).color(UP_COLOR));
            ui.label(format!("latency {}", latency_text(s)));
            ui.label(format!("weight {} ({})", s.weight, if s.weight_manual { "fixed" } else { "auto" }));
            ui.label(format!("{} open", s.active));
        });
        sparkline(ui, history.rates(s.id).collect());
        match s.data_cap {
            Some(cap) if cap > 0 => {
                let frac = (s.used_today as f64 / cap as f64).clamp(0.0, 1.0) as f32;
                ui.label(format!("Today {} of {} MiB ({:.0}%)", mib(s.used_today), mib(cap), frac * 100.0));
                ui.add(egui::ProgressBar::new(frac).desired_height(6.0).fill(if s.capped { ORANGE } else { DOWN_COLOR }));
            }
            _ => {
                ui.label(format!("Today {}", human_bytes(s.used_today)));
            }
        }
    });
    ui.add_space(4.0);
}

/// Two lines (download, upload) over the last two minutes, scaled to the highest value shown.
fn sparkline(ui: &mut egui::Ui, rates: Vec<Rate>) {
    let size = Vec2::new(ui.available_width(), 44.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 3.0, ui.visuals().extreme_bg_color);
    let max = rates.iter().map(|r| r.down.max(r.up)).fold(16_000.0_f64, f64::max); // floor: 128 kbit/s
    let step = rect.width() / (crate::history::SAMPLES.saturating_sub(1).max(1)) as f32;
    let start = crate::history::SAMPLES.saturating_sub(rates.len());
    let point = |i: usize, v: f64| {
        let x = rect.left() + (start + i) as f32 * step;
        let y = rect.bottom() - 2.0 - ((v / max) as f32) * (rect.height() - 4.0);
        pos2(x, y)
    };
    if rates.len() >= 2 {
        let down: Vec<_> = rates.iter().enumerate().map(|(i, r)| point(i, r.down)).collect();
        let up: Vec<_> = rates.iter().enumerate().map(|(i, r)| point(i, r.up)).collect();
        painter.line(up, Stroke::new(1.5, UP_COLOR));
        painter.line(down, Stroke::new(1.5, DOWN_COLOR));
    }
    painter.text(
        rect.left_top() + Vec2::new(4.0, 2.0),
        egui::Align2::LEFT_TOP,
        format!("{} max · 2 min", human_rate(max)),
        egui::FontId::proportional(10.0),
        ui.visuals().weak_text_color(),
    );
}

fn log_ui(ui: &mut egui::Ui, log: &LogLines) {
    ui.add_space(6.0);
    ui.small(format!(
        "Latest log lines (full log: {})",
        paths::gui_log_path().map_or_else(|| "-".into(), |p| p.display().to_string())
    ));
    ui.add_space(4.0);
    egui::ScrollArea::vertical().id_salt("log").stick_to_bottom(true).auto_shrink(false).show(ui, |ui| {
        for line in log.snapshot() {
            ui.label(RichText::new(line).monospace().size(11.0));
        }
    });
}
