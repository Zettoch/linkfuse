//! The LinkFuse window (Overview, History, Settings and Log) and its tray icon.
//!
//! This module holds the window's state and everything around the screens: the header, the bar
//! that offers to save changed settings, the tray, "Start when I log in", and coming to the front
//! when LinkFuse is opened again. The screens themselves are in the child modules. Without a
//! settings file the window shows the first-run setup instead, and LinkFuse doesn't start.

mod data_use_page;
mod log_page;
mod overview;
mod settings_page;
mod setup_page;
mod tunnel_card;

use crate::autostart;
use crate::controller::{Command, Phase, SharedState, lock};
use crate::instance;
use crate::logbuf::LogLines;
use crate::setup::{self, Check, CheckUpdate, FinishStep, Setup};
use crate::theme::{self, *};
use crate::tray::{Tray, TrayAction, TrayInput, TrayModel, connection_items};
use crate::update::UpdateCheck;
use crate::widgets::{self, ButtonStyle};
use anyhow::Context as _;
use eframe::egui::{self, Align, Color32, Layout, Margin, Rect, RichText, Sense, pos2, vec2};
use linkfuse_core::config::{DataSaver, Ipv6Mode, TunnelConfig, TunnelMode};
use linkfuse_core::metered::{self, CapReason};
use linkfuse_core::{Config, desktop, iface};
use linkfuse_engine::pairing_record::PairingStore;
use linkfuse_engine::settings::{self, Settings};
use linkfuse_engine::{load_config, paths};
use std::path::Path;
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
    History,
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
    /// What the last save's message says about a pairing changed outside the window, alone.
    pairing_message: Option<String>,
    /// Connections Windows has now that could carry internet traffic.
    adapters: Vec<String>,
    /// `links.include` from the file: when set, only these adapters can be used.
    include: Vec<String>,
    /// Connections that look like they should have a daily cap, and why (from the metered job).
    /// Only shown as text: a cap is set only by the user's switch.
    suggest: Vec<(String, CapReason)>,
    /// The Tunnel card's own state (pairing fields, text being typed).
    tunnel: tunnel_card::TunnelForm,
}

impl SettingsForm {
    /// Take the metered job's result. It only changes what the caps card says, never a cap.
    fn set_suggestions(&mut self, suggest: Vec<(String, CapReason)>) {
        self.suggest = suggest;
    }

    /// Why `name` (matched ignoring case) might need a cap, if it might.
    fn suggestion(&self, name: &str) -> Option<CapReason> {
        self.suggest.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, r)| *r)
    }
}

/// Whether going from `saved` to `edit` needs a running LinkFuse to restart (notifications, the
/// tunnel's settings, bonding, games and keeping apps on LinkFuse apply at once; everything else is read at start).
fn needs_restart(edit: &Settings, saved: &Settings) -> bool {
    let mut edit = edit.clone();
    edit.notifications = saved.notifications;
    edit.tunnel_mode = saved.tunnel_mode;
    edit.tunnel_server = saved.tunnel_server;
    edit.tunnel_server_key.clone_from(&saved.tunnel_server_key);
    edit.tunnel_apps.clone_from(&saved.tunnel_apps);
    edit.tunnel_domains.clone_from(&saved.tunnel_domains);
    edit.tunnel_priority = saved.tunnel_priority;
    edit.bonding.clone_from(&saved.bonding);
    edit.games.clone_from(&saved.games);
    edit.keep_apps_inside = saved.keep_apps_inside;
    edit.outside_apps.clone_from(&saved.outside_apps);
    edit != *saved
}

/// What the Settings screen says while the engine refuses settings that were saved (see
/// `Shared::refused`).
fn apply_error_text(why: &str) -> String {
    format!("Saved, but not applied: {}", tunnel_card::sentence(why))
}

/// What shows of the last save's message (ok, text). Next to an apply error "Saved" would
/// contradict it, so only a failed save shows then, and what the message says about a changed
/// pairing.
fn shown_message(apply_error: bool, form: &SettingsForm) -> Option<(bool, String)> {
    let (ok, text) = form.message.clone()?;
    if apply_error && ok { form.pairing_message.clone().map(|m| (true, m)) } else { Some((ok, text)) }
}

/// The commands that give a running LinkFuse the settings just read from the file, when it
/// refused the ones before (`bonding_games`, `inside`): the file may have been fixed by hand.
/// The error goes when they work.
fn apply_again(bonding_games: bool, inside: bool, cfg: &Config) -> Vec<Command> {
    let mut commands = Vec::new();
    if bonding_games {
        commands.push(Command::SetBondingAndGames { bonding: cfg.bonding.clone(), games: cfg.games.clone() });
    }
    if inside {
        commands.push(keep_inside_command(cfg));
    }
    commands
}

/// The command for `system.keep_apps_inside` and `system.outside_apps` as the file has them.
fn keep_inside_command(cfg: &Config) -> Command {
    Command::SetKeepInside { on: cfg.system.keep_apps_inside, apps: cfg.system.outside_apps.clone() }
}

/// [`save_form_checked`] when every pairing has its record (for tests).
#[cfg(test)]
fn save_form(form: &mut SettingsForm, path: Option<&Path>, restart: bool, phase: Phase, system: bool) -> Vec<Command> {
    save_form_checked(form, path, restart, phase, system, &|_| tunnel_card::RecordState::Confirmed)
}

/// The Save message when a running whole-system LinkFuse takes a tunnel change with the mode Off.
const TUNNEL_OFF_TEXT: &str = "Saved. The tunnel is off: new connections go direct.";

/// The Save message when a running tunnel takes another priority setting: it needs a new client.
const PRIORITY_TEXT: &str = "Saved. The priority changed, so connections through the tunnel restart.";

/// Save the Settings screen's changes to `path` (`None`: there is no place for the file) and
/// set the form's message. Returns the commands for the controller: notifications, then a
/// restart (`restart` and running), or else the tunnel's changes (applied without a restart).
/// `record`: the pairing record's state for a pairing (see `tunnel_card::RecordState::look`).
fn save_form_checked(
    form: &mut SettingsForm,
    path: Option<&Path>,
    restart: bool,
    phase: Phase,
    system: bool,
    record: &dyn Fn(&TunnelConfig) -> tunnel_card::RecordState,
) -> Vec<Command> {
    form.message_at = Instant::now();
    form.pairing_message = None;
    // Text typed in the Apps or Sites field but not added: add it now, or save nothing.
    if !form.add_pending_entries() {
        form.message = Some((false, NOT_ADDED_TEXT.into()));
        return Vec::new();
    }
    let was_on = form.saved.notifications;
    let before = form.saved.clone();
    // Only what the user changed is written: the rest stays as the file has it now (a pairing or
    // a mode written outside the window). The server and key are only changed by pairing.
    let result = match path {
        Some(p) => settings::save_changes(p, &before, &form.edit),
        None => Err(anyhow::anyhow!("%APPDATA% is not set to a plain full path")),
    };
    let mut commands = Vec::new();
    form.message = Some(match result {
        Ok(cfg) => {
            // A pairing made elsewhere since the form was read (`linkfuse server pair`, or
            // another program) is taken over; the tunnel then restarts with it below. Say so.
            let record = record(&cfg.tunnel);
            let in_record = record == tunnel_card::RecordState::Confirmed;
            let changed = pairing_changed(&before, &cfg.tunnel, phase == Phase::Running && system, &record);
            if let Some(c) = &changed {
                tracing::warn!("{}", c.log);
            }
            // The form now shows the file: what the user changed, and what others changed.
            form.edit = Settings::from_config(&cfg);
            form.saved = form.edit.clone();
            // Against what the window read before: the user's changes and those made outside the
            // window since. A running LinkFuse has neither until it starts again.
            let restart_needed = needs_restart(&form.saved, &before);
            let on = form.saved.notifications;
            commands.push(Command::SetNotifications { on, announce: on && !was_on });
            let restarting = restart && phase == Phase::Running;
            // A restart reads the file, so the tunnel needs no command of its own then.
            let tunnel = tunnel_card::tunnel_change(&before, &form.saved).filter(|_| !restarting);
            // Bonding and games go first: the tunnel's new rules are built with them. The file's
            // values, never the engine's copy (that keeps a capped link's name from before a phone
            // moved).
            let bonding_games = tunnel_card::bonding_or_games_changed(&before, &form.saved) && !restarting;
            if bonding_games {
                commands.push(Command::SetBondingAndGames { bonding: cfg.bonding.clone(), games: cfg.games.clone() });
            }
            let inside = |s: &Settings| (s.keep_apps_inside, s.outside_apps.clone());
            if inside(&before) != inside(&form.saved) && !restarting {
                commands.push(keep_inside_command(&cfg));
            }
            match tunnel {
                Some(tunnel_card::TunnelEdit::Rules) => commands.push(Command::SetTunnelRules(cfg.tunnel)),
                Some(tunnel_card::TunnelEdit::Server) => commands.push(Command::RestartTunnel(cfg.tunnel)),
                None => {}
            }
            // A running whole-system LinkFuse takes the tunnel change at once.
            let live_tunnel = phase == Phase::Running
                && system
                && (tunnel.is_some() || bonding_games)
                && tunnel_card::is_paired(&form.saved);
            let text = if restarting {
                commands.push(Command::Restart { system });
                "Saved. LinkFuse is restarting with the new settings."
            } else if phase == Phase::Running && restart_needed {
                "Saved. The new settings apply the next time LinkFuse starts."
            } else if live_tunnel && form.saved.tunnel_mode == TunnelMode::Off {
                // Direct whether or not the pairing is confirmed.
                TUNNEL_OFF_TEXT
            } else if live_tunnel
                && in_record
                && before.tunnel_mode != TunnelMode::Off
                && before.tunnel_priority != form.saved.tunnel_priority
            {
                PRIORITY_TEXT
            } else if live_tunnel && in_record {
                "Saved. New connections follow the new tunnel settings."
            } else {
                "Saved."
            };
            match changed {
                Some(c) => {
                    let message = format!("{text} {}", c.message);
                    form.pairing_message = Some(c.message);
                    (true, message)
                }
                None => (true, text.into()),
            }
        }
        Err(e) => (false, format!("Not saved: {e:#}")),
    });
    commands
}

/// The Save message when text typed in the Apps or Sites field can't be added.
const NOT_ADDED_TEXT: &str = "Not saved: what you typed in a list can't be added. See the message under the field.";

/// A pairing in the settings file that is not the one the window loaded.
struct PairingChange {
    /// For the Save message: the new server and the key's fingerprint.
    message: String,
    /// For the log: the key's fingerprint only (no address in logs).
    log: String,
}

/// Whether the file's `[tunnel]` (just saved) names another server or key than `loaded`, what
/// the window read before. Another program (or `linkfuse server pair`) changed it in between.
/// `live`: a running LinkFuse in whole-system mode takes the new pairing at once.
/// `record`: the pairing record's state for the new pairing; unless it is confirmed, the tunnel
/// stays off.
fn pairing_changed(
    loaded: &Settings,
    file: &TunnelConfig,
    live: bool,
    record: &tunnel_card::RecordState,
) -> Option<PairingChange> {
    use tunnel_card::RecordState;
    if loaded.tunnel_server == file.server && loaded.tunnel_server_key == file.server_key {
        return None;
    }
    let key = file.server_key.as_deref().and_then(|k| linkfuse_engine::pairing::PublicKey::from_base64(k).ok());
    Some(match (file.server, key) {
        (Some(server), Some(key)) => {
            let fp = linkfuse_engine::pairing::fingerprint(&key);
            let then = match record {
                RecordState::Confirmed if file.mode == TunnelMode::Off => {
                    "LinkFuse keeps the pairing and the tunnel stays off"
                }
                RecordState::Confirmed if live => "the tunnel now uses it",
                RecordState::Confirmed => "LinkFuse keeps it",
                // LinkFuse can't tell: Windows didn't say who the user is, or the registry can't be read.
                RecordState::Failed(why) if linkfuse_engine::pairing_record::unknown_user_advice(why).is_some() => {
                    "LinkFuse couldn't find your Windows user, so the tunnel stays off"
                }
                RecordState::Failed(_) => "the pairing record can't be read, so the tunnel stays off",
                _ => "it isn't confirmed, so the tunnel stays off",
            };
            PairingChange {
                message: format!("The pairing in the settings file changed to {server} (key {fp}); {then}."),
                log: format!(
                    "the settings file was paired with another tunnel server (key {fp}) since the window read it"
                ),
            }
        }
        _ => PairingChange {
            message: "The pairing in the settings file was removed.".into(),
            log: "the tunnel pairing was removed from the settings file since the window read it".into(),
        },
    })
}

/// A finished background job on "Start when I log in": the change's result (if it was a change)
/// and the status afterwards.
type AutostartDone = (Option<Result<(), String>>, autostart::Status);

/// The usable connections that should have a daily cap, and why. Runs on the metered job's
/// thread. If Windows can't say which connections are metered, only the phone rule is used.
fn cap_suggestions() -> Vec<(String, CapReason)> {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let Ok(ifaces) = iface::list() else { return Vec::new() };
    let costs = metered::costs().unwrap_or_else(|e| {
        if WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::debug!("could not ask Windows which connections are metered: {e}");
        } else {
            tracing::warn!("could not ask Windows which connections are metered: {e}");
        }
        Default::default()
    });
    metered::suggestions(&ifaces, &costs)
}

/// Connection names to compare lists by: lowercase, sorted, each once.
fn link_set(names: &[String]) -> Vec<String> {
    let mut set: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
    set.sort();
    set.dedup();
    set
}

/// How long a start from the tray at login keeps retrying (the network may not be up yet).
const LOGIN_RETRY_FOR: Duration = Duration::from_secs(180);
const LOGIN_RETRY_EVERY: Duration = Duration::from_secs(5);

/// What the window does when it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupAction {
    /// Start LinkFuse now. `hidden`: keep the window in the tray (`--tray`).
    Start { hidden: bool },
    /// No settings file yet: show the first-run setup and don't start. The window is shown even
    /// with `--tray`, or the user would never see the setup.
    ShowSetup,
}

/// The settings file, as found when the window opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigFile {
    Found,
    Missing,
    /// There is no place for it (see `paths::problems`).
    NoPath,
}

fn startup_action(config: ConfigFile, tray_only: bool) -> StartupAction {
    match config {
        ConfigFile::Missing => StartupAction::ShowSetup,
        // Without a place for the file, Finish could never save: start with the defaults, as
        // before the setup existed.
        ConfigFile::Found | ConfigFile::NoPath => StartupAction::Start { hidden: tray_only },
    }
}

/// Whether the settings file at `path` (`None`: no place for it) exists. Checked once, when the
/// window opens.
fn config_file(path: Option<&std::path::Path>) -> ConfigFile {
    match path {
        None => ConfigFile::NoPath,
        Some(p) if p.is_file() => ConfigFile::Found,
        Some(_) => ConfigFile::Missing,
    }
}

/// While the first-run setup is open, nothing in the tray may start LinkFuse or write the
/// settings file: every item except Quit only shows the window.
fn tray_action_in_setup(action: TrayAction) -> TrayAction {
    match action {
        TrayAction::Quit => TrayAction::Quit,
        _ => TrayAction::Show,
    }
}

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
    /// *Check for updates* on the Settings screen.
    update: UpdateCheck,
    /// A look at which connections Windows marks as metered (and phones), for the caps card.
    metered_job: Option<Receiver<Vec<(String, CapReason)>>>,
    /// The running LinkFuse's connections when the last metered job started (see `link_set`).
    metered_seen: Vec<String>,
    /// The first-run setup's look at the connections and their public IPs, while under way.
    setup_job: Option<Receiver<CheckUpdate>>,
    /// The History screen (its file is read only while it's shown).
    data_use: data_use_page::DataUse,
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
    /// The first-run setup, while it is shown (there was no settings file). LinkFuse doesn't
    /// start until it is finished.
    setup: Option<Setup>,
    /// Where the pairing records are kept (the registry), for the Tunnel card. Its Windows user
    /// comes from `user`.
    pairing: Option<std::sync::Arc<dyn PairingStore>>,
    /// Whether the window runs as administrator, and the Windows user: asked on a thread of its
    /// own when the window opens.
    user: tunnel_card::WindowsUser,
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
        let config = config_file(paths::config_path().as_deref());
        if config == ConfigFile::NoPath {
            tracing::warn!("no place for a settings file, so no first-run setup: starting with the defaults");
        }
        let (setup, hidden) = match startup_action(config, opts.tray_only) {
            StartupAction::Start { hidden } => {
                // Start right away, like the old desktop shortcut did.
                let _ = commands.send(Command::Start { system: opts.system });
                (None, hidden)
            }
            StartupAction::ShowSetup => {
                tracing::info!(
                    "no settings file yet: showing the first-run setup; LinkFuse starts when it is finished"
                );
                (Some(Setup::default()), false)
            }
        };
        let now = Instant::now();
        // The window's pairing store learns the Windows user from `user`, never from a `whoami`
        // of its own on the window's thread.
        let user = tunnel_card::WindowsUser::default();
        let mut app = Self {
            commands,
            shared,
            log,
            screen: Screen::Overview,
            screen_since: now,
            system: opts.system,
            form: None,
            form_error: None,
            // Started hidden (`--tray`) but it must be seen: no tray icon, or the setup.
            must_show: opts.tray_only && (tray.is_none() || !hidden),
            hide_until: (hidden && tray.is_some()).then(|| now + Duration::from_secs(5)),
            offscreen: opts.tray_only,
            tray,
            quitting: false,
            // Never during the setup: nothing starts until it is finished.
            retry_until: hidden.then(|| now + LOGIN_RETRY_FOR),
            next_retry: now + LOGIN_RETRY_EVERY,
            autostart: None,
            autostart_message: None,
            autostart_job: None,
            update: UpdateCheck::default(),
            metered_job: None,
            metered_seen: Vec::new(),
            setup_job: None,
            data_use: Default::default(),
            next_show_check: now,
            saved: Err("not read yet".into()),
            saved_stamp: None,
            adapters: Vec::new(),
            light_taskbar: false,
            next_tray_refresh: now,
            next_adapters_refresh: now,
            brand: texture(ctx, "linkfuse-icon", 64, &linkfuse_icon::app_rgba(64)),
            mark: texture(ctx, "linkfuse-mark", 128, &linkfuse_icon::mark_rgba(128, linkfuse_icon::Rgb(255, 255, 255))),
            setup,
            pairing: linkfuse_engine::user_pairing_store_with(user.lookup()),
            user,
        };
        app.ask_windows_user(ctx);
        app.refresh_saved(true);
        app.start_autostart_job(ctx, None);
        if app.setup.is_some() {
            app.start_setup_check(ctx);
        }
        app
    }

    /// The first-run setup: find the connections and look up their public IPs in the background
    /// (the lookups take up to 15 s). Also finds which ones might need a cap.
    fn start_setup_check(&mut self, ctx: &egui::Context) {
        if self.setup_job.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new().name("setup-check".into()).spawn(move || {
            let send = |update| {
                let _ = tx.send(update);
                ctx.request_repaint();
            };
            setup::check_connections(send, cap_suggestions);
        });
        match spawned {
            Ok(_) => {
                self.setup_job = Some(rx);
                if let Some(s) = &mut self.setup {
                    s.check = Check::Listing;
                }
            }
            Err(e) => tracing::warn!("setup: could not look for connections: {e}"),
        }
    }

    fn poll_setup_job(&mut self) {
        let Some(rx) = &self.setup_job else { return };
        let mut updates = Vec::new();
        let over = loop {
            match rx.try_recv() {
                Ok(u) => {
                    let done = matches!(u, CheckUpdate::Done(_));
                    updates.push(u);
                    if done {
                        break true;
                    }
                }
                Err(TryRecvError::Empty) => break false,
                Err(TryRecvError::Disconnected) => break true,
            }
        };
        if over {
            self.setup_job = None;
        }
        let Some(s) = &mut self.setup else { return };
        for u in updates {
            s.apply_check(u);
        }
        if over {
            s.check = Check::Done;
        }
    }

    /// Finish the first-run setup: save its choices, then change "Start when I log in" if asked
    /// (a failure there shows on the Settings screen as usual), then start LinkFuse and show the
    /// Overview. If the save fails, the setup stays open with the error and nothing starts.
    fn finish_setup(&mut self, ctx: &egui::Context) {
        let Some(setup) = &mut self.setup else { return };
        let save = |s: &Setup| -> anyhow::Result<()> {
            let path = paths::config_path().context("%APPDATA% is not set to a plain full path")?;
            setup::save_choices(&path, s)
        };
        let Some(steps) = setup.finish(self.autostart.as_ref(), save) else { return };
        tracing::info!("first-run setup finished: settings saved");
        self.setup = None;
        self.setup_job = None;
        for step in steps {
            match step {
                FinishStep::Autostart(on) => {
                    // The only job before Finish is the first check, and the change is asked for
                    // only once its status is known, which ends that job. So none runs here.
                    debug_assert!(self.autostart_job.is_none(), "a \"Start when I log in\" job is under way");
                    if self.autostart_job.is_some() {
                        tracing::warn!(
                            "first-run setup: \"Start when I log in\" was not changed: a check of it was under way"
                        );
                    }
                    self.start_autostart_job(ctx, Some(on));
                }
                FinishStep::Start => {
                    let _ = self.commands.send(Command::Start { system: self.system });
                }
            }
        }
        // The Settings screen and the tray read the new file.
        self.form = None;
        self.refresh_saved(true);
        self.screen = Screen::Overview;
        self.screen_since = Instant::now();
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
            self.load_form(ctx);
            self.start_autostart_job(ctx, None);
        }
        if screen == Screen::History && screen != self.screen {
            self.data_use.reread();
        }
        if screen != self.screen {
            self.screen = screen;
            self.screen_since = Instant::now();
        }
    }

    /// Ask Windows (`whoami`) whether the window runs as administrator, and who the user is, on
    /// a thread of its own; nothing when the user is known already or a question is under way.
    fn ask_windows_user(&mut self, ctx: &egui::Context) {
        let ctx = ctx.clone();
        self.user.ask(
            || (linkfuse_core::hardening::is_elevated(), linkfuse_core::hardening::current_user_sid()),
            move || ctx.request_repaint(),
        );
    }

    /// The answer about the Windows user has come: the Tunnel card takes it, and looks at the
    /// pairing record again (it may have said the user is unknown until now).
    fn poll_windows_user(&mut self) {
        let answered = self.user.poll();
        let Some(form) = &mut self.form else { return };
        // Also when the job ended without an answer: the card stops saying it is checking.
        form.tunnel.checking_user = self.user.asking();
        if !answered {
            return;
        }
        form.tunnel.elevated = self.user.elevated();
        let path = paths::config_path();
        let tunnel = tunnel_card::tunnel_config(&form.saved);
        form.tunnel.record = tunnel_card::RecordState::look(self.pairing.as_deref(), path.as_deref(), &tunnel);
    }

    fn load_form(&mut self, ctx: &egui::Context) {
        self.autostart_message = None;
        // Still unknown (`whoami` failed, or hasn't answered yet), or not known to run as
        // administrator: ask again. Until the first answer the card says it is checking; after
        // one, it counts the window as not administrator and the user as unknown until told.
        self.ask_windows_user(ctx);
        let (elevated, checking) = (self.user.elevated(), self.user.asking());
        match load_config(None) {
            Ok((cfg, source, _)) => {
                let (bonding_games, inside) = {
                    let s = lock(&self.shared);
                    (s.apply_error.is_some(), s.inside_error.is_some())
                };
                for command in apply_again(bonding_games, inside, &cfg) {
                    let _ = self.commands.send(command);
                }
                let s = Settings::from_config(&cfg);
                // Every connection that could be used (switched off ones included), by name.
                let adapters = iface::list()
                    .map(|all| all.into_iter().filter(|i| i.is_usable()).map(|i| i.name).collect())
                    .unwrap_or_default();
                // The Tunnel card keeps what is typed in it; this PC's key is looked at again
                // (never made here: that waits for the user to open the pairing fields).
                let mut tunnel = self.form.take().map(|f| f.tunnel.carried_over()).unwrap_or_default();
                if tunnel_card::is_paired(&s) || tunnel.pairing {
                    tunnel.pc_key = tunnel_card::PcKey::look(paths::tunnel_key_path().as_deref(), false);
                }
                // The record for the file the engine reads too.
                tunnel.record =
                    tunnel_card::RecordState::look(self.pairing.as_deref(), source.path.as_deref(), &cfg.tunnel);
                tunnel.elevated = elevated;
                tunnel.checking_user = checking;
                self.form = Some(SettingsForm {
                    edit: s.clone(),
                    saved: s,
                    message: None,
                    message_at: Instant::now(),
                    pairing_message: None,
                    adapters,
                    include: cfg.links.include.clone(),
                    suggest: Vec::new(),
                    tunnel,
                });
                self.form_error = None;
                self.start_metered_job(ctx);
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

    /// Save the Settings screen's changes; a running LinkFuse restarts if `restart`, and takes
    /// tunnel changes without a restart.
    fn save_settings(&mut self, restart: bool, phase: Phase) {
        let Some(form) = &mut self.form else { return };
        let path = paths::config_path();
        let store = self.pairing.as_deref();
        let record = |t: &TunnelConfig| tunnel_card::RecordState::look(store, path.as_deref(), t);
        for command in save_form_checked(form, path.as_deref(), restart, phase, self.system, &record) {
            let _ = self.commands.send(command);
        }
        // The file's pairing may have changed since the form was read: look at its record again.
        let tunnel = tunnel_card::tunnel_config(&form.saved);
        form.tunnel.record = tunnel_card::RecordState::look(store, path.as_deref(), &tunnel);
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
            let result = change.map(|on| {
                (if on { autostart::enable() } else { autostart::disable() }).map_err(|e| format!("{e:#}"))
            });
            let _ = tx.send((result, autostart::status()));
            ctx.request_repaint();
        });
        match spawned {
            Ok(_) => self.autostart_job = Some(rx),
            Err(e) => tracing::warn!("could not check \"Start when I log in\": {e}"),
        }
    }

    /// Find the connections that should have a cap (metered or a phone) in the background: asking
    /// Windows about connection costs takes a moment.
    fn start_metered_job(&mut self, ctx: &egui::Context) {
        if self.metered_job.is_some() {
            return;
        }
        self.metered_seen = lock(&self.shared)
            .status
            .as_ref()
            .map(|s| link_set(&s.links.iter().filter(|l| l.present).map(|l| l.name.clone()).collect::<Vec<_>>()))
            .unwrap_or_default();
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new().name("metered".into()).spawn(move || {
            let _ = tx.send(cap_suggestions());
            ctx.request_repaint();
        });
        match spawned {
            Ok(_) => self.metered_job = Some(rx),
            Err(e) => tracing::warn!("could not look for metered connections: {e}"),
        }
    }

    fn poll_metered_job(&mut self) {
        let Some(rx) = &self.metered_job else { return };
        let suggest = match rx.try_recv() {
            Ok(done) => done,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                self.metered_job = None;
                return;
            }
        };
        self.metered_job = None;
        if let Some(form) = &mut self.form {
            form.set_suggestions(suggest);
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
            in_setup: self.setup.is_some(),
            tunnel_off: s.tunnel_off(),
            tunnel_problem: s.tunnel_problem.as_deref(),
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
        let action = if self.setup.is_some() { tray_action_in_setup(action) } else { action };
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
    /// file holds now. A running LinkFuse restarts to use it (notifications and the tunnel's mode
    /// apply at once).
    fn change_setting(&mut self, ctx: &egui::Context, phase: Phase, action: &TrayAction) {
        if !matches!(phase, Phase::Running | Phase::Stopped) {
            return; // greyed out while LinkFuse starts or stops
        }
        let result = paths::config_path()
            .context("%APPDATA% is not set to a plain full path")
            .and_then(|path| save_tray_change(&path, action, &self.adapters));
        match result {
            Ok(None) => {}
            Ok(Some((change, cfg))) => {
                tracing::info!("tray: {}", change.describe());
                // The Settings screen shows the same, and won't write the old value back.
                if let Some(form) = &mut self.form {
                    change.apply(&mut form.saved);
                    change.apply(&mut form.edit);
                }
                self.refresh_saved(true);
                for command in tray_commands(&change, &cfg, phase, self.system) {
                    let _ = self.commands.send(command);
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
                // No tabs during the first-run setup.
                if self.setup.is_none() {
                    let mut screen = self.screen;
                    let tabs = [
                        (Screen::Overview, "Overview"),
                        (Screen::History, "History"),
                        (Screen::Settings, "Settings"),
                        (Screen::Log, "Log"),
                    ];
                    if widgets::segmented(ui, egui::Id::unique("screens"), &tabs, &mut screen, true) {
                        self.switch_to(&ctx, screen);
                    }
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
        // Text typed in a list field but not added counts too: Save adds it.
        let mut open = form.edit != form.saved || form.has_pending_entries();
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
                    form.discard_pending_entries();
                    form.message = None;
                }
            }
            None => {}
        }
    }
}

/// A tray settings item: change that one setting in the settings file at `path`, starting from
/// what the file holds now (the defaults without a file). Only that key is written. The change
/// and the file's settings afterwards; `None` when nothing changes.
fn save_tray_change(path: &Path, action: &TrayAction, adapters: &[String]) -> anyhow::Result<Option<(Change, Config)>> {
    let cfg = if path.is_file() {
        Config::load(path).with_context(|| format!("loading {}", path.display()))?
    } else {
        Config::default()
    };
    let now = Settings::from_config(&cfg);
    let Some(change) = Change::from_action(action, &now, adapters, &cfg.links.include) else {
        return Ok(None);
    };
    let mut wanted = now;
    change.apply(&mut wanted);
    Ok(Some((change, settings::save(path, &wanted)?)))
}

/// The controller's commands for a setting changed from the tray, with `cfg` the settings file
/// as saved: applied at once where the engine can (ignored while stopped), else a restart.
fn tray_commands(change: &Change, cfg: &Config, phase: Phase, system: bool) -> Vec<Command> {
    match change {
        Change::Notifications(on) => vec![Command::SetNotifications { on: *on, announce: *on }],
        // Applied to new connections without a restart.
        Change::TunnelMode(_) => vec![Command::SetTunnelRules(cfg.tunnel.clone())],
        Change::Bonding(_) => {
            vec![Command::SetBondingAndGames { bonding: cfg.bonding.clone(), games: cfg.games.clone() }]
        }
        _ if change.restarts() && phase == Phase::Running => vec![Command::Restart { system }],
        _ => Vec::new(),
    }
}

/// One setting changed from the tray.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Change {
    Notifications(bool),
    Game(bool),
    AutoWeights(bool),
    DataSaver(DataSaver),
    Ipv6(Ipv6Mode),
    Link { name: String, on: bool },
    TunnelMode(TunnelMode),
    Bonding(bool),
}

impl Change {
    /// What a tray click asks for, given the settings now (a check item flips its setting).
    /// `None` if nothing would change, or for switching off the last connection in use.
    fn from_action(action: &TrayAction, now: &Settings, adapters: &[String], include: &[String]) -> Option<Change> {
        Some(match action {
            TrayAction::ToggleNotifications => Change::Notifications(!now.notifications),
            TrayAction::ToggleGame => Change::Game(!now.game_enabled),
            TrayAction::ToggleAutoWeights => Change::AutoWeights(!now.auto_weights),
            TrayAction::DataSaver(mode) if *mode != now.data_saver => Change::DataSaver(*mode),
            TrayAction::Ipv6(mode) if *mode != now.ipv6 => Change::Ipv6(*mode),
            TrayAction::ToggleLink(name) => {
                let item =
                    connection_items(adapters, now, include).into_iter().find(|l| l.name.eq_ignore_ascii_case(name))?;
                if !item.enabled {
                    return None;
                }
                Change::Link { name: item.name, on: !item.on }
            }
            // Only once paired (the item is greyed out before).
            TrayAction::TunnelMode(mode) if tunnel_card::is_paired(now) && *mode != now.tunnel_mode => {
                Change::TunnelMode(*mode)
            }
            TrayAction::ToggleBonding => Change::Bonding(!now.bonding.enabled),
            _ => return None,
        })
    }

    fn apply(&self, s: &mut Settings) {
        match self {
            Change::Notifications(on) => s.notifications = *on,
            Change::Game(on) => s.game_enabled = *on,
            Change::AutoWeights(on) => s.auto_weights = *on,
            Change::DataSaver(mode) => s.data_saver = *mode,
            Change::Ipv6(mode) => s.ipv6 = *mode,
            Change::Link { name, on } => s.set_excluded(name, !on),
            Change::TunnelMode(mode) => s.tunnel_mode = *mode,
            Change::Bonding(on) => s.bonding.enabled = *on,
        }
    }

    /// Whether a running LinkFuse restarts to use the change (the others apply at once).
    fn restarts(&self) -> bool {
        !matches!(self, Change::Notifications(_) | Change::TunnelMode(_) | Change::Bonding(_))
    }

    fn describe(&self) -> String {
        let onoff = |on: bool| if on { "on" } else { "off" };
        match self {
            Change::Notifications(on) => format!("notifications {}", onoff(*on)),
            Change::Game(on) => format!("game mode {}", onoff(*on)),
            Change::AutoWeights(on) => format!("automatic weights {}", onoff(*on)),
            Change::DataSaver(mode) => format!("mobile data {}", mode.as_str()),
            Change::Ipv6(mode) => format!("IPv6 {mode:?}"),
            Change::Link { name, on } => format!("connection {name} {}", onoff(*on)),
            Change::TunnelMode(mode) => format!("tunnel mode {}", mode.as_str()),
            Change::Bonding(on) => format!("bonding {}", onoff(*on)),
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
        self.poll_windows_user();
        self.poll_autostart_job(ctx);
        self.poll_metered_job();
        self.update.poll();
        self.poll_setup_job();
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
        if self.setup.is_some() {
            egui::CentralPanel::default().frame(egui::Frame::new().fill(BG)).show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    egui::Frame::new().inner_margin(Margin::symmetric(24, 20)).show(ui, |ui| self.setup_ui(ui));
                });
            });
            return;
        }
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
                            match screen {
                                Screen::Overview => self.overview_ui(ui, phase),
                                Screen::History => self.data_use_ui(ui),
                                _ => self.settings_ui(ui, phase),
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
            data_saver: DataSaver::Backup,
            data_caps: BTreeMap::new(),
            excluded: BTreeSet::new(),
            notifications: true,
            ..Settings::from_config(&linkfuse_core::Config::default())
        }
    }

    fn form(edit: Settings) -> SettingsForm {
        SettingsForm {
            saved: edit.clone(),
            edit,
            message: None,
            message_at: Instant::now(),
            pairing_message: None,
            adapters: Vec::new(),
            include: Vec::new(),
            suggest: Vec::new(),
            tunnel: Default::default(),
        }
    }

    #[test]
    fn suggestions_never_change_the_caps() {
        let mut edit = s();
        edit.data_caps.insert("Ethernet 3".into(), 512);
        let mut f = form(edit);
        let before = f.edit.clone();
        f.set_suggestions(vec![
            ("Ethernet 3".into(), CapReason::Phone),
            ("Ethernet 4".into(), CapReason::Phone),
            ("Wi-Fi".into(), CapReason::Metered),
        ]);
        assert_eq!(f.edit, before);
        assert_eq!(f.edit, f.saved);
        assert_eq!(f.edit.data_caps.len(), 1);
    }

    #[test]
    fn suggestions_match_names_ignoring_case() {
        let mut f = form(s());
        f.set_suggestions(vec![("Wi-Fi".into(), CapReason::Metered), ("Ethernet 4".into(), CapReason::Phone)]);
        assert_eq!(f.suggestion("wi-fi"), Some(CapReason::Metered));
        assert_eq!(f.suggestion("ETHERNET 4"), Some(CapReason::Phone));
        assert_eq!(f.suggestion("Ethernet"), None);
    }

    #[test]
    fn a_new_suggestion_list_replaces_the_old_one() {
        let mut f = form(s());
        assert_eq!(f.suggestion("Wi-Fi"), None);
        f.set_suggestions(vec![("Wi-Fi".into(), CapReason::Metered)]);
        assert_eq!(f.suggestion("Wi-Fi"), Some(CapReason::Metered));
        f.set_suggestions(Vec::new());
        assert_eq!(f.suggestion("Wi-Fi"), None);
    }

    #[test]
    fn the_first_suggestion_for_a_name_wins() {
        let mut f = form(s());
        f.set_suggestions(vec![("Wi-Fi".into(), CapReason::Metered), ("wi-fi".into(), CapReason::Phone)]);
        assert_eq!(f.suggestion("WI-FI"), Some(CapReason::Metered));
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
        // The tunnel's settings apply live too.
        let mut tunnel = s();
        tunnel.tunnel_mode = TunnelMode::All;
        tunnel.tunnel_apps.push("discord.exe".into());
        tunnel.tunnel_domains.push("example.com".into());
        tunnel.tunnel_server = Some("203.0.113.9:443".parse().expect("addr"));
        tunnel.tunnel_server_key = Some(SERVER_KEY.into());
        assert!(!needs_restart(&tunnel, &saved));
        // So do priority, bonding and games (0.8).
        let mut live = s();
        live.tunnel_priority = false;
        live.bonding.enabled = true;
        live.bonding.capped_links.push("Ethernet 3".into());
        live.games.send_twice = true;
        assert!(!needs_restart(&live, &saved));
    }

    #[test]
    fn without_a_settings_file_the_setup_shows_and_nothing_starts() {
        assert_eq!(startup_action(ConfigFile::Found, false), StartupAction::Start { hidden: false });
        assert_eq!(startup_action(ConfigFile::Found, true), StartupAction::Start { hidden: true }, "--tray at login");
        assert_eq!(startup_action(ConfigFile::Missing, false), StartupAction::ShowSetup);
        assert_eq!(startup_action(ConfigFile::Missing, true), StartupAction::ShowSetup, "shown even with --tray");
    }

    #[test]
    fn without_a_place_for_the_settings_file_it_starts_with_the_defaults() {
        // No %APPDATA%: Finish could never save, so there is no setup (as before 0.4).
        assert_eq!(startup_action(ConfigFile::NoPath, false), StartupAction::Start { hidden: false });
        assert_eq!(startup_action(ConfigFile::NoPath, true), StartupAction::Start { hidden: true });
        let here = std::env::temp_dir().join(format!("linkfuse-config-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&here);
        let file = here.join("linkfuse.toml");
        assert_eq!(config_file(None), ConfigFile::NoPath);
        assert_eq!(config_file(Some(&file)), ConfigFile::Missing);
        std::fs::create_dir_all(&here).expect("dir");
        assert_eq!(config_file(Some(&here)), ConfigFile::Missing, "a folder is not a settings file");
        std::fs::write(&file, "").expect("write");
        assert_eq!(config_file(Some(&file)), ConfigFile::Found);
        let _ = std::fs::remove_dir_all(&here);
    }

    #[test]
    fn during_the_setup_the_tray_only_shows_the_window() {
        let only_show = [
            TrayAction::Show,
            TrayAction::ShowSettings,
            TrayAction::Start,
            TrayAction::Stop,
            TrayAction::ToggleSystem,
            TrayAction::ToggleNotifications,
            TrayAction::ToggleAutostart,
            TrayAction::ToggleGame,
            TrayAction::ToggleAutoWeights,
            TrayAction::DataSaver(DataSaver::Off),
            TrayAction::Ipv6(Ipv6Mode::Pass),
            TrayAction::ToggleLink("Wi-Fi".into()),
            TrayAction::TunnelMode(TunnelMode::All),
            TrayAction::ToggleBonding,
        ];
        for action in only_show {
            assert_eq!(tray_action_in_setup(action.clone()), TrayAction::Show, "{action:?}");
        }
        assert_eq!(tray_action_in_setup(TrayAction::Quit), TrayAction::Quit);
    }

    #[test]
    fn the_setup_tray_rule_is_decided_for_every_tray_action() {
        // No wildcard: a new TrayAction does not compile until someone decides what it does while
        // the setup is open (only Quit may do more than show the window).
        fn expected(action: &TrayAction) -> TrayAction {
            match action {
                TrayAction::Quit => TrayAction::Quit,
                TrayAction::Show
                | TrayAction::ShowSettings
                | TrayAction::Start
                | TrayAction::Stop
                | TrayAction::ToggleSystem
                | TrayAction::ToggleNotifications
                | TrayAction::ToggleAutostart
                | TrayAction::ToggleGame
                | TrayAction::ToggleAutoWeights
                | TrayAction::DataSaver(DataSaver::Backup | DataSaver::WhenFull | DataSaver::Off)
                | TrayAction::Ipv6(Ipv6Mode::Block | Ipv6Mode::Route | Ipv6Mode::Pass)
                | TrayAction::ToggleLink(_)
                | TrayAction::TunnelMode(
                    TunnelMode::Off | TunnelMode::All | TunnelMode::OnlyListed | TunnelMode::AllExcept,
                )
                | TrayAction::ToggleBonding => TrayAction::Show,
            }
        }
        let all = [
            TrayAction::Show,
            TrayAction::ShowSettings,
            TrayAction::Start,
            TrayAction::Stop,
            TrayAction::ToggleSystem,
            TrayAction::ToggleNotifications,
            TrayAction::ToggleAutostart,
            TrayAction::ToggleGame,
            TrayAction::ToggleAutoWeights,
            TrayAction::DataSaver(DataSaver::Backup),
            TrayAction::DataSaver(DataSaver::WhenFull),
            TrayAction::DataSaver(DataSaver::Off),
            TrayAction::Ipv6(Ipv6Mode::Block),
            TrayAction::Ipv6(Ipv6Mode::Route),
            TrayAction::Ipv6(Ipv6Mode::Pass),
            TrayAction::ToggleLink(String::new()),
            TrayAction::ToggleLink("Ethernet 3".into()),
            TrayAction::TunnelMode(TunnelMode::Off),
            TrayAction::TunnelMode(TunnelMode::All),
            TrayAction::TunnelMode(TunnelMode::OnlyListed),
            TrayAction::TunnelMode(TunnelMode::AllExcept),
            TrayAction::ToggleBonding,
            TrayAction::Quit,
        ];
        for action in all {
            assert_eq!(tray_action_in_setup(action.clone()), expected(&action), "{action:?}");
        }
    }

    #[test]
    fn the_window_is_never_hidden_while_the_setup_is_open() {
        for config in [ConfigFile::Found, ConfigFile::Missing, ConfigFile::NoPath] {
            for tray in [false, true] {
                match startup_action(config, tray) {
                    StartupAction::ShowSetup => {
                        assert_eq!(config, ConfigFile::Missing, "setup only without a settings file");
                    }
                    StartupAction::Start { hidden } => {
                        assert!(config != ConfigFile::Missing && hidden == tray, "config {config:?}, --tray {tray}")
                    }
                }
            }
        }
    }

    const SERVER_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    fn tmp_config(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("linkfuse-gui-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("linkfuse.toml");
        (dir, path)
    }

    fn tunnel_commands(cmds: &[Command]) -> Vec<(&'static str, TunnelConfig)> {
        cmds.iter()
            .filter_map(|c| match c {
                Command::SetTunnelRules(t) => Some(("rules", t.clone())),
                Command::RestartTunnel(t) => Some(("restart tunnel", t.clone())),
                _ => None,
            })
            .collect()
    }

    fn restarts(cmds: &[Command]) -> usize {
        cmds.iter().filter(|c| matches!(c, Command::Restart { .. })).count()
    }

    #[test]
    fn an_unpaired_list_edit_says_only_saved() {
        let (dir, path) = tmp_config("tunnel-unpaired");
        let mut f = form(s());
        f.edit.tunnel_apps.push("discord.exe".into());
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some("Saved."), "the tunnel isn't used until paired");
        // The (harmless) rules still go to the engine, which keeps the mode Off until paired.
        assert_eq!(tunnel_commands(&cmds).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mode_edit_sends_set_tunnel_rules_not_restart() {
        let (dir, path) = tmp_config("tunnel-save");
        let cfg = settings::save_pairing(&path, "203.0.113.9:443".parse().expect("addr"), SERVER_KEY).expect("paired");
        let mut f = form(Settings::from_config(&cfg));

        // Mode and list edits: saved, then applied to the running LinkFuse without a restart.
        f.edit.tunnel_mode = TunnelMode::OnlyListed;
        f.edit.tunnel_apps.push("discord.exe".into());
        assert!(!needs_restart(&f.edit, &f.saved), "tunnel settings apply live");
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        let sent = tunnel_commands(&cmds);
        assert_eq!(sent.len(), 1, "{cmds:?}");
        assert_eq!(sent[0].0, "rules");
        let want_apps = &["discord.exe".to_string()][..];
        assert_eq!((sent[0].1.mode, sent[0].1.apps.as_slice()), (TunnelMode::OnlyListed, want_apps));
        assert_eq!(sent[0].1.server, cfg.tunnel.server, "the whole saved [tunnel] goes along");
        assert_eq!(restarts(&cmds), 0);
        assert_eq!(f.saved, f.edit);
        assert_eq!(f.message.as_ref().map(|m| m.0), Some(true));
        assert_eq!(linkfuse_core::Config::load(&path).expect("saved").tunnel, sent[0].1);

        // No tunnel change: no tunnel command.
        f.edit.notifications = !f.edit.notifications;
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert!(tunnel_commands(&cmds).is_empty() && restarts(&cmds) == 0, "{cmds:?}");

        // "Save and restart": the restart reads the file, so no tunnel command besides it.
        f.edit.tunnel_mode = TunnelMode::All;
        f.edit.game_enabled = !f.edit.game_enabled;
        let cmds = save_form(&mut f, Some(&path), true, Phase::Running, true);
        assert_eq!((restarts(&cmds), tunnel_commands(&cmds).len()), (1, 0), "{cmds:?}");

        // A failed save sends nothing about the tunnel.
        f.edit.tunnel_mode = TunnelMode::Off;
        assert!(tunnel_commands(&save_form(&mut f, None, false, Phase::Running, true)).is_empty());
        assert_ne!(f.saved, f.edit, "not saved");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_tray_changes_the_tunnel_mode_only_when_paired() {
        let mut now = s();
        let all = TrayAction::TunnelMode(TunnelMode::All);
        assert_eq!(Change::from_action(&all, &now, &[], &[]), None, "not paired");
        now.tunnel_server = Some("203.0.113.9:443".parse().expect("addr"));
        now.tunnel_server_key = Some(SERVER_KEY.into());
        now.tunnel_mode = TunnelMode::AllExcept;
        assert_eq!(Change::from_action(&all, &now, &[], &[]), Some(Change::TunnelMode(TunnelMode::All)));
        let same = TrayAction::TunnelMode(TunnelMode::AllExcept);
        assert_eq!(Change::from_action(&same, &now, &[], &[]), None, "already All except");
        let mut wanted = now.clone();
        Change::TunnelMode(TunnelMode::Off).apply(&mut wanted);
        assert_eq!(wanted, Settings { tunnel_mode: TunnelMode::Off, ..now });
        assert!(!Change::TunnelMode(TunnelMode::Off).restarts(), "applied live, like the Settings screen");
        assert!(!Change::Notifications(true).restarts());
        assert!(Change::Game(true).restarts());
    }

    #[test]
    fn tray_toggles_flip_what_the_file_holds() {
        let now = s();
        assert_eq!(Change::from_action(&TrayAction::ToggleGame, &now, &[], &[]), Some(Change::Game(false)));
        assert_eq!(now.data_saver, DataSaver::Backup);
        assert_eq!(
            Change::from_action(&TrayAction::DataSaver(DataSaver::Backup), &now, &[], &[]),
            None,
            "already Backup"
        );
        assert_eq!(
            Change::from_action(&TrayAction::DataSaver(DataSaver::WhenFull), &now, &[], &[]),
            Some(Change::DataSaver(DataSaver::WhenFull))
        );
        assert_eq!(Change::from_action(&TrayAction::Ipv6(Ipv6Mode::Route), &now, &[], &[]), None, "already Route");
        assert_eq!(
            Change::from_action(&TrayAction::Ipv6(Ipv6Mode::Block), &now, &[], &[]),
            Some(Change::Ipv6(Ipv6Mode::Block))
        );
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

    // ---- tester additions (Task 15) ----

    fn paired_settings(mode: TunnelMode) -> Settings {
        Settings {
            tunnel_mode: mode,
            tunnel_server: Some("203.0.113.9:443".parse().expect("addr")),
            tunnel_server_key: Some(SERVER_KEY.into()),
            ..s()
        }
    }

    /// A config file holding `edit`, and the form for it.
    fn saved_form(name: &str, edit: Settings) -> (std::path::PathBuf, std::path::PathBuf, SettingsForm) {
        let (dir, path) = tmp_config(name);
        settings::save(&path, &edit).expect("first save");
        let saved = Settings::from_config(&linkfuse_core::Config::load(&path).expect("valid"));
        (dir, path, form(saved))
    }

    #[test]
    fn saving_in_each_phase_sends_the_right_tunnel_commands() {
        let (dir, path, mut f) = saved_form("tunnel-phases", paired_settings(TunnelMode::AllExcept));
        for (phase, system, restart, rules, restarts, text) in [
            // (phase, whole-system, "Save and restart", rules sent, restarts sent, message)
            (Phase::Running, true, false, 1, 0, "Saved. New connections follow the new tunnel settings."),
            (Phase::Running, false, false, 1, 0, "Saved."),
            (Phase::Stopped, true, false, 1, 0, "Saved."),
            (Phase::Stopped, false, true, 1, 0, "Saved."),
            (Phase::Running, true, true, 0, 1, "Saved. LinkFuse is restarting with the new settings."),
        ] {
            f.edit.tunnel_apps = vec![format!("app{rules}{restarts}{}{}.exe", phase as u8, system as u8)];
            let cmds = save_form(&mut f, Some(&path), restart, phase, system);
            assert_eq!(tunnel_commands(&cmds).len(), rules, "{phase:?} system={system} restart={restart}: {cmds:?}");
            assert_eq!(restarts_of(&cmds), restarts, "{phase:?} system={system} restart={restart}: {cmds:?}");
            let got = f.message.as_ref().map(|m| m.1.as_str());
            assert_eq!(got, Some(text), "{phase:?} system={system} restart={restart}");
            assert!(matches!(cmds[0], Command::SetNotifications { .. }), "notifications always go first: {cmds:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn restarts_of(cmds: &[Command]) -> usize {
        cmds.iter().filter(|c| matches!(c, Command::Restart { .. })).count()
    }

    const OTHER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    #[test]
    fn a_save_never_undoes_a_pairing_made_elsewhere() {
        // The file is paired to A and the form loaded; then `linkfuse server pair` pairs the
        // file to B. A save of the form (a mode change) keeps B.
        let (dir, path, mut f) = saved_form("tunnel-repaired", paired_settings(TunnelMode::All));
        let b: std::net::SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        settings::save_pairing(&path, b, OTHER_KEY).expect("paired again");
        f.edit.tunnel_mode = TunnelMode::OnlyListed;
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        let file = linkfuse_core::Config::load(&path).expect("saved").tunnel;
        assert_eq!((file.server, file.server_key.as_deref()), (Some(b), Some(OTHER_KEY)), "the file keeps B");
        assert_eq!(file.mode, TunnelMode::OnlyListed, "the mode change is saved");
        // The form now holds B too, and the running tunnel moves to B (one command).
        assert_eq!((f.saved.tunnel_server, f.edit.tunnel_server), (Some(b), Some(b)));
        assert_eq!(f.saved.tunnel_server_key.as_deref(), Some(OTHER_KEY));
        let sent = tunnel_commands(&cmds);
        assert_eq!(sent.iter().map(|c| c.0).collect::<Vec<_>>(), ["restart tunnel"], "{cmds:?}");
        assert_eq!((sent[0].1.server, sent[0].1.mode), (Some(b), TunnelMode::OnlyListed));
        assert_eq!(restarts_of(&cmds), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_save_says_when_the_file_was_paired_elsewhere() {
        let b: std::net::SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        let other = linkfuse_engine::pairing::PublicKey::from_base64(OTHER_KEY).expect("key");
        let fp = linkfuse_engine::pairing::fingerprint(&other);
        for (phase, system, then) in [
            (Phase::Running, true, "the tunnel now uses it."),
            (Phase::Running, false, "LinkFuse keeps it."),
            (Phase::Stopped, true, "LinkFuse keeps it."),
        ] {
            let (dir, path, mut f) = saved_form("tunnel-told", paired_settings(TunnelMode::All));
            settings::save_pairing(&path, b, OTHER_KEY).expect("paired again");
            f.edit.tunnel_mode = TunnelMode::OnlyListed;
            let _ = save_form(&mut f, Some(&path), false, phase, system);
            let (ok, text) = f.message.clone().expect("message");
            assert!(ok, "{text}");
            assert!(text.starts_with("Saved."), "{text}");
            let tail = format!("The pairing in the settings file changed to 198.51.100.5:8443 (key {fp}); {then}");
            assert!(text.ends_with(&tail), "{phase:?} system={system}: {text}");
            assert!(!text.contains(OTHER_KEY), "only the fingerprint: {text}");
            // The next save has nothing new to say.
            let _ = save_form(&mut f, Some(&path), false, phase, system);
            assert!(!f.message.clone().expect("message").1.contains("pairing"), "{:?}", f.message);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_save_never_says_an_unconfirmed_pairing_is_used() {
        let b: std::net::SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        let other = linkfuse_engine::pairing::PublicKey::from_base64(OTHER_KEY).expect("key");
        let fp = linkfuse_engine::pairing::fingerprint(&other);
        for (phase, system, mode) in [
            (Phase::Running, true, TunnelMode::All),
            (Phase::Running, false, TunnelMode::All),
            (Phase::Stopped, true, TunnelMode::All),
            (Phase::Running, true, TunnelMode::Off),
        ] {
            let (dir, path, _) = saved_form("tunnel-unconfirmed", paired_settings(TunnelMode::All));
            settings::save(&path, &paired_settings(mode)).expect("mode");
            let mut f = form(Settings::from_config(&linkfuse_core::Config::load(&path).expect("valid")));
            // Another program pairs the file with its own server; the record doesn't hold it.
            settings::save_pairing(&path, b, OTHER_KEY).expect("paired elsewhere");
            f.edit.tunnel_apps = vec!["discord.exe".into()];
            let record = linkfuse_engine::pairing_record::MemoryStore::new();
            let look = |t: &TunnelConfig| tunnel_card::RecordState::look(Some(&record), Some(&path), t);
            let _ = save_form_checked(&mut f, Some(&path), false, phase, system, &look);
            let (ok, text) = f.message.clone().expect("message");
            assert!(ok, "{text}");
            let tail = format!(
                "The pairing in the settings file changed to 198.51.100.5:8443 (key {fp}); it isn't confirmed, so \
                 the tunnel stays off."
            );
            assert!(text.ends_with(&tail), "{phase:?} system={system} {mode:?}: {text}");
            assert!(!text.contains("now uses it") && !text.contains("keeps it"), "{text}");
            assert!(!text.contains("New connections follow"), "the tunnel is off: {text}");
            let _ = std::fs::remove_dir_all(&dir);
        }
        // With the record holding it, a running whole-system LinkFuse uses it.
        let (dir, path, mut f) = saved_form("tunnel-confirmed", paired_settings(TunnelMode::All));
        settings::save_pairing(&path, b, OTHER_KEY).expect("paired with the CLI");
        let record = linkfuse_engine::pairing_record::MemoryStore::new();
        linkfuse_engine::pairing_record::PairingStore::write(
            &record,
            &path,
            &linkfuse_engine::pairing_record::PairingRecord { server: b, server_key: other },
        )
        .expect("record");
        f.edit.tunnel_apps = vec!["discord.exe".into()];
        let look = |t: &TunnelConfig| tunnel_card::RecordState::look(Some(&record), Some(&path), t);
        let _ = save_form_checked(&mut f, Some(&path), false, Phase::Running, true, &look);
        let text = f.message.clone().expect("message").1;
        assert!(text.ends_with("the tunnel now uses it."), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_message_fits_mode_off() {
        let b: std::net::SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        let other = linkfuse_engine::pairing::PublicKey::from_base64(OTHER_KEY).expect("key");
        let fp = linkfuse_engine::pairing::fingerprint(&other);
        for (phase, system) in [(Phase::Running, true), (Phase::Running, false), (Phase::Stopped, true)] {
            let (dir, path, _) = saved_form("tunnel-off", paired_settings(TunnelMode::All));
            // The file says "off" outright, then it is paired again elsewhere.
            settings::save(&path, &paired_settings(TunnelMode::Off)).expect("mode off");
            let loaded = Settings::from_config(&linkfuse_core::Config::load(&path).expect("valid"));
            assert_eq!(loaded.tunnel_mode, TunnelMode::Off);
            let mut f = form(loaded);
            settings::save_pairing(&path, b, OTHER_KEY).expect("paired again");
            f.edit.tunnel_apps = vec!["discord.exe".into()];
            let _ = save_form(&mut f, Some(&path), false, phase, system);
            let (ok, text) = f.message.clone().expect("message");
            assert!(ok, "{text}");
            let tail = format!(
                "The pairing in the settings file changed to 198.51.100.5:8443 (key {fp}); \
                 LinkFuse keeps the pairing and the tunnel stays off."
            );
            assert!(text.ends_with(&tail), "{phase:?} system={system}: {text}");
            assert!(!text.contains("now uses it"), "{text}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn save_keeps_a_mode_written_outside_the_window() {
        let (dir, path, mut f) = saved_form("tunnel-mode-outside", paired_settings(TunnelMode::OnlyListed));
        // `linkfuse` (CLI) or another program writes the mode while the window is open.
        settings::save(&path, &paired_settings(TunnelMode::All)).expect("written outside");
        // The window saves something else; its mode is as it loaded.
        f.edit.notifications = !f.edit.notifications;
        let _ = save_form(&mut f, Some(&path), false, Phase::Stopped, false);
        assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{:?}", f.message);
        let file = linkfuse_core::Config::load(&path).expect("saved");
        assert_eq!(file.tunnel.mode, TunnelMode::All, "the mode in the file is kept");
        assert_eq!(file.notifications.enabled, f.edit.notifications, "the change is saved");
        assert_eq!(f.edit.tunnel_mode, TunnelMode::All, "the form takes the file's mode");
        assert_eq!(f.edit, f.saved);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 0.7.1: the Save message (Task 7 minors, 0.7) ----

    #[test]
    fn switching_the_tunnel_off_says_new_connections_go_direct() {
        let (dir, path, mut f) = saved_form("tunnel-switch-off", paired_settings(TunnelMode::All));
        f.edit.tunnel_mode = TunnelMode::Off;
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(tunnel_commands(&cmds).iter().map(|c| c.0).collect::<Vec<_>>(), ["rules"], "{cmds:?}");
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some(TUNNEL_OFF_TEXT));
        // A list edit while Off: the same.
        f.edit.tunnel_apps = vec!["discord.exe".into()];
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some(TUNNEL_OFF_TEXT));
        // Proxy mode, or stopped: just saved.
        for (phase, system) in [(Phase::Running, false), (Phase::Stopped, true)] {
            f.edit.tunnel_apps = vec![format!("app{}{}.exe", phase as u8, system as u8)];
            let _ = save_form(&mut f, Some(&path), false, phase, system);
            assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some("Saved."), "{phase:?} system={system}");
        }
        // On again: the usual text.
        f.edit.tunnel_mode = TunnelMode::All;
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        let want = "Saved. New connections follow the new tunnel settings.";
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some(want));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mode_changed_outside_the_window_goes_to_a_running_linkfuse_with_the_save() {
        let (dir, path, mut f) = saved_form("tunnel-mode-outside-running", paired_settings(TunnelMode::OnlyListed));
        // The tray of another window, the CLI or a text editor sets the mode to All.
        settings::save(&path, &paired_settings(TunnelMode::All)).expect("written outside");
        // The window saves only notifications.
        f.edit.notifications = !f.edit.notifications;
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        let sent = tunnel_commands(&cmds);
        assert_eq!(sent.iter().map(|c| c.0).collect::<Vec<_>>(), ["rules"], "{cmds:?}");
        assert_eq!(sent[0].1.mode, TunnelMode::All, "the running LinkFuse gets the file's mode");
        assert_eq!(sent[0].1, linkfuse_core::Config::load(&path).expect("saved").tunnel);
        assert_eq!(restarts_of(&cmds), 0);
        let want = "Saved. New connections follow the new tunnel settings.";
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some(want));
        assert_eq!(f.saved.tunnel_mode, TunnelMode::All);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_setting_changed_outside_that_needs_a_restart_says_it_applies_at_the_next_start() {
        let (dir, path, mut f) = saved_form("restart-outside", paired_settings(TunnelMode::All));
        // Another program switches game mode in the file while the window is open.
        let mut outside = f.saved.clone();
        outside.game_enabled = !outside.game_enabled;
        settings::save(&path, &outside).expect("written outside");
        // The window saves only notifications: no restart was asked for.
        f.edit.notifications = !f.edit.notifications;
        assert!(!needs_restart(&f.edit, &f.saved));
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(restarts_of(&cmds), 0, "{cmds:?}");
        let want = "Saved. The new settings apply the next time LinkFuse starts.";
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some(want));
        assert_eq!(f.saved.game_enabled, outside.game_enabled, "the form shows the file");
        // Stopped: nothing to restart, just saved.
        let mut again = f.saved.clone();
        again.game_enabled = !again.game_enabled;
        settings::save(&path, &again).expect("written outside");
        f.edit.notifications = !f.edit.notifications;
        let _ = save_form(&mut f, Some(&path), false, Phase::Stopped, true);
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some("Saved."));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store whose `read` always fails, as when the registry can't be read.
    struct Unreadable;

    impl PairingStore for Unreadable {
        fn read(&self, _: &Path) -> std::io::Result<Option<linkfuse_engine::pairing_record::PairingRecord>> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
        fn write(&self, _: &Path, _: &linkfuse_engine::pairing_record::PairingRecord) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
        fn other_file(&self, _: &Path) -> std::io::Result<Option<std::path::PathBuf>> {
            Ok(None)
        }
    }

    #[test]
    fn a_save_says_when_the_pairing_record_cant_be_read() {
        let b: std::net::SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        let (dir, path, mut f) = saved_form("tunnel-record-unreadable", paired_settings(TunnelMode::All));
        settings::save_pairing(&path, b, OTHER_KEY).expect("paired elsewhere");
        f.edit.tunnel_apps = vec!["discord.exe".into()];
        let record = |t: &TunnelConfig| tunnel_card::RecordState::look(Some(&Unreadable), Some(&path), t);
        let _ = save_form_checked(&mut f, Some(&path), false, Phase::Running, true, &record);
        let text = f.message.clone().expect("message").1;
        assert!(text.ends_with("the pairing record can't be read, so the tunnel stays off."), "{text}");
        assert!(!text.contains("isn't confirmed") && !text.contains("New connections follow"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_save_says_when_the_windows_user_couldnt_be_found() {
        // `whoami` failed: the record of a file paired elsewhere can't be checked.
        let b: std::net::SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        let (dir, path, mut f) = saved_form("tunnel-user-unknown", paired_settings(TunnelMode::All));
        settings::save_pairing(&path, b, OTHER_KEY).expect("paired elsewhere");
        f.edit.tunnel_apps = vec!["discord.exe".into()];
        let store = linkfuse_engine::pairing_record::MemoryStore::unknown_user();
        let record = |t: &TunnelConfig| tunnel_card::RecordState::look(Some(&store), Some(&path), t);
        let _ = save_form_checked(&mut f, Some(&path), false, Phase::Running, true, &record);
        let text = f.message.clone().expect("message").1;
        let tail = "; LinkFuse couldn't find your Windows user, so the tunnel stays off.";
        assert!(text.ends_with(tail), "{text}");
        assert!(!text.contains("can't be read") && !text.contains("New connections follow"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_pairing_change_log_line_has_the_fingerprint_and_no_address() {
        let loaded = paired_settings(TunnelMode::All);
        let other = linkfuse_engine::pairing::PublicKey::from_base64(OTHER_KEY).expect("key");
        let mut file = TunnelConfig {
            mode: TunnelMode::All,
            server: Some("198.51.100.5:8443".parse().expect("addr")),
            server_key: Some(OTHER_KEY.into()),
            apps: Vec::new(),
            domains: Vec::new(),
            priority: true,
        };
        let confirmed = tunnel_card::RecordState::Confirmed;
        let c = pairing_changed(&loaded, &file, true, &confirmed).expect("changed");
        assert!(c.log.contains(&linkfuse_engine::pairing::fingerprint(&other)), "{}", c.log);
        for leak in ["198.51.100.5", "8443", OTHER_KEY] {
            assert!(!c.log.contains(leak), "{}", c.log);
        }
        // Only the key changed: still told.
        file.server = loaded.tunnel_server;
        assert!(pairing_changed(&loaded, &file, true, &confirmed).is_some());
        // Removed.
        file.server = None;
        file.server_key = None;
        let c = pairing_changed(&loaded, &file, true, &confirmed).expect("removed");
        assert_eq!(c.message, "The pairing in the settings file was removed.");
        // The same pairing: nothing to tell.
        file.server = loaded.tunnel_server;
        file.server_key.clone_from(&loaded.tunnel_server_key);
        assert!(pairing_changed(&loaded, &file, true, &confirmed).is_none());
    }

    #[test]
    fn save_adds_text_typed_in_the_list_fields_but_not_added() {
        let (dir, path, mut f) = saved_form("tunnel-pending", paired_settings(TunnelMode::AllExcept));
        f.tunnel.new_app = "  Discord.EXE ".into();
        f.tunnel.new_site = "*.SteamDB.info".into();
        assert!(f.has_pending_entries() && f.edit == f.saved, "the save bar opens for typed text alone");
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{:?}", f.message);
        let file = linkfuse_core::Config::load(&path).expect("saved").tunnel;
        assert_eq!(file.apps, ["discord.exe"]);
        assert!(file.domains.contains(&"*.steamdb.info".to_string()), "{:?}", file.domains);
        assert!(f.tunnel.new_app.is_empty() && f.tunnel.new_site.is_empty(), "the fields are cleared");
        assert!(!f.has_pending_entries());
        assert_eq!(f.edit, f.saved);
        assert_eq!(tunnel_commands(&cmds).iter().map(|c| c.0).collect::<Vec<_>>(), ["rules"], "{cmds:?}");

        // Already listed, or spaces only: just cleared.
        f.tunnel.new_app = "DISCORD.exe".into();
        f.tunnel.new_site = "   ".into();
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{:?}", f.message);
        assert!(f.tunnel.new_app.is_empty() && f.tunnel.new_site.is_empty());
        assert_eq!(linkfuse_core::Config::load(&path).expect("saved").tunnel.apps, ["discord.exe"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_refuses_text_in_a_list_field_that_add_would_refuse() {
        let (dir, path, mut f) = saved_form("tunnel-pending-bad", paired_settings(TunnelMode::AllExcept));
        let before = std::fs::read_to_string(&path).expect("read");
        f.edit.tunnel_mode = TunnelMode::All;
        f.tunnel.new_app = "C:\\Games\\game.exe".into();
        f.tunnel.new_site = "example.com".into();
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert!(cmds.is_empty(), "{cmds:?}");
        assert_eq!(f.message.clone(), Some((false, NOT_ADDED_TEXT.to_string())));
        assert_eq!(std::fs::read_to_string(&path).expect("read"), before, "the file is as it was");
        assert_ne!(f.edit, f.saved, "the form is not marked saved");
        assert_eq!(f.tunnel.new_app, "C:\\Games\\game.exe", "the refused text stays");
        let mut list = Vec::new();
        let new_app = &f.tunnel.new_app;
        let want = tunnel_card::add_entry(&mut list, new_app, tunnel_card::ListKind::Apps).expect_err("refused");
        assert_eq!(f.tunnel.app_error.as_deref(), Some(want.as_str()), "the field shows Add's message");
        // The valid site was added to the form (not saved yet); fixing the app saves both.
        assert_eq!(f.edit.tunnel_domains.iter().filter(|d| *d == "example.com").count(), 1);
        f.tunnel.new_app = "game.exe".into();
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{:?}", f.message);
        assert!(f.tunnel.app_error.is_none());
        let file = linkfuse_core::Config::load(&path).expect("saved").tunnel;
        assert_eq!((file.mode, file.apps.as_slice()), (TunnelMode::All, &["game.exe".to_string()][..]));
        assert!(file.domains.contains(&"example.com".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- tester additions (release polish: B5, B7) ----

    #[test]
    fn spaces_only_in_a_list_field_are_not_unsaved_changes_and_save_just_clears_them() {
        let (dir, path, mut f) = saved_form("pending-spaces", paired_settings(TunnelMode::AllExcept));
        f.tunnel.new_app = "   \t ".into();
        f.tunnel.new_site = " ".into();
        assert!(!f.has_pending_entries(), "the save bar stays shut for spaces");
        assert_eq!(f.edit, f.saved);
        // A save that something else asked for clears them and says nothing is wrong.
        f.edit.notifications = !f.edit.notifications;
        let cmds = save_form(&mut f, Some(&path), true, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{:?}", f.message);
        assert!(f.tunnel.new_app.is_empty() && f.tunnel.new_site.is_empty());
        assert_eq!(restarts(&cmds), 1, "Save and restart still restarts: {cmds:?}");
        let file = linkfuse_core::Config::load(&path).expect("saved").tunnel;
        assert!(file.apps.is_empty() && file.domains.is_empty(), "nothing was added: {file:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn typed_text_alone_opens_the_save_bar_and_discard_drops_it() {
        let (dir, path, mut f) = saved_form("pending-discard", paired_settings(TunnelMode::AllExcept));
        f.tunnel.new_site = "bad site".into();
        assert!(f.has_pending_entries() && f.edit == f.saved);
        // Save refuses; the text and the error stay for the user to fix.
        let before = std::fs::read_to_string(&path).expect("read");
        assert!(save_form(&mut f, Some(&path), false, Phase::Running, true).is_empty());
        assert!(f.tunnel.site_error.is_some() && f.tunnel.app_error.is_none(), "the Sites field says why");
        assert_eq!(f.message.clone(), Some((false, NOT_ADDED_TEXT.to_string())));
        // Discard (as the bar does it).
        f.edit = f.saved.clone();
        f.discard_pending_entries();
        f.message = None;
        assert!(!f.has_pending_entries() && f.tunnel.site_error.is_none());
        // A save now writes the same file content and doesn't complain.
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{:?}", f.message);
        assert_eq!(linkfuse_core::Config::load(&path).expect("valid").tunnel.domains, Vec::<String>::new());
        assert!(!before.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_site_refuses_the_save_but_the_good_app_typed_beside_it_is_added_to_the_form() {
        let (dir, path, mut f) = saved_form("pending-mixed", paired_settings(TunnelMode::AllExcept));
        let before = std::fs::read_to_string(&path).expect("read");
        f.tunnel.new_app = "Discord.exe".into();
        f.tunnel.new_site = "1.2.3.4".into();
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert!(cmds.is_empty(), "{cmds:?}");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), before, "nothing written");
        assert!(f.tunnel.app_error.is_none() && f.tunnel.site_error.is_some());
        assert_eq!(f.edit.tunnel_apps, ["discord.exe"], "the valid half is in the form, unsaved");
        assert_ne!(f.edit, f.saved);
        // Clear the bad one: the next save has the app once, not twice.
        f.tunnel.new_site.clear();
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{:?}", f.message);
        assert_eq!(linkfuse_core::Config::load(&path).expect("saved").tunnel.apps, ["discord.exe"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn typed_text_already_listed_in_another_spelling_is_not_added_twice() {
        let (dir, path, mut f) = saved_form("pending-dup", paired_settings(TunnelMode::AllExcept));
        f.edit.tunnel_domains = vec!["*.steamdb.info".into(), "steamdb.info".into()];
        f.edit.tunnel_apps = vec!["discord.exe".into()];
        for (app, site) in [(" DISCORD.EXE ", "*.STEAMDB.INFO."), ("discord.exe", " SteamDB.info ")] {
            f.tunnel.new_app = app.into();
            f.tunnel.new_site = site.into();
            let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
            assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{app:?} {site:?}: {:?}", f.message);
            assert!(f.tunnel.new_app.is_empty() && f.tunnel.new_site.is_empty());
            assert!(f.tunnel.app_error.is_none() && f.tunnel.site_error.is_none());
            let file = linkfuse_core::Config::load(&path).expect("saved").tunnel;
            assert_eq!(file.apps, ["discord.exe"], "{app:?}");
            assert_eq!(file.domains.len(), 2, "{site:?}: {:?}", file.domains);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn typed_text_into_a_list_of_256_is_refused_unless_it_is_already_there() {
        let max = linkfuse_core::config::MAX_TUNNEL_ENTRIES;
        let full: Vec<String> = (0..max).map(|i| format!("a{i}.exe")).collect();
        let mut base = paired_settings(TunnelMode::AllExcept);
        base.tunnel_apps = full.clone();
        let (dir, path, mut f) = saved_form("pending-full", base);
        assert_eq!(f.saved.tunnel_apps.len(), max, "the file holds a full list");
        f.tunnel.new_app = "one-more.exe".into();
        let before = std::fs::read_to_string(&path).expect("read");
        assert!(save_form(&mut f, Some(&path), false, Phase::Running, true).is_empty());
        assert_eq!(f.message.clone(), Some((false, NOT_ADDED_TEXT.to_string())));
        assert!(f.tunnel.app_error.as_deref().is_some_and(|e| e.contains("full")), "{:?}", f.tunnel.app_error);
        assert_eq!(f.edit.tunnel_apps, full, "257th entry not added");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), before);
        // An entry that is in the list: nothing to add, and the save goes through.
        f.tunnel.new_app = "A255.EXE".into();
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{:?}", f.message);
        assert!(f.tunnel.app_error.is_none());
        assert_eq!(linkfuse_core::Config::load(&path).expect("saved").tunnel.apps.len(), max);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn typed_text_is_added_by_save_and_restart_and_in_every_phase() {
        for (phase, system, restart) in
            [(Phase::Running, true, true), (Phase::Stopped, false, false), (Phase::Running, false, false)]
        {
            let (dir, path, mut f) = saved_form("pending-phases", paired_settings(TunnelMode::AllExcept));
            f.tunnel.new_site = "example.com".into();
            let cmds = save_form(&mut f, Some(&path), restart, phase, system);
            assert_eq!(f.message.as_ref().map(|m| m.0), Some(true), "{phase:?} {:?}", f.message);
            let file = linkfuse_core::Config::load(&path).expect("saved").tunnel;
            assert_eq!(file.domains, ["example.com"], "{phase:?}");
            assert_eq!(restarts(&cmds), usize::from(phase == Phase::Running && restart), "{phase:?}: {cmds:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_save_says_so_when_the_pairing_in_the_file_was_removed_or_only_its_key_changed() {
        // Removed.
        let (dir, path, mut f) = saved_form("tunnel-removed", paired_settings(TunnelMode::All));
        std::fs::write(&path, "[tunnel]\nmode = \"off\"\n").expect("unpaired file");
        f.edit.notifications = !f.edit.notifications;
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        let (ok, text) = f.message.clone().expect("message");
        assert!(ok && text.ends_with("The pairing in the settings file was removed."), "{text}");
        assert!(!text.contains("203.0.113.9"), "no address of the old pairing: {text}");
        assert!(f.saved.tunnel_server.is_none() && f.edit.tunnel_server.is_none());
        assert_eq!(tunnel_commands(&cmds).iter().map(|c| c.0).collect::<Vec<_>>(), ["restart tunnel"], "{cmds:?}");
        let _ = std::fs::remove_dir_all(&dir);

        // Only the server's key changed (same address): still told, with the address and key.
        let (dir, path, mut f) = saved_form("tunnel-keyonly", paired_settings(TunnelMode::All));
        let same: std::net::SocketAddr = "203.0.113.9:443".parse().expect("addr");
        settings::save_pairing(&path, same, OTHER_KEY).expect("new key");
        f.edit.notifications = !f.edit.notifications;
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        let (_, text) = f.message.clone().expect("message");
        let other = linkfuse_engine::pairing::PublicKey::from_base64(OTHER_KEY).expect("key");
        let fp = linkfuse_engine::pairing::fingerprint(&other);
        assert!(text.contains(&format!("changed to 203.0.113.9:443 (key {fp})")), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A log writer that keeps what is written, for reading the log lines a test caused.
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Captured;
        fn make_writer(&'a self) -> Captured {
            self.clone()
        }
    }

    /// A log subscriber that writes to `sink`, every level, without colours.
    fn dispatch_to(sink: Captured) -> tracing::Dispatch {
        tracing::Dispatch::new(
            tracing_subscriber::fmt().with_writer(sink).with_max_level(tracing::Level::TRACE).with_ansi(false).finish(),
        )
    }

    /// The log lines `run` causes on this thread.
    ///
    /// Tests run in parallel, and tracing keeps one interest per log line for all threads. While a
    /// single subscriber is registered, tracing works out the interest of a line first hit on
    /// another thread from that thread's default (none): the line is then switched off for every
    /// thread, ours too, and its events are lost. A second registered subscriber, alive for as
    /// long as `run` runs, makes tracing ask all registered subscribers (ours included) instead.
    /// The same as `capture_logs` in linkfuse-tun's datapath tests.
    fn captured_log(run: impl FnOnce()) -> String {
        let sink = Captured::default();
        let _second = dispatch_to(Captured::default());
        let ours = dispatch_to(sink.clone());
        tracing::dispatcher::with_default(&ours, run);
        let bytes = sink.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        String::from_utf8(bytes).expect("utf8")
    }

    #[test]
    fn the_warn_a_save_really_logs_has_the_fingerprint_and_never_the_address() {
        let b: std::net::SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        let log = captured_log(|| {
            let (dir, path, mut f) = saved_form("tunnel-warn", paired_settings(TunnelMode::All));
            settings::save_pairing(&path, b, OTHER_KEY).expect("paired again");
            f.edit.notifications = !f.edit.notifications;
            let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
            let _ = std::fs::remove_dir_all(&dir);
        });
        let other = linkfuse_engine::pairing::PublicKey::from_base64(OTHER_KEY).expect("key");
        let fp = linkfuse_engine::pairing::fingerprint(&other);
        assert!(log.contains("WARN"), "{log}");
        assert!(log.contains(&fp), "{log}");
        for leak in ["198.51.100.5", "8443", OTHER_KEY, "203.0.113.9"] {
            assert!(!log.contains(leak), "the log must not have {leak}: {log}");
        }
        // A save with nothing changed elsewhere logs no such warning.
        let (dir, path, mut f) = saved_form("tunnel-nowarn", paired_settings(TunnelMode::All));
        f.edit.notifications = !f.edit.notifications;
        let log = captured_log(|| {
            let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        });
        assert!(!log.contains("WARN"), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_form_cannot_change_the_server_or_key_only_pairing_can() {
        let (dir, path, mut f) = saved_form("tunnel-server", paired_settings(TunnelMode::All));
        let before = linkfuse_core::Config::load(&path).expect("saved").tunnel;
        f.edit.tunnel_server = Some("198.51.100.5:8443".parse().expect("addr"));
        f.edit.tunnel_server_key = Some(OTHER_KEY.into());
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        let after = linkfuse_core::Config::load(&path).expect("saved").tunnel;
        assert_eq!((after.server, after.server_key), (before.server, before.server_key));
        assert!(tunnel_commands(&cmds).is_empty(), "nothing changed: {cmds:?}");
        assert_eq!(f.edit, f.saved);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tunnel_edit_with_another_restart_only_setting_is_told_apart() {
        let (dir, path, mut f) = saved_form("tunnel-mixed", paired_settings(TunnelMode::All));
        f.edit.tunnel_mode = TunnelMode::Off;
        f.edit.game_enabled = !f.edit.game_enabled; // needs a restart
        assert!(needs_restart(&f.edit, &f.saved));
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        let want = "Saved. The new settings apply the next time LinkFuse starts.";
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some(want));
        assert_eq!(tunnel_commands(&cmds).len(), 1, "the tunnel mode applies at once even so: {cmds:?}");
        assert_eq!(restarts_of(&cmds), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unchanged_save_and_a_notification_only_save_send_no_tunnel_command() {
        let (dir, path, mut f) = saved_form("tunnel-none", paired_settings(TunnelMode::AllExcept));
        for _ in 0..2 {
            let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
            assert!(tunnel_commands(&cmds).is_empty() && restarts_of(&cmds) == 0, "{cmds:?}");
            assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some("Saved."));
        }
        // Switching notifications on announces; the command says so.
        f.edit.notifications = false;
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        f.edit.notifications = true;
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert!(matches!(cmds[0], Command::SetNotifications { on: true, announce: true }), "{cmds:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_list_in_the_form_is_not_saved_and_sends_nothing() {
        let (dir, path, mut f) = saved_form("tunnel-bad", paired_settings(TunnelMode::AllExcept));
        let before = std::fs::read_to_string(&path).expect("read");
        f.edit.tunnel_apps = vec!["not-an-exe".into()];
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert!(cmds.is_empty(), "nothing is sent for a save that failed: {cmds:?}");
        let (ok, text) = f.message.clone().expect("message");
        assert!(!ok && text.starts_with("Not saved"), "{text}");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), before, "the file is as it was");
        assert!(f.saved.tunnel_apps.is_empty(), "the saved copy is not advanced");
        // Too many entries.
        f.edit.tunnel_apps = (0..257).map(|i| format!("a{i}.exe")).collect();
        assert!(save_form(&mut f, Some(&path), false, Phase::Running, true).is_empty());
        // A duplicate pair (the form's own add refuses it, a hand-made list must not corrupt the file).
        f.edit.tunnel_apps = vec!["a.exe".into(), "a.exe".into()];
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert!(linkfuse_core::Config::load(&path).is_ok(), "the file stays loadable: {cmds:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_saved_file_keeps_its_comments_when_the_tunnel_is_edited() {
        let (dir, path) = tmp_config("tunnel-comments");
        let key_text = SERVER_KEY;
        std::fs::write(
            &path,
            format!(
                "# my notes\n[tunnel]\n# the mode\nmode = \"all\" # inline\nserver = \"203.0.113.9:443\"\n\
                 server_key = \"{key_text}\"\n"
            ),
        )
        .expect("write");
        let saved = Settings::from_config(&linkfuse_core::Config::load(&path).expect("valid"));
        let mut f = form(saved);
        f.edit.tunnel_mode = TunnelMode::OnlyListed;
        f.edit.tunnel_domains = vec!["example.com".into(), "*.example.com".into()];
        let _ = save_form(&mut f, Some(&path), false, Phase::Stopped, true);
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("# my notes") && text.contains("# the mode") && text.contains("# inline"), "{text}");
        assert!(text.contains("only_listed") && text.contains("\"*.example.com\""), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_half_paired_pc_cannot_change_the_mode_from_the_tray() {
        let mut now = s();
        let all = TrayAction::TunnelMode(TunnelMode::All);
        now.tunnel_server = Some("203.0.113.9:443".parse().expect("addr"));
        assert_eq!(Change::from_action(&all, &now, &[], &[]), None, "server without key");
        now.tunnel_server = None;
        now.tunnel_server_key = Some(SERVER_KEY.into());
        assert_eq!(Change::from_action(&all, &now, &[], &[]), None, "key without server");
        // Every mode is reachable from every other once paired.
        let mut paired = paired_settings(TunnelMode::Off);
        for mode in [TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept, TunnelMode::Off] {
            let change = Change::from_action(&TrayAction::TunnelMode(mode), &paired, &[], &[]).expect("a change");
            change.apply(&mut paired);
            assert_eq!(paired.tunnel_mode, mode);
            assert!(change.describe().contains(mode.as_str()), "{}", change.describe());
        }
    }

    #[test]
    fn a_tray_tunnel_change_keeps_the_lists_and_the_server() {
        let mut wanted = paired_settings(TunnelMode::All);
        wanted.tunnel_apps = vec!["discord.exe".into()];
        wanted.tunnel_domains = vec!["example.com".into()];
        let before = wanted.clone();
        Change::TunnelMode(TunnelMode::OnlyListed).apply(&mut wanted);
        assert_eq!(wanted, Settings { tunnel_mode: TunnelMode::OnlyListed, ..before });
    }

    // ---- 0.8: bonding, games and priority (Task 10) ----

    use linkfuse_core::config::{BondingConfig, BondingScope, GameEntry, GameRouteChoice, GamesConfig};

    /// The bonding and games commands sent.
    fn bonding_commands(cmds: &[Command]) -> Vec<(BondingConfig, GamesConfig)> {
        cmds.iter()
            .filter_map(|c| match c {
                Command::SetBondingAndGames { bonding, games } => Some((bonding.clone(), games.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn bonding_toggle_saves_only_that_key() {
        // A file with comments and other settings; the tray's Bonding item changes one key.
        let (dir, path) = tmp_config("tray-bonding");
        let original = format!(
            "# my notes\n[links]\nauto_weights = false # mine\n\n[tunnel]\nmode = \"all\"\n\
             server = \"203.0.113.9:443\"\nserver_key = \"{SERVER_KEY}\"\n\n\
             [bonding]\n# my phone\ncapped_links = [\"Ethernet 3\"]\n"
        );
        std::fs::write(&path, &original).expect("write");
        let (change, cfg) = save_tray_change(&path, &TrayAction::ToggleBonding, &[]).expect("saved").expect("a change");
        assert_eq!(change, Change::Bonding(true));
        assert!(!change.restarts(), "applied live");
        let text = std::fs::read_to_string(&path).expect("read");
        let added: Vec<&str> = text.lines().filter(|l| !original.lines().any(|o| o == *l)).collect();
        let removed: Vec<&str> = original.lines().filter(|o| !text.lines().any(|l| l == *o)).collect();
        assert!(removed.is_empty(), "nothing else changed: {removed:?}\n{text}");
        assert!(added.iter().any(|l| l.trim() == "enabled = true"), "{added:?}");
        assert!(added.iter().all(|l| l.trim() == "enabled = true" || l.trim_start().starts_with('#')), "{added:?}");
        // The file's values go to the engine (the capped link as the file names it).
        assert!(cfg.bonding.enabled && cfg.bonding.capped_links == ["Ethernet 3"]);
        let cmds = tray_commands(&change, &cfg, Phase::Running, true);
        assert_eq!(bonding_commands(&cmds), [(cfg.bonding.clone(), cfg.games.clone())]);
        assert_eq!(restarts(&cmds), 0);
        // And off again: the same key.
        let (change, cfg) = save_tray_change(&path, &TrayAction::ToggleBonding, &[]).expect("saved").expect("a change");
        assert_eq!(change, Change::Bonding(false));
        assert!(!cfg.bonding.enabled);
        let text = std::fs::read_to_string(&path).expect("read");
        let added: Vec<&str> = text.lines().filter(|l| !original.lines().any(|o| o == *l)).collect();
        assert!(added.iter().all(|l| l.trim() == "enabled = false" || l.trim_start().starts_with('#')), "{added:?}");
        assert!(original.lines().all(|o| text.lines().any(|l| l == o)), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tray_bonding_item_toggles() {
        use crate::tray::{TrayInput, TrayModel, action_for};
        assert_eq!(action_for("bonding"), Some(TrayAction::ToggleBonding));
        let mut now = paired_settings(TunnelMode::All);
        assert_eq!(Change::from_action(&TrayAction::ToggleBonding, &now, &[], &[]), Some(Change::Bonding(true)));
        Change::Bonding(true).apply(&mut now);
        assert!(now.bonding.enabled);
        assert_eq!(Change::from_action(&TrayAction::ToggleBonding, &now, &[], &[]), Some(Change::Bonding(false)));
        assert!(Change::Bonding(true).describe().contains("bonding on"));
        // While the setup is open it only shows the window.
        assert_eq!(tray_action_in_setup(TrayAction::ToggleBonding), TrayAction::Show);

        // The menu item: checked as the file says, clickable when the tunnel's modes are.
        let adapters = ["Ethernet 2".to_string()];
        let input = |phase: Phase, s: &Settings| -> TrayModel {
            TrayModel::new(&TrayInput {
                phase,
                failed: false,
                running: (phase == Phase::Running).then_some((true, 1)),
                system: true,
                settings: Some(s),
                include: &[],
                adapters: &adapters,
                autostart: None,
                autostart_busy: false,
                in_setup: false,
                tunnel_off: false,
                tunnel_problem: None,
            })
        };
        let m = input(Phase::Running, &now);
        assert_eq!((m.bonding, m.bonding_enabled), (Some(true), true));
        let off = Settings { bonding: BondingConfig::default(), ..now.clone() };
        assert_eq!(input(Phase::Stopped, &off).bonding, Some(false));
        assert!(!input(Phase::Starting, &now).bonding_enabled, "not while starting");
        assert!(!input(Phase::Running, &s()).bonding_enabled, "not until paired");
    }

    #[test]
    fn games_form_round_trip() {
        let (dir, path, mut f) = saved_form("games-form", paired_settings(TunnelMode::AllExcept));
        // What the Games card and the Bonding block put in the form.
        f.edit.games.apps.push(GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Auto });
        f.edit.games.apps.push(GameEntry { name: "dota2.exe".into(), route: GameRouteChoice::Direct });
        f.edit.games.apps.push(GameEntry { name: "valorant.exe".into(), route: GameRouteChoice::Server });
        f.edit.games.send_twice = true;
        f.edit.bonding = BondingConfig {
            enabled: true,
            scope: BondingScope::Listed,
            apps: vec!["chrome.exe".into()],
            capped_links: vec!["Ethernet 3".into()],
        };
        f.edit.tunnel_priority = false;
        assert!(!needs_restart(&f.edit, &f.saved), "bonding, games and priority apply live");
        let edited = f.edit.clone();
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some(PRIORITY_TEXT));
        // The file holds the form, and reads back as the same settings.
        let cfg = linkfuse_core::Config::load(&path).expect("saved");
        assert_eq!(Settings::from_config(&cfg), edited);
        assert_eq!(f.saved, edited);
        // The engine gets the file's values; the priority goes with the tunnel's rules.
        assert_eq!(bonding_commands(&cmds), [(cfg.bonding.clone(), cfg.games.clone())]);
        let sent = tunnel_commands(&cmds);
        assert_eq!(sent.len(), 1, "{cmds:?}");
        assert_eq!(sent[0], ("rules", cfg.tunnel.clone()));
        assert!(!sent[0].1.priority);
        assert_eq!(restarts(&cmds), 0);
        // Bonding and games go before the rules (the rules are built with them).
        let first = cmds.iter().position(|c| matches!(c, Command::SetBondingAndGames { .. }));
        let rules = cmds.iter().position(|c| matches!(c, Command::SetTunnelRules(_)));
        assert!(first < rules, "{cmds:?}");

        // A route change alone: only bonding and games.
        f.edit.games.apps[0].route = GameRouteChoice::Server;
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(bonding_commands(&cmds).len(), 1);
        assert!(tunnel_commands(&cmds).is_empty(), "{cmds:?}");
        assert_eq!(linkfuse_core::Config::load(&path).expect("saved").games.apps[0].route, GameRouteChoice::Server);
        let live = "Saved. New connections follow the new tunnel settings.";
        assert_eq!(f.message.as_ref().map(|m| m.1.as_str()), Some(live), "no connection restarts for it");
        // Nothing changed: nothing sent. "Save and restart" reads the file instead.
        assert!(bonding_commands(&save_form(&mut f, Some(&path), false, Phase::Running, true)).is_empty());
        f.edit.bonding.enabled = false;
        f.edit.game_enabled = !f.edit.game_enabled;
        let cmds = save_form(&mut f, Some(&path), true, Phase::Running, true);
        assert_eq!((restarts(&cmds), bonding_commands(&cmds).len()), (1, 0), "{cmds:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn typed_games_and_bonding_apps_are_added_by_save_or_refused() {
        let (dir, path, mut f) = saved_form("games-typed", paired_settings(TunnelMode::All));
        f.tunnel.new_game = " CS2.exe ".into();
        f.tunnel.new_bonding_app = "Chrome.exe".into();
        assert!(f.has_pending_entries());
        let _ = save_form(&mut f, Some(&path), false, Phase::Stopped, true);
        let cfg = linkfuse_core::Config::load(&path).expect("saved");
        assert_eq!(cfg.games.apps, [GameEntry { name: "cs2.exe".into(), route: GameRouteChoice::Auto }]);
        assert_eq!(cfg.bonding.apps, ["chrome.exe"]);
        assert!(f.tunnel.new_game.is_empty() && f.tunnel.new_bonding_app.is_empty());
        // A name Add would refuse: nothing is saved.
        f.tunnel.new_game = "not a game".into();
        let before = std::fs::read_to_string(&path).expect("read");
        assert!(save_form(&mut f, Some(&path), false, Phase::Stopped, true).is_empty());
        assert!(f.tunnel.game_error.is_some());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keeping_apps_inside_applies_without_a_restart() {
        let vpn = r"C:\VPN\vpn.exe".to_string();
        let kept = |cmds: &[Command]| -> Vec<(bool, Vec<String>)> {
            cmds.iter()
                .filter_map(|c| if let Command::SetKeepInside { on, apps } = c { Some((*on, apps.clone())) } else { None })
                .collect()
        };
        let changed = Settings { keep_apps_inside: false, outside_apps: vec![vpn.clone()], ..s() };
        assert!(!needs_restart(&changed, &s()));

        let (dir, path, mut f) = saved_form("keep-inside", s());
        f.edit.outside_apps = vec!["c:/vpn/VPN.exe".into()];
        let cmds = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(kept(&cmds), [(true, vec![r"c:\vpn\VPN.exe".to_string()])], "as the file has it");
        assert_eq!(restarts(&cmds), 0);
        assert!(bonding_commands(&cmds).is_empty());
        // Nothing changed: no command. With a restart: the restart reads the file.
        assert!(kept(&save_form(&mut f, Some(&path), false, Phase::Running, true)).is_empty());
        f.edit.keep_apps_inside = false;
        let cmds = save_form(&mut f, Some(&path), true, Phase::Running, true);
        assert_eq!((kept(&cmds).len(), restarts(&cmds)), (0, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_apply_error_stands_in_for_the_saved_message() {
        let text = apply_error_text("bonding.apps: \"x\" must be a program file name");
        assert_eq!(text, "Saved, but not applied: Bonding.apps: \"x\" must be a program file name.");
        let (saved, failed) = ((true, "Saved.".to_string()), (false, "Not saved: no".to_string()));
        let mut f = form(s());
        assert_eq!(shown_message(true, &f), None);
        f.message = Some(saved.clone());
        assert_eq!(shown_message(false, &f), Some(saved));
        assert_eq!(shown_message(true, &f), None, "it was not applied");
        f.message = Some(failed.clone());
        assert_eq!(shown_message(true, &f), Some(failed), "a failed save still shows");
    }

    #[test]
    fn an_apply_error_never_hides_that_the_pairing_changed() {
        let (dir, path, mut f) = saved_form("apply-error-pairing", paired_settings(TunnelMode::All));
        let other: std::net::SocketAddr = "198.51.100.5:8443".parse().expect("addr");
        settings::save_pairing(&path, other, OTHER_KEY).expect("paired again");
        f.edit.bonding.enabled = true;
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        let (ok, text) = shown_message(true, &f).expect("the pairing change shows");
        assert!(ok && text.starts_with("The pairing in the settings file changed to 198.51.100.5:8443"), "{text}");
        let (_, all) = shown_message(false, &f).expect("message");
        assert!(all.starts_with("Saved.") && all.ends_with(&text), "{all}");
        // The next save has nothing to say about the pairing.
        f.edit.bonding.enabled = false;
        let _ = save_form(&mut f, Some(&path), false, Phase::Running, true);
        assert_eq!(shown_message(true, &f), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reading_the_file_applies_it_again_after_an_apply_error() {
        let cfg = Config::from_toml("[bonding]\nenabled = true\n").expect("valid");
        assert!(apply_again(false, false, &cfg).is_empty(), "nothing was refused");
        let cmds = apply_again(false, true, &cfg);
        assert!(matches!(&cmds[..], [Command::SetKeepInside { on: true, apps }] if apps.is_empty()), "{cmds:?}");
        let cmds = apply_again(true, false, &cfg);
        assert_eq!(cmds.len(), 1);
        assert_eq!(bonding_commands(&cmds), [(cfg.bonding.clone(), cfg.games.clone())]);
    }
}
