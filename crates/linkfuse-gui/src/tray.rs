//! The LinkFuse icon next to the clock, and its menu.
//!
//! The icon is the LinkFuse mark, drawn at the tray's exact size: green while LinkFuse runs, amber
//! while it starts or stops, and white (dark taskbar) or grey (light taskbar) when it's stopped.
//! A left click opens the window. The right-click menu starts and stops LinkFuse, switches the
//! main settings (also the tunnel's mode and bonding), and has the only Quit (the window's X just hides the
//! window). While the tunnel should run but doesn't, a line under the status says why.
//!
//! [`TrayModel::new`] works out everything the tray shows from the app's state (tested without a
//! tray); [`Tray::show`] puts it on screen, changing only what changed.

use crate::autostart;
use crate::controller::Phase;
use eframe::egui;
use linkfuse_core::config::{DataSaver, Ipv6Mode, TunnelMode};
use linkfuse_engine::settings::Settings;
use linkfuse_icon::palette;
use std::sync::mpsc::{Receiver, Sender, channel};
use tray_icon::menu::{CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// Windows shows at most 127 characters of a tray tooltip.
const MAX_TOOLTIP_CHARS: usize = 120;

/// What a click in the tray asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    ShowSettings,
    Start,
    Stop,
    ToggleSystem,
    ToggleNotifications,
    ToggleAutostart,
    ToggleGame,
    ToggleAutoWeights,
    DataSaver(DataSaver),
    Ipv6(Ipv6Mode),
    /// Switch a connection (by adapter name) on or off.
    ToggleLink(String),
    /// Which new connections use the tunnel to the user's server.
    TunnelMode(TunnelMode),
    /// Switch bonding on or off (applied at once).
    ToggleBonding,
    Quit,
}

/// Menu item ids.
mod id {
    pub const STATUS: &str = "status";
    pub const TUNNEL_STATUS: &str = "tunnel-status";
    pub const SHOW: &str = "show";
    pub const START: &str = "start";
    pub const STOP: &str = "stop";
    pub const SYSTEM: &str = "system";
    pub const SETTINGS_MENU: &str = "settings-menu";
    pub const NOTIFICATIONS: &str = "notifications";
    pub const AUTOSTART: &str = "autostart";
    pub const NOTE: &str = "note";
    pub const GAME: &str = "game";
    pub const WEIGHTS: &str = "weights";
    pub const DATA_SAVER_MENU: &str = "data-saver-menu";
    pub const DATA_SAVER_BACKUP: &str = "data-saver-backup";
    pub const DATA_SAVER_WHEN_FULL: &str = "data-saver-when-full";
    pub const DATA_SAVER_OFF: &str = "data-saver-off";
    pub const IPV6_MENU: &str = "ipv6-menu";
    pub const IPV6_BLOCK: &str = "ipv6-block";
    pub const IPV6_ROUTE: &str = "ipv6-route";
    pub const IPV6_PASS: &str = "ipv6-pass";
    pub const TUNNEL_MENU: &str = "tunnel-menu";
    pub const TUNNEL_OFF: &str = "tunnel-off";
    pub const TUNNEL_ALL: &str = "tunnel-all";
    pub const TUNNEL_ONLY_LISTED: &str = "tunnel-only-listed";
    pub const TUNNEL_ALL_EXCEPT: &str = "tunnel-all-except";
    pub const BONDING: &str = "bonding";
    pub const LINKS_MENU: &str = "links-menu";
    pub const NO_LINKS: &str = "no-links";
    /// Followed by the adapter's name.
    pub const LINK: &str = "link:";
    pub const ALL_SETTINGS: &str = "all-settings";
    pub const QUIT: &str = "quit";
}

/// The action for a clicked menu item (`None` for items that only show something).
pub fn action_for(item_id: &str) -> Option<TrayAction> {
    Some(match item_id {
        id::SHOW => TrayAction::Show,
        id::ALL_SETTINGS => TrayAction::ShowSettings,
        id::START => TrayAction::Start,
        id::STOP => TrayAction::Stop,
        id::SYSTEM => TrayAction::ToggleSystem,
        id::NOTIFICATIONS => TrayAction::ToggleNotifications,
        id::AUTOSTART => TrayAction::ToggleAutostart,
        id::GAME => TrayAction::ToggleGame,
        id::WEIGHTS => TrayAction::ToggleAutoWeights,
        id::DATA_SAVER_BACKUP => TrayAction::DataSaver(DataSaver::Backup),
        id::DATA_SAVER_WHEN_FULL => TrayAction::DataSaver(DataSaver::WhenFull),
        id::DATA_SAVER_OFF => TrayAction::DataSaver(DataSaver::Off),
        id::IPV6_BLOCK => TrayAction::Ipv6(Ipv6Mode::Block),
        id::IPV6_ROUTE => TrayAction::Ipv6(Ipv6Mode::Route),
        id::IPV6_PASS => TrayAction::Ipv6(Ipv6Mode::Pass),
        id::TUNNEL_OFF => TrayAction::TunnelMode(TunnelMode::Off),
        id::TUNNEL_ALL => TrayAction::TunnelMode(TunnelMode::All),
        id::TUNNEL_ONLY_LISTED => TrayAction::TunnelMode(TunnelMode::OnlyListed),
        id::TUNNEL_ALL_EXCEPT => TrayAction::TunnelMode(TunnelMode::AllExcept),
        id::BONDING => TrayAction::ToggleBonding,
        id::QUIT => TrayAction::Quit,
        other => TrayAction::ToggleLink(other.strip_prefix(id::LINK).filter(|n| !n.is_empty())?.to_string()),
    })
}

/// What the icon shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    Running,
    Busy,
    Stopped,
}

impl TrayState {
    fn colour(self, light_taskbar: bool) -> linkfuse_icon::Rgb {
        match self {
            TrayState::Running => palette::TRAY_RUNNING,
            TrayState::Busy => palette::TRAY_BUSY,
            TrayState::Stopped => palette::TRAY_STOPPED,
        }
        .on(light_taskbar)
    }
}

/// One "use this connection" item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkItem {
    pub name: String,
    pub label: String,
    pub on: bool,
    pub enabled: bool,
}

/// The connections the user can switch on or off: every usable adapter Windows has now, plus any
/// switched off in the settings that isn't connected. The last connection in use can't be
/// switched off (LinkFuse would have nothing to use), and adapters outside `links.include` can't
/// be switched on.
pub fn connection_items(adapters: &[String], settings: &Settings, include: &[String]) -> Vec<LinkItem> {
    let mut names: Vec<String> = adapters.to_vec();
    for n in &settings.excluded {
        if !names.iter().any(|a| a.eq_ignore_ascii_case(n)) {
            names.push(n.clone());
        }
    }
    names.sort_by_key(|n| n.to_lowercase());
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    let included = |n: &str| include.is_empty() || include.iter().any(|i| i.eq_ignore_ascii_case(n));
    let in_use = names.iter().filter(|n| included(n) && !settings.is_excluded(n)).count();
    names
        .into_iter()
        .map(|name| {
            let connected = adapters.iter().any(|a| a.eq_ignore_ascii_case(&name));
            let on = included(&name) && !settings.is_excluded(&name);
            let label = match (included(&name), connected) {
                (false, _) => format!("{name} (not in links.include)"),
                (true, false) => format!("{name} (not connected)"),
                (true, true) => name.clone(),
            };
            LinkItem { enabled: included(&name) && !(on && in_use <= 1), on, label, name }
        })
        .collect()
}

/// Everything the tray shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayModel {
    pub state: TrayState,
    pub tooltip: String,
    /// The first, greyed-out line of the menu.
    pub status: String,
    pub can_start: bool,
    pub can_stop: bool,
    /// "Whole-system mode", changeable only while stopped.
    pub system: bool,
    pub system_enabled: bool,
    /// The settings as saved; `None` if the settings file can't be read (its items are off then).
    pub settings: Option<Settings>,
    /// Settings can't change while LinkFuse starts or stops.
    pub settings_enabled: bool,
    /// The note above the settings that need a restart.
    pub note: String,
    /// "Start when I log in": `None` while unknown or unavailable (the item is greyed out).
    pub autostart: Option<bool>,
    pub links: Vec<LinkItem>,
    /// The tunnel mode that applies (Off until paired); `None` if the settings can't be read.
    pub tunnel: Option<TunnelMode>,
    /// The tunnel's modes can be picked: paired, whole-system mode, and settings can change.
    pub tunnel_enabled: bool,
    /// "Bonding" as saved; `None` if the settings can't be read.
    pub bonding: Option<bool>,
    /// Bonding can be switched: as [`TrayModel::tunnel_enabled`] (it uses the tunnel). It
    /// applies at once, without a restart.
    pub bonding_enabled: bool,
    /// The greyed-out line under the status while the tunnel should run but doesn't, with a
    /// short reason, like "Tunnel off: pairing not confirmed".
    pub tunnel_line: Option<String>,
}

/// The app state a [`TrayModel`] is made from.
pub struct TrayInput<'a> {
    pub phase: Phase,
    /// The last start failed.
    pub failed: bool,
    /// While running: whole-system mode or not, and how many connections are up.
    pub running: Option<(bool, usize)>,
    /// The window's "Whole-system mode" choice.
    pub system: bool,
    pub settings: Option<&'a Settings>,
    pub include: &'a [String],
    pub adapters: &'a [String],
    /// "Start when I log in" as last checked (`None`: not checked yet).
    pub autostart: Option<&'a autostart::Status>,
    /// A change of "Start when I log in" is under way.
    pub autostart_busy: bool,
    /// The first-run setup is open: nothing can start or change until it is finished.
    pub in_setup: bool,
    /// The tunnel should run but doesn't (see `Shared::tunnel_off`).
    pub tunnel_off: bool,
    /// Why, as the window says it (see `Shared::tunnel_problem`).
    pub tunnel_problem: Option<&'a str>,
}

fn connections(n: usize) -> String {
    if n == 1 { "1 connection".into() } else { format!("{n} connections") }
}

/// The tray's line for a tunnel that should run but doesn't: why, in a few words (`problem`: the
/// window's text, if known).
fn tunnel_off_line(problem: Option<&str>) -> String {
    let has = |text: &str| problem.is_some_and(|p| p.contains(text));
    let why = if has("isn't confirmed") {
        "pairing not confirmed"
    } else if has(linkfuse_engine::pairing_record::OTHER_FILE_LEAD) {
        "pairing is for another settings file"
    } else if has("changed outside LinkFuse") {
        "pairing changed outside LinkFuse"
    } else if has("pairing record") {
        "pairing record can't be used"
    } else if has("tunnel key") {
        "this PC's key can't be used"
    } else {
        "open LinkFuse to see why"
    };
    format!("Tunnel off: {why}")
}

impl TrayModel {
    pub fn new(i: &TrayInput<'_>) -> Self {
        let (state, status, tooltip) = match (i.phase, i.running) {
            _ if i.in_setup => (TrayState::Stopped, "Setup not finished".into(), "LinkFuse: setup not finished".into()),
            (Phase::Running, Some((system, up))) => (
                TrayState::Running,
                format!("Running in {} mode · {} up", if system { "whole-system" } else { "proxy" }, connections(up)),
                format!("LinkFuse: running, {} up", connections(up)),
            ),
            (Phase::Running, None) => (TrayState::Running, "Running".into(), "LinkFuse: running".into()),
            (Phase::Starting, _) => (TrayState::Busy, "Starting…".into(), "LinkFuse: starting…".into()),
            (Phase::Stopping, _) => (TrayState::Busy, "Stopping…".into(), "LinkFuse: stopping…".into()),
            (Phase::Stopped, _) if i.failed => (
                TrayState::Stopped,
                "Stopped: LinkFuse couldn't start (open it to see why)".into(),
                "LinkFuse: stopped (couldn't start; click for details)".into(),
            ),
            (Phase::Stopped, _) => (TrayState::Stopped, "Stopped".into(), "LinkFuse: stopped".into()),
        };
        let tunnel_off = i.phase == Phase::Running && i.tunnel_off && !i.in_setup;
        let tunnel_line = tunnel_off.then(|| tunnel_off_line(i.tunnel_problem));
        let tooltip = if tunnel_line.is_some() { format!("{tooltip}, tunnel off") } else { tooltip };
        let idle = matches!(i.phase, Phase::Running | Phase::Stopped);
        let paired = i.settings.is_some_and(|s| s.tunnel_server.is_some() && s.tunnel_server_key.is_some());
        // While running, the mode it runs in; while stopped, the one it will start in.
        let whole_system = i.running.map_or(i.system, |(system, _)| system);
        let autostart = match i.autostart {
            _ if i.autostart_busy => None,
            Some(autostart::Status::On) => Some(true),
            Some(autostart::Status::Off | autostart::Status::OtherTarget) => Some(false),
            Some(autostart::Status::Unavailable(_)) | None => None,
        };
        Self {
            state,
            tooltip: tooltip.chars().take(MAX_TOOLTIP_CHARS).collect(),
            status,
            can_start: i.phase == Phase::Stopped,
            can_stop: i.phase == Phase::Running,
            system: i.system,
            system_enabled: i.phase == Phase::Stopped,
            settings: i.settings.cloned(),
            settings_enabled: idle && i.settings.is_some(),
            note: if i.phase == Phase::Running {
                "Changing these restarts LinkFuse:".into()
            } else {
                "Used the next time LinkFuse starts:".into()
            },
            autostart,
            links: i.settings.map(|s| connection_items(i.adapters, s, i.include)).unwrap_or_default(),
            tunnel: i.settings.map(|s| if paired { s.tunnel_mode } else { TunnelMode::Off }),
            tunnel_enabled: idle && paired && whole_system,
            bonding: i.settings.map(|s| s.bonding.enabled),
            bonding_enabled: idle && paired && whole_system,
            tunnel_line,
        }
    }
}

/// The menu items that change.
struct Items {
    /// The whole menu, for the tunnel's line, which comes and goes.
    menu: Menu,
    status: MenuItem,
    /// Under `status` while the tunnel is off (see [`TrayModel::tunnel_line`]).
    tunnel_line: Option<MenuItem>,
    start: MenuItem,
    stop: MenuItem,
    system: CheckMenuItem,
    notifications: CheckMenuItem,
    autostart: CheckMenuItem,
    note: MenuItem,
    game: CheckMenuItem,
    weights: CheckMenuItem,
    data_saver: Submenu,
    data_saver_modes: [(DataSaver, CheckMenuItem); 3],
    ipv6: Submenu,
    ipv6_modes: [(Ipv6Mode, CheckMenuItem); 3],
    tunnel: Submenu,
    tunnel_modes: [(TunnelMode, CheckMenuItem); 4],
    bonding: CheckMenuItem,
    links: Submenu,
    /// The connection items now in `links` (their names and labels), and the items themselves.
    link_items: Vec<(LinkItem, CheckMenuItem)>,
    no_links: Option<MenuItem>,
}

pub struct Tray {
    icon: TrayIcon,
    actions: Receiver<TrayAction>,
    items: Items,
    /// What is on screen now; `None` after a click (Windows may have toggled a check mark).
    shown: Option<TrayModel>,
    /// The icon on screen: state, light taskbar, size in pixels.
    icon_key: Option<(TrayState, bool, u32)>,
    tooltip: Option<String>,
}

/// A menu label shows `&` only when doubled (a single one marks the shortcut letter).
fn label(text: &str) -> String {
    text.replace('&', "&&")
}

fn separator() -> PredefinedMenuItem {
    PredefinedMenuItem::separator()
}

impl Tray {
    /// Create the icon and its menu. Must run on the window's (main) thread. `ctx` is woken on
    /// every click so the app sees it even while the window is hidden.
    pub fn new(ctx: &egui::Context) -> anyhow::Result<Self> {
        let check = |item_id: &str, text: &str| CheckMenuItem::with_id(item_id, text, false, false, None);
        let item = |item_id: &str, text: &str, enabled: bool| MenuItem::with_id(item_id, text, enabled, None);

        let ipv6_modes = [
            (Ipv6Mode::Block, check(id::IPV6_BLOCK, "Block: apps use IPv4 (most reliable)")),
            (Ipv6Mode::Route, check(id::IPV6_ROUTE, "Route: carry IPv6 over connections that have it")),
            (Ipv6Mode::Pass, check(id::IPV6_PASS, "Pass: IPv6 bypasses LinkFuse")),
        ];
        let ipv6 = Submenu::with_id(id::IPV6_MENU, "IPv6 (whole-system mode)", true);
        for (_, i) in &ipv6_modes {
            ipv6.append(i)?;
        }
        let data_saver_modes = [
            (DataSaver::Backup, check(id::DATA_SAVER_BACKUP, "Backup only: when the others are down or unreliable")),
            (DataSaver::WhenFull, check(id::DATA_SAVER_WHEN_FULL, "When full: also when the others are busy")),
            (DataSaver::Off, check(id::DATA_SAVER_OFF, "Always: like any other connection")),
        ];
        let data_saver = Submenu::with_id(id::DATA_SAVER_MENU, "Mobile data", true);
        for (_, i) in &data_saver_modes {
            data_saver.append(i)?;
        }
        let tunnel_modes = [
            (TunnelMode::Off, check(id::TUNNEL_OFF, "Off: use your connections directly")),
            (TunnelMode::All, check(id::TUNNEL_ALL, "All: everything through your server")),
            (TunnelMode::OnlyListed, check(id::TUNNEL_ONLY_LISTED, "Only listed: just the apps and sites in Settings")),
            (TunnelMode::AllExcept, check(id::TUNNEL_ALL_EXCEPT, "All except listed: not the apps and sites in Settings")),
        ];
        let tunnel = Submenu::with_id(id::TUNNEL_MENU, "Tunnel (whole-system mode)", true);
        for (_, i) in &tunnel_modes {
            tunnel.append(i)?;
        }
        let menu = Menu::new();
        let items = Items {
            menu: menu.clone(),
            status: item(id::STATUS, "LinkFuse", false),
            tunnel_line: None,
            start: item(id::START, "Start", false),
            stop: item(id::STOP, "Stop", false),
            system: check(id::SYSTEM, "Whole-system mode (all apps)"),
            notifications: check(id::NOTIFICATIONS, "Notifications"),
            autostart: check(id::AUTOSTART, "Start when I log in"),
            note: item(id::NOTE, "", false),
            game: check(id::GAME, "Game mode"),
            weights: check(id::WEIGHTS, "Automatic weights"),
            data_saver,
            data_saver_modes,
            ipv6,
            ipv6_modes,
            tunnel,
            tunnel_modes,
            bonding: check(id::BONDING, "Bonding (whole-system mode)"),
            links: Submenu::with_id(id::LINKS_MENU, "Connections", true),
            link_items: Vec::new(),
            no_links: None,
        };
        // Always enabled: "All settings…" is in it.
        let settings_menu = Submenu::with_id(id::SETTINGS_MENU, "Settings", true);
        let all_settings = item(id::ALL_SETTINGS, "All settings…", true);
        let settings_entries: [&dyn IsMenuItem; 13] = [
            &items.notifications,
            &items.autostart,
            &items.tunnel,
            &items.bonding,
            &separator(),
            &items.note,
            &items.game,
            &items.weights,
            &items.data_saver,
            &items.ipv6,
            &items.links,
            &separator(),
            &all_settings,
        ];
        settings_menu.append_items(&settings_entries)?;

        let show = item(id::SHOW, "Open LinkFuse", true);
        let quit = item(id::QUIT, "Quit LinkFuse", true);
        let entries: [&dyn IsMenuItem; 11] = [
            &items.status,
            &separator(),
            &show,
            &separator(),
            &items.start,
            &items.stop,
            &items.system,
            &separator(),
            &settings_menu,
            &separator(),
            &quit,
        ];
        menu.append_items(&entries)?;

        let (tx, actions) = channel::<TrayAction>();
        let send = move |tx: &Sender<TrayAction>, ctx: &egui::Context, a: TrayAction| {
            let _ = tx.send(a);
            ctx.request_repaint();
        };
        {
            let (tx, ctx) = (tx.clone(), ctx.clone());
            MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
                if let Some(a) = action_for(e.id.as_ref()) {
                    send(&tx, &ctx, a);
                }
            }));
        }
        {
            let ctx = ctx.clone();
            TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
                // A left click on the icon opens the window (the menu is on the right button).
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                    send(&tx, &ctx, TrayAction::Show);
                }
            }));
        }

        let icon = TrayIconBuilder::new()
            .with_icon(icon(TrayState::Stopped, false, 16)?)
            .with_tooltip("LinkFuse")
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .build()?;
        Ok(Self { icon, actions, items, shown: None, icon_key: None, tooltip: None })
    }

    /// Clicks and menu choices since the last call.
    pub fn actions(&mut self) -> Vec<TrayAction> {
        let actions: Vec<TrayAction> = self.actions.try_iter().collect();
        if !actions.is_empty() {
            // A click on a check item flips its mark at once; put back what's true on the next show.
            self.shown = None;
        }
        actions
    }

    /// Put `model` on screen: the icon in its colour for the taskbar's theme at `size` pixels,
    /// the tooltip and the menu. Only what changed is updated.
    pub fn show(&mut self, model: &TrayModel, light_taskbar: bool, size: u32) {
        let key = (model.state, light_taskbar, size);
        if self.icon_key != Some(key) {
            match icon(model.state, light_taskbar, size) {
                Ok(i) => {
                    let _ = self.icon.set_icon(Some(i));
                    self.icon_key = Some(key);
                }
                Err(e) => tracing::warn!("could not draw the tray icon: {e:#}"),
            }
        }
        if self.tooltip.as_deref() != Some(model.tooltip.as_str()) {
            let _ = self.icon.set_tooltip(Some(&model.tooltip));
            self.tooltip = Some(model.tooltip.clone());
        }
        if self.shown.as_ref() == Some(model) {
            return;
        }
        let it = &mut self.items;
        it.status.set_text(label(&model.status));
        show_tunnel_line(it, model.tunnel_line.as_deref());
        it.start.set_enabled(model.can_start);
        it.stop.set_enabled(model.can_stop);
        it.system.set_checked(model.system);
        it.system.set_enabled(model.system_enabled);
        let s = model.settings.as_ref();
        let on = model.settings_enabled;
        it.notifications.set_checked(s.is_some_and(|s| s.notifications));
        it.notifications.set_enabled(on);
        it.autostart.set_checked(model.autostart == Some(true));
        it.autostart.set_enabled(model.autostart.is_some());
        it.note.set_text(&model.note);
        it.game.set_checked(s.is_some_and(|s| s.game_enabled));
        it.game.set_enabled(on);
        it.weights.set_checked(s.is_some_and(|s| s.auto_weights));
        it.weights.set_enabled(on);
        it.data_saver.set_enabled(on);
        show_choices(&it.data_saver_modes, s.map(|s| s.data_saver), on);
        it.ipv6.set_enabled(on);
        show_choices(&it.ipv6_modes, s.map(|s| s.ipv6), on);
        it.links.set_enabled(on);
        show_links(it, &model.links);
        it.tunnel.set_enabled(model.tunnel_enabled);
        show_choices(&it.tunnel_modes, model.tunnel, model.tunnel_enabled);
        it.bonding.set_checked(model.bonding == Some(true));
        it.bonding.set_enabled(model.bonding_enabled);
        self.shown = Some(model.clone());
    }
}

/// Show one choice of a submenu (IPv6 mode, mobile data, tunnel mode): check `current`'s item, and make the
/// items clickable only while settings can change. (The items start disabled, like every check
/// item here; enabling only the submenu leaves them grey.)
fn show_choices<T: PartialEq + Copy>(items: &[(T, CheckMenuItem)], current: Option<T>, enabled: bool) {
    for (value, item) in items {
        item.set_checked(current == Some(*value));
        item.set_enabled(enabled);
    }
}

/// Show the tunnel's line under the status (`None`: no line).
fn show_tunnel_line(it: &mut Items, text: Option<&str>) {
    match (text, &it.tunnel_line) {
        (Some(text), Some(item)) => item.set_text(label(text)),
        (Some(text), None) => {
            let item = MenuItem::with_id(id::TUNNEL_STATUS, label(text), false, None);
            if it.menu.insert(&item, 1).is_ok() {
                it.tunnel_line = Some(item);
            }
        }
        (None, Some(item)) => {
            let _ = it.menu.remove(item);
            it.tunnel_line = None;
        }
        (None, None) => {}
    }
}

/// Make the Connections submenu list `links`, rebuilding it only when the list itself changed.
fn show_links(it: &mut Items, links: &[LinkItem]) {
    let same_list = it.link_items.len() == links.len()
        && it.link_items.iter().zip(links).all(|((a, _), b)| a.name == b.name && a.label == b.label);
    if !same_list {
        for (_, item) in it.link_items.drain(..) {
            let _ = it.links.remove(&item);
        }
        if let Some(none) = it.no_links.take() {
            let _ = it.links.remove(&none);
        }
        for l in links {
            let item = CheckMenuItem::with_id(format!("{}{}", id::LINK, l.name), label(&l.label), l.enabled, l.on, None);
            if it.links.append(&item).is_ok() {
                it.link_items.push((l.clone(), item));
            }
        }
        if links.is_empty() {
            let none = MenuItem::with_id(id::NO_LINKS, "(No connections found)", false, None);
            if it.links.append(&none).is_ok() {
                it.no_links = Some(none);
            }
        }
    }
    for ((shown, item), l) in it.link_items.iter_mut().zip(links) {
        item.set_checked(l.on);
        item.set_enabled(l.enabled);
        *shown = l.clone();
    }
}

fn icon(state: TrayState, light_taskbar: bool, size: u32) -> anyhow::Result<Icon> {
    Ok(Icon::from_rgba(linkfuse_icon::mark_rgba(size, state.colour(light_taskbar)), size, size)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn settings(excluded: &[&str]) -> Settings {
        Settings {
            ipv6: Ipv6Mode::Route,
            game_enabled: true,
            auto_weights: true,
            data_saver: DataSaver::Backup,
            data_caps: BTreeMap::new(),
            excluded: excluded.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>(),
            notifications: true,
            ..Settings::from_config(&linkfuse_core::Config::default())
        }
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn input<'a>(phase: Phase, s: Option<&'a Settings>, adapters: &'a [String]) -> TrayInput<'a> {
        TrayInput {
            phase,
            failed: false,
            running: (phase == Phase::Running).then_some((true, 2)),
            system: true,
            settings: s,
            include: &[],
            adapters,
            autostart: None,
            autostart_busy: false,
            in_setup: false,
            tunnel_off: false,
            tunnel_problem: None,
        }
    }

    #[test]
    fn during_the_setup_the_status_says_so() {
        let s = settings(&[]);
        let a = names(&["Ethernet 2"]);
        let mut i = input(Phase::Stopped, Some(&s), &a);
        i.in_setup = true;
        let m = TrayModel::new(&i);
        assert_eq!(m.state, TrayState::Stopped);
        assert_eq!(m.status, "Setup not finished");
        assert_eq!(m.tooltip, "LinkFuse: setup not finished");
        assert!(m.can_start, "Start shows the window (see app.rs)");
    }

    #[test]
    fn every_item_id_maps_to_its_action() {
        assert_eq!(action_for("start"), Some(TrayAction::Start));
        assert_eq!(action_for("stop"), Some(TrayAction::Stop));
        assert_eq!(action_for("ipv6-pass"), Some(TrayAction::Ipv6(Ipv6Mode::Pass)));
        assert_eq!(action_for("data-saver-backup"), Some(TrayAction::DataSaver(DataSaver::Backup)));
        assert_eq!(action_for("data-saver-when-full"), Some(TrayAction::DataSaver(DataSaver::WhenFull)));
        assert_eq!(action_for("data-saver-off"), Some(TrayAction::DataSaver(DataSaver::Off)));
        assert_eq!(action_for("link:Ethernet 3"), Some(TrayAction::ToggleLink("Ethernet 3".into())));
        assert_eq!(action_for("link:"), None);
        for shows_only in
            ["status", "note", "no-links", "settings-menu", "links-menu", "ipv6-menu", "data-saver-menu", "tunnel-menu", "other"]
        {
            assert_eq!(action_for(shows_only), None, "{shows_only}");
        }
    }

    #[test]
    fn start_and_stop_follow_the_phase() {
        let s = settings(&[]);
        let a = names(&["Ethernet 2"]);
        let running = TrayModel::new(&input(Phase::Running, Some(&s), &a));
        assert_eq!((running.state, running.can_start, running.can_stop), (TrayState::Running, false, true));
        assert_eq!(running.status, "Running in whole-system mode · 2 connections up");
        assert!(!running.system_enabled, "the mode can't change while running");
        assert!(running.settings_enabled && running.note.contains("restarts"));

        let stopped = TrayModel::new(&input(Phase::Stopped, Some(&s), &a));
        assert_eq!((stopped.state, stopped.can_start, stopped.can_stop), (TrayState::Stopped, true, false));
        assert!(stopped.system_enabled && stopped.settings_enabled);

        for busy in [Phase::Starting, Phase::Stopping] {
            let m = TrayModel::new(&input(busy, Some(&s), &a));
            assert_eq!((m.state, m.can_start, m.can_stop, m.settings_enabled), (TrayState::Busy, false, false, false));
        }

        let mut failed = input(Phase::Stopped, Some(&s), &a);
        failed.failed = true;
        assert!(TrayModel::new(&failed).tooltip.contains("couldn't start"));
    }

    #[test]
    fn unreadable_settings_grey_out_their_items() {
        let a = names(&["Ethernet 2"]);
        let m = TrayModel::new(&input(Phase::Stopped, None, &a));
        assert!(m.settings.is_none() && !m.settings_enabled && m.links.is_empty());
    }

    #[test]
    fn autostart_item() {
        let s = settings(&[]);
        let a = names(&["Ethernet 2"]);
        let with = |status: Option<autostart::Status>, busy: bool| {
            let mut i = input(Phase::Running, Some(&s), &a);
            i.autostart = status.as_ref();
            i.autostart_busy = busy;
            TrayModel::new(&i).autostart
        };
        assert_eq!(with(Some(autostart::Status::On), false), Some(true));
        assert_eq!(with(Some(autostart::Status::Off), false), Some(false));
        assert_eq!(with(Some(autostart::Status::OtherTarget), false), Some(false), "ticking points it here");
        assert_eq!(with(Some(autostart::Status::Unavailable("not admin".into())), false), None);
        assert_eq!(with(Some(autostart::Status::On), true), None, "greyed out while changing");
        assert_eq!(with(None, false), None, "not checked yet");
    }

    #[test]
    fn connections_list_and_the_last_one_in_use() {
        let adapters = names(&["Ethernet 2", "Ethernet 3"]);
        let items = connection_items(&adapters, &settings(&[]), &[]);
        assert_eq!(items.iter().map(|l| (l.label.as_str(), l.on, l.enabled)).collect::<Vec<_>>(), [
            ("Ethernet 2", true, true),
            ("Ethernet 3", true, true)
        ]);
        // One switched off: the other is the last in use and can't be switched off.
        let items = connection_items(&adapters, &settings(&["ethernet 3"]), &[]);
        assert_eq!(items.iter().map(|l| (l.on, l.enabled)).collect::<Vec<_>>(), [(true, false), (false, true)]);
        // A switched-off adapter that isn't plugged in is still listed, so it can be switched back on.
        let items = connection_items(&names(&["Ethernet 2"]), &settings(&["Wi-Fi"]), &[]);
        assert_eq!(items[1].label, "Wi-Fi (not connected)");
        assert!(!items[1].on && items[1].enabled);
        // links.include limits what can be used.
        let items = connection_items(&adapters, &settings(&[]), &names(&["Ethernet 2"]));
        assert_eq!((items[0].on, items[0].enabled), (true, false), "the only included one");
        assert_eq!((items[1].label.as_str(), items[1].on, items[1].enabled), ("Ethernet 3 (not in links.include)", false, false));
    }

    #[test]
    fn tray_tunnel_choices_follow_settings() {
        let a = names(&["Ethernet 2"]);
        let mut s = settings(&[]);
        s.tunnel_mode = TunnelMode::AllExcept;
        // Not paired: greyed out, with Off checked (that is what applies).
        let m = TrayModel::new(&input(Phase::Running, Some(&s), &a));
        assert_eq!((m.tunnel, m.tunnel_enabled), (Some(TunnelMode::Off), false));
        // Paired, whole-system mode: the saved mode, clickable while running or stopped.
        s.tunnel_server = Some("203.0.113.9:443".parse().expect("addr"));
        s.tunnel_server_key = Some("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".into());
        for phase in [Phase::Running, Phase::Stopped] {
            let m = TrayModel::new(&input(phase, Some(&s), &a));
            assert_eq!((m.tunnel, m.tunnel_enabled), (Some(TunnelMode::AllExcept), true), "{phase:?}");
        }
        for mode in [TunnelMode::Off, TunnelMode::All, TunnelMode::OnlyListed] {
            let s = Settings { tunnel_mode: mode, ..s.clone() };
            assert_eq!(TrayModel::new(&input(Phase::Running, Some(&s), &a)).tunnel, Some(mode));
        }
        // Proxy mode: greyed out (running in it, or stopped with it chosen).
        let mut proxy = input(Phase::Running, Some(&s), &a);
        proxy.running = Some((false, 2));
        assert!(!TrayModel::new(&proxy).tunnel_enabled);
        let mut proxy = input(Phase::Stopped, Some(&s), &a);
        proxy.system = false;
        assert!(!TrayModel::new(&proxy).tunnel_enabled);
        // While starting or stopping, and without readable settings: greyed out.
        for busy in [Phase::Starting, Phase::Stopping] {
            assert!(!TrayModel::new(&input(busy, Some(&s), &a)).tunnel_enabled, "{busy:?}");
        }
        let m = TrayModel::new(&input(Phase::Running, None, &a));
        assert_eq!((m.tunnel, m.tunnel_enabled), (None, false));
        // The items' ids.
        assert_eq!(action_for("tunnel-off"), Some(TrayAction::TunnelMode(TunnelMode::Off)));
        assert_eq!(action_for("tunnel-all"), Some(TrayAction::TunnelMode(TunnelMode::All)));
        assert_eq!(action_for("tunnel-only-listed"), Some(TrayAction::TunnelMode(TunnelMode::OnlyListed)));
        assert_eq!(action_for("tunnel-all-except"), Some(TrayAction::TunnelMode(TunnelMode::AllExcept)));
        assert_eq!(action_for("tunnel-menu"), None);
    }

    #[test]
    fn the_tray_says_when_and_why_the_tunnel_is_off() {
        use linkfuse_engine::pairing_record::{MISSING_TEXT, other_file_text};
        let a = names(&["Ethernet 2"]);
        let s = settings(&[]);
        let window = |text: &str| crate::controller::tunnel_problem_text(text);
        let off = |problem: Option<&str>| {
            let mut i = input(Phase::Running, Some(&s), &a);
            i.tunnel_off = true;
            i.tunnel_problem = problem;
            TrayModel::new(&i)
        };
        let m = off(Some(&window(MISSING_TEXT)));
        assert_eq!(m.tunnel_line.as_deref(), Some("Tunnel off: pairing not confirmed"));
        assert_eq!(m.tooltip, "LinkFuse: running, 2 connections up, tunnel off");
        let file = std::path::Path::new(r"C:\Users\me\AppData\Roaming\LinkFuse\linkfuse.toml");
        let other = window(&other_file_text(file));
        assert_eq!(off(Some(&other)).tunnel_line.as_deref(), Some("Tunnel off: pairing is for another settings file"));
        let changed = window(linkfuse_engine::pairing_record::CHANGED_TEXT);
        assert_eq!(off(Some(&changed)).tunnel_line.as_deref(), Some("Tunnel off: pairing changed outside LinkFuse"));
        let key = window("this PC has no tunnel key (C:\\x\\tunnel-key.bin is missing). Run `linkfuse server pair`");
        assert_eq!(off(Some(&key)).tunnel_line.as_deref(), Some("Tunnel off: this PC's key can't be used"));
        let record = window("the pairing record can't be read (access denied). Pair again");
        assert_eq!(off(Some(&record)).tunnel_line.as_deref(), Some("Tunnel off: pairing record can't be used"));
        for unknown in [None, Some("the adapter refused it")] {
            assert_eq!(off(unknown).tunnel_line.as_deref(), Some("Tunnel off: open LinkFuse to see why"));
        }
        // Every line fits a menu item, and the item only shows something.
        assert!(off(Some(&other)).tunnel_line.is_some_and(|l| l.len() < 60));
        assert_eq!(action_for("tunnel-status"), None);

        // The tunnel runs (or isn't asked for), or LinkFuse doesn't run: no line.
        let mut i = input(Phase::Running, Some(&s), &a);
        i.tunnel_problem = Some("stale");
        assert_eq!(TrayModel::new(&i).tunnel_line, None);
        assert_eq!(TrayModel::new(&i).tooltip, "LinkFuse: running, 2 connections up");
        for phase in [Phase::Stopped, Phase::Starting, Phase::Stopping] {
            let mut i = input(phase, Some(&s), &a);
            i.tunnel_off = true;
            assert_eq!(TrayModel::new(&i).tunnel_line, None, "{phase:?}");
        }
    }

    #[test]
    fn menu_labels_keep_ampersands() {
        assert_eq!(label("Wi-Fi & LAN"), "Wi-Fi && LAN");
    }

    #[test]
    fn choice_items_in_a_submenu_follow_the_enabled_state() {
        // Items are created disabled (like `Tray::new` does); showing the choices must enable
        // them, or the IPv6 and Mobile data submenus stay grey.
        let items = [
            (DataSaver::Backup, CheckMenuItem::with_id("t-backup", "Backup", false, false, None)),
            (DataSaver::WhenFull, CheckMenuItem::with_id("t-full", "When full", false, false, None)),
            (DataSaver::Off, CheckMenuItem::with_id("t-off", "Always", false, false, None)),
        ];
        show_choices(&items, Some(DataSaver::WhenFull), true);
        assert!(items.iter().all(|(_, i)| i.is_enabled()), "clickable while settings can change");
        assert_eq!(items.iter().filter(|(_, i)| i.is_checked()).map(|(m, _)| *m).collect::<Vec<_>>(), [DataSaver::WhenFull]);
        show_choices(&items, None, false);
        assert!(items.iter().all(|(_, i)| !i.is_enabled() && !i.is_checked()));
    }

    // ---- tester additions (Task 15) ----

    const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    #[test]
    fn half_paired_tunnel_choices_stay_greyed_and_show_off() {
        let a = names(&["Ethernet 2"]);
        let mut s = settings(&[]);
        s.tunnel_mode = TunnelMode::All;
        s.tunnel_server = Some("203.0.113.9:443".parse().expect("addr"));
        let m = TrayModel::new(&input(Phase::Running, Some(&s), &a));
        assert_eq!((m.tunnel, m.tunnel_enabled), (Some(TunnelMode::Off), false), "server without key");
        s.tunnel_server = None;
        s.tunnel_server_key = Some(KEY.into());
        let m = TrayModel::new(&input(Phase::Stopped, Some(&s), &a));
        assert_eq!((m.tunnel, m.tunnel_enabled), (Some(TunnelMode::Off), false), "key without server");
    }

    #[test]
    fn the_running_mode_decides_not_the_windows_choice() {
        let a = names(&["Ethernet 2"]);
        let mut s = settings(&[]);
        s.tunnel_mode = TunnelMode::OnlyListed;
        s.tunnel_server = Some("203.0.113.9:443".parse().expect("addr"));
        s.tunnel_server_key = Some(KEY.into());
        // Running whole-system while the window's checkbox says proxy: the running mode counts.
        let mut i = input(Phase::Running, Some(&s), &a);
        i.system = false;
        assert!(TrayModel::new(&i).tunnel_enabled);
        // Running proxy while the checkbox says whole-system: greyed out.
        let mut i = input(Phase::Running, Some(&s), &a);
        i.running = Some((false, 1));
        i.system = true;
        assert!(!TrayModel::new(&i).tunnel_enabled);
        // Stopped: the checkbox decides.
        let mut i = input(Phase::Stopped, Some(&s), &a);
        i.system = true;
        assert!(TrayModel::new(&i).tunnel_enabled);
        i.system = false;
        assert!(!TrayModel::new(&i).tunnel_enabled);
        // Even when the last start failed, the choices stay as the file has them.
        let mut i = input(Phase::Stopped, Some(&s), &a);
        i.failed = true;
        let m = TrayModel::new(&i);
        assert_eq!((m.tunnel, m.tunnel_enabled), (Some(TunnelMode::OnlyListed), true));
    }

    #[test]
    fn the_tunnel_ids_are_distinct_and_the_four_modes_are_all_reachable() {
        let ids = [id::TUNNEL_OFF, id::TUNNEL_ALL, id::TUNNEL_ONLY_LISTED, id::TUNNEL_ALL_EXCEPT];
        let modes: Vec<_> = ids
            .iter()
            .map(|i| match action_for(i) {
                Some(TrayAction::TunnelMode(m)) => m,
                other => panic!("{i}: {other:?}"),
            })
            .collect();
        assert_eq!(modes, [TunnelMode::Off, TunnelMode::All, TunnelMode::OnlyListed, TunnelMode::AllExcept]);
        let mut unique = ids.to_vec();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 4);
        // A connection that happens to be named like an item can't be confused with it: links have a prefix.
        assert_eq!(action_for("link:tunnel-off"), Some(TrayAction::ToggleLink("tunnel-off".into())));
    }
}
