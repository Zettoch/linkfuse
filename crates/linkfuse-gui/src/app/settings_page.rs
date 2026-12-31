//! The Settings screen. Changes are collected here and saved from the bar at the bottom (see
//! `LinkFuseApp::save_bar`); "Start when I log in", pairing with a tunnel server and a new
//! tunnel key change at once. The Tunnel card is in `tunnel_card`.

use super::{LinkFuseApp, SettingsForm, link_set, tunnel_card};
use crate::autostart;
use crate::controller::{Phase, lock};
use crate::theme::*;
use crate::update::{self, Outcome, UpdateCheck};
use crate::widgets::{self, ButtonStyle, Tone};
use eframe::egui::{Align, Id, Layout, RichText, Ui};
use linkfuse_core::config::{DataSaver, Ipv6Mode, MAX_DATA_CAP_MIB};
use linkfuse_core::metered::CapReason;
use linkfuse_engine::paths;
use std::time::Duration;

/// The narrower column settings read best in.
const SETTINGS_WIDTH: f32 = 760.0;
/// Success messages fade after this long (errors stay until the next change).
const MESSAGE_SHOWN: f32 = 3.5;

/// The cap a connection gets when its switch is turned on, in MiB.
const DEFAULT_CAP_MIB: u64 = 1024;

/// The caps card's line under a connection that has no cap but looks like it should.
fn suggestion_text(reason: CapReason) -> &'static str {
    match reason {
        CapReason::Metered => "Windows marks this connection as metered.",
        CapReason::Phone => "Looks like phone USB tethering.",
    }
}

/// The caps card's line under a connection's name. A suggestion is shown only while there is
/// no cap.
pub(super) fn cap_detail(has_cap: bool, connected: bool, suggestion: Option<CapReason>) -> &'static str {
    match (has_cap, connected) {
        (false, _) => suggestion.map_or("No cap", suggestion_text),
        (true, true) => "MiB per day, upload and download",
        (true, false) => "Not connected now",
    }
}

/// What a cap switch does: on puts in the default cap, off removes the cap.
fn cap_switched(on: bool) -> Option<u64> {
    on.then_some(DEFAULT_CAP_MIB)
}

/// Set (`Some`) or remove (`None`) the cap of `name` in `caps`, keeping the spelling of a key that
/// matches it ignoring case.
fn put_cap(caps: &mut std::collections::BTreeMap<String, u64>, name: &str, cap: Option<u64>) {
    let key = caps.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned();
    match (cap, key) {
        (Some(v), Some(k)) => {
            caps.insert(k, v);
        }
        (Some(v), None) => {
            caps.insert(name.to_string(), v);
        }
        (None, Some(k)) => {
            caps.remove(&k);
        }
        (None, None) => {}
    }
}

/// One connection's daily cap: its name, a line under it, the switch, and the MiB stepper while
/// it has a cap. Shared by the Settings screen and the first-run setup. Returns true when `cap`
/// changed.
pub(super) fn cap_row(ui: &mut Ui, name: &str, detail: &str, cap: &mut Option<u64>) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_width((ui.available_width() - 260.0).max(140.0));
            ui.label(RichText::new(name).color(TEXT));
            ui.add_space(-4.0);
            ui.label(RichText::new(detail).small().color(TEXT_FAINT));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let mut on = cap.is_some();
            if widgets::toggle(ui, &mut on, true, &format!("Cap {name}")).changed() {
                *cap = cap_switched(on);
                changed = true;
            }
            if let Some(v) = cap {
                ui.add_space(8.0);
                changed |= widgets::stepper(ui, v, 1..=MAX_DATA_CAP_MIB, 256, " MiB");
            }
        });
    });
    changed
}

/// The "Mobile data" choice (Settings and the first-run setup).
pub(super) fn data_saver_row(ui: &mut Ui, mode: &mut DataSaver) -> bool {
    let modes = [(DataSaver::Backup, "Backup only"), (DataSaver::WhenFull, "When full"), (DataSaver::Off, "Always")];
    ui.label(RichText::new("Mobile data").color(TEXT));
    let changed = widgets::segmented(ui, Id::unique("data_saver"), &modes, mode, true);
    ui.label(RichText::new(data_saver_help(*mode)).small().color(TEXT_DIM));
    changed
}

pub(crate) fn data_saver_help(mode: DataSaver) -> &'static str {
    match mode {
        DataSaver::Backup => "Connections with a cap are used only when the others are down or unreliable.",
        DataSaver::WhenFull => "Connections with a cap are used when the others are down, unreliable or full.",
        DataSaver::Off => "Connections with a cap are used like any other until they reach their cap.",
    }
}

fn ipv6_help(mode: Ipv6Mode) -> &'static str {
    match mode {
        Ipv6Mode::Block => "Refuse IPv6 so apps use IPv4, which LinkFuse balances and counts. The most reliable choice.",
        Ipv6Mode::Route => {
            "Carry IPv6 through LinkFuse over the connections that have it (counted toward their caps). If none is \
             up, apps use IPv4. Unless Mobile data is Always, connections with a cap don't carry IPv6."
        }
        Ipv6Mode::Pass => "Leave IPv6 alone: it takes Windows' normal route and bypasses LinkFuse (not balanced, not counted).",
    }
}

impl LinkFuseApp {
    pub(super) fn settings_ui(&mut self, ui: &mut Ui, _phase: Phase) {
        let ctx = ui.ctx().clone();
        // Links a running LinkFuse sees now (for caps), read before the form is borrowed.
        let live: Option<Vec<String>> =
            lock(&self.shared).status.as_ref().map(|s| s.links.iter().filter(|l| l.present).map(|l| l.name.clone()).collect());
        // They changed since the last look for metered connections: look again.
        if self.metered_job.is_none() && live.as_ref().is_some_and(|l| link_set(l) != self.metered_seen) {
            self.start_metered_job(&ctx);
        }
        let autostart = self.autostart.clone();
        let autostart_busy = self.autostart_job.is_some();
        let autostart_message = self.autostart_message.clone();
        let mut autostart_click = None;
        let mut update_click = UpdateClick::None;
        let mut reload = false;
        // The tunnel needs whole-system mode: the mode running now, else the one chosen.
        let (system, tunnel_problem, apply_error, tunnel_live) = {
            let s = lock(&self.shared);
            let system = s.info.as_ref().map_or(self.system, |i| i.system);
            (system, s.tunnel_problem.clone(), s.refused(), tunnel_card::TunnelLive::take(&s))
        };
        let mut tunnel_action = None;

        widgets::centred(ui, SETTINGS_WIDTH, |ui| {
            ui.label(RichText::new("Settings").font(semibold(22.0)).color(TEXT));
            let path = paths::config_path().map_or_else(|| "(unknown: %APPDATA% is not set to a plain full path)".into(), |p| p.display().to_string());
            ui.label(RichText::new(format!("Saved in {path}")).small().color(TEXT_FAINT));
            ui.add_space(GAP);

            if let Some(err) = &self.form_error {
                widgets::banner(ui, Tone::Error, err, 1.0);
                ui.add_space(GAP);
                reload = widgets::button(ui, "Reload", ButtonStyle::Secondary, true).clicked();
                return;
            }
            if self.form.is_none() {
                self.load_form(&ctx);
            }
            if let Some(form) = &mut self.form {
                // It stays until a change works, also when the tray made the change and this
                // screen was not open then.
                if let Some(why) = &apply_error {
                    widgets::banner(ui, Tone::Error, &super::apply_error_text(why), 1.0);
                    ui.add_space(GAP);
                }
                message(ui, form, apply_error.is_some());
                connections_card(ui, form);
                ui.add_space(GAP);
                traffic_card(ui, form);
                ui.add_space(GAP);
                // With LinkFuse stopped, the connections Windows has now.
                let seen = live.unwrap_or_else(|| form.adapters.clone());
                caps_card(ui, form, &seen);
                ui.add_space(GAP);
                tunnel_action = tunnel_card::tunnel_card(ui, form, system, tunnel_problem.as_deref(), &tunnel_live);
                ui.add_space(GAP);
                tunnel_card::games_card(ui, form, system, &tunnel_live);
                ui.add_space(GAP);
                widgets::card(ui, Id::unique("set-app"), |ui| {
                    widgets::section_label(ui, "App");
                    ui.add_space(2.0);
                    widgets::toggle_row(
                        ui,
                        "Notifications",
                        "Tell me when a connection stops working, comes back, or reaches its daily cap, and when the tunnel is down.",
                        &mut form.edit.notifications,
                        true,
                    );
                    ui.add_space(6.0);
                    autostart_click = startup_row(ui, autostart.as_ref(), autostart_busy, None);
                    if let Some((ok, text)) = &autostart_message {
                        ui.add_space(6.0);
                        widgets::banner(ui, if *ok { Tone::Success } else { Tone::Error }, text, 1.0);
                    }
                    ui.add_space(6.0);
                    update_click = update_row(ui, &self.update);
                });
            }
            ui.add_space(GAP * 2.0);
        });
        if reload {
            self.load_form(&ctx);
        }
        if let Some(action) = tunnel_action {
            self.tunnel_action(action);
        }
        if let Some(on) = autostart_click {
            self.autostart_message = None;
            self.start_autostart_job(&ctx, Some(on));
        }
        match update_click {
            UpdateClick::None => {}
            UpdateClick::Check => {
                let ctx = ctx.clone();
                self.update.start(update::check_now, move || ctx.request_repaint());
            }
            UpdateClick::Copy => {
                ctx.copy_text(update::LATEST_URL.to_owned());
                self.update.copied = true;
            }
        }
    }
}

/// How visible a result message is `age` seconds after it came: a success fades away after
/// [`MESSAGE_SHOWN`], an error stays.
pub(super) fn fade(ok: bool, age: f32) -> f32 {
    if ok { (1.0 - (age - MESSAGE_SHOWN) / 0.5).clamp(0.0, 1.0) } else { 1.0 }
}

/// The last save's result: success fades away, an error stays.
fn message(ui: &mut Ui, form: &mut SettingsForm, apply_error: bool) {
    let Some((ok, text)) = super::shown_message(apply_error, form) else { return };
    let opacity = fade(ok, form.message_at.elapsed().as_secs_f32());
    if opacity <= 0.0 {
        form.message = None;
        return;
    }
    widgets::banner(ui, if ok { Tone::Success } else { Tone::Error }, &text, opacity);
    ui.add_space(GAP);
    if ok {
        ui.ctx().request_repaint_after(Duration::from_millis(50));
    }
}

fn connections_card(ui: &mut Ui, form: &mut SettingsForm) {
    widgets::card(ui, Id::unique("set-connections"), |ui| {
        widgets::section_label(ui, "Connections");
        ui.label(
            RichText::new("Switch a connection off to keep LinkFuse off it, for example Wi-Fi that shares a line with your Ethernet.")
                .small()
                .color(TEXT_FAINT),
        );
        ui.add_space(4.0);
        let items = crate::tray::connection_items(&form.adapters, &form.edit, &form.include);
        if items.is_empty() {
            ui.label(RichText::new("No connections found.").color(TEXT_DIM));
        }
        for item in items {
            let included = form.include.is_empty() || form.include.iter().any(|n| n.eq_ignore_ascii_case(&item.name));
            let connected = form.adapters.iter().any(|a| a.eq_ignore_ascii_case(&item.name));
            let detail = if !included {
                "Your settings file limits LinkFuse to the connections in links.include."
            } else if !item.enabled {
                "LinkFuse needs at least one connection."
            } else if !connected {
                "Not connected now."
            } else {
                ""
            };
            let mut on = item.on;
            if widgets::toggle_row(ui, &item.name, detail, &mut on, item.enabled) {
                form.edit.set_excluded(&item.name, !on);
            }
            ui.add_space(4.0);
        }
    });
}

fn traffic_card(ui: &mut Ui, form: &mut SettingsForm) {
    widgets::card(ui, Id::unique("set-traffic"), |ui| {
        widgets::section_label(ui, "Traffic");
        ui.add_space(2.0);
        ui.label(RichText::new("IPv6 (whole-system mode)").color(TEXT));
        let modes = [(Ipv6Mode::Block, "Block"), (Ipv6Mode::Route, "Route"), (Ipv6Mode::Pass, "Pass")];
        widgets::segmented(ui, Id::unique("ipv6"), &modes, &mut form.edit.ipv6, true);
        ui.label(RichText::new(ipv6_help(form.edit.ipv6)).small().color(TEXT_DIM));
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        widgets::toggle_row(
            ui,
            "Keep every app on LinkFuse",
            "Some apps, such as browsers in video calls, pick a connection themselves. Then your caps, the tunnel and \
             the usage count don't hold. Whole-system mode only.",
            &mut form.edit.keep_apps_inside,
            true,
        );
        if form.edit.keep_apps_inside {
            ui.add_space(4.0);
            let t = &mut form.tunnel;
            tunnel_card::list_editor(
                ui,
                tunnel_card::ListKind::Programs,
                &mut form.edit.outside_apps,
                &mut t.new_outside_app,
                &mut t.outside_app_error,
            );
        }
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        widgets::toggle_row(
            ui,
            "Game mode",
            "Game traffic uses the connection with the lowest, steadiest latency (whole-system mode).",
            &mut form.edit.game_enabled,
            true,
        );
        ui.add_space(6.0);
        widgets::toggle_row(
            ui,
            "Automatic weights",
            "Faster connections get more new connections, based on measured speed.",
            &mut form.edit.auto_weights,
            true,
        );
    });
}

/// Under "Use for bonding": the "Mobile data" choice doesn't decide about it.
const BONDING_HELP: &str = "Works separately from Mobile data: when on, this connection carries bonded traffic even \
                            with Backup only, but only while the others are full.";

fn caps_card(ui: &mut Ui, form: &mut SettingsForm, seen: &[String]) {
    widgets::card(ui, Id::unique("set-caps"), |ui| {
        widgets::section_label(ui, "Daily data caps");
        ui.label(
            RichText::new(
                "For connections that cost money per GB, like phone tethering. Once reached, the connection is used \
                 only if the others are down; the count starts again at midnight.",
            )
            .small()
            .color(TEXT_FAINT),
        );
        ui.add_space(4.0);
        data_saver_row(ui, &mut form.edit.data_saver);
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(6.0);
        let mut names: Vec<String> = form.edit.data_caps.keys().cloned().collect();
        for n in seen {
            if !names.iter().any(|k| k.eq_ignore_ascii_case(n)) {
                names.push(n.clone());
            }
        }
        names.sort_by_key(|n| n.to_lowercase());
        if names.is_empty() {
            ui.label(RichText::new("No connections found.").color(TEXT_DIM));
        }
        for name in names {
            let mut cap = form.edit.data_caps.iter().find(|(k, _)| k.eq_ignore_ascii_case(&name)).map(|(_, v)| *v);
            let connected = seen.iter().any(|s| s.eq_ignore_ascii_case(&name));
            let detail = cap_detail(cap.is_some(), connected, form.suggestion(&name));
            if cap_row(ui, &name, detail, &mut cap) {
                put_cap(&mut form.edit.data_caps, &name, cap);
            }
            // A capped link carries bonded traffic only when allowed here (and bonding is on).
            if cap.is_some() {
                let links = &mut form.edit.bonding.capped_links;
                let mut on = tunnel_card::bonding_link(links, &name);
                ui.horizontal(|ui| {
                    ui.add_space(16.0);
                    if widgets::toggle(ui, &mut on, true, &format!("Use {name} for bonding")).changed() {
                        tunnel_card::set_bonding_link(links, &name, on);
                    }
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Use for bonding").small().color(TEXT_DIM));
                        ui.add_space(-4.0);
                        ui.label(RichText::new(BONDING_HELP).small().color(TEXT_FAINT));
                    });
                });
            }
            ui.add_space(6.0);
        }
    });
}

/// "Start when I log in": its switch, or why it isn't available. Returns the wanted state when
/// it was switched. `shown`: what the switch shows instead of the task's state (the first-run
/// setup shows the user's choice, which is carried out only on Finish).
pub(super) fn startup_row(ui: &mut Ui, status: Option<&autostart::Status>, busy: bool, shown: Option<bool>) -> Option<bool> {
    const TITLE: &str = "Start LinkFuse when I log in";
    let mut clicked = None;
    match status {
        None => {
            widgets::toggle_row(ui, TITLE, "Checking…", &mut false, false);
        }
        Some(autostart::Status::Unavailable(why)) => {
            widgets::toggle_row(ui, TITLE, why, &mut false, false);
        }
        Some(status) => {
            let mut on = shown.unwrap_or(*status == autostart::Status::On);
            let detail = if *status == autostart::Status::OtherTarget {
                "A LinkFuse startup task exists but starts another copy. Switch on to point it at this one."
            } else if busy {
                "Changing…"
            } else {
                "In the tray, in whole-system mode, without a UAC prompt."
            };
            if widgets::toggle_row(ui, TITLE, detail, &mut on, !busy) {
                clicked = Some(on);
            }
        }
    }
    clicked
}

/// What was clicked in [`update_row`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdateClick {
    None,
    Check,
    Copy,
}

/// This program's version with *Check for updates*, and below it what the last check found.
fn update_row(ui: &mut Ui, check: &UpdateCheck) -> UpdateClick {
    let mut clicked = UpdateClick::None;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(format!("LinkFuse {}", update::this_version())).color(TEXT));
            ui.label(RichText::new("Asks GitHub only when you click.").small().color(TEXT_FAINT));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let text = if check.checking() { "Checking…" } else { "Check for updates" };
            if widgets::button(ui, text, ButtonStyle::Secondary, !check.checking()).clicked() {
                clicked = UpdateClick::Check;
            }
        });
    });
    let Some(result) = &check.result else { return clicked };
    let tone = match result {
        Outcome::Newest => Tone::Success,
        Outcome::Newer(_) => Tone::Info,
        Outcome::Failed(_) => Tone::Error,
    };
    ui.add_space(6.0);
    widgets::banner(ui, tone, &result.message(), 1.0);
    if matches!(result, Outcome::Newer(_)) {
        ui.add_space(6.0);
        ui.label(RichText::new("Open this page in your browser to download it:").small().color(TEXT_FAINT));
        ui.horizontal(|ui| {
            ui.label(RichText::new(update::LATEST_URL).font(mono(13.0)).color(TEXT));
            let text = if check.copied { "Copied" } else { "Copy link" };
            if widgets::button(ui, text, ButtonStyle::Secondary, true).clicked() {
                clicked = UpdateClick::Copy;
            }
        });
    }
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::Version;
    use eframe::egui;
    use linkfuse_engine::settings::Settings;

    #[test]
    fn suggestion_text_names_the_reason() {
        assert_eq!(suggestion_text(CapReason::Metered), "Windows marks this connection as metered.");
        assert_eq!(suggestion_text(CapReason::Phone), "Looks like phone USB tethering.");
    }

    /// Draws the update row at the smallest window's width and clicks the text `click` in it.
    /// Returns the texts drawn, with their places, and what the click gave.
    fn draw_update_row(check: &UpdateCheck, click: Option<&str>) -> (Vec<(String, egui::Rect)>, UpdateClick) {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut texts: Vec<(String, egui::Rect)> = Vec::new();
        let mut clicked = UpdateClick::None;
        // Two frames to settle, then the pointer moves there, presses and releases.
        for frame in 0..5 {
            let at = click.and_then(|t| texts.iter().find(|(s, _)| s == t)).map(|(_, r)| r.center());
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            let events = match (frame, at) {
                (2, Some(pos)) => vec![egui::Event::PointerMoved(pos)],
                (3, Some(pos)) => vec![button(pos, true)],
                (4, Some(pos)) => vec![button(pos, false)],
                _ => Vec::new(),
            };
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(ROW_WIDTH, 400.0))),
                events,
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                let now = update_row(ui, check);
                if now != UpdateClick::None {
                    clicked = now;
                }
            });
            out.textures_delta.clear();
            texts = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t) => Some((t.galley.text().to_owned(), t.visual_bounding_rect())),
                    _ => None,
                })
                .collect();
        }
        assert!(texts.iter().all(|(_, r)| r.max.x <= ROW_WIDTH), "inside the card: {texts:?}");
        (texts, clicked)
    }

    /// A card's inner width in the smallest window: 640 wide (main.rs), 24 free on each side, and
    /// the card's own margins (at most 24 each).
    const ROW_WIDTH: f32 = 640.0 - 2.0 * 24.0 - 2.0 * 24.0;

    fn shows(texts: &[(String, egui::Rect)], text: &str) -> bool {
        texts.iter().any(|(t, _)| t == text)
    }

    #[test]
    fn the_version_line_shows_this_build() {
        let (texts, clicked) = draw_update_row(&UpdateCheck::default(), Some("Check for updates"));
        assert!(shows(&texts, &format!("LinkFuse {}", update::this_version())), "{texts:?}");
        assert_eq!(clicked, UpdateClick::Check);
        assert!(!shows(&texts, "Copy link"));
    }

    #[test]
    fn checking_greys_the_button() {
        let mut check = UpdateCheck::default();
        // Ends only when the test does.
        let (keep, wait) = std::sync::mpsc::channel::<()>();
        check.start(
            move || {
                let _ = wait.recv();
                Outcome::Newest
            },
            || {},
        );
        let (texts, clicked) = draw_update_row(&check, Some("Checking…"));
        assert!(shows(&texts, "Checking…") && !shows(&texts, "Check for updates"), "{texts:?}");
        assert_eq!(clicked, UpdateClick::None);
        drop(keep);
    }

    #[test]
    fn a_newer_version_shows_the_link() {
        let mut check = UpdateCheck::default();
        check.result = Some(Outcome::Newer(Version(0, 9, 0)));
        let (texts, clicked) = draw_update_row(&check, Some("Copy link"));
        for text in ["LinkFuse 0.9.0 is out.", update::LATEST_URL, "Copy link"] {
            assert!(shows(&texts, text), "{text}: {texts:?}");
        }
        assert_eq!(clicked, UpdateClick::Copy);
        check.copied = true;
        let (texts, _) = draw_update_row(&check, None);
        assert!(shows(&texts, "Copied") && !shows(&texts, "Copy link"), "{texts:?}");
    }

    #[test]
    fn other_results_show_no_link() {
        for (result, text) in [
            (Outcome::Newest, "You have the newest version."),
            (Outcome::Failed("GitHub did not answer in time".into()), "Couldn't check: GitHub did not answer in time."),
        ] {
            let mut check = UpdateCheck::default();
            check.result = Some(result);
            let (texts, _) = draw_update_row(&check, None);
            assert!(shows(&texts, text) && !shows(&texts, update::LATEST_URL), "{texts:?}");
        }
    }

    #[test]
    fn the_bonding_help_fits_the_card_at_the_smallest_window() {
        // The window is at least 640 wide (main.rs); the page leaves 24 free on each side.
        const WIDTH: f32 = 640.0 - 2.0 * 24.0;
        let capped = |cap: bool| {
            let mut s = Settings::from_config(&linkfuse_core::config::Config::default());
            if cap {
                s.data_caps.insert("Ethernet 3".into(), 1024);
            }
            let mut form = tunnel_card::tests::blank_form(s);
            let ctx = egui::Context::default();
            crate::theme::install(&ctx);
            let mut found = Vec::new();
            for _ in 0..2 {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(WIDTH, 900.0))),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| caps_card(ui, &mut form, &["Ethernet 3".into()]));
                out.textures_delta.clear();
                found = out
                    .shapes
                    .iter()
                    .filter_map(|s| match &s.shape {
                        egui::Shape::Text(t) if t.galley.text() == BONDING_HELP => {
                            Some((t.visual_bounding_rect(), t.galley.rows.len()))
                        }
                        _ => None,
                    })
                    .collect();
            }
            found
        };
        let found = capped(true);
        assert_eq!(found.len(), 1, "once, for the connection with a cap");
        let (rect, rows) = found[0];
        assert!(rect.left() >= 16.0 && rect.right() <= WIDTH - 16.0, "{rect:?}");
        assert!(rows <= 2, "{rows} lines");
        assert!(capped(false).is_empty(), "not without a cap");
    }

    #[test]
    fn a_suggestion_shows_only_without_a_cap() {
        for reason in [None, Some(CapReason::Metered), Some(CapReason::Phone)] {
            assert_eq!(cap_detail(true, true, reason), "MiB per day, upload and download");
            assert_eq!(cap_detail(true, false, reason), "Not connected now");
        }
        for connected in [true, false] {
            assert_eq!(cap_detail(false, connected, None), "No cap");
            assert_eq!(cap_detail(false, connected, Some(CapReason::Metered)), "Windows marks this connection as metered.");
            assert_eq!(cap_detail(false, connected, Some(CapReason::Phone)), "Looks like phone USB tethering.");
        }
    }

    #[test]
    fn a_cap_switch_puts_in_1024_mib_or_removes_the_cap() {
        assert_eq!(cap_switched(true), Some(1024));
        assert_eq!(cap_switched(false), None);
    }

    #[test]
    fn a_cap_keeps_the_spelling_of_its_key() {
        use std::collections::BTreeMap;
        let mut caps = BTreeMap::from([("Ethernet 3".to_string(), 512)]);
        put_cap(&mut caps, "ETHERNET 3", Some(768));
        assert_eq!(caps, BTreeMap::from([("Ethernet 3".to_string(), 768)]));
        put_cap(&mut caps, "Wi-Fi", Some(1024));
        assert_eq!(caps.get("Wi-Fi"), Some(&1024));
        put_cap(&mut caps, "ethernet 3", None);
        put_cap(&mut caps, "Ethernet 9", None);
        assert_eq!(caps, BTreeMap::from([("Wi-Fi".to_string(), 1024)]));
    }

    #[test]
    fn a_capped_link_that_is_not_connected_says_so_even_with_a_suggestion() {
        assert_eq!(cap_detail(true, false, Some(CapReason::Phone)), "Not connected now");
        assert_eq!(cap_detail(true, false, Some(CapReason::Metered)), "Not connected now");
        // A link without a cap that is not connected still shows its suggestion.
        assert_eq!(cap_detail(false, false, Some(CapReason::Phone)), "Looks like phone USB tethering.");
    }
}
