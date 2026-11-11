//! The Settings screen. Changes are collected here and saved from the bar at the bottom (see
//! `LinkFuseApp::save_bar`); "Start when I log in" changes at once.

use super::{LinkFuseApp, SettingsForm};
use crate::autostart;
use crate::controller::{Phase, lock};
use crate::theme::*;
use crate::widgets::{self, ButtonStyle, Tone};
use eframe::egui::{Align, Id, Layout, RichText, Ui};
use linkfuse_core::config::{Ipv6Mode, MAX_DATA_CAP_MIB};
use linkfuse_engine::paths;
use std::time::Duration;

/// The narrower column settings read best in.
const SETTINGS_WIDTH: f32 = 760.0;
/// Success messages fade after this long (errors stay until the next change).
const MESSAGE_SHOWN: f32 = 3.5;

fn ipv6_help(mode: Ipv6Mode) -> &'static str {
    match mode {
        Ipv6Mode::Block => "Refuse IPv6 so apps use IPv4, which LinkFuse balances and counts. The most reliable choice.",
        Ipv6Mode::Route => {
            "Carry IPv6 through LinkFuse over the connections that have it (counted toward their caps). If none is \
             up, apps use IPv4. With Save mobile data on, connections with a cap don't carry IPv6."
        }
        Ipv6Mode::Pass => "Leave IPv6 alone: it takes Windows' normal route and bypasses LinkFuse (not balanced, not counted).",
    }
}

impl LinkFuseApp {
    pub(super) fn settings_ui(&mut self, ui: &mut Ui, _phase: Phase) {
        let ctx = ui.ctx().clone();
        // Links seen now (for caps), read before the form is borrowed.
        let seen: Vec<String> = lock(&self.shared)
            .status
            .as_ref()
            .map(|s| s.links.iter().filter(|l| l.present).map(|l| l.name.clone()).collect())
            .unwrap_or_default();
        let autostart = self.autostart.clone();
        let autostart_busy = self.autostart_job.is_some();
        let autostart_message = self.autostart_message.clone();
        let mut autostart_click = None;
        let mut reload = false;

        widgets::centred(ui, SETTINGS_WIDTH, |ui| {
            ui.label(RichText::new("Settings").font(semibold(22.0)).color(TEXT));
            let path = paths::config_path().map_or_else(|| "(unknown: %APPDATA% is not set)".into(), |p| p.display().to_string());
            ui.label(RichText::new(format!("Saved in {path}")).small().color(TEXT_FAINT));
            ui.add_space(GAP);

            if let Some(err) = &self.form_error {
                widgets::banner(ui, Tone::Error, err, 1.0);
                ui.add_space(GAP);
                reload = widgets::button(ui, "Reload", ButtonStyle::Secondary, true).clicked();
                return;
            }
            if self.form.is_none() {
                self.load_form();
            }
            if let Some(form) = &mut self.form {
                message(ui, form);
                connections_card(ui, form);
                ui.add_space(GAP);
                traffic_card(ui, form);
                ui.add_space(GAP);
                caps_card(ui, form, &seen);
                ui.add_space(GAP);
                widgets::card(ui, Id::unique("set-app"), |ui| {
                    widgets::section_label(ui, "App");
                    ui.add_space(2.0);
                    widgets::toggle_row(
                        ui,
                        "Notifications",
                        "Tell me when a connection stops working, comes back, or reaches its daily cap.",
                        &mut form.edit.notifications,
                        true,
                    );
                    ui.add_space(6.0);
                    autostart_click = startup_row(ui, autostart.as_ref(), autostart_busy);
                    if let Some((ok, text)) = &autostart_message {
                        ui.add_space(6.0);
                        widgets::banner(ui, if *ok { Tone::Success } else { Tone::Error }, text, 1.0);
                    }
                });
            }
            ui.add_space(GAP * 2.0);
        });
        if reload {
            self.load_form();
        }
        if let Some(on) = autostart_click {
            self.autostart_message = None;
            self.start_autostart_job(&ctx, Some(on));
        }
    }
}

/// The last save's result: success fades away, an error stays.
fn message(ui: &mut Ui, form: &mut SettingsForm) {
    let Some((ok, text)) = form.message.clone() else { return };
    let age = form.message_at.elapsed().as_secs_f32();
    let opacity = if ok { (1.0 - (age - MESSAGE_SHOWN) / 0.5).clamp(0.0, 1.0) } else { 1.0 };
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
        widgets::toggle_row(
            ui,
            "Save mobile data",
            "Connections with a cap get new traffic only while the others are down or busy (at full speed for a \
             few seconds). Game traffic and IPv6 stay off them too.",
            &mut form.edit.data_saver,
            true,
        );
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
            ui.label(RichText::new("No connections seen yet: start LinkFuse to list them.").color(TEXT_DIM));
        }
        for name in names {
            let key = form.edit.data_caps.keys().find(|k| k.eq_ignore_ascii_case(&name)).cloned();
            let connected = seen.iter().any(|s| s.eq_ignore_ascii_case(&name));
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.set_width((ui.available_width() - 260.0).max(140.0));
                    ui.label(RichText::new(&name).color(TEXT));
                    let detail = match (&key, connected) {
                        (None, _) => "No cap",
                        (Some(_), true) => "MiB per day, upload and download",
                        (Some(_), false) => "Not connected now",
                    };
                    ui.add_space(-4.0);
                    ui.label(RichText::new(detail).small().color(TEXT_FAINT));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let mut on = key.is_some();
                    if widgets::toggle(ui, &mut on, true, &format!("Cap {name}")).changed() {
                        if on {
                            form.edit.data_caps.insert(name.clone(), 1024);
                        } else if let Some(k) = &key {
                            form.edit.data_caps.remove(k);
                        }
                    }
                    if let Some(v) = key.as_ref().and_then(|k| form.edit.data_caps.get_mut(k)) {
                        ui.add_space(8.0);
                        widgets::stepper(ui, v, 1..=MAX_DATA_CAP_MIB, 256, " MiB");
                    }
                });
            });
            ui.add_space(6.0);
        }
    });
}

/// "Start when I log in": its switch, or why it isn't available. Returns the wanted state when
/// it was switched.
fn startup_row(ui: &mut Ui, status: Option<&autostart::Status>, busy: bool) -> Option<bool> {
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
            let mut on = *status == autostart::Status::On;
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
