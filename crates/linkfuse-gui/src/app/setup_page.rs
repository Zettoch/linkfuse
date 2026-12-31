//! The first-run setup screen, shown instead of the tabs while there is no settings file.
//!
//! The choices are kept in [`Setup`]. LinkFuse starts only when the setup is finished.

use super::LinkFuseApp;
use super::settings_page::{cap_detail, cap_row, data_saver_row, startup_row};
use crate::autostart;
use crate::setup::{Check, Setup, Step, ip_text, shared_in_use, shared_note};
use crate::theme::*;
use crate::widgets::{self, ButtonStyle, Tone};
use eframe::egui::{Align, Id, Layout, RichText, Ui};
use linkfuse_engine::paths;

/// The setup's column width.
const SETUP_WIDTH: f32 = 640.0;

/// What a click on the setup screen asks the window to do.
enum Action {
    CheckAgain,
    Finish,
}

/// What the setup screen needs to know besides the choices.
struct View<'a> {
    /// The look at the connections is under way.
    checking: bool,
    autostart: Option<&'a autostart::Status>,
    autostart_busy: bool,
}

impl LinkFuseApp {
    pub(super) fn setup_ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let view = View {
            checking: self.setup_job.is_some(),
            autostart: self.autostart.as_ref(),
            autostart_busy: self.autostart_job.is_some(),
        };
        let Some(setup) = &mut self.setup else { return };
        let mut action = None;
        widgets::centred(ui, SETUP_WIDTH, |ui| {
            ui.label(RichText::new("Set up LinkFuse").font(semibold(22.0)).color(TEXT));
            ui.label(RichText::new("A few choices before LinkFuse starts for the first time.").color(TEXT_DIM));
            ui.add_space(GAP);
            widgets::card(ui, Id::unique("setup-step"), |ui| action = step_card(ui, setup, &view));
        });
        match action {
            Some(Action::CheckAgain) => self.start_setup_check(&ctx),
            Some(Action::Finish) => self.finish_setup(&ctx),
            None => {}
        }
    }
}

/// The current step: its number, title, choices and the buttons to move between steps.
fn step_card(ui: &mut Ui, setup: &mut Setup, view: &View<'_>) -> Option<Action> {
    let mut action = None;
    widgets::section_label(ui, &format!("Step {} of {}", setup.step.number(), Step::COUNT));
    ui.label(RichText::new(setup.step.title()).font(semibold(17.0)).color(TEXT));
    ui.add_space(6.0);
    match setup.step {
        Step::Connections => {
            if connections_step(ui, setup, view.checking) {
                action = Some(Action::CheckAgain);
            }
        }
        Step::Caps => caps_step(ui, setup),
        Step::Startup => startup_step(ui, setup, view),
    }
    ui.add_space(GAP);
    ui.horizontal(|ui| {
        if widgets::button(ui, "Back", ButtonStyle::Secondary, setup.step != Step::Connections).clicked() {
            setup.back();
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if setup.is_last() {
                if widgets::button(ui, "Finish", ButtonStyle::Primary(GREEN), true).clicked() {
                    action = Some(Action::Finish);
                }
            } else if widgets::button(ui, "Next", ButtonStyle::Primary(GREEN), setup.can_next()).clicked() {
                setup.next();
            }
        });
    });
    action
}

fn note(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).small().color(TEXT_FAINT));
}

/// Step 1: the connections found, their public IPs, and a switch for each. Returns true when
/// Check again was pressed.
fn connections_step(ui: &mut Ui, setup: &mut Setup, checking: bool) -> bool {
    note(
        ui,
        "LinkFuse spreads new connections over the ones switched on here. Two connections with the same public IP \
         are one internet line: using both adds no speed.",
    );
    ui.add_space(8.0);
    let links = setup.links().to_vec();
    if links.is_empty() {
        let text = if setup.check == Check::Listing {
            "Looking for connections…"
        } else {
            "No usable connection found. Connect a network cable, Wi-Fi or a phone with USB tethering, then press \
             Check again."
        };
        ui.label(RichText::new(text).color(TEXT_DIM));
        ui.add_space(4.0);
    }
    for l in &links {
        let enabled = setup.can_switch_off(&l.name);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.set_width((ui.available_width() - 56.0).max(140.0));
                ui.label(RichText::new(&l.name).color(TEXT));
                ui.add_space(-4.0);
                note(ui, &format!("{} · Public IP: {}", l.kind, ip_text(l.public_ip, setup.check)));
                if let Some(text) = shared_note(&shared_in_use(l, &links)) {
                    ui.add_space(-4.0);
                    ui.label(RichText::new(text).small().color(AMBER));
                }
                if !enabled {
                    ui.add_space(-4.0);
                    note(ui, "LinkFuse needs at least one connection.");
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let mut on = !l.off;
                if widgets::toggle(ui, &mut on, enabled, &l.name).changed() {
                    setup.set_off(&l.name, !on);
                }
            });
        });
        ui.add_space(6.0);
    }
    ui.add_space(4.0);
    let label = if checking { "Checking…" } else { "Check again" };
    widgets::button(ui, label, ButtonStyle::Ghost, !checking).clicked()
}

/// Step 2: Mobile data and a cap for each connection in use, with the suggestions.
fn caps_step(ui: &mut Ui, setup: &mut Setup) {
    note(
        ui,
        "Caps are optional. LinkFuse only suggests them: nothing is capped unless you switch it on. Once a cap is \
         reached, the connection is used only if the others are down; the count starts again at midnight.",
    );
    ui.add_space(8.0);
    data_saver_row(ui, &mut setup.data_saver);
    ui.add_space(6.0);
    ui.separator();
    ui.add_space(6.0);
    let rows: Vec<_> = setup.links().iter().filter(|l| !l.off).map(|l| (l.name.clone(), l.suggestion)).collect();
    for (name, suggestion) in rows {
        let mut cap = setup.cap(&name);
        if cap_row(ui, &name, cap_detail(cap.is_some(), true, suggestion), &mut cap) {
            setup.set_cap(&name, cap);
        }
        ui.add_space(6.0);
    }
}

/// Step 3: Start when I log in, and where Finish saves the choices.
fn startup_step(ui: &mut Ui, setup: &mut Setup, view: &View<'_>) {
    let available = matches!(view.autostart, Some(s) if !matches!(s, autostart::Status::Unavailable(_)));
    let shown = setup.autostart.unwrap_or(view.autostart == Some(&autostart::Status::On));
    if let Some(on) = startup_row(ui, view.autostart, view.autostart_busy, Some(shown)) {
        setup.autostart = Some(on);
    }
    if available {
        note(ui, "This is done when you press Finish.");
    }
    ui.add_space(GAP);
    let path = paths::config_path().map_or_else(|| "(unknown: %APPDATA% is not set to a plain full path)".into(), |p| p.display().to_string());
    ui.label(RichText::new("Finish saves your choices and starts LinkFuse.").color(TEXT));
    note(ui, &format!("Saved in {path}. You can change everything later in Settings."));
    if let Some(error) = &setup.error {
        ui.add_space(8.0);
        widgets::banner(ui, Tone::Error, error, 1.0);
    }
}
