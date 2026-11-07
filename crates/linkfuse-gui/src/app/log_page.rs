//! The Log screen: the latest log lines, newest at the bottom, coloured by how serious they are.

use super::LinkFuseApp;
use crate::theme::*;
use crate::widgets::{self, ButtonStyle};
use eframe::egui::{self, Align, Color32, CornerRadius, Layout, Margin, RichText, Stroke, Ui, text::LayoutJob};
use linkfuse_engine::paths;
use std::time::Duration;

/// A log line split into its parts: the time (`HH:MM:SS`), the level and the message (without
/// the module it came from). `None` if it isn't in the usual format.
fn parse(line: &str) -> Option<(&str, &str, &str)> {
    let (stamp, rest) = line.split_once(' ')?;
    let (level, rest) = rest.trim_start().split_once(' ')?;
    if !matches!(level, "ERROR" | "WARN" | "INFO" | "DEBUG" | "TRACE") || stamp.len() < 19 || stamp.as_bytes()[10] != b'T' {
        return None;
    }
    let time = stamp.get(11..19)?;
    let message = match rest.split_once(": ") {
        Some((target, msg)) if !target.contains(' ') => msg,
        _ => rest,
    };
    Some((time, level, message))
}

fn line_job(line: &str) -> LayoutJob {
    let mut job = LayoutJob::default();
    let format = |color: Color32| egui::TextFormat { font_id: mono(12.0), color, ..Default::default() };
    match parse(line) {
        Some((time, level, message)) => {
            let (level_color, text_color) = match level {
                "ERROR" => (RED, mix(RED, TEXT, 0.45)),
                "WARN" => (AMBER, mix(AMBER, TEXT, 0.55)),
                "INFO" => (CYAN.gamma_multiply(0.85), TEXT_DIM),
                _ => (TEXT_FAINT, TEXT_FAINT),
            };
            job.append(time, 0.0, format(TEXT_FAINT));
            job.append(&format!("{level:<5}"), 12.0, format(level_color));
            job.append(message, 12.0, format(text_color));
        }
        None => job.append(line, 0.0, format(TEXT_DIM)),
    }
    job
}

impl LinkFuseApp {
    pub(super) fn log_ui(&mut self, ui: &mut Ui) {
        let lines = self.log.snapshot();
        egui::Frame::new().inner_margin(Margin::symmetric(24, 20)).show(ui, |ui| {
            widgets::centred(ui, MAX_CONTENT, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Log").font(semibold(22.0)).color(TEXT));
                        let path = paths::gui_log_path().map_or_else(|| "-".into(), |p| p.display().to_string());
                        ui.label(RichText::new(format!("Full log: {path}")).small().color(TEXT_FAINT));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::button(ui, "Copy", ButtonStyle::Secondary, !lines.is_empty()).clicked() {
                            ui.ctx().copy_text(lines.join("\n"));
                        }
                    });
                });
                ui.add_space(GAP);
                egui::Frame::new()
                    .fill(SUNKEN)
                    .stroke(Stroke::new(1.0, LINE))
                    .corner_radius(CornerRadius::same(R_CARD))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt("log").stick_to_bottom(true).auto_shrink(false).show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            if lines.is_empty() {
                                ui.label(RichText::new("Nothing logged yet.").color(TEXT_FAINT));
                            }
                            for line in &lines {
                                ui.add(egui::Label::new(line_job(line)).wrap());
                            }
                        });
                    });
            });
        });
        // New log lines aren't otherwise a reason to redraw.
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines_split_into_time_level_and_message() {
        let line = "2026-11-07T15:28:46.301  INFO linkfuse_gui::app: tray icon ready";
        assert_eq!(parse(line), Some(("15:28:46", "INFO", "tray icon ready")));
        let warn = "2026-11-07T15:28:47.000  WARN linkfuse_core::link: connection disappeared (unplugged) link=Ethernet 3";
        assert_eq!(parse(warn), Some(("15:28:47", "WARN", "connection disappeared (unplugged) link=Ethernet 3")));
        assert_eq!(parse("--- log restarted: it reached its 5 MiB limit ---"), None);
        assert_eq!(parse("garbage"), None);
    }
}
