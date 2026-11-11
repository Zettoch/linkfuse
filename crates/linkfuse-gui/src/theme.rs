//! LinkFuse's look: the colours of its icon on a deep ink background, Windows' own Segoe UI type,
//! and the sizes and shapes every screen shares.

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Shadow, Stroke, TextStyle,
};
use std::path::PathBuf;
use std::sync::Arc;

const fn hex(v: u32) -> Color32 {
    Color32::from_rgb(((v >> 16) & 0xFF) as u8, ((v >> 8) & 0xFF) as u8, (v & 0xFF) as u8)
}

/// The window behind everything (the icon's tile, deepest shade).
pub const BG: Color32 = hex(0x0A0F1C);
/// The header bar.
pub const BG_RAISED: Color32 = hex(0x0D1424);
/// Cards.
pub const SURFACE: Color32 = hex(0x121A2D);
/// Cards and rows under the pointer, button faces.
pub const SURFACE_HOVER: Color32 = hex(0x18223A);
/// Wells: graphs, inputs, the log.
pub const SUNKEN: Color32 = hex(0x0B1222);
/// Hairlines and borders.
pub const LINE: Color32 = hex(0x1E2942);
pub const LINE_STRONG: Color32 = hex(0x2C3A5A);

pub const TEXT: Color32 = hex(0xE8EEF8);
pub const TEXT_DIM: Color32 = hex(0x9BA7BF);
pub const TEXT_FAINT: Color32 = hex(0x64708B);

/// The icon's colours: the two links and what they fuse into.
pub const CYAN: Color32 = hex(0x2CD4F2);
pub const GREEN: Color32 = hex(0x3BE38B);
pub const MINT: Color32 = hex(0xC4FFE6);
pub const AMBER: Color32 = hex(0xFFC14D);
pub const RED: Color32 = hex(0xFF6B78);
/// Text on a green or cyan fill.
pub const ON_ACCENT: Color32 = hex(0x06210F);

/// One colour per link, in the order links are listed: the first two are the icon's two strands.
const SERIES: [Color32; 6] = [CYAN, GREEN, hex(0xA394FF), AMBER, hex(0xFF7AB6), hex(0x6CB8FF)];

pub fn series(i: usize) -> Color32 {
    SERIES[i % SERIES.len()]
}

/// Corner radii.
pub const R_CARD: u8 = 14;
pub const R_CONTROL: u8 = 10;
/// Space between and around things.
pub const GAP: f32 = 12.0;
/// The widest the content gets; wider windows centre it.
pub const MAX_CONTENT: f32 = 1040.0;

const SEMIBOLD: &str = "semibold";

pub fn regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD.into()))
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

/// Segoe UI (Windows' own interface font), Segoe UI Symbol for arrows and marks, and Cascadia
/// Mono for the log, read from the Windows fonts folder (admin-only, so nothing planted there;
/// found next to the system folder Windows reports, not through an environment variable).
/// egui's built-in fonts stay behind them, and take over if a file is missing.
fn fonts() -> FontDefinitions {
    let mut defs = FontDefinitions::default();
    let system = linkfuse_core::hardening::system_dir();
    let dir = system.parent().map_or_else(|| PathBuf::from(r"C:\Windows\Fonts"), |windows| windows.join("Fonts"));
    let mut loaded = |name: &str, file: &str| -> bool {
        match std::fs::read(dir.join(file)) {
            Ok(bytes) => {
                defs.font_data.insert(name.to_owned(), Arc::new(FontData::from_owned(bytes)));
                true
            }
            Err(e) => {
                tracing::debug!(file, error = %e, "font not available");
                false
            }
        }
    };
    let regular = loaded("Segoe UI", "segoeui.ttf");
    let semibold = loaded("Segoe UI Semibold", "seguisb.ttf");
    let symbols = loaded("Segoe UI Symbol", "seguisym.ttf");
    let mono = loaded("Cascadia Mono", "CascadiaMono.ttf");

    let builtin = defs.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let with = |first: &[(&str, bool)], rest: &[String]| -> Vec<String> {
        first.iter().filter(|(_, ok)| *ok).map(|(n, _)| (*n).to_owned()).chain(rest.iter().cloned()).collect()
    };
    let body = with(&[("Segoe UI", regular), ("Segoe UI Symbol", symbols)], &builtin);
    let strong = with(&[("Segoe UI Semibold", semibold), ("Segoe UI", regular), ("Segoe UI Symbol", symbols)], &builtin);
    let builtin_mono = defs.families.get(&FontFamily::Monospace).cloned().unwrap_or_default();
    let code = with(&[("Cascadia Mono", mono)], &builtin_mono);
    defs.families.insert(FontFamily::Proportional, body);
    defs.families.insert(FontFamily::Name(SEMIBOLD.into()), strong);
    defs.families.insert(FontFamily::Monospace, code);
    defs
}

fn visuals() -> egui::Visuals {
    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = SURFACE;
    v.window_stroke = Stroke::new(1.0, LINE_STRONG);
    v.window_corner_radius = CornerRadius::same(R_CARD);
    v.menu_corner_radius = CornerRadius::same(R_CONTROL);
    v.window_shadow = Shadow { offset: [0, 8], blur: 24, spread: 0, color: Color32::from_black_alpha(110) };
    v.popup_shadow = Shadow { offset: [0, 6], blur: 16, spread: 0, color: Color32::from_black_alpha(100) };
    v.extreme_bg_color = SUNKEN;
    v.text_edit_bg_color = Some(SUNKEN);
    v.faint_bg_color = SURFACE;
    v.code_bg_color = SUNKEN;
    v.hyperlink_color = CYAN;
    v.warn_fg_color = AMBER;
    v.error_fg_color = RED;
    v.weak_text_color = Some(TEXT_DIM);
    v.selection.bg_fill = CYAN.gamma_multiply(0.30);
    v.selection.stroke = Stroke::new(1.0, CYAN);
    v.slider_trailing_fill = true;

    let radius = CornerRadius::same(R_CONTROL);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = SURFACE;
    w.noninteractive.weak_bg_fill = SURFACE;
    w.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
    w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    w.noninteractive.corner_radius = radius;
    w.inactive.bg_fill = SURFACE_HOVER;
    w.inactive.weak_bg_fill = SURFACE_HOVER;
    w.inactive.bg_stroke = Stroke::new(1.0, LINE_STRONG);
    w.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    w.inactive.corner_radius = radius;
    w.hovered.bg_fill = hex(0x203052);
    w.hovered.weak_bg_fill = hex(0x203052);
    w.hovered.bg_stroke = Stroke::new(1.0, CYAN.gamma_multiply(0.6));
    w.hovered.fg_stroke = Stroke::new(1.5, TEXT);
    w.hovered.corner_radius = radius;
    w.hovered.expansion = 0.0;
    w.active.bg_fill = hex(0x263962);
    w.active.weak_bg_fill = hex(0x263962);
    w.active.bg_stroke = Stroke::new(1.0, CYAN);
    w.active.fg_stroke = Stroke::new(1.5, TEXT);
    w.active.corner_radius = radius;
    w.active.expansion = 0.0;
    w.open = w.active;
    v
}

/// Apply the LinkFuse look to the window (dark, with a dark title bar to match).
pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(fonts());
    ctx.set_theme(egui::Theme::Dark);
    ctx.all_styles_mut(|style| {
        style.visuals = visuals();
        style.text_styles = [
            (TextStyle::Small, regular(12.0)),
            (TextStyle::Body, regular(14.0)),
            (TextStyle::Button, regular(14.0)),
            (TextStyle::Heading, semibold(20.0)),
            (TextStyle::Monospace, mono(12.5)),
        ]
        .into();
        let s = &mut style.spacing;
        s.item_spacing = egui::vec2(8.0, 8.0);
        s.button_padding = egui::vec2(14.0, 7.0);
        s.interact_size = egui::vec2(36.0, 30.0);
        s.menu_margin = Margin::same(8);
        s.window_margin = Margin::same(14);
        style.animation_time = 0.16;
    });
}

/// `t` of the way from `a` to `b`.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    a.lerp_to_gamma(b, t.clamp(0.0, 1.0))
}
