//! The window's building blocks, drawn to match the LinkFuse look: cards, toggle switches, a
//! segmented control, pills, buttons, the power button, progress bars and banners. Every state
//! change is animated briefly (egui repaints only while an animation runs).

use crate::theme::*;
use eframe::egui::{
    self, Color32, CornerRadius, CursorIcon, Id, Pos2, Rect, Response, Role, Sense, Shape, Stroke, StrokeKind, Ui,
    WidgetInfo, pos2, vec2,
};
use std::f32::consts::TAU;
use std::ops::RangeInclusive;

/// How long state changes take to animate (seconds).
const QUICK: f32 = 0.16;

/// A card: the rounded surface everything on a screen sits on. Its border brightens under the
/// pointer.
pub fn card<R>(ui: &mut Ui, id: Id, add: impl FnOnce(&mut Ui) -> R) -> R {
    let bg = ui.painter().add(Shape::Noop);
    let margin = 16.0;
    let outer = ui.available_rect_before_wrap();
    let inner = outer.shrink(margin);
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner).layout(egui::Layout::top_down(egui::Align::Min)));
    child.set_width(inner.width());
    let result = add(&mut child);
    let rect = child.min_rect().expand(margin);
    let rect = Rect::from_min_max(rect.min, pos2(outer.right(), rect.max.y));
    let hovered = ui.interact(rect, id, Sense::hover()).hovered();
    let t = ui.ctx().animate_bool_with_time(id.with("hover"), hovered, QUICK);
    ui.painter().set(
        bg,
        Shape::rect_filled(rect, CornerRadius::same(R_CARD), SURFACE),
    );
    ui.painter().rect_stroke(rect, CornerRadius::same(R_CARD), Stroke::new(1.0, mix(LINE, LINE_STRONG, t)), StrokeKind::Inside);
    ui.allocate_rect(rect, Sense::hover());
    result
}

/// A small label above a group: capitals, spaced out.
pub fn section_label(ui: &mut Ui, text: &str) {
    let mut job = egui::text::LayoutJob::default();
    job.append(
        &text.to_uppercase(),
        0.0,
        egui::TextFormat { font_id: semibold(11.0), color: TEXT_FAINT, extra_letter_spacing: 1.2, ..Default::default() },
    );
    ui.label(job);
}

/// An on/off switch. Returns its response; `changed()` when clicked.
pub fn toggle(ui: &mut Ui, on: &mut bool, enabled: bool, label: &str) -> Response {
    let size = vec2(40.0, 22.0);
    let (rect, mut response) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    if enabled && response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    response.widget_info(|| WidgetInfo::selected(Role::Switch, enabled, *on, label));
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_with_time(response.id, *on, QUICK);
        let hover = ui.ctx().animate_bool_with_time(response.id.with("hover"), enabled && response.hovered(), QUICK);
        let fade = if enabled { 1.0 } else { 0.4 };
        let track = mix(mix(LINE_STRONG, hex_lift(LINE_STRONG), hover), GREEN, t).gamma_multiply(fade);
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(11), track);
        let x = egui::lerp((rect.left() + 11.0)..=(rect.right() - 11.0), t);
        let knob = mix(TEXT_DIM, Color32::WHITE, t.max(hover * 0.6)).gamma_multiply(fade);
        p.circle_filled(pos2(x, rect.center().y), 8.0, knob);
    }
    if enabled { response.on_hover_cursor(CursorIcon::PointingHand) } else { response }
}

/// A slightly lighter shade, for hover states.
fn hex_lift(c: Color32) -> Color32 {
    mix(c, Color32::WHITE, 0.08)
}

/// A row with a title, an optional explanation and a switch on the right. Returns true when
/// the switch was flipped.
pub fn toggle_row(ui: &mut Ui, title: &str, detail: &str, on: &mut bool, enabled: bool) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_width((ui.available_width() - 56.0).max(120.0));
            let color = if enabled { TEXT } else { TEXT_FAINT };
            ui.label(egui::RichText::new(title).color(color));
            if !detail.is_empty() {
                ui.add_space(-4.0);
                ui.label(egui::RichText::new(detail).small().color(TEXT_FAINT));
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            changed = toggle(ui, on, enabled, title).changed();
        });
    });
    changed
}

/// A segmented control: one of a few options, the chosen one marked by a highlight that slides
/// between them. Returns true when the choice changed.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, id: Id, options: &[(T, &str)], value: &mut T, enabled: bool) -> bool {
    let font = semibold(13.0);
    let pad = 14.0;
    let galleys: Vec<_> =
        // Laid out without a colour: each label's colour is picked when it's drawn.
        options.iter().map(|(_, label)| ui.painter().layout_no_wrap((*label).to_owned(), font.clone(), Color32::PLACEHOLDER)).collect();
    let widths: Vec<f32> = galleys.iter().map(|g| g.size().x + pad * 2.0).collect();
    let height = 32.0;
    let total = widths.iter().sum::<f32>() + 6.0;
    let (rect, _) = ui.allocate_exact_size(vec2(total, height), Sense::hover());
    let p = ui.painter().clone();
    let fade = if enabled { 1.0 } else { 0.45 };
    p.rect_filled(rect, CornerRadius::same(R_CONTROL), SUNKEN);
    p.rect_stroke(rect, CornerRadius::same(R_CONTROL), Stroke::new(1.0, LINE), StrokeKind::Inside);

    let mut changed = false;
    let mut x = rect.left() + 3.0;
    let mut cells = Vec::with_capacity(options.len());
    for (i, ((option, label), w)) in options.iter().zip(&widths).enumerate() {
        let cell = Rect::from_min_size(pos2(x, rect.top() + 3.0), vec2(*w, height - 6.0));
        let sense = if enabled { Sense::click() } else { Sense::hover() };
        let r = ui.interact(cell, id.with(i), sense);
        r.widget_info(|| WidgetInfo::selected(Role::RadioButton, enabled, *value == *option, *label));
        if enabled && r.clicked() && *value != *option {
            *value = *option;
            changed = true;
        }
        if enabled {
            r.on_hover_cursor(CursorIcon::PointingHand);
        }
        cells.push(cell);
        x += w;
    }
    // The highlight slides to the chosen option.
    if let Some(chosen) = options.iter().position(|(o, _)| *o == *value) {
        let target = cells[chosen];
        let left = ui.ctx().animate_value_with_time(id.with("left"), target.left(), 0.2);
        let width = ui.ctx().animate_value_with_time(id.with("width"), target.width(), 0.2);
        let hl = Rect::from_min_size(pos2(left, target.top()), vec2(width, target.height()));
        p.rect_filled(hl, CornerRadius::same(R_CONTROL - 3), SURFACE_HOVER.gamma_multiply(fade));
        p.rect_stroke(hl, CornerRadius::same(R_CONTROL - 3), Stroke::new(1.0, LINE_STRONG.gamma_multiply(fade)), StrokeKind::Inside);
    }
    for (i, (galley, cell)) in galleys.into_iter().zip(&cells).enumerate() {
        let chosen = options[i].0 == *value;
        let hovered = enabled && ui.rect_contains_pointer(*cell);
        let color = if chosen { TEXT } else if hovered { mix(TEXT_DIM, TEXT, 0.6) } else { TEXT_DIM };
        let pos = cell.center() - galley.size() / 2.0;
        p.galley(pos, galley, color.gamma_multiply(fade));
    }
    changed
}

/// A small rounded label in a colour, with an optional dot (which pulses when `pulse`).
pub fn pill(ui: &mut Ui, text: &str, color: Color32, dot: bool, pulse: bool) -> Response {
    let galley = ui.painter().layout_no_wrap(text.to_owned(), semibold(11.5), Color32::PLACEHOLDER);
    let dot_w = if dot { 13.0 } else { 0.0 };
    let size = vec2(galley.size().x + 18.0 + dot_w, 22.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(11), color.gamma_multiply(0.14));
    let mut x = rect.left() + 9.0;
    if dot {
        let c = pos2(x + 3.5, rect.center().y);
        if pulse {
            let phase = pulse_phase(ui, 1.4);
            p.circle_filled(c, 3.5 + 4.0 * phase, color.gamma_multiply(0.35 * (1.0 - phase)));
        }
        p.circle_filled(c, 3.5, color);
        x += dot_w;
    }
    p.galley(pos2(x, rect.center().y - galley.size().y / 2.0), galley, color);
    response
}

/// The most characters a chip shows; a longer entry is cut, with "…".
const CHIP_MAX_CHARS: usize = 48;

/// A chip's text: `text`, cut to [`CHIP_MAX_CHARS`] characters plus "…" when longer.
fn chip_text(text: &str) -> String {
    match text.char_indices().nth(CHIP_MAX_CHARS) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_owned(),
    }
}

/// A list entry as a small rounded label with a × that removes it. Its size is known before it
/// is drawn, so a row of them wraps. A long entry is cut (the full one is in the hover text).
/// Returns true when the × was clicked.
pub fn chip(ui: &mut Ui, id: Id, text: &str) -> bool {
    let shown = chip_text(text);
    let cut = shown != text;
    let galley = ui.painter().layout_no_wrap(shown, regular(13.0), Color32::PLACEHOLDER);
    let cross = 22.0;
    let size = vec2(galley.size().x + 10.0 + cross, 26.0);
    let (rect, body) = ui.allocate_exact_size(size, Sense::hover());
    if cut {
        body.on_hover_text(text);
    }
    let x_rect = Rect::from_min_max(pos2(rect.right() - cross, rect.top()), rect.right_bottom());
    let response = ui.interact(x_rect, id, Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, format!("Remove {text}")));
    let hover = ui.ctx().animate_bool_with_time(id.with("hover"), response.hovered(), QUICK);
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(R_CONTROL), SUNKEN);
    p.rect_stroke(rect, CornerRadius::same(R_CONTROL), Stroke::new(1.0, mix(LINE, LINE_STRONG, hover)), StrokeKind::Inside);
    p.galley(pos2(rect.left() + 10.0, rect.center().y - galley.size().y / 2.0), galley, TEXT);
    // The ×, drawn (not every font has the sign).
    let (c, s) = (x_rect.center(), 3.5);
    let stroke = Stroke::new(1.5, mix(TEXT_FAINT, RED, hover));
    p.line_segment([c + vec2(-s, -s), c + vec2(s, s)], stroke);
    p.line_segment([c + vec2(-s, s), c + vec2(s, -s)], stroke);
    response.on_hover_cursor(CursorIcon::PointingHand).on_hover_text(format!("Remove {text}")).clicked()
}

/// 0 to 1, repeating every `period` seconds (asks for repaints while used).
pub fn pulse_phase(ui: &Ui, period: f32) -> f32 {
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(33));
    let t = ui.input(|i| i.time) as f32;
    (t / period).fract()
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ButtonStyle {
    /// Filled with a colour: the main action.
    Primary(Color32),
    /// A quiet framed button.
    Secondary,
    /// No frame until hovered.
    Ghost,
}

/// A button in the LinkFuse style. Disabled buttons are dimmed and don't react.
pub fn button(ui: &mut Ui, text: &str, style: ButtonStyle, enabled: bool) -> Response {
    let font = semibold(13.5);
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, Color32::PLACEHOLDER);
    let size = vec2(galley.size().x + 32.0, 34.0);
    let (rect, response) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, text));
    let hover = ui.ctx().animate_bool_with_time(response.id.with("hover"), enabled && response.hovered(), QUICK);
    let down = enabled && response.is_pointer_button_down_on();
    let fade = if enabled { 1.0 } else { 0.4 };
    let p = ui.painter();
    let r = CornerRadius::same(R_CONTROL);
    let (fill, stroke, text_color) = match style {
        ButtonStyle::Primary(c) => {
            let fill = if down { mix(c, Color32::BLACK, 0.12) } else { mix(c, Color32::WHITE, 0.12 * hover) };
            (fill, Stroke::NONE, ON_ACCENT)
        }
        ButtonStyle::Secondary => {
            let fill = mix(SURFACE_HOVER, hex_lift(SURFACE_HOVER), hover + if down { 0.5 } else { 0.0 });
            (fill, Stroke::new(1.0, mix(LINE_STRONG, CYAN.gamma_multiply(0.7), hover)), TEXT)
        }
        ButtonStyle::Ghost => (SURFACE_HOVER.gamma_multiply(hover), Stroke::NONE, mix(TEXT_DIM, TEXT, hover)),
    };
    p.rect_filled(rect, r, fill.gamma_multiply(fade));
    if stroke != Stroke::NONE {
        p.rect_stroke(rect, r, Stroke::new(stroke.width, stroke.color.gamma_multiply(fade)), StrokeKind::Inside);
    }
    p.galley(rect.center() - galley.size() / 2.0, galley, text_color.gamma_multiply(fade));
    if enabled { response.on_hover_cursor(CursorIcon::PointingHand) } else { response }
}

/// What the power button shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Power {
    Off,
    Busy,
    On,
}

/// The big round power button. Off: an outlined ring that lights up under the pointer. On: a
/// glowing green disc that breathes. Busy: a ring with a spinning arc.
pub fn power_button(ui: &mut Ui, state: Power, label: &str) -> Response {
    let d = 84.0;
    let clickable = state != Power::Busy;
    let (rect, response) = ui.allocate_exact_size(vec2(d, d), if clickable { Sense::click() } else { Sense::hover() });
    response.widget_info(|| WidgetInfo::labeled(Role::Button, clickable, label));
    let c = rect.center();
    let r = d / 2.0 - 6.0;
    let hover = ui.ctx().animate_bool_with_time(response.id.with("hover"), clickable && response.hovered(), QUICK);
    let on = ui.ctx().animate_bool_with_time(response.id.with("on"), state == Power::On, 0.35);
    let p = ui.painter();

    // Glow behind the button: soft rings, stronger when on (and breathing), or on hover.
    let breathe = if state == Power::On { 0.5 + 0.5 * (pulse_phase(ui, 2.6) * TAU).sin() } else { 0.0 };
    let glow_color = mix(CYAN, GREEN, on);
    let glow = (0.18 * hover).max(on * (0.16 + 0.10 * breathe));
    for k in 1..=5 {
        let k = k as f32;
        p.circle_filled(c, r + 1.5 * k, glow_color.gamma_multiply(glow / (k * 1.6)));
    }
    // The disc.
    let fill = mix(SUNKEN, GREEN, on);
    p.circle_filled(c, r, fill);
    let ring = match state {
        Power::Busy => LINE_STRONG,
        _ => mix(mix(LINE_STRONG, CYAN, hover), mix(GREEN, MINT, hover * 0.5), on),
    };
    p.circle_stroke(c, r, Stroke::new(2.0, ring));
    if state == Power::Busy {
        let start = pulse_phase(ui, 1.1) * TAU;
        p.add(Shape::line(arc_points(c, r, start, start + 1.7, 24), Stroke::new(2.5, AMBER)));
    }
    // The power symbol: an open circle with a bar through the gap.
    let glyph = mix(mix(TEXT_DIM, CYAN, hover), ON_ACCENT, on);
    let gr = r * 0.36;
    let gap = 0.62;
    let top = -std::f32::consts::FRAC_PI_2;
    p.add(Shape::line(arc_points(c, gr, top + gap, top + TAU - gap, 32), Stroke::new(2.6, glyph)));
    p.line_segment([c + vec2(0.0, -gr * 1.25), c + vec2(0.0, -gr * 0.25)], Stroke::new(2.6, glyph));
    if clickable { response.on_hover_cursor(CursorIcon::PointingHand) } else { response }
}

/// Points along a circle from angle `a0` to `a1` (radians, clockwise on screen).
fn arc_points(c: Pos2, r: f32, a0: f32, a1: f32, n: usize) -> Vec<Pos2> {
    (0..=n)
        .map(|i| {
            let a = a0 + (a1 - a0) * i as f32 / n as f32;
            c + vec2(a.cos(), a.sin()) * r
        })
        .collect()
}

/// A small arrow pointing down (download) or up (upload), centred on `c`.
pub fn arrow(p: &egui::Painter, c: Pos2, down: bool, size: f32, color: Color32) {
    let s = size / 2.0;
    let dir = if down { 1.0 } else { -1.0 };
    let stroke = Stroke::new(1.8, color);
    p.line_segment([c - vec2(0.0, s * dir), c + vec2(0.0, s * dir)], stroke);
    let tip = c + vec2(0.0, s * dir);
    p.line_segment([tip, tip + vec2(-s * 0.7, -s * 0.7 * dir)], stroke);
    p.line_segment([tip, tip + vec2(s * 0.7, -s * 0.7 * dir)], stroke);
}

/// A thin rounded bar filled to `frac` (0 to 1), easing to new values.
pub fn progress(ui: &mut Ui, id: Id, frac: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
    let shown = ui.ctx().animate_value_with_time(id, frac.clamp(0.0, 1.0), 0.45);
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(3), LINE);
    if shown > 0.0 {
        let fill = Rect::from_min_size(rect.min, vec2((rect.width() * shown).max(6.0), rect.height()));
        p.rect_filled(fill, CornerRadius::same(3), color);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Success,
    Warning,
    Error,
}

impl Tone {
    fn color(self) -> Color32 {
        match self {
            Tone::Info => CYAN,
            Tone::Success => GREEN,
            Tone::Warning => AMBER,
            Tone::Error => RED,
        }
    }
}

/// A message across the content: a tinted strip with a coloured edge. `opacity` fades it.
pub fn banner(ui: &mut Ui, tone: Tone, text: &str, opacity: f32) {
    let color = tone.color();
    let bg = ui.painter().add(Shape::Noop);
    let width = ui.available_width();
    let inner = ui
        .scope(|ui| {
            ui.multiply_opacity(opacity);
            egui::Frame::new().inner_margin(egui::Margin { left: 18, right: 14, top: 10, bottom: 10 }).show(ui, |ui| {
                ui.set_width(width - 32.0);
                ui.label(egui::RichText::new(text).color(mix(color, TEXT, 0.55)));
            })
        })
        .inner;
    let rect = inner.response.rect;
    let p = ui.painter();
    p.set(bg, Shape::rect_filled(rect, CornerRadius::same(R_CONTROL), color.gamma_multiply(0.10 * opacity)));
    p.rect_stroke(rect, CornerRadius::same(R_CONTROL), Stroke::new(1.0, color.gamma_multiply(0.30 * opacity)), StrokeKind::Inside);
    let edge = Rect::from_min_size(rect.min + vec2(0.0, 8.0), vec2(3.0, rect.height() - 16.0));
    p.rect_filled(edge, CornerRadius::same(2), color.gamma_multiply(opacity));
}

/// Text with a coloured dot before it (graph legends).
pub fn legend(ui: &mut Ui, text: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (rect, _) = ui.allocate_exact_size(vec2(8.0, 16.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 4.0, color);
        ui.label(egui::RichText::new(text).small().color(TEXT_DIM));
    });
}

/// An eased 0-to-1 for an appearing item: `delay` and `duration` in seconds after `since`.
pub fn appear(ui: &Ui, since: std::time::Instant, delay: f32, duration: f32) -> f32 {
    let t = ((since.elapsed().as_secs_f32() - delay) / duration).clamp(0.0, 1.0);
    if t < 1.0 {
        ui.ctx().request_repaint();
    }
    egui::emath::easing::cubic_out(t)
}

/// A width-limited, centred column for a screen's content.
pub fn centred<R>(ui: &mut Ui, max_width: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    let width = ui.available_width().min(max_width);
    let pad = ((ui.available_width() - width) / 2.0).max(0.0);
    ui.horizontal_top(|ui| {
        ui.add_space(pad);
        ui.vertical(|ui| {
            ui.set_width(width);
            add(ui)
        })
        .inner
    })
    .inner
}

/// A number with − and + buttons either side (they step by `step`), which can also be dragged
/// or typed. Returns true when it changed.
pub fn stepper(ui: &mut Ui, value: &mut u64, range: RangeInclusive<u64>, step: u64, suffix: &str) -> bool {
    let mut changed = false;
    let (lo, hi) = (*range.start(), *range.end());
    // Always − value + from left to right, even inside a right-to-left row.
    let size = vec2(2.0 * 42.0 + 110.0 + 8.0, 34.0);
    ui.allocate_ui_with_layout(size, egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        if button(ui, "−", ButtonStyle::Secondary, *value > lo).clicked() {
            *value = value.saturating_sub(step).max(lo);
            changed = true;
        }
        let drag = egui::DragValue::new(value).range(range).speed(16.0).suffix(suffix);
        changed |= ui.add_sized([110.0, 30.0], drag).changed();
        if button(ui, "+", ButtonStyle::Secondary, *value < hi).clicked() {
            *value = value.saturating_add(step).min(hi);
            changed = true;
        }
    });
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arcs_start_and_end_where_asked() {
        let pts = arc_points(pos2(0.0, 0.0), 10.0, 0.0, std::f32::consts::PI, 4);
        assert_eq!(pts.len(), 5);
        assert!((pts[0] - pos2(10.0, 0.0)).length() < 1e-4);
        assert!((pts[4] - pos2(-10.0, 0.0)).length() < 1e-4);
        assert!((pts[2] - pos2(0.0, 10.0)).length() < 1e-4, "clockwise on screen: through the bottom");
    }

    #[test]
    fn a_long_chip_is_cut_at_a_character() {
        assert_eq!(chip_text("example.com"), "example.com");
        let exact = "a".repeat(CHIP_MAX_CHARS);
        assert_eq!(chip_text(&exact), exact, "at the limit: as it is");
        let long = format!("{}.com", "b".repeat(249));
        let cut = chip_text(&long);
        assert_eq!(cut.chars().count(), CHIP_MAX_CHARS + 1);
        assert!(cut.ends_with('…') && long.starts_with(cut.trim_end_matches('…')), "{cut}");
        // Multi-byte characters at the cut: never split.
        let wide = "é".repeat(100);
        assert_eq!(chip_text(&wide), format!("{}…", "é".repeat(CHIP_MAX_CHARS)));
    }

    #[test]
    fn tones_have_their_colours() {
        assert_eq!(Tone::Error.color(), RED);
        assert_eq!(Tone::Warning.color(), AMBER);
        assert_ne!(series(0), series(1));
    }
}
