//! Speed graphs over the last two minutes, and the History screen's daily bars.
//!
//! The overview's graph stacks each link's download in the link's colour, so the bands add up to
//! the combined speed (the links "fusing"); the combined upload is a line over them. Each link
//! card has a small one. Both scroll smoothly between the half-second samples.
//!
//! The daily bars stack each connection's use in the same colours.

use crate::history::{Rate, SAMPLES, SAMPLE_EVERY};
use crate::theme::*;
use eframe::egui::{
    self, Align2, Color32, CornerRadius, Mesh, Pos2, Rect, Response, Sense, Shape, Stroke, StrokeKind, Ui, pos2, vec2,
};
use linkfuse_engine::format::{human_bytes, human_rate};
use std::time::Instant;

/// The lowest top of the scale (128 kbit/s), so an idle link doesn't show noise as peaks.
const FLOOR: f64 = 16_000.0;

/// A "nice" scale top at or above `v`: 1, 2 or 5 times a power of ten (in bit/s).
pub fn nice_max(bytes_per_sec: f64) -> f64 {
    let bits = (bytes_per_sec.max(FLOOR)) * 8.0;
    let pow = 10f64.powf(bits.log10().floor());
    let step = [1.0, 2.0, 5.0, 10.0].into_iter().find(|m| m * pow >= bits).unwrap_or(10.0);
    step * pow / 8.0
}

/// How far (0 to 1) time has moved on from the last sample towards the next.
pub fn scroll(last_sample: Option<Instant>) -> f32 {
    last_sample.map_or(0.0, |t| (t.elapsed().as_secs_f32() / SAMPLE_EVERY.as_secs_f32()).clamp(0.0, 1.0))
}

/// X position of sample `i` of `n` (oldest first): the newest sits at the right edge, and all
/// slide left by `shift` (0 to 1) of a step as the next sample approaches.
fn x_of(rect: Rect, i: usize, n: usize, shift: f32) -> f32 {
    let step = rect.width() / (SAMPLES - 2) as f32;
    rect.right() - ((n - 1 - i) as f32 + shift) * step
}

fn y_of(rect: Rect, v: f64, max: f64) -> f32 {
    rect.bottom() - (v / max).clamp(0.0, 1.0) as f32 * rect.height()
}

/// Fill between two lines (same x positions) with a colour fading from `top_alpha` at the upper
/// line to `bottom_alpha` at the lower one.
fn band(points_top: &[Pos2], points_bottom: &[Pos2], color: Color32, top_alpha: f32, bottom_alpha: f32) -> Mesh {
    let mut mesh = Mesh::default();
    let top = color.gamma_multiply(top_alpha);
    let bottom = color.gamma_multiply(bottom_alpha);
    for (t, b) in points_top.iter().zip(points_bottom) {
        mesh.colored_vertex(*t, top);
        mesh.colored_vertex(*b, bottom);
    }
    for i in 0..points_top.len().saturating_sub(1) as u32 {
        let (a, b, c, d) = (2 * i, 2 * i + 1, 2 * i + 2, 2 * i + 3);
        mesh.add_triangle(a, b, c);
        mesh.add_triangle(b, d, c);
    }
    mesh
}

/// Horizontal guide lines and the scale's top value.
fn grid(p: &egui::Painter, rect: Rect, max: f64) {
    for k in 1..=3 {
        let y = rect.top() + rect.height() * k as f32 / 4.0;
        p.hline(rect.x_range(), y, Stroke::new(1.0, LINE.gamma_multiply(0.7)));
    }
    p.text(rect.left_top() + vec2(8.0, 6.0), Align2::LEFT_TOP, human_rate(max), semibold(11.0), TEXT_FAINT);
}

/// One link's download and upload, oldest first.
pub struct Series<'a> {
    pub color: Color32,
    pub rates: &'a [Rate],
}

/// The overview's graph: links' downloads stacked (adding up to the combined speed), combined
/// upload as a line. `shift`: see [`scroll`].
pub fn fuse_chart(ui: &mut Ui, height: f32, series: &[Series<'_>], shift: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, CornerRadius::same(R_CONTROL), SUNKEN);
    let n = series.iter().map(|s| s.rates.len()).max().unwrap_or(0);
    // Align every link's samples to the newest (a link that appeared later has fewer).
    let at = |s: &Series<'_>, i: usize| -> Rate {
        let offset = n - s.rates.len();
        if i >= offset { s.rates[i - offset] } else { Rate::default() }
    };
    let totals: Vec<(f64, f64)> =
        (0..n).map(|i| series.iter().fold((0.0, 0.0), |(d, u), s| (d + at(s, i).down, u + at(s, i).up))).collect();
    let peak = totals.iter().map(|(d, u)| d.max(*u)).fold(0.0, f64::max);
    let max = nice_max(peak);
    let inner = rect.shrink2(vec2(0.0, 4.0));
    grid(&p, rect, max);
    if n < 2 {
        p.text(rect.center(), Align2::CENTER_CENTER, "Collecting speeds…", regular(12.0), TEXT_FAINT);
        p.rect_stroke(rect, CornerRadius::same(R_CONTROL), Stroke::new(1.0, LINE), StrokeKind::Inside);
        return;
    }
    let xs: Vec<f32> = (0..n).map(|i| x_of(inner, i, n, shift)).collect();
    let mut below: Vec<f64> = vec![0.0; n];
    for s in series {
        let above: Vec<f64> = (0..n).map(|i| below[i] + at(s, i).down).collect();
        let top: Vec<Pos2> = xs.iter().zip(&above).map(|(x, v)| pos2(*x, y_of(inner, *v, max))).collect();
        let bottom: Vec<Pos2> = xs.iter().zip(&below).map(|(x, v)| pos2(*x, y_of(inner, *v, max))).collect();
        p.add(Shape::mesh(band(&top, &bottom, s.color, 0.42, 0.16)));
        p.add(Shape::line(top, Stroke::new(1.6, s.color)));
        below = above;
    }
    let up: Vec<Pos2> = xs.iter().zip(&totals).map(|(x, (_, u))| pos2(*x, y_of(inner, *u, max))).collect();
    p.add(Shape::line(up, Stroke::new(1.3, MINT.gamma_multiply(0.85))));
    p.rect_stroke(rect, CornerRadius::same(R_CONTROL), Stroke::new(1.0, LINE), StrokeKind::Inside);
}

/// A link card's small graph: download as a soft area in the link's colour, upload as a thin line.
pub fn sparkline(ui: &mut Ui, height: f32, color: Color32, rates: &[Rate], shift: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, CornerRadius::same(8), SUNKEN);
    let n = rates.len();
    let peak = rates.iter().map(|r| r.down.max(r.up)).fold(0.0, f64::max);
    let max = nice_max(peak);
    p.text(rect.left_top() + vec2(6.0, 4.0), Align2::LEFT_TOP, human_rate(max), regular(10.5), TEXT_FAINT);
    if n >= 2 {
        let inner = rect.shrink2(vec2(0.0, 3.0));
        let xs: Vec<f32> = (0..n).map(|i| x_of(inner, i, n, shift)).collect();
        let top: Vec<Pos2> = xs.iter().zip(rates).map(|(x, r)| pos2(*x, y_of(inner, r.down, max))).collect();
        let floor: Vec<Pos2> = xs.iter().map(|x| pos2(*x, inner.bottom())).collect();
        p.add(Shape::mesh(band(&top, &floor, color, 0.38, 0.02)));
        p.add(Shape::line(top, Stroke::new(1.5, color)));
        let up: Vec<Pos2> = xs.iter().zip(rates).map(|(x, r)| pos2(*x, y_of(inner, r.up, max))).collect();
        p.add(Shape::line(up, Stroke::new(1.1, TEXT_DIM.gamma_multiply(0.7))));
    }
    p.rect_stroke(rect, CornerRadius::same(8), Stroke::new(1.0, LINE.gamma_multiply(0.8)), StrokeKind::Inside);
}

/// The lowest top of the daily bars' scale (1 MiB), so a quiet day doesn't fill the chart.
const BYTES_FLOOR: u64 = 1024 * 1024;
const BYTE_UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
/// Room under the daily bars for their dates.
const DAY_LABELS: f32 = 20.0;

/// The binary unit `bytes` is shown in (the largest at or below it, up to TiB): its size and index.
fn byte_unit(bytes: u64) -> (u64, usize) {
    let (mut unit, mut k) = (1u64, 0);
    while k < BYTE_UNITS.len() - 1 && bytes >= unit * 1024 {
        unit *= 1024;
        k += 1;
    }
    (unit, k)
}

/// A "nice" scale top at or above `bytes`, at least 1 MiB: 1, 2 or 5 times a power of ten of a
/// binary unit (5 MiB, 20 MiB, 200 GiB). Past 500 of a unit it goes on to 1 of the next one, so
/// the top reads "1 GiB" rather than "1000 MiB".
pub fn nice_max_bytes(bytes: u64) -> u64 {
    let v = bytes.max(BYTES_FLOOR);
    let (unit, k) = byte_unit(v);
    let x = v.div_ceil(unit);
    if k < BYTE_UNITS.len() - 1 && x > 500 {
        return unit * 1024;
    }
    let mut pow: u64 = 1;
    loop {
        for m in [1, 2, 5] {
            let Some(step) = pow.checked_mul(m) else { return u64::MAX };
            if step >= x {
                return step.saturating_mul(unit);
            }
        }
        let Some(next) = pow.checked_mul(10) else { return u64::MAX };
        pow = next;
    }
}

/// A byte count for a scale: "5 MiB" or "1 GiB" when it is a whole number of its unit, otherwise
/// as `human_bytes` writes it.
pub fn bytes_label(bytes: u64) -> String {
    let (unit, k) = byte_unit(bytes);
    if bytes.is_multiple_of(unit) { format!("{} {}", bytes / unit, BYTE_UNITS[k]) } else { human_bytes(bytes) }
}

/// Which of `n` bars side by side across `plot` is at x position `x` (the nearest end outside).
fn bar_at(plot: Rect, n: usize, x: f32) -> usize {
    let i = ((x - plot.left()) / plot.width() * n as f32).floor();
    (i.max(0.0) as usize).min(n.saturating_sub(1))
}

/// Daily bars, oldest on the left. Each day's values (one per connection) are stacked from the
/// bottom, in `colors` order. `labels` are (bar, text) pairs written under the bars. Returns the
/// chart's response and the bar under the pointer, if any.
pub fn day_bars(
    ui: &mut Ui,
    height: f32,
    days: &[Vec<u64>],
    colors: &[Color32],
    labels: &[(usize, String)],
) -> (Response, Option<usize>) {
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), height + DAY_LABELS), Sense::hover());
    let well = Rect::from_min_max(rect.min, pos2(rect.right(), rect.bottom() - DAY_LABELS));
    let p = ui.painter_at(rect);
    p.rect_filled(well, CornerRadius::same(R_CONTROL), SUNKEN);
    let totals: Vec<u64> = days.iter().map(|d| d.iter().fold(0u64, |a, b| a.saturating_add(*b))).collect();
    let max = nice_max_bytes(totals.iter().copied().max().unwrap_or(0));
    // Room above the bars for the scale's top value.
    let plot = Rect::from_min_max(well.min + vec2(6.0, 24.0), well.max - vec2(6.0, 4.0));
    for k in 0..4 {
        let y = plot.top() + plot.height() * k as f32 / 4.0;
        p.hline(well.x_range(), y, Stroke::new(1.0, LINE.gamma_multiply(0.7)));
    }
    p.text(pos2(well.left() + 8.0, plot.top() - 4.0), Align2::LEFT_BOTTOM, bytes_label(max), semibold(11.0), TEXT_FAINT);
    let n = days.len();
    let hovered = if n == 0 { None } else { response.hover_pos().filter(|pos| well.contains(*pos)).map(|pos| bar_at(plot, n, pos.x)) };
    let slot = plot.width() / n.max(1) as f32;
    let bar_w = (slot * 0.62).clamp(2.0, 28.0);
    let centre = |i: usize| plot.left() + slot * (i as f32 + 0.5);
    let (maxf, base) = (max as f64, plot.bottom());
    for (i, values) in days.iter().enumerate() {
        let cx = centre(i);
        if hovered == Some(i) {
            let column = Rect::from_min_max(pos2(cx - slot / 2.0, plot.top()), pos2(cx + slot / 2.0, plot.bottom()));
            p.rect_filled(column, CornerRadius::same(4), SURFACE_HOVER);
        }
        let Some(top) = values.iter().rposition(|v| *v > 0) else { continue };
        if base - y_of(plot, totals[i] as f64, maxf) < 2.0 {
            // A day with very little use still shows as a thin bar.
            let first = values.iter().position(|v| *v > 0).unwrap_or(top);
            let r = Rect::from_min_max(pos2(cx - bar_w / 2.0, base - 2.0), pos2(cx + bar_w / 2.0, base));
            p.rect_filled(r, CornerRadius::ZERO, colors.get(first).copied().unwrap_or(TEXT_DIM));
            continue;
        }
        let mut below = 0u64;
        for (j, v) in values.iter().enumerate().filter(|(_, v)| **v > 0) {
            let above = below.saturating_add(*v);
            let r = Rect::from_min_max(
                pos2(cx - bar_w / 2.0, y_of(plot, above as f64, maxf)),
                pos2(cx + bar_w / 2.0, y_of(plot, below as f64, maxf)),
            );
            let round = if j == top { CornerRadius { nw: 3, ne: 3, sw: 0, se: 0 } } else { CornerRadius::ZERO };
            p.rect_filled(r, round, colors.get(j).copied().unwrap_or(TEXT_DIM));
            below = above;
        }
    }
    for (i, text) in labels.iter().filter(|(i, _)| *i < n) {
        let color = if hovered == Some(*i) { TEXT_DIM } else { TEXT_FAINT };
        p.text(pos2(centre(*i), well.bottom() + 4.0), Align2::CENTER_TOP, text, regular(11.0), color);
    }
    p.rect_stroke(well, CornerRadius::same(R_CONTROL), Stroke::new(1.0, LINE), StrokeKind::Inside);
    (response, hovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_tops_are_round_numbers() {
        // In bit/s: 128 k floor, then 1/2/5 steps.
        assert_eq!(nice_max(0.0) * 8.0, 200_000.0);
        assert_eq!(nice_max(1_000_000.0 / 8.0) * 8.0, 1_000_000.0);
        assert_eq!(nice_max(1_200_000.0 / 8.0) * 8.0, 2_000_000.0);
        assert_eq!(nice_max(30_000_000.0 / 8.0) * 8.0, 50_000_000.0);
        assert!(nice_max(123_456.0) >= 123_456.0);
    }

    #[test]
    fn newest_sample_sits_at_the_right_edge() {
        let r = Rect::from_min_size(pos2(0.0, 0.0), vec2(238.0, 10.0));
        assert_eq!(x_of(r, 9, 10, 0.0), 238.0);
        assert!(x_of(r, 9, 10, 0.5) < 238.0, "slides left as time passes");
        assert!(x_of(r, 0, SAMPLES, 0.0) < 0.0 + 1e-3, "a full history starts at (or just past) the left edge");
    }

    #[test]
    fn byte_scale_tops_are_round_numbers() {
        const KIB: u64 = 1024;
        const MIB: u64 = 1024 * KIB;
        const GIB: u64 = 1024 * MIB;
        const TIB: u64 = 1024 * GIB;
        assert_eq!(nice_max_bytes(0), MIB, "1 MiB floor");
        assert_eq!(nice_max_bytes(500 * KIB), MIB);
        assert_eq!(nice_max_bytes(MIB), MIB);
        assert_eq!(nice_max_bytes(MIB + 1), 2 * MIB);
        assert_eq!(nice_max_bytes(3 * MIB), 5 * MIB);
        assert_eq!(nice_max_bytes(6 * MIB), 10 * MIB);
        assert_eq!(nice_max_bytes(150 * MIB), 200 * MIB);
        assert_eq!(nice_max_bytes(500 * MIB), 500 * MIB);
        assert_eq!(nice_max_bytes(501 * MIB), GIB, "1 GiB, not 1000 MiB");
        assert_eq!(nice_max_bytes(GIB), GIB);
        assert_eq!(nice_max_bytes(GIB + GIB / 2), 2 * GIB);
        assert_eq!(nice_max_bytes(700 * GIB), TIB);
        assert_eq!(nice_max_bytes(3 * TIB), 5 * TIB);
        assert_eq!(nice_max_bytes(1500 * TIB), 2000 * TIB, "TiB is the largest unit");
        assert_eq!(nice_max_bytes(u64::MAX), u64::MAX, "no overflow");
        for v in [1, 999, 4096, 7 * MIB + 3, 333 * GIB, 12_345_678_901, i64::MAX as u64] {
            let top = nice_max_bytes(v);
            assert!(top >= v, "{v}");
            assert!(!bytes_label(top).contains('.'), "{v} gives a round label: {}", bytes_label(top));
        }
    }

    #[test]
    fn byte_scale_at_unit_boundaries() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        const TIB: u64 = 1024 * GIB;
        assert_eq!(nice_max_bytes(1023 * MIB), GIB, "1023 MiB reads as 1 GiB");
        assert_eq!(nice_max_bytes(GIB - 1), GIB);
        assert_eq!(nice_max_bytes(GIB + 1), 2 * GIB);
        assert_eq!(nice_max_bytes(500 * GIB), 500 * GIB);
        assert_eq!(nice_max_bytes(500 * GIB + 1), TIB);
        assert_eq!(nice_max_bytes(TIB - 1), TIB);
        assert_eq!(nice_max_bytes(TIB + 1), 2 * TIB);
        assert_eq!(nice_max_bytes(1000 * TIB), 1000 * TIB);
        assert_eq!(nice_max_bytes(1001 * TIB), 2000 * TIB);
        assert_eq!(nice_max_bytes(u64::MAX - 1), u64::MAX, "no overflow near the top");
        assert_eq!(bytes_label(1023 * MIB), "1023 MiB");
        assert_eq!(bytes_label(GIB), "1 GiB");
        assert_eq!(bytes_label(TIB), "1 TiB");
        assert_eq!(bytes_label(u64::MAX), human_bytes(u64::MAX), "not a whole number of TiB: no panic");
        assert_eq!(nice_max_bytes(MIB - 1), MIB, "below the floor");
    }

    #[test]
    fn byte_labels_are_short() {
        assert_eq!(bytes_label(0), "0 B");
        assert_eq!(bytes_label(5 * 1024 * 1024), "5 MiB");
        assert_eq!(bytes_label(1024 * 1024 * 1024), "1 GiB");
        assert_eq!(bytes_label(200 * 1024u64.pow(4)), "200 TiB");
        assert_eq!(bytes_label(1536), "1.5 KiB", "not a whole number: as human_bytes writes it");
    }

    #[test]
    fn the_bar_under_the_pointer() {
        let plot = Rect::from_min_size(pos2(10.0, 0.0), vec2(300.0, 10.0));
        assert_eq!(bar_at(plot, 30, 10.0), 0);
        assert_eq!(bar_at(plot, 30, 19.9), 0);
        assert_eq!(bar_at(plot, 30, 20.1), 1);
        assert_eq!(bar_at(plot, 30, 309.9), 29);
        assert_eq!(bar_at(plot, 30, 0.0), 0, "left of the bars: the first");
        assert_eq!(bar_at(plot, 30, 400.0), 29, "right of the bars: the last");
    }

    #[test]
    fn bands_are_two_triangles_per_step() {
        let top = [pos2(0.0, 0.0), pos2(1.0, 0.0), pos2(2.0, 0.0)];
        let bottom = [pos2(0.0, 1.0), pos2(1.0, 1.0), pos2(2.0, 1.0)];
        let m = band(&top, &bottom, CYAN, 0.5, 0.1);
        assert_eq!(m.vertices.len(), 6);
        assert_eq!(m.indices.len(), 2 * 2 * 3);
    }
}
