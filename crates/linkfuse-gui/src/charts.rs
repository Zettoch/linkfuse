//! Speed graphs over the last two minutes.
//!
//! The overview's graph stacks each link's download in the link's colour, so the bands add up to
//! the combined speed (the links "fusing"); the combined upload is a line over them. Each link
//! card has a small one. Both scroll smoothly between the half-second samples.

use crate::history::{Rate, SAMPLES, SAMPLE_EVERY};
use crate::theme::*;
use eframe::egui::{self, Align2, Color32, CornerRadius, Mesh, Pos2, Rect, Sense, Shape, Stroke, StrokeKind, Ui, pos2, vec2};
use linkfuse_engine::format::human_rate;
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
    fn bands_are_two_triangles_per_step() {
        let top = [pos2(0.0, 0.0), pos2(1.0, 0.0), pos2(2.0, 0.0)];
        let bottom = [pos2(0.0, 1.0), pos2(1.0, 1.0), pos2(2.0, 1.0)];
        let m = band(&top, &bottom, CYAN, 0.5, 0.1);
        assert_eq!(m.vertices.len(), 6);
        assert_eq!(m.indices.len(), 2 * 2 * 3);
    }
}
