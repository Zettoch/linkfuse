//! The LinkFuse mark and icons, drawn from one set of numbers.
//!
//! **The mark:** two strands, two internet links, bend toward each other and carry on side by side
//! as one band twice as thick (the combined connection), which ends in a round tip. It is defined
//! once, on a 24 × 24 grid ([`GRID`]), and drawn from those numbers both as anti-aliased pixels at
//! any size ([`mark_rgba`], [`app_rgba`]) and as SVG ([`mark_svg`], [`app_svg`]).
//!
//! The window and tray icons are drawn at run time, at the size and in the colours needed (the
//! tray icon follows the taskbar's light or dark theme, see [`palette`]). The files in
//! `assets/icons` are written from this crate by `linkfuse-icongen`, and `assets/icons/linkfuse.ico`
//! is built into the .exe files by their build scripts (see [`res`]).
#![forbid(unsafe_code)]

pub mod ico;
pub mod res;

/// An sRGB colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    /// From `0xRRGGBB`.
    pub const fn hex(v: u32) -> Self {
        Self(((v >> 16) & 0xFF) as u8, ((v >> 8) & 0xFF) as u8, (v & 0xFF) as u8)
    }

    /// `#RRGGBB`.
    pub fn css(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.0, self.1, self.2)
    }

    fn f(self) -> [f32; 3] {
        [f32::from(self.0), f32::from(self.1), f32::from(self.2)]
    }
}

/// LinkFuse's colours.
pub mod palette {
    use super::Rgb;

    /// The app tile: a deep ink gradient, top to bottom.
    pub const INK: Rgb = Rgb::hex(0x17213B);
    pub const INK_DEEP: Rgb = Rgb::hex(0x0A0F1C);
    /// The upper strand (one link)…
    pub const CYAN: Rgb = Rgb::hex(0x2CD4F2);
    /// …the lower strand (the other link), also LinkFuse's "running" colour…
    pub const GREEN: Rgb = Rgb::hex(0x3BE38B);
    /// …and the band they fuse into.
    pub const MINT: Rgb = Rgb::hex(0xC4FFE6);

    /// One colour for a dark taskbar and one for a light taskbar.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Themed {
        pub dark: Rgb,
        pub light: Rgb,
    }

    impl Themed {
        pub fn on(self, light_taskbar: bool) -> Rgb {
            if light_taskbar { self.light } else { self.dark }
        }
    }

    /// Tray icon colours. Each has a contrast of at least 3.5:1 with Windows 11's taskbar in its
    /// theme (#202020 dark, #F3F3F3 light, and their lighter hover shades), so the icon stays
    /// readable at 16 pixels.
    pub const TRAY_RUNNING: Themed = Themed { dark: GREEN, light: Rgb::hex(0x138A43) };
    pub const TRAY_BUSY: Themed = Themed { dark: Rgb::hex(0xFFC14D), light: Rgb::hex(0xB45309) };
    pub const TRAY_STOPPED: Themed = Themed { dark: Rgb::hex(0xF2F4F7), light: Rgb::hex(0x4B5563) };
}

use palette::{CYAN, GREEN, INK, INK_DEEP, MINT};

/// The mark's design grid: 24 × 24 units, like Windows' own icons (one unit is two thirds of a
/// pixel at 16 px, one pixel at 24 px).
pub const GRID: f32 = 24.0;

/// Width of each strand; the band they form is twice as wide.
const W: f32 = 3.0;
/// Centre of the strands' round starts… (Every horizontal edge lies on a whole pixel at 16, 24, 32
/// and 48 px: the tray icon at 100%, 150%, 200% and 300% display scale.)
const START_X: f32 = 4.5;
const START_Y: f32 = 4.5;
/// …where they have come together…
const MERGE_X: f32 = 13.5;
/// …and the centre of the band's round tip (radius `W`).
const TIP_X: f32 = 18.0;
const MID_Y: f32 = GRID / 2.0;

/// The upper strand's S-curve (cubic Bézier), from its start to where it meets the lower strand;
/// from there it runs straight on to `TIP_X`. The lower strand is its mirror image.
fn upper_curve() -> [(f32, f32); 4] {
    let end_y = MID_Y - W / 2.0;
    let cx = (START_X + MERGE_X) / 2.0;
    [(START_X, START_Y), (cx, START_Y), (cx, end_y), (MERGE_X, end_y)]
}

/// The app icon's colours fade from the two link colours to the fused one between these grid x
/// positions.
const FUSE_FROM: f32 = 9.0;
const FUSE_TO: f32 = 19.0;
/// A soft glow behind the place where the strands meet: centre (grid x), radius (share of the
/// tile) and strength.
const GLOW_X: f32 = 14.0;
const GLOW_RADIUS: f32 = 0.6;
const GLOW_ALPHA: f32 = 0.26;

/// Colour of the app icon's mark at a grid position: the upper strand starts cyan, the lower one
/// green, and both turn mint toward the tip.
fn mark_colour(x: f32, y: f32) -> [f32; 3] {
    let t = ((x - FUSE_FROM) / (FUSE_TO - FUSE_FROM)).clamp(0.0, 1.0);
    mix(if y < MID_Y { CYAN.f() } else { GREEN.f() }, MINT.f(), t)
}

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]
}

fn cubic(c: [(f32, f32); 4], t: f32) -> (f32, f32) {
    let u = 1.0 - t;
    let (a, b, cc, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
    (a * c[0].0 + b * c[1].0 + cc * c[2].0 + d * c[3].0, a * c[0].1 + b * c[1].1 + cc * c[2].1 + d * c[3].1)
}

/// The mark as distances, for drawing pixels.
struct Shape {
    /// Centre lines of the two strands (the curve as short straight pieces, then the straight run).
    upper: Vec<(f32, f32)>,
    lower: Vec<(f32, f32)>,
    /// Bounding boxes of those lines (min x, min y, max x, max y), to skip far-away strands.
    upper_box: [f32; 4],
    lower_box: [f32; 4],
}

/// Straight pieces per curve: well under a hundredth of a unit from the true curve.
const CURVE_PIECES: usize = 64;

impl Shape {
    fn new() -> Self {
        let mut upper: Vec<(f32, f32)> =
            (0..=CURVE_PIECES).map(|i| cubic(upper_curve(), i as f32 / CURVE_PIECES as f32)).collect();
        upper.push((TIP_X, MID_Y - W / 2.0));
        let lower: Vec<(f32, f32)> = upper.iter().map(|&(x, y)| (x, GRID - y)).collect();
        let bounds = |line: &[(f32, f32)]| {
            line.iter().fold([f32::MAX, f32::MAX, f32::MIN, f32::MIN], |b, &(x, y)| {
                [b[0].min(x), b[1].min(y), b[2].max(x), b[3].max(y)]
            })
        };
        Self { upper_box: bounds(&upper), lower_box: bounds(&lower), upper, lower }
    }

    /// Signed distance from a grid position to the mark's edge, in grid units (negative inside).
    fn distance(&self, x: f32, y: f32) -> f32 {
        // The band: a rectangle from where the strands lie side by side, with a round tip.
        let rect = box_distance(x, y, [MERGE_X + 0.5, MID_Y - W, TIP_X, MID_Y + W]);
        let tip = (x - TIP_X).hypot(y - MID_Y) - W;
        let mut d = rect.min(tip);
        for (line, bounds) in [(&self.upper, &self.upper_box), (&self.lower, &self.lower_box)] {
            // A strand can't be nearer than its bounding box.
            if outside_distance(x, y, bounds) - W / 2.0 < d {
                d = d.min(line_distance(x, y, line) - W / 2.0);
            }
        }
        d
    }
}

/// Distance from a point to a line made of straight pieces.
fn line_distance(x: f32, y: f32, line: &[(f32, f32)]) -> f32 {
    line.windows(2)
        .map(|w| {
            let ((ax, ay), (bx, by)) = (w[0], w[1]);
            let (dx, dy) = (bx - ax, by - ay);
            let len2 = dx * dx + dy * dy;
            let t = if len2 > 0.0 { (((x - ax) * dx + (y - ay) * dy) / len2).clamp(0.0, 1.0) } else { 0.0 };
            (x - ax - t * dx).hypot(y - ay - t * dy)
        })
        .fold(f32::INFINITY, f32::min)
}

/// Signed distance to an axis-aligned box `[x0, y0, x1, y1]` (negative inside).
fn box_distance(x: f32, y: f32, b: [f32; 4]) -> f32 {
    rounded_box_distance(x, y, b, 0.0)
}

/// Signed distance to a box with rounded corners of radius `r`.
fn rounded_box_distance(x: f32, y: f32, b: [f32; 4], r: f32) -> f32 {
    let (cx, cy) = ((b[0] + b[2]) / 2.0, (b[1] + b[3]) / 2.0);
    let (hx, hy) = ((b[2] - b[0]) / 2.0 - r, (b[3] - b[1]) / 2.0 - r);
    let (qx, qy) = ((x - cx).abs() - hx, (y - cy).abs() - hy);
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

/// Distance from a point to a box (0 inside it).
fn outside_distance(x: f32, y: f32, b: &[f32; 4]) -> f32 {
    let dx = (b[0] - x).max(x - b[2]).max(0.0);
    let dy = (b[1] - y).max(y - b[3]).max(0.0);
    dx.hypot(dy)
}

/// How much of a pixel an edge at signed distance `d` (pixels, from the pixel's centre) covers.
fn coverage(d: f32) -> f32 {
    (0.5 - d).clamp(0.0, 1.0)
}

fn byte(v: f32) -> u8 {
    v.round().clamp(0.0, 255.0) as u8
}

/// The mark alone, in one colour, on a transparent background: `size` × `size` pixels, RGBA
/// (straight alpha), rows top to bottom. This is the tray icon.
pub fn mark_rgba(size: u32, colour: Rgb) -> Vec<u8> {
    let shape = Shape::new();
    let scale = size as f32 / GRID; // pixels per grid unit
    let mut out = Vec::with_capacity(size as usize * size as usize * 4);
    for py in 0..size {
        for px in 0..size {
            let (x, y) = ((px as f32 + 0.5) / scale, (py as f32 + 0.5) / scale);
            let a = coverage(shape.distance(x, y) * scale);
            // Transparent pixels keep the colour too, so scaling the icon can't darken its edges.
            out.extend_from_slice(&[colour.0, colour.1, colour.2, byte(a * 255.0)]);
        }
    }
    out
}

/// Where things go in the app icon at a given size.
#[derive(Debug, Clone, Copy)]
struct AppLayout {
    /// The tile: from `inset` to `size - inset` both ways, corners of radius `radius`.
    inset: f32,
    radius: f32,
    /// Pixels per grid unit for the mark, and where the grid's origin lands.
    scale: f32,
    origin: f32,
}

impl AppLayout {
    fn new(size: f32) -> Self {
        let inset = size / 32.0;
        let tile = size - 2.0 * inset;
        // Small icons show the mark larger, so its strands stay about 2 px wide.
        let share = if size <= 24.0 { 0.92 } else { 0.8 };
        let scale = share * size / GRID;
        Self { inset, radius: tile * 0.225, scale, origin: size / 2.0 - MID_Y * scale }
    }

    fn tile(&self, size: f32) -> [f32; 4] {
        [self.inset, self.inset, size - self.inset, size - self.inset]
    }
}

/// The app icon: the mark in its colours on a dark rounded tile, `size` × `size` pixels, RGBA
/// (straight alpha). Used for the window, and (via `assets/icons`) for the .exe files.
pub fn app_rgba(size: u32) -> Vec<u8> {
    let shape = Shape::new();
    let n = size as f32;
    let l = AppLayout::new(n);
    let tile = l.tile(n);
    let glow = (l.origin + GLOW_X * l.scale, l.origin + MID_Y * l.scale, GLOW_RADIUS * (tile[2] - tile[0]));
    let mut out = Vec::with_capacity(size as usize * size as usize * 4);
    for py in 0..size {
        for px in 0..size {
            let (x, y) = (px as f32 + 0.5, py as f32 + 0.5);
            let alpha = coverage(rounded_box_distance(x, y, tile, l.radius));
            let mut c = mix(INK.f(), INK_DEEP.f(), ((y - tile[1]) / (tile[3] - tile[1])).clamp(0.0, 1.0));
            let g = 1.0 - (x - glow.0).hypot(y - glow.1) / glow.2;
            if g > 0.0 {
                c = mix(c, GREEN.f(), GLOW_ALPHA * g);
            }
            let (gx, gy) = ((x - l.origin) / l.scale, (y - l.origin) / l.scale);
            let m = coverage(shape.distance(gx, gy) * l.scale);
            if m > 0.0 {
                c = mix(c, mark_colour(gx, gy), m);
            }
            out.extend_from_slice(&[byte(c[0]), byte(c[1]), byte(c[2]), byte(alpha * 255.0)]);
        }
    }
    out
}

/// A number for SVG: at most 4 decimals, no trailing zeros.
fn num(v: f32) -> String {
    let s = format!("{v:.4}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" { "0".into() } else { s.to_string() }
}

/// SVG path data of the two strands' centre lines (drawn with a stroke of width `W`).
fn strands_path() -> String {
    let path = |c: [(f32, f32); 4], flip: bool| {
        let y = |v: f32| num(if flip { GRID - v } else { v });
        format!(
            "M{} {}C{} {} {} {} {} {}H{}",
            num(c[0].0),
            y(c[0].1),
            num(c[1].0),
            y(c[1].1),
            num(c[2].0),
            y(c[2].1),
            num(c[3].0),
            y(c[3].1),
            num(TIP_X)
        )
    };
    format!("{}{}", path(upper_curve(), false), path(upper_curve(), true))
}

/// SVG path data of the band (`upper_half`: only its upper half, for the two-colour app icon).
///
/// Its straight top and bottom edges sit half a unit inside the strands' edges, which draw those
/// edges: an SVG renderer anti-aliases each shape separately, so an edge drawn by two shapes
/// would look heavier. Together the shapes cover exactly the band.
fn band_path(upper_half: bool) -> String {
    let (x0, x1, tip) = (num(MERGE_X + 0.5), num(TIP_X), num(TIP_X + W));
    let (top, mid, bottom, r) = (num(MID_Y - W), num(MID_Y), num(MID_Y + W), num(W));
    let (inner_top, inner_bottom) = (num(MID_Y - W + 0.5), num(MID_Y + W - 0.5));
    if upper_half {
        format!("M{x0} {inner_top}H{x1}V{top}A{r} {r} 0 0 1 {tip} {mid}H{x0}Z")
    } else {
        format!("M{x0} {inner_top}H{x1}V{top}A{r} {r} 0 0 1 {x1} {bottom}V{inner_bottom}H{x0}Z")
    }
}

/// The mark alone in one colour, as a 24 × 24 SVG (the tray icon's artwork).
pub fn mark_svg(colour: Rgb) -> String {
    let c = colour.css();
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"24\" height=\"24\" viewBox=\"0 0 24 24\">\n\
         \x20 <path d=\"{band}\" fill=\"{c}\"/>\n\
         \x20 <path d=\"{strands}\" fill=\"none\" stroke=\"{c}\" stroke-width=\"{w}\" stroke-linecap=\"round\"/>\n\
         </svg>\n",
        band = band_path(false),
        strands = strands_path(),
        w = num(W),
    )
}

/// The app icon as a 512 × 512 SVG: the master artwork the PNG and ICO files are drawn from.
pub fn app_svg() -> String {
    let n = 512.0;
    let l = AppLayout::new(n);
    let t = l.tile(n);
    let (gx, gy, gr) = (l.origin + GLOW_X * l.scale, l.origin + MID_Y * l.scale, GLOW_RADIUS * (t[2] - t[0]));
    let fade = |id: &str, from: Rgb| {
        format!(
            "    <linearGradient id=\"{id}\" x1=\"{}\" y1=\"0\" x2=\"{}\" y2=\"0\" gradientUnits=\"userSpaceOnUse\">\
             <stop offset=\"0\" stop-color=\"{}\"/><stop offset=\"1\" stop-color=\"{}\"/></linearGradient>\n",
            num(FUSE_FROM),
            num(FUSE_TO),
            from.css(),
            MINT.css()
        )
    };
    let tile = format!(
        "x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\"",
        num(t[0]),
        num(t[1]),
        num(t[2] - t[0]),
        num(t[3] - t[1]),
        num(l.radius)
    );
    let strand = |d: String, id: &str| {
        format!(
            "    <path d=\"{d}\" fill=\"none\" stroke=\"url(#{id})\" stroke-width=\"{}\" stroke-linecap=\"round\"/>\n",
            num(W)
        )
    };
    let strands = strands_path();
    let (upper, lower) = strands.split_at(strands.rfind('M').unwrap_or(0));
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"512\" height=\"512\" viewBox=\"0 0 512 512\">\n\
         \x20 <title>LinkFuse</title>\n\
         \x20 <defs>\n\
         \x20   <linearGradient id=\"tile\" x1=\"0\" y1=\"{ty0}\" x2=\"0\" y2=\"{ty1}\" gradientUnits=\"userSpaceOnUse\">\
         <stop offset=\"0\" stop-color=\"{ink}\"/><stop offset=\"1\" stop-color=\"{deep}\"/></linearGradient>\n\
         \x20   <radialGradient id=\"glow\" cx=\"{gx}\" cy=\"{gy}\" r=\"{gr}\" gradientUnits=\"userSpaceOnUse\">\
         <stop offset=\"0\" stop-color=\"{green}\" stop-opacity=\"{ga}\"/><stop offset=\"1\" stop-color=\"{green}\" stop-opacity=\"0\"/></radialGradient>\n\
         {upper_fade}{lower_fade}\
         \x20 </defs>\n\
         \x20 <rect {tile} fill=\"url(#tile)\"/>\n\
         \x20 <rect {tile} fill=\"url(#glow)\"/>\n\
         \x20 <g transform=\"translate({o} {o}) scale({s})\">\n\
         \x20   <path d=\"{band}\" fill=\"url(#lower)\"/>\n\
         \x20   <path d=\"{band_upper}\" fill=\"url(#upper)\"/>\n\
         {upper_strand}{lower_strand}\
         \x20 </g>\n\
         </svg>\n",
        ty0 = num(t[1]),
        ty1 = num(t[3]),
        ink = INK.css(),
        deep = INK_DEEP.css(),
        gx = num(gx),
        gy = num(gy),
        gr = num(gr),
        green = GREEN.css(),
        ga = num(GLOW_ALPHA),
        upper_fade = fade("upper", CYAN),
        lower_fade = fade("lower", GREEN),
        o = num(l.origin),
        s = num(l.scale),
        band = band_path(false),
        band_upper = band_path(true),
        upper_strand = strand(upper.to_string(), "upper"),
        lower_strand = strand(lower.to_string(), "lower"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alpha_at(px: &[u8], size: u32, x: u32, y: u32) -> u8 {
        px[((y * size + x) * 4 + 3) as usize]
    }

    #[test]
    fn colours() {
        assert_eq!(Rgb::hex(0x3BE38B), Rgb(0x3B, 0xE3, 0x8B));
        assert_eq!(GREEN.css(), "#3BE38B");
        assert_eq!(palette::TRAY_STOPPED.on(true), palette::TRAY_STOPPED.light);
        assert_eq!(palette::TRAY_STOPPED.on(false), palette::TRAY_STOPPED.dark);
    }

    #[test]
    fn mark_is_centred_and_symmetric() {
        let size = 48;
        let px = mark_rgba(size, GREEN);
        assert_eq!(px.len(), (size * size * 4) as usize);
        for y in 0..size {
            for x in 0..size {
                assert_eq!(alpha_at(&px, size, x, y), alpha_at(&px, size, x, size - 1 - y), "mirror at {x},{y}");
            }
        }
        // Left of the strands' starts, right of the tip and above/below: empty.
        for (x, y) in [(2, 24), (45, 24), (24, 2), (24, 45)] {
            assert_eq!(alpha_at(&px, size, x, y), 0, "{x},{y}");
        }
        // Inside the band, a strand's start and the tip: solid.
        for (x, y) in [(32, 24), (10, 9), (40, 24)] {
            assert_eq!(alpha_at(&px, size, x, y), 255, "{x},{y}");
        }
        // Between the two strands, before they meet: empty.
        assert_eq!(alpha_at(&px, size, 10, 24), 0);
    }

    #[test]
    fn edges_fall_on_whole_pixels() {
        // At 24 px one grid unit is one pixel: a strand's start and the band have sharp edges.
        let px = mark_rgba(24, GREEN);
        for y in 3..6 {
            assert_eq!(alpha_at(&px, 24, 4, y), 255, "start row {y}");
        }
        assert_eq!(alpha_at(&px, 24, 4, 2), 0);
        assert_eq!(alpha_at(&px, 24, 4, 6), 0);
        for y in 9..15 {
            assert_eq!(alpha_at(&px, 24, 16, y), 255, "band row {y}");
        }
        assert_eq!(alpha_at(&px, 24, 16, 8), 0);
        assert_eq!(alpha_at(&px, 24, 16, 15), 0);
        // At 16 px (the tray at 100% display scale) the band is exactly rows 6 to 9.
        let px = mark_rgba(16, GREEN);
        for y in 6..10 {
            assert_eq!(alpha_at(&px, 16, 11, y), 255, "band row {y}");
        }
        assert_eq!(alpha_at(&px, 16, 11, 5), 0);
        assert_eq!(alpha_at(&px, 16, 11, 10), 0);
    }

    #[test]
    fn app_icon_has_round_corners_and_a_solid_tile() {
        for size in [16, 32, 256] {
            let px = app_rgba(size);
            assert_eq!(px.len(), (size * size * 4) as usize);
            assert_eq!(alpha_at(&px, size, 0, 0), 0, "corner, {size} px");
            assert_eq!(alpha_at(&px, size, size / 2, size / 2), 255);
            // The tile is inset by 1/32 of the icon; just inside its top edge it's solid.
            assert_eq!(alpha_at(&px, size, size / 2, size / 32 + 1), 255, "top edge inside the tile, {size} px");
            assert_eq!(alpha_at(&px, size, size / 2, 0), if size < 32 { 128 } else { 0 }, "edge, {size} px");
        }
        // The mark's band is mint toward the tip; the tile around it is dark.
        let size = 256;
        let px = app_rgba(size);
        let at = |x: u32, y: u32| &px[((y * size + x) * 4) as usize..][..3];
        let tip = at(200, 128);
        assert!(tip[1] > 200, "bright band near the tip: {tip:?}");
        let tile = at(128, 40);
        assert!(tile.iter().all(|&c| c < 80), "dark tile: {tile:?}");
    }

    #[test]
    fn svg_uses_the_same_geometry() {
        assert_eq!(strands_path(), "M4.5 4.5C9 4.5 9 10.5 13.5 10.5H18M4.5 19.5C9 19.5 9 13.5 13.5 13.5H18");
        assert_eq!(band_path(false), "M14 9.5H18V9A3 3 0 0 1 18 15V14.5H14Z");
        assert_eq!(band_path(true), "M14 9.5H18V9A3 3 0 0 1 21 12H14Z");
        let mark = mark_svg(GREEN);
        assert!(mark.starts_with("<svg ") && mark.trim_end().ends_with("</svg>"));
        assert!(mark.contains("stroke=\"#3BE38B\"") && mark.contains("stroke-width=\"3\""));
        let app = app_svg();
        for part in ["<title>LinkFuse</title>", "rx=\"108\"", "translate(51.2 51.2) scale(17.0667)", "url(#upper)", "url(#lower)"] {
            assert!(app.contains(part), "{part} missing:\n{app}");
        }
        assert_eq!(app.matches("<path").count(), 4);
    }

    #[test]
    fn numbers_for_svg() {
        assert_eq!(num(9.0), "9");
        assert_eq!(num(4.5), "4.5");
        assert_eq!(num(17.066_668), "17.0667");
        assert_eq!(num(-0.00001), "0");
    }
}
