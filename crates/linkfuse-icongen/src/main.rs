//! `linkfuse-icongen`: writes the icon files in `assets/icons` from `linkfuse-icon`.
//!
//! Run it after changing the design: `cargo run -p linkfuse-icongen`. A test checks that the
//! committed files are exactly what the code draws. `--preview <file.png>` also writes a contact
//! sheet: the app icon at every size on light and dark backgrounds, and the tray icons on a dark
//! and a light taskbar, plus enlarged 16 px versions.
#![forbid(unsafe_code)]

use linkfuse_icon::palette::{self, Themed};
use linkfuse_icon::{Rgb, app_rgba, app_svg, ico, mark_rgba, mark_svg};
use std::path::{Path, PathBuf};

/// Sizes of the app icon's PNG files.
const PNG_SIZES: [u32; 7] = [16, 32, 48, 64, 128, 256, 512];
/// Sizes in `linkfuse.ico`: Explorer, the taskbar and shortcuts pick the best one for each display
/// scale (100% to 300%).
const ICO_SIZES: [u32; 8] = [16, 20, 24, 32, 40, 48, 64, 256];
/// Tray icon states, as named in the files.
const TRAY: [(&str, Themed); 3] =
    [("running", palette::TRAY_RUNNING), ("busy", palette::TRAY_BUSY), ("stopped", palette::TRAY_STOPPED)];

fn assets_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/icons")
}

fn png(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, size, size);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::High);
    let mut w = enc.write_header().expect("PNG header");
    w.write_image_data(rgba).expect("PNG data");
    w.finish().expect("PNG end");
    out
}

/// Every generated file of `assets/icons`: (name, contents).
fn files() -> Vec<(String, Vec<u8>)> {
    let mut out = vec![
        ("linkfuse.svg".to_string(), app_svg().into_bytes()),
        ("linkfuse-mark.svg".to_string(), mark_svg(palette::GREEN).into_bytes()),
    ];
    for (state, colours) in TRAY {
        out.push((format!("tray-{state}-on-dark.svg"), mark_svg(colours.dark).into_bytes()));
        out.push((format!("tray-{state}-on-light.svg"), mark_svg(colours.light).into_bytes()));
    }
    for size in PNG_SIZES {
        out.push((format!("linkfuse-{size}.png"), png(size, &app_rgba(size))));
    }
    let images: Vec<ico::Image> = ICO_SIZES
        .iter()
        .map(|&size| {
            let rgba = app_rgba(size);
            ico::Image { size, data: if size >= 256 { png(size, &rgba) } else { ico::bmp(size, &rgba) } }
        })
        .collect();
    out.push(("linkfuse.ico".to_string(), ico::file(&images)));
    out
}

/// An RGBA canvas for the preview sheet.
struct Canvas {
    w: u32,
    h: u32,
    px: Vec<u8>,
}

impl Canvas {
    fn new(w: u32, h: u32, bg: Rgb) -> Self {
        let px = (0..w * h).flat_map(|_| [bg.0, bg.1, bg.2, 255]).collect();
        Self { w, h, px }
    }

    fn fill(&mut self, x0: u32, y0: u32, w: u32, h: u32, c: Rgb) {
        for y in y0..(y0 + h).min(self.h) {
            for x in x0..(x0 + w).min(self.w) {
                let i = ((y * self.w + x) * 4) as usize;
                self.px[i..i + 4].copy_from_slice(&[c.0, c.1, c.2, 255]);
            }
        }
    }

    /// Draw a square RGBA image at (x0, y0), each pixel as a `zoom` × `zoom` block.
    fn draw(&mut self, img: &[u8], size: u32, x0: u32, y0: u32, zoom: u32) {
        for y in 0..size * zoom {
            for x in 0..size * zoom {
                let (cx, cy) = (x0 + x, y0 + y);
                if cx >= self.w || cy >= self.h {
                    continue;
                }
                let s = (((y / zoom) * size + x / zoom) * 4) as usize;
                let d = ((cy * self.w + cx) * 4) as usize;
                let a = f32::from(img[s + 3]) / 255.0;
                for k in 0..3 {
                    let v = f32::from(img[s + k]) * a + f32::from(self.px[d + k]) * (1.0 - a);
                    self.px[d + k] = v.round() as u8;
                }
            }
        }
    }
}

fn preview(path: &Path) {
    let (dark, light) = (Rgb::hex(0x202020), Rgb::hex(0xF3F3F3));
    let mut c = Canvas::new(1180, 760, Rgb::hex(0x808080));
    let sizes = [16, 20, 24, 32, 48, 64, 128, 256];
    // App icon at every size, on a light and a dark background.
    for (row, bg) in [(0, light), (1, dark)] {
        let y0 = 10 + row * 290;
        c.fill(10, y0, 1160, 280, bg);
        let mut x = 20;
        for s in sizes {
            c.draw(&app_rgba(s), s, x, y0 + 10 + (256 - s) / 2, 1);
            x += s + 16;
        }
    }
    // Tray icons: each state at 16/20/24/32 px on a dark and a light taskbar, and enlarged 16 px.
    for (row, (bg, light_bar)) in [(dark, false), (light, true)].into_iter().enumerate() {
        let y0 = 600 + row as u32 * 76;
        c.fill(10, y0, 1160, 70, bg);
        let mut x = 20;
        for (_, colours) in TRAY {
            for s in [16, 20, 24, 32] {
                c.draw(&mark_rgba(s, colours.on(light_bar)), s, x, y0 + 35 - s / 2, 1);
                x += s + 10;
            }
            c.draw(&mark_rgba(16, colours.on(light_bar)), 16, x, y0 + 3, 4);
            x += 64 + 30;
        }
        c.draw(&app_rgba(16), 16, x, y0 + 3, 4);
    }
    std::fs::write(path, png_any(c.w, c.h, &c.px)).expect("writing the preview");
    println!("preview: {}", path.display());
}

fn png_any(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut wr = enc.write_header().expect("PNG header");
    wr.write_image_data(rgba).expect("PNG data");
    wr.finish().expect("PNG end");
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(i) = args.iter().position(|a| a == "--preview") {
        let path = args.get(i + 1).expect("--preview needs a file name");
        preview(Path::new(path));
        return;
    }
    let dir = assets_dir();
    std::fs::create_dir_all(&dir).expect("creating assets/icons");
    for (name, bytes) in files() {
        std::fs::write(dir.join(&name), &bytes).unwrap_or_else(|e| panic!("writing {name}: {e}"));
        println!("{name:28} {:>7} bytes", bytes.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed icon files must be what the code draws (run `cargo run -p linkfuse-icongen`
    /// after changing the design), and nothing else may sit next to them.
    #[test]
    fn committed_icon_files_are_up_to_date() {
        let dir = assets_dir();
        let wanted = files();
        for (name, bytes) in &wanted {
            let have = std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("assets/icons/{name}: {e}"));
            assert!(&have == bytes, "assets/icons/{name} is out of date: run `cargo run -p linkfuse-icongen`");
        }
        for entry in std::fs::read_dir(&dir).expect("assets/icons") {
            let name = entry.expect("entry").file_name().to_string_lossy().to_string();
            assert!(
                name == "README.md" || wanted.iter().any(|(n, _)| *n == name),
                "assets/icons/{name} isn't made by linkfuse-icongen"
            );
        }
    }

    #[test]
    fn the_ico_holds_every_size_and_valid_images() {
        let (_, ico_file) = files().into_iter().find(|(n, _)| n == "linkfuse.ico").expect("ico");
        let entries = ico::entries(&ico_file).expect("valid ico");
        let sizes: Vec<u32> = entries.iter().map(|e| if e.width == 0 { 256 } else { u32::from(e.width) }).collect();
        assert_eq!(sizes, ICO_SIZES);
        for e in &entries {
            if e.width == 0 {
                assert!(e.data.starts_with(b"\x89PNG\r\n\x1a\n"), "256 px is PNG");
            } else {
                assert_eq!(&e.data[..4], &40u32.to_le_bytes(), "smaller ones are BMP");
            }
        }
    }
}
