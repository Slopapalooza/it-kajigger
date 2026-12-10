//! Pixel images for the tile: the QR code and the provider logo. Pure Rust; `credential.rs` turns the pixels into
//! a GDI bitmap.
//!
//! LogonUI shows the tile's image as a square picture of 192 x 192 logical pixels (Windows 11 24H2, lab-tested;
//! account pictures are cropped to a circle, a provider's own tile picture is not). The QR code with its quiet zone
//! fills as much of that square as whole-pixel modules allow, centered on an all-white canvas, so the code is as
//! large as LogonUI lets it be and stays crisp.

use qrcodegen::{QrCode, QrCodeEcc};

/// Quiet zone around the code, in modules (the QR standard asks for 4).
pub const QUIET_ZONE: i32 = 4;
/// Share of the canvas side the code (with quiet zone) may use.
const USE_PERMILLE: u32 = 1000;
/// Smallest pixel size of one module.
const MIN_MODULE_PX: u32 = 2;
/// The tile picture's size in logical pixels; the canvas is this times the display scale.
pub const TILE_LOGICAL_PX: u32 = 192;
/// Upper bound on the canvas, in pixels.
pub const MAX_CANVAS_PX: u32 = 1024;

const WHITE: u32 = 0xFFFF_FFFF;
const BLACK: u32 = 0xFF00_0000;
const LOGO_BACK: u32 = 0xFF1F_4E8C;

/// A top-down 32-bit image, one `0xAARRGGBB` value per pixel (the memory layout of a 32-bit DIB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub side: u32,
    pub pixels: Vec<u32>,
}

impl Image {
    fn filled(side: u32, color: u32) -> Image {
        Image {
            side,
            pixels: vec![color; (side * side) as usize],
        }
    }

    fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, color: u32) {
        for row in y..(y + h).min(self.side) {
            let start = (row * self.side + x) as usize;
            let end = (row * self.side + (x + w).min(self.side)) as usize;
            self.pixels[start..end].fill(color);
        }
    }

    #[cfg(test)]
    pub fn at(&self, x: u32, y: u32) -> u32 {
        self.pixels[(y * self.side + x) as usize]
    }
}

/// Encodes `text` with error correction level M (the encoder raises it when that costs no extra size).
pub fn encode(text: &str) -> Option<QrCode> {
    QrCode::encode_text(text, QrCodeEcc::Medium).ok()
}

/// Canvas side for a display scale of `dpi` (96 = 100%).
pub fn canvas_for_dpi(dpi: u32) -> u32 {
    let dpi = if dpi == 0 { 96 } else { dpi };
    (TILE_LOGICAL_PX.saturating_mul(dpi) / 96).clamp(TILE_LOGICAL_PX, MAX_CANVAS_PX)
}

/// Where the code sits on the canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub side: u32,
    /// Pixels per module.
    pub scale: u32,
    /// Top-left pixel of the quiet zone.
    pub origin: u32,
    /// Modules per side including the quiet zone.
    pub modules: u32,
}

pub fn layout(qr_size: i32, canvas: u32) -> Layout {
    let modules = (qr_size + 2 * QUIET_ZONE) as u32;
    let mut side = canvas.max(1);
    let mut scale = side * USE_PERMILLE / 1000 / modules;
    if scale < MIN_MODULE_PX {
        scale = MIN_MODULE_PX;
        side = (modules * scale * 1000).div_ceil(USE_PERMILLE);
    }
    let origin = (side - modules * scale) / 2;
    Layout {
        side,
        scale,
        origin,
        modules,
    }
}

/// Renders `text` as a QR code on a white square canvas of about `canvas` pixels.
pub fn render_qr(text: &str, canvas: u32) -> Option<Image> {
    let qr = encode(text)?;
    let l = layout(qr.size(), canvas);
    let mut img = Image::filled(l.side, WHITE);
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                let px = l.origin + (x + QUIET_ZONE) as u32 * l.scale;
                let py = l.origin + (y + QUIET_ZONE) as u32 * l.scale;
                img.fill_rect(px, py, l.scale, l.scale, BLACK);
            }
        }
    }
    Some(img)
}

/// The provider's logo before a code is shown: three white finder squares on blue, a hint of a QR code.
pub fn render_logo(canvas: u32) -> Image {
    let side = canvas.max(32);
    let mut img = Image::filled(side, LOGO_BACK);
    let unit = side / 16;
    let finder = |img: &mut Image, x: u32, y: u32| {
        img.fill_rect(x, y, 7 * unit, 7 * unit, WHITE);
        img.fill_rect(x + unit, y + unit, 5 * unit, 5 * unit, LOGO_BACK);
        img.fill_rect(x + 2 * unit, y + 2 * unit, 3 * unit, 3 * unit, WHITE);
    };
    let (a, b) = (unit, 8 * unit);
    finder(&mut img, a, a);
    finder(&mut img, b, a);
    finder(&mut img, a, b);
    img.fill_rect(b + 2 * unit, b + 2 * unit, 3 * unit, 3 * unit, WHITE);
    img
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://rmm.example.com/jit/qr/3f0c1d2e-aaaa-4bbb-8ccc-0123456789ab";

    #[test]
    fn error_correction_is_at_least_medium() {
        let qr = encode(URL).unwrap();
        assert!(qr.error_correction_level() >= QrCodeEcc::Medium);
    }

    #[test]
    fn every_module_is_a_uniform_whole_pixel_block_matching_the_code() {
        let qr = encode(URL).unwrap();
        for canvas in [192, 288, 384, 576] {
            let img = render_qr(URL, canvas).unwrap();
            let l = layout(qr.size(), canvas);
            assert_eq!(img.side, l.side);
            assert!(l.scale >= MIN_MODULE_PX);
            for my in 0..qr.size() {
                for mx in 0..qr.size() {
                    let want = if qr.get_module(mx, my) { BLACK } else { WHITE };
                    let x0 = l.origin + (mx + QUIET_ZONE) as u32 * l.scale;
                    let y0 = l.origin + (my + QUIET_ZONE) as u32 * l.scale;
                    for dy in 0..l.scale {
                        for dx in 0..l.scale {
                            assert_eq!(img.at(x0 + dx, y0 + dy), want, "canvas {canvas} module {mx},{my}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn quiet_zone_and_margins_are_white() {
        let qr = encode(URL).unwrap();
        let img = render_qr(URL, 384).unwrap();
        let l = layout(qr.size(), 384);
        let code_start = l.origin + QUIET_ZONE as u32 * l.scale;
        let code_end = code_start + qr.size() as u32 * l.scale;
        for y in 0..img.side {
            for x in 0..img.side {
                let inside = (code_start..code_end).contains(&x) && (code_start..code_end).contains(&y);
                if !inside {
                    assert_eq!(img.at(x, y), WHITE, "pixel {x},{y} outside the code must be white");
                }
            }
        }
        // The top-left finder pattern starts exactly where the code starts.
        assert_eq!(img.at(code_start, code_start), BLACK);
        assert_eq!(img.at(code_start - 1, code_start), WHITE);
    }

    #[test]
    fn the_code_fills_the_tile_picture_with_whole_pixel_modules() {
        let qr = encode(URL).unwrap();
        for canvas in [192, 288, 384, 1024] {
            let l = layout(qr.size(), canvas);
            assert_eq!(l.side, canvas, "the canvas keeps LogonUI's size, so it is not rescaled");
            assert!(l.origin + l.modules * l.scale <= l.side);
            // No larger whole-pixel module would still fit.
            assert!(
                l.modules * (l.scale + 1) > l.side,
                "canvas {canvas}: scale {} is not the largest",
                l.scale
            );
        }
        // At 100% scaling a typical approval address gets 4-pixel modules (2 with the old circle inset).
        assert!(layout(qr.size(), 192).scale >= 4);
    }

    #[test]
    fn small_canvases_grow_to_keep_two_pixel_modules() {
        let qr = encode(URL).unwrap();
        let l = layout(qr.size(), 40);
        assert_eq!(l.scale, MIN_MODULE_PX);
        assert!(l.side > 40);
    }

    #[test]
    fn dpi_scaling_is_bounded() {
        assert_eq!(canvas_for_dpi(96), 192);
        assert_eq!(canvas_for_dpi(192), 384);
        assert_eq!(canvas_for_dpi(0), 192);
        assert_eq!(canvas_for_dpi(10_000), MAX_CANVAS_PX);
    }

    #[test]
    fn text_too_long_for_any_version_is_refused() {
        assert!(render_qr(&"x".repeat(5000), 192).is_none());
    }

    #[test]
    fn logo_is_opaque() {
        let img = render_logo(192);
        assert_eq!(img.pixels.len(), (img.side * img.side) as usize);
        assert!(img.pixels.iter().all(|p| p >> 24 == 0xFF));
    }
}
