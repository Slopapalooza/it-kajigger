//! The tile's picture: a plain violet square with a white ring, drawn in code (no resources).

use windows::Win32::Graphics::Gdi::{CreateDIBSection, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP};

const SIDE: i32 = 128;
const VIOLET: u32 = 0xFF6D_28D9;
const WHITE: u32 = 0xFFFF_FFFF;

/// A new 32-bit top-down DIB section; the caller (the dialog) owns it.
pub fn tile_bitmap() -> Option<HBITMAP> {
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: SIDE,
            biHeight: -SIDE,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut bits = std::ptr::null_mut();
    // SAFETY: `bmi` describes a top-down 32-bit image; `bits` receives its pixel memory.
    let bmp = unsafe { CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0) }.ok()?;
    if bits.is_null() {
        return None;
    }
    let n = (SIDE * SIDE) as usize;
    // SAFETY: the DIB section holds SIDE * SIDE 32-bit pixels.
    let px = unsafe { std::slice::from_raw_parts_mut(bits as *mut u32, n) };
    let c = (SIDE as f32 - 1.0) / 2.0;
    for y in 0..SIDE {
        for x in 0..SIDE {
            let d = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt();
            px[(y * SIDE + x) as usize] = if (30.0..42.0).contains(&d) { WHITE } else { VIOLET };
        }
    }
    Some(bmp)
}
