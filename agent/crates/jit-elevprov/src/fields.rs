//! The tile's fields (section 3.4): its picture and title, the broker's status and detail lines, and the reason
//! field. The provider has no wording of its own beyond its title and the reason field's label.

use windows::core::GUID;
use windows::Win32::Graphics::Gdi::{CreateDIBSection, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP};
use windows::Win32::UI::Shell::{
    CPFG_CREDENTIAL_PROVIDER_LABEL, CPFG_CREDENTIAL_PROVIDER_LOGO, CPFT_EDIT_TEXT, CPFT_LARGE_TEXT, CPFT_SMALL_TEXT,
    CPFT_SUBMIT_BUTTON, CPFT_TILE_IMAGE, CREDENTIAL_PROVIDER_FIELD_TYPE,
};

pub const FID_IMAGE: u32 = 0;
pub const FID_LABEL: u32 = 1;
pub const FID_TITLE: u32 = 2;
pub const FID_STATUS: u32 = 3;
pub const FID_DETAIL: u32 = 4;
pub const FID_REASON: u32 = 5;
pub const FID_SUBMIT: u32 = 6;
pub const FIELD_COUNT: u32 = 7;

/// The tile's title (contract section 11.1).
pub const TITLE: &str = "Request access from IT";
/// The reason field's label.
pub const REASON_LABEL: &str = "Reason";

/// The descriptor of field `fid`: type, field-type GUID, label.
pub fn descriptor(fid: u32) -> Option<(CREDENTIAL_PROVIDER_FIELD_TYPE, GUID, &'static str)> {
    Some(match fid {
        FID_IMAGE => (CPFT_TILE_IMAGE, CPFG_CREDENTIAL_PROVIDER_LOGO, TITLE),
        FID_LABEL => (CPFT_SMALL_TEXT, CPFG_CREDENTIAL_PROVIDER_LABEL, TITLE),
        FID_TITLE => (CPFT_LARGE_TEXT, GUID::zeroed(), TITLE),
        FID_STATUS => (CPFT_SMALL_TEXT, GUID::zeroed(), "Status"),
        FID_DETAIL => (CPFT_SMALL_TEXT, GUID::zeroed(), "Detail"),
        FID_REASON => (CPFT_EDIT_TEXT, GUID::zeroed(), REASON_LABEL),
        FID_SUBMIT => (CPFT_SUBMIT_BUTTON, GUID::zeroed(), "Submit"),
        _ => return None,
    })
}

/// The tile's picture: a violet square with a white ring, drawn in code (no resources). A new 32-bit top-down DIB
/// section; the caller (the prompt) owns it.
pub fn tile_bitmap() -> Option<HBITMAP> {
    const SIDE: i32 = 128;
    const VIOLET: u32 = 0xFF6D_28D9;
    const WHITE: u32 = 0xFFFF_FFFF;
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
