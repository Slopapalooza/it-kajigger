//! Screen capture with GDI: all monitors (the virtual screen) in one image.

use std::ffi::c_void;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, GetDC, ReleaseDC, SelectObject,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, HDC, SRCCOPY,
};
use windows_sys::Win32::Storage::Xps::PrintWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetClientRect, GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

use crate::image::Bitmap;

/// Largest capture the helper will hold in memory (about 16K x 8K pixels).
const MAX_PIXELS: i64 = 134_217_728;

/// A 32-bit top-down bitmap header.
pub fn bitmap_info(width: i32, height: i32) -> BITMAPINFO {
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: BITMAPINFO = unsafe { std::mem::zeroed() };
    info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    info.bmiHeader.biWidth = width;
    // A negative height means the first row is the top row.
    info.bmiHeader.biHeight = -height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    info
}

/// Runs `draw` against a memory bitmap of the given size and returns its pixels.
fn render(width: i32, height: i32, reference: HDC, draw: impl FnOnce(HDC) -> bool) -> Option<Bitmap> {
    if width <= 0 || height <= 0 || i64::from(width) * i64::from(height) > MAX_PIXELS {
        return None;
    }
    let info = bitmap_info(width, height);
    let mut bits: *mut c_void = null_mut();
    // SAFETY: every GDI object created here is released before returning; the
    // pixel pointer stays valid until the bitmap is deleted, and the copy
    // reads exactly width * height * 4 bytes of it.
    unsafe {
        let memory = CreateCompatibleDC(reference);
        if memory.is_null() {
            return None;
        }
        let bitmap = CreateDIBSection(reference, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if bitmap.is_null() || bits.is_null() {
            DeleteDC(memory);
            return None;
        }
        let previous = SelectObject(memory, bitmap);
        let ok = draw(memory);
        // GDI may still hold the copy in its batch; the section's memory is
        // complete only after a flush.
        GdiFlush();
        let result = if ok {
            let len = (width as usize) * (height as usize) * 4;
            let pixels = std::slice::from_raw_parts(bits as *const u8, len).to_vec();
            Bitmap::new(width as u32, height as u32, pixels)
        } else {
            None
        };
        SelectObject(memory, previous);
        DeleteObject(bitmap);
        DeleteDC(memory);
        result
    }
}

/// Captures every monitor. Returns `None` when the screen cannot be read
/// (for example on the secure desktop).
pub fn capture_all_monitors() -> Option<Bitmap> {
    // SAFETY: plain metric queries and a screen device context that is
    // released below.
    unsafe {
        let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        let screen = GetDC(null_mut());
        if screen.is_null() {
            return None;
        }
        let bitmap = render(width, height, screen, |memory| {
            BitBlt(memory, 0, 0, width, height, screen, x, y, SRCCOPY | CAPTUREBLT) != 0
        });
        ReleaseDC(null_mut(), screen);
        bitmap
    }
}

/// Renders one of this program's own windows into a bitmap (development self-test).
pub fn snapshot_window(hwnd: HWND) -> Option<Bitmap> {
    // SAFETY: the window handle belongs to this thread; the device context is
    // released below.
    unsafe {
        let mut rect = std::mem::zeroed();
        if GetClientRect(hwnd, &mut rect) == 0 {
            return None;
        }
        let (width, height) = (rect.right - rect.left, rect.bottom - rect.top);
        let window_dc = GetDC(hwnd);
        if window_dc.is_null() {
            return None;
        }
        // PW_CLIENTONLY (1) | PW_RENDERFULLCONTENT (2).
        let bitmap = render(width, height, window_dc, |memory| PrintWindow(hwnd, memory, 3) != 0);
        ReleaseDC(hwnd, window_dc);
        bitmap
    }
}
