//! Desktop previews (protocol section 13): the limits the agent and the tray helper share, and a small reader for
//! the size of the JPEG the helper produces.
//!
//! The service runs in session 0 and cannot see anyone's screen, so it starts `itkj-tray.exe --desktop-preview` in
//! the console session with the signed-in user's token. The helper captures every monitor, scales the picture
//! down, encodes it as JPEG, writes it to its standard output (a pipe the service holds), and exits. Nothing is
//! written to disk on the device.

/// Command-line switch that makes `itkj-tray.exe` capture one preview to standard output and exit.
pub const TRAY_PREVIEW_ARG: &str = "--desktop-preview";

/// The picture is scaled down to fit inside this box: a 1920 x 1080 screen becomes 1280 x 720, and several monitors
/// side by side stay at most 1920 wide. It is never scaled up.
pub const MAX_WIDTH: u32 = 1920;
pub const MAX_HEIGHT: u32 = 720;
/// JPEG quality the helper starts with (1 to 100). It goes lower only when the picture would be too large.
pub const QUALITY: u8 = 70;
/// Largest preview the agent sends and the server accepts (the JPEG itself, before base64).
pub const MAX_BYTES: usize = 1024 * 1024;

/// Bounds of `desktop_preview.interval_minutes`.
pub const MIN_INTERVAL_MINUTES: u64 = 2;
pub const MAX_INTERVAL_MINUTES: u64 = 60;
pub const DEFAULT_INTERVAL_MINUTES: u64 = 5;

/// Exit codes of `itkj-tray.exe --desktop-preview`.
pub mod exit {
    /// The JPEG is on standard output.
    pub const OK: i32 = 0;
    /// The arguments were not understood.
    pub const USAGE: i32 = 2;
    /// The screen the user sees is not their desktop: the session is locked, or the sign-in screen or a UAC prompt
    /// is showing. Nothing was captured.
    pub const LOCKED: i32 = 3;
    /// The screen could not be read.
    pub const CAPTURE_FAILED: i32 = 4;
    /// The picture could not be encoded small enough.
    pub const ENCODE_FAILED: i32 = 5;
}

/// Width and height from a JPEG's frame header. `None` when `bytes` does not start like a JPEG or no frame header
/// comes before the first scan.
pub fn jpeg_size(bytes: &[u8]) -> Option<(u16, u16)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut at = 2usize;
    loop {
        // Markers may be preceded by any number of 0xFF fill bytes.
        if *bytes.get(at)? != 0xFF {
            return None;
        }
        while *bytes.get(at)? == 0xFF {
            at += 1;
        }
        let marker = *bytes.get(at)?;
        at += 1;
        match marker {
            // Markers without a length: restart markers, TEM, and a stray SOI.
            0xD0..=0xD7 | 0x01 | 0xD8 => continue,
            // Start of scan or end of image before any frame header.
            0xDA | 0xD9 => return None,
            _ => {}
        }
        let length = usize::from(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]));
        if length < 2 {
            return None;
        }
        // SOF0 to SOF15, except DHT (C4), JPG (C8), and DAC (CC).
        if matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            if length < 7 {
                return None;
            }
            let height = u16::from_be_bytes([*bytes.get(at + 3)?, *bytes.get(at + 4)?]);
            let width = u16::from_be_bytes([*bytes.get(at + 5)?, *bytes.get(at + 6)?]);
            return (width > 0 && height > 0).then_some((width, height));
        }
        at += length;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal JPEG prefix: SOI, an APP0 segment, and a baseline frame header.
    fn header(width: u16, height: u16, sof: u8) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        out.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        out.extend_from_slice(&[0xFF, 0xFF, sof, 0x00, 0x11, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        out
    }

    #[test]
    fn reads_the_frame_header() {
        assert_eq!(jpeg_size(&header(1280, 720, 0xC0)), Some((1280, 720)));
        assert_eq!(jpeg_size(&header(640, 480, 0xC2)), Some((640, 480)), "progressive");
    }

    #[test]
    fn refuses_what_is_not_a_readable_jpeg() {
        assert_eq!(jpeg_size(b""), None);
        assert_eq!(jpeg_size(b"\x89PNG\r\n\x1a\n"), None);
        assert_eq!(jpeg_size(&header(0, 720, 0xC0)), None, "zero width");
        let mut cut = header(1280, 720, 0xC0);
        cut.truncate(cut.len() - 12);
        assert_eq!(jpeg_size(&cut), None, "cut off inside the frame header");
        // A scan before any frame header.
        assert_eq!(jpeg_size(&[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02]), None);
        // A Huffman table segment is skipped, not read as a frame.
        let mut dht = vec![0xFF, 0xD8, 0xFF, 0xC4, 0x00, 0x04, 0x00, 0x00];
        dht.extend_from_slice(&header(32, 16, 0xC0)[2..]);
        assert_eq!(jpeg_size(&dht), Some((32, 16)));
        // A segment length that points past the end.
        assert_eq!(jpeg_size(&[0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xFF]), None);
        assert_eq!(jpeg_size(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01]), None);
    }
}
