//! Screenshot pixels: scaling and PNG encoding.

use kajigger_common::files::MAX_SCREENSHOT_BYTES;

/// A top-down image with four bytes per pixel in blue, green, red, unused order
/// (the layout Windows hands out).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bitmap {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

impl Bitmap {
    pub fn new(width: u32, height: u32, bgra: Vec<u8>) -> Option<Bitmap> {
        let expected = (width as usize).checked_mul(height as usize)?.checked_mul(4)?;
        if width == 0 || height == 0 || bgra.len() != expected {
            return None;
        }
        Some(Bitmap { width, height, bgra })
    }

    /// Scales down to fit inside `max_width` x `max_height`, keeping the
    /// aspect ratio and averaging the source pixels. Never scales up.
    pub fn fit(&self, max_width: u32, max_height: u32) -> Bitmap {
        let scale = f64::min(
            f64::from(max_width.max(1)) / f64::from(self.width),
            f64::from(max_height.max(1)) / f64::from(self.height),
        )
        .min(1.0);
        let width = ((f64::from(self.width) * scale).round() as u32).max(1);
        let height = ((f64::from(self.height) * scale).round() as u32).max(1);
        if width == self.width && height == self.height {
            return self.clone();
        }
        let mut out = Vec::with_capacity((width * height * 4) as usize);
        for y in 0..height {
            let y0 = (u64::from(y) * u64::from(self.height) / u64::from(height)) as u32;
            let y1 = ((u64::from(y + 1) * u64::from(self.height)).div_ceil(u64::from(height)) as u32)
                .clamp(y0 + 1, self.height);
            for x in 0..width {
                let x0 = (u64::from(x) * u64::from(self.width) / u64::from(width)) as u32;
                let x1 = ((u64::from(x + 1) * u64::from(self.width)).div_ceil(u64::from(width)) as u32)
                    .clamp(x0 + 1, self.width);
                let mut sum = [0u64; 3];
                for sy in y0..y1 {
                    let row = (sy as usize) * (self.width as usize) * 4;
                    for sx in x0..x1 {
                        let i = row + (sx as usize) * 4;
                        sum[0] += u64::from(self.bgra[i]);
                        sum[1] += u64::from(self.bgra[i + 1]);
                        sum[2] += u64::from(self.bgra[i + 2]);
                    }
                }
                let n = u64::from(y1 - y0) * u64::from(x1 - x0);
                out.extend_from_slice(&[(sum[0] / n) as u8, (sum[1] / n) as u8, (sum[2] / n) as u8, 255]);
            }
        }
        Bitmap {
            width,
            height,
            bgra: out,
        }
    }

    /// Encodes as an opaque RGB PNG.
    pub fn to_png(&self) -> Result<Vec<u8>, String> {
        let mut rgb = Vec::with_capacity((self.width as usize) * (self.height as usize) * 3);
        for pixel in self.bgra.as_chunks::<4>().0 {
            rgb.extend_from_slice(&[pixel[2], pixel[1], pixel[0]]);
        }
        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, self.width, self.height);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            encoder.set_compression(png::Compression::Fast);
            let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
            writer.write_image_data(&rgb).map_err(|e| e.to_string())?;
            writer.finish().map_err(|e| e.to_string())?;
        }
        Ok(out)
    }

    /// Encodes as PNG no larger than `max_bytes`, halving the resolution as
    /// often as needed (the service refuses screenshots over 10 MiB).
    pub fn to_png_within(&self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut current = self.clone();
        for _ in 0..6 {
            let png = current.to_png()?;
            if png.len() <= max_bytes {
                return Ok(png);
            }
            if current.width < 2 || current.height < 2 {
                break;
            }
            current = current.fit(current.width / 2, current.height / 2);
        }
        Err("the screenshot could not be made small enough".to_string())
    }

    /// PNG that fits the spool's size limit.
    pub fn to_spool_png(&self) -> Result<Vec<u8>, String> {
        self.to_png_within(MAX_SCREENSHOT_BYTES as usize)
    }

    /// Encodes as a baseline JPEG (4:2:0 below quality 90).
    pub fn to_jpeg(&self, quality: u8) -> Result<Vec<u8>, String> {
        let (Ok(width), Ok(height)) = (u16::try_from(self.width), u16::try_from(self.height)) else {
            return Err("the picture is too large for a JPEG".to_string());
        };
        let mut out = Vec::new();
        jpeg_encoder::Encoder::new(&mut out, quality.clamp(1, 100))
            .encode(&self.bgra, width, height, jpeg_encoder::ColorType::Bgra)
            .map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// The desktop preview (protocol section 13): scaled to fit the preview box, then JPEG. When that is over the
    /// size limit the quality goes down, then the size.
    pub fn to_preview_jpeg(&self) -> Result<Vec<u8>, String> {
        use kajigger_common::preview::{MAX_BYTES, MAX_HEIGHT, MAX_WIDTH, QUALITY};
        self.to_jpeg_within(MAX_WIDTH, MAX_HEIGHT, QUALITY, MAX_BYTES)
    }

    fn to_jpeg_within(
        &self,
        max_width: u32,
        max_height: u32,
        quality: u8,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        let mut current = self.fit(max_width, max_height);
        for quality in [quality, quality.min(50), quality.min(35)] {
            let jpeg = current.to_jpeg(quality)?;
            if jpeg.len() <= max_bytes {
                return Ok(jpeg);
            }
        }
        for _ in 0..4 {
            if current.width < 2 || current.height < 2 {
                break;
            }
            current = current.fit(current.width / 2, current.height / 2);
            let jpeg = current.to_jpeg(quality.min(35))?;
            if jpeg.len() <= max_bytes {
                return Ok(jpeg);
            }
        }
        Err("the preview could not be made small enough".to_string())
    }
}

/// A recognizable picture for development self-tests (no real screen content).
pub fn test_pattern(width: u32, height: u32) -> Bitmap {
    let mut bgra = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        for x in 0..width {
            let checker = ((x / 40) + (y / 40)) % 2 == 0;
            let base: u8 = if checker { 210 } else { 240 };
            let blue = (x * 255 / width.max(1)) as u8;
            bgra.extend_from_slice(&[base.max(blue), base, (y * 255 / height.max(1)) as u8, 255]);
        }
    }
    Bitmap { width, height, bgra }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid(width: u32, height: u32, bgr: [u8; 3]) -> Bitmap {
        let mut bgra = Vec::new();
        for _ in 0..width * height {
            bgra.extend_from_slice(&[bgr[0], bgr[1], bgr[2], 255]);
        }
        Bitmap::new(width, height, bgra).expect("bitmap")
    }

    #[test]
    fn rejects_inconsistent_sizes() {
        assert!(Bitmap::new(2, 2, vec![0; 16]).is_some());
        assert!(Bitmap::new(2, 2, vec![0; 15]).is_none());
        assert!(Bitmap::new(0, 2, vec![]).is_none());
        assert!(Bitmap::new(u32::MAX, u32::MAX, vec![]).is_none());
    }

    #[test]
    fn fit_keeps_the_aspect_ratio_and_never_enlarges() {
        let big = solid(1920, 1080, [10, 20, 30]);
        let thumb = big.fit(400, 110);
        assert_eq!((thumb.width, thumb.height), (196, 110));
        assert_eq!(&thumb.bgra[..4], &[10, 20, 30, 255]);
        let same = big.fit(4000, 4000);
        assert_eq!((same.width, same.height), (1920, 1080));
        let wide = solid(5760, 1080, [0, 0, 0]).fit(400, 110);
        assert_eq!((wide.width, wide.height), (400, 75));
    }

    #[test]
    fn fit_averages_pixels() {
        // Left half black, right half white, scaled to one pixel: mid gray.
        let mut bgra = Vec::new();
        for _ in 0..4 {
            bgra.extend_from_slice(&[0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255]);
        }
        let image = Bitmap::new(4, 4, bgra).expect("bitmap");
        let one = image.fit(1, 1);
        assert_eq!(one.bgra, vec![127, 127, 127, 255]);
    }

    #[test]
    fn png_is_valid_and_has_the_right_colors() {
        let image = solid(3, 2, [1, 2, 3]);
        let png_bytes = image.to_png().expect("png");
        assert_eq!(
            kajigger_common::files::sniff_image(&png_bytes),
            Some(kajigger_common::files::ImageKind::Png)
        );
        let decoder = png::Decoder::new(png_bytes.as_slice());
        let mut reader = decoder.read_info().expect("info");
        let mut buffer = vec![0; reader.output_buffer_size()];
        let info = reader.next_frame(&mut buffer).expect("frame");
        assert_eq!((info.width, info.height), (3, 2));
        // Blue, green, red in memory becomes red, green, blue in the file.
        assert_eq!(&buffer[..3], &[3, 2, 1]);
    }

    #[test]
    fn oversized_png_is_reduced_until_it_fits() {
        // Noise does not compress, so the first attempt is far over the limit.
        let (width, height) = (256u32, 256u32);
        let mut seed = 12345u32;
        let mut bgra = Vec::new();
        for _ in 0..width * height {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let b = seed.to_le_bytes();
            bgra.extend_from_slice(&[b[1], b[2], b[3], 255]);
        }
        let image = Bitmap::new(width, height, bgra).expect("bitmap");
        let full = image.to_png().expect("png");
        let limit = full.len() / 3;
        let reduced = image.to_png_within(limit).expect("reduced");
        assert!(reduced.len() <= limit);
        assert!(image.to_png_within(10).is_err());
    }

    #[test]
    fn preview_jpeg_fits_the_box_and_the_size_limit() {
        use kajigger_common::preview::{jpeg_size, MAX_BYTES};
        let screen = test_pattern(1920, 1080);
        let jpeg = screen.to_preview_jpeg().expect("jpeg");
        assert_eq!(
            kajigger_common::files::sniff_image(&jpeg),
            Some(kajigger_common::files::ImageKind::Jpeg)
        );
        assert_eq!(jpeg_size(&jpeg), Some((1280, 720)));
        assert!(jpeg.len() <= MAX_BYTES);

        // Two monitors side by side stay 1920 wide.
        let wide = test_pattern(3840, 1080).to_preview_jpeg().expect("wide");
        assert_eq!(jpeg_size(&wide), Some((1920, 540)));
        // A small screen is not enlarged.
        let small = test_pattern(800, 600).to_preview_jpeg().expect("small");
        assert_eq!(jpeg_size(&small), Some((800, 600)));
    }

    #[test]
    fn preview_jpeg_gets_smaller_until_it_fits() {
        use kajigger_common::preview::jpeg_size;
        let (width, height) = (640u32, 360u32);
        let mut seed = 99u32;
        let mut bgra = Vec::new();
        for _ in 0..width * height {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let b = seed.to_le_bytes();
            bgra.extend_from_slice(&[b[1], b[2], b[3], 255]);
        }
        let noise = Bitmap::new(width, height, bgra).expect("bitmap");
        let full = noise.to_jpeg(70).expect("jpeg").len();
        let reduced = noise.to_jpeg_within(1920, 720, 70, full / 6).expect("reduced");
        assert!(reduced.len() <= full / 6);
        let (w, _) = jpeg_size(&reduced).expect("size");
        assert!(w < 640, "the size went down too: {w}");
        assert!(noise.to_jpeg_within(1920, 720, 70, 10).is_err());
    }

    #[test]
    fn test_pattern_has_the_requested_size() {
        let p = test_pattern(320, 200);
        assert_eq!(p.bgra.len(), 320 * 200 * 4);
    }
}
