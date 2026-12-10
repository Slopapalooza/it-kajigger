//! Embeds the file properties Windows shows for the broker (Task Manager, file details) and restricts DLL loading.
//! Also generates the UI's icon as a file (`OUT_DIR/itkj-jit-ui.ico`), which `install` writes next to the UI for its
//! notifications' app ID (the UI embeds the same icon: both draw the shared gizmo in `build-support/gizmo_icon.rs`).

use std::io::Write;
use std::path::Path;

// The gizmo itself (shared with the tray helper and the admin access UI).
include!("../../build-support/gizmo_icon.rs");

/// Renders the icon at `size` pixels as top-down RGBA with 4x4 supersampling.
fn render(size: u32) -> Vec<u8> {
    const SAMPLES: u32 = 4;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for py in 0..size {
        for px in 0..size {
            let mut acc = [0.0f64; 4];
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let x = (f64::from(px) + (f64::from(sx) + 0.5) / f64::from(SAMPLES)) / f64::from(size);
                    let y = (f64::from(py) + (f64::from(sy) + 0.5) / f64::from(SAMPLES)) / f64::from(size);
                    let c = gizmo(x, y, Gear::Crown, size <= 32);
                    // Accumulate premultiplied so edges do not darken.
                    acc[0] += c[0] * c[3];
                    acc[1] += c[1] * c[3];
                    acc[2] += c[2] * c[3];
                    acc[3] += c[3];
                }
            }
            let n = f64::from(SAMPLES * SAMPLES);
            let alpha = acc[3] / n;
            for channel in &acc[..3] {
                let value = if acc[3] > 0.0 { channel / acc[3] } else { 0.0 };
                out.push((value * 255.0).round() as u8);
            }
            out.push((alpha * 255.0).round() as u8);
        }
    }
    out
}

/// One ICO image in the classic bitmap form (32-bit BGRA plus an empty mask).
fn bmp_entry(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&40u32.to_le_bytes()); // BITMAPINFOHEADER size
    data.extend_from_slice(&(size as i32).to_le_bytes());
    data.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // image plus mask
    data.extend_from_slice(&1u16.to_le_bytes()); // planes
    data.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
    data.extend_from_slice(&[0u8; 24]); // no compression, sizes and palette unused
    for row in (0..size).rev() {
        for col in 0..size {
            let i = ((row * size + col) * 4) as usize;
            data.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    let mask_row = size.div_ceil(32) * 4;
    data.extend(std::iter::repeat_n(0u8, (mask_row * size) as usize));
    data
}

fn png_entry(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut data, size, size);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().expect("PNG header");
        writer.write_image_data(rgba).expect("PNG data");
    }
    data
}

fn write_ico(path: &Path) {
    let sizes = [16u32, 20, 24, 32, 40, 48, 64, 256];
    let images: Vec<(u32, Vec<u8>)> = sizes
        .iter()
        .map(|&size| {
            let rgba = render(size);
            (
                size,
                if size >= 256 {
                    png_entry(size, &rgba)
                } else {
                    bmp_entry(size, &rgba)
                },
            )
        })
        .collect();
    let mut file = Vec::new();
    file.extend_from_slice(&[0, 0, 1, 0]);
    file.extend_from_slice(&(images.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * images.len() as u32;
    for (size, data) in &images {
        // 0 stands for 256 in the directory.
        let dimension = if *size >= 256 { 0u8 } else { *size as u8 };
        file.extend_from_slice(&[dimension, dimension, 0, 0]);
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&32u16.to_le_bytes());
        file.extend_from_slice(&(data.len() as u32).to_le_bytes());
        file.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in &images {
        file.extend_from_slice(data);
    }
    std::fs::File::create(path)
        .and_then(|mut f| f.write_all(&file))
        .expect("write icon");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../build-support/gizmo_icon.rs");
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
    write_ico(&Path::new(&out_dir).join("itkj-jit-ui.ico"));
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Resolve imported DLLs from System32 only (LOAD_LIBRARY_SEARCH_SYSTEM32), never from the folder the program
    // sits in. The broker runs as SYSTEM and starts copies of itself (the desktop-access helper, the sweep); a DLL
    // planted beside a copy must not be loaded. Every DLL the broker imports ships with Windows.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    let mut resources = winresource::WindowsResource::new();
    resources.set("ProductName", "ITKJ JIT Admin");
    resources.set("FileDescription", "ITKJ JIT Broker");
    resources.set("CompanyName", "ITKJ");
    resources.set("OriginalFilename", "itkj-jit-broker.exe");
    resources.set("InternalName", "itkj-jit-broker");
    if let Err(e) = resources.compile() {
        // Without a resource compiler the broker still builds, just without these properties.
        println!("cargo:warning=could not embed the file properties: {e}");
    }
}
