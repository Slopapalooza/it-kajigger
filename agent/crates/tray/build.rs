//! Generates the tray helper's icon (the violet gizmo with its antenna and green light) and embeds it, together
//! with the application manifest, into the executable.

use std::io::Write;
use std::path::Path;

// The gizmo itself (shared with the admin access UI).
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
                    let c = gizmo(x, y, Gear::Antenna, size <= 32);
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

const MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="ITKJ.EndpointAgent.Tray" version="1.0.0.0"/>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
                        processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </windowsSettings>
  </application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
"#;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../build-support/gizmo_icon.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
    // Resolve the helper's imported DLLs from System32 only (LOAD_LIBRARY_SEARCH_SYSTEM32), as the agent does, so
    // a DLL beside a copy of the helper is never loaded. The flag covers only the import table, and comctl32 is not
    // in it: the version 6 common controls the manifest asks for are loaded by user32 through the activation
    // context, which the flag does not change.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    let icon = Path::new(&out_dir).join("itkj-tray.ico");
    write_ico(&icon);

    let mut resources = winresource::WindowsResource::new();
    resources.set_icon(&icon.to_string_lossy());
    resources.set_manifest(MANIFEST);
    resources.set("ProductName", "ITKJ Endpoint Agent");
    resources.set("CompanyName", "ITKJ");
    resources.set("FileDescription", "ITKJ Endpoint Agent Tray");
    resources.set("OriginalFilename", "itkj-tray.exe");
    resources.set("InternalName", "itkj-tray");
    if let Err(e) = resources.compile() {
        // Without a resource compiler the helper still builds; it falls back
        // to a stock icon at run time.
        println!("cargo:warning=could not embed the icon and manifest: {e}");
    }
}
