//! Generates the admin access icon (the violet gizmo wearing an amber crown, so it is told apart from the tray
//! helper's antenna) and embeds it, the notification icon's status lights (the crown green, sky or red, and the
//! gray offline gizmo), the application manifest (common controls 6, per-monitor DPI awareness, run as the
//! signed-in user), and the file properties into `itkj-jit-ui.exe`.

use std::io::Write;
use std::path::Path;

// The gizmo itself (shared with the tray helper).
include!("../../build-support/gizmo_icon.rs");

/// The crown's color, the status light (the brand kit's lights; violet is the brand and never a status).
#[derive(Clone, Copy)]
enum Light {
    /// The product's own amber: the program icon, and the tray while the user's answer is needed or rights are raised.
    Product,
    Green,
    Sky,
    Red,
    /// The kit's offline state: a gray gizmo, its light dimmed and its eyes closed.
    Offline,
}

const SKY: [f64; 4] = [92.0 / 255.0, 200.0 / 255.0, 1.0, 1.0];
const RED: [f64; 4] = [1.0, 90.0 / 255.0, 90.0 / 255.0, 1.0];
const GRAY: [f64; 4] = [135.0 / 255.0, 146.0 / 255.0, 170.0 / 255.0, 1.0];
const DIM: [f64; 4] = [95.0 / 255.0, 107.0 / 255.0, 133.0 / 255.0, 1.0];

/// One point of the crowned gizmo in `light`.
fn paint(x: f64, y: f64, small: bool, light: Light) -> [f64; 4] {
    let c = gizmo(x, y, Gear::Crown, small);
    let crown = |to: [f64; 4]| if c == GIZMO_AMBER { to } else { c };
    match light {
        Light::Product => c,
        Light::Green => crown(GIZMO_GREEN),
        Light::Sky => crown(SKY),
        Light::Red => crown(RED),
        Light::Offline => {
            if c[3] == 0.0 {
                return c;
            }
            // Closed eyes: two short bars across the middle of the body (`design/brand/source/build.py`, which
            // `gizmo_icon.rs` also follows; these numbers repeat the kit's, as that file's do).
            let (px, py) = (x * 256.0, y * 256.0 + if small { 0.0 } else { 8.0 });
            let top = if small { 98.0 } else { 88.0 };
            let mid = top + (244.0 - top) / 2.0;
            let bar = |bx: f64| {
                let r = 7.0;
                (px - px.clamp(bx + r, bx + 40.0 - r)).hypot(py - (mid + r)) <= r
            };
            if bar(76.0) || bar(140.0) {
                GIZMO_WHITE
            } else if c == GIZMO_AMBER {
                DIM
            } else {
                GRAY
            }
        }
    }
}

/// Renders the icon at `size` pixels as top-down RGBA with 4x4 supersampling.
fn render(size: u32, light: Light) -> Vec<u8> {
    const SAMPLES: u32 = 4;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for py in 0..size {
        for px in 0..size {
            let mut acc = [0.0f64; 4];
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let x = (f64::from(px) + (f64::from(sx) + 0.5) / f64::from(SAMPLES)) / f64::from(size);
                    let y = (f64::from(py) + (f64::from(sy) + 0.5) / f64::from(SAMPLES)) / f64::from(size);
                    let c = paint(x, y, size <= 32, light);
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

fn write_ico(path: &Path, light: Light, sizes: &[u32]) {
    let images: Vec<(u32, Vec<u8>)> = sizes
        .iter()
        .map(|&size| {
            let rgba = render(size, light);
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
  <assemblyIdentity type="win32" name="ITKJ.JIT.UI" version="1.0.0.0"/>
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
    // Resolve imported DLLs from System32 only (LOAD_LIBRARY_SEARCH_SYSTEM32), as the agent does, so a DLL beside a
    // copy of the UI (in Downloads, say) is never loaded. The flag covers only the import table, and comctl32 is not
    // in it: the version 6 common controls the manifest asks for are loaded by user32 through the activation
    // context, which the flag does not change.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    let icon = Path::new(&out_dir).join("itkj-jit-ui.ico");
    write_ico(&icon, Light::Product, &[16, 20, 24, 32, 40, 48, 64, 256]);

    let mut resources = winresource::WindowsResource::new();
    resources.set_icon(&icon.to_string_lossy());
    // The notification icon's lights, as icon resources 2 to 5 (`model::TrayLight`); tray sizes only.
    for (id, light) in [(2, Light::Green), (3, Light::Sky), (4, Light::Red), (5, Light::Offline)] {
        let path = Path::new(&out_dir).join(format!("itkj-jit-ui-light{id}.ico"));
        write_ico(&path, light, &[16, 20, 24, 32, 40, 48]);
        resources.set_icon_with_id(&path.to_string_lossy(), &id.to_string());
    }
    resources.set_manifest(MANIFEST);
    resources.set("ProductName", "ITKJ JIT Admin");
    resources.set("CompanyName", "ITKJ");
    resources.set("FileDescription", "ITKJ Admin Access");
    resources.set("OriginalFilename", "itkj-jit-ui.exe");
    resources.set("InternalName", "itkj-jit-ui");
    if let Err(e) = resources.compile() {
        // Without a resource compiler the UI still builds; it falls back to a stock icon at run time, and without
        // the manifest Windows scales it as a DPI-unaware program.
        println!("cargo:warning=could not embed the icon and manifest: {e}");
    }
}
