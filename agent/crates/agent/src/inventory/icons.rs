//! Program icons for the `software` inventory (protocol section 2.4).
//!
//! Each uninstall key names its icon in `DisplayIcon` (`"C:\path\app.exe",0`). The agent draws that icon at 32 x 32,
//! encodes it as PNG, and reports the PNG's SHA-256 with the program. The server asks for the icons it does not have
//! (`software_icons_wanted`), and the agent sends them from the cache kept here (`software_icons`).
//!
//! The agent runs as SYSTEM and per-user uninstall keys are writable by their user, so `DisplayIcon` is untrusted:
//! only local files on fixed drives with an `.exe`, `.dll`, or `.ico` extension are opened, as resources only
//! (no code from them runs), and network paths are refused so a crafted key cannot make SYSTEM sign in to a share.
//! Only files that pass the trusted-program check are drawn (B-17): Windows parses the file's resources inside the
//! service, so a file whose content a user controls would put that parser between the user and SYSTEM. Programs
//! installed into a user's own folders have no icon.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use kajigger_common::protocol::{AgentMessage, SoftwareIcon, SoftwareIcons};
use sha2::{Digest, Sha256};

use crate::core::Core;

/// Pixels per side: sharp at 16 CSS pixels on a high-DPI screen.
pub const ICON_SIZE: u32 = 32;
/// Distinct icon files drawn per scan, and the time allowed for them, so one odd machine cannot stall inventory.
const MAX_SOURCES: usize = 500;
const TIME_BUDGET: Duration = Duration::from_secs(20);
/// How long one file or folder may keep its icon waiting for someone else to let go of it (see `platform::pin`).
const OPLOCK_PATIENCE: Duration = Duration::from_millis(100);
/// `.ico` files (and MSI icon files without an extension) larger than this are not read.
const MAX_ICO_BYTES: u64 = 1 << 20;
/// Icons per `software_icons` frame (each is a few kilobytes).
const ICONS_PER_FRAME: usize = 50;
/// Hashes answered per `software_icons_wanted`: the server asks for at most 200 (protocol section 2.4), and the
/// rest of a longer list is left unanswered.
const MAX_WANTED: usize = 200;

/// Where an icon comes from: a file and the icon's index in it (negative: a resource ID).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IconSource {
    pub path: String,
    pub index: i32,
}

/// Parses a `DisplayIcon` value: `C:\app.exe`, `"C:\app.exe",0`, `C:\app.exe,-101`, `%SystemRoot%\x.dll,3`.
/// Environment variables are left for [`expand`]. Returns `None` for anything that is not a local file with an
/// `.exe`, `.dll`, or `.ico` extension on a drive letter.
pub fn parse_display_icon(raw: &str, expand: impl Fn(&str) -> String) -> Option<IconSource> {
    parse_icon_value(raw, expand, None)
}

/// Parses an MSI product's `ProductIcon` (Windows Installer keeps the icon of an MSI-installed program there rather
/// than in `DisplayIcon`). The file usually has no extension (`C:\Windows\Installer\{GUID}\ARPIcon`), which is
/// accepted only inside `installer_dir` (`%SystemRoot%\Installer`), a folder only administrators can write to.
pub fn parse_product_icon(raw: &str, expand: impl Fn(&str) -> String, installer_dir: &str) -> Option<IconSource> {
    parse_icon_value(raw, expand, Some(installer_dir))
}

fn parse_icon_value(raw: &str, expand: impl Fn(&str) -> String, bare_under: Option<&str>) -> Option<IconSource> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 1024 {
        return None;
    }
    let (path, rest) = if let Some(quoted) = raw.strip_prefix('"') {
        let end = quoted.find('"')?;
        (&quoted[..end], quoted[end + 1..].trim())
    } else {
        match raw.rsplit_once(',') {
            Some((p, i)) if i.trim().parse::<i32>().is_ok() => (p, raw[p.len()..].trim()),
            _ => (raw, ""),
        }
    };
    let index = match rest.strip_prefix(',') {
        Some(i) => i.trim().parse::<i32>().ok()?,
        None if rest.is_empty() => 0,
        None => return None,
    };
    let path = expand(path.trim()).trim().trim_matches('"').to_string();
    let bare_ok = bare_under.is_some_and(|dir| is_bare_file_under(&path, dir));
    if !(is_local_icon_file(&path) || bare_ok) {
        return None;
    }
    Some(IconSource { path, index })
}

/// A plain local path of a file with no extension inside `dir`, at most one subfolder down
/// (`Installer\{GUID}\ARPIcon`).
fn is_bare_file_under(path: &str, dir: &str) -> bool {
    if !is_plain_local_path(path) || !is_plain_local_path(dir) {
        return false;
    }
    let prefix = format!("{}\\", dir.trim_end_matches('\\').to_ascii_lowercase());
    let lower = path.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix(&prefix) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('\\').collect();
    let file = parts.last().copied().unwrap_or("");
    parts.len() <= 2 && parts.iter().all(|p| !p.is_empty() && *p != "." && *p != "..") && !file.contains('.')
}

/// `X:\...` with an icon-bearing extension, and nothing that reaches beyond the local drive.
pub fn is_local_icon_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    is_plain_local_path(path) && [".exe", ".dll", ".ico"].iter().any(|ext| lower.ends_with(ext))
}

/// A name Windows opens as a device wherever it appears (`C:\x\COM1.exe` is the serial port), so opening it would
/// touch hardware instead of reading a file.
fn is_device_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || ((stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.chars().count() == 4
        && stem
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_digit() || matches!(c, '¹' | '²' | '³')))
}

/// `X:\...`, and nothing that reaches beyond the local drive.
fn is_plain_local_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if path.len() < 8 || path.len() > 520 || path.contains('%') || path.contains('\0') {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\') {
        return false;
    }
    // `C:\..\..\` cannot leave the drive, but a stray `\\` or `/` hints at something other than a plain path.
    if path[2..].contains("\\\\") || path.contains('/') || path[2..].contains(':') {
        return false;
    }
    !path[3..].split('\\').any(is_device_name)
}

/// Lowercase hex SHA-256.
pub fn hash_png(png: &[u8]) -> String {
    crate::selfupdate::hex(&Sha256::digest(png))
}

/// Encodes straight-alpha BGRA pixels as an RGBA PNG. Deterministic, so equal icons hash equally on every device.
pub fn encode_png(width: u32, height: u32, bgra: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || bgra.len() != (width as usize) * (height as usize) * 4 {
        return None;
    }
    let mut rgba = Vec::with_capacity(bgra.len());
    for p in bgra.as_chunks::<4>().0.iter() {
        rgba.extend_from_slice(&[p[2], p[1], p[0], p[3]]);
    }
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Best);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(&rgba).ok()?;
        writer.finish().ok()?;
    }
    Some(out)
}

/// What a file looked like when its icon was drawn, so an unchanged file is not drawn again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    pub modified: u64,
    pub len: u64,
}

#[derive(Default)]
struct Cache {
    /// Source to (file stamp, hash or `None` when it has no usable icon).
    drawn: HashMap<IconSource, (Stamp, Option<String>)>,
    /// Hash to PNG, for the icons of the last scan.
    pngs: HashMap<String, Vec<u8>>,
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(|| Mutex::new(Cache::default()));

fn cache() -> std::sync::MutexGuard<'static, Cache> {
    CACHE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Draws (or takes from the cache) the icon of each source, returning source to hash. The cache keeps only what
/// this scan used, so it never outgrows one machine's programs.
pub fn resolve(sources: &[IconSource]) -> HashMap<IconSource, String> {
    let started = Instant::now();
    let mut out = HashMap::new();
    let mut used = HashSet::new();
    let mut drawn = 0usize;
    let mut fresh: HashMap<IconSource, (Stamp, Option<String>)> = HashMap::new();
    let mut fresh_pngs: HashMap<String, Vec<u8>> = HashMap::new();
    for source in sources {
        if fresh.contains_key(source) {
            if let Some((_, Some(hash))) = fresh.get(source) {
                out.insert(source.clone(), hash.clone());
            }
            continue;
        }
        // Opened without following any link and held open until the icon is drawn (see `platform::pin`); never
        // through `std::fs::metadata`, which would follow a link the user put in the path.
        // Someone holding an oplock on the file or a folder above it costs this source and at most `OPLOCK_PATIENCE`;
        // once the time budget is spent, nobody is waited for at all.
        let patience = if started.elapsed() < TIME_BUDGET {
            OPLOCK_PATIENCE
        } else {
            Duration::ZERO
        };
        let Some(pinned) = platform::pin(&source.path, patience) else {
            continue;
        };
        let stamp = pinned.stamp.clone();
        let cached = {
            let c = cache();
            match c.drawn.get(source) {
                Some((s, hash)) if *s == stamp => {
                    Some((hash.clone(), hash.as_ref().and_then(|h| c.pngs.get(h).cloned())))
                }
                _ => None,
            }
        };
        let hash = match cached {
            Some((None, _)) => None,
            Some((Some(hash), Some(png))) => {
                fresh_pngs.insert(hash.clone(), png);
                Some(hash)
            }
            _ => {
                if drawn >= MAX_SOURCES || started.elapsed() > TIME_BUDGET {
                    continue;
                }
                drawn += 1;
                let lower = source.path.to_ascii_lowercase();
                if !(lower.ends_with(".exe") || lower.ends_with(".dll")) && stamp.len > MAX_ICO_BYTES {
                    None
                } else if !trusted_icon_file(&source.path) {
                    None
                } else {
                    platform::draw(source)
                        .and_then(|(w, h, bgra)| encode_png(w, h, &bgra))
                        .map(|png| {
                            let hash = hash_png(&png);
                            fresh_pngs.insert(hash.clone(), png);
                            hash
                        })
                }
            }
        };
        drop(pinned);
        if let Some(h) = &hash {
            used.insert(h.clone());
            out.insert(source.clone(), h.clone());
        }
        fresh.insert(source.clone(), (stamp, hash));
    }
    log::info!(
        target: "inventory",
        "software icons: {} source(s), {} drawn, {} from the cache, {} ms",
        fresh.len(),
        drawn,
        fresh.len().saturating_sub(drawn),
        started.elapsed().as_millis()
    );
    let mut c = cache();
    c.drawn = fresh;
    fresh_pngs.retain(|h, _| used.contains(h));
    c.pngs = fresh_pngs;
    out
}

/// Whether only administrators (and the system) can change the file and the folders above it, so its content is
/// not a user's (B-17). The check runs while the file is pinned, and a file in such a folder cannot be swapped.
fn trusted_icon_file(path: &str) -> bool {
    crate::platform::trusted_program_path(std::path::Path::new(path)).is_ok()
}

/// The PNG for a hash from the last scan.
pub fn png(hash: &str) -> Option<Vec<u8>> {
    cache().pngs.get(hash).cloned()
}

/// The hashes of a `software_icons_wanted` that are answered: the first [`MAX_WANTED`], each once.
fn requested(hashes: &[String]) -> Vec<&String> {
    let mut seen = HashSet::new();
    hashes
        .iter()
        .take(MAX_WANTED)
        .filter(|h| seen.insert(h.as_str()))
        .collect()
}

/// Answers `software_icons_wanted` with the icons the agent still has, a few per frame.
pub fn send(core: &Arc<Core>, hashes: &[String]) {
    let items: Vec<SoftwareIcon> = requested(hashes)
        .into_iter()
        .filter_map(|hash| {
            png(hash).map(|png| SoftwareIcon {
                hash: hash.clone(),
                png: base64::engine::general_purpose::STANDARD.encode(png),
            })
        })
        .collect();
    if items.is_empty() {
        return;
    }
    log::info!(target: "inventory", "sending {} software icon(s)", items.len());
    let core = core.clone();
    tokio::spawn(async move {
        for chunk in items.chunks(ICONS_PER_FRAME) {
            core.send_volatile_wait(AgentMessage::SoftwareIcons(SoftwareIcons { items: chunk.to_vec() }))
                .await;
        }
    });
}

/// Expands `%VAR%` with this process's environment.
pub fn expand_env(path: &str) -> String {
    platform::expand_env(path)
}

#[cfg(windows)]
mod platform {
    use super::{IconSource, ICON_SIZE};
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
        BI_RGB, DIB_RGB_COLORS,
    };
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DestroyIcon, GetIconInfo, PrivateExtractIconsW, HICON, ICONINFO,
    };

    use crate::platform::win::{open_without_waiting, NoWaitOpen};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    const DRIVE_FIXED: u32 = 3;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A file and every folder above it, held open while its icon is drawn.
    pub struct Pinned {
        _handles: Vec<std::fs::File>,
        pub stamp: super::Stamp,
    }

    /// Opens `path` one component at a time from the drive down, each as itself (a link or junction is opened, not
    /// followed, and refused), and keeps every component open without delete sharing so none can be renamed,
    /// removed, or swapped for a link until the icon has been drawn. Otherwise a user could point a folder of a
    /// per-user program at `\\server\share` (a directory symbolic link, which Developer Mode lets anyone create),
    /// and SYSTEM would sign in to that server with the computer's account when it looked at the file. The file
    /// itself is shared for reading only, so it cannot change while it is read.
    ///
    /// `DisplayIcon` is the user's to choose, and a user may hold an opportunistic lock on any file or folder they can
    /// open; a plain open would wait for them to let go for as long as they like, and the hourly inventory with it.
    /// Each component is opened without waiting for longer than `patience` (`open_without_waiting`). Once pinned, the
    /// file cannot be made to stall the draw either: it is shared for reading only, so anyone else can open it only to
    /// read and share reading, which leaves them no lock that a reading open has to wait for.
    pub fn pin(path: &str, patience: std::time::Duration) -> Option<Pinned> {
        // Only fixed local drives: no network, removable, or optical media.
        let root = wide(path.get(..3)?);
        // SAFETY: `root` is a NUL-terminated wide string.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            return None;
        }
        let parts: Vec<&str> = path.get(3..)?.split('\\').collect();
        let mut handles = Vec::with_capacity(parts.len());
        let mut current = path[..3].to_string();
        let mut stamp = None;
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() || *part == "." || *part == ".." {
                return None;
            }
            if i > 0 {
                current.push('\\');
            }
            current.push_str(part);
            let last = i + 1 == parts.len();
            let share = if last {
                FILE_SHARE_READ
            } else {
                FILE_SHARE_READ | FILE_SHARE_WRITE
            };
            // Read access is asked for because only a handle with data access takes part in sharing checks.
            let handle = open_without_waiting(
                std::path::Path::new(&current),
                NoWaitOpen {
                    access: GENERIC_READ,
                    share,
                    folders: !last,
                    as_itself: true,
                    patience,
                },
            )
            .ok()?;
            // SAFETY: zero is a valid bit pattern for this plain-data struct.
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: the handle is valid for the call.
            if unsafe { GetFileInformationByHandle(handle.as_raw_handle() as _, &mut info) } == 0 {
                return None;
            }
            let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
            if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || is_dir == last {
                return None;
            }
            if last {
                stamp = Some(super::Stamp {
                    modified: (u64::from(info.ftLastWriteTime.dwHighDateTime) << 32)
                        | u64::from(info.ftLastWriteTime.dwLowDateTime),
                    len: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
                });
            }
            handles.push(handle);
        }
        Some(Pinned {
            _handles: handles,
            stamp: stamp?,
        })
    }

    pub fn expand_env(path: &str) -> String {
        if !path.contains('%') {
            return path.to_string();
        }
        let input = wide(path);
        let mut buf = vec![0u16; 1024];
        // SAFETY: both buffers are valid; the size is in characters.
        let n = unsafe { ExpandEnvironmentStringsW(input.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n > buf.len() {
            return path.to_string();
        }
        String::from_utf16_lossy(&buf[..n.saturating_sub(1)])
    }

    /// Draws the icon as straight-alpha BGRA, top row first.
    pub fn draw(source: &IconSource) -> Option<(u32, u32, Vec<u8>)> {
        // Only fixed local drives: no network, removable, or optical media.
        let root = wide(&source.path[..3]);
        // SAFETY: `root` is a NUL-terminated wide string.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            return None;
        }
        let path = wide(&source.path);
        let mut icon: HICON = std::ptr::null_mut();
        let mut id = 0u32;
        // SAFETY: one icon handle and one ID are written. The file is read as resources (as a data file); none of
        // its code runs.
        let n = unsafe {
            PrivateExtractIconsW(
                path.as_ptr(),
                source.index,
                ICON_SIZE as i32,
                ICON_SIZE as i32,
                &mut icon,
                &mut id,
                1,
                0,
            )
        };
        if n == 0 || n == u32::MAX || icon.is_null() {
            return None;
        }
        let out = pixels(icon);
        // SAFETY: the icon came from PrivateExtractIconsW and is destroyed once.
        unsafe { DestroyIcon(icon) };
        out
    }

    fn pixels(icon: HICON) -> Option<(u32, u32, Vec<u8>)> {
        // SAFETY: plain Win32 calls on handles this function owns, each released below.
        unsafe {
            let mut info: ICONINFO = std::mem::zeroed();
            if GetIconInfo(icon, &mut info) == 0 {
                return None;
            }
            let result = (|| {
                if info.hbmColor.is_null() {
                    return None; // A monochrome icon; rare and not worth drawing.
                }
                let mut bm: BITMAP = std::mem::zeroed();
                if GetObjectW(
                    info.hbmColor,
                    std::mem::size_of::<BITMAP>() as i32,
                    (&mut bm as *mut BITMAP).cast(),
                ) == 0
                {
                    return None;
                }
                let (w, h) = (bm.bmWidth, bm.bmHeight);
                if !(1..=256).contains(&w) || !(1..=256).contains(&h) {
                    return None;
                }
                let dc = CreateCompatibleDC(std::ptr::null_mut());
                if dc.is_null() {
                    return None;
                }
                let read = |bitmap| {
                    let mut bmi: BITMAPINFO = std::mem::zeroed();
                    bmi.bmiHeader = BITMAPINFOHEADER {
                        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                        biWidth: w,
                        biHeight: -h, // top-down
                        biPlanes: 1,
                        biBitCount: 32,
                        biCompression: BI_RGB,
                        ..std::mem::zeroed()
                    };
                    let mut buf = vec![0u8; (w * h * 4) as usize];
                    let lines = GetDIBits(
                        dc,
                        bitmap,
                        0,
                        h as u32,
                        buf.as_mut_ptr().cast(),
                        &mut bmi,
                        DIB_RGB_COLORS,
                    );
                    (lines == h).then_some(buf)
                };
                let color = read(info.hbmColor);
                let mask = if info.hbmMask.is_null() {
                    None
                } else {
                    read(info.hbmMask)
                };
                DeleteDC(dc);
                let mut bgra = color?;
                if bgra.as_chunks::<4>().0.iter().all(|p| p[3] == 0) {
                    // No alpha channel: the AND mask says what is transparent (white) and what is not (black).
                    let mask = mask?;
                    for (p, m) in bgra
                        .as_chunks_mut::<4>()
                        .0
                        .iter_mut()
                        .zip(mask.as_chunks::<4>().0.iter())
                    {
                        p[3] = if m[0] == 0 { 255 } else { 0 };
                    }
                }
                if bgra.as_chunks::<4>().0.iter().all(|p| p[3] == 0) {
                    return None;
                }
                Some((w as u32, h as u32, bgra))
            })();
            if !info.hbmColor.is_null() {
                DeleteObject(info.hbmColor);
            }
            if !info.hbmMask.is_null() {
                DeleteObject(info.hbmMask);
            }
            result
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::IconSource;

    pub fn expand_env(path: &str) -> String {
        path.to_string()
    }

    pub struct Pinned {
        pub stamp: super::Stamp,
    }

    pub fn pin(path: &str, _patience: std::time::Duration) -> Option<Pinned> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        meta.file_type().is_file().then(|| Pinned {
            stamp: super::Stamp {
                modified: meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs()),
                len: meta.len(),
            },
        })
    }

    pub fn draw(_source: &IconSource) -> Option<(u32, u32, Vec<u8>)> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> Option<IconSource> {
        parse_display_icon(raw, |p| p.replace("%SystemRoot%", r"C:\Windows"))
    }

    fn src(path: &str, index: i32) -> Option<IconSource> {
        Some(IconSource {
            path: path.into(),
            index,
        })
    }

    #[test]
    fn display_icon_forms() {
        assert_eq!(
            parse(r"C:\Program Files\App\app.exe"),
            src(r"C:\Program Files\App\app.exe", 0)
        );
        assert_eq!(
            parse(r#""C:\Program Files\App\app.exe",0"#),
            src(r"C:\Program Files\App\app.exe", 0)
        );
        assert_eq!(
            parse(r#""C:\Program Files\App\app.exe""#),
            src(r"C:\Program Files\App\app.exe", 0)
        );
        assert_eq!(
            parse(r"C:\Program Files\App\app.exe,2"),
            src(r"C:\Program Files\App\app.exe", 2)
        );
        assert_eq!(parse(r"C:\App\app.exe, -101 "), src(r"C:\App\app.exe", -101));
        assert_eq!(
            parse(r"%SystemRoot%\System32\shell32.dll,-16"),
            src(r"C:\Windows\System32\shell32.dll", -16)
        );
        assert_eq!(
            parse(r"c:\windows\installer\{X}\icon.ICO"),
            src(r"c:\windows\installer\{X}\icon.ICO", 0)
        );
        // A comma that is part of the folder name is not an index.
        assert_eq!(parse(r"C:\Acme, Inc\app.exe"), src(r"C:\Acme, Inc\app.exe", 0));
    }

    #[test]
    fn at_most_200_wanted_icons_are_answered() {
        let hashes: Vec<String> = (0..500).map(|i| format!("{i:064x}")).collect();
        let picked = requested(&hashes);
        assert_eq!(picked.len(), 200);
        assert_eq!(picked[199], &hashes[199]);
        let repeated = vec![hashes[0].clone(); 300];
        assert_eq!(requested(&repeated).len(), 1);
    }

    #[test]
    fn display_icon_refusals() {
        for bad in [
            "",
            r"\\server\share\app.exe",
            r"\\?\UNC\server\share\app.exe",
            r"\\?\C:\app.exe",
            r"//server/share/app.exe",
            r"C:\App\\..\app.exe",
            r"app.exe",
            r"C:app.exe",
            r"C:\App\readme.txt",
            r"C:\App\script.ps1",
            r"C:\App\app.exe,x",
            r#""C:\App\app.exe" junk"#,
            r#""C:\App\app.exe"#,
            r"%UNKNOWN%\app.exe",
            r"C:\App\app.exe:stream.exe",
            // Device names open hardware, not files.
            r"C:\App\COM1.exe",
            r"C:\App\lpt2.dll",
            r"C:\App\nul.ico",
            r"C:\CON\app.exe",
            r"C:\App\CONOUT$.exe",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn product_icons() {
        let parse = |raw: &str| parse_product_icon(raw, |p| p.to_string(), r"C:\Windows\Installer");
        let node = r"C:\WINDOWS\Installer\{47D89795-2EFC-4BC5-BBF4-DE59E1059816}\NodeIcon";
        assert_eq!(parse(node), src(node, 0));
        assert_eq!(
            parse(r"C:\Windows\Installer\{X}\ARPICON.exe,0"),
            src(r"C:\Windows\Installer\{X}\ARPICON.exe", 0)
        );
        // Elsewhere the usual rules apply.
        assert_eq!(
            parse(r"C:\Program Files\App\app.exe"),
            src(r"C:\Program Files\App\app.exe", 0)
        );
        for bad in [
            r"C:\Users\me\AppData\Roaming\Microsoft\Installer\{X}\ARPIcon",
            r"C:\Windows\Installer\{X}\..\..\System32\thing",
            r"C:\Windows\Installer\{X}\sub\ARPIcon",
            r"C:\Windows\InstallerX\{X}\ARPIcon",
            r"C:\Windows\Installer\{X}\icon.txt",
            r"\\server\Windows\Installer\{X}\ARPIcon",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        // DisplayIcon never takes a file without an extension.
        assert_eq!(parse_display_icon(node, |p| p.to_string()), None);
    }

    #[test]
    fn png_is_deterministic_and_keeps_alpha() {
        let bgra = [1u8, 2, 3, 128, 10, 20, 30, 0];
        let a = encode_png(2, 1, &bgra).expect("png");
        let b = encode_png(2, 1, &bgra).expect("png");
        assert_eq!(a, b);
        assert_eq!(hash_png(&a).len(), 64);
        let decoder = png::Decoder::new(std::io::Cursor::new(a));
        let mut reader = decoder.read_info().expect("info");
        let mut buf = vec![0; reader.output_buffer_size()];
        reader.next_frame(&mut buf).expect("frame");
        assert_eq!(&buf[..8], &[3, 2, 1, 128, 30, 20, 10, 0]);
        assert!(encode_png(2, 2, &bgra).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn draws_system_icons() {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let source = IconSource {
            path: format!(r"{windir}\explorer.exe"),
            index: 0,
        };
        let (w, h, bgra) = platform::draw(&source).expect("explorer icon");
        assert_eq!((w, h), (ICON_SIZE, ICON_SIZE));
        assert!(bgra.as_chunks::<4>().0.iter().any(|p| p[3] > 0));
        let hashes = resolve(std::slice::from_ref(&source));
        let hash = hashes.get(&source).expect("hash");
        assert!(png(hash).is_some());
        // Drawn again from the cache: same hash.
        assert_eq!(resolve(std::slice::from_ref(&source)).get(&source), Some(hash));
    }

    #[cfg(windows)]
    #[test]
    fn icons_come_only_from_files_users_cannot_change() {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert!(trusted_icon_file(&format!(r"{windir}\explorer.exe")));
        assert!(!trusted_icon_file(&format!(r"{windir}\no-such-program-{}.exe", uuid::Uuid::new_v4().as_simple())));
    }

    #[test]
    fn names_that_only_look_like_devices_are_fine() {
        assert!(!is_device_name("CONSOLE.exe"));
        assert!(!is_device_name("COM10.exe"));
        assert!(!is_device_name("Nullsoft"));
        assert!(is_device_name("com3.dll"));
        assert!(is_device_name("AUX"));
    }

    /// A 32 x 32 icon file: one opaque red image with its AND mask.
    #[cfg(windows)]
    fn red_ico() -> Vec<u8> {
        let mut ico = Vec::new();
        let image_len: u32 = 40 + 32 * 32 * 4 + 32 * 4;
        ico.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
        ico.extend_from_slice(&[32, 32, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&image_len.to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        for value in [40u32, 32, 64] {
            ico.extend_from_slice(&value.to_le_bytes());
        }
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&[0u8; 24]);
        for _ in 0..32 * 32 {
            ico.extend_from_slice(&[0, 0, 255, 255]);
        }
        ico.extend_from_slice(&[0u8; 32 * 4]);
        ico
    }

    #[cfg(windows)]
    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-icons-{tag}-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[cfg(windows)]
    const PATIENCE: Duration = Duration::from_millis(100);

    /// A user who holds an oplock on their `DisplayIcon` file, or on a folder above it, and never lets go costs that
    /// one icon a moment, not the inventory. Once the file is pinned, the only locks anyone can still take on it are
    /// ones a reading open does not wait for, so drawing it cannot be stalled either.
    #[cfg(windows)]
    #[test]
    fn an_oplock_holder_cannot_stall_the_icons() {
        use crate::platform::win::test_oplock::{hold, HANDLE as H, READ as R, WRITE as W};
        const ALL: u32 = 0x7;
        const READ_WRITE: u32 = 0x8000_0000 | 0x4000_0000;
        let dir = scratch("oplock");
        let folder = dir.join("Programs");
        std::fs::create_dir_all(&folder).expect("mkdir");
        let file = folder.join("app.ico");
        std::fs::write(&file, red_ico()).expect("write");
        let source = IconSource {
            path: file.to_string_lossy().into_owned(),
            index: 0,
        };
        let quick = |what: &str| {
            let started = Instant::now();
            assert!(platform::pin(&source.path, PATIENCE).is_none(), "{what}");
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{what}: {:?}",
                started.elapsed()
            );
        };
        let holder = hold(&file, R | W | H, READ_WRITE, ALL).expect("oplock on the file");
        quick("the file is held");
        drop(holder);
        // A folder lock with delete access: the pin, which does not share deleting, would wait for its handle part.
        let holder = hold(&folder, R | H, 0x8000_0000 | 0x0001_0000, ALL).expect("oplock on the folder");
        // What the pin's open of that folder did before: it waits for the holder.
        let plain_folder = folder.clone();
        let plain = std::thread::spawn(move || {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0x3)
                .custom_flags(0x0200_0000 | 0x0020_0000)
                .open(plain_folder)
                .map(drop)
        });
        std::thread::sleep(Duration::from_millis(500));
        assert!(!plain.is_finished(), "a plain open of the folder waits for the holder");
        quick("a folder is held");
        drop(holder);
        let _ = plain.join();
        let pinned = platform::pin(&source.path, PATIENCE).expect("nobody holds it now");
        // Pinned: a lock that makes readers wait cannot be had any more; one that does not can, and costs nothing.
        assert!(hold(&file, R | W | H, 0x8000_0000, 0x1).is_err());
        let holder = hold(&file, R | H, 0x8000_0000, 0x1).expect("a read-handle lock");
        let path = source.clone();
        let drawn = std::thread::spawn(move || platform::draw(&path));
        let started = Instant::now();
        while !drawn.is_finished() && started.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(drawn.is_finished(), "drawing waited for the holder");
        assert!(drawn.join().expect("draw").is_some());
        drop((holder, pinned));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The file is held open while Windows reads it, and that must not stop Windows from reading it.
    #[cfg(windows)]
    #[test]
    fn draws_an_icon_file_while_it_is_held_open() {
        let dir = scratch("ico");
        let file = dir.join("app.ico");
        std::fs::write(&file, red_ico()).expect("write");
        let source = IconSource {
            path: file.to_string_lossy().into_owned(),
            index: 0,
        };
        let pinned = platform::pin(&source.path, PATIENCE).expect("a plain file is opened");
        assert_eq!(pinned.stamp.len, red_ico().len() as u64);
        // While pinned, the file cannot be replaced.
        assert!(std::fs::write(&file, b"changed").is_err());
        assert!(std::fs::rename(&dir, dir.with_extension("moved")).is_err());
        // (`resolve` is left to `draws_system_icons`: its cache is shared by tests running at the same time.)
        let (w, h, bgra) = platform::draw(&source).expect("drawn while pinned");
        drop(pinned);
        assert_eq!((w, h), (ICON_SIZE, ICON_SIZE));
        assert!(bgra.as_chunks::<4>().0.iter().all(|p| p == &[0, 0, 255, 255]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A link anywhere in the path is never followed: not to draw, and not even to look at the file.
    #[cfg(windows)]
    #[test]
    fn paths_through_a_junction_are_not_followed() {
        let dir = scratch("junction");
        let target = dir.join("real");
        std::fs::create_dir_all(&target).expect("mkdir");
        std::fs::write(target.join("app.ico"), red_ico()).expect("write");
        let link = dir.join("link");
        let made = std::process::Command::new(crate::platform::system_program("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .expect("mklink");
        assert!(made.status.success());
        let through_link = link.join("app.ico").to_string_lossy().into_owned();
        assert!(platform::pin(&through_link, PATIENCE).is_none());
        assert!(platform::pin(&link.to_string_lossy(), PATIENCE).is_none());
        assert!(platform::pin(&target.join("app.ico").to_string_lossy(), PATIENCE).is_some());
        assert!(
            platform::pin(&target.to_string_lossy(), PATIENCE).is_none(),
            "a folder is not an icon file"
        );
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
