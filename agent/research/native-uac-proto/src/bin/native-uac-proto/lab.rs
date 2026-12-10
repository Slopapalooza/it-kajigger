//! The lab hand (lab only, never part of the product): a LocalSystem process in the console session, started on the
//! secure desktop (`WinSta0\Winlogon`), that stands in for the user's eyes and hand. It finds the prompt, measures when
//! the password box is ready for typing, clicks and types with real input (`SendInput`), and takes screenshots. It
//! reads a password from a file on the clone and types it without ever writing it anywhere else.

use std::sync::Arc;
use std::time::Duration;

use itkj_native_uac_proto::proto::{ADMIN_SDDL, LAB_PIPE};
use itkj_native_uac_proto::{facts, log, wipe};
use serde_json::{json, Value};
use windows::core::{BOOL, HSTRING, PWSTR};
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits, ReleaseDC,
    SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, SRCCOPY,
};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenDesktopW, OpenInputDesktop, SetThreadDesktop, DESKTOP_ACCESS_FLAGS,
    DESKTOP_CONTROL_FLAGS, UOI_NAME,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_WHEEL, MOUSEINPUT,
    VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetSystemMetrics, GetWindowThreadProcessId, IsWindowVisible, SetCursorPos, SetProcessDPIAware,
    SM_CXSCREEN, SM_CYSCREEN,
};

use crate::pipesrv;
use crate::uia::Uia;

pub fn agent() -> Value {
    // SAFETY: plain call; coordinates are physical pixels from here on.
    let _ = unsafe { SetProcessDPIAware() };
    let e = pipesrv::serve(LAB_PIPE, ADMIN_SDDL, Arc::new(|m, _| handle(m)));
    json!({ "error": e })
}

fn pids_of(names: &[String]) -> Vec<u32> {
    facts::all_processes()
        .into_iter()
        .filter(|(_, _, n)| names.iter().any(|w| n.eq_ignore_ascii_case(w)))
        .map(|(p, _, _)| p)
        .collect()
}

fn consent_pids() -> Vec<u32> {
    pids_of(&["consent.exe".to_string()])
}

unsafe extern "system" fn enum_cb(h: HWND, lp: LPARAM) -> BOOL {
    // SAFETY: `lp` is the address of the Vec below, alive during EnumWindows.
    let v = unsafe { &mut *(lp.0 as *mut Vec<(isize, u32)>) };
    let mut pid = 0u32;
    // SAFETY: plain calls on an enumerated window.
    unsafe {
        GetWindowThreadProcessId(h, Some(&mut pid));
        if IsWindowVisible(h).as_bool() {
            v.push((h.0 as isize, pid));
        }
    }
    BOOL(1)
}

/// Visible top-level windows on this thread's desktop owned by consent.exe.
fn consent_windows() -> Vec<(isize, u32)> {
    windows_of(&["consent.exe".to_string()])
}

/// Visible top-level windows on this thread's desktop owned by processes with these image names.
pub(crate) fn windows_of(names: &[String]) -> Vec<(isize, u32)> {
    let pids = pids_of(names);
    let mut all: Vec<(isize, u32)> = Vec::new();
    // SAFETY: callback and pointer valid for the call.
    let _ = unsafe { EnumWindows(Some(enum_cb), LPARAM(&mut all as *mut _ as isize)) };
    all.into_iter().filter(|(_, p)| pids.contains(p)).collect()
}

fn input_desktop() -> Option<String> {
    // SAFETY: plain call; the handle is closed below.
    let d = unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(0x0001)) }.ok()?;
    let mut buf = [0u16; 128];
    let mut need = 0u32;
    // SAFETY: valid buffer.
    let r = unsafe { GetUserObjectInformationW(HANDLE(d.0), UOI_NAME, Some(buf.as_mut_ptr() as *mut _), 256, Some(&mut need)) };
    // SAFETY: closes the handle from OpenInputDesktop.
    let _ = unsafe { CloseDesktop(d) };
    r.ok()?;
    Some(String::from_utf16_lossy(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(0)]))
}

/// Runs `f` on a fresh thread attached to the current input desktop (secure or the user's), where `SendInput` works.
fn on_input<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    std::thread::spawn(move || -> Result<T, String> {
        // SAFETY: a fresh thread with no windows may switch desktops; the handle stays open for the thread's life.
        unsafe {
            let d = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(0x1FF)).map_err(|e| format!("OpenInputDesktop: {e}"))?;
            SetThreadDesktop(d).map_err(|e| format!("SetThreadDesktop: {e}"))?;
        }
        Ok(f())
    })
    .join()
    .unwrap_or_else(|_| Err("panic".into()))
}

fn keys(events: Vec<(u16, bool)>) {
    for (vk, up) in events {
        let i = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT { wVk: VIRTUAL_KEY(vk), dwFlags: if up { KEYEVENTF_KEYUP } else { Default::default() }, ..Default::default() },
            },
        };
        // SAFETY: plain input call.
        unsafe { SendInput(&[i], std::mem::size_of::<INPUT>() as i32) };
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn type_text(t: &str) -> usize {
    let mut n = 0;
    for c in t.encode_utf16() {
        let mk = |up: bool| INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT { wScan: c, dwFlags: if up { KEYEVENTF_UNICODE | KEYEVENTF_KEYUP } else { KEYEVENTF_UNICODE }, ..Default::default() },
            },
        };
        // SAFETY: plain input call.
        unsafe { SendInput(&[mk(false), mk(true)], std::mem::size_of::<INPUT>() as i32) };
        n += 1;
        std::thread::sleep(Duration::from_millis(8));
    }
    n
}

fn click(x: i32, y: i32) {
    // SAFETY: plain input calls on this (the input) desktop.
    unsafe {
        let _ = SetCursorPos(x, y);
        std::thread::sleep(Duration::from_millis(60));
        let mk = |f| INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 { mi: MOUSEINPUT { dwFlags: f, ..Default::default() } },
        };
        SendInput(&[mk(MOUSEEVENTF_LEFTDOWN)], std::mem::size_of::<INPUT>() as i32);
        std::thread::sleep(Duration::from_millis(50));
        SendInput(&[mk(MOUSEEVENTF_LEFTUP)], std::mem::size_of::<INPUT>() as i32);
    }
}

/// Moves the pointer to (x, y) in `steps` real input events, with no button pressed (rerun R4: does moving the mouse
/// over the prompt keep it open?).
fn move_to(x: i32, y: i32, steps: i32) {
    // SAFETY: plain input calls on this (the input) desktop.
    unsafe {
        let (cx, cy) = (GetSystemMetrics(SM_CXSCREEN).max(2), GetSystemMetrics(SM_CYSCREEN).max(2));
        let mut p = windows::Win32::Foundation::POINT::default();
        let _ = windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut p);
        let steps = steps.max(1);
        for k in 1..=steps {
            let (px, py) = (p.x + (x - p.x) * k / steps, p.y + (y - p.y) * k / steps);
            let i = INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: px * 65535 / (cx - 1),
                        dy: py * 65535 / (cy - 1),
                        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                        ..Default::default()
                    },
                },
            };
            SendInput(&[i], std::mem::size_of::<INPUT>() as i32);
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}

fn wheel(x: i32, y: i32, delta: i32) {
    // SAFETY: plain input calls on this (the input) desktop.
    unsafe {
        let _ = SetCursorPos(x, y);
        std::thread::sleep(Duration::from_millis(40));
        let i = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 { mi: MOUSEINPUT { mouseData: delta as u32, dwFlags: MOUSEEVENTF_WHEEL, ..Default::default() } },
        };
        SendInput(&[i], std::mem::size_of::<INPUT>() as i32);
    }
}

fn rect_of(v: &Value) -> [i64; 4] {
    let r = &v["rect"];
    [0, 1, 2, 3].map(|i| r[i].as_i64().unwrap_or(0))
}

/// Clicks the credential tile (a list item under "More choices") whose texts contain `want`, scrolling the dialog
/// with the mouse wheel until the item is fully visible, as a user would.
fn click_tile(u: &Uia, want: &str, tries: usize, procs: &[String]) -> Result<Value, String> {
    for attempt in 0..tries {
        let (nodes, _) = dump(u, procs)?;
        let view = nodes
            .iter()
            .find(|n| n["depth"] == 1 && n["control_type"] == 50033)
            .map(rect_of)
            .ok_or("no dialog scroll view")?;
        let mut target = None;
        for (i, n) in nodes.iter().enumerate() {
            if n["control_type"] != 50007 {
                continue;
            }
            let d = n["depth"].as_u64().unwrap_or(0);
            let texts: Vec<&str> = nodes[i + 1..]
                .iter()
                .take_while(|c| c["depth"].as_u64().unwrap_or(0) > d)
                .filter_map(|c| c["name"].as_str())
                .collect();
            if texts.iter().any(|t| t.contains(want)) {
                target = Some((n.clone(), texts.iter().map(|t| t.to_string()).collect::<Vec<_>>()));
                break;
            }
        }
        let (item, texts) = target.ok_or_else(|| format!("no tile containing {want:?}"))?;
        let r = rect_of(&item);
        if r[3] - r[1] > 10 && r[1] >= view[1] && r[3] <= view[3] {
            let (x, y) = (((r[0] + r[2]) / 2) as i32, ((r[1] + r[3]) / 2) as i32);
            on_input(move || click(x, y))?;
            return Ok(json!({ "clicked": [x, y], "item": item["name"], "texts": texts, "scrolls": attempt, "t": log::now_ms() }));
        }
        let (x, y) = (((view[0] + view[2]) / 2) as i32, ((view[1] + view[3]) / 2) as i32);
        let delta = if r[3] - r[1] > 10 && r[1] < view[1] { 120 } else { -120 };
        on_input(move || wheel(x, y, delta))?;
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!("tile {want:?} not reachable after {tries} scrolls"))
}

fn key(vk: u16) {
    let mk = |up: bool| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT { wVk: VIRTUAL_KEY(vk), dwFlags: if up { KEYEVENTF_KEYUP } else { Default::default() }, ..Default::default() },
        },
    };
    // SAFETY: plain input calls.
    unsafe {
        SendInput(&[mk(false)], std::mem::size_of::<INPUT>() as i32);
        SendInput(&[mk(true)], std::mem::size_of::<INPUT>() as i32);
    }
}

/// Types a file's text as Unicode key events. Returns the number of characters (never the text).
fn type_secret(file: &str) -> Result<usize, String> {
    let mut s = std::fs::read_to_string(file).map_err(|e| format!("read: {e}"))?;
    let mut n = 0;
    for c in s.trim().encode_utf16() {
        let mk = |up: bool| INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wScan: c,
                    dwFlags: if up { KEYEVENTF_UNICODE | KEYEVENTF_KEYUP } else { KEYEVENTF_UNICODE },
                    ..Default::default()
                },
            },
        };
        // SAFETY: plain input calls.
        unsafe {
            SendInput(&[mk(false), mk(true)], std::mem::size_of::<INPUT>() as i32);
        }
        n += 1;
        std::thread::sleep(Duration::from_millis(8));
    }
    wipe(&mut s);
    Ok(n)
}

/// Saves the screen of `desktop` ("input", "Winlogon" or "Default") as a 24-bit BMP.
fn shot(out: &str, desktop: &str) -> Result<String, String> {
    let out = out.to_string();
    let desktop = desktop.to_string();
    std::thread::spawn(move || -> Result<String, String> {
        // SAFETY: a fresh thread with no windows may switch desktops; the handle is kept for the thread's life.
        unsafe {
            let d = if desktop == "input" {
                OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(0x1FF)).map_err(|e| format!("OpenInputDesktop: {e}"))?
            } else {
                OpenDesktopW(&HSTRING::from(desktop.as_str()), DESKTOP_CONTROL_FLAGS(0), false, 0x1FF).map_err(|e| format!("OpenDesktop: {e}"))?
            };
            SetThreadDesktop(d).map_err(|e| format!("SetThreadDesktop: {e}"))?;
            let (w, h) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
            let screen = GetDC(None);
            let mem = CreateCompatibleDC(Some(screen));
            let bmp = CreateCompatibleBitmap(screen, w, h);
            let old = SelectObject(mem, bmp.into());
            let _ = BitBlt(mem, 0, 0, w, h, Some(screen), 0, 0, SRCCOPY | CAPTUREBLT);
            let stride = ((w * 3 + 3) & !3) as usize;
            let mut px = vec![0u8; stride * h as usize];
            let mut bi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: h,
                    biPlanes: 1,
                    biBitCount: 24,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            GetDIBits(mem, bmp, 0, h as u32, Some(px.as_mut_ptr() as *mut _), &mut bi, DIB_RGB_COLORS);
            SelectObject(mem, old);
            let _ = DeleteObject(bmp.into());
            let _ = DeleteDC(mem);
            ReleaseDC(None, screen);
            let mut f = Vec::with_capacity(54 + px.len());
            f.extend_from_slice(b"BM");
            f.extend_from_slice(&((54 + px.len()) as u32).to_le_bytes());
            f.extend_from_slice(&[0, 0, 0, 0]);
            f.extend_from_slice(&54u32.to_le_bytes());
            f.extend_from_slice(&40u32.to_le_bytes());
            f.extend_from_slice(&w.to_le_bytes());
            f.extend_from_slice(&h.to_le_bytes());
            f.extend_from_slice(&1u16.to_le_bytes());
            f.extend_from_slice(&24u16.to_le_bytes());
            f.extend_from_slice(&[0u8; 24]);
            f.extend_from_slice(&px);
            std::fs::write(&out, f).map_err(|e| format!("write: {e}"))?;
            Ok(format!("{w}x{h}"))
        }
    })
    .join()
    .unwrap_or_else(|_| Err("panic".into()))
}

/// The prompt's element list (UI Automation), for finding what to click and for reading the tile's status.
fn dump(u: &Uia, procs: &[String]) -> Result<(Vec<Value>, Vec<crate::uia::Node>), String> {
    let wins = windows_of(procs);
    let (h, _) = *wins.first().ok_or_else(|| format!("no window of {procs:?} on this desktop"))?;
    let root = u.from_hwnd(h)?;
    let nodes = u.walk(&root, 40, 1500);
    let json: Vec<Value> = nodes
        .iter()
        .map(|n| {
            let mut p = n.props.clone();
            p["depth"] = n.depth.into();
            p
        })
        .collect();
    Ok((json, nodes))
}

/// `"desktop": "input"` runs a UI command on a fresh thread attached to the input desktop (the user's desktop when no
/// secure prompt is up), so the lab hand can also read and click ordinary dialogs. `"proc": [names]` picks whose
/// window to read (default consent.exe).
fn handle(m: Value) -> Value {
    if m["desktop"] == "input" {
        let mut here = m.clone();
        here["desktop"] = "here".into();
        return on_input(move || handle_here(here)).unwrap_or_else(|e| json!({ "ok": false, "error": e }));
    }
    handle_here(m)
}

fn handle_here(m: Value) -> Value {
    let cmd = m["cmd"].as_str().unwrap_or("").to_string();
    let procs: Vec<String> = m["proc"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["consent.exe".to_string()]);
    let r = (|| -> Result<Value, String> {
        match cmd.as_str() {
            "ping" => Ok(json!({ "me": facts::this_process(), "input_desktop": input_desktop() })),
            "input-desktop" => Ok(json!({ "input_desktop": input_desktop() })),
            "wait-prompt" => {
                let timeout = m["timeout_ms"].as_f64().unwrap_or(20000.0);
                let poll = m["poll_ms"].as_u64().unwrap_or(10);
                let start = log::now_ms();
                let u = Uia::new()?;
                let (mut t_consent, mut t_window, mut t_usable) = (None, None, None);
                let mut last_focus = Value::Null;
                let mut pid = 0u32;
                let mut hwnd = 0isize;
                while log::now_ms() - start < timeout {
                    let pids = consent_pids();
                    if !pids.is_empty() {
                        let now = log::now_ms();
                        t_consent.get_or_insert(now);
                        if t_window.is_none() {
                            if let Some((h, p)) = consent_windows().first() {
                                t_window = Some(log::now_ms());
                                hwnd = *h;
                                pid = *p;
                            }
                        }
                        if let Ok(f) = u.focused() {
                            let p = u.props(&f);
                            if pids.contains(&(p["pid"].as_u64().unwrap_or(0) as u32)) {
                                if p["password"] == true && p["enabled"] == true {
                                    t_usable = Some(log::now_ms());
                                    last_focus = p;
                                    break;
                                }
                                last_focus = p;
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(poll));
                }
                Ok(json!({
                    "found": t_usable.is_some(), "t_consent": t_consent, "t_window": t_window, "t_usable": t_usable,
                    "consent_pid": pid, "hwnd": hwnd, "focused": last_focus, "input_desktop": input_desktop(),
                }))
            }
            "wait-gone" => {
                let timeout = m["timeout_ms"].as_f64().unwrap_or(20000.0);
                let start = log::now_ms();
                while log::now_ms() - start < timeout {
                    if consent_pids().is_empty() {
                        return Ok(json!({ "gone": true, "t": log::now_ms() }));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(json!({ "gone": false }))
            }
            "focused" => {
                let u = Uia::new()?;
                Ok(u.props(&u.focused()?))
            }
            "dump" => {
                let u = Uia::new()?;
                let (nodes, _) = dump(&u, &procs)?;
                Ok(json!({ "nodes": nodes, "windows": windows_of(&procs) }))
            }
            "texts" => {
                let u = Uia::new()?;
                let (nodes, _) = dump(&u, &procs)?;
                let t: Vec<Value> = nodes
                    .iter()
                    .filter(|n| !n["name"].as_str().unwrap_or("").is_empty())
                    .map(|n| json!([n["name"], n["control_type"], n["automation_id"], n["offscreen"]]))
                    .collect();
                Ok(json!({ "texts": t, "t": log::now_ms() }))
            }
            "click-name" => {
                let want = m["name"].as_str().unwrap_or("");
                let contains = m["contains"] == true;
                let nth = m["nth"].as_u64().unwrap_or(0) as usize;
                let ct = m["control_type"].as_i64();
                let u = Uia::new()?;
                let (_, nodes) = dump(&u, &procs)?;
                let hit = nodes
                    .iter()
                    .filter(|n| {
                        let name = n.props["name"].as_str().unwrap_or("");
                        (if contains { name.contains(want) } else { name == want })
                            && ct.map(|c| n.props["control_type"].as_i64() == Some(c)).unwrap_or(true)
                            && n.props["offscreen"] == false
                    })
                    .nth(nth)
                    .ok_or_else(|| format!("no element named {want:?}"))?;
                let r = &hit.props["rect"];
                let (x, y) = (
                    ((r[0].as_i64().unwrap_or(0) + r[2].as_i64().unwrap_or(0)) / 2) as i32,
                    ((r[1].as_i64().unwrap_or(0) + r[3].as_i64().unwrap_or(0)) / 2) as i32,
                );
                on_input(move || click(x, y))?;
                Ok(json!({ "clicked": [x, y], "element": hit.props, "t": log::now_ms() }))
            }
            "click-tile" => {
                let u = Uia::new()?;
                click_tile(&u, m["contains"].as_str().unwrap_or(""), m["tries"].as_u64().unwrap_or(12) as usize, &procs)
            }
            "click" => {
                let (x, y) = (m["x"].as_i64().unwrap_or(0) as i32, m["y"].as_i64().unwrap_or(0) as i32);
                on_input(move || click(x, y))?;
                Ok(json!({ "t": log::now_ms() }))
            }
            "move" => {
                let (x, y) = (m["x"].as_i64().unwrap_or(0) as i32, m["y"].as_i64().unwrap_or(0) as i32);
                let steps = m["steps"].as_i64().unwrap_or(20) as i32;
                on_input(move || move_to(x, y, steps))?;
                Ok(json!({ "t": log::now_ms() }))
            }
            "key" => {
                let vk = m["vk"].as_u64().unwrap_or(0x0D) as u16;
                on_input(move || key(vk))?;
                Ok(json!({ "t": log::now_ms() }))
            }
            "keys" => {
                let ev: Vec<(u16, bool)> = m["keys"].as_array().map(|a| a.iter().map(|k| (k[0].as_u64().unwrap_or(0) as u16, k[1].as_u64() == Some(1))).collect()).unwrap_or_default();
                on_input(move || keys(ev))?;
                Ok(json!({ "t": log::now_ms() }))
            }
            "text" => {
                let t = m["text"].as_str().unwrap_or("").to_string();
                let n = on_input(move || type_text(&t))?;
                Ok(json!({ "typed_chars": n, "t": log::now_ms() }))
            }
            "type-secret" => {
                let f = m["file"].as_str().unwrap_or("").to_string();
                let n = on_input(move || type_secret(&f))??;
                Ok(json!({ "typed_chars": n, "t": log::now_ms() }))
            }
            "shot" => {
                // "here" (set by `handle` for input-desktop commands) means the input desktop too.
                let desktop = m["desktop"].as_str().filter(|d| *d != "here").unwrap_or("input");
                let size = shot(m["out"].as_str().unwrap_or(r"C:\itkj\io\shot.bmp"), desktop)?;
                Ok(json!({ "size": size }))
            }
            "run" => {
                let exe = m["exe"].as_str().unwrap_or("");
                let args: Vec<String> = m["args"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
                let o = std::process::Command::new(exe).args(&args).output().map_err(|e| format!("run: {e}"))?;
                Ok(json!({ "code": o.status.code(), "stdout": String::from_utf8_lossy(&o.stdout), "stderr": String::from_utf8_lossy(&o.stderr) }))
            }
            _ => Err("unknown cmd".into()),
        }
    })();
    match r {
        Ok(mut v) => {
            if let Some(o) = v.as_object_mut() {
                o.insert("ok".into(), true.into());
            } else {
                v = json!({ "ok": true, "value": v });
            }
            v
        }
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

/// Unused import guard for `PWSTR` on some toolchains.
#[allow(dead_code)]
fn _unused(_: PWSTR) {}
