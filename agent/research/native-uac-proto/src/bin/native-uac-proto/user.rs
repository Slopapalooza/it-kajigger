//! The requester (lab only): runs as the signed-in standard user in their session and starts what needs elevation,
//! recording when it asked and what the caller got back (process, exit code, or Windows' cancel result).
//! Jobs run on their own threads; `job` waits for one's result.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use itkj_native_uac_proto::proto::{USER_PIPE, USER_SDDL};
use itkj_native_uac_proto::{facts, log};
use serde_json::{json, Value};
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows::Win32::System::Com::{
    CoGetObject, CoInitializeEx, BIND_OPTS, BIND_OPTS3, CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED,
    COINIT_DISABLE_OLE1DDE,
};
use windows::Win32::System::Threading::{GetExitCodeProcess, GetProcessId, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows::core::w;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::HBRUSH;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetForegroundWindow, GetMessageW, GetWindowRect, LoadCursorW,
    RegisterClassW, TranslateMessage, IDC_ARROW, MSG, SW_SHOWNORMAL, WINDOW_EX_STYLE, WM_CLOSE, WNDCLASSW,
    WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

use crate::pipesrv;

#[derive(Default)]
struct Jobs {
    next: u64,
    done: HashMap<u64, Value>,
}

fn jobs() -> &'static (Mutex<Jobs>, Condvar) {
    static J: OnceLock<(Mutex<Jobs>, Condvar)> = OnceLock::new();
    J.get_or_init(|| (Mutex::new(Jobs::default()), Condvar::new()))
}

/// The requester's own visible window. UAC shows the prompt on the secure desktop only when the requesting program
/// is in the foreground (as after a real click); otherwise the prompt waits in the taskbar. The lab hand clicks this
/// window first, exactly as a user clicks a button in an app.
fn window() -> HWND {
    static WIN: OnceLock<isize> = OnceLock::new();
    let h = *WIN.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // SAFETY: a window and message loop owned by this thread for the life of the process.
            unsafe {
                let inst = GetModuleHandleW(None).unwrap_or_default();
                let cls = w!("ITKJLabRequester");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(wndproc),
                    hInstance: inst.into(),
                    lpszClassName: cls,
                    hbrBackground: HBRUSH(6 as *mut c_void), // COLOR_WINDOW + 1
                    hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
                    ..Default::default()
                };
                RegisterClassW(&wc);
                // Topmost, so no window the tests open (a target's console, a console started elevated) can cover it.
                let hwnd = CreateWindowExW(
                    WINDOW_EX_STYLE(0x0000_0008), // WS_EX_TOPMOST
                    cls,
                    w!("ITKJ lab requester"),
                    WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                    40,
                    40,
                    360,
                    160,
                    None,
                    None,
                    Some(inst.into()),
                    None,
                )
                .unwrap_or_default();
                let _ = tx.send(hwnd.0 as isize);
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });
        rx.recv().unwrap_or(0)
    });
    HWND(h as *mut c_void)
}

unsafe extern "system" fn wndproc(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if msg == WM_CLOSE {
        return LRESULT(0);
    }
    // SAFETY: default handling for this thread's own window.
    unsafe { DefWindowProcW(h, msg, w, l) }
}

fn window_info() -> Value {
    let h = window();
    let mut r = RECT::default();
    // SAFETY: plain calls on our own window.
    let _ = unsafe { GetWindowRect(h, &mut r) };
    let fg = unsafe { GetForegroundWindow() };
    json!({ "hwnd": h.0 as isize, "rect": [r.left, r.top, r.right, r.bottom], "foreground": fg == h, "foreground_hwnd": fg.0 as isize })
}

/// Waits until our window is in the foreground; returns (is_foreground, when).
fn wait_foreground(ms: u64) -> (bool, f64) {
    let h = window();
    let deadline = Instant::now() + Duration::from_millis(ms);
    loop {
        // SAFETY: plain call.
        if unsafe { GetForegroundWindow() } == h {
            return (true, log::now_ms());
        }
        if Instant::now() > deadline {
            return (false, log::now_ms());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn agent() -> Value {
    let _ = window();
    let e = pipesrv::serve(USER_PIPE, USER_SDDL, Arc::new(|m, _| handle(m)));
    json!({ "error": e })
}

fn start(f: impl FnOnce() -> Value + Send + 'static) -> Value {
    let id = {
        let mut j = jobs().0.lock().unwrap_or_else(|p| p.into_inner());
        j.next += 1;
        j.next
    };
    let t0 = log::now_ms();
    std::thread::spawn(move || {
        let mut r = f();
        r["job"] = id.into();
        let mut j = jobs().0.lock().unwrap_or_else(|p| p.into_inner());
        j.done.insert(id, r);
        jobs().1.notify_all();
    });
    json!({ "ok": true, "job": id, "t_queued": t0 })
}

fn com() {
    // SAFETY: initializes COM for this job thread.
    let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
}

/// `ShellExecuteExW` with `verb` (usually "runas"), then waits for the process and reads its exit code.
fn elevate(file: String, params: String, verb: String, wait_ms: u32, fg_ms: u64) -> Value {
    com();
    let (fg, t_fg) = if fg_ms > 0 { wait_foreground(fg_ms) } else { (false, 0.0) };
    let (wfile, wparams, wverb) = (HSTRING::from(file.as_str()), HSTRING::from(params.as_str()), HSTRING::from(verb.as_str()));
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: if verb.is_empty() { PCWSTR::null() } else { PCWSTR(wverb.as_ptr()) },
        lpFile: PCWSTR(wfile.as_ptr()),
        lpParameters: if params.is_empty() { PCWSTR::null() } else { PCWSTR(wparams.as_ptr()) },
        nShow: SW_SHOWNORMAL.0,
        hwnd: window(),
        ..Default::default()
    };
    let t0 = log::now_ms();
    // SAFETY: a fully initialized structure whose strings outlive the call.
    let r = unsafe { ShellExecuteExW(&mut sei) };
    let t_return = log::now_ms();
    match r {
        Ok(()) => {
            if sei.hProcess.is_invalid() || sei.hProcess.0.is_null() {
                return json!({ "t0": t0, "t_return": t_return, "fg": fg, "t_fg": t_fg, "started": true, "process": null });
            }
            // SAFETY: the process handle ShellExecuteExW returned; closed below.
            let pid = unsafe { GetProcessId(sei.hProcess) };
            let facts_now = facts::process_facts(pid);
            // SAFETY: as above.
            let waited = unsafe { WaitForSingleObject(sei.hProcess, wait_ms) } == WAIT_OBJECT_0;
            let mut code = 0u32;
            // SAFETY: as above.
            let _ = unsafe { GetExitCodeProcess(sei.hProcess, &mut code) };
            // SAFETY: as above.
            let _ = unsafe { CloseHandle(sei.hProcess) };
            json!({ "t0": t0, "t_return": t_return, "fg": fg, "t_fg": t_fg, "t_end": log::now_ms(), "started": true, "pid": pid, "exited": waited, "exit_code": if waited { Some(code) } else { None }, "seen_by_caller": facts_now })
        }
        Err(e) => json!({ "t0": t0, "t_return": t_return, "fg": fg, "t_fg": t_fg, "started": false, "error": format!("0x{:08x}", e.code().0 as u32), "win32": e.code().0 as u32 & 0xFFFF, "message": e.message() }),
    }
}

/// COM elevation moniker: `Elevation:Administrator!new:{clsid}` (a class registered for elevation).
fn com_elevate(clsid: String, fg_ms: u64) -> Value {
    com();
    let (fg, t_fg) = if fg_ms > 0 { wait_foreground(fg_ms) } else { (false, 0.0) };
    let name = HSTRING::from(format!("Elevation:Administrator!new:{clsid}"));
    let mut bo = BIND_OPTS3::default();
    bo.Base.Base.cbStruct = std::mem::size_of::<BIND_OPTS3>() as u32;
    bo.Base.dwClassContext = CLSCTX_LOCAL_SERVER.0;
    // SAFETY: plain call.
    bo.hwnd = window();
    let t0 = log::now_ms();
    // SAFETY: a valid moniker string and bind options.
    let r: windows::core::Result<windows::core::IUnknown> =
        unsafe { CoGetObject(&name, Some(&bo as *const BIND_OPTS3 as *const BIND_OPTS)) };
    let t1 = log::now_ms();
    let out = match &r {
        Ok(_) => json!({ "t0": t0, "t_return": t1, "fg": fg, "t_fg": t_fg, "created": true }),
        Err(e) => json!({ "t0": t0, "t_return": t1, "fg": fg, "t_fg": t_fg, "created": false, "error": format!("0x{:08x}", e.code().0 as u32), "message": e.message() }),
    };
    // Keep the elevated server alive briefly so the broker sees its process.
    std::thread::sleep(Duration::from_secs(3));
    drop(r);
    out
}

fn run(exe: String, args: Vec<String>, wait_ms: u64) -> Value {
    let t0 = log::now_ms();
    let child = std::process::Command::new(&exe).args(&args).spawn();
    match child {
        Ok(mut c) => {
            let deadline = Instant::now() + Duration::from_millis(wait_ms);
            loop {
                if let Ok(Some(st)) = c.try_wait() {
                    return json!({ "t0": t0, "t_end": log::now_ms(), "pid": c.id(), "exit_code": st.code() });
                }
                if Instant::now() > deadline {
                    return json!({ "t0": t0, "pid": c.id(), "exited": false });
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Err(e) => json!({ "t0": t0, "error": e.to_string() }),
    }
}

fn handle(m: Value) -> Value {
    let s = |k: &str| m[k].as_str().unwrap_or("").to_string();
    match m["cmd"].as_str().unwrap_or("") {
        "ping" => json!({ "ok": true, "me": facts::this_process(), "window": window_info() }),
        "window" => json!({ "ok": true, "window": window_info() }),
        "elevate" => {
            let (file, args, wait) = (s("file"), s("args"), m["wait_ms"].as_u64().unwrap_or(60000) as u32);
            let verb = m["verb"].as_str().unwrap_or("runas").to_string();
            let fg = m["fg_ms"].as_u64().unwrap_or(8000);
            start(move || elevate(file, args, verb, wait, fg))
        }
        "com" => {
            let clsid = s("clsid");
            let fg = m["fg_ms"].as_u64().unwrap_or(8000);
            start(move || com_elevate(clsid, fg))
        }
        "run" => {
            let exe = s("exe");
            let args: Vec<String> = m["args"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            let wait = m["wait_ms"].as_u64().unwrap_or(120_000);
            start(move || run(exe, args, wait))
        }
        // The requester operating a dialog it opened itself (P2: an attacker program driving its own credential
        // dialog). Finds the element whose name contains `contains` in windows of `proc`, then selects or invokes it.
        "ui" => {
            let procs: Vec<String> = m["proc"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            let want = s("contains");
            let action = s("action");
            let ct = m["control_type"].as_i64();
            let r = (|| -> Result<Value, String> {
                let u = crate::uia::Uia::new()?;
                let wins = crate::lab::windows_of(&procs);
                let mut all = Vec::new();
                for (h, pid) in &wins {
                    let root = u.from_hwnd(*h)?;
                    for n in u.walk(&root, 40, 1500) {
                        let name = n.props["name"].as_str().unwrap_or("").to_string();
                        if action == "dump" {
                            let mut p = n.props.clone();
                            p["depth"] = n.depth.into();
                            all.push(p);
                            continue;
                        }
                        if name.contains(&want) && ct.map(|c| n.props["control_type"].as_i64() == Some(c)).unwrap_or(true) {
                            crate::uia::act(&n.el, &action)?;
                            return Ok(json!({ "acted": action, "element": n.props, "window": h, "pid": pid, "t": log::now_ms() }));
                        }
                    }
                }
                if action == "dump" {
                    return Ok(json!({ "nodes": all, "windows": wins }));
                }
                Err(format!("no element containing {want:?} in {} windows of {procs:?}", wins.len()))
            })();
            match r {
                Ok(mut v) => {
                    v["ok"] = true.into();
                    v
                }
                Err(e) => json!({ "ok": false, "error": e }),
            }
        }
        "job" => {
            let id = m["job"].as_u64().unwrap_or(0);
            let deadline = Instant::now() + Duration::from_millis(m["wait_ms"].as_u64().unwrap_or(30000));
            let mut j = jobs().0.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                if let Some(r) = j.done.get(&id) {
                    let mut r = r.clone();
                    r["ok"] = true.into();
                    r["done"] = true.into();
                    return r;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return json!({ "ok": true, "done": false, "job": id });
                }
                j = jobs().1.wait_timeout(j, left).map(|(g, _)| g).unwrap_or_else(|p| p.into_inner().0);
            }
        }
        _ => json!({ "ok": false, "reason": "unknown cmd" }),
    }
}

#[allow(dead_code)]
fn _unused(_: *const c_void) {}
