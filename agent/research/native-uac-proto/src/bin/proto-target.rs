//! P1/P2/P6/P7 target (research only): a program with an elevation manifest (`requireAdministrator`). It records who
//! it runs as and exits with the code it was given, so the waiting caller's view and the program's own can be compared.
//!
//! ```text
//! proto-target [--tag T] [--exit N] [--sleep MS] [--child] [--admin-write] [--second] [--user-settings] [--profile-work]
//! ```
//! Writes `C:\itkj\io\target\<tag>-<pid>.json` (tag defaults to `explorer`) when it starts and again when done. The
//! work flags run after `--sleep`, so in P6 they happen after the credential was closed:
//! - `--child`: starts `cmd.exe /c exit 0` and writes a file (the program keeps working).
//! - `--admin-write`: writes `HKLM\SOFTWARE\ITKJ-Proto-Work` and a file under `C:\Program Files\ITKJ-Proto-Work`
//!   (needs administrator rights).
//! - `--second`: starts itself again with the `runas` verb, as an installer starts a second elevated process, and waits.
//! - `--user-settings`: reads, then writes, a per-user setting (`HKCU\Software\ITKJ-Proto`, `%APPDATA%\ITKJ-Proto`).
//! - `--profile-work`: as an updater in the user's profile: writes next to its own file and under `%LOCALAPPDATA%`.

// No console window: a console opened as the temporary account would take the foreground from the requester.
#![windows_subsystem = "windows"]

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    use itkj_native_uac_proto::{facts, log};
    use serde_json::json;
    use std::process::Command;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |name: &str| args.iter().any(|a| a == name);
    let val = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let started = log::now_ms();
    let tag = val("--tag").unwrap_or_else(|| "explorer".into());
    let code: i32 = val("--exit").and_then(|v| v.parse().ok()).unwrap_or(0);
    let sleep: u64 = val("--sleep").and_then(|v| v.parse().ok()).unwrap_or(0);
    let me = facts::this_process();
    let profile = std::env::var("USERPROFILE").ok();
    let _ = std::fs::create_dir_all(r"C:\itkj\io\target");
    let pid = std::process::id();
    let out = format!(r"C:\itkj\io\target\{tag}-{pid}.json");
    let write = |extra: serde_json::Value| {
        let v = json!({ "started_ms": started, "tag": tag, "exit": code, "me": me, "userprofile": profile, "extra": extra });
        let _ = std::fs::write(&out, serde_json::to_string_pretty(&v).unwrap_or_default());
    };
    write(json!({ "phase": "started" }));
    if sleep > 0 {
        std::thread::sleep(std::time::Duration::from_millis(sleep));
    }
    let mut extra = json!({ "phase": "done", "work_ms": log::now_ms() });
    let reg = |a: &[&str]| -> (bool, String) {
        match Command::new(r"C:\Windows\System32\reg.exe").args(a).output() {
            Ok(o) => (o.status.success(), String::from_utf8_lossy(&o.stdout).trim().to_string()),
            Err(e) => (false, e.to_string()),
        }
    };
    if has("--child") {
        let child = Command::new(r"C:\Windows\System32\cmd.exe").args(["/c", "exit 0"]).status();
        extra["child"] = json!(child.map(|s| s.code()).map_err(|e| e.to_string()).ok());
        let f = format!(r"C:\itkj\io\target\{tag}-{pid}.written");
        extra["file_write"] = json!(std::fs::write(&f, b"ok").is_ok());
    }
    if has("--admin-write") {
        let (ok, _) = reg(&["add", r"HKLM\SOFTWARE\ITKJ-Proto-Work", "/v", &tag, "/t", "REG_SZ", "/d", &pid.to_string(), "/f"]);
        let dir = r"C:\Program Files\ITKJ-Proto-Work";
        let file_ok = std::fs::create_dir_all(dir).is_ok() && std::fs::write(format!(r"{dir}\{tag}.txt"), pid.to_string()).is_ok();
        extra["admin_write"] = json!({ "hklm": ok, "program_files": file_ok, "ms": log::now_ms() });
    }
    if has("--second") {
        extra["second"] = second(&tag);
    }
    if has("--user-settings") {
        let key = r"HKCU\Software\ITKJ-Proto";
        let (_, before) = reg(&["query", key, "/v", "Setting"]);
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        let file = format!(r"{appdata}\ITKJ-Proto\settings.txt");
        let file_before = std::fs::read_to_string(&file).ok();
        let (ok, _) = reg(&["add", key, "/v", "Setting", "/t", "REG_SZ", "/d", &tag, "/f"]);
        let _ = std::fs::create_dir_all(format!(r"{appdata}\ITKJ-Proto"));
        let file_ok = std::fs::write(&file, &tag).is_ok();
        let previous = before.lines().find(|l| l.contains("Setting")).and_then(|l| l.split_whitespace().last()).map(String::from);
        extra["user_settings"] = json!({ "registry_before": previous, "file_before": file_before, "registry_written": ok, "file": file, "file_written": file_ok });
    }
    if has("--profile-work") {
        let exe = std::env::current_exe().ok();
        let dir = exe.as_ref().and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let beside = dir.as_ref().map(|d| d.join(format!("updated-{tag}.txt")));
        let beside_ok = beside.as_ref().map(|p| std::fs::write(p, pid.to_string()).is_ok());
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let state = format!(r"{local}\ITKJ-Proto\state-{tag}.txt");
        let _ = std::fs::create_dir_all(format!(r"{local}\ITKJ-Proto"));
        let state_ok = std::fs::write(&state, pid.to_string()).is_ok();
        extra["profile_work"] = json!({ "exe": exe, "beside": beside, "beside_written": beside_ok, "localappdata": local, "state": state, "state_written": state_ok });
    }
    extra["done_ms"] = json!(log::now_ms());
    write(extra);
    std::process::exit(code);
}

/// Starts this program again with the `runas` verb (as an installer starts a second elevated process) and waits.
#[cfg(windows)]
fn second(tag: &str) -> serde_json::Value {
    use serde_json::json;
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let Ok(exe) = std::env::current_exe() else { return json!({ "error": "no exe path" }) };
    let file = HSTRING::from(exe.as_os_str());
    let params = HSTRING::from(format!("--tag {tag}-second --exit 7 --sleep 1500"));
    let verb = HSTRING::from("runas");
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    let t0 = itkj_native_uac_proto::log::now_ms();
    // SAFETY: a fully initialized structure whose strings outlive the call.
    match unsafe { ShellExecuteExW(&mut sei) } {
        Ok(()) if !sei.hProcess.is_invalid() && !sei.hProcess.0.is_null() => {
            // SAFETY: the process handle ShellExecuteExW returned; closed below.
            let waited = unsafe { WaitForSingleObject(sei.hProcess, 60000) } == WAIT_OBJECT_0;
            let mut code = 0u32;
            // SAFETY: as above.
            let _ = unsafe { GetExitCodeProcess(sei.hProcess, &mut code) };
            // SAFETY: as above.
            let _ = unsafe { CloseHandle(sei.hProcess) };
            json!({ "started": true, "exited": waited, "exit_code": code, "ms": itkj_native_uac_proto::log::now_ms() - t0 })
        }
        Ok(()) => json!({ "started": true, "process": null }),
        Err(e) => json!({ "started": false, "error": format!("0x{:08x}", e.code().0 as u32) }),
    }
}
