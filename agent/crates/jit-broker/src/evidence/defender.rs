//! Microsoft Defender: the custom file scan (D7) and endpoint posture. Reads the registry and the service manager; runs
//! `MpCmdRun.exe` only after its location passed the protected-location check.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

use super::{exclusions, parse, win};
use crate::sys::wide;
use crate::util::{clean_text_max, rfc3339};
use crate::wire::{scan_result, Posture, ScanEvidence};

const KEY_DEFENDER: &str = r"SOFTWARE\Microsoft\Windows Defender";
const KEY_DEFENDER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const KEY_ATP_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection";

/// One `MpCmdRun` scan at a time in this process. Running as SYSTEM, `MpCmdRun` holds a lock file in the SYSTEM
/// temporary folder for its whole scan, and one started meanwhile ends at once without scanning (see
/// [`parse::ended_without_scanning`]).
static SCANNER: Mutex<()> = Mutex::new(());
/// How long a scan waits for this process's other scans. It does not count against the scan's own time limit, so a
/// user who keeps the scanner busy with slow files only delays a later request's scan: turning its detection into
/// `timeout` would take this long, and every slow request on the way shows up for technicians.
const SCANNER_PATIENCE: Duration = Duration::from_secs(10 * 60);
/// When `MpCmdRun` ends without scanning because a SYSTEM job this lock does not cover holds its lock file, it is
/// tried again after a pause that doubles from the first up to the longest, for as long as the time limit leaves at
/// least [`LEAST_ATTEMPT`] after the pause; then the result is `error` (not scanned).
const RETRY_FIRST: Duration = Duration::from_millis(250);
const RETRY_LONGEST: Duration = Duration::from_secs(5);
const LEAST_ATTEMPT: Duration = Duration::from_secs(1);

fn hklm(path: &str) -> Option<RegKey> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
        .ok()
}

fn dword(path: &str, name: &str) -> Option<u32> {
    hklm(path)?.get_value::<u32, _>(name).ok()
}

/// A short version string from the registry (`1.1.26100.4`), cleaned.
fn version_string(path: &str, name: &str) -> Option<String> {
    let value: String = hklm(path)?.get_value(name).ok()?;
    Some(clean_text_max(&value, 64)).filter(|v| !v.is_empty())
}

/// Whether the `WinDefend` service is running (asked of the service manager with query rights only).
fn service_running() -> bool {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_STATUS,
    };
    let name = wide("WinDefend");
    // SAFETY: plain service manager calls; every handle opened here is closed here.
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return false;
        }
        let service = OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS);
        let mut running = false;
        if !service.is_null() {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            running = QueryServiceStatus(service, &mut status) != 0 && status.dwCurrentState == SERVICE_RUNNING;
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
        running
    }
}

/// Defender is the active antivirus: its service runs, it is not in passive mode (another product is primary, or
/// policy forces it), and antivirus is not turned off.
fn defender_active() -> bool {
    service_running()
        && dword(KEY_DEFENDER, "PassiveMode") != Some(1)
        && dword(KEY_ATP_POLICY, "ForceDefenderPassiveMode") != Some(1)
        && dword(KEY_DEFENDER, "DisableAntiVirus") != Some(1)
        && dword(KEY_DEFENDER, "DisableAntiSpyware") != Some(1)
        && dword(KEY_DEFENDER_POLICY, "DisableAntiSpyware") != Some(1)
}

/// Endpoint posture (see [`super::posture`]).
pub fn posture() -> Posture {
    let active = defender_active();
    let realtime_off =
        |key: &str| dword(&format!(r"{key}\Real-Time Protection"), "DisableRealtimeMonitoring") == Some(1);
    Posture {
        defender_active: active,
        realtime: active && !realtime_off(KEY_DEFENDER_POLICY) && !realtime_off(KEY_DEFENDER),
        // D28, gap 19: the broker has no way to tell whether the device is quarantined (isolated), so it says
        // unknown instead of guessing `false`.
        quarantined: None,
    }
}

/// Whether Defender can run a custom scan of one file on demand here: it is the active antivirus and its
/// `MpCmdRun.exe` passes the protected-location check (the capability report's `providers.scan.on_demand`).
pub fn on_demand() -> bool {
    defender_active() && mpcmdrun().is_ok()
}

/// The value names under one exclusion list (`Paths` or `Extensions`) of one Defender key. `Ok(empty)` when the list
/// does not exist; an error when it exists but cannot be read (the broker runs as SYSTEM, which may read them even
/// where administrators may not).
fn exclusion_list(root: &str, list: &str) -> std::io::Result<Vec<String>> {
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(format!(r"{root}\Exclusions\{list}"), KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for value in key.enum_values() {
        names.push(value?.0);
        // F15: a list too long to read whole counts as unreadable, never as cut short.
        if names.len() > MAX_EXCLUSIONS {
            return Err(too_many());
        }
    }
    Ok(names)
}

/// The most exclusions of one kind the broker reads; more count as unreadable (covered).
const MAX_EXCLUSIONS: usize = 4096;

fn too_many() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "more exclusions than the broker reads")
}

/// Exclusions delivered by device management (the Defender policy `ExcludedPaths` or `ExcludedExtensions`): one value
/// under `Policy Manager`, its items separated by `|` (security review F6). `Ok(empty)` when the key or the value does
/// not exist; an error when it exists but cannot be read or has a type other than text.
fn policy_manager_list(value: &str) -> std::io::Result<Vec<String>> {
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        format!(r"{KEY_DEFENDER_POLICY}\Policy Manager"),
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let raw = match key.get_raw_value(value) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    use winreg::enums::RegType::{REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ};
    if !matches!(raw.vtype, REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ) || raw.bytes.len() % 2 != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "not text"));
    }
    let units: Vec<u16> = raw
        .bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect();
    let items = parse::policy_manager_items(&String::from_utf16_lossy(&units));
    if items.len() > MAX_EXCLUSIONS {
        return Err(too_many());
    }
    Ok(items)
}

/// Whether a Defender path or extension exclusion (the regular and the policy lists, and those delivered by device
/// management) covers `path`. `None` when the
/// lists could not be read, which the caller counts as covered: the file then counts as not scanned.
fn excluded(path: &str) -> Option<bool> {
    let mut paths = Vec::new();
    let mut extensions = Vec::new();
    for root in [KEY_DEFENDER, KEY_DEFENDER_POLICY] {
        paths.extend(exclusion_list(root, "Paths").ok()?);
        extensions.extend(exclusion_list(root, "Extensions").ok()?);
    }
    paths.extend(policy_manager_list("ExcludedPaths").ok()?);
    extensions.extend(policy_manager_list("ExcludedExtensions").ok()?);
    let lookup = |name: &str| std::env::var(name).ok();
    Some(exclusions::covered(&paths, &extensions, path, &lookup))
}

/// `MpCmdRun.exe` candidates in order: each Defender platform folder newest first, then the one in Program Files.
fn mpcmdrun_candidates() -> Vec<PathBuf> {
    let platform_root = crate::sys::fs::program_data_dir().join(r"Microsoft\Windows Defender\Platform");
    let names: Vec<String> = std::fs::read_dir(&platform_root)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok()?.file_name().into_string().ok())
                .take(256)
                .collect()
        })
        .unwrap_or_default();
    let mut out: Vec<PathBuf> = parse::platforms_newest_first(&names)
        .into_iter()
        .map(|n| platform_root.join(n).join("MpCmdRun.exe"))
        .collect();
    out.push(crate::sys::fs::program_files_dir().join(r"Windows Defender\MpCmdRun.exe"));
    out
}

/// The `MpCmdRun.exe` to run: the first candidate that exists as a file, which must also be in a protected location
/// (no link in its path, nobody but administrators able to change it or its folders) on the system volume or an
/// internal disk (contract D21).
fn mpcmdrun() -> Result<PathBuf, String> {
    let found = mpcmdrun_candidates()
        .into_iter()
        .find(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .ok_or_else(|| "MpCmdRun.exe was not found".to_string())?;
    if !win::volume_kind(&found.to_string_lossy()).runs_in_place() {
        return Err("MpCmdRun.exe is not on the system volume or an internal disk".into());
    }
    match win::check_chain(&found, win::FILE_CHANGES, false, None) {
        Ok(reasons) if reasons.is_empty() => Ok(found),
        Ok(reasons) => Err(format!(
            "MpCmdRun.exe is not in a protected location ({})",
            reasons.join(", ")
        )),
        Err(e) => Err(format!("MpCmdRun.exe could not be checked: {e}")),
    }
}

/// See [`super::scan`].
pub fn scan(path: &Path, timeout: Duration) -> ScanEvidence {
    let mut out = ScanEvidence {
        engine: "defender".into(),
        result: scan_result::UNAVAILABLE.into(),
        threat: None,
        engine_version: version_string(&format!(r"{KEY_DEFENDER}\Signature Updates"), "EngineVersion"),
        signatures_version: version_string(&format!(r"{KEY_DEFENDER}\Signature Updates"), "AVSignatureVersion"),
        at: None,
        // The caller binds a completed scan to the content it covered (`super::bind_scan`).
        sha256: None,
        file_id: None,
    };
    if !defender_active() {
        return out;
    }
    let Some(target) = path.to_str() else {
        out.result = scan_result::ERROR.into();
        return out;
    };
    // Item 47: a file Defender is told to skip is not scanned, whatever MpCmdRun then says.
    match excluded(target) {
        Some(false) => {}
        Some(true) => {
            log::warn!(target: "evidence", "Defender scan not run: a Defender exclusion covers the file");
            return out;
        }
        None => {
            log::warn!(target: "evidence", "Defender scan not run: the Defender exclusions could not be read");
            return out;
        }
    }
    let program = match mpcmdrun() {
        Ok(p) => p,
        Err(e) => {
            log::warn!(target: "evidence", "Defender scan not run: {e}");
            out.result = scan_result::ERROR.into();
            return out;
        }
    };
    let working_dir = program
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::sys::fs::system_dir);
    let args = ["-Scan", "-ScanType", "3", "-File", target, "-DisableRemediation"];
    // The wait for this process's other scans has its own limit; the time limit starts when it is this scan's turn.
    let Some(_scanner) = lock_until(Instant::now() + SCANNER_PATIENCE) else {
        log::warn!(target: "evidence", "Defender scan not run: other scans kept the scanner busy for {} minutes",
            SCANNER_PATIENCE.as_secs() / 60);
        out.result = scan_result::TIMEOUT.into();
        return out;
    };
    let deadline = Instant::now() + timeout;
    let mut pause = RETRY_FIRST;
    let mut attempts = 0u32;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            out.result = scan_result::TIMEOUT.into();
            return out;
        }
        attempts += 1;
        let ran = match crate::sys::run::run(&program, &args, &working_dir, left, parse::MAX_SCAN_OUTPUT) {
            Ok(ran) => ran,
            Err(e) => {
                log::warn!(target: "evidence", "Defender scan could not start: {e}");
                out.result = scan_result::ERROR.into();
                return out;
            }
        };
        if parse::ended_without_scanning(ran.exit_code, ran.timed_out, &ran.output) {
            if deadline.saturating_duration_since(Instant::now()) > pause + LEAST_ATTEMPT {
                if attempts == 1 {
                    log::info!(target: "evidence", "MpCmdRun ended without scanning (another SYSTEM job holds its lock file); trying again until it is free");
                }
                std::thread::sleep(pause);
                pause = (pause * 2).min(RETRY_LONGEST);
                continue;
            }
            log::warn!(target: "evidence", "MpCmdRun ended without scanning {attempts} times within the time limit; the file counts as not scanned");
        }
        out.result = parse::scan_result_of(ran.exit_code, ran.timed_out, &ran.output).into();
        if out.result == scan_result::DETECTED {
            out.threat = parse::parse_threat(&ran.output);
        }
        out.at = Some(rfc3339(time::OffsetDateTime::now_utc()));
        return out;
    }
}

/// [`SCANNER`], waiting at most until `deadline`. A scan that panicked while holding it left nothing to repair (the
/// lock guards no data), so a poisoned lock is simply taken.
fn lock_until(deadline: Instant) -> Option<MutexGuard<'static, ()>> {
    loop {
        match SCANNER.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(TryLockError::WouldBlock) => {}
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads only (registry and service manager); the values depend on the machine.
    #[test]
    fn posture_is_consistent() {
        let p = posture();
        assert_eq!(p.quarantined, None, "unknown, never a guessed false");
        assert!(
            !p.realtime || p.defender_active,
            "real-time protection counts only while Defender is active"
        );
    }

    #[test]
    fn one_scan_at_a_time_within_the_time_limit() {
        let held = SCANNER.lock().unwrap_or_else(|p| p.into_inner());
        let started = Instant::now();
        assert!(
            lock_until(started + Duration::from_millis(150)).is_none(),
            "held elsewhere"
        );
        assert!(started.elapsed() >= Duration::from_millis(150));
        drop(held);
        assert!(lock_until(Instant::now()).is_some(), "free, even with no time left");
    }

    #[test]
    fn waiting_for_the_scanner_outlasts_several_scans() {
        // A scan's turn can be held up by others' scans, each up to the time limit, before it gives up unscanned.
        assert!(SCANNER_PATIENCE >= 4 * super::super::SCAN_TIMEOUT);
        assert!(RETRY_FIRST < RETRY_LONGEST && RETRY_LONGEST + LEAST_ATTEMPT < super::super::SCAN_TIMEOUT);
    }

    // Lab: run on the test VM. Needs `sys::fs::program_data_dir` and `program_files_dir`, and runs MpCmdRun.exe.
    #[test]
    #[ignore]
    fn a_harmless_file_scans_clean() {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let result = scan(
            &Path::new(&windows).join(r"System32\whoami.exe"),
            Duration::from_secs(120),
        );
        assert_eq!(result.engine, "defender");
        if posture().defender_active {
            assert_eq!(result.result, "no_detection", "{result:?}");
            assert!(result.at.is_some() && result.engine_version.is_some());
        } else {
            assert_eq!(result.result, "unavailable");
        }
    }
}
