//! Services panel, through the Service Control Manager.

use std::ptr::{null, null_mut};
use std::time::Duration;

use kajigger_common::paths::SERVICE_NAME;
use kajigger_common::protocol::GhostCall;
use kajigger_common::validate::is_valid_service_name;
use serde::Deserialize;
use serde_json::{json, Value};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QueryServiceConfig2W, QueryServiceConfigW,
    QueryServiceStatusEx, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_DESCRIPTIONW, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_STATE_ALL, SERVICE_STATUS_PROCESS,
    SERVICE_WIN32,
};

use super::ops::{expected, params, Outcome};
use super::winutil::{opt_wide, wide};
use crate::safety::SystemChange;

const MAX_DESCRIPTION: usize = 512;

pub fn run(name: &str, call: &GhostCall, permit: Option<&SystemChange>) -> Outcome {
    match name {
        "services.list" => list().into(),
        "services.control" => match permit {
            Some(p) => control(call, p),
            None => Outcome::refused("refused: agent is in safe mode"),
        },
        _ => Outcome::refused("unsupported operation"),
    }
}

/// A service manager or service handle, closed on drop.
struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle came from OpenSCManagerW/OpenServiceW and is closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

fn manager(access: u32) -> Result<Sc, String> {
    // SAFETY: null machine and database names mean the local, active database.
    let h = unsafe { OpenSCManagerW(null(), null(), access) };
    if h.is_null() {
        return Err(format!(
            "could not open the service manager: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(Sc(h))
}

fn open(scm: &Sc, name: &str, access: u32) -> Result<Sc, String> {
    let w = wide(name);
    // SAFETY: `w` is NUL-terminated and outlives the call.
    let h = unsafe { OpenServiceW(scm.0, w.as_ptr(), access) };
    if h.is_null() {
        return Err(format!(
            "could not open service {name}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(Sc(h))
}

pub fn state_name(state: u32) -> &'static str {
    match state {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

pub fn start_type_name(start: u32) -> &'static str {
    match start {
        0..=2 => "auto",
        4 => "disabled",
        _ => "manual",
    }
}

/// Two-call query helper: asks for the size, then fills a buffer aligned for the structure.
fn query_buffer(mut call: impl FnMut(*mut u8, u32, &mut u32) -> i32) -> Option<Vec<u64>> {
    let mut needed = 0u32;
    call(null_mut(), 0, &mut needed);
    if needed == 0 || needed > 1 << 20 {
        return None;
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    if call(buffer.as_mut_ptr() as *mut u8, (buffer.len() * 8) as u32, &mut needed) == 0 {
        return None;
    }
    Some(buffer)
}

/// What QueryServiceConfig reports that the panel shows.
#[derive(Default)]
struct Config {
    /// `dwServiceType`: drivers and Win32 services share the service manager.
    service_type: Option<u32>,
    start_type: Option<String>,
    account: Option<String>,
    description: Option<String>,
}

fn config(service: &Sc, with_description: bool) -> Config {
    let mut out = Config::default();
    if let Some(b) = query_buffer(|buf, size, needed| {
        // SAFETY: `buf` is null (size query) or a buffer of `size` bytes.
        unsafe { QueryServiceConfigW(service.0, buf as *mut QUERY_SERVICE_CONFIGW, size, needed) }
    }) {
        // SAFETY: the buffer holds a QUERY_SERVICE_CONFIGW followed by its strings.
        let c = unsafe { &*(b.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
        out.service_type = Some(c.dwServiceType);
        out.start_type = Some(start_type_name(c.dwStartType).to_string());
        out.account = Some(opt_wide(c.lpServiceStartName)).filter(|a| !a.is_empty());
    }
    if with_description {
        out.description = query_buffer(|buf, size, needed| {
            // SAFETY: as above.
            unsafe { QueryServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, buf, size, needed) }
        })
        .map(|b| {
            // SAFETY: the buffer holds a SERVICE_DESCRIPTIONW followed by its string.
            let d = unsafe { &*(b.as_ptr() as *const SERVICE_DESCRIPTIONW) };
            super::clip(opt_wide(d.lpDescription), MAX_DESCRIPTION)
        })
        .filter(|d| !d.is_empty());
    }
    out
}

/// Every Win32 service with its state, start type, account, process, and description.
pub fn list() -> Result<Value, String> {
    let scm = manager(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)?;
    let mut needed = 0u32;
    let mut returned = 0u32;
    let mut resume = 0u32;
    let mut buffer: Vec<u64> = Vec::new();
    // Grow until the whole list fits (it can change between calls).
    for _ in 0..4 {
        // SAFETY: the buffer pointer and size describe `buffer`; resume starts at 0 each pass.
        resume = 0;
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buffer.as_mut_ptr() as *mut u8,
                (buffer.len() * 8) as u32,
                &mut needed,
                &mut returned,
                &mut resume,
                null(),
            )
        };
        if ok != 0 {
            break;
        }
        if needed == 0 || needed > 16 << 20 {
            return Err(format!("could not list services: {}", std::io::Error::last_os_error()));
        }
        buffer = vec![0u64; (needed as usize).div_ceil(8) + 512];
        returned = 0;
    }
    let _ = resume;
    // SAFETY: on success the buffer starts with `returned` entries.
    let entries = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
            returned as usize,
        )
    };
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let name = opt_wide(e.lpServiceName);
        let c = open(&scm, &name, SERVICE_QUERY_CONFIG)
            .map(|service| config(&service, true))
            .unwrap_or_default();
        let pid = e.ServiceStatusProcess.dwProcessId;
        out.push(json!({
            "name": name,
            "display_name": opt_wide(e.lpDisplayName),
            "status": state_name(e.ServiceStatusProcess.dwCurrentState),
            "start_type": c.start_type,
            "account": c.account,
            "pid": if pid == 0 { Value::Null } else { json!(pid) },
            "description": c.description,
        }));
    }
    out.sort_by(|a, b| {
        a["display_name"]
            .as_str()
            .unwrap_or_default()
            .to_lowercase()
            .cmp(&b["display_name"].as_str().unwrap_or_default().to_lowercase())
    });
    Ok(json!({ "services": out }))
}

/// The current state, start type, and process of one service.
pub fn status(name: &str) -> Result<Value, String> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let service = open(&scm, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)?;
    // SAFETY: zero is a valid SERVICE_STATUS_PROCESS.
    let mut st: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    // SAFETY: the buffer is one SERVICE_STATUS_PROCESS.
    let ok = unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            &mut st as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(format!(
            "could not read the state of {name}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(json!({
        "status": state_name(st.dwCurrentState),
        "start_type": config(&service, false).start_type,
        "pid": if st.dwProcessId == 0 { Value::Null } else { json!(st.dwProcessId) },
    }))
}

/// True when the field the technician saw differs from the current one.
fn moved(expect: &Value, current: &Value, key: &str) -> bool {
    expected(expect, key).is_some_and(|want| current.get(key) != Some(want))
}

#[derive(Deserialize)]
struct ControlParams {
    name: String,
    action: String,
    #[serde(default)]
    startup: Option<String>,
}

fn control(call: &GhostCall, permit: &SystemChange) -> Outcome {
    let p: ControlParams = match params(&call.params) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let (name, action) = match parse_service_request(&p) {
        Ok(x) => x,
        Err(e) => return Outcome::refused(e),
    };
    if let Err(e) = require_win32_service(&name) {
        return Outcome::refused(e);
    }
    let current = match status(&name) {
        Ok(v) => v,
        Err(e) => return Outcome::failed(e),
    };
    if ["status", "start_type", "pid"]
        .iter()
        .any(|k| moved(&call.expect, &current, k))
    {
        return Outcome::stale(current);
    }
    if let Err(e) = control_service(permit, &name, action) {
        return Outcome::failed(e);
    }
    match status(&name) {
        Ok(v) => Outcome::ok(v),
        Err(e) => Outcome::failed(format!("the change was made, but the new state could not be read: {e}")),
    }
}

/// Whether a service type is a program the panel lists, not a driver.
fn is_win32_type(service_type: u32) -> bool {
    service_type & SERVICE_WIN32 != 0
}

/// The panel lists Win32 services only, and it changes only those. Kernel and file system drivers share the
/// service manager: stopping a security product's driver, or disabling a boot driver (the computer then no longer
/// starts), is not something a services grant was given for.
fn require_win32_service(name: &str) -> Result<(), String> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let service = open(&scm, name, SERVICE_QUERY_CONFIG)?;
    match config(&service, false).service_type {
        Some(t) if is_win32_type(t) => Ok(()),
        Some(_) => Err(format!(
            "{name} is a driver, not a service; Ghost Shell does not change drivers"
        )),
        None => Err(format!(
            "could not read the configuration of {name}: {}",
            std::io::Error::last_os_error()
        )),
    }
}

pub fn restart_for_spooler(permit: &SystemChange) -> Result<Value, String> {
    let request = ControlParams {
        name: "Spooler".into(),
        action: "restart".into(),
        startup: None,
    };
    let (name, action) = parse_service_request(&request)?;
    control_service(permit, &name, action)?;
    status(&name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceAction {
    Start,
    Stop,
    Restart,
    SetStartup(Startup),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Startup {
    Auto,
    Manual,
    Disabled,
}

/// Validates a `services.control` request. The agent's own service is off
/// limits: stopping or disabling it would cut the device off from management.
fn parse_service_request(payload: &ControlParams) -> Result<(String, ServiceAction), String> {
    if !is_valid_service_name(&payload.name) {
        return Err("invalid service name".to_string());
    }
    if payload.name.eq_ignore_ascii_case(SERVICE_NAME)
        || payload
            .name
            .eq_ignore_ascii_case(kajigger_common::paths::legacy::SERVICE_NAME)
    {
        return Err("the agent's own service cannot be controlled from Ghost Shell".to_string());
    }
    let action = match payload.action.as_str() {
        "start" => ServiceAction::Start,
        "stop" => ServiceAction::Stop,
        "restart" => ServiceAction::Restart,
        "set_startup" => ServiceAction::SetStartup(match payload.startup.as_deref() {
            Some("auto") => Startup::Auto,
            Some("manual") => Startup::Manual,
            Some("disabled") => Startup::Disabled,
            _ => return Err("startup must be auto, manual, or disabled".to_string()),
        }),
        other => return Err(format!("unknown service action {other:?}")),
    };
    Ok((payload.name.clone(), action))
}

fn control_service(_permit: &SystemChange, name: &str, action: ServiceAction) -> Result<String, String> {
    use std::time::Instant;
    use windows_service::service::{Service, ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("could not open the service manager: {e}"))?;
    let access =
        ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let service = manager
        .open_service(name, access)
        .map_err(|e| format!("could not open service {name}: {e}"))?;

    let state = |service: &Service| {
        service
            .query_status()
            .map(|s| s.current_state)
            .map_err(|e| e.to_string())
    };
    let wait_for = |service: &Service, wanted: ServiceState, limit: Duration| -> Result<(), String> {
        let deadline = Instant::now() + limit;
        loop {
            if state(service)? == wanted {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!("service {name} did not reach the expected state in time"));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    };
    let stop = |service: &Service| -> Result<(), String> {
        if state(service)? != ServiceState::Stopped {
            service
                .stop()
                .map_err(|e| format!("could not stop service {name}: {e}"))?;
            wait_for(service, ServiceState::Stopped, Duration::from_secs(60))?;
        }
        Ok(())
    };
    let start = |service: &Service| -> Result<(), String> {
        if state(service)? != ServiceState::Running {
            service
                .start::<&str>(&[])
                .map_err(|e| format!("could not start service {name}: {e}"))?;
            wait_for(service, ServiceState::Running, Duration::from_secs(60))?;
        }
        Ok(())
    };

    match action {
        ServiceAction::Start => start(&service).map(|()| format!("Service {name} is running.")),
        ServiceAction::Stop => stop(&service).map(|()| format!("Service {name} is stopped.")),
        ServiceAction::Restart => {
            stop(&service)?;
            start(&service).map(|()| format!("Service {name} was restarted."))
        }
        ServiceAction::SetStartup(startup) => {
            use windows_sys::Win32::System::Services::{
                ChangeServiceConfigW, SERVICE_AUTO_START, SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_NO_CHANGE,
            };
            let start_type = match startup {
                Startup::Auto => SERVICE_AUTO_START,
                Startup::Manual => SERVICE_DEMAND_START,
                Startup::Disabled => SERVICE_DISABLED,
            };
            // Only the start type changes; every other setting is left as it is.
            // SAFETY: the handle is valid while `service` lives; all optional
            // pointers are null, which means "no change".
            let ok = unsafe {
                ChangeServiceConfigW(
                    service.raw_handle() as _,
                    SERVICE_NO_CHANGE,
                    start_type,
                    SERVICE_NO_CHANGE,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "could not change the startup type of {name}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(format!("Startup type of {name} changed."))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_requests_are_validated() {
        let req = |name: &str, action: &str, startup: Option<&str>| ControlParams {
            name: name.into(),
            action: action.into(),
            startup: startup.map(str::to_string),
        };
        assert_eq!(
            parse_service_request(&req("Spooler", "restart", None)),
            Ok(("Spooler".to_string(), ServiceAction::Restart))
        );
        assert_eq!(
            parse_service_request(&req("Spooler", "set_startup", Some("disabled"))),
            Ok(("Spooler".to_string(), ServiceAction::SetStartup(Startup::Disabled)))
        );
        assert!(parse_service_request(&req("Spooler", "set_startup", None)).is_err());
        assert!(parse_service_request(&req("Spooler", "set_startup", Some("boot"))).is_err());
        assert!(parse_service_request(&req("Spooler", "delete", None)).is_err());
        assert!(parse_service_request(&req("Spooler & calc", "stop", None)).is_err());
        assert!(parse_service_request(&req("a\\b", "stop", None)).is_err());
        for action in ["start", "stop", "restart", "set_startup"] {
            assert!(
                parse_service_request(&req("kajiggeragent", action, Some("disabled"))).is_err(),
                "{action}"
            );
        }
    }

    #[test]
    fn drivers_are_not_changed() {
        // SERVICE_KERNEL_DRIVER, SERVICE_FILE_SYSTEM_DRIVER; own and shared processes, also interactive.
        assert!(!is_win32_type(0x1));
        assert!(!is_win32_type(0x2));
        assert!(is_win32_type(0x10));
        assert!(is_win32_type(0x20));
        assert!(is_win32_type(0x110));
        assert!(is_win32_type(0x50));
        // A real boot driver and a real service on every Windows install.
        assert!(require_win32_service("disk").unwrap_err().contains("is a driver"));
        assert!(require_win32_service("RpcSs").is_ok());
        assert!(require_win32_service("NoSuchServiceHere").is_err());
    }

    #[test]
    fn names_match_the_inventory() {
        assert_eq!(state_name(4), "running");
        assert_eq!(state_name(2), "start_pending");
        assert_eq!(start_type_name(2), "auto");
        assert_eq!(start_type_name(3), "manual");
        assert_eq!(start_type_name(4), "disabled");
    }

    #[test]
    fn stale_detection_only_uses_fields_that_were_seen() {
        let current = json!({"status": "running", "start_type": "auto", "pid": 4120});
        assert!(!moved(&json!({}), &current, "status"));
        assert!(!moved(&json!({"status": "running"}), &current, "status"));
        assert!(moved(&json!({"status": "stopped"}), &current, "status"));
        assert!(moved(&json!({"pid": 99}), &current, "pid"));
    }

    #[test]
    fn the_local_service_list_reads() {
        let v = list().expect("service list");
        let services = v["services"].as_array().unwrap();
        assert!(services.len() > 20);
        let rpc = services.iter().find(|s| s["name"] == "RpcSs").expect("RpcSs is listed");
        assert_eq!(rpc["status"], "running");
        assert_eq!(rpc["start_type"], "auto");
        assert_eq!(status("RpcSs").unwrap()["status"], "running");
    }
}
