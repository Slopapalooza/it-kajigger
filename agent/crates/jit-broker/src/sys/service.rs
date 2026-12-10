//! Windows services: running as one (both services live in this program) and managing them through the SCM.
//!
//! OWNER: platform subagent C. Use the `windows-service` crate.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_service::service::{
    PowerEventParam, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceSidType, ServiceStartType, ServiceState, ServiceStatus, ServiceType, SessionChangeReason,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, SetServiceObjectSecurity, SC_HANDLE,
    SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_NO_CHANGE, SERVICE_REQUIRED_PRIVILEGES_INFOW,
};

use super::fs::SecurityDescriptor;
use super::wide;

/// Access rules of both services: SYSTEM and Administrators full control; Interactive, Service, and Authenticated
/// Users may only query the configuration and status, interrogate, enumerate dependents, and read the rules
/// (`CC LC LO SW RC`). Nobody else may start, stop, pause, or send custom controls (`RP WP DT CR`).
pub const SERVICE_SDDL: &str = concat!(
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)",
    "(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)(A;;CCLCSWLORC;;;AU)"
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionReason {
    ConsoleConnect,
    ConsoleDisconnect,
    RemoteConnect,
    RemoteDisconnect,
    Logon,
    Logoff,
    Lock,
    Unlock,
    Other,
}

/// What the SCM tells a running service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceEvent {
    Stop,
    Session {
        reason: SessionReason,
        session_id: u32,
    },
    /// Resumed from sleep or hibernation (`PBT_APMRESUMEAUTOMATIC`).
    Resume,
    /// About to sleep (`PBT_APMSUSPEND`).
    Suspend,
    Custom(u32),
}

/// Which of the two services this process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    Broker,
    Supervisor,
}

impl Which {
    fn service_name(self) -> &'static str {
        match self {
            Which::Broker => kajigger_jit_common::consts::BROKER_SERVICE,
            Which::Supervisor => kajigger_jit_common::consts::SUPERVISOR_SERVICE,
        }
    }
}

type Body = fn(Receiver<ServiceEvent>) -> anyhow::Result<()>;

/// The body `run` was given; set once per process.
static BODY: OnceLock<Body> = OnceLock::new();
/// What went wrong on the service thread, for `run` to return.
static FAILURE: Mutex<Option<String>> = Mutex::new(None);
/// The status handle of the running service, for [`report_stopping`].
static STATUS_HANDLE: OnceLock<service_control_handler::ServiceStatusHandle> = OnceLock::new();

/// Tells the SCM the service is stopping (`SERVICE_STOP_PENDING`, wait hint 30 s) with a rising checkpoint, so
/// `sc stop` and the installer see progress while leases close. Does nothing outside a service.
pub fn report_stopping(checkpoint: u32) {
    if let Some(h) = STATUS_HANDLE.get() {
        let _ = h.set_service_status(status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
            checkpoint,
        ));
    }
}

define_windows_service!(ffi_broker_main, broker_main);
define_windows_service!(ffi_supervisor_main, supervisor_main);

fn broker_main(_arguments: Vec<OsString>) {
    service_main(Which::Broker);
}

fn supervisor_main(_arguments: Vec<OsString>) {
    service_main(Which::Supervisor);
}

fn session_reason(reason: SessionChangeReason) -> SessionReason {
    match reason {
        SessionChangeReason::ConsoleConnect => SessionReason::ConsoleConnect,
        SessionChangeReason::ConsoleDisconnect => SessionReason::ConsoleDisconnect,
        SessionChangeReason::RemoteConnect => SessionReason::RemoteConnect,
        SessionChangeReason::RemoteDisconnect => SessionReason::RemoteDisconnect,
        SessionChangeReason::SessionLogon => SessionReason::Logon,
        SessionChangeReason::SessionLogoff => SessionReason::Logoff,
        SessionChangeReason::SessionLock => SessionReason::Lock,
        SessionChangeReason::SessionUnlock => SessionReason::Unlock,
        _ => SessionReason::Other,
    }
}

/// How a control maps to an event and what the handler answers the SCM (pure).
fn map_control(which: Which, control: ServiceControl) -> (Option<ServiceEvent>, ServiceControlHandlerResult) {
    use ServiceControlHandlerResult::{NoError, NotImplemented};
    match control {
        ServiceControl::Stop | ServiceControl::Shutdown => (Some(ServiceEvent::Stop), NoError),
        ServiceControl::Interrogate => (None, NoError),
        ServiceControl::SessionChange(p) => (
            Some(ServiceEvent::Session {
                reason: session_reason(p.reason),
                session_id: p.notification.session_id,
            }),
            NoError,
        ),
        // Every power event is answered with NO_ERROR (anything else would deny a suspend query).
        ServiceControl::PowerEvent(PowerEventParam::ResumeAutomatic) => (Some(ServiceEvent::Resume), NoError),
        ServiceControl::PowerEvent(PowerEventParam::Suspend) => (Some(ServiceEvent::Suspend), NoError),
        ServiceControl::PowerEvent(_) => (None, NoError),
        ServiceControl::UserEvent(code) if which == Which::Broker => {
            (Some(ServiceEvent::Custom(code.to_raw())), NoError)
        }
        _ => (None, NotImplemented),
    }
}

fn status(state: ServiceState, accept: ServiceControlAccept, exit: ServiceExitCode, checkpoint: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: exit,
        checkpoint,
        wait_hint: if matches!(state, ServiceState::StartPending | ServiceState::StopPending) {
            Duration::from_secs(30)
        } else {
            Duration::ZERO
        },
        process_id: None,
    }
}

fn record_failure(msg: String) {
    log::error!(target: "service", "{msg}");
    *FAILURE.lock().unwrap_or_else(|p| p.into_inner()) = Some(msg);
}

fn service_main(which: Which) {
    let Some(body) = BODY.get().copied() else {
        record_failure("the service started without a body".into());
        return;
    };
    let (tx, rx): (Sender<ServiceEvent>, Receiver<ServiceEvent>) = channel();
    let handler = move |control| {
        let (event, answer) = map_control(which, control);
        if let Some(event) = event {
            let _ = tx.send(event);
        }
        answer
    };
    let handle = match service_control_handler::register(which.service_name(), handler) {
        Ok(h) => h,
        Err(e) => {
            record_failure(format!(
                "could not register the service control handler: {}",
                service_error(e)
            ));
            return;
        }
    };
    let _ = STATUS_HANDLE.set(handle);
    let none = ServiceControlAccept::empty();
    let ok = ServiceExitCode::Win32(0);
    if let Err(e) = handle.set_service_status(status(ServiceState::StartPending, none, ok, 1)) {
        record_failure(format!("could not report the service state: {}", service_error(e)));
        return;
    }
    let accept = ServiceControlAccept::STOP
        | ServiceControlAccept::SHUTDOWN
        | ServiceControlAccept::SESSION_CHANGE
        | ServiceControlAccept::POWER_EVENT;
    let outcome = match handle.set_service_status(status(ServiceState::Running, accept, ok, 0)) {
        Err(e) => Err(format!("could not report the service state: {}", service_error(e))),
        Ok(()) => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || body(rx))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("the service failed: {e:#}")),
            Err(_) => Err("the service failed: a panic in the service body".to_string()),
        },
    };
    let exit = match &outcome {
        Ok(()) => ok,
        Err(_) => ServiceExitCode::ServiceSpecific(1),
    };
    if let Err(msg) = outcome {
        record_failure(msg);
    }
    let _ = handle.set_service_status(status(ServiceState::Stopped, none, exit, 0));
}

/// Connects to the SCM as `which` (blocking until the service stops) and calls `body` on the service thread with
/// the events the SCM sends. The broker accepts stop, session change, power event, and the custom controls; the
/// supervisor accepts stop, session change, and power event. Reports `StartPending`, then `Running` right before
/// calling `body`, then `Stopped` (exit code 0, or a service-specific code 1 when `body` returned an error) when it
/// returns. Fails at once when the process was not started by the SCM.
pub fn run(which: Which, body: fn(Receiver<ServiceEvent>) -> anyhow::Result<()>) -> anyhow::Result<()> {
    if BODY.set(body).is_err() {
        anyhow::bail!("the service is already running in this process");
    }
    let started = match which {
        Which::Broker => service_dispatcher::start(which.service_name(), ffi_broker_main),
        Which::Supervisor => service_dispatcher::start(which.service_name(), ffi_supervisor_main),
    };
    if let Err(e) = started {
        anyhow::bail!(
            "could not connect to the service manager (this command is only for the Windows service manager): {}",
            service_error(e)
        );
    }
    if let Some(msg) = FAILURE.lock().unwrap_or_else(|p| p.into_inner()).take() {
        anyhow::bail!(msg);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvcState {
    Missing,
    Stopped,
    StartPending,
    StopPending,
    Running,
    Other,
}

fn service_error(e: windows_service::Error) -> io::Error {
    match e {
        windows_service::Error::Winapi(e) => e,
        other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
    }
}

fn is_code(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

fn manager(access: ServiceManagerAccess) -> io::Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access).map_err(service_error)
}

/// Opens a service; `Ok(None)` when it does not exist.
fn open(name: &str, access: ServiceAccess) -> io::Result<Option<windows_service::service::Service>> {
    match manager(ServiceManagerAccess::CONNECT)?.open_service(name, access) {
        Ok(s) => Ok(Some(s)),
        Err(e) => {
            let e = service_error(e);
            if is_code(&e, ERROR_SERVICE_DOES_NOT_EXIST) {
                Ok(None)
            } else {
                Err(e)
            }
        }
    }
}

fn svc_state(state: ServiceState) -> SvcState {
    match state {
        ServiceState::Stopped => SvcState::Stopped,
        ServiceState::StartPending => SvcState::StartPending,
        ServiceState::StopPending => SvcState::StopPending,
        ServiceState::Running => SvcState::Running,
        _ => SvcState::Other,
    }
}

/// State and process ID (when running) of a service.
pub fn query(name: &str) -> (SvcState, Option<u32>) {
    match open(name, ServiceAccess::QUERY_STATUS) {
        Ok(None) => (SvcState::Missing, None),
        Ok(Some(service)) => match service.query_status() {
            Ok(s) => (svc_state(s.current_state), s.process_id.filter(|&p| p != 0)),
            Err(_) => (SvcState::Other, None),
        },
        Err(_) => (SvcState::Other, None),
    }
}

pub struct ServiceSpec<'a> {
    pub name: &'a str,
    pub display_name: &'a str,
    pub description: &'a str,
    pub exe: &'a Path,
    /// Arguments after the program, for example `["service", "broker"]`.
    pub args: &'a [&'a str],
    /// `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO`: the only privileges the service process keeps.
    pub privileges: &'a [&'a str],
}

/// The service command line (pure): the program always quoted, then plain-word arguments.
pub(crate) fn command_line(exe: &Path, args: &[&str]) -> io::Result<String> {
    let exe = exe
        .to_str()
        .ok_or_else(|| super::err("the program path is not valid text"))?;
    if !Path::new(exe).is_absolute() || exe.contains('"') || exe.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the program path is not a plain absolute path",
        ));
    }
    let mut line = format!("\"{exe}\"");
    for arg in args {
        if arg.is_empty() || !arg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a service argument is not a plain word",
            ));
        }
        line.push(' ');
        line.push_str(arg);
    }
    Ok(line)
}

/// Privilege names as a double-NUL-terminated UTF-16 list (pure).
pub(crate) fn privilege_multi_sz(privileges: &[&str]) -> io::Result<Vec<u16>> {
    let mut out = Vec::new();
    for p in privileges {
        if !p.starts_with("Se") || p.len() > 64 || !p.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a privilege name"));
        }
        out.extend(p.encode_utf16());
        out.push(0);
    }
    out.push(0);
    if privileges.is_empty() {
        out.push(0);
    }
    Ok(out)
}

/// Creates the service, or updates the configuration of an existing one: own process, LocalSystem, automatic
/// start, normal error control, the binary path quoted, description, restart on failure (after 5 s, 10 s, 30 s;
/// failure count reset after one day; failure actions also on non-crash stops with an error), service SID type
/// unrestricted, the required privileges, and the access rules [`SERVICE_SDDL`].
pub fn install(spec: &ServiceSpec) -> io::Result<()> {
    let command = command_line(spec.exe, spec.args)?;
    let privileges = privilege_multi_sz(spec.privileges)?;
    let info = ServiceInfo {
        name: spec.name.into(),
        display_name: spec.display_name.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: spec.exe.to_path_buf(),
        launch_arguments: spec.args.iter().map(OsString::from).collect(),
        dependencies: vec![],
        // LocalSystem.
        account_name: None,
        account_password: None,
    };
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::QUERY_CONFIG
        | ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::START
        | ServiceAccess::READ_CONTROL
        | ServiceAccess::WRITE_DAC;
    let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let service = match manager.open_service(spec.name, access) {
        Ok(existing) => {
            existing.change_config(&info).map_err(service_error)?;
            existing
        }
        Err(_) => manager.create_service(&info, access).map_err(service_error)?,
    };
    let handle = service.raw_handle();
    // The access rules first, so the service is never left with the default rules after this call.
    set_dacl(handle)?;

    // The binary path exactly as wanted (the crate quotes only paths with spaces).
    let command_w = wide(&command);
    // SAFETY: the handle is open with SERVICE_CHANGE_CONFIG; every string is NUL-terminated or null.
    let ok = unsafe {
        ChangeServiceConfigW(
            handle,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            command_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    service.set_description(spec.description).map_err(service_error)?;
    let restart = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(secs),
    };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(5), restart(10), restart(30)]),
        })
        .map_err(service_error)?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(service_error)?;
    service
        .set_config_service_sid_info(ServiceSidType::Unrestricted)
        .map_err(service_error)?;

    let mut info = SERVICE_REQUIRED_PRIVILEGES_INFOW {
        pmszRequiredPrivileges: privileges.as_ptr() as *mut u16,
    };
    // SAFETY: the handle has SERVICE_CHANGE_CONFIG; `info` points at a double-NUL-terminated list that outlives the
    // call.
    let ok = unsafe {
        ChangeServiceConfig2W(
            handle,
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
            &mut info as *mut SERVICE_REQUIRED_PRIVILEGES_INFOW as *const std::ffi::c_void,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Replaces the DACL of an open service with [`SERVICE_SDDL`] (`SetServiceObjectSecurity`). Changes the machine.
fn set_dacl(handle: SC_HANDLE) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(SERVICE_SDDL)?;
    // SAFETY: the handle is open with WRITE_DAC; the descriptor is valid while `sd` lives.
    if unsafe { SetServiceObjectSecurity(handle, DACL_SECURITY_INFORMATION, sd.ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets the access rules [`SERVICE_SDDL`] on an installed service. [`install`] already does this for every service
/// it creates or updates. Changes the machine.
#[allow(dead_code)] // For repairing the rules of services installed by an earlier build.
pub fn set_service_dacl(name: &str) -> io::Result<()> {
    let service = open(name, ServiceAccess::READ_CONTROL | ServiceAccess::WRITE_DAC)?
        .ok_or_else(|| io::Error::from_raw_os_error(ERROR_SERVICE_DOES_NOT_EXIST as i32))?;
    set_dacl(service.raw_handle())
}

/// Starts a service; `Ok` when it is running or already was.
pub fn start(name: &str) -> io::Result<()> {
    let service = open(name, ServiceAccess::QUERY_STATUS | ServiceAccess::START)?
        .ok_or_else(|| io::Error::from_raw_os_error(ERROR_SERVICE_DOES_NOT_EXIST as i32))?;
    if service.query_status().map_err(service_error)?.current_state == ServiceState::Running {
        return Ok(());
    }
    if let Err(e) = service.start::<&OsStr>(&[]) {
        let e = service_error(e);
        if !is_code(&e, ERROR_SERVICE_ALREADY_RUNNING) {
            return Err(e);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match service.query_status().map_err(service_error)?.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => return Err(super::err(format!("{name} stopped while starting"))),
            _ if Instant::now() >= deadline => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{name} did not start in time"),
                ))
            }
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }
}

fn stop_and_wait(service: &windows_service::service::Service, name: &str, timeout: Duration) -> io::Result<()> {
    if service.query_status().map_err(service_error)?.current_state == ServiceState::Stopped {
        return Ok(());
    }
    if let Err(e) = service.stop() {
        let e = service_error(e);
        // Not running, or already stopping.
        if !is_code(&e, ERROR_SERVICE_NOT_ACTIVE) && !is_code(&e, ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
            return Err(e);
        }
    }
    let deadline = Instant::now() + timeout;
    loop {
        if service.query_status().map_err(service_error)?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{name} did not stop in time"),
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Stops a service and waits up to `timeout_s` for it to stop; `Ok` when stopped or missing.
pub fn stop(name: &str, timeout_s: u64) -> io::Result<()> {
    match open(name, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)? {
        None => Ok(()),
        Some(service) => stop_and_wait(&service, name, Duration::from_secs(timeout_s)),
    }
}

/// Stops (when running) and deletes a service; `Ok` when missing.
pub fn delete(name: &str) -> io::Result<()> {
    let Some(service) = open(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?
    else {
        return Ok(());
    };
    stop_and_wait(&service, name, Duration::from_secs(60))?;
    match service.delete() {
        Ok(()) => Ok(()),
        Err(e) => {
            let e = service_error(e);
            if is_code(&e, ERROR_SERVICE_MARKED_FOR_DELETE) {
                Ok(())
            } else {
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_service::service::{SessionChangeParam, SessionNotification, UserEventCode};

    fn event(which: Which, control: ServiceControl) -> Option<ServiceEvent> {
        map_control(which, control).0
    }

    #[test]
    fn controls_map_to_events() {
        assert_eq!(event(Which::Broker, ServiceControl::Stop), Some(ServiceEvent::Stop));
        assert_eq!(
            event(Which::Supervisor, ServiceControl::Shutdown),
            Some(ServiceEvent::Stop)
        );
        assert_eq!(event(Which::Broker, ServiceControl::Interrogate), None);
        let logon = ServiceControl::SessionChange(SessionChangeParam {
            reason: SessionChangeReason::SessionLogon,
            notification: SessionNotification { size: 8, session_id: 3 },
        });
        assert_eq!(
            event(Which::Supervisor, logon),
            Some(ServiceEvent::Session {
                reason: SessionReason::Logon,
                session_id: 3
            })
        );
        let remote_control = ServiceControl::SessionChange(SessionChangeParam {
            reason: SessionChangeReason::SessionRemoteControl,
            notification: SessionNotification { size: 8, session_id: 2 },
        });
        assert_eq!(
            event(Which::Broker, remote_control),
            Some(ServiceEvent::Session {
                reason: SessionReason::Other,
                session_id: 2
            })
        );
        assert_eq!(
            event(
                Which::Broker,
                ServiceControl::PowerEvent(PowerEventParam::ResumeAutomatic)
            ),
            Some(ServiceEvent::Resume)
        );
        assert_eq!(
            event(Which::Broker, ServiceControl::PowerEvent(PowerEventParam::Suspend)),
            Some(ServiceEvent::Suspend)
        );
        assert!(matches!(
            map_control(Which::Broker, ServiceControl::PowerEvent(PowerEventParam::QuerySuspend)),
            (None, ServiceControlHandlerResult::NoError)
        ));
        let drain = UserEventCode::from_raw(128).unwrap();
        assert_eq!(
            event(Which::Broker, ServiceControl::UserEvent(drain)),
            Some(ServiceEvent::Custom(128))
        );
        assert!(matches!(
            map_control(Which::Supervisor, ServiceControl::UserEvent(drain)),
            (None, ServiceControlHandlerResult::NotImplemented)
        ));
        assert!(matches!(
            map_control(Which::Broker, ServiceControl::Pause),
            (None, ServiceControlHandlerResult::NotImplemented)
        ));
    }

    #[test]
    fn command_lines_are_quoted_and_plain() {
        let exe = Path::new(r"C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe");
        assert_eq!(
            command_line(exe, &["service", "broker"]).unwrap(),
            r#""C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe" service broker"#
        );
        assert_eq!(command_line(Path::new(r"C:\x.exe"), &[]).unwrap(), r#""C:\x.exe""#);
        assert!(command_line(exe, &["a b"]).is_err());
        assert!(command_line(exe, &["\"x"]).is_err());
        assert!(command_line(Path::new("x.exe"), &[]).is_err());
    }

    #[test]
    fn privilege_lists_are_double_terminated() {
        let list = privilege_multi_sz(&["SeTcbPrivilege", "SeDebugPrivilege"]).unwrap();
        assert_eq!(
            String::from_utf16(&list).unwrap(),
            "SeTcbPrivilege\0SeDebugPrivilege\0\0"
        );
        assert_eq!(privilege_multi_sz(&[]).unwrap(), vec![0, 0]);
        assert!(privilege_multi_sz(&["SeTcb Privilege"]).is_err());
        assert!(privilege_multi_sz(&["Tcb"]).is_err());
    }

    /// The rights of each ACE in an SDDL DACL, by trustee (pure).
    fn ace_rights(sddl: &str) -> Vec<(String, String)> {
        let dacl = sddl.strip_prefix("D:").unwrap();
        let dacl = dacl.trim_start_matches(|c: char| c.is_ascii_uppercase() && c != '(');
        dacl.split('(')
            .filter(|a| !a.is_empty())
            .map(|a| {
                let fields: Vec<&str> = a.trim_end_matches(')').split(';').collect();
                assert_eq!(fields.len(), 6, "{a}");
                assert_eq!(fields[0], "A", "only allow ACEs: {a}");
                (fields[5].to_string(), fields[2].to_string())
            })
            .collect()
    }

    fn pairs(rights: &str) -> Vec<&str> {
        assert!(
            rights.len().is_multiple_of(2) && rights.chars().all(|c| c.is_ascii_uppercase()),
            "{rights}"
        );
        (0..rights.len()).step_by(2).map(|i| &rights[i..i + 2]).collect()
    }

    #[test]
    fn the_service_rules_parse_and_give_users_no_control() {
        // Parsing only; nothing on the machine changes.
        SecurityDescriptor::from_sddl(SERVICE_SDDL).expect("the service SDDL parses");
        let aces = ace_rights(SERVICE_SDDL);
        let trustees: Vec<&str> = aces.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(trustees, ["SY", "BA", "IU", "SU", "AU"]);
        for (trustee, rights) in &aces {
            let rights = pairs(rights);
            if matches!(trustee.as_str(), "IU" | "SU" | "AU") {
                for forbidden in ["CR", "RP", "WP", "DT", "DC", "SD", "WD", "WO", "GA", "GX", "GW"] {
                    assert!(!rights.contains(&forbidden), "{trustee} has {forbidden}");
                }
                let mut sorted = rights.clone();
                sorted.sort_unstable();
                assert_eq!(sorted, ["CC", "LC", "LO", "RC", "SW"], "{trustee}");
            } else {
                for needed in [
                    "CC", "DC", "LC", "SW", "RP", "WP", "DT", "LO", "CR", "SD", "RC", "WD", "WO",
                ] {
                    assert!(rights.contains(&needed), "{trustee} lacks {needed}");
                }
            }
        }
    }

    #[test]
    fn a_missing_service_is_reported_as_missing() {
        // Read-only: opening a service that does not exist changes nothing.
        let name = format!("ITKJJitTestMissing{}", &crate::util::new_uuid()[..8]);
        assert_eq!(query(&name), (SvcState::Missing, None));
        assert!(stop(&name, 1).is_ok());
        assert!(set_service_dacl(&name).is_err());
    }

    #[test]
    fn run_refuses_outside_the_service_manager() {
        fn body(_rx: Receiver<ServiceEvent>) -> anyhow::Result<()> {
            Ok(())
        }
        assert!(run(Which::Supervisor, body).is_err());
    }

    // Lab: run as SYSTEM on the test VM. Installs a throwaway service `ITKJJitLabTest` pointing at this test
    // binary with `["service", "broker"]`, checks with `sc qc`, `sc qfailure`, `sc qprivs`, and `sc qsidtype` that the
    // path is quoted, LocalSystem, automatic start, restart 5 s / 10 s / 30 s with a one-day reset, failure actions
    // on non-crash stops, SID type unrestricted, and the required privileges; `sc sdshow ITKJJitLabTest` shows
    // `SERVICE_SDDL`, and as a standard user `sc stop` and `sc control ITKJJitLabTest 128` are denied while
    // `sc query` works; installs again (update path); then deletes it (a second delete answers `Ok`).
    #[test]
    #[ignore]
    fn install_update_and_delete_a_service() {
        let exe = std::env::current_exe().unwrap();
        let spec = ServiceSpec {
            name: "ITKJJitLabTest",
            display_name: "ITKJ JIT lab test",
            description: "Throwaway service from the JIT broker lab tests.",
            exe: &exe,
            args: &["service", "broker"],
            privileges: &["SeTcbPrivilege", "SeChangeNotifyPrivilege"],
        };
        install(&spec).unwrap();
        install(&spec).unwrap();
        assert_eq!(query("ITKJJitLabTest").0, SvcState::Stopped);
        delete("ITKJJitLabTest").unwrap();
        delete("ITKJJitLabTest").unwrap();
    }
}
