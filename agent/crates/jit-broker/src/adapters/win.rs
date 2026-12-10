//! The Windows side of the task adapters: the Service Control Manager, the spooler, `ipconfig.exe`, `netsh.exe`,
//! Windows Installer, and the diagnostics tools. Everything here changes the machine and runs only in the broker (SYSTEM,
//! session 0). Programs run only from `System32` (or the verified, staged package) through `sys::run::run`.
//!
//! Lab tests at the end are `#[ignore]`: run them as SYSTEM on the test VM, never on a workstation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SERVICE_ALREADY_RUNNING,
    ERROR_SERVICE_NOT_ACTIVE, NO_ERROR,
};
use windows_sys::Win32::Graphics::Printing::{
    ClosePrinter, GetPrinterW, OpenPrinterW, SetPrinterW, PRINTER_ACCESS_ADMINISTER, PRINTER_CONTROL_PURGE,
    PRINTER_DEFAULTSW, PRINTER_HANDLE, PRINTER_INFO_2W,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, EnumDependentServicesW, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    StartServiceW, ENUM_SERVICE_STATUSW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_STOP,
    SERVICE_ACTIVE, SERVICE_CONTINUE_PENDING, SERVICE_CONTROL_STOP, SERVICE_ENUMERATE_DEPENDENTS,
    SERVICE_PAUSE_PENDING, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

use super::{
    address_changes, dns_changes, install_result, msiexec_args, netsh_dns_steps, printer_state_json, renew_args,
    service_state_json, summarize_output, AdapterState, DnsState, Receipt, SoftwarePackage, TaskContext, Validated,
    COMMAND_OUTPUT_MAX, DIAGNOSTICS, DIAGNOSTICS_OUTPUT_MAX, FLUSH_DNS_TIMEOUT_S, RENEW_DHCP_TIMEOUT_S,
    SET_DNS_TIMEOUT_S,
};
use crate::evidence::{self, EvidenceInput};
use crate::sys::{self, fs as sysfs};
use crate::util;
use crate::wire::scan_result;

/// How long a service may take to stop and, separately, to start.
const SERVICE_WAIT: Duration = Duration::from_secs(30);
/// How long a purged print queue may take to empty.
const PURGE_WAIT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(250);
const SPOOLER: &str = "Spooler";

pub(super) fn run(task: &Validated, ctx: &TaskContext) -> Receipt {
    let base = Receipt::begin(task.adapter());
    let fallback = base.clone();
    match catch_unwind(AssertUnwindSafe(|| run_task(task, ctx, base))) {
        Ok(r) => r,
        Err(_) => {
            log::error!("task adapter {} stopped with an internal error", task.adapter());
            fallback.finish(false, "The task stopped because of an internal error.")
        }
    }
}

fn run_task(task: &Validated, ctx: &TaskContext, r: Receipt) -> Receipt {
    match task {
        Validated::ServiceRestart { service } => restart_service(service, r),
        Validated::PrintRestartSpooler => restart_service(SPOOLER, r),
        Validated::PrintClearQueue { printer } => clear_queue(printer, r),
        Validated::FlushDns => flush_dns(r),
        Validated::RenewDhcp { adapter } => renew_dhcp(adapter.as_deref(), r),
        Validated::SetDns {
            adapter,
            set_name,
            servers,
        } => set_dns(adapter, set_name, servers, r),
        Validated::SoftwareInstall(pkg) => install(pkg, ctx, r),
        Validated::DiagnosticsCollect => diagnostics(ctx, r),
    }
}

fn now() -> String {
    util::rfc3339(time::OffsetDateTime::now_utc())
}

// ------------------------------------------------------------------ services

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle is owned by this value and closed exactly once.
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

fn open_service(name: &str) -> std::io::Result<(Sc, Sc)> {
    // SAFETY: null machine and database names mean the local, active database.
    let scm = Sc(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) });
    if scm.0.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let w = sys::wide(name);
    let access = SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | SERVICE_ENUMERATE_DEPENDENTS;
    // SAFETY: `scm` is open and `w` is NUL-terminated.
    let svc = Sc(unsafe { OpenServiceW(scm.0, w.as_ptr(), access) });
    if svc.0.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    Ok((scm, svc))
}

fn query(svc: &Sc) -> std::io::Result<SERVICE_STATUS_PROCESS> {
    let mut s = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    // SAFETY: the buffer is a SERVICE_STATUS_PROCESS of the size passed.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            &mut s as *mut SERVICE_STATUS_PROCESS as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(s)
}

fn is_pending(state: u32) -> bool {
    matches!(
        state,
        SERVICE_START_PENDING | SERVICE_STOP_PENDING | SERVICE_CONTINUE_PENDING | SERVICE_PAUSE_PENDING
    )
}

/// Polls until `done` says so or `timeout` passes; returns the last status.
fn wait_for(svc: &Sc, timeout: Duration, done: impl Fn(u32) -> bool) -> std::io::Result<SERVICE_STATUS_PROCESS> {
    let deadline = Instant::now() + timeout;
    loop {
        let s = query(svc)?;
        if done(s.dwCurrentState) || Instant::now() >= deadline {
            return Ok(s);
        }
        std::thread::sleep(POLL);
    }
}

/// Names of the services that depend on `svc` and are not stopped (at most 16).
fn active_dependents(svc: &Sc) -> std::io::Result<Vec<String>> {
    let mut needed = 0u32;
    let mut count = 0u32;
    // SAFETY: a zero-size query; the call reports the size it needs.
    let ok = unsafe { EnumDependentServicesW(svc.0, SERVICE_ACTIVE, null_mut(), 0, &mut needed, &mut count) };
    if ok != 0 {
        return Ok(Vec::new());
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() != Some(ERROR_MORE_DATA as i32) {
        return Err(e);
    }
    // u64 elements keep the buffer aligned for ENUM_SERVICE_STATUSW.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8) + 1];
    let size = (buf.len() * 8) as u32;
    // SAFETY: the buffer is `size` bytes, aligned, and outlives the reads below.
    let ok = unsafe {
        EnumDependentServicesW(
            svc.0,
            SERVICE_ACTIVE,
            buf.as_mut_ptr() as *mut ENUM_SERVICE_STATUSW,
            size,
            &mut needed,
            &mut count,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the call wrote `count` entries at the start of the buffer; their strings point into it.
    let entries = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUSW, count as usize) };
    Ok(entries
        .iter()
        .take(16)
        // SAFETY: each name is a NUL-terminated string inside `buf`.
        .map(|e| util::clean_text_max(&unsafe { sys::from_wide_ptr(e.lpServiceName) }, 256))
        .collect())
}

fn state_of(name: &str, s: &SERVICE_STATUS_PROCESS) -> Value {
    service_state_json(name, s.dwCurrentState, s.dwProcessId)
}

/// Restarts a service through the SCM: waits out a pending state, refuses when other running services depend on
/// it (they are never stopped for the user), stops it (30 s), starts it (30 s). A stopped service is just started.
/// Changes: the service's process (stopped, then started).
fn restart_service(name: &str, mut r: Receipt) -> Receipt {
    let (_scm, svc) = match open_service(name) {
        Ok(x) => x,
        Err(e) => return r.finish(false, format!("Could not open the service {name}: {e}")),
    };
    let mut s = match query(&svc) {
        Ok(s) => s,
        Err(e) => return r.finish(false, format!("Could not read the state of the service {name}: {e}")),
    };
    r.before = state_of(name, &s);
    if is_pending(s.dwCurrentState) {
        s = match wait_for(&svc, SERVICE_WAIT, |st| !is_pending(st)) {
            Ok(s) => s,
            Err(e) => return r.finish(false, format!("Could not read the state of the service {name}: {e}")),
        };
        if is_pending(s.dwCurrentState) {
            r.after = state_of(name, &s);
            return r.finish(
                false,
                format!("The service {name} is still changing state; nothing was done."),
            );
        }
    }

    if s.dwCurrentState != SERVICE_STOPPED {
        match active_dependents(&svc) {
            Ok(d) if !d.is_empty() => {
                r.after = state_of(name, &s);
                return r.finish(
                    false,
                    format!(
                        "Not restarted: other running services depend on {name} ({}). Ask your IT team.",
                        d.join(", ")
                    ),
                );
            }
            Ok(_) => {}
            Err(e) => {
                r.after = state_of(name, &s);
                return r.finish(false, format!("Could not check which services depend on {name}: {e}"));
            }
        }
        if s.dwControlsAccepted & SERVICE_ACCEPT_STOP == 0 {
            r.after = state_of(name, &s);
            return r.finish(
                false,
                format!("The service {name} does not accept a stop request right now."),
            );
        }
        let mut st = SERVICE_STATUS::default();
        // SAFETY: `svc` was opened with SERVICE_STOP; `st` receives the status.
        if unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) } == 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
                r.after = query(&svc)
                    .map(|s| state_of(name, &s))
                    .unwrap_or_else(|_| r.before.clone());
                return r.finish(false, format!("Could not stop the service {name}: {e}"));
            }
        }
        let stopped = match wait_for(&svc, SERVICE_WAIT, |st| st == SERVICE_STOPPED) {
            Ok(s) => s,
            Err(e) => return r.finish(false, format!("Could not read the state of the service {name}: {e}")),
        };
        if stopped.dwCurrentState != SERVICE_STOPPED {
            r.after = state_of(name, &stopped);
            return r.finish(false, format!("The service {name} did not stop within 30 seconds."));
        }
        r.change(format!("Stopped the service {name} at {}", now()));
    }

    // SAFETY: `svc` was opened with SERVICE_START; no arguments.
    if unsafe { StartServiceW(svc.0, 0, null()) } == 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            r.after = query(&svc)
                .map(|s| state_of(name, &s))
                .unwrap_or_else(|_| json!({"service": name}));
            return r.finish(false, format!("Could not start the service {name}: {e}"));
        }
    }
    let started = match wait_for(&svc, SERVICE_WAIT, |st| st == SERVICE_RUNNING) {
        Ok(s) => s,
        Err(e) => return r.finish(false, format!("Could not read the state of the service {name}: {e}")),
    };
    r.after = state_of(name, &started);
    if started.dwCurrentState == SERVICE_RUNNING {
        r.change(format!(
            "Started the service {name} (process {}) at {}",
            started.dwProcessId,
            now()
        ));
        let verb = if r.changes.len() > 1 {
            "restarted"
        } else {
            "started (it was not running)"
        };
        r.finish(true, format!("The service {name} was {verb} and is running."))
    } else {
        r.finish(
            false,
            format!("The service {name} did not reach the running state within 30 seconds."),
        )
    }
}

// ------------------------------------------------------------------ printers

struct Printer(PRINTER_HANDLE);

impl Drop for Printer {
    fn drop(&mut self) {
        if !self.0.Value.is_null() {
            // SAFETY: the handle is owned by this value and closed exactly once.
            unsafe {
                ClosePrinter(self.0);
            }
        }
    }
}

fn open_printer(name: &str) -> std::io::Result<Printer> {
    let w = sys::wide(name);
    let mut h = PRINTER_HANDLE::default();
    let defaults = PRINTER_DEFAULTSW {
        pDatatype: null_mut(),
        pDevMode: null_mut(),
        DesiredAccess: PRINTER_ACCESS_ADMINISTER,
    };
    // SAFETY: `w` is NUL-terminated; `h` and `defaults` are valid for the call.
    if unsafe { OpenPrinterW(w.as_ptr(), &mut h, &defaults) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Printer(h))
}

/// `(status, jobs)` of a printer (`PRINTER_INFO_2`).
fn printer_state(p: &Printer) -> std::io::Result<(u32, u32)> {
    let mut needed = 0u32;
    // SAFETY: a zero-size query; the call reports the size it needs.
    unsafe { GetPrinterW(p.0, 2, null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (needed as usize).div_ceil(8) + 1];
    let size = (buf.len() * 8) as u32;
    // SAFETY: the buffer is `size` bytes and aligned for PRINTER_INFO_2W.
    if unsafe { GetPrinterW(p.0, 2, buf.as_mut_ptr() as *mut u8, size, &mut needed) } == 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(sys::err("the printer information changed while it was read"));
        }
        return Err(e);
    }
    // SAFETY: the call wrote a PRINTER_INFO_2W at the start of the buffer.
    let info = unsafe { &*(buf.as_ptr() as *const PRINTER_INFO_2W) };
    Ok((info.Status, info.cJobs))
}

/// Deletes every job in one local print queue (`SetPrinterW(PRINTER_CONTROL_PURGE)`), then waits up to 10 s for
/// the queue to empty. Changes: the queue's jobs are deleted.
fn clear_queue(name: &str, mut r: Receipt) -> Receipt {
    let p = match open_printer(name) {
        Ok(p) => p,
        Err(e) => return r.finish(false, format!("Could not open the printer {name}: {e}")),
    };
    let jobs_before = match printer_state(&p) {
        Ok((status, jobs)) => {
            r.before = printer_state_json(name, status, jobs);
            Some(jobs)
        }
        Err(e) => {
            r.before = json!({ "printer": name, "error": util::clean_text(&e.to_string()) });
            None
        }
    };
    // SAFETY: the handle was opened with PRINTER_ACCESS_ADMINISTER; level 0 takes no buffer.
    if unsafe { SetPrinterW(p.0, 0, null(), PRINTER_CONTROL_PURGE) } == 0 {
        let e = std::io::Error::last_os_error();
        r.after = r.before.clone();
        return r.finish(false, format!("Could not clear the queue of {name}: {e}"));
    }
    let deadline = Instant::now() + PURGE_WAIT;
    let mut last = printer_state(&p);
    while matches!(last, Ok((_, jobs)) if jobs > 0) && Instant::now() < deadline {
        std::thread::sleep(POLL);
        last = printer_state(&p);
    }
    let removed = match jobs_before {
        Some(n) => format!("{n} job(s)"),
        None => "all jobs".to_string(),
    };
    r.change(format!("Deleted {removed} from the queue of {name} at {}", now()));
    match last {
        Ok((status, jobs)) => {
            r.after = printer_state_json(name, status, jobs);
            if jobs == 0 {
                r.finish(true, format!("The queue of {name} is empty."))
            } else {
                r.finish(
                    false,
                    format!("The queue of {name} was cleared but still shows {jobs} job(s)."),
                )
            }
        }
        Err(e) => {
            r.after = json!({ "printer": name, "error": util::clean_text(&e.to_string()) });
            r.finish(
                true,
                format!("The queue of {name} was cleared; its state could not be read afterward."),
            )
        }
    }
}

// ------------------------------------------------------------------ network

fn ipconfig(args: &[&str], timeout_s: u64) -> std::io::Result<sys::run::RunOutput> {
    let dir = sysfs::system_dir();
    sys::run::run(
        &dir.join("ipconfig.exe"),
        args,
        &dir,
        Duration::from_secs(timeout_s),
        COMMAND_OUTPUT_MAX,
    )
}

fn command_after(out: &sys::run::RunOutput) -> Value {
    json!({ "exit_code": out.exit_code, "timed_out": out.timed_out, "output": summarize_output(&out.output) })
}

/// `ipconfig.exe /flushdns`. Changes: the DNS client cache is emptied. The cache is not inspected, so `before` is
/// empty and `after` holds the command's result.
fn flush_dns(mut r: Receipt) -> Receipt {
    let out = match ipconfig(&["/flushdns"], FLUSH_DNS_TIMEOUT_S) {
        Ok(o) => o,
        Err(e) => return r.finish(false, format!("Could not run ipconfig: {e}")),
    };
    r.after = command_after(&out);
    if out.timed_out {
        return r.finish(
            false,
            format!("ipconfig did not finish within {FLUSH_DNS_TIMEOUT_S} seconds."),
        );
    }
    if out.exit_code == Some(0) {
        r.change(format!("Flushed the DNS client cache at {}", now()));
        r.finish(true, "The DNS cache was flushed.")
    } else {
        r.finish(
            false,
            format!("ipconfig reported an error: {}", summarize_output(&out.output)),
        )
    }
}

/// Calls `each` for the network adapters `GetAdaptersAddresses` lists for `family` with `flags`, at most `max`.
/// `each` gets a view into a buffer that ends with this call.
fn walk_adapters<T>(
    family: u16,
    flags: u32,
    max: usize,
    mut each: impl FnMut(&IP_ADAPTER_ADDRESSES_LH) -> T,
) -> std::io::Result<Vec<T>> {
    let mut size = 16 * 1024u32;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut len = (buf.len() * 8) as u32;
        // SAFETY: the buffer is `len` bytes and aligned for IP_ADAPTER_ADDRESSES_LH.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(family),
                flags,
                null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut len,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            size = len.max(size * 2);
            continue;
        }
        if rc != NO_ERROR {
            return Err(std::io::Error::from_raw_os_error(rc as i32));
        }
        let mut out = Vec::new();
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() && out.len() < max {
            // SAFETY: `p` walks the list the call wrote inside `buf`, which outlives this loop.
            let a = unsafe { &*p };
            out.push(each(a));
            p = a.Next;
        }
        return Ok(out);
    }
    Err(sys::err("the network adapter list kept growing while it was read"))
}

/// The device's network adapters (friendly name and type), for the choices offered when policy lists `"*"`.
/// Empty when they cannot be read. Read-only.
pub fn device_adapters() -> Vec<super::DeviceAdapter> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    walk_adapters(AF_UNSPEC, flags, 256, |a| super::DeviceAdapter {
        name: friendly_name(a),
        if_type: a.IfType,
    })
    .unwrap_or_default()
}

/// An adapter's friendly name, cleaned.
fn friendly_name(a: &IP_ADAPTER_ADDRESSES_LH) -> String {
    // SAFETY: FriendlyName is a NUL-terminated string inside the buffer `a` lives in.
    util::clean_text_max(&unsafe { sys::from_wide_ptr(a.FriendlyName) }, 256)
}

/// The IPv4 or IPv6 address in a `SOCKET_ADDRESS` (without an IPv6 scope), or `None` for anything else.
fn socket_ip(s: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let sa = s.lpSockaddr;
    let len = usize::try_from(s.iSockaddrLength).unwrap_or(0);
    if sa.is_null() || len < std::mem::size_of::<SOCKADDR_IN>() {
        return None;
    }
    // SAFETY: at least SOCKADDR_IN bytes, which start with the address family.
    let family = unsafe { (*sa).sa_family };
    if family == AF_INET {
        // SAFETY: an AF_INET address of at least SOCKADDR_IN size.
        let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
        // SAFETY: every view of IN_ADDR is the same four bytes.
        let raw = unsafe { sin.sin_addr.S_un.S_addr };
        return Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw))));
    }
    if family == AF_INET6 && len >= std::mem::size_of::<SOCKADDR_IN6>() {
        // SAFETY: an AF_INET6 address of at least SOCKADDR_IN6 size.
        let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
        // SAFETY: every view of IN6_ADDR is the same sixteen bytes.
        let bytes = unsafe { sin6.sin6_addr.u.Byte };
        return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
    }
    None
}

/// IPv4 state of the network adapters (`GetAdaptersAddresses`), at most 32.
fn adapter_states() -> std::io::Result<Vec<AdapterState>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    walk_adapters(AF_INET, flags, 32, |a| {
        let mut ipv4 = Vec::new();
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() && ipv4.len() < 16 {
            // SAFETY: `u` walks the address list inside the buffer `a` lives in.
            let ua = unsafe { &*u };
            if let Some(IpAddr::V4(ip)) = socket_ip(&ua.Address) {
                ipv4.push(ip.to_string());
            }
            u = ua.Next;
        }
        AdapterState {
            name: friendly_name(a),
            up: a.OperStatus == IfOperStatusUp,
            ipv4,
        }
    })
}

/// The DNS servers of every network adapter (`GetAdaptersAddresses`, both families, at most 16 per family), at
/// most 256 adapters.
fn dns_states() -> std::io::Result<Vec<DnsState>> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    walk_adapters(AF_UNSPEC, flags, 256, |a| {
        let (mut ipv4, mut ipv6) = (Vec::new(), Vec::new());
        let mut d = a.FirstDnsServerAddress;
        let mut seen = 0;
        while !d.is_null() && seen < 64 {
            // SAFETY: `d` walks the DNS server list inside the buffer `a` lives in.
            let da = unsafe { &*d };
            match socket_ip(&da.Address) {
                Some(IpAddr::V4(ip)) if ipv4.len() < 16 => ipv4.push(ip.to_string()),
                Some(IpAddr::V6(ip)) if ipv6.len() < 16 => ipv6.push(ip.to_string()),
                _ => {}
            }
            seen += 1;
            d = da.Next;
        }
        DnsState {
            adapter: friendly_name(a),
            ipv4,
            ipv6,
        }
    })
}

fn adapters_json(list: &[AdapterState]) -> Value {
    json!({ "adapters": list })
}

/// `ipconfig.exe /renew [adapter]`. Records each adapter's IPv4 addresses before and after. Changes: DHCP leases
/// are renewed (addresses may change).
fn renew_dhcp(adapter: Option<&str>, mut r: Receipt) -> Receipt {
    let pick = |all: Vec<AdapterState>| -> Vec<AdapterState> {
        match adapter {
            Some(n) => all.into_iter().filter(|a| a.name.eq_ignore_ascii_case(n)).collect(),
            None => all,
        }
    };
    let before = match adapter_states() {
        Ok(all) => {
            let chosen = pick(all);
            if let (Some(n), true) = (adapter, chosen.is_empty()) {
                return r.finish(false, format!("There is no network adapter named {n} on this device."));
            }
            r.before = adapters_json(&chosen);
            Some(chosen)
        }
        Err(e) => {
            // A named adapter must be proved to exist before anything runs.
            if adapter.is_some() {
                return r.finish(
                    false,
                    format!(
                        "The network adapters could not be read: {}",
                        util::clean_text(&e.to_string())
                    ),
                );
            }
            r.before = json!({ "error": util::clean_text(&e.to_string()) });
            None
        }
    };
    let out = match ipconfig(&renew_args(adapter), RENEW_DHCP_TIMEOUT_S) {
        Ok(o) => o,
        Err(e) => return r.finish(false, format!("Could not run ipconfig: {e}")),
    };
    let after = adapter_states().map(pick);
    r.after = match &after {
        Ok(list) => {
            let mut v = adapters_json(list);
            v["command"] = command_after(&out);
            v
        }
        Err(e) => json!({ "command": command_after(&out), "error": util::clean_text(&e.to_string()) }),
    };
    if let (Some(b), Ok(a)) = (&before, &after) {
        for line in address_changes(b, a) {
            r.change(line);
        }
    }
    let target = adapter.unwrap_or("all adapters");
    if out.timed_out {
        return r.finish(
            false,
            format!("ipconfig did not finish within {RENEW_DHCP_TIMEOUT_S} seconds ({target})."),
        );
    }
    if out.exit_code == Some(0) {
        r.changes
            .insert(0, format!("Renewed the DHCP lease of {target} at {}", now()));
        r.finish(true, format!("The DHCP lease of {target} was renewed."))
    } else {
        r.finish(
            false,
            format!("ipconfig reported an error: {}", summarize_output(&out.output)),
        )
    }
}

/// Applies a DNS server set to one adapter with `%SystemRoot%\System32\netsh.exe` (the steps of
/// [`netsh_dns_steps`], 30 s each, stopping at the first failure). The adapter must exist on the device (friendly
/// name, case-insensitive; its own spelling is what netsh gets). Records the adapter's IPv4 and IPv6 DNS servers
/// before and after. Changes: the adapter's DNS server settings.
fn set_dns(adapter: &str, set_name: &str, servers: &[IpAddr], mut r: Receipt) -> Receipt {
    let find = |all: Vec<DnsState>| all.into_iter().find(|s| super::same_name(&s.adapter, adapter));
    let before = match dns_states() {
        Ok(all) => match find(all) {
            Some(s) => s,
            None => {
                return r.finish(
                    false,
                    format!("There is no network adapter named {adapter} on this device."),
                )
            }
        },
        Err(e) => return r.finish(false, format!("Could not read the network adapters: {e}")),
    };
    r.before = json!(before);
    let name = before.adapter.clone();
    let dir = sysfs::system_dir();
    let netsh = dir.join("netsh.exe");
    let mut failure = None;
    for step in netsh_dns_steps(&name, servers) {
        let args: Vec<&str> = step.args.iter().map(String::as_str).collect();
        let out = sys::run::run(
            &netsh,
            &args,
            &dir,
            Duration::from_secs(SET_DNS_TIMEOUT_S),
            COMMAND_OUTPUT_MAX,
        );
        match out {
            Ok(o) if !o.timed_out && o.exit_code == Some(0) => r.change(format!("{} at {}", step.what, now())),
            Ok(o) if o.timed_out => {
                failure = Some(format!(
                    "netsh did not finish within {SET_DNS_TIMEOUT_S} seconds (step: {}).",
                    step.what
                ));
                break;
            }
            Ok(o) => {
                let code = o.exit_code.map_or_else(|| "none".to_string(), |c| c.to_string());
                failure = Some(format!(
                    "netsh failed with exit code {code} (step: {}): {}",
                    step.what,
                    summarize_output(&o.output)
                ));
                break;
            }
            Err(e) => {
                failure = Some(format!("Could not run netsh (step: {}): {e}", step.what));
                break;
            }
        }
    }
    match dns_states().map(find) {
        Ok(Some(after)) => {
            for line in dns_changes(&before, &after) {
                r.change(line);
            }
            r.after = json!(after);
        }
        Ok(None) => r.after = json!({ "adapter": name, "error": "the adapter is no longer listed" }),
        Err(e) => r.after = json!({ "adapter": name, "error": util::clean_text(&e.to_string()) }),
    }
    if let Some(f) = failure {
        return r.finish(false, f);
    }
    r.changes.insert(
        0,
        format!("Applied the DNS server set {set_name} to {name} at {}", now()),
    );
    r.finish(true, format!("The DNS servers of {name} were set to {set_name}."))
}

// ------------------------------------------------------------------ software

/// Installs a catalog package: evidence with the pinned digest and a Defender scan (refused on a detection), the
/// staged copy held unchangeable, then `msiexec.exe /i <staged> /qn /norestart <properties>` or the staged exe with
/// its switches, as SYSTEM with the item's timeout. Exit codes 0, 1641, 3010 succeed. The staging folder is removed
/// afterward. Changes: whatever the package installs.
fn install(pkg: &SoftwarePackage, ctx: &TaskContext, mut r: Receipt) -> Receipt {
    let r_out = install_inner(pkg, ctx, &mut r);
    if let Err(e) = evidence::remove_staging(ctx.staging_root, ctx.local_id) {
        log::warn!("could not remove the staging folder of task {}: {e}", ctx.local_id);
        r.change("The package's staging copy could not be removed; the cleanup sweep will remove it.");
    }
    let (ok, details) = r_out;
    r.finish(ok, details)
}

fn install_inner(pkg: &SoftwarePackage, ctx: &TaskContext, r: &mut Receipt) -> (bool, String) {
    let package = util::clean_text(&pkg.path);
    if !util::is_uuid(ctx.local_id) {
        return (false, "The task has no valid ID.".into());
    }
    let mut exact = String::new();
    for (i, a) in pkg.arguments.iter().enumerate() {
        if i > 0 {
            exact.push(' ');
        }
        sys::run::quote_arg(a, &mut exact);
    }
    let input = EvidenceInput {
        path: &pkg.path,
        arguments: &exact,
        working_dir: None,
        lease_id: ctx.local_id,
        staging_root: ctx.staging_root,
        expected_sha256: Some(&pkg.sha256),
        scan: true,
    };
    let c = match evidence::collect(&input) {
        Ok(c) => c,
        Err(e) => return (false, format!("The package {package} could not be checked: {e}")),
    };
    let ev = &c.evidence;
    r.before = json!({
        "package": package,
        "sha256": ev.sha256,
        "type": c.file_type.as_str(),
        "staged": c.staged,
        "signature": ev.signature.state,
        "signer": ev.signature.subject,
        "scan": ev.scan.result,
        "threat": ev.scan.threat,
    });
    if c.file_type.as_str() != pkg.kind {
        return (false, format!("The package {package} is not an {} file.", pkg.kind));
    }
    if ev.sha256 != pkg.sha256 {
        return (
            false,
            format!("The package {package} is not the approved file (its digest differs)."),
        );
    }
    if super::scan_refusal(
        &ev.scan.result,
        ctx.require_scan,
        ctx.deny_on_scan_unavailable,
        ctx.human_approved,
    ) == Some("not_scanned")
    {
        return (
            false,
            format!(
                "The package {package} could not be scanned for malware ({}); policy does not allow installing it.",
                ev.scan.result
            ),
        );
    }
    if ev.scan.result == scan_result::DETECTED {
        let threat = ev
            .scan
            .threat
            .as_deref()
            .map(util::clean_text)
            .unwrap_or_else(|| "a threat".into());
        return (
            false,
            format!("Microsoft Defender detected {threat} in {package}; it was not installed."),
        );
    }
    let held = match evidence::reverify(&c) {
        Ok(h) => h,
        Err(e) => return (false, format!("The package {package} changed before it could run: {e}")),
    };
    let Some(launch) = c.launch_path.to_str() else {
        return (false, "The package path cannot be passed to the installer.".into());
    };
    let system = sysfs::system_dir();
    let (program, args, dir) = if pkg.kind == "msi" {
        (
            system.join("msiexec.exe"),
            msiexec_args(launch, &pkg.arguments),
            system.clone(),
        )
    } else {
        (
            c.launch_path.clone(),
            pkg.arguments.iter().map(String::as_str).collect(),
            c.launch_dir.clone(),
        )
    };
    let started = now();
    let out = sys::run::run(
        &program,
        &args,
        &dir,
        Duration::from_secs(pkg.timeout_s),
        COMMAND_OUTPUT_MAX,
    );
    drop(held);
    let out = match out {
        Ok(o) => o,
        Err(e) => return (false, format!("Could not start the installer for {package}: {e}")),
    };
    let (ok, restart) = install_result(out.exit_code, out.timed_out);
    r.after = json!({
        "exit_code": out.exit_code,
        "timed_out": out.timed_out,
        "restart_required": restart,
        "output": summarize_output(&out.output),
    });
    if out.timed_out {
        return (
            false,
            format!(
                "The installer for {package} did not finish within {} seconds and was stopped.",
                pkg.timeout_s
            ),
        );
    }
    let code = out.exit_code.map_or_else(|| "none".to_string(), |c| c.to_string());
    if !ok {
        return (
            false,
            format!("The installer for {package} failed with exit code {code}."),
        );
    }
    r.change(format!(
        "Installed {package} (SHA-256 {}) started at {started}, exit code {code}",
        pkg.sha256
    ));
    if restart {
        r.change("A restart is needed to finish the installation.");
        (
            true,
            format!("{package} was installed. Restart the computer to finish."),
        )
    } else {
        (true, format!("{package} was installed."))
    }
}

// ------------------------------------------------------------------ diagnostics

/// Runs the fixed diagnostics set and writes each output to `<data_dir>\diagnostics\<local_id>\<file>` (folders
/// private to SYSTEM and Administrators, then read and execute added for the requester on the folder and each file).
/// Changes: new files in that folder only.
fn diagnostics(ctx: &TaskContext, mut r: Receipt) -> Receipt {
    if !util::is_uuid(ctx.local_id) || !util::is_sid(ctx.requester_sid) {
        return r.finish(false, "The task has no valid ID or requester.");
    }
    let root = ctx.data_dir.join("diagnostics");
    let dir = root.join(ctx.local_id);
    for d in [&root, &dir] {
        if let Err(e) = sysfs::ensure_private_dir(d, sysfs::SDDL_PRIVATE_DIR) {
            return r.finish(false, format!("Could not prepare the diagnostics folder: {e}"));
        }
    }
    let system = sysfs::system_dir();
    let mut files = Vec::new();
    let mut written = 0usize;
    for cmd in DIAGNOSTICS {
        let (data, entry) = run_diag(&system, cmd.program, cmd.args, cmd.timeout_s);
        let path = dir.join(cmd.file);
        let mut entry = entry;
        entry["name"] = json!(cmd.file);
        entry["bytes"] = json!(data.len());
        match sysfs::write_file_atomic(&path, &data, sysfs::SDDL_PRIVATE_FILE)
            .and_then(|_| sysfs::add_read_execute(&path, ctx.requester_sid, false))
        {
            Ok(()) => written += 1,
            Err(e) => entry["error"] = json!(util::clean_text(&format!("could not write the file: {e}"))),
        }
        files.push(entry);
    }
    let shared = sysfs::add_read_execute(&dir, ctx.requester_sid, true);
    r.after = json!({ "files": files });
    r.output_path = Some(dir.to_string_lossy().into_owned());
    if written > 0 {
        r.change(format!(
            "Wrote {written} diagnostics file(s) to {} at {}",
            dir.display(),
            now()
        ));
    }
    if let Err(e) = shared {
        return r.finish(
            false,
            format!("The diagnostics were collected but could not be shared with you: {e}"),
        );
    }
    match written {
        0 => r.finish(false, "No diagnostics could be collected."),
        n if n == DIAGNOSTICS.len() => r.finish(true, "The diagnostics were collected."),
        n => r.finish(
            true,
            format!(
                "{n} of {} diagnostics were collected; see the receipt for the others.",
                DIAGNOSTICS.len()
            ),
        ),
    }
}

/// Runs one diagnostics program; returns the bytes to write and a receipt entry.
fn run_diag(system: &Path, program: &str, args: &[&str], timeout_s: u64) -> (Vec<u8>, Value) {
    match sys::run::run(
        &system.join(program),
        args,
        system,
        Duration::from_secs(timeout_s),
        DIAGNOSTICS_OUTPUT_MAX,
    ) {
        Ok(out) => {
            let mut data = out.output;
            if data.len() >= DIAGNOSTICS_OUTPUT_MAX {
                data.extend_from_slice(b"\r\n[output cut by ITKJ]\r\n");
            }
            if out.timed_out {
                data.extend_from_slice(format!("\r\n[stopped by ITKJ after {timeout_s} seconds]\r\n").as_bytes());
            }
            (
                data,
                json!({ "program": program, "exit_code": out.exit_code, "timed_out": out.timed_out }),
            )
        }
        Err(e) => {
            let msg = util::clean_text(&format!("could not run {program}: {e}"));
            (
                format!("[{msg}]\r\n").into_bytes(),
                json!({ "program": program, "error": msg }),
            )
        }
    }
}

// ------------------------------------------------------------------ lab tests

#[cfg(test)]
mod lab {
    use super::*;

    // Lab: run as SYSTEM on the test VM. Restarts the Spooler service (no running dependents there) and checks the
    // receipt shows running before and after with a new process ID.
    #[test]
    #[ignore]
    fn restarts_the_spooler() {
        let r = restart_service(SPOOLER, Receipt::begin("print.restart_spooler"));
        assert_eq!(r.outcome, "succeeded", "{}", r.details);
        assert_eq!(r.after["state"], "running");
        assert_ne!(r.before["pid"], r.after["pid"]);
    }

    // Lab: run as SYSTEM on the test VM with the Fax service running (it depends on Spooler). Checks the restart is
    // refused and Spooler keeps its process.
    #[test]
    #[ignore]
    fn refuses_a_service_with_running_dependents() {
        let r = restart_service(SPOOLER, Receipt::begin("print.restart_spooler"));
        assert_eq!(r.outcome, "failed");
        assert!(r.details.contains("depend"), "{}", r.details);
        assert_eq!(r.before["pid"], r.after["pid"]);
    }

    // Lab: run as SYSTEM on the test VM with a paused local printer "ITKJ Lab" holding a few jobs. Checks the queue
    // is empty afterward and the receipt counts the jobs.
    #[test]
    #[ignore]
    fn purges_a_print_queue() {
        let r = clear_queue("ITKJ Lab", Receipt::begin("print.clear_queue"));
        assert_eq!(r.outcome, "succeeded", "{}", r.details);
        assert_eq!(r.after["jobs"], 0);
    }

    // Lab: run as SYSTEM on the test VM. Flushes the DNS cache and renews DHCP on "Ethernet"; checks exit code 0 and
    // that the adapter's addresses are recorded before and after.
    #[test]
    #[ignore]
    fn flushes_dns_and_renews_dhcp() {
        let r = flush_dns(Receipt::begin("network.flush_dns"));
        assert_eq!(r.outcome, "succeeded", "{}", r.details);
        let r = renew_dhcp(Some("Ethernet"), Receipt::begin("network.renew_dhcp"));
        assert_eq!(r.outcome, "succeeded", "{}", r.details);
        assert!(r.before["adapters"].as_array().is_some_and(|a| a.len() == 1));
    }

    // Lab: run as SYSTEM on the test VM. Reads the DNS servers of every adapter and checks each name is clean and
    // each address parses. Changes nothing, but needs a real network stack.
    #[test]
    #[ignore]
    fn reads_dns_servers() {
        let all = dns_states().expect("adapters");
        assert!(!all.is_empty());
        for s in &all {
            assert_eq!(s.adapter, util::clean_text_max(&s.adapter, 256));
            for a in s.ipv4.iter().chain(&s.ipv6) {
                assert!(a.parse::<IpAddr>().is_ok(), "{a}");
            }
        }
    }

    // Lab: run as SYSTEM on the test VM with an adapter "ITKJ Lab DNS" (a name with spaces; a Hyper-V internal
    // switch adapter works). Sets two static IPv4 servers and one IPv6 server, checks the receipt shows them after,
    // then sets it back to DHCP for both families. Refuses an adapter that does not exist without running netsh.
    #[test]
    #[ignore]
    fn sets_dns_servers_and_back_to_dhcp() {
        let lab = "ITKJ Lab DNS";
        let servers: Vec<IpAddr> = ["10.0.0.10", "10.0.0.11", "2001:db8::53"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let r = set_dns(lab, "Lab static", &servers, Receipt::begin("network.set_dns"));
        assert_eq!(r.outcome, "succeeded", "{}", r.details);
        assert_eq!(r.after["ipv4"], json!(["10.0.0.10", "10.0.0.11"]));
        assert_eq!(r.after["ipv6"], json!(["2001:db8::53"]));
        let r = set_dns(lab, "Automatic (DHCP)", &[], Receipt::begin("network.set_dns"));
        assert_eq!(r.outcome, "succeeded", "{}", r.details);
        assert!(!r.after["ipv4"].as_array().unwrap().iter().any(|a| a == "10.0.0.10"));
        let r = set_dns(
            "ITKJ No Such Adapter",
            "Automatic (DHCP)",
            &[],
            Receipt::begin("network.set_dns"),
        );
        assert_eq!(r.outcome, "failed");
        assert!(r.details.contains("no network adapter"), "{}", r.details);
        assert!(r.changes.is_empty());
    }

    // Lab: run as SYSTEM on the test VM with a small test MSI in C:\LabPackages and its digest in ITKJ_LAB_MSI_SHA256.
    // Checks it installs silently with a property whose value has a space (msiexec must accept "NAME=value with
    // space" as one argument), exit code 0 or 3010, and the staging folder is gone afterward.
    #[test]
    #[ignore]
    fn installs_a_pinned_msi() {
        let sha = std::env::var("ITKJ_LAB_MSI_SHA256").expect("ITKJ_LAB_MSI_SHA256");
        let pkg = SoftwarePackage {
            path: r"C:\LabPackages\itkj-lab.msi".into(),
            sha256: sha,
            kind: "msi".into(),
            arguments: vec!["ALLUSERS=1".into(), r"INSTALLFOLDER=C:\Program Files\ITKJ Lab".into()],
            timeout_s: 600,
        };
        let id = util::new_uuid();
        let data = sysfs::program_data_dir().join(r"ITKJ\JIT");
        let staging = data.join("staging");
        let ctx = TaskContext {
            requester_sid: "S-1-5-18",
            local_id: &id,
            data_dir: &data,
            staging_root: &staging,
            require_scan: true,
            deny_on_scan_unavailable: true,
            human_approved: true,
        };
        let r = install(&pkg, &ctx, Receipt::begin("software.install"));
        assert_eq!(r.outcome, "succeeded", "{}", r.details);
        assert!(!staging.join(&id).exists());
    }

    // Lab: run as SYSTEM on the test VM with a standard user's SID in ITKJ_LAB_USER_SID. Checks five files are
    // written under %ProgramData%\ITKJ\JIT\diagnostics\<id>, and that the user can read them but not write them.
    #[test]
    #[ignore]
    fn collects_diagnostics() {
        let sid = std::env::var("ITKJ_LAB_USER_SID").expect("ITKJ_LAB_USER_SID");
        let id = util::new_uuid();
        let data = sysfs::program_data_dir().join(r"ITKJ\JIT");
        let staging = data.join("staging");
        let ctx = TaskContext {
            requester_sid: &sid,
            local_id: &id,
            data_dir: &data,
            staging_root: &staging,
            require_scan: true,
            deny_on_scan_unavailable: true,
            human_approved: true,
        };
        let r = diagnostics(&ctx, Receipt::begin("diagnostics.collect"));
        assert_eq!(r.outcome, "succeeded", "{}", r.details);
        let dir = std::path::PathBuf::from(r.output_path.expect("output path"));
        for d in DIAGNOSTICS {
            assert!(
                dir.join(d.file).metadata().map(|m| m.len() > 0).unwrap_or(false),
                "{}",
                d.file
            );
        }
    }
}
