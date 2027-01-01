//! `install [--qr-login] [--native-uac]`, `repair [--qr-login] [--native-uac]`, `uninstall`, `prepare-update`, and
//! `status` (contract section 2, 4.1; `--native-uac` from contract 2, protocol section 14.5).
//!
//! Run by the agent as SYSTEM (or by an administrator). Install configures what the agent placed in
//! `%ProgramFiles%\ITKJ\JIT`; uninstall ends every lease, removes the module's accounts, and unregisters exactly what
//! install registered, leaving unrelated configuration alone.

use std::time::{Duration, Instant};

use serde_json::json;

use kajigger_jit_common::consts;
use kajigger_jit_common::states::RouteState;

use crate::journal;
use crate::paths::Paths;
use crate::sys;
use crate::sys::service::{ServiceSpec, SvcState};

/// The privileges each service keeps (`SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO`); everything else is removed from
/// its token.
const BROKER_PRIVILEGES: [&str; 9] = [
    "SeTcbPrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeIncreaseQuotaPrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    // DeleteProfileW fails with ERROR_PRIVILEGE_NOT_HELD (1314) without it (lab run on Windows 11).
    "SeTakeOwnershipPrivilege",
    "SeDebugPrivilege",
    "SeImpersonatePrivilege",
    "SeChangeNotifyPrivilege",
];
const SUPERVISOR_PRIVILEGES: [&str; 9] = BROKER_PRIVILEGES;
/// How long an update waits for open leases to close (contract 4.1).
pub const UPDATE_WAIT: Duration = Duration::from_secs(30 * 60);

fn svc_text(name: &str) -> &'static str {
    match sys::service::query(name).0 {
        SvcState::Missing => "missing",
        SvcState::Running => "running",
        _ => "stopped",
    }
}

/// Open leases in the journal; `None` when the journal cannot be read (leases unknown).
fn open_leases(paths: &Paths) -> Option<usize> {
    if !paths.journal.exists() {
        return Some(0);
    }
    journal::read_state(&paths.journal, true)
        .ok()
        .map(|r| r.state.open_leases().count())
}

/// Closures the server has not acknowledged: closed leases no broker reported (journal), plus `lease` envelopes still
/// in the outbox. `None` when the journal cannot be read.
fn unsent_closures(paths: &Paths) -> Option<usize> {
    let unreported = if paths.journal.exists() {
        journal::read_state(&paths.journal, true)
            .ok()?
            .state
            .unreported_closures()
            .count()
    } else {
        0
    };
    Some(unreported + outbox_leases(&paths.outbox))
}

/// `lease` envelopes waiting in the outbox (`<seq>.env`, `{"kind": ...}`). Read-only.
fn outbox_leases(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
    entries
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "env"))
        .filter(|e| e.metadata().is_ok_and(|m| m.len() <= 2 * 1024 * 1024))
        .filter(|e| {
            std::fs::read(e.path())
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .is_some_and(|v| v.get("kind").and_then(|k| k.as_str()) == Some(crate::wire::up::LEASE))
        })
        .count()
}

/// Waits while the broker reports closures to the server: until none is left unsent, `limit` passes, or nothing
/// changed for 20 seconds (the broker is not connected). Returns what is left.
fn wait_for_reports(paths: &Paths, limit: Duration) -> Option<usize> {
    let until = Instant::now() + limit;
    let mut last = unsent_closures(paths);
    let mut changed = Instant::now();
    loop {
        if last == Some(0) || Instant::now() >= until || changed.elapsed() >= Duration::from_secs(20) {
            return last;
        }
        std::thread::sleep(Duration::from_secs(2));
        let now = unsent_closures(paths);
        if now != last {
            last = now;
            changed = Instant::now();
        }
    }
}

/// Closed leases whose profile folder waits for a restart. `None` when the journal cannot be read.
fn profiles_waiting(paths: &Paths) -> Option<usize> {
    if !paths.journal.exists() {
        return Some(0);
    }
    journal::read_state(&paths.journal, true)
        .ok()
        .map(|r| r.state.profiles_at_restart().count())
}

/// Tells the broker to stop taking work (`drain`), to end every lease (`end_all`), or to retire its key (`retire`)
/// through the control file in the private data folder (never through a service control: see
/// `Paths::control_file`). The file names this process and the time: the broker ignores it once this process is gone
/// or the file is older than the longest wait, so an installer that dies before its cleanup never leaves the broker
/// draining.
fn send_control(paths: &Paths, action: &str) {
    let body = json!({"action": action, "pid": std::process::id(), "at": sys::time::now().wall}).to_string();
    if let Err(e) = sys::fs::write_file_atomic(&paths.control_file(), body.as_bytes(), sys::fs::SDDL_PRIVATE_FILE) {
        log::warn!("the broker could not be told to {action}: {e}");
    }
}

/// How long `uninstall` waits for the server's answer to `retire` (contract 4.1).
const RETIRE_WAIT: Duration = Duration::from_secs(30);

/// The broker's answer in `retired.json` (pure): `Some(accepted)`, or `None` when it is malformed.
fn retire_answer(bytes: &[u8]) -> Option<bool> {
    let v = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    v.get("seq")?.as_u64()?;
    v.get("accepted")?.as_bool()
}

/// Asks the broker to retire its key (control action `retire`) and waits up to [`RETIRE_WAIT`] for its answer:
/// `Some(accepted)` once the server acknowledged the `retire` envelope, `None` when no answer came (the broker is not
/// connected, or it did not send one).
fn retire_key(paths: &Paths) -> Option<bool> {
    send_control(paths, "retire");
    let until = Instant::now() + RETIRE_WAIT;
    loop {
        if let Some(accepted) = std::fs::read(paths.retired_file()).ok().and_then(|b| retire_answer(&b)) {
            return Some(accepted);
        }
        if Instant::now() >= until {
            return None;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `status`: the inventory section `jit` (4.1) plus details, as one JSON object on standard output.
pub fn status() -> i32 {
    let paths = Paths::system();
    let state = sys::reg::read_install_state();
    let broker = svc_text(consts::BROKER_SERVICE);
    let supervisor = svc_text(consts::SUPERVISOR_SERVICE);
    let installed = state.is_some() && broker != "missing";
    let journal = journal::read_state(&paths.journal, true);
    let error = match (&journal, installed) {
        (Err(e), true) => Some(format!("journal: {e}")),
        (Ok(r), _) if r.damaged > 0 => Some("journal: damaged lines".to_string()),
        _ => None,
    };
    let (open, pending) = journal
        .as_ref()
        .map(|r| {
            (
                r.state.open_leases().count(),
                r.state.leases.values().filter(|l| l.closed == Some(false)).count(),
            )
        })
        .unwrap_or((0, 0));
    let out = json!({
        "installed": installed,
        "version": state.as_ref().map(|s| s.0.clone()).unwrap_or_else(|| kajigger_jit_common::JIT_VERSION.into()),
        "broker": broker,
        "supervisor": supervisor,
        "credential_provider": sys::reg::credprov_registered(),
        "elevation_provider": sys::reg::elevprov_registered(),
        "error": error,
        "qr_login": state.as_ref().is_some_and(|s| s.1),
        "native_uac": sys::reg::read_native_uac_state(),
        "open_leases": open,
        "cleanup_pending": pending,
        "backstop_task": sys::tasks::exists(consts::BACKSTOP_TASK),
    });
    println!("{out}");
    0
}

fn require_admin() -> bool {
    if !sys::token::running_elevated() {
        eprintln!("error: run this as an administrator or SYSTEM");
        return false;
    }
    true
}

/// Live leases (starting, active, closing): what an update waits for. A lease in cleanup pending is not live;
/// the new broker and the supervisor keep retrying it.
fn live_leases(paths: &Paths) -> Option<usize> {
    if !paths.journal.exists() {
        return Some(0);
    }
    journal::read_state(&paths.journal, true)
        .ok()
        .map(|r| r.state.open_leases().filter(|l| l.closed.is_none()).count())
}

/// Waits until no lease is live (or `limit` passes).
fn wait_for_leases(paths: &Paths, limit: Duration) -> bool {
    let until = Instant::now() + limit;
    loop {
        if live_leases(paths) == Some(0) {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// Stops the services, first asking the broker to take no new work and waiting for open leases.
fn drain_and_stop(paths: &Paths, limit: Duration) {
    if sys::service::query(consts::BROKER_SERVICE).0 == SvcState::Running {
        send_control(paths, "drain");
        if !wait_for_leases(paths, limit) {
            log::warn!("leases are still open after the wait; stopping the broker ends them");
        }
    }
    for name in [consts::BROKER_SERVICE, consts::SUPERVISOR_SERVICE] {
        if let Err(e) = sys::service::stop(name, 120) {
            log::warn!("{name} did not stop: {e}");
        }
    }
    let _ = std::fs::remove_file(paths.control_file());
}

/// `prepare-update`: no new work, wait for leases (at most 30 minutes), stop both services.
pub fn prepare_update() -> i32 {
    if !require_admin() {
        return 2;
    }
    drain_and_stop(&Paths::system(), UPDATE_WAIT);
    0
}

/// Makes sure the data folder is ours. A folder that existed before with an owner other than SYSTEM or
/// Administrators may hold things a user planted (a key, a journal, links); it is moved aside, not used.
fn prepare_data(paths: &Paths) -> anyhow::Result<()> {
    let parent = paths
        .data
        .parent()
        .ok_or_else(|| anyhow::anyhow!("the data folder has no parent"))?;
    if !parent.exists() {
        sys::fs::ensure_private_dir(parent, sys::fs::SDDL_PRIVATE_DIR)?;
    }
    if sys::fs::is_reparse_point(&paths.data)? {
        anyhow::bail!("{} is a link; remove it and install again", paths.data.display());
    }
    if paths.data.exists() {
        let owner = sys::fs::owner_sid(&paths.data)?;
        if owner != "S-1-5-18" && owner != "S-1-5-32-544" {
            let aside = parent.join(format!("JIT.untrusted-{}", crate::util::new_uuid()));
            std::fs::rename(&paths.data, &aside)?;
            log::warn!(
                "the existing data folder was not created by the module and was moved to {}",
                aside.display()
            );
        }
    }
    for dir in paths.all_private_dirs() {
        if sys::fs::is_reparse_point(dir)? {
            std::fs::remove_dir(dir)?;
        }
        sys::fs::ensure_private_dir(dir, sys::fs::SDDL_PRIVATE_DIR)?;
    }
    Ok(())
}

/// The flags of `install` and `repair`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    /// `--qr-login`: register the Credential Provider (QR technician sign-in).
    pub qr_login: bool,
    /// `--native-uac`: register the elevation provider where the native route is certified.
    pub native_uac: bool,
}

/// Reads the flags after `install` or `repair`: each known flag at most once, in any order. `None` for anything
/// else, which is a usage error.
pub fn parse_flags(args: &[&str]) -> Option<Flags> {
    let mut flags = Flags::default();
    for arg in args {
        let flag = match *arg {
            "--qr-login" => &mut flags.qr_login,
            "--native-uac" => &mut flags.native_uac,
            _ => return None,
        };
        if *flag {
            return None;
        }
        *flag = true;
    }
    Some(flags)
}

/// Whether `install` and `repair` register the elevation provider: only when asked to (`--native-uac`) and only where
/// the broker finds the native route certified (`docs/jit-capability-matrix.md`). Otherwise they remove it.
fn registers_elevprov(native_uac: bool, route: RouteState) -> bool {
    native_uac && route == RouteState::Certified
}

/// The native route's state on this device, as the broker's capability report finds it with the elevation provider
/// counted as registered (whether it is or not), so `install` and the running broker's route watcher give the same
/// answer before and after registering it (`caps::native_uac_state_before_registration`, WS5a item 7).
pub(crate) fn native_route_state() -> RouteState {
    crate::broker::caps::native_uac_state_before_registration()
}

/// Removes the elevation provider's registration unless this `install` or `repair` registers it, before anything
/// that can wait or fail (security review F1): turning the native route off must take seconds, not the 30 minutes an
/// update may drain leases first, and must not depend on the steps before it.
fn unregister_elevprov_first(native_uac: bool) -> anyhow::Result<()> {
    if registers_elevprov(native_uac, native_route_state()) {
        return Ok(());
    }
    sys::reg::unregister_elevprov()
        .map_err(|e| anyhow::anyhow!("the elevation provider registration could not be removed: {e}"))
}

/// `install [--qr-login] [--native-uac]`.
pub fn install(qr_login: bool, native_uac: bool) -> i32 {
    if !require_admin() {
        return 2;
    }
    let paths = Paths::system();
    // The services that ran before, to restart them if the install fails after stopping them.
    let running: Vec<&str> = [consts::SUPERVISOR_SERVICE, consts::BROKER_SERVICE]
        .into_iter()
        .filter(|n| sys::service::query(n).0 == SvcState::Running)
        .collect();
    match install_inner(qr_login, native_uac) {
        Ok(()) => status(),
        Err(e) => {
            let _ = std::fs::remove_file(paths.control_file());
            for name in &running {
                if let Err(e) = sys::service::start(name) {
                    eprintln!("warning: {name} could not be started again: {e}");
                }
            }
            eprintln!("error: {e:#}");
            1
        }
    }
}

fn install_inner(qr_login: bool, native_uac: bool) -> anyhow::Result<()> {
    crate::broker::caps::set_other_providers_allowed(sys::reg::read_other_providers_allowed());
    unregister_elevprov_first(native_uac)?;
    let paths = Paths::system();
    let broker_exe = paths.broker_exe();
    let ui_exe = paths.ui_exe();
    if !broker_exe.is_file() || !ui_exe.is_file() {
        anyhow::bail!("the module's programs are not in {}", paths.program.display());
    }
    // Program folder: administrators write, users read and execute.
    sys::fs::ensure_private_dir(&paths.program, sys::fs::SDDL_PROGRAM_DIR)?;
    open_broker_to_canary(&paths);
    prepare_data(&paths)?;
    crate::trust::check_data(&paths).map_err(|e| anyhow::anyhow!("the data folder is not trusted: {e}"))?;
    // An update: the services are stopped (after the drain) before they are configured again.
    drain_and_stop(&paths, UPDATE_WAIT);
    sys::service::install(&ServiceSpec {
        name: consts::SUPERVISOR_SERVICE,
        display_name: consts::SUPERVISOR_SERVICE_DISPLAY,
        description: "Ends temporary administrator access at its deadline, even when the broker is not running.",
        exe: &broker_exe,
        args: &["service", "supervisor"],
        privileges: &SUPERVISOR_PRIVILEGES,
    })?;
    sys::service::install(&ServiceSpec {
        name: consts::BROKER_SERVICE,
        display_name: consts::BROKER_SERVICE_DISPLAY,
        description: "Grants administrator rights for approved work and removes them afterward.",
        exe: &broker_exe,
        args: &["service", "broker"],
        privileges: &BROKER_PRIVILEGES,
    })?;
    write_registrations(&paths, qr_login, native_uac)?;
    sys::service::start(consts::SUPERVISOR_SERVICE)?;
    sys::service::start(consts::BROKER_SERVICE)?;
    Ok(())
}

/// Gives the broker program its rules ([`sys::fs::SDDL_BROKER_FILE`]), whoever placed it: an agent before 0.1.54 left
/// LocalService out, so the native route's process watch could not create its canary and every prompt was refused.
/// Run by `install` and `repair`. A failure is a warning, never a failed install: everything but requests from Windows
/// prompts works without it, and the broker's log names the canary's error.
fn open_broker_to_canary(paths: &Paths) {
    if let Err(e) = sys::fs::set_dacl(&paths.broker_exe(), sys::fs::SDDL_BROKER_FILE) {
        log::warn!("the broker program's access rules were not set: {e}");
        eprintln!(
            "warning: the broker program's access rules were not set (requests from Windows prompts may be refused): {e}"
        );
    }
}

/// The registrations `repair` may rewrite: elevation provider (only with `--native-uac` where the route is
/// certified, removed otherwise), backstop task, Run entry, context menu verbs, Credential Provider (only with QR
/// login, removed otherwise), install state. The elevation provider comes first, so no failed step before it can
/// leave it registered (security review F1).
fn write_registrations(paths: &Paths, qr_login: bool, native_uac: bool) -> anyhow::Result<()> {
    let broker_exe = paths.broker_exe();
    let ui_exe = paths.ui_exe();
    let route = native_route_state();
    let elevprov = registers_elevprov(native_uac, route);
    if elevprov {
        let dll = paths.elevprov_dll();
        if !dll.is_file() {
            anyhow::bail!("{} is missing", dll.display());
        }
        sys::reg::register_elevprov(&dll)?;
    } else {
        if native_uac {
            log::info!("the native route is {route:?} on this device, so the elevation provider is not registered");
        }
        sys::reg::unregister_elevprov()?;
    }
    // The capability report reads the registration again.
    crate::broker::caps::refresh();
    sys::tasks::create_backstop(&broker_exe)?;
    sys::reg::set_run_entry(&ui_exe)?;
    sys::reg::set_context_verbs(&ui_exe)?;
    let dc = sys::platform::os_info().product_type == sys::platform::ProductType::DomainController;
    if qr_login && !dc {
        let dll = paths.credprov_dll();
        if !dll.is_file() {
            anyhow::bail!("{} is missing", dll.display());
        }
        sys::reg::register_credprov(&dll)?;
    } else {
        sys::reg::unregister_credprov()?;
    }
    // The agent reads `NativeUac` to know whether the elevation provider should be registered.
    sys::reg::write_install_state(kajigger_jit_common::JIT_VERSION, qr_login && !dc, elevprov)?;
    // Cosmetic (the notification header's name and icon): a failure is a warning, never a failed install.
    if let Err(e) = register_toast_app(paths) {
        log::warn!("the UI's notification app ID was not registered: {e:#}");
        eprintln!("warning: the UI's notification app ID was not registered: {e:#}");
    }
    Ok(())
}

/// The UI's icon, generated by `build.rs` (the same drawing the UI embeds).
const UI_ICON_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/itkj-jit-ui.ico"));

/// Writes the UI's icon file next to it (program folder rules: administrators write, users read) and registers the
/// notification app ID with it.
fn register_toast_app(paths: &Paths) -> anyhow::Result<()> {
    let icon = paths.ui_icon();
    if std::fs::read(&icon).ok().as_deref() != Some(UI_ICON_BYTES) {
        sys::fs::write_file_atomic(&icon, UI_ICON_BYTES, sys::fs::SDDL_PROGRAM_FILE)?;
    }
    sys::reg::register_toast_app(&icon)?;
    Ok(())
}

/// `repair [--qr-login] [--native-uac]` (contract 4.1): rewrites only the registrations (see
/// [`write_registrations`]) and starts a service that is stopped (also when a registration failed). It never drains
/// or stops the services and never touches leases. Fails when the installed programs or either service are missing
/// (that needs `install`), when a service does not start, or when a registration could not be written.
pub fn repair(qr_login: bool, native_uac: bool) -> i32 {
    if !require_admin() {
        return 2;
    }
    match repair_inner(qr_login, native_uac) {
        Ok(()) => status(),
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    }
}

fn repair_inner(qr_login: bool, native_uac: bool) -> anyhow::Result<()> {
    crate::broker::caps::set_other_providers_allowed(sys::reg::read_other_providers_allowed());
    // Also where the programs or a service are missing: the agent's step back to a build without the elevation
    // provider runs this `repair` to remove the registration before the older broker, which does not know it, is
    // installed. A failure here is reported with the rest; it stops neither the checks nor the service starts.
    let mut failures = Vec::new();
    if let Err(e) = unregister_elevprov_first(native_uac) {
        failures.push(format!("{e:#}"));
    }
    let paths = Paths::system();
    if !paths.broker_exe().is_file() || !paths.ui_exe().is_file() {
        failures.push(format!(
            "the module's programs are not in {}; run install",
            paths.program.display()
        ));
        anyhow::bail!("{}", failures.join("; "));
    }
    for name in [consts::BROKER_SERVICE, consts::SUPERVISOR_SERVICE] {
        if sys::service::query(name).0 == SvcState::Missing {
            failures.push(format!("the service {name} is not installed; run install"));
            anyhow::bail!("{}", failures.join("; "));
        }
    }
    open_broker_to_canary(&paths);
    if let Err(e) = write_registrations(&paths, qr_login, native_uac) {
        failures.push(format!("{e:#}"));
    }
    // A stopped service is started, the supervisor first as install does, even when a registration could not be
    // written or the other service does not start; a running one is left alone, so a repair never drains leases or
    // restarts anything.
    for name in [consts::SUPERVISOR_SERVICE, consts::BROKER_SERVICE] {
        if let Err(e) = sys::service::start(name) {
            failures.push(format!("{name} could not be started: {e}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("{}", failures.join("; "))
    }
}

/// `uninstall`: ends every lease, removes the module's accounts, unregisters everything. Exit code 3 (with the data
/// folder and the backstop task kept, so cleanup keeps being retried) when an account could not be removed, or a
/// deleted account's profile folder waits for a restart (the sweep finishes it then).
///
/// Closures go to the server first: while the broker runs and makes progress, uninstall waits up to a minute for
/// them to be acknowledged. A closure still unsent after that keeps the data folder (journal, outbox, key), so a
/// reinstall reports it; everything else is removed and the exit code stays 0, as the broker that could send it is
/// gone.
///
/// When nothing is left for the server to hear about, the broker retires its key before the data folder (and the
/// key) is removed, so turning admin access on again is trusted on first use instead of held as "key changed"
/// (contract 4.1). Without an answer the uninstall goes on the same way.
pub fn uninstall() -> i32 {
    if !require_admin() {
        return 2;
    }
    // The providers go first, before the waits below (security review F1): `consent.exe` and `LogonUI.exe` stop
    // loading them at once, and a failure later in the uninstall cannot leave them registered.
    if let Err(e) = sys::reg::unregister_elevprov() {
        eprintln!("warning: the elevation provider registration was not removed: {e}");
    }
    if let Err(e) = sys::reg::unregister_credprov() {
        eprintln!("warning: the Credential Provider registration was not removed: {e}");
    }
    let paths = Paths::system();
    for p in [
        "SeTcbPrivilege",
        "SeDebugPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege",
    ] {
        let _ = sys::token::enable_privilege(p);
    }
    if sys::service::query(consts::BROKER_SERVICE).0 == SvcState::Running {
        send_control(&paths, "end_all");
        wait_for_leases(&paths, Duration::from_secs(120));
        wait_for_reports(&paths, Duration::from_secs(60));
        if open_leases(&paths) == Some(0) && profiles_waiting(&paths) == Some(0) && unsent_closures(&paths) == Some(0) {
            match retire_key(&paths) {
                Some(true) => log::info!(
                    "the server released the broker key: turning admin access on again later is trusted on first use"
                ),
                Some(false) => eprintln!(
                    "warning: the server did not release the broker key: turning admin access on again later needs a technician to approve the new key"
                ),
                None => eprintln!(
                    "warning: the server did not answer within {} seconds whether it released the broker key: turning admin access on again later may need a technician to approve the new key",
                    RETIRE_WAIT.as_secs()
                ),
            }
        }
    }
    // The broker goes first; the supervisor stays until every lease is closed and verified.
    if let Err(e) = sys::service::delete(consts::BROKER_SERVICE) {
        eprintln!("warning: {} was not removed: {e}", consts::BROKER_SERVICE);
    }
    // Whatever is still open is closed here, as the sweep would with the broker gone.
    let mut left = Some(0usize);
    if paths.journal.exists() {
        let now = sys::time::now();
        if let Err(e) = crate::supervisor::enforce(&paths, &now, Some(u64::MAX), "uninstall", None) {
            eprintln!("warning: {e:#}");
        }
        crate::supervisor::sweep();
        // An unreadable journal means the leases are unknown: nothing is removed that would stop their cleanup.
        left = open_leases(&paths);
        let waiting = profiles_waiting(&paths);
        if waiting.is_some_and(|n| n > 0) {
            eprintln!(
                "error: {} profile folder(s) of deleted temporary accounts are removed at the next restart; the supervisor, the backstop task, and the data folder are kept",
                waiting.unwrap_or(0)
            );
        }
        left = left.zip(waiting).map(|(a, b)| a + b);
    }
    let _ = sys::reg::remove_run_entry();
    let _ = sys::reg::remove_context_verbs();
    // Again, in case something registered them during the waits.
    let _ = sys::reg::unregister_elevprov();
    let _ = sys::reg::unregister_credprov();
    let _ = sys::reg::unregister_toast_app();
    let _ = std::fs::remove_file(paths.ui_icon());
    // The per-session UI holds its program open; it ends now so the agent can remove the folder without a restart.
    match sys::procs::kill_image(&paths.ui_exe()) {
        Ok(n) if n > 0 => log::info!("ended {n} running copies of {}", consts::UI_EXE),
        Ok(_) => {}
        Err(e) => eprintln!("warning: the per-session UI could not be ended: {e}"),
    }
    match left {
        Some(0) => {}
        Some(n) => {
            eprintln!("error: {n} lease(s) or profile folder(s) are not cleaned up yet; the supervisor, the backstop task, and the data folder are kept");
            return 3;
        }
        None => {
            eprintln!("error: the journal could not be read, so open leases are unknown; the supervisor, the backstop task, and the data folder are kept");
            return 3;
        }
    }
    if let Err(e) = sys::service::delete(consts::SUPERVISOR_SERVICE) {
        eprintln!("warning: {} was not removed: {e}", consts::SUPERVISOR_SERVICE);
    }
    // Every lease is closed and verified: the backstop tasks can go.
    for id in sys::tasks::lease_tasks().unwrap_or_default() {
        let _ = sys::tasks::delete(&sys::tasks::lease_task_name(&id));
    }
    let _ = sys::tasks::delete(consts::BACKSTOP_TASK);
    match unsent_closures(&paths) {
        Some(0) => {
            if let Err(e) = sys::fs::remove_tree_no_follow(&paths.data) {
                eprintln!("warning: the data folder was not removed: {e}");
            }
        }
        n => eprintln!(
            "warning: {} closure(s) were not acknowledged by the server; the data folder {} is kept so a reinstall reports them",
            n.map(|n| n.to_string()).unwrap_or_else(|| "unknown".into()),
            paths.data.display()
        ),
    }
    let _ = sys::reg::remove_install_state();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ui_icon_is_a_complete_ico_file() {
        // ICONDIR: reserved 0, type 1 (icon), eight images (16 to 256 pixels).
        assert_eq!(&UI_ICON_BYTES[..4], &[0, 0, 1, 0]);
        assert_eq!(u16::from_le_bytes([UI_ICON_BYTES[4], UI_ICON_BYTES[5]]), 8);
        // The last directory entry's data ends at the end of the file.
        let entry = 6 + 16 * 7;
        let size = u32::from_le_bytes(UI_ICON_BYTES[entry + 8..entry + 12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(UI_ICON_BYTES[entry + 12..entry + 16].try_into().unwrap()) as usize;
        assert_eq!(offset + size, UI_ICON_BYTES.len());
    }

    #[test]
    fn lease_envelopes_in_the_outbox_are_counted() {
        let dir = std::env::temp_dir().join(format!("itkj-jit-test-outbox-{}", crate::util::new_uuid()));
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(outbox_leases(&dir), 0);
        std::fs::write(dir.join("00000000000000000001.env"), br#"{"kind":"lease","signed":{}}"#).unwrap();
        std::fs::write(dir.join("00000000000000000002.env"), br#"{"kind":"state","signed":{}}"#).unwrap();
        std::fs::write(dir.join("00000000000000000003.env"), b"not json").unwrap();
        std::fs::write(dir.join("state.json"), br#"{"kind":"lease"}"#).unwrap();
        assert_eq!(outbox_leases(&dir), 1);
        assert_eq!(outbox_leases(&dir.join("missing")), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn install_and_repair_flags_are_read_in_any_order_once_each() {
        let flags = |qr_login, native_uac| Some(Flags { qr_login, native_uac });
        assert_eq!(parse_flags(&[]), flags(false, false));
        assert_eq!(parse_flags(&["--qr-login"]), flags(true, false));
        assert_eq!(parse_flags(&["--native-uac"]), flags(false, true));
        assert_eq!(parse_flags(&["--qr-login", "--native-uac"]), flags(true, true));
        assert_eq!(parse_flags(&["--native-uac", "--qr-login"]), flags(true, true));
        assert_eq!(parse_flags(&["--qr-login", "--qr-login"]), None);
        assert_eq!(parse_flags(&["--native-uac", "--native-uac"]), None);
        assert_eq!(parse_flags(&["--uac-handoff"]), None);
        assert_eq!(parse_flags(&["--qr-login", ""]), None);
    }

    #[test]
    fn the_elevation_provider_is_registered_only_when_asked_and_certified() {
        assert!(registers_elevprov(true, RouteState::Certified));
        for route in [RouteState::Handoff, RouteState::Unsupported, RouteState::Off] {
            assert!(!registers_elevprov(true, route), "{route:?}");
        }
        for route in [
            RouteState::Certified,
            RouteState::Handoff,
            RouteState::Unsupported,
            RouteState::Off,
        ] {
            assert!(!registers_elevprov(false, route), "{route:?}");
        }
    }

    #[test]
    fn the_brokers_answer_to_a_retirement_is_read() {
        assert_eq!(retire_answer(&crate::broker::retired_json(5, true)), Some(true));
        assert_eq!(retire_answer(&crate::broker::retired_json(5, false)), Some(false));
        assert_eq!(retire_answer(br#"{"accepted":true}"#), None);
        assert_eq!(retire_answer(br#"{"seq":5,"accepted":"yes"}"#), None);
        assert_eq!(retire_answer(b"not json"), None);
        assert_eq!(retire_answer(b""), None);
    }
}
