//! The UI pipe operations (contract 3.1). The caller is identified by the connection; nothing in a message names
//! who is asking. Requests are evaluated off the pipe thread; the UI follows them through `wait_events`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value};

use kajigger_jit_common::consts;
use kajigger_jit_common::states::{Route, RouteState};
use kajigger_jit_common::ui::{
    CatalogItemView, EventKind, Features, ReasonCode, RequestState, RequestView, UiOp, UiRequest, UiResponse, UserInfo,
    MAX_WAIT_MS,
};

use crate::callers::Caller;
use crate::clock::Deadline;
use crate::evidence::{self, EvidenceError, EvidenceInput};
use crate::manifest;
use crate::policy::{self, Decision, EvalInput, EvalKind};
use crate::sys;
use crate::util;
use crate::wire::{up, Requester};

use super::model::{Authorization, ReqKind, Request};
use super::{lease, techmode, Core, Shared};

const MAX_PATH_TEXT: usize = 1024;
/// The longest argument string a request may carry, in UTF-8 bytes: the contract refuses arguments that exceed 8 KiB
/// (`docs/api/jit.md`), and the server counts the same bytes (`len` in Go), so 8192 is allowed on both sides.
const MAX_ARGUMENTS: usize = 8192;
const MAX_REASON: usize = 1000;
const MAX_PENDING_PER_USER: usize = 20;

pub fn requester_of(c: &Caller) -> Requester {
    Requester {
        sid: c.user_sid.clone(),
        name: util::clean_text_max(&c.user_name, 256),
        logon_id: util::logon_id_text(c.logon_id),
        session_id: c.process_session_id,
    }
}

fn err(id: u64, code: ReasonCode, msg: &str) -> UiResponse {
    UiResponse::err(id, code, msg, util::new_uuid())
}

/// Handles one request from the UI pipe.
pub fn handle(shared: &Arc<Shared>, caller: &Caller, req: UiRequest) -> UiResponse {
    let id = req.id;
    let is_temp = shared.lock().temp_account_sids().contains(&caller.user_sid);
    if is_temp {
        // The module's own temporary accounts may only follow their lease and end it (a QR technician session
        // shows its countdown and End access); they never request anything.
        match &req.op {
            UiOp::Hello { .. } | UiOp::WaitEvents { .. } | UiOp::EndAccess { .. } | UiOp::ListRequests => {}
            _ => {
                return err(
                    id,
                    ReasonCode::PolicyDenied,
                    "This temporary account cannot request administrator access.",
                )
            }
        }
    }
    match req.op {
        UiOp::Hello { ui_version } => hello(shared, caller, id, is_temp, &ui_version),
        UiOp::RequestApp {
            path,
            arguments,
            working_dir,
            reason,
            ticket,
            // Fallback only (section 11.9); WS5b reads it if the hand-off is built.
            handoff_attempt: _,
        } => request_app(
            shared,
            caller,
            id,
            AppAsk {
                path,
                arguments,
                working_dir,
                reason,
                ticket,
                expected_sha256: None,
                item_id: None,
                kind: ReqKind::App,
                parent_lease: None,
            },
        ),
        UiOp::ListRequests => {
            let core = shared.lock();
            let views = if is_temp {
                // A QR technician session sees its own sign-in lease (kind `login`): countdown and End access.
                let ids: Vec<String> = core
                    .leases
                    .values()
                    .filter(|l| {
                        l.kind == crate::journal::LeaseKind::Login
                            && l.account_sid.as_deref() == Some(caller.user_sid.as_str())
                    })
                    .map(|l| l.lease_id.clone())
                    .collect();
                ids.iter().filter_map(|l| core.lease_view(l)).collect()
            } else {
                let logon = util::logon_id_text(caller.logon_id);
                let mut list: Vec<&Request> = core
                    .requests
                    .values()
                    .filter(|r| r.requester.sid == caller.user_sid && r.requester.logon_id.eq_ignore_ascii_case(&logon))
                    .collect();
                list.sort_by(|a, b| {
                    b.created
                        .wall
                        .cmp(&a.created.wall)
                        .then(b.created.interrupt_ms.cmp(&a.created.interrupt_ms))
                });
                let mut views: Vec<RequestView> = list.into_iter().take(50).map(|r| core.request_view(r)).collect();
                // Native attempts live in WS5's registry; they join the list newest first (RFC 3339 UTC sorts as text).
                let native = native_views(&core, caller);
                if !native.is_empty() {
                    views.extend(native);
                    views.sort_by(|a, b| b.created_at.cmp(&a.created_at));
                    views.truncate(50);
                }
                views
            };
            let (views, more) = fit(views);
            let mut resp = UiResponse::ok(id);
            resp.requests = Some(views);
            resp.more = more.then_some(true);
            resp
        }
        UiOp::Cancel { request_id } => cancel(shared, caller, id, &request_id),
        UiOp::Confirm { request_id } => confirm(shared, caller, id, &request_id),
        UiOp::RunNow { request_id } => run_now(shared, caller, id, &request_id),
        UiOp::EndAccess { lease_id } => end_access(shared, caller, id, &lease_id),
        UiOp::Catalog => {
            refresh_device_adapters(shared);
            let core = shared.lock();
            let mut resp = UiResponse::ok(id);
            resp.items = Some(catalog_views(&core, false, None));
            resp
        }
        UiOp::RunTask { item_id, params } => run_task(shared, caller, id, &item_id, params),
        UiOp::TechmodeRequest { note } => techmode::request(shared, caller, id, &note),
        UiOp::TechmodeStatus => techmode::status(shared, caller, id),
        UiOp::TechmodeLaunch { item_id, params } => techmode::launch(shared, caller, id, &item_id, params),
        UiOp::WaitEvents { after_seq, timeout_ms } => wait_events(shared, caller, id, after_seq, timeout_ms),
    }
}

/// Most bytes of the listed items in one answer, so it stays under the 64 KiB frame limit with room for the rest.
const ANSWER_BUDGET: usize = 56 * 1024;

/// Keeps items in order while their JSON fits the budget; `true` when some were left out (the answer says `more`).
pub fn fit<T: serde::Serialize>(items: Vec<T>) -> (Vec<T>, bool) {
    let mut used = 0usize;
    let total = items.len();
    let mut out = Vec::with_capacity(total);
    for item in items {
        let size = serde_json::to_vec(&item).map(|v| v.len() + 1).unwrap_or(usize::MAX);
        if used.saturating_add(size) > ANSWER_BUDGET {
            break;
        }
        used += size;
        out.push(item);
    }
    let more = out.len() < total;
    (out, more)
}

/// The caller's native attempts as request views (WS5a item 3): they live in WS5's native registry, not in
/// `core.requests`. Called with the core lock held, which the lock order allows (core, then the native registry).
///
/// WS5 seam 8: the caller's native requests (its SID and logon session) from the native registry, with the lease
/// fields from `Core::lease_fields` (the exchange and the workload; only `ended` means the program finished). The core
/// lock is held; the registry's is taken after it, as the lock order allows.
fn native_views(core: &Core, caller: &Caller) -> Vec<RequestView> {
    let mut views = super::native::views_for(&caller.user_sid, caller.logon_id);
    // A released request is listed as its lease is, with its deadline (WS6 B3, `Core::native_fields`).
    views.retain_mut(|v| core.native_fields(v));
    views
}

/// `features.native_uac` (contract 3.1, WS6 W6L-M1): the native route is on and certified here, as the capability
/// report says (`route`: certified only where the installer registered the elevation provider, `--native-uac`, on a
/// certified row, with no override), and the policy in force does not turn it off. The release checks the same two
/// (`Shared::route_off`). A halt, being offline, or a lapsed process watch refuses each prompt as it comes and leaves
/// the flag alone: `hello` answers once per connection, and a native lease already running is still followed. A
/// temporary account has no native requests.
fn native_uac_feature(route: RouteState, policy_off: bool, is_temp: bool) -> bool {
    route == RouteState::Certified && !policy_off && !is_temp
}

fn hello(shared: &Arc<Shared>, caller: &Caller, id: u64, is_temp: bool, ui_version: &str) -> UiResponse {
    // Read before the core lock: the route's state reads the device's settings.
    let native_route = shared.route_state(Route::NativeUac);
    let core = shared.lock();
    let refuses = shared.platform.refuses_temp_accounts();
    let settings = core
        .policy
        .as_ref()
        .map(|p| p.policy.settings.clone())
        .unwrap_or_default();
    let techmode = !refuses && settings.techmode && core.policy.is_some();
    let mut resp = UiResponse::ok(id);
    resp.broker_version = Some(kajigger_jit_common::JIT_VERSION.into());
    resp.session_id = Some(caller.process_session_id);
    resp.user = Some(UserInfo {
        sid: caller.user_sid.clone(),
        name: util::clean_text_max(&caller.user_name, 256),
    });
    resp.branding = Some(
        core.policy
            .as_ref()
            .map(|p| p.policy.branding.clone())
            .unwrap_or_default(),
    );
    // A temporary account may only follow and end its own lease: nothing else is offered to it.
    let techmode = techmode && !is_temp;
    resp.features = Some(Features {
        request: !refuses && !is_temp,
        catalog: !is_temp
            && core
                .policy
                .as_ref()
                .is_some_and(|p| policy::catalog_for_user(&p.policy).next().is_some()),
        techmode,
        techmode_hotkey: if techmode {
            util::clean_text_max(&settings.techmode_hotkey, 64)
        } else {
            String::new()
        },
        reason_required: false,
        native_uac: native_uac_feature(
            native_route,
            shared.policy_turns_off(core.policy.as_ref(), Route::NativeUac),
            is_temp,
        ),
    });
    resp.online = Some(core.online);
    let replace = wants_replace(&caller.image, &shared.paths.program, ui_version);
    resp.replace = Some(replace);
    drop(core);
    if replace {
        replace_ui(shared, caller.pid, caller.process_session_id, ui_version);
    }
    resp
}

/// After `hello` answered `replace` (contract 3.1): once the UI that asked has exited (at most 30 seconds; a renamed
/// old copy still running then is ended), the installed UI starts in its session. At most once per session and
/// broker run, so a UI whose version never matches cannot restart in a loop; a second mismatch is reported once.
fn replace_ui(shared: &Arc<Shared>, pid: u32, session_id: u32, ui_version: &str) {
    {
        let mut core = shared.lock();
        if !core.ui_replaced.insert(session_id) {
            if core.notes_reported.insert("ui_version_mismatch".into()) {
                shared.report_event(
                    &mut core,
                    "ui_version_mismatch",
                    "warning",
                    "The per-session UI's version is not the broker's, even after it was replaced.",
                    json!({"ui_version": util::clean_text_max(ui_version, 40), "broker_version": kajigger_jit_common::JIT_VERSION, "session_id": session_id}),
                );
            }
            return;
        }
    }
    log::info!(
        "the UI in session {session_id} is version {}; it is replaced by the installed one",
        util::clean_text_max(ui_version, 40)
    );
    let s = shared.clone();
    let _ = std::thread::Builder::new().name("ui-replace".into()).spawn(move || {
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while sys::procs::is_running(pid) && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(250));
        }
        if sys::procs::is_running(pid) {
            end_old_uis(&s);
        }
        start_ui(&s, session_id);
    });
}

/// Whether a `hello` is answered with `replace` (pure): only for the module's own UI, the installed one or a copy an
/// update renamed aside ([`is_old_ui_image`]), whose version is not the broker's. Any other pipe client (a test tool,
/// a script) gets `false`, so it can never spend a session's one replacement.
pub fn wants_replace(image: &Path, program: &Path, ui_version: &str) -> bool {
    let installed = program.join(consts::UI_EXE);
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let ours = norm(image) == norm(&installed) || is_old_ui_image(image, program);
    ours && ui_version != kajigger_jit_common::JIT_VERSION
}

/// Whether `image` is a copy of the UI an update renamed aside in the program folder (pure): `itkj-jit-ui.exe.old`
/// or `itkj-jit-ui.exe.<32 hex>.old`, directly in `program`.
pub fn is_old_ui_image(image: &Path, program: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let (Some(dir), Some(name)) = (image.parent(), image.file_name()) else {
        return false;
    };
    if norm(dir) != norm(program) {
        return false;
    }
    let name = name.to_string_lossy().to_ascii_lowercase();
    let middle = name
        .strip_prefix(&consts::UI_EXE.to_ascii_lowercase())
        .and_then(|rest| rest.strip_suffix(".old"));
    match middle {
        Some("") => true,
        Some(m) => m
            .strip_prefix('.')
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())),
        None => false,
    }
}

/// Ends the UI copies an update renamed aside (they hold the UI's single-instance lock, so the installed UI could
/// not start beside them), then deletes renamed UI files no process uses any more. Called at the broker's start,
/// before the UI is started in every session.
pub fn end_old_uis(shared: &Shared) {
    let program = shared.paths.program.clone();
    match sys::procs::kill_images_where(|image| is_old_ui_image(image, &program)) {
        Ok(0) => {}
        Ok(n) => log::info!("ended {n} running copies of a replaced UI"),
        Err(e) => log::warn!("copies of a replaced UI could not be ended: {e}"),
    }
    let Ok(entries) = std::fs::read_dir(&program) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        if is_old_ui_image(&path, &program) && e.file_type().is_ok_and(|t| t.is_file()) {
            match std::fs::remove_file(&path) {
                Ok(()) => log::info!("deleted the replaced UI file {}", path.display()),
                Err(e) => log::debug!("{} is still in use: {e}", path.display()),
            }
        }
    }
}

/// Catalog items as the UI shows them. `techmode` lists Technician Mode items (`only` restricts to those IDs).
/// How long the device's adapter list is reused.
const ADAPTERS_TTL_MS: u64 = 30_000;

/// Whether an item of the catalog offers the device's own adapters (`"*"` in `adapters`).
fn wants_device_adapters(catalog: &[crate::wire::CatalogItem]) -> bool {
    catalog.iter().any(|i| {
        matches!(i.adapter.as_deref(), Some("network.set_dns" | "network.renew_dhcp"))
            && i.allowed
                .get("adapters")
                .and_then(|a| a.as_array())
                .is_some_and(|a| a.iter().any(|n| n == "*"))
    })
}

/// Reads the device's adapter list, without holding the core lock, when the policy offers it and the cached list
/// is older than 30 seconds. Callers run it before they take the lock for a catalog view; a user who asks for the
/// catalog in a loop causes at most one read every 30 seconds.
pub fn refresh_device_adapters(shared: &Shared) {
    let now = shared.now().interrupt_ms;
    {
        let mut core = shared.lock();
        let wants = core
            .policy
            .as_ref()
            .is_some_and(|p| wants_device_adapters(&p.policy.catalog));
        if !wants
            || core
                .device_adapters_ms
                .is_some_and(|t| now.saturating_sub(t) < ADAPTERS_TTL_MS)
        {
            return;
        }
        // Claimed before the read, so callers at the same time do not read too.
        core.device_adapters_ms = Some(now);
    }
    let list = crate::adapters::device_choices(&crate::adapters::device_adapters());
    shared.lock().device_adapters = list;
}

pub fn catalog_views(core: &Core, techmode: bool, only: Option<&[String]>) -> Vec<CatalogItemView> {
    let Some(p) = core.policy.as_ref() else {
        return Vec::new();
    };
    // The device's own adapters (cached; never read while this lock is held).
    let device_adapters = &core.device_adapters;
    p.policy
        .catalog
        .iter()
        .filter(|i| techmode || !i.techmode_only)
        .filter(|i| only.is_none_or(|ids| ids.contains(&i.item_id)))
        .filter_map(|i| {
            let task = i.kind == "task";
            let params = if task {
                let adapter = i.adapter.as_deref()?;
                crate::adapters::check_allowed(adapter, &i.allowed).ok()?;
                if matches!(adapter, "network.set_dns" | "network.renew_dhcp") {
                    crate::adapters::param_choices_on_device(adapter, &i.allowed, device_adapters)
                } else {
                    crate::adapters::param_choices(adapter, &i.allowed)
                }
            } else {
                policy::catalog_app(i)?;
                Vec::new()
            };
            let digest = policy::catalog_app(i).and_then(|(_, sha, _)| sha);
            let route = if task { Route::FixedTask } else { Route::ManagedLaunch };
            let auto_rule = p.policy.auto_rules.iter().any(|r| {
                r.routes.contains(&route)
                    && (r.matches.item_id.contains(&i.item_id)
                        || digest
                            .as_deref()
                            .is_some_and(|d| r.matches.sha256.iter().any(|x| x.eq_ignore_ascii_case(d))))
            });
            Some(CatalogItemView {
                item_id: i.item_id.clone(),
                kind: if task {
                    kajigger_jit_common::ui::RequestKind::Task
                } else {
                    kajigger_jit_common::ui::RequestKind::App
                },
                title: util::clean_text_max(&i.title, 200),
                description: util::clean_text(&i.description),
                params,
                // D21: the item's own `auto` approves nothing; only a rule naming it (or its digest) does.
                needs_approval: !auto_rule,
                category: Some(policy::category_of(i).to_string()),
                // Contract 2 (D22): WS3 shows the item's route.
                route: None,
            })
        })
        .collect()
}

/// An application request (from the context menu, the UI, or a catalog app item).
pub struct AppAsk {
    pub path: String,
    pub arguments: String,
    pub working_dir: Option<String>,
    pub reason: String,
    pub ticket: Option<String>,
    pub expected_sha256: Option<String>,
    pub item_id: Option<String>,
    /// `App`, or `TechmodeLaunch` for a Technician Mode palette item.
    pub kind: ReqKind,
    pub parent_lease: Option<String>,
}

fn valid_ticket(t: &str) -> bool {
    !t.is_empty() && t.len() <= 64 && t.chars().all(|c| c.is_ascii_alphanumeric() || " #_-./".contains(c))
}

/// Checks that apply to every new request: platform, blocked work, rate limits.
fn admit(
    core: &mut Core,
    caller: &Caller,
    now_wall: i64,
    refuses: bool,
    needs_account: bool,
) -> Result<(), (ReasonCode, String)> {
    if refuses && needs_account {
        return Err((
            ReasonCode::EnforcementUnavailable,
            "Administrator access is not available on this device.".into(),
        ));
    }
    if let Some((code, msg)) = core.work_blocked() {
        return Err((code, msg.into()));
    }
    let limit = core
        .policy
        .as_ref()
        .map(|p| p.policy.settings.request_rate_per_hour)
        .unwrap_or(10)
        .max(1) as usize;
    let times = core.rate.entry(caller.user_sid.clone()).or_default();
    times.retain(|t| now_wall - *t < 3600);
    if times.len() >= limit {
        return Err((
            ReasonCode::RateLimited,
            "Too many requests. Please wait before asking again.".into(),
        ));
    }
    let pending = core
        .requests
        .values()
        .filter(|r| r.requester.sid == caller.user_sid && r.is_pending())
        .count();
    if pending >= MAX_PENDING_PER_USER {
        return Err((
            ReasonCode::RateLimited,
            "You have too many open requests. Cancel some first.".into(),
        ));
    }
    core.rate
        .entry(caller.user_sid.clone())
        .or_default()
        .push_back(now_wall);
    Ok(())
}

fn new_request(shared: &Shared, core: &Core, caller: &Caller, kind: ReqKind, display: String) -> Request {
    let now = shared.now();
    let lifetime = core
        .policy
        .as_ref()
        .map(|p| p.policy.settings.pending_lifetime_s)
        .unwrap_or(1800);
    Request {
        local_id: util::new_uuid(),
        server_request_id: None,
        kind,
        state: RequestState::Evaluating,
        requester: requester_of(caller),
        display_name: display,
        path: String::new(),
        arguments: String::new(),
        working_dir: None,
        reason: String::new(),
        ticket: None,
        item_id: None,
        params: None,
        collected: None,
        evidence_at: None,
        manifest_digest: None,
        lease_id: util::new_uuid(),
        authorization: None,
        auto_run: false,
        user_message: None,
        reason_code: None,
        attempts: 1,
        expires: Deadline::after(&now, lifetime),
        created: now,
        correlation_id: util::new_uuid(),
        parent_lease: None,
        reported: false,
        cooldown_until: None,
        decision: None,
        attempt: None,
    }
}

/// Whether a request's argument string may be sent (pure): at most [`MAX_ARGUMENTS`] bytes, and no control
/// characters other than a tab.
fn arguments_ok(arguments: &str) -> bool {
    arguments.len() <= MAX_ARGUMENTS && !arguments.chars().any(|c| c.is_control() && c != '\t')
}

pub fn request_app(shared: &Arc<Shared>, caller: &Caller, id: u64, ask: AppAsk) -> UiResponse {
    if ask.path.is_empty() || ask.path.len() > MAX_PATH_TEXT || ask.path.contains('\0') {
        return err(id, ReasonCode::BadRequest, "The program path is not valid.");
    }
    if !arguments_ok(&ask.arguments) {
        return err(id, ReasonCode::BadRequest, "The program arguments are not valid.");
    }
    if ask
        .working_dir
        .as_deref()
        .is_some_and(|w| w.len() > MAX_PATH_TEXT || w.contains('\0'))
    {
        return err(id, ReasonCode::BadRequest, "The working folder is not valid.");
    }
    if ask.ticket.as_deref().is_some_and(|t| !valid_ticket(t)) {
        return err(id, ReasonCode::BadRequest, "The ticket number is not valid.");
    }
    let lower = ask.path.to_ascii_lowercase();
    if !(lower.ends_with(".exe") || lower.ends_with(".msi")) {
        return err(
            id,
            ReasonCode::UnsupportedArtifact,
            "Only programs (.exe) and installer packages (.msi) can be run with IT approval.",
        );
    }
    if lower.ends_with(".msi") {
        if let Err(m) = manifest::msi_arguments(&ask.arguments) {
            return err(id, ReasonCode::UnsupportedArtifact, &m);
        }
    }
    let now = shared.now();
    let file_name = ask.path.rsplit(['\\', '/']).next().unwrap_or(&ask.path).to_string();
    let (local_id, view) = {
        let mut core = shared.lock();
        if let Err((code, msg)) = admit(
            &mut core,
            caller,
            now.wall,
            shared.platform.refuses_temp_accounts(),
            true,
        ) {
            return err(id, code, &msg);
        }
        let mut r = new_request(shared, &core, caller, ask.kind, util::clean_text_max(&file_name, 200));
        r.parent_lease = ask.parent_lease.clone();
        r.path = ask.path.clone();
        r.arguments = ask.arguments.clone();
        r.working_dir = ask.working_dir.clone().filter(|w| !w.is_empty());
        r.reason = util::clean_text_max(&ask.reason, MAX_REASON);
        r.ticket = ask.ticket.clone();
        r.item_id = ask.item_id.clone();
        let view = r.view();
        let local_id = r.local_id.clone();
        core.requests.insert(local_id.clone(), r);
        (local_id, view)
    };
    let s = shared.clone();
    let expected = ask.expected_sha256.clone();
    let spawned = std::thread::Builder::new().name("evidence".into()).spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            evaluate_app(&s, &local_id, expected.as_deref())
        }));
        if r.is_err() {
            let mut core = s.lock();
            s.finish_request(
                &mut core,
                &local_id,
                RequestState::Failed,
                Some(ReasonCode::Internal),
                "The request could not be evaluated.",
            );
        }
    });
    if spawned.is_err() {
        return err(id, ReasonCode::Internal, "The request could not be started.");
    }
    let mut resp = UiResponse::ok(id);
    resp.request = Some(view);
    resp
}

/// Collects evidence and decides (worker thread).
fn evaluate_app(shared: &Arc<Shared>, local_id: &str, expected_sha256: Option<&str>) {
    let (path, args, wd, lease_id) = {
        let core = shared.lock();
        let Some(r) = core.requests.get(local_id) else { return };
        (
            r.path.clone(),
            r.arguments.clone(),
            r.working_dir.clone(),
            r.lease_id.clone(),
        )
    };
    let input = EvidenceInput {
        path: &path,
        arguments: &args,
        working_dir: wd.as_deref(),
        lease_id: &lease_id,
        staging_root: &shared.paths.staging,
        expected_sha256,
        scan: true,
    };
    let collected = evidence::collect(&input);
    let now = shared.now();
    let mut core = shared.lock();
    if !core
        .requests
        .get(local_id)
        .is_some_and(|r| r.state == RequestState::Evaluating)
    {
        drop(core);
        // Canceled meanwhile.
        let _ = evidence::remove_staging(&shared.paths.staging, &lease_id);
        return;
    }
    let collected = match collected {
        Ok(c) => c,
        Err(e) => {
            let code = match e {
                EvidenceError::Unsupported(_) => ReasonCode::UnsupportedArtifact,
                EvidenceError::Changed(_) => ReasonCode::ChangedArtifact,
                EvidenceError::Internal(_) => ReasonCode::Internal,
            };
            shared.finish_request(
                &mut core,
                local_id,
                RequestState::Failed,
                Some(code),
                &util::clean_text(&e.to_string()),
            );
            drop(core);
            let _ = evidence::remove_staging(&shared.paths.staging, &lease_id);
            return;
        }
    };
    let kind = core.requests[local_id].kind;
    let wire_kind = if kind == ReqKind::TechmodeLaunch {
        "techmode_launch"
    } else {
        "app"
    };
    let digest = manifest::ManifestV2::app(
        wire_kind,
        &collected.evidence.sha256,
        &args,
        collected.evidence.working_dir.as_deref(),
        core.requests[local_id].item_id.as_deref(),
    )
    .digest();
    {
        let r = core.requests.get_mut(local_id).expect("checked above");
        if let Some(name) = collected
            .evidence
            .version
            .product_name
            .as_deref()
            .filter(|n| !n.is_empty())
        {
            r.display_name = util::clean_text_max(name, 200);
        }
        r.manifest_digest = Some(digest);
        r.evidence_at = Some(now.clone());
        r.collected = Some(Box::new(collected));
    }
    decide(shared, &mut core, local_id, EvalKind::App);
}

/// Joins an equivalent request, applies cooldowns, evaluates locally, reports, and moves the request on.
fn decide(shared: &Arc<Shared>, core: &mut Core, local_id: &str, kind: EvalKind) {
    let now = shared.now();
    let fp = core.requests[local_id].fingerprint();
    if let Some(fp) = fp.as_deref() {
        if let Some(until) = core.cooldowns.get(fp).copied().filter(|until| *until > now.wall) {
            if let Some(r) = core.requests.get_mut(local_id) {
                r.cooldown_until = Some(until);
            }
            shared.finish_request(
                core,
                local_id,
                RequestState::Denied,
                Some(ReasonCode::Cooldown),
                "This was declined recently. Please wait before asking again.",
            );
            remove_staging_later(shared, &core.requests[local_id].lease_id.clone());
            return;
        }
        let joined = core
            .requests
            .values()
            .find(|o| {
                o.local_id != local_id
                    && o.is_pending()
                    && o.state != RequestState::Evaluating
                    && o.fingerprint().as_deref() == Some(fp)
            })
            .map(|o| o.local_id.clone());
        if let Some(other) = joined {
            let mut update = None;
            if let Some(o) = core.requests.get_mut(&other) {
                o.attempts += 1;
                update = Some(json!({
                    "local_id": o.local_id,
                    "state": serde_json::to_value(o.state).unwrap_or(Value::Null),
                    "reason_code": null,
                    "message": "An identical request joined this one.",
                    "attempts": o.attempts,
                    "joined": true,
                    "last_seen_at": now.wall_text(),
                }));
            }
            shared.request_changed(core, &other, false);
            // The server counts attempts and the last-seen time from this update (contract 7).
            if let Some(body) = update {
                shared.emit(core, up::REQUEST_UPDATE, body);
            }
            let lease_id = core.requests[local_id].lease_id.clone();
            shared.finish_request(
                core,
                local_id,
                RequestState::Superseded,
                None,
                "This joined your earlier request for the same program.",
            );
            remove_staging_later(shared, &lease_id);
            return;
        }
    }
    let (decision, online) = {
        let r = &core.requests[local_id];
        let item = r
            .item_id
            .as_deref()
            .and_then(|i| core.policy.as_ref().and_then(|p| policy::catalog_item(&p.policy, i)));
        let input = EvalInput {
            policy: core.policy.as_ref(),
            control_halt: core.journal.state().control_halt,
            key_approved: core.key_approved(),
            online: core.online,
            is_vm: shared.platform.is_vm,
            rollback: core.rollback,
            kind: eval_kind(r.kind, kind),
            route_off: shared.route_off(core.policy.as_ref(), eval_kind(r.kind, kind).route()),
            evidence: r.collected.as_ref().map(|c| &c.evidence),
            scan_identity: r.collected.as_ref().map(|c| c.identity),
            arguments: &r.arguments,
            item,
            now: &now,
            arguments_altered: r.collected.as_ref().is_some_and(|c| arguments_altered(&c.evidence)),
            technician_only: item.is_some_and(policy::unpinned_app),
            convenience: convenience_for(core, r.kind, r.parent_lease.as_deref(), &now),
            offline_launches: &core.journal.state().offline_launches,
        };
        (policy::evaluate(&input), core.online)
    };
    let local_decision = match &decision {
        Decision::Deny { rule_id, .. } => json!({"action": "deny", "rule_id": rule_id, "rule_revision": null}),
        Decision::Auto(a) => json!({"action": "approve", "rule_id": a.rule_id, "rule_revision": a.rule_revision}),
        Decision::Forward => Value::Null,
    };
    report_request(shared, core, local_id, local_decision);
    match decision {
        Decision::Deny { code, message, .. } => {
            let lease_id = core.requests[local_id].lease_id.clone();
            shared.finish_request(core, local_id, RequestState::Denied, Some(code), &message);
            remove_staging_later(shared, &lease_id);
        }
        Decision::Auto(a) => {
            let r = core.requests.get_mut(local_id).expect("present");
            let confirm = a.user_confirm;
            r.authorization = Some(Authorization::Local(a));
            r.state = if confirm {
                RequestState::AwaitingConfirmation
            } else {
                RequestState::Approved
            };
            r.user_message = core
                .policy
                .as_ref()
                .map(|p| util::clean_text(&p.policy.branding.approved_text))
                .filter(|t| !t.is_empty());
            r.auto_run = !confirm;
            shared.request_changed(core, local_id, true);
            if !confirm {
                start_authorized(shared, local_id);
            }
        }
        Decision::Forward => {
            let r = core.requests.get_mut(local_id).expect("present");
            r.state = RequestState::AwaitingApproval;
            r.user_message = Some(if online {
                "Your request was sent to your IT provider.".into()
            } else {
                "Your request will be sent to your IT provider when this device is online.".into()
            });
            shared.request_changed(core, local_id, false);
        }
    }
}

/// The evaluation kind of a request, from the request's own kind and what it runs (`base`: an application or a task).
/// A palette launch is `TechmodeLaunch` for an application and `TechmodeTask` for a task, so only `techmode_launch`
/// rules cover either, as on the server (D29, decision 87). The decision and the start both ask here, so they agree.
pub fn eval_kind(req: ReqKind, base: EvalKind) -> EvalKind {
    match (req, base.is_task()) {
        (ReqKind::TechmodeLaunch, true) => EvalKind::TechmodeTask,
        (ReqKind::TechmodeLaunch, false) => EvalKind::TechmodeLaunch,
        (_, true) => EvalKind::Task,
        (_, false) => EvalKind::App,
    }
}

/// Whether approvers see different argument text than what runs (redacted or shortened, D21).
pub fn arguments_altered(ev: &crate::wire::Evidence) -> bool {
    ev.arguments.display != ev.arguments.exact
}

/// The convenience input for a palette launch whose Technician Mode lease allows it (D11); the same at decision and
/// at launch.
pub fn convenience_for(
    core: &Core,
    kind: ReqKind,
    parent_lease: Option<&str>,
    now: &crate::clock::Now,
) -> Option<policy::Convenience> {
    if kind != ReqKind::TechmodeLaunch {
        return None;
    }
    let lease = parent_lease?;
    super::techmode::convenience_allows(core, lease, now).map(|left| policy::Convenience {
        lease_id: lease.to_string(),
        max_s: left,
    })
}

/// The `request` envelope (contract 4.3).
fn report_request(shared: &Shared, core: &mut Core, local_id: &str, local_decision: Value) {
    let Some(r) = core.requests.get_mut(local_id) else {
        return;
    };
    r.reported = true;
    let body = request_json(r, local_decision);
    shared.emit(core, up::REQUEST, body);
}

/// The `request` body of a managed request (contract 4.3).
pub fn request_json(r: &Request, local_decision: Value) -> Value {
    // Contract 2 (section 4.3): the route and the manifest v2 digest; `native` and `handoff_attempt` are the native
    // route's (WS5a) and null here.
    json!({
        "local_id": r.local_id,
        "requester": super::requester_json(&r.requester),
        "kind": r.kind.wire(),
        "route": r.route(),
        "manifest_version": kajigger_jit_common::states::MANIFEST_VERSION,
        "native": null,
        "handoff_attempt": null,
        "evidence": r.collected.as_ref().map(|c| serde_json::to_value(&c.evidence).unwrap_or(Value::Null)),
        "manifest_digest": r.manifest_digest,
        "reason": r.reason,
        "ticket": r.ticket,
        "item_id": r.item_id,
        "params": r.params,
        "local_decision": local_decision,
        "attempts": r.attempts,
        "display_name": r.display_name,
        "parent_lease": r.parent_lease,
    })
}

/// Starts an authorized request on a worker thread (launch or task).
pub fn start_authorized(shared: &Arc<Shared>, local_id: &str) {
    let s = shared.clone();
    let id = local_id.to_string();
    let _ = std::thread::Builder::new().name("launch".into()).spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lease::run_authorized(&s, &id)));
        if r.is_err() {
            log::error!("a launch worker panicked");
            // The lease this worker opened, if it is still live and marked launching, or left `closing` by the
            // launch's own close that panicked (`lease::left_by_panicked_launch`).
            let lease = {
                let core = s.lock();
                core.requests
                    .get(&id)
                    .map(|r| r.lease_id.clone())
                    .filter(|l| core.leases.get(l).is_some_and(lease::left_by_panicked_launch))
            };
            // Closed first, as the worker would have (verified closure), so the request's end below is not replaced
            // by the closure's own.
            let closed = lease.is_some();
            if let Some(lease_id) = lease {
                let done =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lease::close_after_panic(&s, &lease_id)));
                if done.is_err() {
                    log::error!("the lease {lease_id} of a launch worker that panicked could not be closed");
                }
            }
            let mut core = s.lock();
            // Its remembered request revoke, if any, goes with it (W3R-L1: entries have no time limit). Taken under
            // the lock that ends the request, so one that landed while the lease closed counts (W3R3-N1).
            let revoked = core.revoked_starts.remove(&id);
            let starting = core
                .requests
                .get(&id)
                .is_some_and(|r| r.state == RequestState::Starting);
            match lease::panicked_start(closed, starting, revoked) {
                Some(lease::FailedStart::Revoked(why)) => s.finish_request(
                    &mut core,
                    &id,
                    RequestState::Revoked,
                    Some(ReasonCode::PolicyDenied),
                    &why,
                ),
                Some(lease::FailedStart::Failed) => s.finish_request(
                    &mut core,
                    &id,
                    RequestState::Failed,
                    Some(ReasonCode::LaunchFailed),
                    "The program could not be started.",
                ),
                Some(lease::FailedStart::Keep) | None => {}
            }
        }
    });
}

fn owned_request<'a>(core: &'a mut Core, caller: &Caller, request_id: &str) -> Option<&'a mut Request> {
    let r = core.requests.get_mut(request_id)?;
    // The same user and the same logon (review finding 6): another sign-in of that user cannot touch it.
    (r.requester.sid == caller.user_sid
        && r.requester
            .logon_id
            .eq_ignore_ascii_case(&util::logon_id_text(caller.logon_id)))
    .then_some(r)
}

fn same_logon(r: &Request, caller: &Caller) -> bool {
    r.requester.sid == caller.user_sid
        && r.requester.logon_id == util::logon_id_text(caller.logon_id)
        && r.requester.session_id == caller.process_session_id
}

fn cancel(shared: &Arc<Shared>, caller: &Caller, id: u64, request_id: &str) -> UiResponse {
    let mut core = shared.lock();
    let Some(r) = owned_request(&mut core, caller, request_id) else {
        return err(id, ReasonCode::BadRequest, "No such request.");
    };
    if !r.is_pending() || r.state == RequestState::Starting {
        return err(id, ReasonCode::BadRequest, "This request can no longer be canceled.");
    }
    let lease_id = r.lease_id.clone();
    shared.finish_request(
        &mut core,
        request_id,
        RequestState::Canceled,
        None,
        "You canceled this request.",
    );
    remove_staging_later(shared, &lease_id);
    let mut resp = UiResponse::ok(id);
    resp.request = core.requests.get(request_id).map(Request::view);
    resp
}

fn confirm(shared: &Arc<Shared>, caller: &Caller, id: u64, request_id: &str) -> UiResponse {
    let mut core = shared.lock();
    let Some(r) = owned_request(&mut core, caller, request_id) else {
        return err(id, ReasonCode::BadRequest, "No such request.");
    };
    if r.state != RequestState::AwaitingConfirmation || !same_logon(r, caller) {
        return err(
            id,
            ReasonCode::BadRequest,
            "This request is not waiting for your confirmation.",
        );
    }
    // A local automatic approval with user confirmation runs now; a server that asked for confirmation sends its
    // grant after `confirmed`, so the request waits for it.
    let local = r.authorization.is_some();
    r.state = if local {
        RequestState::Approved
    } else {
        RequestState::AwaitingApproval
    };
    let reported = r.reported;
    let attempts = r.attempts;
    shared.request_changed(&mut core, request_id, false);
    // The server listens for exactly `confirmed` (the user confirmed an `awaiting_confirmation` request).
    if reported {
        shared.emit(
            &mut core,
            up::REQUEST_UPDATE,
            json!({"local_id": request_id, "state": "confirmed", "reason_code": null, "message": "The user confirmed.", "attempts": attempts}),
        );
    }
    let view = core.request_view(&core.requests[request_id]);
    drop(core);
    if local {
        start_authorized(shared, request_id);
    }
    let mut resp = UiResponse::ok(id);
    resp.request = Some(view);
    resp
}

fn run_now(shared: &Arc<Shared>, caller: &Caller, id: u64, request_id: &str) -> UiResponse {
    let mut core = shared.lock();
    let Some(r) = owned_request(&mut core, caller, request_id) else {
        return err(id, ReasonCode::BadRequest, "No such request.");
    };
    if !same_logon(r, caller) {
        return err(
            id,
            ReasonCode::ChangedSession,
            "This approval belongs to another sign-in.",
        );
    }
    drop(core);
    // Contract 2 (D23): Run now makes an attempt against the decision; the grant that answers it starts the work.
    if let Err((code, msg)) = super::runnow::run_now(shared, request_id) {
        return err(id, code, &msg);
    }
    let core = shared.lock();
    let mut resp = UiResponse::ok(id);
    resp.request = core.requests.get(request_id).map(|r| core.request_view(r));
    resp
}

fn end_access(shared: &Arc<Shared>, caller: &Caller, id: u64, lease_id: &str) -> UiResponse {
    let view = {
        let core = shared.lock();
        let Some(l) = core.leases.get(lease_id) else {
            return err(id, ReasonCode::BadRequest, "No such access.");
        };
        let logon = util::logon_id_text(caller.logon_id);
        let own = (l.requester_sid.as_deref() == Some(caller.user_sid.as_str())
            && l.requester_logon
                .as_deref()
                .is_some_and(|x| x.eq_ignore_ascii_case(&logon)))
            || l.account_sid.as_deref() == Some(caller.user_sid.as_str());
        if !own || !l.is_live() {
            return err(id, ReasonCode::BadRequest, "No such access.");
        }
        l.local_id
            .as_ref()
            .and_then(|lid| core.requests.get(lid))
            .map(Request::view)
    };
    lease::request_close(shared, lease_id, "ended by the user", true);
    let mut resp = UiResponse::ok(id);
    resp.request = view;
    resp
}

fn run_task(shared: &Arc<Shared>, caller: &Caller, id: u64, item_id: &str, params: Map<String, Value>) -> UiResponse {
    let item = {
        let core = shared.lock();
        core.policy
            .as_ref()
            .and_then(|p| policy::catalog_item(&p.policy, item_id))
            .cloned()
    };
    let Some(item) = item.filter(|i| !i.techmode_only) else {
        return err(id, ReasonCode::BadRequest, "No such task.");
    };
    if item.kind == "app" {
        let Some((path, sha, args)) = policy::catalog_app(&item) else {
            return err(id, ReasonCode::BadRequest, "This catalog item is not valid.");
        };
        return request_app(
            shared,
            caller,
            id,
            AppAsk {
                path,
                arguments: args,
                working_dir: None,
                reason: String::new(),
                ticket: None,
                expected_sha256: sha,
                item_id: Some(item.item_id.clone()),
                kind: ReqKind::App,
                parent_lease: None,
            },
        );
    }
    new_task_request(shared, caller, id, &item, params, ReqKind::Task, None)
}

/// A task request (UI catalog or Technician Mode palette).
pub fn new_task_request(
    shared: &Arc<Shared>,
    caller: &Caller,
    id: u64,
    item: &crate::wire::CatalogItem,
    params: Map<String, Value>,
    kind: ReqKind,
    parent_lease: Option<String>,
) -> UiResponse {
    let Some(adapter) = item.adapter.as_deref() else {
        return err(id, ReasonCode::BadRequest, "This catalog item is not valid.");
    };
    let validated = match crate::adapters::validate(adapter, &item.allowed, &params) {
        Ok(v) => v,
        Err(m) => return err(id, ReasonCode::BadRequest, &util::clean_text(&m)),
    };
    let package_sha = match &validated {
        crate::adapters::Validated::SoftwareInstall(p) => p.sha256.clone(),
        _ => String::new(),
    };
    let now = shared.now();
    let params_value = Value::Object(params);
    let mut core = shared.lock();
    if let Err((code, msg)) = admit(&mut core, caller, now.wall, false, false) {
        return err(id, code, &msg);
    }
    let mut r = new_request(shared, &core, caller, kind, util::clean_text_max(&item.title, 200));
    r.item_id = Some(item.item_id.clone());
    r.params = Some(params_value.clone());
    r.parent_lease = parent_lease;
    r.manifest_digest =
        Some(manifest::ManifestV2::task(kind.wire(), Some(&package_sha), &item.item_id, &params_value).digest());
    let local_id = r.local_id.clone();
    core.requests.insert(local_id.clone(), r);
    decide(shared, &mut core, &local_id, EvalKind::Task);
    let mut resp = UiResponse::ok(id);
    resp.request = core.requests.get(&local_id).map(Request::view);
    resp
}

/// Whether a portal-chosen Technician Mode launch may run (pure, contract 5, D23): the lease is active and not paused,
/// and the item is in the lease's list. The launch runs as the lease's own user, logon, and session.
pub fn portal_launch_allowed(
    tm: &super::model::TechMode,
    lease_active: bool,
    item_id: &str,
) -> Result<(), &'static str> {
    if !lease_active || tm.state != kajigger_jit_common::ui::TechModeState::Active || tm.paused.is_some() {
        return Err("Technician Mode is not active (or is paused) in that session");
    }
    if !tm.items.iter().any(|i| i == item_id) {
        return Err("the item is not in the Technician Mode lease's list");
    }
    if tm.user_sid.is_none() || tm.logon_id.is_none() {
        return Err("the Technician Mode lease has no signed-in user");
    }
    Ok(())
}

/// Whether a portal-chosen app launch may use the file found (pure): pinned by the item, or else only a file in a
/// protected location that runs in place (never a staged copy of a user-writable file the technician never saw).
pub fn portal_unpinned_ok(item_pinned: bool, staged: bool) -> bool {
    item_pinned || !staged
}

/// `launch_intent` (contract 2, D23, gap 40): a technician chose an item in the portal inside an open Technician
/// Mode lease. The broker checks the lease and the item, records the request under the server's `local_id` as the
/// lease's user, with the intent's decision, measures the item (a task from its parameters, an app on a worker
/// thread), and then starts the attempt that carries `intent_id`. Nothing runs before the grant that answers it.
pub fn portal_intent(shared: &Arc<Shared>, i: crate::wire::v2::LaunchIntent) -> Result<(), String> {
    use super::model::DecisionInfo;
    use kajigger_jit_common::states::DecisionState;
    if !util::is_uuid(&i.local_id) || !util::is_uuid(&i.lease_id) {
        return Err("the launch intent has an invalid ID".into());
    }
    let now = shared.now();
    let mut core = shared.lock();
    if core.requests.contains_key(&i.local_id) {
        return Ok(());
    }
    let lease_active = core.leases.get(&i.lease_id).is_some_and(|l| {
        l.kind == crate::journal::LeaseKind::Techmode && l.state == super::model::LeaseState::Active && !l.closing
    });
    let tm = core
        .techmode
        .values()
        .find(|t| t.lease_id.as_deref() == Some(i.lease_id.as_str()))
        .cloned()
        .ok_or("no Technician Mode lease")?;
    portal_launch_allowed(&tm, lease_active, &i.item_id)?;
    let item = core
        .policy
        .as_ref()
        .and_then(|p| policy::catalog_item(&p.policy, &i.item_id))
        .cloned()
        .ok_or("the item is not in the policy")?;
    let lifetime = core
        .policy
        .as_ref()
        .map(|p| p.policy.settings.pending_lifetime_s)
        .unwrap_or(1800);
    let user_name = sys::sessions::get(tm.session_id)
        .and_then(|s| s.user_name)
        .unwrap_or_default();
    let mut r = Request {
        local_id: i.local_id.clone(),
        server_request_id: Some(i.request_id),
        kind: ReqKind::TechmodeLaunch,
        state: RequestState::Evaluating,
        requester: Requester {
            sid: tm.user_sid.clone().unwrap_or_default(),
            name: util::clean_text_max(&user_name, 256),
            logon_id: tm.logon_id.clone().unwrap_or_default().to_ascii_lowercase(),
            session_id: tm.session_id,
        },
        display_name: util::clean_text_max(&item.title, 200),
        path: String::new(),
        arguments: String::new(),
        working_dir: None,
        reason: "Technician Mode".into(),
        ticket: None,
        item_id: Some(i.item_id.clone()),
        params: None,
        collected: None,
        evidence_at: None,
        manifest_digest: None,
        lease_id: util::new_uuid(),
        authorization: None,
        auto_run: true,
        user_message: Some("Your technician started this.".into()),
        reason_code: None,
        attempts: 1,
        expires: Deadline::after(&now, lifetime),
        created: now.clone(),
        correlation_id: util::new_uuid(),
        parent_lease: Some(i.lease_id.clone()),
        reported: false,
        cooldown_until: None,
        decision: Some(DecisionInfo {
            decision_id: i.decision_id,
            state: DecisionState::Redeemable,
            slot_id: Some(i.slot_id.clone()),
            redeem_until: util::parse_unix(&i.expires_at),
            approver: Some(util::clean_text_max(&i.technician.name, 128)),
            execution_seconds: 0,
            child_policy: "none".into(),
            child_policy_enforced: false,
        }),
        attempt: None,
    };
    let local_id = i.local_id.clone();
    let intent_id = i.intent_id.clone();
    if item.kind == "task" {
        // The intent's parameters are validated against the item; the grant must then name exactly these.
        let params = i
            .params
            .clone()
            .and_then(|p| p.as_object().cloned())
            .unwrap_or_default();
        let adapter = item.adapter.as_deref().ok_or("the catalog item is not valid")?;
        let validated = crate::adapters::validate(adapter, &item.allowed, &params).map_err(|m| util::clean_text(&m))?;
        let package_sha = match &validated {
            crate::adapters::Validated::SoftwareInstall(p) => p.sha256.clone(),
            _ => String::new(),
        };
        let params_value = Value::Object(params);
        r.manifest_digest =
            Some(manifest::ManifestV2::task("techmode_launch", Some(&package_sha), &i.item_id, &params_value).digest());
        r.params = Some(params_value);
        r.state = RequestState::Approved;
        core.requests.insert(local_id.clone(), r);
        report_request(shared, &mut core, &local_id, Value::Null);
        shared.request_changed(&mut core, &local_id, false);
        drop(core);
        return start_intent_attempt(shared, &local_id, &intent_id);
    }
    let (path, sha, args) = policy::catalog_app(&item).ok_or("the catalog item is not valid")?;
    r.path = path;
    r.arguments = args;
    core.requests.insert(local_id.clone(), r);
    shared.request_changed(&mut core, &local_id, false);
    drop(core);
    // Evidence on a worker thread, then the attempt (no per-launch click: the technician chose it).
    let s = shared.clone();
    let _ = std::thread::Builder::new().name("evidence".into()).spawn(move || {
        let (path, args, lease) = {
            let core = s.lock();
            let Some(r) = core.requests.get(&local_id) else { return };
            (r.path.clone(), r.arguments.clone(), r.lease_id.clone())
        };
        let input = EvidenceInput {
            path: &path,
            arguments: &args,
            working_dir: None,
            lease_id: &lease,
            staging_root: &s.paths.staging,
            expected_sha256: sha.as_deref(),
            scan: true,
        };
        let collected = evidence::collect(&input);
        let now = s.now();
        let mut core = s.lock();
        // Only a request still being evaluated goes on: a canceled or failed one is never revived.
        if !core
            .requests
            .get(&local_id)
            .is_some_and(|r| r.state == RequestState::Evaluating)
        {
            drop(core);
            let _ = evidence::remove_staging(&s.paths.staging, &lease);
            return;
        }
        let c = match collected {
            Ok(c) => c,
            Err(e) => {
                s.finish_request(
                    &mut core,
                    &local_id,
                    RequestState::Failed,
                    Some(ReasonCode::ChangedArtifact),
                    &util::clean_text(&e.to_string()),
                );
                drop(core);
                let _ = evidence::remove_staging(&s.paths.staging, &lease);
                return;
            }
        };
        // An item without a pinned digest runs only from a protected location in place: anything else would run a
        // file the technician never saw (contract 6). Such an item is proposed from the palette instead.
        if !portal_unpinned_ok(sha.is_some(), c.staged) {
            s.finish_request(
                &mut core,
                &local_id,
                RequestState::Failed,
                Some(ReasonCode::UnsupportedArtifact),
                "This tool must be proposed from the Technician Mode palette so the technician can see the file first.",
            );
            drop(core);
            let _ = evidence::remove_staging(&s.paths.staging, &lease);
            return;
        }
        let item_id = core.requests.get(&local_id).and_then(|r| r.item_id.clone());
        let digest = manifest::ManifestV2::app(
            "techmode_launch",
            &c.evidence.sha256,
            &args,
            c.evidence.working_dir.as_deref(),
            item_id.as_deref(),
        )
        .digest();
        if let Some(r) = core.requests.get_mut(&local_id) {
            r.manifest_digest = Some(digest);
            r.evidence_at = Some(now);
            r.collected = Some(Box::new(c));
            r.state = RequestState::Approved;
        }
        report_request(&s, &mut core, &local_id, Value::Null);
        s.request_changed(&mut core, &local_id, false);
        drop(core);
        if let Err(m) = start_intent_attempt(&s, &local_id, &intent_id) {
            log::warn!("the launch intent's attempt did not start: {m}");
        }
    });
    Ok(())
}

/// The attempt of a launch intent: Run now on the technician's behalf, carrying `intent_id` (D23).
fn start_intent_attempt(shared: &Arc<Shared>, local_id: &str, intent_id: &str) -> Result<(), String> {
    {
        let mut core = shared.lock();
        if let Some(r) = core.requests.get_mut(local_id) {
            r.attempt = None;
        }
    }
    match super::runnow::run_now(shared, local_id) {
        Ok(()) => {
            let mut core = shared.lock();
            if let Some(a) = core.requests.get_mut(local_id).and_then(|r| r.attempt.as_mut()) {
                a.intent_id = Some(intent_id.to_string());
            }
            Ok(())
        }
        Err((code, msg)) => {
            let mut core = shared.lock();
            shared.finish_request(&mut core, local_id, RequestState::Failed, Some(code), &msg);
            Err(msg)
        }
    }
}

fn wait_events(shared: &Arc<Shared>, caller: &Caller, id: u64, after_seq: u64, timeout_ms: u32) -> UiResponse {
    let session = caller.process_session_id;
    let logon = util::logon_id_text(caller.logon_id);
    let wait = Duration::from_millis(u64::from(timeout_ms.min(MAX_WAIT_MS)));
    let deadline = std::time::Instant::now() + wait;
    let mut core = shared.lock();
    loop {
        let events = core.events.after(session, &caller.user_sid, &logon, after_seq);
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if !events.is_empty() || left.is_zero() || shared.stop.load(std::sync::atomic::Ordering::SeqCst) {
            let (events, more) = fit(events);
            let mut resp = UiResponse::ok(id);
            // When cut, `seq` is the last event sent, so the next call continues from there.
            resp.seq = Some(if more {
                events.last().map(|e| e.seq).unwrap_or(after_seq)
            } else {
                core.events.seq()
            });
            resp.events = Some(events);
            resp.more = more.then_some(true);
            return resp;
        }
        core = shared
            .changed
            .wait_timeout(core, left)
            .map(|(g, _)| g)
            .unwrap_or_else(|e| e.into_inner().0);
    }
}

/// Pending requests past their lifetime, and approvals past their redemption window, expire.
pub fn expire_requests(shared: &Arc<Shared>) {
    let now = shared.now();
    let mut core = shared.lock();
    let expired: Vec<(String, String)> = core
        .requests
        .values()
        .filter(|r| r.is_pending() && r.state != RequestState::Starting)
        .filter(|r| {
            r.expires.passed(&now)
                || matches!(&r.authorization, Some(Authorization::Server(c)) if c.redeem.passed(&now))
        })
        .map(|r| (r.local_id.clone(), r.lease_id.clone()))
        .collect();
    for (local_id, lease_id) in expired {
        shared.finish_request(
            &mut core,
            &local_id,
            RequestState::Expired,
            Some(ReasonCode::ExpiredGrant),
            "This request expired. Ask again if you still need it.",
        );
        remove_staging_later(shared, &lease_id);
    }
    // Forget finished requests after a day.
    core.requests
        .retain(|_, r| !r.state.is_terminal() || now.wall - r.created.wall < 86_400);
}

/// Removes a request's staging folder on a worker thread (it may hold a large copy).
pub fn remove_staging_later(shared: &Shared, lease_id: &str) {
    let root = shared.paths.staging.clone();
    let id = lease_id.to_string();
    let _ = std::thread::Builder::new().name("staging".into()).spawn(move || {
        if let Err(e) = evidence::remove_staging(&root, &id) {
            log::warn!("a staging folder could not be removed: {e}");
        }
    });
}

/// Starts the per-session UI in every signed-in session.
pub fn start_ui_everywhere(shared: &Arc<Shared>) {
    let sessions = match sys::sessions::list() {
        Ok(s) => s,
        Err(e) => {
            log::warn!("the per-session UI was not started: {e}");
            return;
        }
    };
    for s in sessions {
        if s.user_sid.is_some() {
            start_ui(shared, s.id);
        }
    }
}

/// Starts the UI in one session unless it already runs there (a few tries: a new session needs a moment).
pub fn start_ui(shared: &Arc<Shared>, session_id: u32) {
    let ui = shared.paths.ui_exe();
    if !ui.exists() || session_id == 0 {
        return;
    }
    let _ = std::thread::Builder::new().name("ui-start".into()).spawn(move || {
        for delay in [0u64, 5, 15] {
            std::thread::sleep(Duration::from_secs(delay));
            if sys::procs::image_running_in_session(&ui, session_id) {
                return;
            }
            if sys::sessions::get(session_id).and_then(|s| s.user_sid).is_none() {
                continue;
            }
            match sys::sessions::spawn_as_user(session_id, &ui, &[]) {
                Ok(pid) => {
                    log::info!("started {} in session {session_id} (pid {pid})", consts::UI_EXE);
                    return;
                }
                Err(e) => log::warn!("{} could not be started in session {session_id}: {e}", consts::UI_EXE),
            }
        }
    });
}

/// Pushes a notice to a session's UI.
pub fn notice(shared: &Shared, core: &mut Core, session_id: u32, owner: Option<super::model::Owner>, text: &str) {
    shared.ui_event_for(core, session_id, owner, EventKind::Notice, |e| {
        e.text = Some(text.to_string())
    });
}

#[cfg(test)]
mod tests {
    /// WS6 W6L-M1: `features.native_uac` follows the native route: true only where the route is certified and the
    /// policy does not turn it off, and never for a temporary account.
    #[test]
    fn the_native_uac_feature_follows_the_route() {
        use super::{native_uac_feature, RouteState};
        assert!(native_uac_feature(RouteState::Certified, false, false));
        for route in [RouteState::Handoff, RouteState::Unsupported, RouteState::Off] {
            assert!(!native_uac_feature(route, false, false), "{route:?}");
        }
        assert!(
            !native_uac_feature(RouteState::Certified, true, false),
            "the policy turns it off"
        );
        assert!(
            !native_uac_feature(RouteState::Certified, false, true),
            "a temporary account"
        );
    }

    /// Decision 87 (W3V10-L1): a palette launch is evaluated as one, of an application or a task, so only
    /// `techmode_launch` rules cover it; every other request keeps its own kind.
    #[test]
    fn a_palette_launch_is_evaluated_as_one_app_or_task() {
        use super::super::model::ReqKind;
        use crate::policy::EvalKind as E;
        for (req, base, want) in [
            (ReqKind::App, E::App, E::App),
            (ReqKind::Task, E::Task, E::Task),
            (ReqKind::TechmodeLaunch, E::App, E::TechmodeLaunch),
            (ReqKind::TechmodeLaunch, E::Task, E::TechmodeTask),
            (ReqKind::Techmode, E::App, E::App),
        ] {
            assert_eq!(super::eval_kind(req, base), want, "{req:?} {base:?}");
            // Asking again with the answer changes nothing.
            assert_eq!(super::eval_kind(req, want), want, "{req:?} {want:?}");
        }
        assert_eq!(E::TechmodeLaunch.rule_kind(), "techmode_launch");
        assert_eq!(E::TechmodeTask.rule_kind(), "techmode_launch");
        assert_eq!(E::TechmodeTask.route(), kajigger_jit_common::states::Route::FixedTask);
    }

    /// The contract allows arguments of up to 8 KiB, counted in UTF-8 bytes as the server counts them (WS1's
    /// `len(...) > 8192`): 8192 bytes pass, 8193 do not, whatever characters make them up.
    #[test]
    fn arguments_of_8_kib_pass_and_one_byte_more_does_not() {
        assert_eq!(super::MAX_ARGUMENTS, 8192);
        assert!(super::arguments_ok(""));
        assert!(super::arguments_ok(&"a".repeat(8192)));
        assert!(!super::arguments_ok(&"a".repeat(8193)));
        // Two bytes each: 4096 of them are 8192 bytes; one more byte goes over.
        let wide = "\u{e9}".repeat(4096);
        assert_eq!(wide.len(), 8192);
        assert!(super::arguments_ok(&wide));
        assert!(!super::arguments_ok(&format!("{wide}a")));
        // A tab is allowed; other control characters are not, at any length.
        assert!(super::arguments_ok(&format!("{}\t", "a".repeat(8191))));
        assert!(!super::arguments_ok("/q\n/x"));
        assert!(!super::arguments_ok("/q\0"));
    }

    #[test]
    fn only_the_modules_own_ui_is_replaced() {
        use std::path::Path;
        let program = Path::new(r"C:\Program Files\ITKJ\JIT");
        let current = kajigger_jit_common::JIT_VERSION;
        let installed = program.join("itkj-jit-ui.exe");
        let old = program.join("itkj-jit-ui.exe.0f3c9a7e1b2d4c5f8a9b0c1d2e3f4a5b.old");
        // A version other than this build's: a fixed release number would match the build once the workspace reaches it.
        let other = "0.0.0-other";
        assert_ne!(other, current);
        assert!(super::wants_replace(&installed, program, other));
        assert!(super::wants_replace(&old, program, other));
        assert!(super::wants_replace(
            Path::new(r"c:\program files\itkj\jit\ITKJ-JIT-UI.EXE"),
            program,
            ""
        ));
        // The same version: nothing to replace.
        assert!(!super::wants_replace(&installed, program, current));
        // Any other client, whatever version it claims.
        for other in [
            r"C:\Users\pat\Downloads\itkj-jit-ui.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe",
        ] {
            assert!(!super::wants_replace(Path::new(other), program, "0.0.1"), "{other}");
        }
    }

    #[test]
    fn renamed_ui_copies_are_recognized_in_the_program_folder_only() {
        use std::path::Path;
        let program = Path::new(r"C:\Program Files\ITKJ\JIT");
        let old = |name: &str| super::is_old_ui_image(&program.join(name), program);
        assert!(old("itkj-jit-ui.exe.old"));
        assert!(old("ITKJ-JIT-UI.EXE.0f3c9a7e1b2d4c5f8a9b0c1d2e3f4a5b.OLD"));
        assert!(!old("itkj-jit-ui.exe"));
        assert!(!old("itkj-jit-broker.exe.old"));
        assert!(!old("itkj-jit-ui.exe.new"));
        assert!(!old("itkj-jit-ui.exe.0f3c.old"));
        assert!(!old("itkj-jit-ui.exe.0f3c9a7e1b2d4c5f8a9b0c1d2e3f4a5z.old"));
        assert!(!old("itkj-jit-ui.exe..old"));
        // Elsewhere, even with the same name: never.
        assert!(!super::is_old_ui_image(
            Path::new(r"C:\Users\pat\itkj-jit-ui.exe.old"),
            program
        ));
        assert!(!super::is_old_ui_image(
            &program.join("sub").join("itkj-jit-ui.exe.old"),
            program
        ));
        assert!(super::is_old_ui_image(
            Path::new(r"c:\program files\itkj\jit\itkj-jit-ui.exe.old"),
            Path::new(r"C:\Program Files\ITKJ\JIT\")
        ));
    }

    #[test]
    fn answers_are_cut_to_fit_and_say_so() {
        let items: Vec<String> = (0..100).map(|_| "x".repeat(1000)).collect();
        let (kept, more) = super::fit(items);
        assert!(more);
        assert!(kept.len() < 100 && !kept.is_empty());
        assert!(serde_json::to_vec(&kept).unwrap().len() < 60 * 1024);
        let (kept, more) = super::fit(vec!["a".to_string(); 3]);
        assert_eq!((kept.len(), more), (3, false));
    }

    #[test]
    fn portal_launches_need_an_active_lease_and_a_listed_item() {
        use super::super::model::{PauseReason, TechMode};
        let mut tm = TechMode::requested(2, "r");
        tm.state = kajigger_jit_common::ui::TechModeState::Active;
        tm.items = vec!["c-1".into()];
        tm.user_sid = Some("S-1-5-21-1".into());
        tm.logon_id = Some("0x00000000000000aa".into());
        assert!(super::portal_launch_allowed(&tm, true, "c-1").is_ok());
        assert!(super::portal_launch_allowed(&tm, false, "c-1").is_err());
        assert!(super::portal_launch_allowed(&tm, true, "c-2").is_err());
        let mut nobody = tm.clone();
        nobody.user_sid = None;
        assert!(super::portal_launch_allowed(&nobody, true, "c-1").is_err());
        tm.paused = Some(PauseReason::Locked);
        assert!(super::portal_launch_allowed(&tm, true, "c-1").is_err());
    }

    #[test]
    fn portal_launches_of_unpinned_items_need_a_protected_file() {
        assert!(super::portal_unpinned_ok(true, true));
        assert!(super::portal_unpinned_ok(false, false));
        assert!(!super::portal_unpinned_ok(false, true));
    }
}
