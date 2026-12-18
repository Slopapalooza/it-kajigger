//! Technician Mode (D11, design 13). The hotkey only creates a request; a technician starts the lease from the
//! portal (a `techmode` grant). Palette launches are proposals the technician confirms, unless the lease has the
//! labeled "shared desktop convenience" setting. New launches pause on lock, disconnect, user switch, and
//! inactivity.

use std::sync::Arc;

use serde_json::{json, Map};

use kajigger_jit_common::ui::{EventKind, ReasonCode, RequestState, TechModeState, UiResponse};

use crate::callers::Caller;
use crate::clock::Deadline;
use crate::grant::{self, Checked};
use crate::journal::{Consumed, LeaseKind, LeaseOpen, Rec, Step};
use crate::policy;
use crate::sys;
use crate::util;
use crate::wire::up;

use super::model::{LeaseState, Live, PauseReason, ReqKind, TechMode};
use super::ui::{self, AppAsk};
use super::{lease, Core, Shared};

fn err(id: u64, code: ReasonCode, msg: &str) -> UiResponse {
    UiResponse::err(id, code, msg, util::new_uuid())
}

fn view_for(core: &Core, session: u32) -> kajigger_jit_common::ui::TechModeView {
    match core.techmode.get(&session) {
        Some(tm) => {
            let mut items = if tm.state == TechModeState::Active {
                ui::catalog_views(core, true, Some(&tm.items))
            } else {
                Vec::new()
            };
            // In a convenience lease the palette leaves out app items without a pinned digest (contract 6).
            if tm.convenience {
                items.retain(|v| {
                    !core
                        .policy
                        .as_ref()
                        .and_then(|p| policy::catalog_item(&p.policy, &v.item_id))
                        .is_some_and(policy::unpinned_app)
                });
            }
            tm.view(items)
        }
        None => kajigger_jit_common::ui::TechModeView {
            state: TechModeState::None,
            technician: None,
            deadline: None,
            items: Vec::new(),
            convenience: false,
            request_id: None,
            lease_id: None,
        },
    }
}

fn changed(shared: &Shared, core: &mut Core, session: u32) {
    let view = view_for(core, session);
    let owner = core.techmode.get(&session).and_then(|t| {
        t.user_sid
            .as_deref()
            .map(|s| super::model::Owner::new(s, t.logon_id.as_deref()))
    });
    shared.ui_event_for(core, session, owner, EventKind::TechmodeUpdated, |e| {
        e.techmode = Some(view)
    });
}

/// How many Technician Mode requests one user may start in an hour (B-29). Each request and each cancel is a signed
/// envelope in the ordered outbox, which the server takes at 6 Technician Mode requests a minute; without a limit, a
/// program looping request and cancel would fill the outbox and stop every user's admin access and reports.
pub const TECHMODE_PER_HOUR: usize = 6;

/// Counts one Technician Mode request of `sid` at `now_wall` (pure, on the broker's rate table): false when the user
/// already started [`TECHMODE_PER_HOUR`] in the last hour.
pub fn techmode_admit(rate: &mut std::collections::HashMap<String, std::collections::VecDeque<i64>>, sid: &str, now_wall: i64) -> bool {
    // Its own key, so app requests and Technician Mode do not share one budget.
    let times = rate.entry(format!("techmode:{sid}")).or_default();
    times.retain(|t| now_wall - *t < 3600);
    if times.len() >= TECHMODE_PER_HOUR {
        return false;
    }
    times.push_back(now_wall);
    true
}

/// `techmode_request` (the hotkey).
pub fn request(shared: &Arc<Shared>, caller: &Caller, id: u64, note: &str) -> UiResponse {
    let session = caller.process_session_id;
    ui::refresh_device_adapters(shared);
    let mut core = shared.lock();
    if shared.platform.refuses_temp_accounts() || !core.policy.as_ref().is_some_and(|p| p.policy.settings.techmode) {
        return err(
            id,
            ReasonCode::PolicyDenied,
            "Technician Mode is not available on this device.",
        );
    }
    if !core.online {
        return err(
            id,
            ReasonCode::ConnectivityRequired,
            "Technician Mode needs a connection to your IT provider.",
        );
    }
    if let Some((code, msg)) = core.work_blocked() {
        return err(id, code, msg);
    }
    if core
        .techmode
        .get(&session)
        .is_some_and(|t| matches!(t.state, TechModeState::Requested | TechModeState::Active))
    {
        let mut resp = UiResponse::ok(id);
        resp.techmode = Some(view_for(&core, session));
        return resp;
    }
    let now = shared.now();
    if !techmode_admit(&mut core.rate, &caller.user_sid, now.wall) {
        return err(
            id,
            ReasonCode::RateLimited,
            "Too many Technician Mode requests. Please wait before asking again.",
        );
    }
    let lifetime = core
        .policy
        .as_ref()
        .map(|p| p.policy.settings.pending_lifetime_s)
        .unwrap_or(1800);
    let local_id = util::new_uuid();
    let requester = ui::requester_of(caller);
    core.requests.insert(
        local_id.clone(),
        super::model::Request {
            local_id: local_id.clone(),
            server_request_id: None,
            kind: ReqKind::Techmode,
            state: RequestState::AwaitingApproval,
            requester: requester.clone(),
            display_name: "Technician Mode".into(),
            path: String::new(),
            arguments: String::new(),
            working_dir: None,
            reason: util::clean_text_max(note, 500),
            ticket: None,
            item_id: None,
            params: None,
            collected: None,
            evidence_at: None,
            manifest_digest: None,
            lease_id: util::new_uuid(),
            authorization: None,
            auto_run: false,
            user_message: Some("A technician has been asked to start Technician Mode.".into()),
            reason_code: None,
            attempts: 1,
            created: now.clone(),
            expires: Deadline::after(&now, lifetime),
            correlation_id: util::new_uuid(),
            parent_lease: None,
            reported: true,
            cooldown_until: None,
            decision: None,
            attempt: None,
        },
    );
    let mut tm = TechMode::requested(session, &local_id);
    tm.user_sid = Some(requester.sid.clone());
    tm.logon_id = Some(requester.logon_id.clone());
    core.techmode.insert(session, tm);
    shared.emit(
        &mut core,
        up::TECHMODE_REQUEST,
        json!({"local_id": local_id, "requester": {"sid": requester.sid, "name": requester.name, "logon_id": requester.logon_id, "session_id": session},
               "note": util::clean_text_max(note, 500)}),
    );
    changed(shared, &mut core, session);
    let mut resp = UiResponse::ok(id);
    resp.techmode = Some(view_for(&core, session));
    resp
}

pub fn status(shared: &Arc<Shared>, caller: &Caller, id: u64) -> UiResponse {
    ui::refresh_device_adapters(shared);
    let core = shared.lock();
    let mut resp = UiResponse::ok(id);
    resp.techmode = Some(view_for(&core, caller.process_session_id));
    resp
}

/// `techmode_launch` from the palette.
pub fn launch(
    shared: &Arc<Shared>,
    caller: &Caller,
    id: u64,
    item_id: &str,
    params: Map<String, serde_json::Value>,
) -> UiResponse {
    let session = caller.process_session_id;
    let (item, lease_id) = {
        let core = shared.lock();
        let Some(tm) = core.techmode.get(&session).filter(|t| t.state == TechModeState::Active) else {
            return err(
                id,
                ReasonCode::AuthenticationRequired,
                "Technician Mode is not active in this session.",
            );
        };
        if tm.paused.is_some() {
            return err(
                id,
                ReasonCode::ChangedSession,
                "Technician Mode is paused. The technician must resume it.",
            );
        }
        // The palette belongs to the signed-in user the lease was granted for.
        if tm.user_sid.as_deref() != Some(caller.user_sid.as_str())
            || tm.logon_id.as_deref() != Some(util::logon_id_text(caller.logon_id).as_str())
        {
            return err(
                id,
                ReasonCode::ChangedSession,
                "Technician Mode belongs to another sign-in.",
            );
        }
        if !tm.items.iter().any(|i| i == item_id) {
            return err(
                id,
                ReasonCode::OutsideTechnicianScope,
                "This item is not part of this Technician Mode session.",
            );
        }
        let Some(item) = core
            .policy
            .as_ref()
            .and_then(|p| policy::catalog_item(&p.policy, item_id))
            .cloned()
        else {
            return err(id, ReasonCode::PolicyDenied, "This item is no longer offered.");
        };
        if tm.convenience && policy::unpinned_app(&item) {
            return err(
                id,
                ReasonCode::AuthenticationRequired,
                "This tool needs your technician's confirmation. Ask them to start it from the portal.",
            );
        }
        (item, tm.lease_id.clone())
    };
    if item.kind == "app" {
        let Some((path, sha, args)) = policy::catalog_app(&item) else {
            return err(id, ReasonCode::BadRequest, "This catalog item is not valid.");
        };
        return ui::request_app(
            shared,
            caller,
            id,
            AppAsk {
                path,
                arguments: args,
                working_dir: None,
                reason: "Technician Mode".into(),
                ticket: None,
                expected_sha256: sha,
                item_id: Some(item.item_id.clone()),
                kind: ReqKind::TechmodeLaunch,
                parent_lease: lease_id,
            },
        );
    }
    ui::new_task_request(shared, caller, id, &item, params, ReqKind::TechmodeLaunch, lease_id)
}

/// Whether a launch under a Technician Mode lease may start now (checked again at launch, contract 5): the lease is
/// live and active, its palette is active and not paused, and the item (when given) is on its list.
/// [`parent_allows`] for a request: also its requester must be the lease's user, logon, and session.
pub fn parent_allows_request(core: &Core, req: &super::model::Request) -> Result<(), &'static str> {
    let Some(parent) = req.parent_lease.as_deref() else {
        return Ok(());
    };
    parent_allows(core, parent, req.item_id.as_deref())?;
    let tm = core
        .techmode
        .values()
        .find(|t| t.lease_id.as_deref() == Some(parent))
        .ok_or("Technician Mode ended.")?;
    if !palette_request_matches(
        tm,
        &req.requester.sid,
        &req.requester.logon_id,
        req.requester.session_id,
        req.item_id.as_deref(),
    ) {
        return Err("The request does not belong to this Technician Mode session.");
    }
    Ok(())
}

pub fn parent_allows(core: &Core, parent_lease: &str, item_id: Option<&str>) -> Result<(), &'static str> {
    let live = core
        .leases
        .get(parent_lease)
        .is_some_and(|l| l.state == LeaseState::Active && !l.closing);
    let tm = core
        .techmode
        .values()
        .find(|t| t.lease_id.as_deref() == Some(parent_lease));
    match tm {
        Some(t) if live && t.state == TechModeState::Active && t.paused.is_none() => {
            if item_id.is_some_and(|i| !t.items.iter().any(|x| x == i)) {
                return Err("The item is not part of this Technician Mode session.");
            }
            Ok(())
        }
        Some(t) if live && t.paused.is_some() => Err("Technician Mode is paused."),
        _ => Err("Technician Mode ended."),
    }
}

/// A palette request a Technician Mode grant names must be the lease's own: same user, logon, and session, and an
/// item on its list (pure; defense in depth, the server checks the same).
pub fn palette_request_matches(
    tm: &TechMode,
    requester_sid: &str,
    logon_id: &str,
    session_id: u32,
    item_id: Option<&str>,
) -> bool {
    tm.session_id == session_id
        && tm.user_sid.as_deref() == Some(requester_sid)
        && tm.logon_id.as_deref().is_some_and(|l| l.eq_ignore_ascii_case(logon_id))
        && item_id.is_some_and(|i| tm.items.iter().any(|x| x == i))
}

/// Whether a palette launch may run without a per-launch confirmation: its Technician Mode lease is live, active,
/// not paused, and has the convenience setting.
pub fn convenience_allows(core: &Core, parent_lease: &str, now: &crate::clock::Now) -> Option<u64> {
    let tm = core
        .techmode
        .values()
        .find(|t| t.lease_id.as_deref() == Some(parent_lease))?;
    let live = core.leases.get(parent_lease)?;
    (tm.convenience
        && tm.state == TechModeState::Active
        && tm.paused.is_none()
        && live.state == LeaseState::Active
        && !live.closing)
        .then(|| live.deadline.remaining_s(now))
        .filter(|left| *left > 0)
}

/// A `techmode` grant: the technician started the lease from the portal.
pub fn on_grant(shared: &Arc<Shared>, c: Checked) {
    let g = &c.grant;
    let (Some(tmg), Some(req)) = (g.techmode.clone(), g.requester.clone()) else {
        log::warn!("a Technician Mode grant without its details was refused");
        return;
    };
    // The user signed in to that session right now must be the one named.
    let entry = sys::sessions::get(req.session_id);
    let current = entry.as_ref().is_some_and(|e| {
        e.user_sid.as_deref() == Some(req.sid.as_str())
            && e.logon_id
                .map(util::logon_id_text)
                .is_some_and(|l| l.eq_ignore_ascii_case(&req.logon_id))
    });
    let now = shared.now();
    let mut core = shared.lock();
    let refuse = |core: &mut Core, msg: &str| {
        shared.report_event(core, "grant_refused", "warning", msg, json!({"lease_id": tmg.lease_id}))
    };
    if !current {
        return refuse(
            &mut core,
            "The Technician Mode grant names a user who is not signed in to that session.",
        );
    }
    if shared.platform.refuses_temp_accounts() || !core.policy.as_ref().is_some_and(|p| p.policy.settings.techmode) {
        return refuse(&mut core, "Technician Mode is not allowed on this device.");
    }
    if let Some((_, msg)) = core.work_blocked() {
        return refuse(&mut core, msg);
    }
    if let Some(local) = g.local_id.as_deref() {
        let ok = core.requests.get(local).is_some_and(|r| {
            r.kind == ReqKind::Techmode
                && r.is_pending()
                && r.requester.sid == req.sid
                && r.requester.session_id == req.session_id
        });
        if !ok {
            return refuse(&mut core, "The Technician Mode grant does not match the request.");
        }
    }
    if core.leases.contains_key(&tmg.lease_id) {
        return refuse(&mut core, "The Technician Mode lease already exists.");
    }
    let policy = core.policy.clone().expect("checked");
    let secs = match grant::execution_seconds(&c, &policy) {
        Ok(s) => s,
        Err(e) => return refuse(&mut core, e.text()),
    };
    let deadline = Deadline::from_wall(c.issued_at.saturating_add(secs as i64), &now, Some(secs));
    let grace = g
        .closure_grace_seconds
        .min(policy.policy.settings.closure_grace_s.min(60));
    let consumed = Consumed {
        grant_id: g.grant_id.clone(),
        nonce: g.nonce.clone(),
        grant_type: "techmode".into(),
        local_id: g.local_id.clone(),
        lease_id: Some(tmg.lease_id.clone()),
        boot_id: now.boot_id.clone(),
        at_wall: now.wall,
        attempt_id: g.attempt_id.clone(),
        slot_id: g.slot_id.clone(),
    };
    let open = LeaseOpen {
        lease_id: tmg.lease_id.clone(),
        kind: LeaseKind::Techmode,
        local_id: g.local_id.clone(),
        grant_id: Some(g.grant_id.clone()),
        requester_sid: Some(req.sid.clone()),
        session_id: Some(req.session_id),
        account: None,
        deadline: deadline.clone(),
        grace_s: grace,
        technician: g.technician.as_ref().map(|t| t.name.clone()),
        parent_lease: None,
        opened_wall: now.wall,
        route: Some(kajigger_jit_common::states::Route::ManagedLaunch),
        attempt_id: None,
    };
    if core.journal.append(Rec::Consume(consumed)).is_err() || core.journal.append(Rec::LeaseOpen(open)).is_err() {
        return refuse(&mut core, "The journal cannot be written.");
    }
    let mut live = Live::new(
        &tmg.lease_id,
        LeaseKind::Techmode,
        req.session_id,
        deadline.clone(),
        grace,
        now.clone(),
    );
    live.local_id = g.local_id.clone();
    live.grant_id = Some(g.grant_id.clone());
    live.requester_sid = Some(req.sid.clone());
    live.requester_logon = Some(req.logon_id.to_ascii_lowercase());
    live.max_total_s = policy.policy.settings.techmode_max_s;
    live.technician = g.technician.clone();
    live.state = LeaseState::Active;
    core.leases.insert(tmg.lease_id.clone(), live);
    let items: Vec<String> = tmg.items.iter().filter(|i| i.len() <= 128).take(100).cloned().collect();
    let tm = TechMode {
        session_id: req.session_id,
        state: TechModeState::Active,
        request_id: g.local_id.clone(),
        lease_id: Some(tmg.lease_id.clone()),
        technician: g.technician.clone(),
        deadline: Some(deadline),
        items,
        convenience: tmg.convenience,
        pause_on_lock: tmg.pause_on_lock,
        inactivity_s: tmg.inactivity_seconds.min(policy.policy.settings.inactivity_s.max(60)),
        paused: None,
        active_since_ms: now.interrupt_ms,
        idle_unknown: 0,
        user_sid: Some(req.sid.clone()),
        logon_id: Some(req.logon_id.to_ascii_lowercase()),
    };
    core.techmode.insert(req.session_id, tm);
    if let Some(local) = g.local_id.as_deref() {
        if let Some(r) = core.requests.get_mut(local) {
            r.state = RequestState::Active;
            r.lease_id = tmg.lease_id.clone();
            r.user_message = Some("Technician Mode is active.".into());
        }
        shared.request_changed(&mut core, local, true);
    }
    lease::emit_lease(shared, &mut core, &tmg.lease_id);
    changed(shared, &mut core, req.session_id);
    if tmg.convenience {
        let owner = Some(super::model::Owner::new(&req.sid, Some(&req.logon_id)));
        ui::notice(shared, &mut core, req.session_id, owner, "Shared desktop convenience is on: anyone at this desktop can start the listed tools until Technician Mode ends.");
    }
}

/// Whether a new pause reason is recorded (pure): any reason when not paused; a lock or disconnection also
/// replaces an inactivity pause, so it then needs an unlock by the same logon to end. A lock is ignored when the
/// lease does not pause on lock.
pub fn pause_applies(current: Option<&PauseReason>, new: &PauseReason, pause_on_lock: bool) -> bool {
    if *new == PauseReason::Locked && !pause_on_lock {
        return false;
    }
    match current {
        None => true,
        Some(PauseReason::Inactive) => *new != PauseReason::Inactive,
        Some(_) => false,
    }
}

pub fn pause(shared: &Arc<Shared>, session: u32, reason: PauseReason) {
    let mut core = shared.lock();
    let Some(tm) = core.techmode.get_mut(&session) else {
        return;
    };
    if tm.state != TechModeState::Active || !pause_applies(tm.paused.as_ref(), &reason, tm.pause_on_lock) {
        return;
    }
    tm.paused = Some(reason.clone());
    let lease_id = tm.lease_id.clone();
    if let Some(l) = lease_id {
        let _ = core.journal.append(Rec::LeaseStep {
            lease_id: l,
            step: Step::Paused {
                reason: format!("{reason:?}").to_lowercase(),
            },
            actor: Some("broker".into()),
        });
    }
    changed(shared, &mut core, session);
}

/// Every Technician Mode pauses (the device is going to sleep); each resumes on unlock by the same logon.
pub fn pause_all(shared: &Arc<Shared>, _why: &str) {
    let sessions: Vec<u32> = shared.lock().techmode.keys().copied().collect();
    for s in sessions {
        pause(shared, s, PauseReason::Locked);
    }
}

/// Whether a pause ends (pure, design 13): a lock, disconnection, user switch, or sleep pause ends when the same user
/// and logon are back in the session and it is not locked; an inactivity pause ends with activity (`idle_watch`).
pub fn may_resume(paused: Option<&PauseReason>, same_user_and_logon: bool, locked: Option<bool>) -> bool {
    // Only a session known to be unlocked resumes (an unknown lock state does not).
    matches!(paused, Some(PauseReason::Locked) | Some(PauseReason::Disconnected))
        && same_user_and_logon
        && locked == Some(false)
}

/// Unlock, reconnection, or power resume: resumes when [`may_resume`] says so.
pub fn try_resume(shared: &Arc<Shared>, session: u32) {
    let entry = sys::sessions::get(session);
    let mut core = shared.lock();
    let Some(tm) = core.techmode.get_mut(&session) else {
        return;
    };
    let same = entry.as_ref().is_some_and(|e| {
        e.user_sid.as_deref() == tm.user_sid.as_deref()
            && e.logon_id.map(util::logon_id_text).as_deref() == tm.logon_id.as_deref()
    });
    if !may_resume(tm.paused.as_ref(), same, entry.as_ref().and_then(|e| e.locked)) {
        return;
    }
    tm.paused = None;
    tm.active_since_ms = shared.now().interrupt_ms;
    let lease_id = tm.lease_id.clone();
    if let Some(l) = lease_id {
        let _ = core.journal.append(Rec::LeaseStep {
            lease_id: l,
            step: Step::Resumed,
            actor: Some("broker".into()),
        });
    }
    changed(shared, &mut core, session);
}

/// Power resume: every paused session is checked.
pub fn resume_all(shared: &Arc<Shared>) {
    let sessions: Vec<u32> = shared.lock().techmode.keys().copied().collect();
    for s in sessions {
        try_resume(shared, s);
    }
}

/// A renewal (or a new grant) from the technician ends any pause.
pub fn renewed(shared: &Shared, core: &mut Core, lease_id: &str) {
    let session = core
        .techmode
        .iter()
        .find(|(_, t)| t.lease_id.as_deref() == Some(lease_id))
        .map(|(s, _)| *s);
    if let Some(s) = session {
        let now = shared.now().interrupt_ms;
        if let Some(tm) = core.techmode.get_mut(&s) {
            tm.paused = None;
            tm.active_since_ms = now;
        }
        changed(shared, core, s);
    }
}

/// A Technician Mode request that ended (expired, denied, canceled) before any lease: the session goes back to none.
pub fn request_ended(shared: &Shared, core: &mut Core, local_id: &str) {
    let session = core
        .techmode
        .iter()
        .find(|(_, t)| t.state == TechModeState::Requested && t.request_id.as_deref() == Some(local_id))
        .map(|(s, _)| *s);
    if let Some(s) = session {
        core.techmode.remove(&s);
        changed(shared, core, s);
    }
}

/// The user signed out: Technician Mode ends with the session.
pub fn end_for_session(shared: &Arc<Shared>, session: u32, why: &str) {
    let lease_id = {
        let mut core = shared.lock();
        let Some(tm) = core.techmode.get(&session) else { return };
        let lease_id = tm.lease_id.clone();
        if lease_id.is_none() {
            let req = tm.request_id.clone();
            core.techmode.remove(&session);
            if let Some(r) = req {
                shared.finish_request(&mut core, &r, RequestState::Canceled, None, why);
            }
        }
        lease_id
    };
    if let Some(l) = lease_id {
        lease::request_close(shared, &l, why, true);
    }
}

/// How often the idle time of each active Technician Mode session is read.
const IDLE_CHECK_S: u64 = 10;
/// Unknown idle readings in a row before the server is told (once per run of unknowns).
const IDLE_UNKNOWN_REPORT: u32 = 3;

/// What the inactivity check does (pure): `Some(true)` pauses, `Some(false)` ends an inactivity pause, `None`
/// changes nothing. An unknown idle time changes nothing. Idle time counts from when the mode last became active
/// (started, renewed, or resumed) at the earliest, so input from before that never pauses it.
pub fn inactivity_step(
    paused: Option<&PauseReason>,
    idle_ms: Option<u64>,
    since_active_ms: u64,
    limit_s: u64,
) -> Option<bool> {
    if limit_s == 0 {
        return None;
    }
    let over = idle_ms?.min(since_active_ms) / 1000 >= limit_s;
    match paused {
        None if over => Some(true),
        Some(PauseReason::Inactive) if !over => Some(false),
        _ => None,
    }
}

/// The inactivity watcher (its own thread, because reading the idle time starts a short-lived probe in the
/// session, see `sys::idle`): every 10 seconds, each active Technician Mode that is not paused for a lock or
/// disconnection is checked.
pub fn idle_watch(shared: Arc<Shared>) {
    let mut n: u64 = 0;
    while !shared.stop.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_secs(1));
        n += 1;
        if !n.is_multiple_of(IDLE_CHECK_S) {
            continue;
        }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check_inactivity(&shared)));
        if r.is_err() {
            log::error!("the inactivity watcher recovered from a panic");
        }
    }
}

fn check_inactivity(shared: &Arc<Shared>) {
    let active: Vec<(u32, Option<String>)> = {
        let core = shared.lock();
        core.techmode
            .values()
            .filter(|t| {
                t.state == TechModeState::Active
                    && t.inactivity_s > 0
                    && matches!(t.paused, None | Some(PauseReason::Inactive))
            })
            .map(|t| (t.session_id, t.lease_id.clone()))
            .collect()
    };
    let exe = shared.paths.broker_exe();
    for (session, lease_id) in active {
        let idle = sys::idle::idle_ms(&exe, session);
        if idle.is_none() {
            log::debug!("the idle time of session {session} is unknown; nothing pauses for inactivity");
        }
        // Input ends an inactivity pause only for the same user and logon in an unlocked session (input at the
        // lock screen does not count).
        let entry = sys::sessions::get(session);
        let now = shared.now().interrupt_ms;
        let mut core = shared.lock();
        let Some(tm) = core.techmode.get_mut(&session) else {
            continue;
        };
        // The mode may have changed while the probe ran.
        if tm.state != TechModeState::Active || tm.lease_id != lease_id {
            continue;
        }
        // An unknown reading never pauses by itself (the deadline still ends the lease, and locks and disconnects
        // still pause it); a run of them is reported so a broken probe does not go unnoticed.
        tm.idle_unknown = if idle.is_some() {
            0
        } else {
            tm.idle_unknown.saturating_add(1)
        };
        if tm.idle_unknown == IDLE_UNKNOWN_REPORT {
            let lease = tm.lease_id.clone();
            shared.report_event(
                &mut core,
                "idle_unknown",
                "warning",
                "The idle time of a Technician Mode session could not be read; it does not pause for inactivity.",
                json!({"lease_id": lease, "session_id": session, "readings": IDLE_UNKNOWN_REPORT}),
            );
        }
        let Some(tm) = core.techmode.get_mut(&session) else {
            continue;
        };
        let since = now.saturating_sub(tm.active_since_ms);
        let same = entry.as_ref().is_some_and(|e| {
            e.user_sid.as_deref() == tm.user_sid.as_deref()
                && e.logon_id.map(util::logon_id_text).as_deref() == tm.logon_id.as_deref()
        });
        let unlocked_same_logon = same && entry.as_ref().and_then(|e| e.locked) == Some(false);
        match inactivity_step(tm.paused.as_ref(), idle, since, tm.inactivity_s) {
            Some(true) => {
                drop(core);
                pause(shared, session, PauseReason::Inactive);
            }
            Some(false) if unlocked_same_logon => {
                tm.paused = None;
                tm.active_since_ms = now;
                if let Some(l) = lease_id {
                    let _ = core.journal.append(Rec::LeaseStep {
                        lease_id: l,
                        step: Step::Resumed,
                        actor: Some("broker".into()),
                    });
                }
                changed(shared, &mut core, session);
            }
            Some(false) | None => {}
        }
    }
}

/// The Technician Mode lease closed: the palette ends and every launch under it closes too.
pub fn closed(shared: &Arc<Shared>, lease_id: &str) {
    let children: Vec<String> = {
        let mut core = shared.lock();
        let session = core
            .techmode
            .iter()
            .find(|(_, t)| t.lease_id.as_deref() == Some(lease_id))
            .map(|(s, _)| *s);
        if let Some(s) = session {
            if let Some(tm) = core.techmode.get_mut(&s) {
                tm.state = TechModeState::Ended;
            }
            changed(shared, &mut core, s);
            core.techmode.remove(&s);
        }
        let pending: Vec<String> = core
            .requests
            .values()
            .filter(|r| {
                r.parent_lease.as_deref() == Some(lease_id) && r.is_pending() && r.state != RequestState::Starting
            })
            .map(|r| r.local_id.clone())
            .collect();
        for p in pending {
            shared.finish_request(
                &mut core,
                &p,
                RequestState::Canceled,
                Some(ReasonCode::ExpiredGrant),
                "Technician Mode ended.",
            );
        }
        core.leases
            .values()
            .filter(|l| l.parent.as_deref() == Some(lease_id) && l.is_live())
            .map(|l| l.lease_id.clone())
            .collect()
    };
    for c in children {
        lease::request_close(shared, &c, "Technician Mode ended", true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn technician_mode_requests_are_limited_per_user_and_hour() {
        let mut rate = std::collections::HashMap::new();
        for i in 0..TECHMODE_PER_HOUR as i64 {
            assert!(techmode_admit(&mut rate, "S-1-5-21-1", 1000 + i));
        }
        assert!(!techmode_admit(&mut rate, "S-1-5-21-1", 1100), "a loop of request and cancel stops");
        assert!(techmode_admit(&mut rate, "S-1-5-21-2", 1100), "another user is not affected");
        assert!(techmode_admit(&mut rate, "S-1-5-21-1", 1000 + 3600), "an hour later it works again");
        assert!(!rate.contains_key("S-1-5-21-1"), "the app request budget is separate");
    }

    #[test]
    fn inactivity_needs_a_known_idle_time_counted_from_activation() {
        let inactive = PauseReason::Inactive;
        // Unknown: nothing changes, paused or not.
        assert_eq!(inactivity_step(None, None, 900_000, 300), None);
        assert_eq!(inactivity_step(Some(&inactive), None, 900_000, 300), None);
        // Idle past the limit pauses; below it nothing happens.
        assert_eq!(inactivity_step(None, Some(301_000), 900_000, 300), Some(true));
        assert_eq!(inactivity_step(None, Some(299_000), 900_000, 300), None);
        // Input before the mode became active does not count: a long idle time right after the start does not pause.
        assert_eq!(inactivity_step(None, Some(789_000), 5_000, 300), None);
        assert_eq!(inactivity_step(None, Some(789_000), 300_000, 300), Some(true));
        // Activity ends an inactivity pause, never a lock or disconnection pause.
        assert_eq!(inactivity_step(Some(&inactive), Some(1_000), 900_000, 300), Some(false));
        assert_eq!(inactivity_step(Some(&inactive), Some(400_000), 900_000, 300), None);
        assert_eq!(
            inactivity_step(Some(&PauseReason::Locked), Some(1_000), 900_000, 300),
            None
        );
        assert_eq!(
            inactivity_step(Some(&PauseReason::Disconnected), Some(1_000), 900_000, 300),
            None
        );
        // No limit: never.
        assert_eq!(inactivity_step(None, Some(u64::MAX), u64::MAX, 0), None);
    }

    #[test]
    fn a_lock_or_disconnection_replaces_an_inactivity_pause() {
        let inactive = PauseReason::Inactive;
        let locked = PauseReason::Locked;
        let gone = PauseReason::Disconnected;
        assert!(pause_applies(None, &inactive, true));
        assert!(pause_applies(None, &locked, true));
        assert!(!pause_applies(None, &locked, false));
        // The usual order: idle, then the screen locks. The lock is recorded, so input at the lock screen (an
        // inactivity resume) cannot end it.
        assert!(pause_applies(Some(&inactive), &locked, true));
        assert!(pause_applies(Some(&inactive), &gone, true));
        assert!(!pause_applies(Some(&inactive), &inactive, true));
        assert!(!pause_applies(Some(&locked), &inactive, true));
        assert!(!pause_applies(Some(&locked), &gone, true));
        assert!(!pause_applies(Some(&gone), &locked, true));
        assert_eq!(inactivity_step(Some(&locked), Some(0), 900_000, 300), None);
    }

    #[test]
    fn pauses_end_only_for_the_same_logon_in_an_unlocked_session() {
        assert!(may_resume(Some(&PauseReason::Locked), true, Some(false)));
        assert!(!may_resume(Some(&PauseReason::Disconnected), true, None));
        assert!(may_resume(Some(&PauseReason::Disconnected), true, Some(false)));
        assert!(!may_resume(Some(&PauseReason::Disconnected), true, Some(true)));
        assert!(!may_resume(Some(&PauseReason::Locked), false, Some(false)));
        assert!(!may_resume(Some(&PauseReason::Inactive), true, Some(false)));
        assert!(!may_resume(None, true, Some(false)));
    }

    #[test]
    fn palette_requests_must_be_the_leases_own() {
        let mut tm = TechMode::requested(2, "r");
        tm.items = vec!["c-1".into()];
        tm.user_sid = Some("S-1-5-21-1".into());
        tm.logon_id = Some("0x00000000000000aa".into());
        assert!(palette_request_matches(
            &tm,
            "S-1-5-21-1",
            "0x00000000000000AA",
            2,
            Some("c-1")
        ));
        assert!(!palette_request_matches(
            &tm,
            "S-1-5-21-2",
            "0x00000000000000aa",
            2,
            Some("c-1")
        ));
        assert!(!palette_request_matches(
            &tm,
            "S-1-5-21-1",
            "0x00000000000000ab",
            2,
            Some("c-1")
        ));
        assert!(!palette_request_matches(
            &tm,
            "S-1-5-21-1",
            "0x00000000000000aa",
            3,
            Some("c-1")
        ));
        assert!(!palette_request_matches(
            &tm,
            "S-1-5-21-1",
            "0x00000000000000aa",
            2,
            Some("c-2")
        ));
        assert!(!palette_request_matches(
            &tm,
            "S-1-5-21-1",
            "0x00000000000000aa",
            2,
            None
        ));
    }
}
