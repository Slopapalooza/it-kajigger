//! Leases: redeeming an authorization, the elevated launch (D4, D8), restricted tasks (D9), deadlines and
//! countdowns, closure with verification, revocation (design 7.3), renewal, and reconciliation after a restart.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use kajigger_jit_common::states::{LeaseState as V2LeaseState, Route};
use kajigger_jit_common::ui::{EventKind, ReasonCode, RequestState};

use crate::cleanup;
use crate::clock::{Deadline, Now};
use crate::evidence::{self, FileType};
use crate::grant::{self, Checked};
use crate::journal::{AccountPlan, Consumed, LeaseKind, LeaseOpen, Rec, Step};
use crate::policy::{self, Decision, EvalInput, EvalKind};
use crate::sys;
use crate::util;
use crate::wire::v2::LeaseBody;
use crate::wire::{up, KeyStatus, RevokeBody};

use super::model::{Authorization, LeaseState, Live, ReqKind, Request};
use super::{ui, Core, Shared};

/// Evidence older than this is scanned again right before launch.
const RESCAN_AFTER_S: i64 = 600;
const SCAN_TIMEOUT: Duration = Duration::from_secs(120);

/// A random password for a temporary account: 32 random bytes as base64 with a fixed prefix that satisfies the
/// Windows complexity rules. It never leaves the broker (except to the logon pipe for QR sign-in) and is wiped when
/// dropped.
pub fn new_password() -> anyhow::Result<Zeroizing<String>> {
    cleanup::new_password()
}

/// A product account name that does not exist yet.
pub fn fresh_plan(lease_id: &str) -> anyhow::Result<AccountPlan> {
    for _ in 0..16 {
        let plan = cleanup::plan_for(lease_id, util::random_bytes::<4>()?);
        if sys::accounts::get(&plan.name)?.is_none() {
            return Ok(plan);
        }
    }
    anyhow::bail!("no free account name was found")
}

/// Appends a journal record under the lock; `false` when the journal cannot be written.
fn record(shared: &Shared, rec: Rec) -> bool {
    let mut core = shared.lock();
    match core.journal.append(rec) {
        Ok(()) => true,
        Err(e) => {
            log::error!("{e}");
            core.state_dirty = true;
            false
        }
    }
}

fn step(shared: &Shared, lease_id: &str, s: Step) -> bool {
    record(
        shared,
        Rec::LeaseStep {
            lease_id: lease_id.to_string(),
            step: s,
            actor: Some("broker".into()),
        },
    )
}

/// The `lease` envelope for a lease this broker holds, or knows from the journal (D25, contract 2 body).
pub fn emit_lease(shared: &Shared, core: &mut Core, lease_id: &str) {
    let Some(view) = core.journal.state().leases.get(lease_id).cloned() else {
        return;
    };
    let now = shared.now();
    let body = lease_body(&view, core.leases.get(lease_id), now.wall);
    let final_state = match body.state {
        V2LeaseState::AccessClosed => Some(true),
        V2LeaseState::ClosureUnverified => Some(false),
        _ => None,
    };
    let stored = shared.emit(core, up::LEASE, serde_json::to_value(&body).unwrap_or(Value::Null));
    core.state_dirty = true;
    if let (Some(closed), true) = (final_state, stored) {
        mark_reported(core, lease_id, closed);
    }
    // A closed native lease ends its attempt (WS6 B3), and the requester's UI hears each change of a native lease as
    // its request's `request_updated` (WS6 B2).
    if view.open.kind == LeaseKind::Native {
        if let Some(verified) = final_state {
            super::native::lease_closed(lease_id, verified);
        }
        super::native::send_ui_updates(shared, core);
    }
}

/// Records that the lease's final state went into the outbox (once per state).
fn mark_reported(core: &mut Core, lease_id: &str, verified: bool) {
    let already = core.journal.state().leases.get(lease_id).map(|v| v.reported);
    if matches!(already, Some(r) if r != Some(verified) && r != Some(true)) {
        let _ = core.journal.append(Rec::LeaseStep {
            lease_id: lease_id.to_string(),
            step: Step::Reported { verified },
            actor: Some("broker".into()),
        });
    }
}

/// The lease's route (D22): as recorded, or for an older record without one from its kind.
pub fn lease_route(view: &crate::journal::LeaseView) -> Route {
    view.open.route.unwrap_or(match view.open.kind {
        LeaseKind::Login => Route::TechnicianLogin,
        LeaseKind::Native => Route::NativeUac,
        LeaseKind::App | LeaseKind::Techmode => Route::ManagedLaunch,
    })
}

/// The contract 2 `lease` body (D25) from the journal's facts, with what the running broker holds when it holds the
/// lease (pure). Access checks and disposal are reported apart; a lease the journal still shows open and no broker
/// holds is being closed.
pub fn lease_body(view: &crate::journal::LeaseView, live: Option<&Live>, now_wall: i64) -> LeaseBody {
    use crate::wire::v2::{
        AccessReport, DisposalReport, LeaseAccount, LeaseChild, LeaseKind as WireKind, LeaseProcess,
    };
    let state = match (live.map(|l| l.state), view.closed) {
        (_, Some(true)) => V2LeaseState::AccessClosed,
        (Some(s), _) if s != LeaseState::AccessClosed && s != LeaseState::ClosureUnverified => s.v2(),
        (_, Some(false)) => V2LeaseState::ClosureUnverified,
        (None, None) if view.closing.is_some() => V2LeaseState::Closing,
        (None, None) => V2LeaseState::Closing,
        (Some(s), None) => s.v2(),
    };
    let (account_state, profile_state) = account_and_profile_state(state, view);
    let account = view.open.account.as_ref().map(|a| LeaseAccount {
        sid: view.account_sid.clone().unwrap_or_default(),
        name: a.name.clone(),
        state: account_state.into(),
        profile: profile_state.into(),
    });
    let process = match live.and_then(|l| l.process.as_ref()) {
        Some((pid, created, image)) => Some(LeaseProcess {
            pid: *pid,
            image: image.clone(),
            created_at: Some(filetime_text(*created)),
        }),
        None => view.process.map(|(pid, created)| LeaseProcess {
            pid,
            image: view.process_image.clone().unwrap_or_default(),
            created_at: Some(filetime_text(created)),
        }),
    };
    let mut details = match live.and_then(|l| l.outcome.as_ref()) {
        Some((_, d)) if view.details.is_empty() => d.clone(),
        _ => view.details.clone(),
    };
    // A mismatch at the first process: every report of the lease says so first, whichever closure pass wrote the
    // details (section 11.5).
    let mismatched = view
        .exchange
        .as_ref()
        .is_some_and(|x| x.workload_reason == Some(ReasonCode::NativeMismatch));
    if mismatched && !details.iter().any(|d| d == super::sidlease::MISMATCH_TEXT) {
        details.insert(0, super::sidlease::MISMATCH_TEXT.to_string());
    }
    LeaseBody {
        lease_id: view.open.lease_id.clone(),
        grant_id: view.open.grant_id.clone(),
        local_id: view.open.local_id.clone(),
        attempt_id: view.open.attempt_id.clone(),
        route: lease_route(view),
        kind: match view.open.kind {
            LeaseKind::App => WireKind::App,
            LeaseKind::Login => WireKind::Login,
            LeaseKind::Techmode => WireKind::Techmode,
            LeaseKind::Native => WireKind::Native,
        },
        state,
        started_at: util::rfc3339_unix(view.open.opened_wall),
        deadline: view.deadline.wall_text(),
        account,
        logon_id: view.logon.as_ref().map(|(_, l)| l.clone()),
        process,
        children: live
            .map(|l| {
                l.children
                    .iter()
                    .map(|(pid, image)| LeaseChild {
                        pid: *pid,
                        image: image.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        parent_lease: view.open.parent_lease.clone(),
        technician: view.open.technician.clone(),
        access: AccessReport {
            checks: view.checks.clone(),
            closed_at: (view.closed == Some(true))
                .then(|| view.closed_wall.map(util::rfc3339_unix))
                .flatten(),
        },
        disposal: DisposalReport {
            state: view.disposal_state(now_wall),
            steps: view.disposal_steps(),
            updated_at: util::rfc3339_unix(now_wall),
        },
        exchange: super::sidlease::exchange_report(view),
        workload: super::sidlease::workload_report(view),
        no_record: false,
        details,
    }
}

/// Reports, once, every closure in the journal that no broker reported: leases the supervisor or the sweep closed
/// while no broker was running (or that this broker never held). Leases this broker holds are reported by
/// [`adopt_closures`] and [`emit_lease`].
pub fn report_unreported_closures(shared: &Shared, core: &mut Core) {
    // Without a writable journal the report could not be recorded and would repeat every pass.
    if !core.journal.healthy() {
        return;
    }
    let todo: Vec<crate::journal::LeaseView> = core
        .journal
        .state()
        .unreported_closures()
        .filter(|v| !core.leases.contains_key(&v.open.lease_id))
        .cloned()
        .collect();
    for view in todo {
        log::info!(
            "reporting the closure of lease {} recorded while no broker reported it",
            view.open.lease_id
        );
        let body = lease_body(&view, None, shared.now().wall);
        if shared.emit(core, up::LEASE, serde_json::to_value(&body).unwrap_or(Value::Null)) {
            mark_reported(core, &view.open.lease_id, true);
            if view.profile_at_restart {
                report_profile_at_restart(shared, core, &view.open.lease_id, &view.details);
            }
        }
    }
}

/// A revocation named leases that are no longer live: their final state is sent again so the server can settle
/// them. Leases this broker holds are reported from memory, others from the journal; a lease the journal still
/// shows open is being closed and reports itself.
fn answer_settled(shared: &Shared, core: &mut Core, ids: &[String]) {
    for id in ids {
        if let Some(l) = core.leases.get(id) {
            if matches!(l.state, LeaseState::AccessClosed | LeaseState::ClosureUnverified) {
                emit_lease(shared, core, id);
            }
            continue;
        }
        let closed = core.journal.state().leases.get(id).and_then(|v| v.closed);
        if closed.is_some() {
            emit_lease(shared, core, id);
        }
    }
}

/// What the `lease` envelope says about the account and its profile (pure, D25): from the journal's confirmed
/// steps. Account `enabled | disabled | deleted | unknown`; profile `none | present | pending_restart | deleted`.
pub fn account_and_profile_state(
    state: V2LeaseState,
    view: &crate::journal::LeaseView,
) -> (&'static str, &'static str) {
    let done = &view.done;
    let ended = matches!(state, V2LeaseState::AccessClosed | V2LeaseState::ClosureUnverified);
    let account = if done.contains("account_deleted") {
        "deleted"
    } else if done.contains("account_disabled") || state == V2LeaseState::AccessClosed {
        "disabled"
    } else if ended {
        // A closure that could not confirm the account was disabled.
        "unknown"
    } else if view.account_sid.is_none() {
        "unknown"
    } else if view.exchange.as_ref().is_some_and(|x| !x.enabled) {
        // A native account stays disabled until its credential is released, and again once it is closed.
        "disabled"
    } else {
        "enabled"
    };
    let profile = if done.contains("profile_deleted") {
        "deleted"
    } else if done.contains("profile_at_restart") {
        "pending_restart"
    } else if done.contains("profile_loaded") || view.logon.is_some() {
        "present"
    } else {
        "none"
    };
    (account, profile)
}

fn filetime_text(ft: u64) -> String {
    // FILETIME: 100 ns since 1601-01-01.
    let unix = (ft / 10_000_000) as i64 - 11_644_473_600;
    util::rfc3339_unix(unix)
}

/// Redeems an authorized request (worker thread): final checks, consumption, then the launch or the task.
pub fn run_authorized(shared: &Arc<Shared>, local_id: &str) {
    let req: Request = {
        let mut core = shared.lock();
        let Some(r) = core.requests.get(local_id) else { return };
        if r.state != RequestState::Approved || r.authorization.is_none() {
            return;
        }
        if let Some((code, msg)) = core.work_blocked() {
            shared.finish_request(&mut core, local_id, RequestState::Failed, Some(code), msg);
            return;
        }
        let r = core.requests.get_mut(local_id).expect("present");
        r.state = RequestState::Starting;
        let snapshot = r.clone();
        shared.request_changed(&mut core, local_id, true);
        snapshot
    };
    let result = if req.kind == ReqKind::Task || (req.kind == ReqKind::TechmodeLaunch && req.collected.is_none()) {
        run_task(shared, &req)
    } else {
        launch_app(shared, &req)
    };
    let mut core = shared.lock();
    let revoked = core.revoked_starts.remove(local_id);
    if let Err((code, msg)) = result {
        log::warn!("request {local_id} did not start: {msg}");
        // A grant not consumed yet is journaled void and answered, so its slot is freed (D23).
        super::runnow::launch_failed_before_consumption(shared, &mut core, local_id, code, &msg);
        // A start stopped because something else ended the request (a `grant`, `technician` or `all` revoke, a revoked
        // decision) leaves it in the state that ended it. Otherwise a request revoked while it was starting ends as
        // revoked, with the revoke's reason, and any other ends failed, also when the start's own closure of the lease
        // it opened ended the request first (W3R2-L1).
        let ended = core.requests.get(local_id).is_none_or(|r| r.state.is_terminal());
        match failed_start_end(&msg, ended, revoked) {
            FailedStart::Keep => {}
            FailedStart::Revoked(why) => shared.finish_request(
                &mut core,
                local_id,
                RequestState::Revoked,
                Some(ReasonCode::PolicyDenied),
                &why,
            ),
            FailedStart::Failed => shared.finish_request(&mut core, local_id, RequestState::Failed, Some(code), &msg),
        }
    }
}

type StartError = (ReasonCode, String);

/// The final checks on an authorization right before it is consumed (section 5: "every check before atomic
/// consumption"). Returns the lease length and the closure grace.
fn final_checks(
    shared: &Shared,
    core: &Core,
    req: &Request,
    now: &Now,
) -> Result<(u64, u64, Option<Checked>), StartError> {
    let policy = core
        .policy
        .as_ref()
        .ok_or((ReasonCode::ConnectivityRequired, "No access policy.".to_string()))?;
    if let Some((code, msg)) = core.work_blocked() {
        return Err((code, msg.into()));
    }
    // The requester must still be signed in to the same session with the same logon (D6: a changed session
    // invalidates the approval).
    let session = sys::sessions::get(req.requester.session_id);
    let same = session.as_ref().is_some_and(|s| {
        s.user_sid.as_deref() == Some(req.requester.sid.as_str())
            && s.logon_id.map(util::logon_id_text).as_deref() == Some(req.requester.logon_id.as_str())
    });
    if !same {
        return Err((
            ReasonCode::ChangedSession,
            "You are no longer signed in to the session that asked.".into(),
        ));
    }
    let grace_cap = policy.policy.settings.closure_grace_s.min(60);
    match req.authorization.as_ref() {
        Some(Authorization::Server(c)) => {
            if c.redeem.passed(now) {
                return Err((ReasonCode::ExpiredGrant, "The approval expired. Ask again.".into()));
            }
            let state = core.journal.state();
            if state.is_consumed(&c.grant.grant_id, &c.grant.nonce) {
                return Err((ReasonCode::AlreadyConsumed, "This approval was already used.".into()));
            }
            if state.is_revoked(&c.grant.grant_id) {
                return Err((ReasonCode::PolicyDenied, "This approval was revoked.".into()));
            }
            if !core.key_approved() {
                return Err((
                    ReasonCode::PolicyDenied,
                    "This device's broker key is not approved.".into(),
                ));
            }
            if core.rollback {
                return Err((
                    ReasonCode::EnforcementUnavailable,
                    "The device clock moved backward; waiting for the server.".into(),
                ));
            }
            if policy.policy.revision < c.grant.policy_revision {
                return Err((
                    ReasonCode::StaleEvidence,
                    "This device does not have the policy the approval was made under.".into(),
                ));
            }
            let secs = grant::execution_seconds(c, policy).map_err(|e| (e.code(), e.text().to_string()))?;
            Ok((secs, c.grant.closure_grace_seconds.min(grace_cap), Some((**c).clone())))
        }
        Some(Authorization::Local(a)) => {
            if !core.key_approved() || core.rollback {
                return Err((
                    ReasonCode::EnforcementUnavailable,
                    "Automatic approval is not available right now.".into(),
                ));
            }
            let _ = shared;
            Ok((a.max_s, grace_cap, None))
        }
        None => Err((ReasonCode::BadRequest, "This request is not approved.".into())),
    }
}

/// The rule and policy revision to count when a local automatic approval launches offline (D30): the approval as it
/// was made again at launch.
fn offline_launch(decision: &Decision, req: &Request, core: &Core) -> Option<(String, i64)> {
    match (decision, &req.authorization) {
        (Decision::Auto(a), Some(Authorization::Local(_))) if a.offline => {
            core.policy.as_ref().map(|p| (a.rule_id.clone(), p.revision()))
        }
        _ => None,
    }
}

/// A local automatic approval's lease ends by the approval made again at launch: its length from now, and offline
/// the rule's `finish_by` (D30).
fn local_deadline(decision: &Decision, req: &Request, now: &Now, deadline: Deadline) -> Deadline {
    match (decision, &req.authorization) {
        (Decision::Auto(a), Some(Authorization::Local(_))) => {
            let d = deadline.earliest(&Deadline::after(now, a.max_s));
            match &a.finish_by {
                Some(f) => d.earliest(f),
                None => d,
            }
        }
        _ => deadline,
    }
}

/// Consumption of the authorization (journal, flushed) before anything changes on the machine. An offline launch is
/// counted first (D30): a launch that then fails still counts.
fn consume(
    core: &mut Core,
    req: &Request,
    checked: Option<&Checked>,
    lease_id: &str,
    now: &Now,
    offline: Option<(String, i64)>,
) -> Result<(), StartError> {
    if let Some((rule_id, policy_revision)) = offline {
        core.journal
            .append(Rec::OfflineLaunch {
                rule_id,
                policy_revision,
            })
            .map_err(|e| (ReasonCode::JournalUnavailable, e.to_string()))?;
    }
    let c = match checked {
        Some(c) => Consumed {
            grant_id: c.grant.grant_id.clone(),
            nonce: c.grant.nonce.clone(),
            grant_type: c.grant.kind.as_str().into(),
            local_id: Some(req.local_id.clone()),
            lease_id: Some(lease_id.to_string()),
            boot_id: now.boot_id.clone(),
            at_wall: now.wall,
            // The attempt ends `ready` in this same record: a restart never reports it stale.
            attempt_id: c.grant.attempt_id.clone(),
            slot_id: c.grant.slot_id.clone(),
        },
        // A local automatic approval is recorded the same way, under the request's own ID.
        None => Consumed {
            grant_id: format!("local:{}", req.local_id),
            nonce: format!("local:{}", req.local_id),
            grant_type: "local".into(),
            local_id: Some(req.local_id.clone()),
            lease_id: Some(lease_id.to_string()),
            boot_id: now.boot_id.clone(),
            at_wall: now.wall,
            attempt_id: None,
            slot_id: None,
        },
    };
    core.journal
        .append(Rec::Consume(c))
        .map_err(|e| (ReasonCode::JournalUnavailable, e.to_string()))
}

/// After consumption is journaled: `grant_state` `consumed` and the attempt's update, or for a local automatic
/// approval its local attempt (section 5.2).
fn report_consumed(shared: &Shared, core: &mut Core, req: &Request, checked: Option<&Checked>) {
    match checked {
        Some(c) => super::runnow::after_consume(shared, core, &req.local_id, Some(&c.grant.grant_id), &req.lease_id),
        None => super::runnow::local_attempt_update(shared, core, &req.local_id, &req.lease_id),
    }
}

/// The elevated launch (D4).
fn launch_app(shared: &Arc<Shared>, req: &Request) -> Result<(), StartError> {
    let collected = req
        .collected
        .as_deref()
        .ok_or((ReasonCode::Internal, "no evidence".to_string()))?;
    if shared.platform.refuses_temp_accounts() {
        return Err((
            ReasonCode::EnforcementUnavailable,
            "Administrator access is not available on this device.".into(),
        ));
    }
    // The artifact again, on a handle held until the process started: the one the attempt opened at Run now, or
    // (a local automatic approval) a fresh one.
    let attempt_held = req
        .attempt
        .as_ref()
        .and_then(|a| shared.lock().held.remove(&a.attempt_id));
    let held = match attempt_held {
        Some(h) => h,
        None => evidence::reverify(collected)
            .map_err(|e| (ReasonCode::ChangedArtifact, util::clean_text(&e.to_string())))?,
    };
    let mut ev = collected.evidence.clone();
    let now = shared.now();
    if req
        .evidence_at
        .as_ref()
        .is_none_or(|t| now.wall - t.wall > RESCAN_AFTER_S || now.boot_id != t.boot_id)
    {
        // Scanned while `held` denies writing and deleting, and bound to that content (D28).
        ev.scan = evidence::scan_held(collected, &held, SCAN_TIMEOUT);
        ev.posture = evidence::posture();
    }
    let plan = fresh_plan(&req.lease_id).map_err(|e| (ReasonCode::LaunchFailed, e.to_string()))?;
    let now = shared.now();
    let (secs, grace, checked, deadline) = {
        let mut core = shared.lock();
        // A request revoke that came while the file was checked again, with no lease to close yet, or anything that
        // ended the request meanwhile: refused here, under the lock that consumes the approval and opens the lease,
        // so nothing falls between the two.
        let current = core
            .requests
            .get(&req.local_id)
            .map(|r| (r.state, r.authorization.is_some()));
        if let Some(stop) = start_stopped(&core.revoked_starts, &req.local_id, current) {
            return Err(stop_error(stop));
        }
        // Policy and threat state again, with the fresh evidence: a newer hard deny or a detection wins.
        let item = req
            .item_id
            .as_deref()
            .and_then(|i| core.policy.as_ref().and_then(|p| policy::catalog_item(&p.policy, i)));
        let decision = policy::evaluate(&EvalInput {
            policy: core.policy.as_ref(),
            control_halt: core.journal.state().control_halt,
            key_approved: core.key_approved(),
            online: core.online,
            is_vm: shared.platform.is_vm,
            rollback: core.rollback,
            kind: ui::eval_kind(req.kind, EvalKind::App),
            // Again at launch: a bundle that turned the route off since the approval counts (W3D-M1).
            route_off: shared.route_off(core.policy.as_ref(), ui::eval_kind(req.kind, EvalKind::App).route()),
            evidence: Some(&ev),
            scan_identity: Some(collected.identity),
            arguments: &req.arguments,
            item,
            now: &now,
            arguments_altered: ui::arguments_altered(&ev),
            technician_only: item.is_some_and(policy::unpinned_app),
            convenience: ui::convenience_for(&core, req.kind, req.parent_lease.as_deref(), &now),
            offline_launches: &core.journal.state().offline_launches,
        });
        match (&decision, &req.authorization) {
            (Decision::Deny { code, message, .. }, _) => return Err((*code, message.clone())),
            (Decision::Forward, Some(Authorization::Local(_))) => {
                return Err((
                    ReasonCode::PolicyDenied,
                    "The automatic approval no longer applies.".into(),
                ))
            }
            _ => {}
        }
        let (secs, grace, checked) = final_checks(shared, &core, req, &now)?;
        let mut deadline = local_deadline(&decision, req, &now, Deadline::after(&now, secs));
        if deadline.remaining_s(&now) == 0 {
            return Err((
                ReasonCode::ApprovalExpired,
                "The automatic approval no longer applies.".into(),
            ));
        }
        if let Some(parent) = req.parent_lease.as_deref() {
            super::techmode::parent_allows_request(&core, req)
                .map_err(|m| (ReasonCode::ChangedSession, m.to_string()))?;
            if let Some(p) = core.leases.get(parent) {
                deadline = deadline.earliest(&p.deadline);
            }
        }
        let offline = offline_launch(&decision, req, &core);
        consume(&mut core, req, checked.as_ref(), &req.lease_id, &now, offline)?;
        report_consumed(shared, &mut core, req, checked.as_ref());
        let open = LeaseOpen {
            lease_id: req.lease_id.clone(),
            kind: LeaseKind::App,
            local_id: Some(req.local_id.clone()),
            grant_id: checked.as_ref().map(|c| c.grant.grant_id.clone()),
            requester_sid: Some(req.requester.sid.clone()),
            session_id: Some(req.requester.session_id),
            account: Some(plan.clone()),
            deadline: deadline.clone(),
            grace_s: grace,
            technician: checked
                .as_ref()
                .and_then(|c| c.grant.technician.as_ref().map(|t| t.name.clone())),
            parent_lease: req.parent_lease.clone(),
            opened_wall: now.wall,
            route: Some(req.route()),
            attempt_id: req.attempt.as_ref().map(|a| a.attempt_id.clone()),
        };
        core.journal
            .append(Rec::LeaseOpen(open))
            .map_err(|e| (ReasonCode::JournalUnavailable, e.to_string()))?;
        let mut live = Live::new(
            &req.lease_id,
            LeaseKind::App,
            req.requester.session_id,
            deadline.clone(),
            grace,
            now.clone(),
        );
        live.local_id = Some(req.local_id.clone());
        live.grant_id = checked.as_ref().map(|c| c.grant.grant_id.clone());
        live.requester_sid = Some(req.requester.sid.clone());
        live.requester_logon = Some(req.requester.logon_id.clone());
        live.account = Some(plan.clone());
        live.max_total_s = core
            .policy
            .as_ref()
            .map(|p| p.policy.settings.app_max_s)
            .unwrap_or(1800);
        live.parent = req.parent_lease.clone();
        live.technician = checked.as_ref().and_then(|c| c.grant.technician.clone());
        live.child_policy = Some(match (&checked, &req.authorization) {
            (Some(c), _) => c.grant.child_policy.clone().unwrap_or_else(|| "none".into()),
            (None, Some(Authorization::Local(a))) => a.child_policy.clone(),
            _ => "none".into(),
        });
        live.staged = collected.staged;
        live.launching = true;
        core.leases.insert(req.lease_id.clone(), live);
        if let Some(r) = core.requests.get_mut(&req.local_id) {
            r.authorization = None;
            if let Some(c) = r.collected.as_mut() {
                c.evidence = ev.clone();
            }
        }
        emit_lease(shared, &mut core, &req.lease_id);
        (secs, grace, checked, deadline)
    };
    let _ = (secs, checked);
    match start_process(shared, req, collected, &plan, &deadline, grace, held) {
        Ok(()) => Ok(()),
        Err(msg) => {
            log::warn!("lease {} failed to start: {msg}", req.lease_id);
            step(shared, &req.lease_id, Step::StartFailed { details: msg.clone() });
            close_inner(shared, &req.lease_id, "the program could not be started", true);
            if msg == CLOSED_WHILE_STARTING {
                return Err((
                    ReasonCode::ExpiredGrant,
                    "Administrator access was ended before the program started.".into(),
                ));
            }
            Err((
                ReasonCode::LaunchFailed,
                "The program could not be started with administrator rights.".into(),
            ))
        }
    }
}

/// Account, token, profile, desktop access, process, job (D4). Each mutation follows its journal record.
fn start_process(
    shared: &Arc<Shared>,
    req: &Request,
    collected: &evidence::Collected,
    plan: &AccountPlan,
    deadline: &Deadline,
    grace: u64,
    held: evidence::HeldArtifact,
) -> Result<(), String> {
    let lease_id = &req.lease_id;
    let session = req.requester.session_id;
    let broker_exe = shared.paths.broker_exe();
    let hard = deadline.plus(grace);
    if let Err(e) = sys::tasks::create_lease_task(lease_id, hard.wall + 120, &broker_exe) {
        // The periodic backstop and the supervisor still cover this lease.
        log::warn!("the one-shot backstop task for lease {lease_id} was not created: {e}");
    }
    sys::reg::write_account_marker(&plan.name, lease_id, None).map_err(|e| format!("account marker: {e}"))?;
    sys::reg::hide_account(&plan.name).map_err(|e| format!("hiding the account: {e}"))?;
    let password = new_password().map_err(|e| e.to_string())?;
    let sid = sys::accounts::create_temp_admin(&plan.name, &password, &plan.comment, hard.wall + 300)
        .map_err(|e| format!("creating the account: {e}"))?;
    if !step(shared, lease_id, Step::AccountCreated { sid: sid.clone() }) {
        return Err("the journal cannot be written".into());
    }
    let _ = sys::reg::write_account_marker(&plan.name, lease_id, Some(&sid));
    if let Some(l) = shared.lock().leases.get_mut(lease_id) {
        l.account_sid = Some(sid.clone());
    }
    if close_requested(shared, lease_id) {
        return Err(CLOSED_WHILE_STARTING.into());
    }
    let token = sys::token::logon_elevated(&plan.name, &password, session).map_err(|e| format!("logon: {e}"))?;
    drop(password);
    // Gap 21: the launch token's logon session, journaled (the lease reports it as `logon_id`).
    step(
        shared,
        lease_id,
        Step::LogonBound {
            session_id: session,
            logon_id: util::logon_id_text(token.logon_id),
        },
    );
    let profile = sys::profile::load(&token.primary, &plan.name).map_err(|e| format!("profile: {e}"))?;
    step(shared, lease_id, Step::ProfileLoaded);
    {
        let mut core = shared.lock();
        if let Some(l) = core.leases.get_mut(lease_id) {
            l.profile = Some(profile);
            l.logon_sid = Some(token.logon_sid.clone());
            l.desktop_session = Some(session);
        }
    }
    if close_requested(shared, lease_id) {
        return Err(CLOSED_WHILE_STARTING.into());
    }
    evidence::allow_account(collected, &sid).map_err(|e| format!("staging access: {e}"))?;
    if !step(
        shared,
        lease_id,
        Step::DesktopGranted {
            logon_sid: token.logon_sid.clone(),
            session_id: session,
        },
    ) {
        return Err("the journal cannot be written".into());
    }
    sys::desktop::grant(&broker_exe, session, &token.logon_sid).map_err(|e| format!("desktop access: {e}"))?;
    let (image, command_line) = match collected.file_type {
        FileType::Exe => {
            let image = collected.launch_path.clone();
            let mut line = format!("\"{}\"", image.display());
            if !req.arguments.is_empty() {
                line.push(' ');
                line.push_str(&req.arguments);
            }
            (image, line)
        }
        FileType::Msi => {
            let msiexec = shared.platform.system32.join("msiexec.exe");
            let tokens = crate::manifest::msi_arguments(&req.arguments)?;
            let mut line = format!("\"{}\" /i \"{}\"", msiexec.display(), collected.launch_path.display());
            for t in tokens {
                line.push(' ');
                line.push_str(&t);
            }
            (msiexec, line)
        }
    };
    if !step(shared, lease_id, Step::ProcessStarting) {
        return Err("the journal cannot be written".into());
    }
    let spec = sys::launch::LaunchSpec {
        token: &token.primary,
        image: &image,
        command_line: &command_line,
        working_dir: &collected.launch_dir,
        desktop: r"WinSta0\Default",
    };
    // The process is created suspended outside the lock (process creation can be slow); the last check and the
    // resume happen under the lock, so a close cannot slip in between and nothing runs after a close.
    let suspended = sys::launch::create_suspended_in_job(&spec).map_err(|e| format!("start: {e}"))?;
    let (started, job) = {
        let core = shared.lock();
        if core
            .leases
            .get(lease_id)
            .is_none_or(|l| l.close_requested.is_some() || l.closing)
        {
            drop(core);
            suspended.abandon();
            return Err(CLOSED_WHILE_STARTING.into());
        }
        // A Technician Mode launch: the palette may have paused or ended while the process was being created.
        if let Some(parent) = req.parent_lease.as_deref() {
            if let Err(m) = super::techmode::parent_allows(&core, parent, req.item_id.as_deref()) {
                drop(core);
                suspended.abandon();
                return Err(m.to_string());
            }
        }
        let running = suspended.resume().map_err(|e| format!("start: {e}"))?;
        drop(core);
        running
    };
    drop(held);
    drop(token);
    let image_text = image.display().to_string();
    step(
        shared,
        lease_id,
        Step::ProcessStarted {
            pid: started.pid,
            created_at: started.created_at,
            image: image_text.clone(),
        },
    );
    let job = Arc::new(job);
    {
        let mut core = shared.lock();
        let closing = core
            .leases
            .get(lease_id)
            .is_none_or(|l| l.close_requested.is_some() || l.closing);
        if let Some(l) = core.leases.get_mut(lease_id) {
            l.job = Some(job.clone());
            l.process = Some((started.pid, started.created_at, image_text));
            // Never overwrite a closing lease: the close requested meanwhile runs now and ends the job.
            if !closing {
                l.state = LeaseState::Active;
                l.launching = false;
            }
        }
        if closing {
            return Err(CLOSED_WHILE_STARTING.into());
        }
        if let Some(r) = core.requests.get_mut(&req.local_id) {
            r.state = RequestState::Active;
            r.user_message = Some("Running with administrator rights.".into());
        }
        shared.request_changed(&mut core, &req.local_id, true);
        let view = core.requests.get(&req.local_id).map(|r| {
            let mut v = r.view();
            v.deadline = Some(deadline.wall_text());
            v
        });
        let owner = Some(super::model::Owner::new(
            &req.requester.sid,
            Some(&req.requester.logon_id),
        ));
        shared.ui_event_for(&mut core, session, owner, EventKind::RequestUpdated, |e| {
            e.request = view
        });
        emit_lease(shared, &mut core, lease_id);
    }
    let s = shared.clone();
    let id = lease_id.clone();
    let main_pid = started.pid;
    let _ = std::thread::Builder::new()
        .name("job-monitor".into())
        .spawn(move || monitor(s, id, job, main_pid));
    Ok(())
}

/// Watches a lease's job: reports child processes (observed, D8) and closes the lease when nothing runs.
fn monitor(shared: Arc<Shared>, lease_id: String, job: Arc<sys::launch::Job>, main_pid: u32) {
    loop {
        if shared.stop.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        {
            let core = shared.lock();
            if !core
                .leases
                .get(&lease_id)
                .is_some_and(|l| l.state == LeaseState::Active)
            {
                return;
            }
        }
        match job.next_event(Duration::from_secs(1)) {
            Some(sys::launch::JobEvent::NewProcess(pid)) if pid != main_pid => {
                let image = sys::launch::process_image(pid)
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let mut core = shared.lock();
                let mut local_id = None;
                let mut child_policy = None;
                if let Some(l) = core.leases.get_mut(&lease_id) {
                    local_id = l.local_id.clone();
                    child_policy = l.child_policy.clone();
                    if l.children.len() < 200 {
                        l.children.push((pid, image.clone()));
                    }
                }
                // Observed and reported under the approval's child policy, which this device does not enforce.
                shared.report_event(
                    &mut core,
                    "child_process",
                    "info",
                    "A process started inside an elevated program's job.",
                    json!({"lease_id": lease_id, "local_id": local_id, "pid": pid, "image": util::clean_text(&image),
                           "child_policy": child_policy, "child_policy_enforced": false}),
                );
            }
            Some(sys::launch::JobEvent::ActiveZero) => {
                request_close(&shared, &lease_id, "the program ended", true);
                return;
            }
            _ => {}
        }
    }
}

/// A restricted task (D9): validated again against the current policy, consumed, run, receipt recorded.
fn run_task(shared: &Arc<Shared>, req: &Request) -> Result<(), StartError> {
    let item_id = req
        .item_id
        .clone()
        .ok_or((ReasonCode::BadRequest, "no task".to_string()))?;
    let params = req
        .params
        .clone()
        .and_then(|p| p.as_object().cloned())
        .unwrap_or_default();
    let now = shared.now();
    let validated = {
        let mut core = shared.lock();
        // A request revoke that came after the request was marked starting, or anything that ended the request
        // meanwhile: refused under the lock that consumes the approval and starts the task.
        let current = core
            .requests
            .get(&req.local_id)
            .map(|r| (r.state, r.authorization.is_some()));
        if let Some(stop) = start_stopped(&core.revoked_starts, &req.local_id, current) {
            return Err(stop_error(stop));
        }
        let item = core
            .policy
            .as_ref()
            .and_then(|p| policy::catalog_item(&p.policy, &item_id))
            .cloned()
            .ok_or((ReasonCode::PolicyDenied, "This task is no longer offered.".to_string()))?;
        let adapter = item.adapter.clone().unwrap_or_default();
        let validated = crate::adapters::validate(&adapter, &item.allowed, &params)
            .map_err(|m| (ReasonCode::PolicyDenied, util::clean_text(&m)))?;
        let decision = policy::evaluate(&EvalInput {
            policy: core.policy.as_ref(),
            control_halt: core.journal.state().control_halt,
            key_approved: core.key_approved(),
            online: core.online,
            is_vm: shared.platform.is_vm,
            rollback: core.rollback,
            kind: task_start_kind(req.kind),
            route_off: shared.route_off(core.policy.as_ref(), task_start_kind(req.kind).route()),
            evidence: None,
            scan_identity: None,
            arguments: "",
            item: Some(&item),
            now: &now,
            arguments_altered: false,
            technician_only: false,
            convenience: ui::convenience_for(&core, req.kind, req.parent_lease.as_deref(), &now),
            offline_launches: &core.journal.state().offline_launches,
        });
        match (&decision, &req.authorization) {
            (Decision::Deny { code, message, .. }, _) => return Err((*code, message.clone())),
            (Decision::Forward, Some(Authorization::Local(_))) => {
                return Err((
                    ReasonCode::PolicyDenied,
                    "The automatic approval no longer applies.".into(),
                ))
            }
            _ => {}
        }
        if req.parent_lease.is_some() {
            super::techmode::parent_allows_request(&core, req)
                .map_err(|m| (ReasonCode::ChangedSession, m.to_string()))?;
        }
        let (_, _, checked) = final_checks(shared, &core, req, &now)?;
        let offline = offline_launch(&decision, req, &core);
        consume(&mut core, req, checked.as_ref(), &req.lease_id, &now, offline)?;
        report_consumed(shared, &mut core, req, checked.as_ref());
        core.journal
            .append(Rec::Task {
                local_id: req.local_id.clone(),
                adapter: adapter.clone(),
                phase: "intent".into(),
                receipt: None,
            })
            .map_err(|e| (ReasonCode::JournalUnavailable, e.to_string()))?;
        if let Some(r) = core.requests.get_mut(&req.local_id) {
            r.state = RequestState::Active;
            r.authorization = None;
            r.user_message = Some("Running.".into());
        }
        shared.request_changed(&mut core, &req.local_id, true);
        validated
    };
    let guardrails = shared
        .lock()
        .policy
        .as_ref()
        .map(|p| p.policy.guardrails.clone())
        .unwrap_or_default();
    let ctx = crate::adapters::TaskContext {
        requester_sid: &req.requester.sid,
        local_id: &req.local_id,
        data_dir: &shared.paths.data,
        staging_root: &shared.paths.staging,
        require_scan: guardrails.require_scan,
        deny_on_scan_unavailable: guardrails.deny_on_scan_unavailable,
        human_approved: matches!(req.authorization, Some(Authorization::Server(_))),
    };
    let receipt = crate::adapters::run(&validated, &ctx);
    let ok = receipt.outcome == crate::adapters::OUTCOME_SUCCEEDED;
    let receipt_json = serde_json::to_value(&receipt).unwrap_or(Value::Null);
    let mut core = shared.lock();
    let _ = core.journal.append(Rec::Task {
        local_id: req.local_id.clone(),
        adapter: receipt.adapter.clone(),
        phase: "done".into(),
        receipt: Some(receipt_json.clone()),
    });
    // The server links the receipt to its request (and the Technician Mode lease it ran under, if any).
    let mut data = receipt_json;
    if let Some(obj) = data.as_object_mut() {
        obj.insert("local_id".into(), json!(req.local_id));
        obj.insert("lease_id".into(), json!(req.parent_lease));
    }
    shared.report_event(
        &mut core,
        "change_receipt",
        if ok { "info" } else { "warning" },
        &format!("Task {} {}", receipt.adapter, receipt.outcome),
        data,
    );
    let message = match (&receipt.output_path, ok) {
        (Some(path), true) => format!("Done. The results are in {path}"),
        (None, true) => "Done.".to_string(),
        _ => format!("The task did not complete: {}", util::clean_text(&receipt.details)),
    };
    if ok {
        shared.finish_request(&mut core, &req.local_id, RequestState::AccessClosed, None, &message);
    } else {
        shared.finish_request(
            &mut core,
            &req.local_id,
            RequestState::Failed,
            Some(ReasonCode::LaunchFailed),
            &message,
        );
    }
    Ok(())
}

/// Whether a lease may still be warned that it ends (a countdown warning or an "ends in" notice): active in memory,
/// not closing, and still open in the journal (pure on the state). Anything else (closed, cleanup pending, a lease the
/// journal shows closed by the supervisor or an earlier broker) is never warned about.
pub fn warnable(l: &Live, journal: Option<&crate::journal::LeaseView>) -> bool {
    l.state == LeaseState::Active
        && !l.closing
        && l.close_requested.is_none()
        && journal.is_some_and(|v| v.closed.is_none() && v.closing.is_none())
}

/// A warning that a lease ends ([`due_warning`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Warning {
    /// Minutes left before the deadline.
    Minutes(u64),
    /// The deadline passed; seconds left of the grace before the lease closes.
    Grace(u64),
}

impl Warning {
    /// The text; it always starts "Administrator access ends" (the UI shows such a text only while access runs).
    pub fn text(self) -> String {
        match self {
            Warning::Minutes(m) => format!(
                "Administrator access ends in {m} minute{}.",
                if m == 1 { "" } else { "s" }
            ),
            Warning::Grace(s) => format!("Administrator access ends in {s} seconds. Save your work now."),
        }
    }
}

/// The warning a lease is due this tick, and the warning marks to record (pure). Nothing for a lease that may not be
/// warned ([`warnable`]) or whose hard end (deadline plus grace) has passed: it closes now, so a lease whose time ran
/// out while the broker was not running (or the device slept) gets no stale "ends in" at all.
/// - At or after the deadline: the grace notice once (mark 0), with the seconds really left; minute warnings that
///   never went out are dropped.
/// - Before it: the smallest configured minute warning reached and not yet sent, saying the minutes really left;
///   every larger one is marked as well, so a late start never sends "5 minutes" after "1 minute".
pub fn due_warning(
    warnable: bool,
    remaining_s: u64,
    to_hard_end_s: u64,
    total_s: u64,
    warn_before: &[u64],
    warned: impl Fn(u64) -> bool,
) -> (Option<Warning>, Vec<u64>) {
    if !warnable || to_hard_end_s == 0 {
        return (None, Vec::new());
    }
    if remaining_s == 0 {
        let mut settle: Vec<u64> = warn_before.to_vec();
        settle.push(0);
        let warning = (!warned(0)).then_some(Warning::Grace(to_hard_end_s));
        return (warning, settle);
    }
    let reached: Vec<u64> = warn_before
        .iter()
        .copied()
        .filter(|w| *w > 0 && remaining_s <= *w && total_s > *w)
        .collect();
    let Some(smallest) = reached.iter().copied().filter(|w| !warned(*w)).min() else {
        return (None, Vec::new());
    };
    let settle = reached.into_iter().filter(|w| *w >= smallest).collect();
    (Some(Warning::Minutes(remaining_s.div_ceil(60))), settle)
}

/// Sends a `countdown_warning` with the lease's own view (a request, or for a QR sign-in the `login` view in its
/// session), so the UI can tie it to that lease.
fn countdown_warning(shared: &Shared, core: &mut Core, lease_id: &str, session: u32, text: &str) {
    let view = core.lease_view(lease_id);
    let owner = core.leases.get(lease_id).and_then(|l| l.owner());
    let text = text.to_string();
    shared.ui_event_for(core, session, owner, EventKind::CountdownWarning, |e| {
        e.text = Some(text);
        e.request = view;
    });
}

/// What a close asked for does to a live lease (pure; [`request_close`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosePlan {
    /// A native lease not released yet: the approval is withdrawn now, urgent or not (W3-H1).
    Withdraw,
    /// Not urgent: the deadline moves to now (never later), and the lease ends at it plus the closure grace
    /// ([`Live::hard_end`]), with this notice now, which gives the seconds really left ([`revoke_notice`]).
    AfterGrace {
        deadline: crate::clock::Deadline,
        notice: String,
    },
    /// Urgent: no grace; the lease closes now.
    AtOnce,
}

/// Decides [`ClosePlan`] (pure).
pub fn close_plan(l: &Live, urgent: bool, reason: &str, now: &crate::clock::Now) -> ClosePlan {
    if super::sidlease::unreleased(l) {
        return ClosePlan::Withdraw;
    }
    if urgent {
        return ClosePlan::AtOnce;
    }
    let deadline = Deadline::after(now, 0).earliest(&l.deadline);
    let left = deadline.plus(l.grace_s).remaining_s(now);
    ClosePlan::AfterGrace {
        deadline,
        notice: revoke_notice(left, reason),
    }
}

/// The notice of a non-urgent close: the seconds left until the hard end. That is the whole grace unless the deadline
/// had already passed, when the earlier end stays and the notice says what is really left (pure).
pub fn revoke_notice(left_s: u64, reason: &str) -> String {
    match left_s {
        0 => format!("Administrator access ends now ({reason})."),
        1 => format!("Administrator access ends in 1 second ({reason})."),
        s => format!("Administrator access ends in {s} seconds ({reason})."),
    }
}

/// Asks for a lease to close (any thread). Urgent: no grace; otherwise the lease ends at its deadline plus grace,
/// with a notice now ([`close_plan`]).
pub fn request_close(shared: &Arc<Shared>, lease_id: &str, reason: &str, urgent: bool) {
    let now = shared.now();
    {
        let mut core = shared.lock();
        let Some(l) = core.leases.get_mut(lease_id) else { return };
        if !l.is_live() || l.closing {
            return;
        }
        // A close asked for is on record, urgent or not: a renewal that arrives after it is refused (W3D-L1).
        l.close_asked = true;
        let plan = close_plan(l, urgent, reason, &now);
        // A native lease not released yet: any close, urgent or not, withdraws the approval now (W3-H1). It is marked
        // under this lock, so `release` refuses from this moment; the lease closes and its grant is voided.
        if plan == ClosePlan::Withdraw {
            super::sidlease::withdraw(&mut core, lease_id, reason);
            drop(core);
            let s = shared.clone();
            let id = lease_id.to_string();
            let _ = std::thread::Builder::new().name("close".into()).spawn(move || {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    super::sidlease::abandon(&s, &id, ReasonCode::PolicyDenied)
                }));
            });
            return;
        }
        if let ClosePlan::AfterGrace { deadline: new, notice } = plan {
            // End now plus grace: the deadline moves to now (never later).
            l.deadline = new.clone();
            let session = l.session_id;
            let _ = core.journal.append(Rec::LeaseDeadline {
                lease_id: lease_id.to_string(),
                deadline: new,
            });
            // The server shows the end the device now works to, not the old deadline, until the closure (W5GR-N1).
            emit_lease(shared, &mut core, lease_id);
            let warn = core
                .leases
                .get(lease_id)
                .is_some_and(|l| warnable(l, core.journal.state().leases.get(lease_id)));
            if warn {
                countdown_warning(shared, &mut core, lease_id, session, &notice);
            }
            return;
        }
        l.close_requested = Some((reason.to_string(), true));
    }
    let s = shared.clone();
    let id = lease_id.to_string();
    let _ = std::thread::Builder::new().name("close".into()).spawn(move || {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| close_now(&s, &id, "")));
    });
}

/// Closes a lease now (blocking): stop new access, end its work, remove the account, verify (design 7.3).
const CLOSED_WHILE_STARTING: &str = "the lease was closed while it was starting";

fn close_requested(shared: &Shared, lease_id: &str) -> bool {
    shared
        .lock()
        .leases
        .get(lease_id)
        .is_none_or(|l| l.close_requested.is_some() || l.closing)
}

/// Closes a lease now (blocking). A lease whose launch is still in progress only records the request: the launch
/// worker sees it at its next checkpoint and closes the lease itself, with everything it created.
pub fn close_now(shared: &Arc<Shared>, lease_id: &str, fallback_reason: &str) {
    close_inner(shared, lease_id, fallback_reason, false);
}

fn close_inner(shared: &Arc<Shared>, lease_id: &str, fallback_reason: &str, from_launch: bool) {
    struct Taken {
        kind: LeaseKind,
        job: Option<Arc<sys::launch::Job>>,
        profile: Option<sys::profile::LoadedProfile>,
        account: Option<AccountPlan>,
        sid: Option<String>,
        desktop: Option<(String, u32)>,
        logon_session: Option<u32>,
        local_id: Option<String>,
        session: u32,
        /// No closure of the lease began before this one ([`crate::journal::LeaseView::closure_begun`]).
        first_pass: bool,
    }
    let mut unmark = UnmarkOnPanic {
        shared: shared.as_ref(),
        lease_id,
        marked: false,
    };
    let taken = {
        let mut core = shared.lock();
        let Some(l) = core.leases.get_mut(lease_id) else { return };
        if l.closing || !l.is_live() {
            return;
        }
        if l.launching && !from_launch {
            if l.close_requested.is_none() {
                l.close_requested = Some((fallback_reason.to_string(), true));
            }
            return;
        }
        l.launching = false;
        l.closing = true;
        l.state = LeaseState::Closing;
        unmark.marked = true;
        l.password = None;
        let reason = l
            .close_requested
            .as_ref()
            .map(|r| r.0.clone())
            .unwrap_or_else(|| fallback_reason.to_string());
        let mut taken = Taken {
            kind: l.kind,
            job: l.job.take(),
            profile: l.profile.take(),
            account: l.account.clone(),
            sid: l.account_sid.clone(),
            desktop: l.logon_sid.clone().zip(l.desktop_session),
            logon_session: l.logon.as_ref().map(|(s, _)| *s),
            local_id: l.local_id.clone(),
            session: l.session_id,
            first_pass: true,
        };
        // Read before this closure's own `closing` step is written.
        taken.first_pass = !core
            .journal
            .state()
            .leases
            .get(lease_id)
            .is_some_and(|v| v.closure_begun());
        let _ = core.journal.append(Rec::LeaseStep {
            lease_id: lease_id.into(),
            step: Step::Closing { reason: reason.clone() },
            actor: Some("broker".into()),
        });
        if let Some(local_id) = taken.local_id.clone() {
            if let Some(r) = core.requests.get_mut(&local_id) {
                r.state = RequestState::Closing;
            }
            shared.request_changed(&mut core, &local_id, true);
        }
        emit_lease(shared, &mut core, lease_id);
        taken
    };
    if taken.kind == LeaseKind::Techmode {
        super::techmode::closed(shared, lease_id);
    }
    let mut outcome = cleanup::Outcome::default();
    // 0. A native lease (D27): the released credential is closed before anything else (disabled first, then a new
    //    password, then disabled confirmed: `cleanup::close_credential_by_sid`), whether or not the watcher already
    //    did. `cleanup::close` below does the same for a credential still open, as it does for the supervisor and the
    //    sweep, and adds the native checks.
    if taken.kind == LeaseKind::Native {
        if let Some(sid) = taken.sid.as_deref() {
            let released_open = shared
                .lock()
                .journal
                .state()
                .leases
                .get(lease_id)
                .and_then(|v| v.exchange.as_ref())
                .is_some_and(|x| x.released_wall.is_some() && x.credential_closed_wall.is_none());
            if released_open {
                if let Err(e) = super::sidlease::close_credential(shared, lease_id, sid) {
                    log::warn!("native lease {lease_id}: the credential was not closed: {e}");
                }
            } else {
                let _ = sys::accounts::disable_by_sid(sid);
            }
        }
    }
    // 1. The managed work.
    if let Some(job) = taken.job.as_ref() {
        let _ = job.terminate(1);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if job.pids().map(|p| p.is_empty()).unwrap_or(false) {
                break;
            }
            let _ = job.next_event(Duration::from_millis(250));
        }
        if job.pids().map(|p| p.is_empty()).unwrap_or(false) {
            step(shared, lease_id, Step::JobEnded);
            outcome.add_check(cleanup::PROCESSES_ENDED, cleanup::CheckResult::Pass, None);
        } else {
            outcome.add_check(
                cleanup::PROCESSES_ENDED,
                cleanup::CheckResult::Fail,
                Some("processes in the program's job did not end".into()),
            );
        }
    }
    drop(taken.job);
    // 2. A QR technician session is not logged off by its number here: the closure below disables the account first
    //    and then logs off exactly the sessions whose user is the lease's SID (locking or disconnecting is not enough).
    let _ = taken.logon_session;
    // 3. The profile hive is unloaded before the profile can be deleted.
    drop(taken.profile);
    // 4. Account, processes, rights, profile, desktop, staging, task.
    if taken.account.is_some() || taken.kind != LeaseKind::Techmode {
        let done_steps: std::collections::BTreeSet<String> = shared
            .lock()
            .journal
            .state()
            .leases
            .get(lease_id)
            .map(|l| l.done.clone())
            .unwrap_or_default();
        let native = shared
            .lock()
            .journal
            .state()
            .leases
            .get(lease_id)
            .and_then(cleanup::native_target);
        let closed = {
            let _lock = sys::fs::lock_file(&shared.paths.cleanup_lock(), true, true);
            let target = cleanup::Target {
                lease_id,
                account: taken.account.as_ref(),
                recorded_sid: taken.sid.as_deref(),
                desktop: taken.desktop.as_ref().map(|(s, n)| (s.as_str(), *n)),
                broker_exe: &shared.paths.broker_exe(),
                staging_root: &shared.paths.staging,
                done: &|s| done_steps.contains(s),
                profile_attempts: 2,
                native,
            };
            cleanup::close(&target, &mut |s| {
                step(shared, lease_id, s);
            })
        };
        outcome.merge(closed);
    }
    // The end of a native lease's work, as this closure found it (lab 0.1.29, lease 771cf346).
    if taken.kind == LeaseKind::Native {
        let boot_id = shared.now().boot_id;
        workload_at_close(
            &mut shared.lock(),
            lease_id,
            &boot_id,
            taken.first_pass,
            &outcome,
            "broker",
        );
    }
    // A lease with nothing left to check (a Technician Mode lease without an account) is closed once its work is.
    if outcome.checks.is_empty() {
        outcome.add_check(cleanup::PROCESSES_ENDED, cleanup::CheckResult::NotApplicable, None);
    }
    finish(shared, lease_id, outcome, taken.local_id.as_deref(), taken.session);
}

/// Journals the end of a native lease's work that a closure found ([`cleanup::workload_end_step`]), with the core held:
/// the journal is read and written under that one hold, so a workload step the watch records meanwhile is never
/// overwritten (Fable's W5E-N1). Nothing for another lease.
fn workload_at_close(
    core: &mut Core,
    lease_id: &str,
    boot_id: &str,
    first_pass: bool,
    outcome: &cleanup::Outcome,
    actor: &str,
) {
    let Some(view) = core.journal.state().leases.get(lease_id) else {
        return;
    };
    let Some(step) = cleanup::workload_end_step(view, boot_id, first_pass, outcome) else {
        return;
    };
    let rec = Rec::LeaseStep {
        lease_id: lease_id.to_string(),
        step,
        actor: Some(actor.into()),
    };
    if let Err(e) = core.journal.append(rec) {
        log::error!("{e}");
        core.state_dirty = true;
    }
}

/// Records a closure pass (disposal steps, then the access verdict) and reports it: the lease envelope, the request's
/// end, and an event when access closure could not be verified (D25).
fn finish(shared: &Arc<Shared>, lease_id: &str, outcome: cleanup::Outcome, local_id: Option<&str>, session: u32) {
    // A native lease's alerts owed at its close (N11's unseen warning, W3V2-L2's mismatch alert), before the verdict:
    // a broker that stops in between finds the lease open and raises them again (W3V2-L5).
    super::sidlease::alerts_at_close(shared, lease_id);
    for s in outcome.final_steps() {
        step(shared, lease_id, s);
    }
    outcome.log_verdict("broker", lease_id);
    let closed = outcome.access_closed();
    let (mismatch, restart) = (outcome.mismatch, outcome.restart);
    let details = outcome.details.clone();
    let mut core = shared.lock();
    if let Some(l) = core.leases.get_mut(lease_id) {
        l.state = if closed {
            LeaseState::AccessClosed
        } else {
            LeaseState::ClosureUnverified
        };
        l.outcome = Some((closed, details.clone()));
    }
    emit_lease(shared, &mut core, lease_id);
    if let Some(local_id) = local_id {
        if closed {
            shared.finish_request(
                &mut core,
                local_id,
                RequestState::AccessClosed,
                None,
                "Administrator access ended.",
            );
        } else {
            shared.finish_request(
                &mut core,
                local_id,
                RequestState::ClosureUnverified,
                Some(ReasonCode::AccessClosureUnverified),
                "Administrator access ended, but the device could not confirm every check. Your IT provider has been told.",
            );
        }
    }
    let owner = core.leases.get(lease_id).and_then(|l| l.owner());
    let view = core.lease_view(lease_id);
    shared.ui_event_for(&mut core, session, owner, EventKind::LeaseEnded, |e| {
        e.text = Some(lease_id.to_string());
        e.request = view;
    });
    if mismatch {
        shared.report_event(
            &mut core,
            "closure_mismatch",
            "critical",
            "An account the lease created could not be identified for removal.",
            json!({"lease_id": lease_id, "details": details}),
        );
    } else if !closed {
        shared.report_event(
            &mut core,
            "closure_unverified",
            "error",
            "Access closure could not be verified.",
            json!({"lease_id": lease_id, "details": details}),
        );
    } else if restart {
        report_profile_at_restart(shared, &mut core, lease_id, &details);
    }
}

/// One warning per lease whose deleted account's profile folder waits for the next restart
/// (`sys::profile::Deletion::AtRestart`): not a cleanup failure, as the account itself is gone.
fn report_profile_at_restart(shared: &Shared, core: &mut Core, lease_id: &str, details: &[String]) {
    shared.report_event(
        core,
        "profile_at_restart",
        "warning",
        "The profile folder of a closed lease's deleted account is removed at the next restart.",
        json!({"lease_id": lease_id, "details": details}),
    );
}

/// Deletes the profile folders that waited for a restart (`Step::ProfileAtRestart`, see
/// [`crate::supervisor::finish_profiles_at_restart`]). Called after a broker start and hourly; a folder still held
/// waits for the next try. A failure of another kind is reported once per broker run.
pub fn delete_profiles_at_restart(shared: &Arc<Shared>) {
    if shared.lock().journal.state().profiles_at_restart().next().is_none() {
        return;
    }
    let failures = crate::supervisor::finish_profiles_at_restart(&shared.paths, "broker");
    let mut core = shared.lock();
    core.journal.refresh_cleanup();
    for (lease_id, text) in failures {
        if core
            .notes_reported
            .insert(format!("profile_at_restart_failed|{lease_id}"))
        {
            shared.report_event(
                &mut core,
                "cleanup_failure",
                "warning",
                "The profile folder of a closed lease's deleted account could not be deleted.",
                json!({"lease_id": lease_id, "details": [text]}),
            );
        }
    }
}

/// Deadlines, countdown warnings, and retries of pending cleanup (every second).
pub fn check_deadlines(shared: &Arc<Shared>) {
    let now = shared.now();
    let mut to_close = Vec::new();
    let mut retry = Vec::new();
    {
        let mut core = shared.lock();
        let warn: Vec<u64> = core
            .policy
            .as_ref()
            .map(|p| p.policy.settings.warn_before_s.clone())
            .unwrap_or_else(|| vec![300, 60]);
        let ids: Vec<String> = core.leases.keys().cloned().collect();
        for id in ids {
            let (session, notify, hard_passed, state, retry_due) = {
                let l = &core.leases[&id];
                let hard_end = l.hard_end();
                let hard_passed = hard_end.passed(&now);
                let (notify, settle) = due_warning(
                    warnable(l, core.journal.state().leases.get(&id)),
                    l.deadline.remaining_s(&now),
                    if hard_passed { 0 } else { hard_end.remaining_s(&now) },
                    (l.deadline.wall - l.opened.wall).max(0) as u64,
                    &warn,
                    |w| l.warned.contains(&w),
                );
                let retry_due = l.state == LeaseState::ClosureUnverified && now.wall % 60 == 0;
                let session = l.session_id;
                let state = l.state;
                if let Some(l) = core.leases.get_mut(&id) {
                    l.warned.extend(settle);
                }
                (session, notify, hard_passed, state, retry_due)
            };
            if let Some(w) = notify {
                countdown_warning(shared, &mut core, &id, session, &w.text());
            }
            if hard_passed && matches!(state, LeaseState::Active | LeaseState::Starting) && !core.leases[&id].closing {
                if let Some(l) = core.leases.get_mut(&id) {
                    l.close_requested = Some(("the time ran out".into(), true));
                }
                to_close.push(id.clone());
            }
            if retry_due {
                retry.push(id.clone());
            }
        }
    }
    for id in to_close {
        let s = shared.clone();
        let _ = std::thread::Builder::new().name("close".into()).spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| close_now(&s, &id, "the time ran out")));
        });
    }
    for id in retry {
        let s = shared.clone();
        let _ = std::thread::Builder::new()
            .name("cleanup-retry".into())
            .spawn(move || retry_cleanup(&s, &id));
    }
}

/// Whether a technician's lease begins closure because the broker lost contact with the server (D30, J5), pure:
/// after the bundle's `presence_loss_close_s` for its kind without a connection, by interrupt time. 0 turns it off;
/// other leases never close this way.
pub fn presence_lost(
    kind: LeaseKind,
    offline_since_ms: Option<u64>,
    now_ms: u64,
    limits: &crate::wire::PresenceLossClose,
) -> bool {
    let limit_s = match kind {
        LeaseKind::Techmode => limits.techmode,
        LeaseKind::Login => limits.login,
        LeaseKind::App | LeaseKind::Native => 0,
    };
    limit_s > 0 && offline_since_ms.is_some_and(|t| now_ms.saturating_sub(t) >= limit_s.saturating_mul(1000))
}

/// Begins the closure of technician leases whose broker lost contact with the server (D30): the deadline moves to
/// now and the closure grace runs, with a notice, as for any other early end.
pub fn check_presence(shared: &Arc<Shared>) {
    let now = shared.now();
    let lost: Vec<String> = {
        let core = shared.lock();
        let limits = core
            .policy
            .as_ref()
            .map(|p| p.policy.settings.presence_loss_close_s)
            .unwrap_or_default();
        core.leases
            .values()
            .filter(|l| {
                matches!(l.state, LeaseState::Starting | LeaseState::Active)
                    && !l.closing
                    && l.close_requested.is_none()
                    && !l.deadline.passed(&now)
            })
            .filter(|l| presence_lost(l.kind, core.offline_since_ms, now.interrupt_ms, &limits))
            .map(|l| l.lease_id.clone())
            .collect()
    };
    for id in lost {
        log::warn!("lease {id}: no contact with the server; its closure begins");
        request_close(shared, &id, "the connection to your IT provider was lost", false);
    }
}

/// Tries the cleanup of a lease in `cleanup_pending` again.
fn retry_cleanup(shared: &Arc<Shared>, lease_id: &str) {
    let view = {
        let mut core = shared.lock();
        match core.journal.state().leases.get(lease_id).cloned() {
            Some(v) if v.is_open() => v,
            // The supervisor or the sweep closed it: the server and the UI still hear about it.
            Some(v) => {
                let left = adopt_closure(shared, &mut core, &v);
                drop(core);
                release_leftovers(shared, left);
                return;
            }
            None => return,
        }
    };
    let outcome = cleanup_journal_lease(shared, &view, "broker");
    let closed = outcome.access_closed();
    let mut core = shared.lock();
    let mut local_id = view.open.local_id.clone();
    if closed && outcome.restart {
        report_profile_at_restart(shared, &mut core, lease_id, &outcome.details);
    }
    if let Some(l) = core.leases.get_mut(lease_id) {
        if closed {
            l.state = LeaseState::AccessClosed;
        }
        // The retry says what it found, the first time and whenever that changes (answer 1): silence is not a pass.
        let result = (closed, outcome.details);
        if l.retry_told.as_ref() != Some(&result) {
            log::info!("{}", retry_line(lease_id, result.0, &result.1));
            l.retry_told = Some(result.clone());
        }
        l.outcome = Some(result);
        local_id = local_id.or(l.local_id.clone());
    }
    if closed {
        emit_lease(shared, &mut core, lease_id);
        // The UI and the server stop showing an unverified closure.
        if let Some(local) = local_id.filter(|l| {
            core.requests
                .get(l)
                .is_some_and(|r| r.state == RequestState::ClosureUnverified)
        }) {
            shared.finish_request(
                &mut core,
                &local,
                RequestState::AccessClosed,
                None,
                "Administrator access ended and every check passed.",
            );
        }
    }
}

/// The log line of a cleanup retry's result (pure): whether the closure is now verified, and the failing checks'
/// details (product text, never a secret), clipped.
pub fn retry_line(lease_id: &str, closed: bool, details: &[String]) -> String {
    let found = if details.is_empty() {
        String::new()
    } else {
        format!(": {}", util::clean_text_max(&details.join("; "), 1000))
    };
    if closed {
        format!("lease {lease_id}: the cleanup retry verified the closure{found}")
    } else {
        format!("lease {lease_id}: the cleanup retry still cannot verify the closure{found}")
    }
}

/// Disposal passes (D25): leases whose access is closed and whose account, profile, staging folder, or task is not
/// deleted yet. Each pass runs the closure again (every step is idempotent, and access stays closed whatever it
/// finds) and records the disposal steps; the lease is reported again when its disposal state changes. Called from
/// the slow tick every 10 minutes, and after a start.
pub fn retry_disposal(shared: &Arc<Shared>) {
    let now = shared.now();
    let due: Vec<crate::journal::LeaseView> = {
        let core = shared.lock();
        core.journal
            .state()
            .leases
            .values()
            .filter(|v| v.disposal_open(now.wall))
            .filter(|v| {
                core.leases
                    .get(&v.open.lease_id)
                    .is_none_or(|l| !l.is_live() && !l.closing)
            })
            .cloned()
            .collect()
    };
    for view in due {
        let before = view.disposal_state(now.wall);
        let _ = cleanup_journal_lease(shared, &view, "broker");
        let mut core = shared.lock();
        let after = core
            .journal
            .state()
            .leases
            .get(&view.open.lease_id)
            .map(|v| v.disposal_state(shared.now().wall));
        if after.is_some_and(|a| a != before) {
            emit_lease(shared, &mut core, &view.open.lease_id);
        }
    }
}

/// What the broker still held for a lease another process closed: released by [`release_leftovers`] once the
/// core lock is no longer held.
#[derive(Default)]
pub struct Leftovers {
    lease_id: String,
    techmode: bool,
    job: Option<Arc<sys::launch::Job>>,
    profile: Option<sys::profile::LoadedProfile>,
    desktop: Option<(String, u32)>,
}

/// Ends what the broker held for an adopted closure, as `close_inner` does: the job's processes, the loaded profile,
/// and the desktop access of the lease's logon SID; a Technician Mode palette ends with its lease.
pub fn release_leftovers(shared: &Arc<Shared>, left: Option<Leftovers>) {
    let Some(left) = left else { return };
    if let Some(job) = left.job {
        let _ = job.terminate(1);
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < until && !job.pids().map(|p| p.is_empty()).unwrap_or(false) {
            let _ = job.next_event(Duration::from_millis(250));
        }
        if job.pids().map(|p| p.is_empty()).unwrap_or(false) {
            step(shared, &left.lease_id, Step::JobEnded);
        } else {
            log::warn!("processes in the job of lease {} did not end", left.lease_id);
        }
    }
    drop(left.profile);
    if let Some((logon_sid, session)) = left.desktop {
        match sys::desktop::revoke(&shared.paths.broker_exe(), session, &logon_sid) {
            Ok(()) => {
                step(shared, &left.lease_id, Step::DesktopRevoked);
            }
            Err(e) => log::warn!("desktop access of lease {} was not revoked: {e}", left.lease_id),
        }
    }
    if left.techmode {
        super::techmode::closed(shared, &left.lease_id);
    }
}

/// A lease the journal shows closed by another process (supervisor, sweep) while this broker still had it live or
/// pending: the broker takes that outcome, reports the lease, and finishes its request. What it still held is
/// returned for [`release_leftovers`].
#[must_use]
pub fn adopt_closure(shared: &Shared, core: &mut Core, view: &crate::journal::LeaseView) -> Option<Leftovers> {
    let lease_id = view.open.lease_id.clone();
    let verified = view.closed?;
    let l = core.leases.get_mut(&lease_id)?;
    let target = if verified {
        LeaseState::AccessClosed
    } else {
        LeaseState::ClosureUnverified
    };
    if l.state == target && l.outcome.as_ref().is_some_and(|(v, _)| *v == verified) {
        return None;
    }
    l.state = target;
    l.closing = true;
    l.launching = false;
    l.password = None;
    l.outcome = Some((verified, view.details.clone()));
    let left = Leftovers {
        lease_id: lease_id.clone(),
        techmode: l.kind == LeaseKind::Techmode,
        job: l.job.take(),
        profile: l.profile.take(),
        desktop: l.logon_sid.clone().zip(l.desktop_session),
    };
    let local_id = l.local_id.clone().or(view.open.local_id.clone());
    emit_lease(shared, core, &lease_id);
    // The supervisor or the sweep found the folder held: its one warning goes with this report.
    if verified && view.profile_at_restart {
        report_profile_at_restart(shared, core, &lease_id, &view.details);
    }
    if let Some(local) = local_id.filter(|id| {
        core.requests
            .get(id)
            .is_some_and(|r| !r.state.is_terminal() || r.state == RequestState::ClosureUnverified)
    }) {
        if verified {
            shared.finish_request(
                core,
                &local,
                RequestState::AccessClosed,
                None,
                "Administrator access ended.",
            );
        } else {
            shared.finish_request(
                core,
                &local,
                RequestState::ClosureUnverified,
                Some(ReasonCode::AccessClosureUnverified),
                "Administrator access ended, but the device could not confirm every check. Your IT provider has been told.",
            );
        }
    }
    Some(left)
}

/// Leases another process closed since the last look (called after the cleanup log was read again).
pub fn adopt_closures(shared: &Arc<Shared>) {
    let mut leftovers = Vec::new();
    let mut core = shared.lock();
    let closed: Vec<crate::journal::LeaseView> = core
        .leases
        .values()
        .filter(|l| l.is_live() || l.state == LeaseState::ClosureUnverified)
        .filter_map(|l| core.journal.state().leases.get(&l.lease_id))
        .filter(|v| v.closed.is_some())
        .cloned()
        .collect();
    for v in closed {
        // A closure in progress in this broker finishes on its own.
        if core.leases.get(&v.open.lease_id).is_some_and(closure_in_progress) {
            continue;
        }
        if let Some(left) = adopt_closure(shared, &mut core, &v) {
            leftovers.push(left);
        }
    }
    drop(core);
    for left in leftovers {
        release_leftovers(shared, Some(left));
    }
}

/// Cleans up a lease known only from the journal (after a restart, or a retry), with the cleanup lock held.
fn cleanup_journal_lease(shared: &Shared, view: &crate::journal::LeaseView, actor: &str) -> cleanup::Outcome {
    let _lock = sys::fs::lock_file(&shared.paths.cleanup_lock(), true, true);
    // The closure disables the account, then logs off the sessions whose user is its SID (a QR session included). A
    // native lease's credential and exchange were settled at startup (`reconcile_after_start`); the closure closes a
    // credential still open and adds the native checks.
    let lease_id = view.open.lease_id.clone();
    // A closure an earlier broker left unbegun is on record as begun before anything is ended (Fable's W5G-N1): a stop
    // between ending the processes and the first record must not make the next pass a first pass
    // (`LeaseView::closure_begun`). `view` stays the lease as it was before this pass.
    if !view.closure_begun() {
        let _ = shared.lock().journal.append(Rec::LeaseStep {
            lease_id: lease_id.clone(),
            step: Step::Closing {
                reason: "left open by an earlier broker".into(),
            },
            actor: Some(actor.into()),
        });
    }
    let native = shared
        .lock()
        .journal
        .state()
        .leases
        .get(&lease_id)
        .and_then(cleanup::native_target);
    let target = cleanup::Target {
        lease_id: &lease_id,
        account: view.open.account.as_ref(),
        recorded_sid: view.account_sid.as_deref(),
        desktop: view
            .desktop
            .as_ref()
            .filter(|_| view.deadline.boot_id == shared.now().boot_id)
            .map(|(s, n)| (s.as_str(), *n)),
        broker_exe: &shared.paths.broker_exe(),
        staging_root: &shared.paths.staging,
        done: &|s| view.has(s),
        // A first closure after a restart tries twice; a lease already pending retries once.
        profile_attempts: if view.closed.is_none() { 2 } else { 1 },
        native,
    };
    let mut outcome = cleanup::close(&target, &mut |s| {
        let mut core = shared.lock();
        let _ = core.journal.append(Rec::LeaseStep {
            lease_id: lease_id.clone(),
            step: s,
            actor: Some(actor.into()),
        });
    });
    if outcome.checks.is_empty() {
        outcome.add_check(cleanup::PROCESSES_ENDED, cleanup::CheckResult::NotApplicable, None);
    }
    // As in `finish`: a native lease's alerts owed at its close, before the verdict (W3V2-L5).
    super::sidlease::alerts_at_close(shared, &lease_id);
    let boot_id = shared.now().boot_id;
    let mut core = shared.lock();
    // The end of a native lease's work, before the verdict (lab lease 39: the next broker's closure, W5E-L2).
    // `view` is the lease as it was before this pass: a retry, or a closure an earlier broker began, is no first pass.
    workload_at_close(&mut core, &lease_id, &boot_id, !view.closure_begun(), &outcome, actor);
    for fin in outcome.final_steps() {
        let _ = core.journal.append(Rec::LeaseStep {
            lease_id: lease_id.clone(),
            step: fin,
            actor: Some(actor.into()),
        });
    }
    outcome.log_verdict(actor, &lease_id);
    outcome
}

/// After a broker start: every lease the journal still holds open belongs to a broker that is gone (its jobs were
/// killed when it ended), so each is closed and verified now. Staging folders of no open lease are removed.
pub fn reconcile_after_start(shared: &Arc<Shared>, earlier_staging: Vec<String>) {
    // Closures the supervisor or the sweep recorded while no broker was running reach the server first.
    {
        let mut core = shared.lock();
        report_unreported_closures(shared, &mut core);
    }
    // Native leases first, before any other closure work (section 11.5, W3-M4): every open one's account is disabled,
    // then each released credential is closed and its exchange settled, closed leases whose exchange is still
    // `released` included (W3-M3). Synchronous: nothing else runs until it is done.
    super::sidlease::settle_all_after_start(shared);
    // Closed native leases that still owe an alert (a stop after the event and before its mark, or an event that could
    // not be stored, W3V2-L5); open ones raise theirs in the closure below.
    super::sidlease::alerts_after_start(shared);
    let mut open: Vec<crate::journal::LeaseView> = shared.lock().journal.state().open_leases().cloned().collect();
    // Leases never closed yet first (a QR session may still be signed in); stale cleanup retries after.
    open.sort_by_key(|l| l.closed.is_some());
    let s = shared.clone();
    let _ = std::thread::Builder::new().name("reconcile".into()).spawn(move || {
        for view in open {
            log::info!("closing lease {} left open by an earlier broker", view.open.lease_id);
            let outcome = cleanup_journal_lease(&s, &view, "broker");
            let mut core = s.lock();
            // The view again, with the steps this cleanup recorded.
            let view = core
                .journal
                .state()
                .leases
                .get(&view.open.lease_id)
                .cloned()
                .unwrap_or(view);
            emit_lease(&s, &mut core, &view.open.lease_id);
            if outcome.mismatch {
                s.report_event(
                    &mut core,
                    "closure_mismatch",
                    "critical",
                    "An account a lease created could not be identified for removal.",
                    json!({"lease_id": view.open.lease_id, "details": outcome.details}),
                );
            } else if !outcome.access_closed() {
                s.report_event(
                    &mut core,
                    "closure_unverified",
                    "error",
                    "A lease left open by an earlier broker could not be verified closed.",
                    json!({"lease_id": view.open.lease_id}),
                );
            } else if outcome.restart {
                report_profile_at_restart(&s, &mut core, &view.open.lease_id, &outcome.details);
            }
        }
        // Profile folders that waited for this restart.
        delete_profiles_at_restart(&s);
        // Native grants an earlier broker held for prepared accounts (now closed) are journaled void and reported;
        // released ones were reported consumed by the closure (section 11.4).
        super::sidlease::void_held_after_start(&s);
        // Staging folders of an earlier broker (listed before this one served anything): no request of theirs
        // survives a restart. Folders this broker made since are left alone.
        let open_ids: Vec<String> = s
            .lock()
            .journal
            .state()
            .open_leases()
            .map(|l| l.open.lease_id.clone())
            .collect();
        for name in earlier_staging {
            if util::is_uuid(&name) && !open_ids.contains(&name) {
                let _ = evidence::remove_staging(&s.paths.staging, &name);
            }
        }
    });
}

/// Closes every live lease (stop, revocation of everything, uninstall). Blocks until done when `wait`.
pub fn close_all(shared: &Arc<Shared>, reason: &str, wait: bool) {
    let ids: Vec<(String, bool)> = {
        let mut core = shared.lock();
        // A prepared native lease is abandoned, so its held grant is voided at once (W3-H1: `end_all` and `retire`
        // are how admin access is turned off).
        let ids: Vec<(String, bool)> = core
            .leases
            .values()
            .filter(|l| l.is_live() && !l.closing)
            .map(|l| (l.lease_id.clone(), super::sidlease::unreleased(l)))
            .collect();
        for (id, _) in &ids {
            if let Some(l) = core.leases.get_mut(id) {
                l.close_requested = Some((reason.to_string(), true));
                l.close_asked = true;
            }
        }
        // Pending authorizations are dropped too.
        let pending: Vec<String> = core
            .requests
            .values()
            .filter(|r| r.authorization.is_some())
            .map(|r| r.local_id.clone())
            .collect();
        for p in pending {
            shared.finish_request(
                &mut core,
                &p,
                RequestState::Canceled,
                Some(ReasonCode::PolicyDenied),
                reason,
            );
        }
        ids
    };
    let handles: Vec<_> = ids
        .into_iter()
        .map(|(id, prepared)| {
            let s = shared.clone();
            let r = reason.to_string();
            std::thread::spawn(move || {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if prepared {
                        super::sidlease::abandon(&s, &id, ReasonCode::PolicyDenied);
                    } else {
                        close_now(&s, &id, &r);
                    }
                }));
            })
        })
        .collect();
    if wait {
        for h in handles {
            let _ = h.join();
        }
    }
}

/// A session signed out: leases bound to it end.
pub fn session_ended(shared: &Arc<Shared>, session_id: u32) {
    let ids: Vec<String> = {
        let core = shared.lock();
        core.leases
            .values()
            .filter(|l| {
                l.is_live() && (l.session_id == session_id || l.logon.as_ref().is_some_and(|(s, _)| *s == session_id))
            })
            .map(|l| l.lease_id.clone())
            .collect()
    };
    for id in ids {
        request_close(shared, &id, "the user signed out", true);
    }
}

/// What a request revoke does to a request it names, by where the request is in its start (pure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestRevoke {
    /// Not started yet: the request ends canceled, and a start already on its way finds it no longer approved
    /// (`run_authorized` reads the state under the lock).
    Cancel,
    /// Starting: the lock is released while the file is checked again, so there may be no lease to close yet. The
    /// revoke is remembered for the start, which refuses it under the lock that would consume the approval and open
    /// the lease, or ends as revoked when the lease it already opened is closed. Any lease it has is closed too.
    Remember,
    /// Running or ended: its leases are closed.
    CloseLeases,
}

pub fn request_revoke_action(state: RequestState, pending: bool) -> RequestRevoke {
    if state == RequestState::Starting {
        RequestRevoke::Remember
    } else if pending {
        RequestRevoke::Cancel
    } else {
        RequestRevoke::CloseLeases
    }
}

/// Remembers a request revoke for a request that is starting (`Core::revoked_starts`: local request ID to the
/// revoke's reason), and drops the entries whose start is over (`starting` says which are not: the request is
/// `starting`, or `closing` while the start closes the lease it opened, so a revoke that landed before that closure
/// still ends it `revoked`). An entry has no time limit (W3R-L1): it stands while its request starts, however long the
/// start takes (a slow scan, a device asleep), and the start takes it out when it ends.
pub fn remember_revoked_start(
    map: &mut HashMap<String, String>,
    local_id: &str,
    reason: &str,
    starting: impl Fn(&str) -> bool,
) {
    map.retain(|id, _| starting(id));
    map.insert(local_id.to_string(), reason.to_string());
}

/// Why a start must stop, asked under the lock that consumes the approval and opens the lease (pure): a request revoke
/// remembered for it (its reason), or its request no longer `starting` with its approval (W3R-N1), because a `grant`,
/// `technician` or `all` revoke, a revoked decision, or anything else ended it meanwhile. `request` is the request's
/// state and whether it still holds its approval, `None` when it is gone. The start runs from its own copy of the
/// request, so this is where it learns of either.
pub fn start_stopped(
    revoked: &HashMap<String, String>,
    local_id: &str,
    request: Option<(RequestState, bool)>,
) -> Option<StartStop> {
    if let Some(why) = revoked.get(local_id) {
        return Some(StartStop::Revoked(why.clone()));
    }
    match request {
        Some((RequestState::Starting, true)) => None,
        _ => Some(StartStop::EndedMeanwhile),
    }
}

/// Why [`start_stopped`] stops a start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartStop {
    /// A request revoke was remembered for it: the revoke's reason.
    Revoked(String),
    /// Something else ended the request meanwhile (W3R-N1). The request keeps the state that ended it.
    EndedMeanwhile,
}

/// The start's error for a stop at the locked check. "Ended meanwhile" has its own text, which
/// [`failed_start_end`] recognizes.
fn stop_error(stop: StartStop) -> StartError {
    match stop {
        StartStop::Revoked(why) => (ReasonCode::PolicyDenied, why),
        StartStop::EndedMeanwhile => (ReasonCode::PolicyDenied, ENDED_MEANWHILE.to_string()),
    }
}

const ENDED_MEANWHILE: &str = "The request was ended before it started.";

/// How a request whose start failed ends (pure, W3R2-L1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailedStart {
    /// It keeps its state: something else ended it before the start opened anything.
    Keep,
    /// `revoked`, with the reason of the request revoke remembered for it.
    Revoked(String),
    /// `failed`, with the start's own error.
    Failed,
}

/// How `run_authorized` ends a request whose start failed (pure, W3R2-L1). `message` is the start's error text,
/// `ended` whether the request is now in a final state (or gone), `revoked` the request revoke remembered for it.
/// Only a start stopped at its locked check because something else ended the request keeps that state: such a start
/// opened no lease, so nothing of its own touched the request. A start that failed after its lease opened was closed
/// by its own closure, which may have ended the request `access_closed`; that is replaced by `revoked` (a remembered
/// revoke) or `failed`, as before 9177fca. A revoke reason that reads like the "ended meanwhile" text keeps nothing
/// unless the request really did end.
pub fn failed_start_end(message: &str, ended: bool, revoked: Option<String>) -> FailedStart {
    if message == ENDED_MEANWHILE && ended {
        FailedStart::Keep
    } else if let Some(why) = revoked {
        FailedStart::Revoked(why)
    } else {
        FailedStart::Failed
    }
}

/// How the guard of a launch worker that panicked ends its request (pure), decided under the lock that ends it.
/// `closed`: the guard closed the lease the worker opened and left marked launching (no one else could: a close of a
/// launching lease only records itself for the worker, which is gone). `starting`: the request is still `starting`.
/// `revoked`: the request revoke remembered for it, taken under this same lock, so one that landed while the guard
/// closed the lease counts (W3R3-N1). After its own close the guard always ends the request, as `run_authorized` does
/// over its own closure's end (W3R3-N3); otherwise only a request still starting, since anything else that ended it
/// keeps its state. `None`: the request is left as it is.
pub fn panicked_start(closed: bool, starting: bool, revoked: Option<String>) -> Option<FailedStart> {
    (closed || starting).then_some(match revoked {
        Some(why) => FailedStart::Revoked(why),
        None => FailedStart::Failed,
    })
}

/// Whether the guard of a launch worker that panicked closes the worker's lease (pure): it is live and no closure is
/// marked on it, and either still marked launching (a close of it only records itself for the worker, which is gone)
/// or left `closing` by the launch's own close, which panicked after its mark and had the mark cleared (W3R4-N1;
/// `closing` with no mark comes only from that, W3R3-N2). Either way no one else would close it before its deadline.
pub fn left_by_panicked_launch(l: &Live) -> bool {
    l.is_live() && !l.closing && (l.launching || l.state == LeaseState::Closing)
}

/// A closure of this broker is in progress for the lease: `adopt_closures` leaves it to finish on its own.
fn closure_in_progress(l: &Live) -> bool {
    l.closing && l.state == LeaseState::Closing
}

/// A closure that panicked after it marked its lease (pure, W3R3-N2). The mark would leave the lease `closing` in
/// state `Closing`, the one state `adopt_closures` skips, so the supervisor's or the sweep's closure at the deadline
/// would be neither adopted nor reported until the broker restarts. The mark is cleared: that closure is adopted and
/// reported, and a later revoke runs the closure again (every step is idempotent). A lease the closure already ended
/// is left as it is. Returns whether the mark was cleared.
pub fn unmark_after_panic(l: &mut Live) -> bool {
    if !closure_in_progress(l) {
        return false;
    }
    l.closing = false;
    true
}

/// Clears the closing mark of a lease when its closure panics on this thread after marking it (W3R3-N2). Declared
/// before the lock that marks the lease, so on unwinding it runs after that lock and every later one were released.
struct UnmarkOnPanic<'a> {
    shared: &'a Shared,
    lease_id: &'a str,
    marked: bool,
}

impl Drop for UnmarkOnPanic<'_> {
    fn drop(&mut self) {
        if !self.marked || !std::thread::panicking() {
            return;
        }
        let mut core = self.shared.lock();
        if core.leases.get_mut(self.lease_id).is_some_and(unmark_after_panic) {
            log::error!(
                "the closure of lease {} stopped; the closure at its deadline will be adopted",
                self.lease_id
            );
        }
    }
}

/// Closes the lease a launch worker opened and left behind when it panicked (marked launching, or left `closing` by
/// its own close: `left_by_panicked_launch`): the verified closure, as the worker would have run it (`close_inner` from
/// the launch). A revoke asked for meanwhile gives its reason.
pub fn close_after_panic(shared: &Arc<Shared>, lease_id: &str) {
    step(
        shared,
        lease_id,
        Step::StartFailed {
            details: "the launch worker stopped".into(),
        },
    );
    close_inner(shared, lease_id, "the program could not be started", true);
}

/// `revoke` (contract 4.4, design 7.3).
pub fn revoke(shared: &Arc<Shared>, b: RevokeBody) {
    let reason = b
        .reason
        .as_deref()
        .map(util::clean_text)
        .unwrap_or_else(|| "access was revoked".into());
    let id_text = match &b.id {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    };
    let now = shared.now();
    let mut leases = Vec::new();
    {
        let mut core = shared.lock();
        let tech_id = b.id.as_ref().and_then(Value::as_i64);
        match b.scope.as_str() {
            "lease" => {
                // Journaled for a lease this broker knows, so a renewal or a release for it is refused, also after a
                // restart (W3D-L1, W3-H1). A lease with no record is journaled by `answer_no_record`.
                if let Some(id) = id_text.as_deref() {
                    let known = core.leases.contains_key(id) || core.journal.state().leases.contains_key(id);
                    if known {
                        journal_revoke(
                            &mut core,
                            Rec::RevokeLease {
                                lease_id: id.to_string(),
                                boot_id: now.boot_id.clone(),
                            },
                        );
                    }
                }
                leases.extend(id_text.clone());
            }
            "grant" => {
                if let Some(gid) = id_text.as_deref() {
                    // Journaled whether or not this broker has seen the grant (contract item 82): the server sends
                    // again a revoke that raced its grant frame, so the revoke can come first, and the grant check
                    // (`is_revoked`) refuses the frame when it arrives, also after a restart, for this boot, which
                    // every grant is bound to. A revoke the journal cannot write is kept in the journal's in-memory
                    // state, where the grant check reads it, and written first when the journal recovers; while the
                    // journal is unavailable no grant is redeemed anyway (W3V2-L7). A broker that stops before then
                    // loses it, and the server's resend of every unexpired revoke after `register` brings it back. A
                    // revoke already recorded is accepted again without a new record.
                    journal_revoke(
                        &mut core,
                        Rec::RevokeGrant {
                            grant_id: gid.to_string(),
                            boot_id: now.boot_id.clone(),
                        },
                    );
                    leases.extend(
                        core.leases
                            .values()
                            .filter(|l| l.grant_id.as_deref() == Some(gid))
                            .map(|l| l.lease_id.clone()),
                    );
                    let pending: Vec<String> = core
                        .requests
                        .values()
                        .filter(
                            |r| matches!(&r.authorization, Some(Authorization::Server(c)) if c.grant.grant_id == gid),
                        )
                        .map(|r| r.local_id.clone())
                        .collect();
                    for p in pending {
                        shared.finish_request(
                            &mut core,
                            &p,
                            RequestState::Canceled,
                            Some(ReasonCode::PolicyDenied),
                            &reason,
                        );
                    }
                }
            }
            "request" => {
                let matches: Vec<String> = core
                    .requests
                    .values()
                    .filter(|r| {
                        Some(r.local_id.clone()) == id_text || r.server_request_id.map(|n| n.to_string()) == id_text
                    })
                    .map(|r| r.local_id.clone())
                    .collect();
                for local in matches {
                    let r = &core.requests[&local];
                    match request_revoke_action(r.state, r.is_pending()) {
                        RequestRevoke::Cancel => shared.finish_request(
                            &mut core,
                            &local,
                            RequestState::Canceled,
                            Some(ReasonCode::PolicyDenied),
                            &reason,
                        ),
                        action => {
                            // A request starting has no lease until its start opens one under the lock: remembered,
                            // so the start refuses it there, or ends as revoked when the lease it opened is closed.
                            if action == RequestRevoke::Remember {
                                let c: &mut Core = &mut core;
                                remember_revoked_start(&mut c.revoked_starts, &local, &reason, |id| {
                                    c.requests.get(id).is_some_and(|r| {
                                        matches!(r.state, RequestState::Starting | RequestState::Closing)
                                    })
                                });
                            }
                            leases.extend(
                                core.leases
                                    .values()
                                    .filter(|l| l.local_id.as_deref() == Some(local.as_str()))
                                    .map(|l| l.lease_id.clone()),
                            );
                        }
                    }
                }
                // Leases that name the request directly, also when the request is not in `core.requests` (a native
                // lease's request lives in the native registry; W3R-N2). Duplicates are removed below.
                if let Some(id) = id_text.as_deref() {
                    leases.extend(
                        core.leases
                            .values()
                            .filter(|l| l.local_id.as_deref() == Some(id))
                            .map(|l| l.lease_id.clone()),
                    );
                }
            }
            "technician" => {
                if let Some(t) = tech_id {
                    leases.extend(
                        core.leases
                            .values()
                            .filter(|l| l.technician.as_ref().is_some_and(|x| x.id == t))
                            .map(|l| l.lease_id.clone()),
                    );
                    let pending: Vec<String> = core
                        .requests
                        .values()
                        .filter(|r| matches!(&r.authorization, Some(Authorization::Server(c)) if c.grant.technician.as_ref().is_some_and(|x| x.id == t)))
                        .map(|r| r.local_id.clone())
                        .collect();
                    for p in pending {
                        shared.finish_request(
                            &mut core,
                            &p,
                            RequestState::Canceled,
                            Some(ReasonCode::OutsideTechnicianScope),
                            &reason,
                        );
                    }
                    super::login::invalidate_all(&mut core);
                }
            }
            "all" => {
                leases.extend(core.leases.values().filter(|l| l.is_live()).map(|l| l.lease_id.clone()));
                let pending: Vec<String> = core
                    .requests
                    .values()
                    .filter(|r| r.authorization.is_some())
                    .map(|r| r.local_id.clone())
                    .collect();
                for p in pending {
                    shared.finish_request(
                        &mut core,
                        &p,
                        RequestState::Canceled,
                        Some(ReasonCode::PolicyDenied),
                        &reason,
                    );
                }
                super::login::invalidate_all(&mut core);
            }
            other => log::warn!(
                "an unknown revocation scope was ignored: {}",
                util::clean_text_max(other, 40)
            ),
        }
        // Leases of this scope that only the journal still knows (closed by the supervisor or the sweep, or by an
        // earlier broker).
        let journal_only: Vec<String> = core
            .journal
            .state()
            .leases
            .values()
            .filter(|v| !core.leases.contains_key(&v.open.lease_id))
            .filter(|v| match b.scope.as_str() {
                "lease" => id_text.as_deref() == Some(v.open.lease_id.as_str()),
                "grant" => id_text.is_some() && v.open.grant_id == id_text,
                "request" => id_text.is_some() && v.open.local_id == id_text,
                _ => false,
            })
            .map(|v| v.open.lease_id.clone())
            .collect();
        leases.extend(journal_only);
        // A lease neither memory nor the journal knows (contract 4.3: its journal was lost).
        let no_record = id_text.clone().filter(|id| {
            b.scope == "lease"
                && util::is_uuid(id)
                && !core.leases.contains_key(id)
                && !core.journal.state().leases.contains_key(id)
        });
        if let Some(id) = no_record {
            answer_no_record(shared, &mut core, id);
        }
        // Child launches of a revoked Technician Mode lease go with it.
        let children: Vec<String> = core
            .leases
            .values()
            .filter(|l| l.parent.as_ref().is_some_and(|p| leases.contains(p)))
            .map(|l| l.lease_id.clone())
            .collect();
        leases.extend(children);
        shared.report_event(
            &mut core,
            "revocation_received",
            "info",
            "A revocation was received.",
            json!({"scope": b.scope, "urgent": b.urgent}),
        );
        // Already closed: the server hears the closure again, so a revoke always settles.
        leases.sort();
        leases.dedup();
        // A prepared native lease is withdrawn under this lock, before `request_close` runs: no release passes in
        // between (W3-H1).
        for id in &leases {
            super::sidlease::withdraw(&mut core, id, &reason);
        }
        answer_settled(shared, &mut core, &leases);
    }
    for id in leases {
        request_close(shared, &id, &reason, b.urgent);
    }
}

/// The short `lease` envelope for a revoked lease the broker has no record of (contract 4.3): the lease ID, the state
/// `closure_unverified`, `no_record`, and the details. It names nothing else, since the broker knows nothing else of
/// the lease, and the server reads this form before the full lease report.
pub fn no_record_body(lease_id: &str, details: &[String]) -> Value {
    json!({
        "lease_id": lease_id,
        "state": "closure_unverified",
        "no_record": true,
        "details": details,
    })
}

/// Journals a revoke ([`crate::journal::Journal::append_revoke`]): one the journal cannot write still refuses from
/// memory and is written when the journal recovers (W3V2-L7). The failure is logged, never dropped.
fn journal_revoke(core: &mut Core, rec: Rec) {
    let what = match &rec {
        Rec::RevokeGrant { grant_id, .. } => format!("grant {}", util::clean_text_max(grant_id, 64)),
        Rec::RevokeLease { lease_id, .. } => format!("lease {}", util::clean_text_max(lease_id, 64)),
        _ => "record".into(),
    };
    if let Err(e) = core.journal.append_revoke(rec) {
        log::error!(
            "the revoke of {what} could not be journaled; it refuses from memory until the journal takes it: {e}"
        );
    }
}

/// Most lease IDs waiting for a `no_record` answer; a revoke beyond that is answered when the server sends it again.
pub const NO_RECORD_QUEUE: usize = 32;

/// The note (`Core::notes_reported`) that a lease's `no_record` answer went out this run.
pub fn no_record_note(lease_id: &str) -> String {
    format!("{NO_RECORD_NOTE}{lease_id}")
}

const NO_RECORD_NOTE: &str = "no_record|";

/// Whether a revoke of a lease with no record gets its answer now (pure): not answered yet (the note), and not waiting
/// in the queue already.
pub fn no_record_due(notes: &HashSet<String>, queue: &[String], lease_id: &str) -> bool {
    !notes.contains(&no_record_note(lease_id)) && !queue.iter().any(|q| q == lease_id)
}

/// The stored key status changed to `approved` (pure, W1T3d3-L1): the `no_record` answers given so far are forgotten,
/// so the next revoke of each gets a fresh one. The server acknowledges and drops a held key's lease reports, and a
/// broker reinstalled over a lost journal is the usual held key: the old installation's lease revokes reach it, its
/// answers were dropped, and the server sends those revokes again at the `register` that follows the acceptance and at
/// every connect. Without this the lease stayed open on the server, and its "check for a leftover administrator"
/// notice missing, until the broker restarted. An answer given while the key was already approved may go out once
/// more; the server settles a lease once. Returns whether any answer was forgotten.
pub fn forget_held_answers(notes: &mut HashSet<String>, before: KeyStatus, now: KeyStatus) -> bool {
    if before == KeyStatus::Approved || now != KeyStatus::Approved {
        return false;
    }
    let count = notes.len();
    notes.retain(|n| !n.starts_with(NO_RECORD_NOTE));
    notes.len() != count
}

/// Answers a revoke of a lease with no record (contract 4.3). The lease ID is journaled as revoked first, so a grant
/// naming it is refused from now on (this boot). One worker answers the queue: one sweep for orphaned temporary
/// accounts covers every ID waiting, then the short envelope ([`no_record_body`]) goes out for each, once per lease
/// and broker run (again only when it could not be stored, or after the key is approved: [`forget_held_answers`]).
fn answer_no_record(shared: &Arc<Shared>, core: &mut Core, lease_id: String) {
    let boot_id = shared.now().boot_id;
    journal_revoke(
        core,
        Rec::RevokeLease {
            lease_id: lease_id.clone(),
            boot_id,
        },
    );
    if !no_record_due(&core.notes_reported, &core.no_record_queue, &lease_id) {
        return;
    }
    if core.no_record_queue.len() >= NO_RECORD_QUEUE {
        log::warn!("a revoke of lease {lease_id} (no record here) waits for the server to send it again");
        return;
    }
    log::info!("a revoke names lease {lease_id}, which has no record here; sweeping for orphaned accounts");
    core.no_record_queue.push(lease_id);
    if core.no_record_worker {
        return;
    }
    core.no_record_worker = true;
    let s = shared.clone();
    let started = std::thread::Builder::new()
        .name("no-record".into())
        .spawn(move || no_record_worker(&s));
    if started.is_err() {
        core.no_record_worker = false;
    }
}

fn no_record_worker(shared: &Arc<Shared>) {
    loop {
        let ids = {
            let mut core = shared.lock();
            if core.no_record_queue.is_empty() {
                core.no_record_worker = false;
                return;
            }
            std::mem::take(&mut core.no_record_queue)
        };
        // One sweep for all of them.
        let swept = crate::supervisor::orphans(&shared.paths, &shared.now());
        let users = sys::accounts::list().unwrap_or_default();
        let mut core = shared.lock();
        core.journal.refresh_cleanup();
        for lease_id in ids {
            let mut details = vec!["the device has no record of this lease (its journal was lost)".to_string()];
            details.push(match &swept {
                Ok(()) => "the sweep for orphaned temporary accounts ran".into(),
                Err(e) => format!("the sweep for orphaned temporary accounts failed: {e:#}"),
            });
            // An account the sweep could not prove to be this lease's is left alone, and named here.
            for u in users
                .iter()
                .filter(|u| cleanup::lease_of_comment(&u.comment) == Some(lease_id.as_str()))
            {
                details.push(format!(
                    "an account with this lease's comment is still there: {}",
                    util::clean_text_max(&u.name, 64)
                ));
            }
            if shared.emit(&mut core, up::LEASE, no_record_body(&lease_id, &details)) {
                core.notes_reported.insert(no_record_note(&lease_id));
            }
        }
    }
}

/// `renewal` grant: a new deadline for a live lease, within the policy's cumulative maximum.
/// Whether a renewal grant fits its lease (section 11.5; contract update 5fe8fd1, item 10). A native lease renews under
/// the app lease rules (`elevated_app`, `app_max_s`) while its workload has not ended; a renewal moves only the
/// deadline and the account's backstops, never enables the account or releases a credential, and needs no prompt.
/// A native lease with no exchange on record is never renewed (fail closed).
pub fn renewable(
    kind: LeaseKind,
    privilege_mode: &str,
    workload: Option<kajigger_jit_common::states::WorkloadState>,
) -> bool {
    use kajigger_jit_common::states::WorkloadState as W;
    match kind {
        LeaseKind::App => privilege_mode == "elevated_app",
        LeaseKind::Techmode => privilege_mode == "technician_mode",
        LeaseKind::Login => privilege_mode == "technician_login",
        LeaseKind::Native => {
            privilege_mode == "elevated_app"
                && workload.is_some_and(|w| !matches!(w, W::Ended | W::NoProcess | W::Terminated))
        }
    }
}

pub fn on_renewal(shared: &Arc<Shared>, c: Checked) {
    let now = shared.now();
    let g = &c.grant;
    let Some(lease_id) = g.lease_id.clone() else { return };
    let mut core = shared.lock();
    let Some(policy) = core.policy.clone() else { return };
    let Some(l) = core
        .leases
        .get(&lease_id)
        .filter(|l| l.state == LeaseState::Active && !l.closing && !l.close_asked)
    else {
        shared.report_event(
            &mut core,
            "grant_refused",
            "warning",
            "A renewal arrived for a lease that is not active or that is asked to close.",
            json!({"lease_id": lease_id}),
        );
        return;
    };
    let workload = core
        .journal
        .state()
        .leases
        .get(&lease_id)
        .and_then(|j| j.exchange.as_ref())
        .map(|x| x.workload);
    let mode_ok = renewable(l.kind, &g.privilege_mode, workload);
    let requester_ok = g
        .requester
        .as_ref()
        .is_none_or(|r| l.requester_sid.as_deref().is_none_or(|s| s == r.sid));
    let secs = match grant::execution_seconds(&c, &policy) {
        Ok(s) if mode_ok && requester_ok => s,
        _ => {
            shared.report_event(
                &mut core,
                "grant_refused",
                "warning",
                "A renewal did not match its lease.",
                json!({"lease_id": lease_id}),
            );
            return;
        }
    };
    let target = c.issued_at.saturating_add(secs as i64);
    let new = Deadline::from_wall(target, &now, Some(secs));
    let total = (new.wall - l.opened.wall).max(0) as u64;
    let max = grant::max_seconds(g.kind, &g.privilege_mode, &policy).max(l.max_total_s);
    if total > max || new.wall <= l.deadline.wall {
        shared.report_event(
            &mut core,
            "grant_refused",
            "warning",
            "A renewal would exceed the maximum or end earlier.",
            json!({"lease_id": lease_id}),
        );
        return;
    }
    // A lease with an account: its expiration and its one-shot backstop move first; if either cannot, the
    // renewal is refused (the backstops must never end before the lease).
    if let Some(name) = l.account.as_ref().map(|a| a.name.clone()) {
        let hard = new.plus(l.grace_s);
        let moved = sys::accounts::set_expiration(&name, hard.wall + 300)
            .and_then(|_| sys::tasks::create_lease_task(&lease_id, hard.wall + 120, &shared.paths.broker_exe()));
        if let Err(e) = moved {
            shared.report_event(
                &mut core,
                "grant_refused",
                "warning",
                &format!("A renewal was refused: the account's backstops could not be moved ({e})."),
                json!({"lease_id": lease_id}),
            );
            return;
        }
    }
    let l = core.leases.get(&lease_id).expect("present");
    let consumed = Consumed {
        grant_id: g.grant_id.clone(),
        nonce: g.nonce.clone(),
        grant_type: "renewal".into(),
        local_id: l.local_id.clone(),
        lease_id: Some(lease_id.clone()),
        boot_id: now.boot_id.clone(),
        at_wall: now.wall,
        // The grant's own (a renewal names none), never the lease's.
        attempt_id: g.attempt_id.clone(),
        slot_id: g.slot_id.clone(),
    };
    if core.journal.append(Rec::Consume(consumed)).is_err()
        || core
            .journal
            .append(Rec::LeaseDeadline {
                lease_id: lease_id.clone(),
                deadline: new.clone(),
            })
            .is_err()
    {
        return;
    }
    let (session, old) = {
        let l = core.leases.get_mut(&lease_id).expect("present");
        let old = std::mem::replace(&mut l.deadline, new.clone());
        l.warned.clear();
        (l.session_id, old)
    };
    log::info!(
        "lease {lease_id}: renewal {} applied, deadline {} -> {}",
        g.grant_id,
        old.wall_text(),
        new.wall_text()
    );
    for tm in core.techmode.values_mut() {
        if tm.lease_id.as_deref() == Some(lease_id.as_str()) {
            tm.deadline = Some(new.clone());
        }
    }
    super::techmode::renewed(shared, &mut core, &lease_id);
    let owner = core.leases.get(&lease_id).and_then(|l| l.owner());
    ui::notice(
        shared,
        &mut core,
        session,
        owner,
        &format!("Administrator access was extended until {}.", new.wall_text()),
    );
    emit_lease(shared, &mut core, &lease_id);
}

/// The kind a task is evaluated as when it starts: the kind its decision was evaluated as (`ui::decide` for a task),
/// so a palette task is covered only by `techmode_launch` rules at both (decision 87).
pub(crate) fn task_start_kind(req: ReqKind) -> EvalKind {
    ui::eval_kind(req, EvalKind::Task)
}

#[cfg(test)]
mod tests {
    /// Lab 0.1.29 (leases 771cf346 and 39; Fable's W5E-L2, N2 and W5F-L1): every closure records the end of a native
    /// lease's work that was seen and not on record as ended: `ended` only when a first pass found nothing left to end
    /// in the same boot, else `terminated` (this pass ended it, an earlier pass did, or the restart did). Work already
    /// ended, never seen, or left running by a failed `processes_ended` is left as it is on record.
    #[test]
    fn a_closure_records_the_end_of_native_work_it_found() {
        use crate::cleanup::{access_check, workload_end_step, CheckResult, Outcome, PROCESSES_ENDED};
        use crate::journal::{ExchangeView, Step};
        use kajigger_jit_common::states::{ExchangeState, WorkloadState as W};
        let outcome = |result, ended_work| Outcome {
            checks: vec![access_check(PROCESSES_ENDED, result, None)],
            ended_work,
            ..Outcome::default()
        };
        let view = |state, workload| {
            let mut v = view_with(&[]);
            let mut x = ExchangeView::new("g1", 1_000);
            x.state = state;
            x.workload = workload;
            v.exchange = Some(x);
            v
        };
        let end = |v: &crate::journal::LeaseView, boot: &str, o: &Outcome| match workload_end_step(v, boot, true, o) {
            Some(Step::Workload { state, reason: None }) => Some(state),
            None => None,
            other => panic!("{other:?}"),
        };
        let running = view(ExchangeState::Started, W::Running);
        let killed = outcome(CheckResult::Pass, true);
        let nothing_left = outcome(CheckResult::Pass, false);
        assert_eq!(end(&running, "b", &killed), Some(W::Terminated));
        assert_eq!(
            end(&running, "b", &nothing_left),
            Some(W::Ended),
            "it ended on its own just before"
        );
        assert_eq!(
            end(&running, "b2", &nothing_left),
            Some(W::Terminated),
            "the restart ended it"
        );
        // W5F-L1: a retry after a pass whose `processes_ended` failed (the first pass ended the work), or a closure an
        // earlier broker began, never says the work finished.
        let retry = |v: &crate::journal::LeaseView| workload_end_step(v, "b", !v.closure_begun(), &nothing_left);
        let mut after_failed = running.clone();
        after_failed.closing = Some("the deadline passed".into());
        after_failed.closed = Some(false);
        let mut begun = running.clone();
        begun.closing = Some("the deadline passed".into());
        for v in [&after_failed, &begun] {
            assert!(matches!(
                retry(v),
                Some(Step::Workload {
                    state: W::Terminated,
                    reason: None
                })
            ));
        }
        assert!(!running.closure_begun(), "a first pass");
        assert_eq!(end(&running, "b", &outcome(CheckResult::Fail, true)), None, "not ended");
        assert_eq!(end(&running, "b", &outcome(CheckResult::Unknown, false)), None);
        assert_eq!(end(&running, "b", &Outcome::default()), None, "no check made");
        let started = view(ExchangeState::Started, W::NotStarted);
        assert_eq!(end(&started, "b", &killed), Some(W::Terminated));
        for done in [W::Ended, W::NoProcess, W::Terminated] {
            assert_eq!(end(&view(ExchangeState::Started, done), "b", &killed), None, "{done:?}");
        }
        for unseen in [
            ExchangeState::Released,
            ExchangeState::Authenticated,
            ExchangeState::Failed,
        ] {
            assert_eq!(end(&view(unseen, W::NotStarted), "b", &killed), None, "{unseen:?}");
        }
        assert_eq!(end(&view_with(&[]), "b", &killed), None, "not a native lease");
    }

    /// WS1's race: a request revoke at each point of the start sequence ends the request or its lease. Before 9290cc5, a
    /// revoke that came while the request was `starting` and before its lease existed ended nothing, and the lease
    /// opened a moment later ran to its own deadline.
    #[test]
    fn a_request_revoke_at_any_point_of_the_start_ends_it() {
        use super::{remember_revoked_start, request_revoke_action, start_stopped, RequestRevoke, StartStop};
        use kajigger_jit_common::ui::RequestState;
        use std::collections::HashMap;

        let at = |state: RequestState| {
            let r = super::super::runnow::tests::approved();
            let r = super::Request { state, ..r };
            request_revoke_action(r.state, r.is_pending())
        };
        // The request as the start's locked check reads it: still starting, with its approval.
        let starting = Some((RequestState::Starting, true));

        // 1. Approved, before `run_authorized` takes the lock: canceled; the start then finds it no longer approved.
        assert_eq!(at(RequestState::Approved), RequestRevoke::Cancel);
        // 2. Starting, the file checked again and scanned outside the lock (a task: before `run_task` takes the lock):
        //    no lease yet. Remembered; the locked check before consumption refuses it.
        assert_eq!(at(RequestState::Starting), RequestRevoke::Remember);
        let mut revoked = HashMap::new();
        assert_eq!(
            start_stopped(&revoked, "r-1", starting),
            None,
            "nothing remembered: the start goes on"
        );
        remember_revoked_start(&mut revoked, "r-1", "revoked by IT", |_| true);
        assert_eq!(
            start_stopped(&revoked, "r-1", starting),
            Some(StartStop::Revoked("revoked by IT".into()))
        );
        assert_eq!(start_stopped(&revoked, "r-2", starting), None, "another request starts");
        // 3. Starting, the lease open and the account or process being created: the same answer, so the lease is closed
        //    (the start stops at its next close check) and the request ends revoked rather than failed.
        // 4. Active, or any later state: its leases are closed.
        for s in [
            RequestState::Active,
            RequestState::Closing,
            RequestState::AccessClosed,
            RequestState::Failed,
        ] {
            assert_eq!(at(s), RequestRevoke::CloseLeases, "{s:?}");
        }
        // Not started at all: canceled.
        for s in [
            RequestState::Captured,
            RequestState::Evaluating,
            RequestState::AwaitingApproval,
            RequestState::AwaitingConfirmation,
        ] {
            assert_eq!(at(s), RequestRevoke::Cancel, "{s:?}");
        }
    }

    /// W3R-L1: a start can take longer than `pending_lifetime_s` (as low as 60 s): a scan of up to 120 s, or a device
    /// asleep during it. A revoke remembered early in such a start still refuses it at the locked check, because an
    /// entry has no clock: it stands while its request is starting. It goes when the next revoke is remembered and its
    /// request no longer starts, or when the start takes it out.
    #[test]
    fn a_revoke_remembered_during_a_long_start_still_refuses_it() {
        use super::{remember_revoked_start, start_stopped, StartStop};
        use kajigger_jit_common::ui::RequestState;
        use std::collections::HashMap;

        let starting = Some((RequestState::Starting, true));
        let mut revoked = HashMap::new();
        // Marked starting; the scan begins. The revoke comes 5 s in, with `pending_lifetime_s` at its minimum (60 s).
        remember_revoked_start(&mut revoked, "r-1", "revoked by IT", |_| true);
        // The scan takes its full 120 s and the device sleeps an hour before the check: nothing here reads a clock.
        assert_eq!(
            start_stopped(&revoked, "r-1", starting),
            Some(StartStop::Revoked("revoked by IT".into()))
        );

        // Another revoke, for r-2: r-1 is kept while its request still starts, and dropped once it does not.
        remember_revoked_start(&mut revoked, "r-2", "again", |id| id == "r-1" || id == "r-2");
        assert!(revoked.contains_key("r-1"));
        remember_revoked_start(&mut revoked, "r-3", "once more", |id| id != "r-1");
        assert!(!revoked.contains_key("r-1"));
        assert_eq!(
            start_stopped(&revoked, "r-2", starting),
            Some(StartStop::Revoked("again".into()))
        );
        assert_eq!(
            start_stopped(&revoked, "r-3", starting),
            Some(StartStop::Revoked("once more".into()))
        );
    }

    /// W3R-N1: the start runs from its own copy of the request, so the locked check also stops it when anything ended
    /// the request meanwhile (a `grant`, `technician` or `all` revoke, a revoked decision), whatever the server's frame
    /// order.
    #[test]
    fn a_start_stops_when_its_request_was_ended_meanwhile() {
        use super::{start_stopped, StartStop};
        use kajigger_jit_common::ui::RequestState;
        use std::collections::HashMap;

        let none = HashMap::new();
        assert_eq!(start_stopped(&none, "r-1", Some((RequestState::Starting, true))), None);
        for ended in [
            Some((RequestState::Canceled, false)),
            Some((RequestState::Revoked, false)),
            Some((RequestState::Failed, false)),
            // Still marked starting, but its approval was taken.
            Some((RequestState::Starting, false)),
            // Gone.
            None,
        ] {
            assert_eq!(
                start_stopped(&none, "r-1", ended),
                Some(StartStop::EndedMeanwhile),
                "{ended:?}"
            );
        }
    }

    /// W3R2-L1: a failed start ends by what stopped it. Only a start stopped at its locked check because something else
    /// ended the request keeps that state; the start's own closure of a lease it opened (which can end the request
    /// `access_closed`) is replaced by `failed`, or by `revoked` with the reason of a request revoke remembered for it.
    #[test]
    fn a_failed_start_ends_by_what_stopped_it() {
        use super::{failed_start_end, start_stopped, stop_error, FailedStart};
        use kajigger_jit_common::ui::RequestState;
        use std::collections::HashMap;

        // `launch_app`'s errors after its lease opened, once `close_inner` closed the lease.
        let launch_failed = "The program could not be started with administrator rights.";
        let closed_while_starting = "Administrator access was ended before the program started.";

        // 1. The launch failed after the lease opened; the closure ended the request `access_closed`: it ends failed.
        assert_eq!(failed_start_end(launch_failed, true, None), FailedStart::Failed);
        // The closure could not be verified (`closure_unverified` is not final): the same.
        assert_eq!(failed_start_end(launch_failed, false, None), FailedStart::Failed);
        // 2. A request revoke after the lease opened: the lease was closed, the start stopped at its close check, and
        //    the request ends revoked with the revoke's reason, not `access_closed`.
        assert_eq!(
            failed_start_end(closed_while_starting, true, Some("revoked by IT".into())),
            FailedStart::Revoked("revoked by IT".into())
        );
        // A request revoke before the lease opened, refused at the locked check: revoked too.
        let mut revoked = HashMap::new();
        revoked.insert("r-1".to_string(), "revoked by IT".to_string());
        let starting = Some((RequestState::Starting, true));
        let (_, message) = stop_error(start_stopped(&revoked, "r-1", starting).unwrap());
        assert_eq!(
            failed_start_end(&message, false, Some("revoked by IT".into())),
            FailedStart::Revoked("revoked by IT".into())
        );
        // 3. Another actor ended the request (a `grant` revoke: `canceled`); the locked check stopped the start before
        //    it opened anything: the request keeps that state.
        let none = HashMap::new();
        let (_, message) = stop_error(start_stopped(&none, "r-1", Some((RequestState::Canceled, false))).unwrap());
        assert_eq!(failed_start_end(&message, true, None), FailedStart::Keep);
        // A revoke reason that reads like that text keeps nothing while the request has not ended.
        assert_eq!(
            failed_start_end(&message, false, Some(message.clone())),
            FailedStart::Revoked(message.clone())
        );
    }

    /// The guard of a launch worker that panicked closes a lease it opened and left marked launching (no one else can
    /// close it), and decides the request's end under the lock that ends it. After its own close it always ends the
    /// request, `revoked` with a request revoke remembered by then (W3R3-N1: also one that landed while it closed) or
    /// `failed` (W3R3-N3: also when the request had left `starting`, as `run_authorized` does over its own closure's
    /// end). Without a close, only a request still starting is ended; one something else ended keeps its state.
    #[test]
    fn a_panicked_launch_worker_closes_the_lease_it_opened() {
        use super::{panicked_start, FailedStart};

        // Panicked after opening the lease: the guard closed it. The closure set the request `closing`, then
        // `access_closed`; the guard's end replaces that.
        assert_eq!(panicked_start(true, false, None), Some(FailedStart::Failed));
        assert_eq!(
            panicked_start(true, false, Some("revoked by IT".into())),
            Some(FailedStart::Revoked("revoked by IT".into()))
        );
        // The closure could not be verified (`closure_unverified`, not final), or did not get to the request.
        assert_eq!(panicked_start(true, true, None), Some(FailedStart::Failed));
        // Panicked before opening it: the request is still starting.
        assert_eq!(panicked_start(false, true, None), Some(FailedStart::Failed));
        assert_eq!(
            panicked_start(false, true, Some("revoked by IT".into())),
            Some(FailedStart::Revoked("revoked by IT".into()))
        );
        // No lease to close and the request no longer starting: something else ended it, and it keeps that state.
        assert_eq!(panicked_start(false, false, None), None);
        assert_eq!(panicked_start(false, false, Some("revoked by IT".into())), None);

        // W3R4-N1: the launch's own close panicked after its mark. The mark was cleared and the request left `closing`.
        // The guard takes that lease, closes it again and ends the request.
        assert_eq!(panicked_start(true, false, None), Some(FailedStart::Failed));
        assert_eq!(
            panicked_start(true, false, Some("revoked by IT".into())),
            Some(FailedStart::Revoked("revoked by IT".into()))
        );
    }

    /// Which lease the guard of a panicked launch worker closes (W3R4-N1): one still launching, or one the launch's own
    /// close left `closing` with its mark cleared after a panic. Never one a closure is marked on (it finishes on its
    /// own), and never one that ended or is running normally.
    #[test]
    fn the_guard_closes_a_lease_the_launch_left_behind() {
        use super::super::model::{LeaseState, Live};
        use super::left_by_panicked_launch;
        use crate::journal::LeaseKind;
        let now = crate::clock::Now {
            wall: 1_800_000_000,
            interrupt_ms: 1_000,
            boot_id: "b".into(),
        };
        let deadline = crate::clock::Deadline::after(&now, 600);
        let mut l = Live::new("L1", LeaseKind::App, 2, deadline, 60, now);

        // Opened by the worker, still launching.
        l.launching = true;
        assert!(left_by_panicked_launch(&l));
        // The launch's own close marked it (launching cleared, state `closing`), then panicked: the mark was cleared.
        l.launching = false;
        l.state = LeaseState::Closing;
        assert!(left_by_panicked_launch(&l));
        // A closure is marked on it: it finishes on its own.
        l.closing = true;
        assert!(!left_by_panicked_launch(&l));
        l.closing = false;
        // Started normally (`active`, not launching), or still `starting` with no worker on it.
        for state in [LeaseState::Active, LeaseState::Starting] {
            l.state = state;
            assert!(!left_by_panicked_launch(&l), "{state:?}");
        }
        // Ended.
        for state in [LeaseState::AccessClosed, LeaseState::ClosureUnverified] {
            l.state = state;
            l.launching = true;
            assert!(!left_by_panicked_launch(&l), "{state:?}");
        }
    }

    /// W3R3-N2: a closure that panics after it marked its lease clears the mark, so `adopt_closures` adopts and
    /// reports the closure the supervisor or the sweep runs at the deadline (a lease marked closing in state `Closing`
    /// is skipped as a closure in progress). A lease the closure already ended, or one never marked, is left alone.
    #[test]
    fn a_closure_that_panicked_leaves_its_lease_to_be_adopted() {
        use super::super::model::{LeaseState, Live};
        use super::{closure_in_progress, unmark_after_panic};
        use crate::journal::LeaseKind;
        let now = crate::clock::Now {
            wall: 1_800_000_000,
            interrupt_ms: 1_000,
            boot_id: "b".into(),
        };
        let deadline = crate::clock::Deadline::after(&now, 600);
        let mut l = Live::new("L1", LeaseKind::App, 2, deadline, 60, now);

        // Marked by `close_inner`, then the closure panicked.
        l.closing = true;
        l.state = LeaseState::Closing;
        assert!(closure_in_progress(&l), "adopt_closures would skip it");
        assert!(unmark_after_panic(&mut l));
        assert!(!closure_in_progress(&l) && l.is_live(), "adopt_closures takes it");
        assert!(!l.closing, "a later revoke closes it again");
        assert!(!unmark_after_panic(&mut l), "once");

        // The closure ended the lease before it panicked: nothing to adopt, nothing changed.
        for state in [LeaseState::AccessClosed, LeaseState::ClosureUnverified] {
            l.closing = true;
            l.state = state;
            assert!(!unmark_after_panic(&mut l), "{state:?}");
            assert!(l.closing);
        }
        // Never marked (the panic came before the mark): nothing changed.
        l.closing = false;
        l.state = LeaseState::Active;
        assert!(!unmark_after_panic(&mut l));
        assert_eq!(l.state, LeaseState::Active);
    }

    /// Decision 87 (W3V10-L1): a task starts under the kind its decision was evaluated as. A `task` rule approves
    /// neither the decision nor the start of a palette task, and a `techmode_launch` rule approves both.
    #[test]
    fn a_task_starts_under_the_kind_it_was_decided_as() {
        use super::super::model::ReqKind;
        use crate::policy::tests::{evaluate_task, now, task_rule_policy};
        use crate::policy::{Decision, EvalKind};
        let n = now();
        let task = task_rule_policy("task", serde_json::json!(["fixed_task"]));
        let palette = task_rule_policy("techmode_launch", serde_json::json!(["fixed_task"]));
        for req in [ReqKind::Task, ReqKind::TechmodeLaunch] {
            // `ui::new_task_request` decides a task with `EvalKind::Task` as the base.
            let decided = super::ui::eval_kind(req, EvalKind::Task);
            let started = super::task_start_kind(req);
            assert_eq!(started, decided, "{req:?}");
            for p in [&task, &palette] {
                assert_eq!(evaluate_task(p, started, &n), evaluate_task(p, decided, &n), "{req:?}");
            }
        }
        let start = |p, req| evaluate_task(p, super::task_start_kind(req), &n);
        assert!(matches!(start(&task, ReqKind::Task), Decision::Auto(a) if a.rule_id == "r-task"));
        assert_eq!(start(&task, ReqKind::TechmodeLaunch), Decision::Forward);
        assert!(
            matches!(start(&palette, ReqKind::TechmodeLaunch), Decision::Auto(a) if a.rule_id == "r-techmode_launch")
        );
        assert_eq!(start(&palette, ReqKind::Task), Decision::Forward);
    }

    #[test]
    fn passwords_never_need_json_escaping() {
        // The Credential Provider copies escaped JSON strings through a buffer it cannot wipe.
        for _ in 0..200 {
            let p = super::new_password().unwrap();
            assert!(p.len() >= 40);
            assert!(p.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '\\'));
            assert!(serde_json::to_string(p.as_str()).unwrap().len() == p.len() + 2);
        }
    }

    /// A journal view of an app lease with an account, with the given confirmed steps.
    fn view_with(done: &[&str]) -> crate::journal::LeaseView {
        let deadline = crate::clock::Deadline::after(
            &crate::clock::Now {
                wall: 1_800_000_000,
                interrupt_ms: 1_000,
                boot_id: "b".into(),
            },
            600,
        );
        let mut v: crate::journal::LeaseView = serde_json::from_value(serde_json::json!({
            "open": {
                "lease_id": "L1", "kind": "app", "deadline": deadline, "grace_s": 60, "opened_wall": 1_800_000_000i64,
                "account": {"name": "itkjjit_0a1b2c3d", "comment": "ITKJ JIT temporary account L1"},
            },
            "deadline": deadline,
            "account_sid": "S-1-5-21-1-2-3-1005",
        }))
        .unwrap();
        v.done = done.iter().map(|s| s.to_string()).collect();
        v
    }

    #[test]
    fn account_and_profile_are_reported_apart() {
        use super::V2LeaseState as S;
        let state = |s: S, done: &[&str]| super::account_and_profile_state(s, &view_with(done));
        // Access closed with the account disabled and not deleted yet: disposal, not an open account.
        assert_eq!(
            state(S::AccessClosed, &["account_disabled", "profile_loaded"]),
            ("disabled", "present")
        );
        assert_eq!(
            state(S::AccessClosed, &["account_deleted", "profile_deleted"]),
            ("deleted", "deleted")
        );
        // A closure that could not confirm the account was disabled says so.
        assert_eq!(state(S::ClosureUnverified, &[]), ("unknown", "none"));
        assert_eq!(state(S::Active, &["profile_loaded"]), ("enabled", "present"));
        assert_eq!(
            state(S::AccessClosed, &["account_deleted", "profile_at_restart"]),
            ("deleted", "pending_restart")
        );
        assert_eq!(
            state(
                S::AccessClosed,
                &["account_deleted", "profile_at_restart", "profile_deleted"]
            ),
            ("deleted", "deleted")
        );
        assert_eq!(
            state(S::Closing, &["account_disabled", "profile_loaded"]),
            ("disabled", "present")
        );
    }

    #[test]
    fn a_closed_lease_reports_access_and_disposal_apart() {
        use crate::cleanup::{access_check, CheckResult, Outcome};
        use crate::journal::Step;
        use crate::wire::v2::DisposalStep;
        let mut v = view_with(&["account_disabled", "profile_loaded"]);
        // A closure pass: every access check passed; the profile could not be deleted yet.
        let outcome = Outcome {
            checks: [
                crate::cleanup::PROCESSES_ENDED,
                crate::cleanup::SESSIONS_LOGGED_OFF,
                crate::cleanup::ACCOUNT_DISABLED,
                crate::cleanup::ADMIN_MEMBERSHIP_REMOVED,
                crate::cleanup::LOGON_RIGHTS_REMOVED,
            ]
            .iter()
            .map(|c| access_check(c, CheckResult::Pass, None))
            .chain([access_check(
                crate::cleanup::DESKTOP_ACCESS_REMOVED,
                CheckResult::NotApplicable,
                None,
            )])
            .collect(),
            disposal: vec![
                DisposalStep {
                    step: "account_deleted".into(),
                    result: "done".into(),
                    attempts: 1,
                    detail: None,
                },
                DisposalStep {
                    step: "profile_deleted".into(),
                    result: "failed".into(),
                    attempts: 1,
                    detail: Some("a file is in use".into()),
                },
            ],
            details: vec!["the account's profile was not deleted: a file is in use".into()],
            ..Default::default()
        };
        assert!(outcome.access_closed());
        for s in outcome.final_steps() {
            let _ = &s;
            if let Step::Disposal { steps } = &s {
                crate::cleanup::fold_disposal(&mut v.disposal, steps);
            }
            if let Step::Closed { verified, checks, .. } = &s {
                v.closed = Some(*verified);
                v.checks = checks.clone();
                v.closed_wall = Some(1_800_000_100);
            }
        }
        v.done.insert("account_deleted".into());
        let body = super::lease_body(&v, None, 1_800_000_200);
        assert_eq!(body.state, super::V2LeaseState::AccessClosed);
        assert_eq!(body.access.closed_at.as_deref(), Some("2027-01-15T08:01:40Z"));
        assert_eq!(body.access.checks.len(), 6);
        assert_eq!(body.disposal.state, kajigger_jit_common::states::DisposalState::Pending);
        assert_eq!(body.account.as_ref().unwrap().state, "deleted");
        assert_eq!(body.route, kajigger_jit_common::states::Route::ManagedLaunch);
        assert!(body.exchange.is_none() && body.workload.is_none());
        // The body is the contract 2 shape: every field written.
        let json = serde_json::to_value(&body).unwrap();
        for key in [
            "lease_id",
            "grant_id",
            "local_id",
            "attempt_id",
            "route",
            "kind",
            "state",
            "started_at",
            "deadline",
            "account",
            "logon_id",
            "process",
            "children",
            "parent_lease",
            "technician",
            "access",
            "disposal",
            "exchange",
            "workload",
            "no_record",
            "details",
        ] {
            assert!(json.get(key).is_some(), "{key}");
        }
    }

    #[test]
    fn technician_leases_close_after_presence_loss() {
        use super::presence_lost;
        use crate::journal::LeaseKind;
        use crate::wire::PresenceLossClose;
        let limits = PresenceLossClose::default();
        assert_eq!((limits.techmode, limits.login), (120, 0));
        let t = 1_000_000;
        // Technician Mode: 120 s without a connection, by interrupt time.
        assert!(!presence_lost(LeaseKind::Techmode, None, t + 999_000, &limits));
        assert!(!presence_lost(LeaseKind::Techmode, Some(t), t + 119_999, &limits));
        assert!(presence_lost(LeaseKind::Techmode, Some(t), t + 120_000, &limits));
        // QR sign-in: off by default (its hard deadline bounds it); on when the bundle sets it.
        assert!(!presence_lost(LeaseKind::Login, Some(t), t + 999_000, &limits));
        let on = PresenceLossClose { techmode: 0, login: 30 };
        assert!(presence_lost(LeaseKind::Login, Some(t), t + 30_000, &on));
        assert!(
            !presence_lost(LeaseKind::Techmode, Some(t), t + 999_000, &on),
            "0 turns it off"
        );
        // A user's own leases never close this way.
        assert!(!presence_lost(LeaseKind::App, Some(t), t + 999_000, &limits));
        assert!(!presence_lost(LeaseKind::Native, Some(t), t + 999_000, &limits));
    }

    #[test]
    fn native_leases_renew_under_app_rules_until_their_work_ends() {
        use super::renewable;
        use crate::journal::LeaseKind;
        use kajigger_jit_common::states::WorkloadState as W;
        // Every other kind renews only with its own privilege mode, whatever the workload.
        assert!(renewable(LeaseKind::App, "elevated_app", None));
        assert!(!renewable(LeaseKind::App, "technician_mode", None));
        assert!(renewable(LeaseKind::Techmode, "technician_mode", None));
        assert!(renewable(LeaseKind::Login, "technician_login", None));
        // A native lease renews as an app lease while its work has not ended.
        for w in [W::NotStarted, W::Running] {
            assert!(renewable(LeaseKind::Native, "elevated_app", Some(w)), "{w:?}");
            assert!(!renewable(LeaseKind::Native, "technician_mode", Some(w)), "{w:?}");
        }
        // Once the work ended, or no process is left (completion unknown), or it was terminated: refused.
        for w in [W::Ended, W::NoProcess, W::Terminated] {
            assert!(!renewable(LeaseKind::Native, "elevated_app", Some(w)), "{w:?}");
        }
        // No exchange on record: refused (fail closed).
        assert!(!renewable(LeaseKind::Native, "elevated_app", None));
    }

    #[test]
    fn only_active_open_leases_are_warned() {
        use super::super::model::{LeaseState, Live};
        use crate::journal::{LeaseKind, LeaseView};
        let now = crate::clock::Now {
            wall: 1_800_000_000,
            interrupt_ms: 1_000,
            boot_id: "b".into(),
        };
        let deadline = crate::clock::Deadline::after(&now, 600);
        let mut l = Live::new("L1", LeaseKind::App, 2, deadline.clone(), 60, now.clone());
        let view: LeaseView = serde_json::from_value(serde_json::json!({
            "open": {
                "lease_id": "L1", "kind": "app", "deadline": deadline, "grace_s": 60, "opened_wall": now.wall,
            },
            "deadline": deadline,
        }))
        .unwrap();
        l.state = LeaseState::Active;
        assert!(super::warnable(&l, Some(&view)));
        // No journal record (state rebuilt from nothing): never warned.
        assert!(!super::warnable(&l, None));
        // The journal shows it closing or closed (by the supervisor, or an earlier broker).
        let mut closing = view.clone();
        closing.closing = Some("revoked".into());
        assert!(!super::warnable(&l, Some(&closing)));
        let mut closed = view.clone();
        closed.closed = Some(true);
        assert!(!super::warnable(&l, Some(&closed)));
        // Not active in memory.
        for state in [
            LeaseState::Starting,
            LeaseState::Closing,
            LeaseState::AccessClosed,
            LeaseState::ClosureUnverified,
        ] {
            l.state = state;
            assert!(!super::warnable(&l, Some(&view)), "{state:?}");
        }
        l.state = LeaseState::Active;
        l.closing = true;
        assert!(!super::warnable(&l, Some(&view)));
        l.closing = false;
        l.close_requested = Some(("the time ran out".into(), true));
        assert!(!super::warnable(&l, Some(&view)));
    }

    #[test]
    fn warnings_are_never_stale() {
        use super::{due_warning, Warning};
        let warn = [300u64, 60];
        let none = |_: u64| false;
        // Normal course: 5 minutes, then 1 minute, then the grace notice.
        assert_eq!(
            due_warning(true, 300, 360, 3600, &warn, none),
            (Some(Warning::Minutes(5)), vec![300])
        );
        let sent5 = |w: u64| w == 300;
        assert_eq!(due_warning(true, 200, 260, 3600, &warn, sent5), (None, vec![]));
        assert_eq!(
            due_warning(true, 60, 120, 3600, &warn, sent5),
            (Some(Warning::Minutes(1)), vec![300, 60])
        );
        assert_eq!(
            due_warning(true, 0, 60, 3600, &warn, |w| w != 0),
            (Some(Warning::Grace(60)), vec![300, 60, 0])
        );
        assert_eq!(due_warning(true, 0, 59, 3600, &warn, |_| true).0, None);
        // A late look (after sleep): only the smallest reached warning, with the time really left; the larger one is
        // marked too, so it never follows.
        assert_eq!(
            due_warning(true, 30, 90, 3600, &warn, none),
            (Some(Warning::Minutes(1)), vec![300, 60])
        );
        // At the deadline with minute warnings never sent: just the grace notice, with the seconds really left.
        assert_eq!(
            due_warning(true, 0, 12, 3600, &warn, none),
            (Some(Warning::Grace(12)), vec![300, 60, 0])
        );
        // Hard end passed (it closes in this tick), or a lease that may not be warned: nothing at all.
        assert_eq!(due_warning(true, 0, 0, 3600, &warn, none), (None, vec![]));
        assert_eq!(due_warning(false, 30, 90, 3600, &warn, none), (None, vec![]));
        // A lease shorter than a warning never gets that one.
        assert_eq!(due_warning(true, 200, 260, 240, &warn, none), (None, vec![]));
        // Texts keep the prefix the UI looks for.
        for w in [Warning::Minutes(1), Warning::Minutes(5), Warning::Grace(60)] {
            assert!(w.text().starts_with("Administrator access ends"), "{}", w.text());
        }
        assert_eq!(Warning::Minutes(1).text(), "Administrator access ends in 1 minute.");
        assert_eq!(Warning::Minutes(5).text(), "Administrator access ends in 5 minutes.");
    }

    /// W1T3d3-L1: a reinstalled broker whose key is held answers the old installation's lease revoke with
    /// `no_record`, and the server drops that answer. Once the key is approved, the same revoke sent again is answered
    /// again; while the key stays held it is answered once per run, as before.
    #[test]
    fn a_no_record_answer_on_a_held_key_is_given_again_once_the_key_is_approved() {
        use super::{forget_held_answers, no_record_due, no_record_note};
        use crate::wire::KeyStatus;
        use std::collections::HashSet;

        let mut notes = HashSet::new();
        notes.insert("notes_dropped|3".to_string());
        let queue: Vec<String> = Vec::new();
        // The reinstalled broker learns its key is held.
        assert!(!forget_held_answers(
            &mut notes,
            KeyStatus::Unknown,
            KeyStatus::ChangedPending
        ));
        // The revoke arrives: answered `no_record` (the server acknowledges and drops it).
        assert!(no_record_due(&notes, &queue, "L1"));
        notes.insert(no_record_note("L1"));
        // Sent again at the next connect while the key is still held: not answered again this run.
        assert!(!no_record_due(&notes, &queue, "L1"));
        // The key is approved: the server sends the revoke again at the `register` that follows, and it is answered.
        assert!(forget_held_answers(
            &mut notes,
            KeyStatus::ChangedPending,
            KeyStatus::Approved
        ));
        assert!(no_record_due(&notes, &queue, "L1"));
        assert!(notes.contains("notes_dropped|3"), "other notes are kept");
        // That answer is stored; once per run again from here.
        notes.insert(no_record_note("L1"));
        assert!(!no_record_due(&notes, &queue, "L1"));
        // Only a change to `approved` forgets: not one away from it, and not an `approved` already stored.
        for (before, now) in [
            (KeyStatus::Approved, KeyStatus::Approved),
            (KeyStatus::Approved, KeyStatus::ChangedPending),
            (KeyStatus::Approved, KeyStatus::Revoked),
            (KeyStatus::ChangedPending, KeyStatus::Retired),
        ] {
            assert!(!forget_held_answers(&mut notes, before, now), "{before:?} -> {now:?}");
            assert!(!no_record_due(&notes, &queue, "L1"));
        }
        // A fresh install learning it is approved forgets too (at most one answer more).
        assert!(forget_held_answers(&mut notes, KeyStatus::Unknown, KeyStatus::Approved));
        // A revoke whose answer is already waiting in the queue is not queued twice.
        assert!(!no_record_due(&HashSet::new(), &["L2".to_string()], "L2"));
    }

    #[test]
    fn a_lease_without_a_record_is_answered_in_the_contract_2_short_form() {
        let body = super::no_record_body("L9", &["the device has no record of this lease".to_string()]);
        assert_eq!(
            body,
            serde_json::json!({
                "lease_id": "L9",
                "state": "closure_unverified",
                "no_record": true,
                "details": ["the device has no record of this lease"],
            })
        );
        // The server reads the short form only when the lease's own fields are absent or null (leases.go), so the
        // body carries exactly these four keys.
        let keys: Vec<&str> = body
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys.len(), 4, "{keys:?}");
        assert_eq!(
            super::V2LeaseState::ClosureUnverified,
            serde_json::from_value(body["state"].clone()).expect("a contract 2 lease state")
        );
    }

    /// Answer 1: the cleanup retry says what it found (the first time, and whenever that changes).
    #[test]
    fn the_cleanup_retry_line_names_the_result() {
        assert_eq!(
            super::retry_line("L1", false, &["sessions_logged_off: 1 logon session".into()]),
            "lease L1: the cleanup retry still cannot verify the closure: sessions_logged_off: 1 logon session"
        );
        assert_eq!(
            super::retry_line("L1", true, &[]),
            "lease L1: the cleanup retry verified the closure"
        );
        let long = vec!["x".repeat(3000)];
        assert!(super::retry_line("L1", false, &long).len() < 1100);
    }
}
