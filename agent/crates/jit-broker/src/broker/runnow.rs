//! Run now under contract 2 (D23, `docs/jit-admin.md` section 5.2): the server's decision, the attempt, the
//! attempt-bound grant, and the broker's signed answers about it.
//!
//! 1. The server approves and sends `decision` (unsigned: it authorizes nothing). The request shows "approved" with
//!    the approval's own expiry, and `next_action` `run_now`.
//! 2. Run now makes an attempt: the broker opens the file again, checks its identity and SHA-256 on that handle,
//!    keeps the handle, recomputes the manifest digest, journals the attempt, and sends `attempt`.
//! 3. The server reserves the decision's slot and sends a grant naming the attempt. The broker checks it against the
//!    attempt ([`crate::grant::check_attempt`]), journals its consumption, launches with the handle it kept, and
//!    answers `grant_state` `consumed`.
//! 4. A grant it cannot use (the attempt ended or changed, a check failed before consumption) is journaled void
//!    first and then answered `grant_state` `void`: only that gives the slot back. A grant the journal never heard of
//!    and the server asks about (`grant_query`) is journaled void before the answer, so a copy that arrives later is
//!    refused.
//!
//! Every `grant_state` is journaled before it is sent and is sent once its fate is journaled (also after a restart,
//! [`report_unreported_fates`]). A native release grant's `consumed` waits until its exchange's outcome is known
//! (section 11.4).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use kajigger_jit_common::states::{AttemptState, DecisionState, GrantFate, MANIFEST_VERSION};
use kajigger_jit_common::ui::{ReasonCode, RequestState};

use crate::clock::Deadline;
use crate::grant::{self, AttemptFacts, Binding, Checked, GrantReject};
use crate::journal::{AttemptRec, Fate, Rec, Voided};
use crate::util;
use crate::wire::v2::{Attempt, AttemptStateBody, AttemptUpdate, Decision, GrantQuery, GrantStateBody, LaunchIntent};
use crate::wire::{up, GrantType};

use super::model::{AttemptInfo, Authorization, DecisionInfo, ReqKind, Request};
use super::{ui, Core, Shared};

/// A waiting attempt that got no grant this long after `attempt_grant_s` ends `expired`.
const ATTEMPT_SLACK_S: u64 = 30;
/// A scan older than this is run again, on the held handle, when Run now makes an attempt.
const RESCAN_AFTER_S: i64 = 600;
const SCAN_TIMEOUT: Duration = Duration::from_secs(120);

// ------------------------------------------------------------------ pure rules

/// What a `decision` frame does to a request (pure, D23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionEffect {
    /// The request becomes `approved` with this decision; Run now may follow.
    Approve,
    /// The decision's state is noted (a slot reserved); nothing else changes.
    Note,
    /// The request ends: the decision cannot be used any more and nothing started.
    End(RequestState, ReasonCode),
    /// Nothing: the request is past the point a decision can change (a lease runs; it ends by revocation).
    Ignore,
}

pub fn decision_effect(state: RequestState, d: DecisionState, reason: Option<ReasonCode>) -> DecisionEffect {
    let waiting = matches!(
        state,
        RequestState::Evaluating
            | RequestState::AwaitingApproval
            | RequestState::AwaitingConfirmation
            | RequestState::Approved
    );
    let approved = state == RequestState::Approved;
    match d {
        DecisionState::Redeemable if waiting => DecisionEffect::Approve,
        DecisionState::Reserved => DecisionEffect::Note,
        DecisionState::Revoked if approved => {
            DecisionEffect::End(RequestState::Revoked, reason.unwrap_or(ReasonCode::PolicyDenied))
        }
        DecisionState::Expired if approved => {
            DecisionEffect::End(RequestState::Expired, reason.unwrap_or(ReasonCode::ApprovalExpired))
        }
        DecisionState::Spent if approved => DecisionEffect::End(
            RequestState::Expired,
            reason.unwrap_or(ReasonCode::ExecutionUnconfirmed),
        ),
        _ => DecisionEffect::Ignore,
    }
}

/// What Run now does (pure, section 5.2 step 2): a local automatic approval runs at once; a server decision makes an
/// attempt; anything else is refused with the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunNow {
    Local,
    Attempt,
}

pub fn run_now_check(r: &Request, now_wall: i64, online: bool) -> Result<RunNow, (ReasonCode, &'static str)> {
    if matches!(r.authorization, Some(Authorization::Local(_))) {
        return Ok(RunNow::Local);
    }
    if r.state != RequestState::Approved {
        return Err((ReasonCode::BadRequest, "This request is not approved."));
    }
    if r.attempt.as_ref().is_some_and(AttemptInfo::in_use) {
        return Err((ReasonCode::BadRequest, "This approval is already being used."));
    }
    let d = r
        .decision
        .as_ref()
        .ok_or((ReasonCode::BadRequest, "This request is not approved."))?;
    if !d.redeemable(now_wall) {
        return Err((
            ReasonCode::ApprovalExpired,
            "The approval can no longer be used. Ask again.",
        ));
    }
    if !online {
        return Err((
            ReasonCode::ConnectivityRequired,
            "Run now needs a connection to your IT provider. Try again when this device is online.",
        ));
    }
    Ok(RunNow::Attempt)
}

/// Whether an attempt in `state` can still be ended (by the server, its expiry, or a refused grant): only one not
/// yet used or ended.
pub fn attempt_open(state: AttemptState) -> bool {
    matches!(state, AttemptState::Observed | AttemptState::Waiting)
}

/// An open attempt that got no grant by its expiry ends `expired` (pure).
pub fn attempt_expired(a: &AttemptInfo, now: &crate::clock::Now) -> bool {
    attempt_open(a.state) && a.expires.passed(now)
}

/// A server approval nobody used before its `redeem_until` ends the request `expired` (pure). An approval being used
/// (an attempt sent and not ended) waits for its attempt.
pub fn approval_lapsed(r: &Request, now_wall: i64) -> bool {
    r.state == RequestState::Approved
        && r.authorization.is_none()
        && !r.attempt.as_ref().is_some_and(AttemptInfo::in_use)
        && r.decision
            .as_ref()
            .is_some_and(|d| d.redeem_until.is_some_and(|u| now_wall >= u))
}

// ------------------------------------------------------------------ decision

/// `decision` (D23): the server's approval and its slot, or a change of the decision's state. Unsigned: it changes
/// what the UI shows and which slot an attempt names, and can end a request; it never makes anything run.
pub fn on_decision(shared: &Arc<Shared>, d: Decision) {
    let now = shared.now();
    let mut core = shared.lock();
    let Some(r) = core.requests.get_mut(&d.local_id) else {
        log::info!("a decision for an unknown request was ignored");
        return;
    };
    if r.server_request_id.is_some_and(|id| id != d.request_id) {
        log::warn!("a decision for another server request was ignored");
        return;
    }
    if d.route != r.route() {
        log::warn!("a decision for another route was ignored");
        return;
    }
    r.server_request_id.get_or_insert(d.request_id);
    let info = DecisionInfo {
        decision_id: d.decision_id,
        state: d.state,
        slot_id: d.slot_id.clone(),
        redeem_until: d.redeem_until.as_deref().and_then(util::parse_unix),
        approver: d.approver.as_ref().map(|a| util::clean_text_max(&a.name, 128)),
        execution_seconds: d.limits.execution_seconds,
        child_policy: d.limits.child_policy.clone(),
        child_policy_enforced: d.limits.child_policy_enforced,
    };
    let message = d.user_message.as_deref().map(util::clean_text);
    let local_id = d.local_id.clone();
    let effect = decision_effect(r.state, d.state, d.reason_code);
    match effect {
        DecisionEffect::Ignore => {
            log::info!(
                "a {:?} decision for request {local_id} in state {:?} was ignored",
                d.state,
                r.state
            );
            if let Some(dd) = r.decision.as_mut().filter(|x| x.decision_id == d.decision_id) {
                dd.state = d.state;
            }
        }
        DecisionEffect::Approve => {
            // A decision for a waiting attempt's slot is the same decision; a new one replaces the old.
            r.decision = Some(info);
            r.state = RequestState::Approved;
            r.reason_code = None;
            r.user_message =
                message.or_else(|| core_approved_text(&d).or(Some("Approved. Choose Run now to start it.".into())));
            // A technician who started a palette launch has already confirmed it: it runs at once (design 13).
            let auto = r.kind == ReqKind::TechmodeLaunch;
            shared.request_changed(&mut core, &local_id, false);
            drop(core);
            if auto {
                if let Err((code, msg)) = run_now(shared, &local_id) {
                    log::warn!("the technician's launch {local_id} did not start: {msg}");
                    let mut core = shared.lock();
                    shared.finish_request(&mut core, &local_id, RequestState::Failed, Some(code), &msg);
                }
            }
        }
        DecisionEffect::Note => {
            if let Some(dd) = r.decision.as_mut().filter(|x| x.decision_id == d.decision_id) {
                dd.state = d.state;
            }
            shared.request_changed(&mut core, &local_id, false);
        }
        DecisionEffect::End(state, code) => {
            if let Some(dd) = r.decision.as_mut().filter(|x| x.decision_id == d.decision_id) {
                dd.state = d.state;
            }
            let text = match d.state {
                DecisionState::Revoked => "The approval was taken back.",
                DecisionState::Expired => "The approval expired before it was used. Ask again.",
                _ => "The approval was used or could not be confirmed. Ask again if the work did not run.",
            };
            end_open_attempt(shared, &mut core, &local_id, AttemptState::Canceled, Some(code));
            shared.finish_request(&mut core, &local_id, state, Some(code), text);
        }
    }
    let _ = now;
}

fn core_approved_text(d: &Decision) -> Option<String> {
    d.approver.as_ref().map(|a| {
        format!(
            "Approved by {}. Choose Run now to start it.",
            util::clean_text_max(&a.name, 64)
        )
    })
}

// ------------------------------------------------------------------ Run now: the attempt

/// Run now (D23, section 5.2 step 2): starts an attempt against the request's redeemable decision on a worker thread
/// (the file is opened again and may be scanned). A request approved locally (D13) runs at once instead.
pub fn run_now(shared: &Arc<Shared>, local_id: &str) -> Result<(), (ReasonCode, String)> {
    let now = shared.now();
    let attempt_id = {
        let mut core = shared.lock();
        let r = core
            .requests
            .get(local_id)
            .ok_or((ReasonCode::BadRequest, "No such request.".to_string()))?;
        let online = core.online && core.agent_connected;
        match run_now_check(r, now.wall, online).map_err(|(c, m)| (c, m.to_string()))? {
            RunNow::Local => {
                drop(core);
                ui::start_authorized(shared, local_id);
                return Ok(());
            }
            RunNow::Attempt => {}
        }
        let d = r.decision.clone().expect("checked by run_now_check");
        if let Some((code, msg)) = core.work_blocked() {
            return Err((code, msg.into()));
        }
        let grant_s = core
            .policy
            .as_ref()
            .map(grant::attempt_grant_s)
            .unwrap_or(grant::ATTEMPT_GRANT_MAX_S);
        let attempt_id = util::new_uuid();
        let info = AttemptInfo {
            attempt_id: attempt_id.clone(),
            state: AttemptState::Observed,
            decision_id: d.decision_id,
            slot_id: d.slot_id.clone().unwrap_or_default(),
            created: now.clone(),
            expires: Deadline::after(&now, grant_s + ATTEMPT_SLACK_S),
            evidence_at: now.wall,
            scan: None,
            grant_id: None,
            intent_id: None,
        };
        let r = core.requests.get_mut(local_id).expect("checked above");
        r.attempt = Some(info);
        r.user_message = Some("Checking the program again before it starts.".into());
        shared.request_changed(&mut core, local_id, false);
        attempt_id
    };
    let s = shared.clone();
    let id = local_id.to_string();
    let _ = std::thread::Builder::new().name("attempt".into()).spawn(move || {
        if let Err((code, msg)) = make_attempt(&s, &id, &attempt_id) {
            log::warn!("Run now on {id} did not start: {msg}");
            let mut core = s.lock();
            end_attempt(&s, &mut core, &id, &attempt_id, AttemptState::Stale, Some(code), &msg);
        }
    });
    Ok(())
}

/// The attempt itself (worker thread): the file again on a held handle, a fresh scan of that content when the last
/// one is old, the manifest digest again, then the journal record and `attempt`.
fn make_attempt(shared: &Arc<Shared>, local_id: &str, attempt_id: &str) -> Result<(), (ReasonCode, String)> {
    let req: Request = shared
        .lock()
        .requests
        .get(local_id)
        .cloned()
        .ok_or((ReasonCode::BadRequest, "The request is gone.".to_string()))?;
    let now = shared.now();
    let mut scan = None;
    let mut held = None;
    let digest = match req.collected.as_deref() {
        Some(collected) => {
            let h = crate::evidence::reverify(collected)
                .map_err(|e| (ReasonCode::ChangedArtifact, util::clean_text(&e.to_string())))?;
            let ev = &collected.evidence;
            let scanned_at = ev.scan.at.as_deref().and_then(util::parse_unix);
            // Only a clean scan bound to this content and this launch file counts (D28, W3D-L3).
            let covers = |s: &crate::wire::ScanEvidence| scan_counts(s, &ev.sha256, collected.identity);
            let fresh = scanned_at.is_some_and(|t| now.wall - t <= RESCAN_AFTER_S)
                && req.evidence_at.as_ref().is_some_and(|t| t.boot_id == now.boot_id)
                && covers(&ev.scan);
            scan = if fresh {
                scanned_at.map(|t| (t, ev.sha256.clone()))
            } else {
                // Scanned while the handle denies writing and deleting, and bound to that content.
                let s = crate::evidence::scan_held(collected, &h, SCAN_TIMEOUT);
                let at = shared.now().wall;
                let usable = covers(&s);
                let mut core = shared.lock();
                if let Some(c) = core.requests.get_mut(local_id).and_then(|r| r.collected.as_mut()) {
                    c.evidence.scan = s;
                }
                drop(core);
                usable.then(|| (at, ev.sha256.clone()))
            };
            held = Some(h);
            crate::manifest::ManifestV2::app(
                if req.kind == ReqKind::TechmodeLaunch {
                    "techmode_launch"
                } else {
                    "app"
                },
                &ev.sha256,
                &req.arguments,
                ev.working_dir.as_deref(),
                req.item_id.as_deref(),
            )
            .digest()
        }
        None => req.manifest_digest.clone().unwrap_or_default(),
    };
    if req.manifest_digest.as_deref() != Some(digest.as_str()) {
        return Err((
            ReasonCode::ChangedArtifact,
            "The program or its arguments changed since the request.".into(),
        ));
    }
    let mut core = shared.lock();
    let Some(r) = core.requests.get(local_id) else {
        return Err((ReasonCode::BadRequest, "The request is gone.".into()));
    };
    let Some(a) = r
        .attempt
        .clone()
        .filter(|a| a.attempt_id == attempt_id && a.state == AttemptState::Observed)
    else {
        return Err((ReasonCode::StaleAttempt, "The attempt ended.".into()));
    };
    let Some(request_id) = r.server_request_id else {
        return Err((
            ReasonCode::ConnectivityRequired,
            "The server has not acknowledged this request yet.".into(),
        ));
    };
    let (route, requester) = (r.route(), r.requester.clone());
    let rec = AttemptRec {
        attempt_id: attempt_id.to_string(),
        local_id: local_id.to_string(),
        decision_id: Some(a.decision_id),
        slot_id: Some(a.slot_id.clone()),
        route,
        manifest_digest: digest.clone(),
        boot_id: now.boot_id.clone(),
        at_wall: now.wall,
        ended: None,
    };
    core.journal
        .append(Rec::AttemptOpen(rec))
        .map_err(|e| (ReasonCode::JournalUnavailable, e.to_string()))?;
    let body = Attempt {
        attempt_id: attempt_id.to_string(),
        local_id: local_id.to_string(),
        request_id,
        decision_id: a.decision_id,
        slot_id: a.slot_id.clone(),
        route,
        manifest_version: MANIFEST_VERSION,
        manifest_digest: digest,
        requester,
        state: AttemptState::Waiting,
        created_at: a.created.wall_text(),
        expires_at: a.expires.wall_text(),
        intent_id: a.intent_id.clone(),
        native: None,
    };
    if let Some(h) = held {
        core.held.insert(attempt_id.to_string(), h);
    }
    if let Some(r) = core.requests.get_mut(local_id) {
        if let Some(at) = r.attempt.as_mut() {
            at.state = AttemptState::Waiting;
            at.evidence_at = now.wall;
            at.scan = scan;
        }
        r.evidence_at = Some(now.clone());
        r.user_message = Some("Starting as soon as the approval is confirmed.".into());
    }
    shared.emit(
        &mut core,
        up::ATTEMPT,
        serde_json::to_value(&body).unwrap_or(Value::Null),
    );
    shared.request_changed(&mut core, local_id, false);
    Ok(())
}

/// Ends the request's open attempt (if any) in `state`, with the reason.
fn end_open_attempt(shared: &Shared, core: &mut Core, local_id: &str, state: AttemptState, code: Option<ReasonCode>) {
    let open = core
        .requests
        .get(local_id)
        .and_then(|r| r.attempt.as_ref())
        .filter(|a| matches!(a.state, AttemptState::Observed | AttemptState::Waiting))
        .map(|a| a.attempt_id.clone());
    if let Some(id) = open {
        end_attempt(shared, core, local_id, &id, state, code, "");
    }
}

/// Ends one attempt: journaled, its held file handle closed, `attempt_update` sent. The request goes back to
/// "approved" while its decision is still redeemable, so the user can choose Run now again (section 5.2 step 5).
pub fn end_attempt(
    shared: &Shared,
    core: &mut Core,
    local_id: &str,
    attempt_id: &str,
    state: AttemptState,
    code: Option<ReasonCode>,
    message: &str,
) {
    core.held.remove(attempt_id);
    let now = shared.now();
    let Some(r) = core.requests.get_mut(local_id) else {
        return;
    };
    let Some(a) = r.attempt.as_mut().filter(|a| a.attempt_id == attempt_id) else {
        return;
    };
    if !matches!(
        a.state,
        AttemptState::Observed | AttemptState::Waiting | AttemptState::Ready
    ) {
        return;
    }
    a.state = state;
    let grant_id = a.grant_id.clone();
    let journaled = core
        .journal
        .state()
        .attempts
        .get(attempt_id)
        .is_some_and(|x| x.ended.is_none());
    if journaled {
        let _ = core.journal.append(Rec::AttemptEnd {
            attempt_id: attempt_id.to_string(),
            state,
            reason: code,
        });
    }
    let r = core.requests.get_mut(local_id).expect("present");
    if !message.is_empty() {
        r.user_message = Some(util::clean_text(message));
    }
    if r.decision.as_ref().is_some_and(|d| d.redeemable(now.wall)) && r.state == RequestState::Approved {
        r.authorization = None;
        r.reason_code = code;
    }
    if journaled {
        let body = AttemptUpdate {
            attempt_id: attempt_id.to_string(),
            local_id: local_id.to_string(),
            state,
            reason_code: code,
            message: (!message.is_empty()).then(|| util::clean_text_max(message, 300)),
            grant_id,
            lease_id: None,
            at: now.wall_text(),
        };
        shared.emit(
            core,
            up::ATTEMPT_UPDATE,
            serde_json::to_value(&body).unwrap_or(Value::Null),
        );
    }
    shared.request_changed(core, local_id, false);
}

/// Whether a scan counts for an attempt (pure, D28, W3D-L3): it completed clean and is bound to this content and
/// this launch file. A `timeout`, `error`, or `unavailable` result never counts, however recent.
pub fn scan_counts(s: &crate::wire::ScanEvidence, sha256: &str, identity: crate::evidence::FileIdentity) -> bool {
    crate::evidence::scan_covers(s, sha256, Some(identity)) && s.result == crate::wire::scan_result::NO_DETECTION
}

// ------------------------------------------------------------------ the grant on an attempt

/// A launch or task grant (contract 2: always attempt-bound) for a request with a waiting attempt: the bindings,
/// then consumption and the launch (`lease::run_authorized`). A grant that cannot be used is journaled void and
/// answered.
pub fn on_grant(shared: &Arc<Shared>, checked: Checked) {
    let g = checked.grant.clone();
    let now = shared.now();
    let mut core = shared.lock();
    let refuse = |shared: &Shared, core: &mut Core, e: GrantReject| {
        log::warn!("grant {} was not used: {}", g.grant_id, e.text());
        void_grant(
            shared,
            core,
            &g.grant_id,
            g.attempt_id.as_deref(),
            g.slot_id.as_deref(),
            e.code(),
        );
        if let (Some(local), Some(attempt)) = (g.local_id.as_deref(), g.attempt_id.as_deref()) {
            end_attempt(
                shared,
                core,
                local,
                attempt,
                AttemptState::Stale,
                Some(e.code()),
                e.text(),
            );
        }
    };
    let Some(r) = g.local_id.as_deref().and_then(|l| core.requests.get(l)) else {
        refuse(shared, &mut core, GrantReject::StaleAttempt);
        return;
    };
    // A second copy of the grant this attempt is already using (a resend after a reconnect) is ignored: voiding it
    // would end the launch in progress (W3-L7).
    if r.attempt
        .as_ref()
        .is_some_and(|a| same_grant_again(a, g.attempt_id.as_deref(), &g.grant_id))
    {
        log::info!("grant {} arrived again for the attempt using it; ignored", g.grant_id);
        return;
    }
    let Some(a) = r
        .attempt
        .clone()
        .filter(|a| Some(a.attempt_id.as_str()) == g.attempt_id.as_deref() && a.state == AttemptState::Waiting)
    else {
        refuse(shared, &mut core, GrantReject::StaleAttempt);
        return;
    };
    // A palette launch is the Technician Mode lease's own: same user, logon, session, and a listed item.
    if r.kind == ReqKind::TechmodeLaunch {
        if let Err(m) = super::techmode::parent_allows_request(&core, r) {
            let _ = m;
            refuse(shared, &mut core, GrantReject::SessionChanged);
            return;
        }
    }
    let want_task = r.route() == kajigger_jit_common::states::Route::FixedTask;
    if want_task != (g.kind == GrantType::Task) {
        refuse(
            shared,
            &mut core,
            GrantReject::Malformed("the approval does not match the request"),
        );
        return;
    }
    let digest = r.manifest_digest.clone().unwrap_or_default();
    let binding = Binding {
        local_id: &r.local_id,
        server_request_id: r.server_request_id,
        requester_sid: &r.requester.sid,
        logon_id: &r.requester.logon_id,
        session_id: r.requester.session_id,
        manifest_digest: &digest,
        sha256: r.collected.as_ref().map(|c| c.evidence.sha256.as_str()),
        arguments: &r.arguments,
        working_dir: r.collected.as_ref().and_then(|c| c.evidence.working_dir.as_deref()),
        item_id: r.item_id.as_deref(),
        params: r.params.as_ref(),
    };
    let facts = AttemptFacts {
        attempt_id: &a.attempt_id,
        slot_id: &a.slot_id,
        route: r.route(),
        manifest_digest: &digest,
        evidence_at: a.evidence_at,
        scan: a.scan.as_ref().map(|(t, s)| (*t, s.as_str())),
        sha256: r.collected.as_ref().map(|c| c.evidence.sha256.as_str()),
        class: None,
    };
    let checks = grant::check_binding(&g, &binding)
        .and_then(|_| grant::check_attempt(&g, &facts, now.wall))
        .and_then(|_| {
            core.policy
                .as_ref()
                .ok_or(GrantReject::PolicyBehind)
                .and_then(|p| grant::execution_seconds(&checked, p))
        });
    if let Err(e) = checks {
        refuse(shared, &mut core, e);
        return;
    }
    let local_id = r.local_id.clone();
    let r = core.requests.get_mut(&local_id).expect("present");
    if let Some(at) = r.attempt.as_mut() {
        at.state = AttemptState::Ready;
        at.grant_id = Some(g.grant_id.clone());
    }
    r.authorization = Some(Authorization::Server(Box::new(checked)));
    drop(core);
    ui::start_authorized(shared, &local_id);
}

/// Whether a grant is the one this attempt already took (pure, W3-L7): same attempt, same grant ID, and the attempt
/// past `waiting`.
pub fn same_grant_again(a: &AttemptInfo, attempt_id: Option<&str>, grant_id: &str) -> bool {
    a.state != AttemptState::Waiting
        && Some(a.attempt_id.as_str()) == attempt_id
        && a.grant_id.as_deref() == Some(grant_id)
}

/// Journals a grant void (before anything is said about it) and answers `grant_state` `void`. A grant already
/// consumed or void is not touched: the first fate is final (D23).
pub fn void_grant(
    shared: &Shared,
    core: &mut Core,
    grant_id: &str,
    attempt_id: Option<&str>,
    slot_id: Option<&str>,
    reason: ReasonCode,
) {
    if core.journal.state().fate(grant_id).is_some_and(|f| f != Fate::Held) {
        report_fate(shared, core, grant_id);
        return;
    }
    let now = shared.now();
    let v = Voided {
        grant_id: grant_id.to_string(),
        attempt_id: attempt_id.map(String::from),
        slot_id: slot_id.map(String::from),
        reason: Some(reason),
        boot_id: now.boot_id.clone(),
        at_wall: now.wall,
    };
    if let Err(e) = core.journal.append(Rec::GrantVoid(v)) {
        // Not journaled: nothing is said, so the server keeps the slot reserved (it may have run).
        log::error!("grant {grant_id} could not be journaled void: {e}");
        return;
    }
    report_fate(shared, core, grant_id);
}

/// The one case a consumed grant is reported void (section 11.4): a native credential the provider `dropped`, after
/// the credential was confirmed closed (`credential_dropped`). The journal accepts a void after consumption for this
/// reason only.
#[allow(dead_code)] // Called from the native release path (`sidlease::on_ack`, WS5b).
pub fn void_dropped(shared: &Shared, core: &mut Core, grant_id: &str, attempt_id: Option<&str>) {
    let now = shared.now();
    let v = dropped_void(core.journal.state(), grant_id, attempt_id, &now);
    if let Err(e) = core.journal.append(Rec::GrantVoid(v)) {
        log::error!("grant {grant_id} could not be journaled void: {e}");
        return;
    }
    report_fate(shared, core, grant_id);
}

/// The void record of a native credential the provider dropped (pure). Its release consumed the grant, and the
/// consumption holds the grant's own attempt and slot, which the server compares with the grant's; `attempt_id` is
/// used only when the journal holds no consumption.
fn dropped_void(
    st: &crate::journal::JournalState,
    grant_id: &str,
    attempt_id: Option<&str>,
    now: &crate::clock::Now,
) -> Voided {
    let c = st.consumed.get(grant_id);
    Voided {
        grant_id: grant_id.to_string(),
        attempt_id: c.map_or(attempt_id.map(String::from), |c| c.attempt_id.clone()),
        slot_id: c.and_then(|c| c.slot_id.clone()),
        reason: Some(ReasonCode::CredentialDropped),
        boot_id: now.boot_id.clone(),
        at_wall: now.wall,
    }
}

/// What `grant_state` says of a grant, as the journal holds it (pure): its fate, attempt, slot and reason. A consumed
/// grant names exactly the attempt and slot its grant named (an older record, its attempt's slot when the journal has
/// it); `None` for a held grant,
/// one the journal does not know, and a native release whose outcome is not known yet.
#[allow(clippy::type_complexity)]
fn fate_report(
    st: &crate::journal::JournalState,
    grant_id: &str,
) -> Option<(GrantFate, Option<String>, Option<String>, Option<ReasonCode>)> {
    match st.fate(grant_id) {
        Some(Fate::Void) => {
            let v = &st.voided[grant_id];
            Some((GrantFate::Void, v.attempt_id.clone(), v.slot_id.clone(), v.reason))
        }
        Some(Fate::Consumed) => {
            if !st.unreported_fates().iter().any(|(id, _)| id == grant_id) && !st.fate_reported.contains(grant_id) {
                // A native release whose outcome is not known yet.
                return None;
            }
            // Never the lease's attempt: a renewal, sign-in or Technician Mode grant names none, even on a lease
            // that has one (lab 0.1.29, renewal 8bdb2ceb on native lease 272e64a0).
            let c = &st.consumed[grant_id];
            // A record from before `slot_id` (Fable's W5E-N4): a launch's or task's slot is its attempt's, which the
            // grant had to match (`grant::check_attempt`). A native release's is not on record.
            let slot = c.slot_id.clone().or_else(|| {
                c.attempt_id
                    .as_ref()
                    .and_then(|a| st.attempts.get(a))
                    .and_then(|a| a.slot_id.clone())
            });
            Some((GrantFate::Consumed, c.attempt_id.clone(), slot, None))
        }
        Some(Fate::Held) | None => None,
    }
}

/// Sends the `grant_state` the journal holds for a grant (consumed or void) and records that it is in the outbox. A
/// native grant whose exchange's outcome is not known yet, and a held grant, say nothing yet (section 11.4).
pub fn report_fate(shared: &Shared, core: &mut Core, grant_id: &str) {
    let Some((state, attempt_id, slot_id, reason)) = fate_report(core.journal.state(), grant_id) else {
        return;
    };
    let body = GrantStateBody {
        grant_id: grant_id.to_string(),
        attempt_id,
        slot_id,
        state,
        reason_code: reason,
        at: shared.now().wall_text(),
    };
    if shared.emit(
        core,
        up::GRANT_STATE,
        serde_json::to_value(&body).unwrap_or(Value::Null),
    ) && !core.journal.state().fate_reported.contains(grant_id)
    {
        let _ = core.journal.append(Rec::GrantStateReported {
            grant_id: grant_id.to_string(),
        });
    }
}

/// Every journaled fate not yet in the outbox: after a start and on the slow tick.
pub fn report_unreported_fates(shared: &Shared, core: &mut Core) {
    if !core.journal.healthy() {
        return;
    }
    let todo = core.journal.state().unreported_fates();
    for (id, _) in todo {
        report_fate(shared, core, &id);
    }
}

/// After consumption was journaled (`lease::consume`): `grant_state` `consumed` and the attempt's update.
pub fn after_consume(shared: &Shared, core: &mut Core, local_id: &str, grant_id: Option<&str>, lease_id: &str) {
    if let Some(id) = grant_id {
        report_fate(shared, core, id);
    }
    let now = shared.now();
    let Some(a) = core
        .requests
        .get(local_id)
        .and_then(|r| r.attempt.clone())
        .filter(|a| a.state == AttemptState::Ready)
    else {
        return;
    };
    core.held.remove(&a.attempt_id);
    let _ = core.journal.append(Rec::AttemptEnd {
        attempt_id: a.attempt_id.clone(),
        state: AttemptState::Ready,
        reason: None,
    });
    let body = AttemptUpdate {
        attempt_id: a.attempt_id.clone(),
        local_id: local_id.to_string(),
        state: AttemptState::Ready,
        reason_code: None,
        message: None,
        grant_id: grant_id.map(String::from),
        lease_id: Some(lease_id.to_string()),
        at: now.wall_text(),
    };
    shared.emit(
        core,
        up::ATTEMPT_UPDATE,
        serde_json::to_value(&body).unwrap_or(Value::Null),
    );
}

/// A launch failed before its grant was consumed: the grant is journaled void and answered, and the attempt ends.
/// A grant already consumed is left alone (its lease reports what happened).
pub fn launch_failed_before_consumption(shared: &Shared, core: &mut Core, local_id: &str, code: ReasonCode, msg: &str) {
    let Some(r) = core.requests.get(local_id) else { return };
    let Some(a) = r.attempt.clone() else { return };
    if let Some(gid) = a.grant_id.as_deref() {
        if core.journal.state().fate(gid).is_none() {
            void_grant(shared, core, gid, Some(&a.attempt_id), Some(&a.slot_id), code);
        }
    }
    end_attempt(
        shared,
        core,
        local_id,
        &a.attempt_id,
        AttemptState::Stale,
        Some(code),
        msg,
    );
}

// ------------------------------------------------------------------ grant_query, attempt_state

/// `grant_query` (D23): the server asks what became of a grant. The answer is the `grant_state` the journal holds; a
/// grant the journal never heard of is journaled void first (a copy that arrives later is then refused). A native
/// grant held for a prepared account is answered once its fate is known; a held one past its `redeem_by` is voided
/// by the native module's own expiry.
pub fn on_grant_query(shared: &Arc<Shared>, q: GrantQuery) {
    if !util::is_uuid(&q.grant_id) {
        return;
    }
    let mut core = shared.lock();
    match core.journal.state().fate(&q.grant_id) {
        Some(Fate::Consumed) | Some(Fate::Void) => report_fate(shared, &mut core, &q.grant_id),
        Some(Fate::Held) => log::info!(
            "grant {} is held for a prepared account; answered when used",
            q.grant_id
        ),
        None => void_grant(
            shared,
            &mut core,
            &q.grant_id,
            q.attempt_id.as_deref(),
            q.slot_id.as_deref(),
            ReasonCode::StaleAttempt,
        ),
    }
}

/// `attempt_state` (D23): the server ended an attempt (`canceled`, `stale`, `expired`; it can never make one ready).
pub fn on_attempt_state(shared: &Arc<Shared>, b: AttemptStateBody) {
    let mut core = shared.lock();
    let open = core
        .requests
        .get(&b.local_id)
        .and_then(|r| r.attempt.as_ref())
        .is_some_and(|a| a.attempt_id == b.attempt_id && attempt_open(a.state));
    if !open {
        return;
    }
    let message = b
        .message
        .as_deref()
        .map(util::clean_text)
        .unwrap_or_else(|| "The approval could not be used this time.".into());
    end_attempt(
        shared,
        &mut core,
        &b.local_id,
        &b.attempt_id,
        b.state.into(),
        b.reason_code,
        &message,
    );
}

// ------------------------------------------------------------------ launch_intent

/// `launch_intent` (D23, gap 40): a technician chose an item in the portal inside an open Technician Mode lease. The
/// broker checks the lease and the item as for a portal launch (`ui::portal_intent_request`), measures
/// the item, records the request under the server's `local_id` with the intent's decision, and starts the attempt
/// that carries `intent_id`. The item runs only on the grant that answers that attempt.
pub fn on_launch_intent(shared: &Arc<Shared>, i: LaunchIntent) {
    let now = shared.now();
    if util::parse_unix(&i.expires_at).is_none_or(|t| t <= now.wall) {
        log::info!("an expired launch intent was ignored");
        return;
    }
    let (intent_id, lease_id) = (i.intent_id.clone(), i.lease_id.clone());
    if let Err(m) = ui::portal_intent(shared, i) {
        log::warn!(
            "launch intent {} was refused: {m}",
            util::clean_text_max(&intent_id, 64)
        );
        let mut core = shared.lock();
        shared.report_event(
            &mut core,
            "launch_intent_refused",
            "warning",
            &m,
            json!({"intent_id": intent_id, "lease_id": lease_id}),
        );
    }
}

// ------------------------------------------------------------------ time

/// Every second: waiting attempts past their time end `expired`; approved requests whose decision can no longer be
/// redeemed end `expired` (`approval_expired`).
pub fn check_attempts(shared: &Arc<Shared>) {
    let now = shared.now();
    let mut core = shared.lock();
    let expired: Vec<(String, String)> = core
        .requests
        .values()
        .filter_map(|r| {
            r.attempt
                .as_ref()
                .filter(|a| attempt_expired(a, &now))
                .map(|a| (r.local_id.clone(), a.attempt_id.clone()))
        })
        .collect();
    for (local_id, attempt_id) in expired {
        end_attempt(
            shared,
            &mut core,
            &local_id,
            &attempt_id,
            AttemptState::Expired,
            Some(ReasonCode::ExpiredGrant),
            "The approval did not arrive in time. Choose Run now to try again.",
        );
    }
    let lapsed: Vec<String> = core
        .requests
        .values()
        .filter(|r| approval_lapsed(r, now.wall))
        .map(|r| r.local_id.clone())
        .collect();
    for local_id in lapsed {
        shared.finish_request(
            &mut core,
            &local_id,
            RequestState::Expired,
            Some(ReasonCode::ApprovalExpired),
            "The approval expired before it was used. Ask again.",
        );
    }
}

/// After a start: attempts an earlier broker left open end `stale` (their file handles and requests are gone), and
/// every journaled grant fate not yet in the outbox is reported.
pub fn reconcile_after_start(shared: &Arc<Shared>) {
    let mut core = shared.lock();
    let open: Vec<AttemptRec> = core.journal.state().open_attempts().cloned().collect();
    let now = shared.now();
    for a in open {
        let _ = core.journal.append(Rec::AttemptEnd {
            attempt_id: a.attempt_id.clone(),
            state: AttemptState::Stale,
            reason: Some(ReasonCode::StaleAttempt),
        });
        let body = AttemptUpdate {
            attempt_id: a.attempt_id.clone(),
            local_id: a.local_id.clone(),
            state: AttemptState::Stale,
            reason_code: Some(ReasonCode::StaleAttempt),
            message: Some("The device's admin access service restarted.".into()),
            grant_id: None,
            lease_id: None,
            at: now.wall_text(),
        };
        shared.emit(
            &mut core,
            up::ATTEMPT_UPDATE,
            serde_json::to_value(&body).unwrap_or(Value::Null),
        );
    }
    report_unreported_fates(shared, &mut core);
}

/// The local attempt of a request approved from the signed policy (D13, section 5.2): reported through
/// `attempt_update` with no grant, once consumption is journaled.
pub fn local_attempt_update(shared: &Shared, core: &mut Core, local_id: &str, lease_id: &str) {
    let body = local_attempt_body(local_id, lease_id, &shared.now());
    shared.emit(
        core,
        up::ATTEMPT_UPDATE,
        serde_json::to_value(&body).unwrap_or(Value::Null),
    );
}

/// The `attempt_update` of a local attempt (the cross-side wire test builds it at a fixed time).
pub fn local_attempt_body(local_id: &str, lease_id: &str, now: &crate::clock::Now) -> AttemptUpdate {
    AttemptUpdate {
        attempt_id: format!("local:{local_id}"),
        local_id: local_id.to_string(),
        state: AttemptState::Ready,
        reason_code: None,
        message: Some("Approved on the device by a published rule.".into()),
        grant_id: None,
        lease_id: Some(lease_id.to_string()),
        at: now.wall_text(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::clock::Now;
    use crate::wire::Requester;
    use kajigger_jit_common::states::NextAction;

    /// Lab 0.1.29 (`grant.state_mismatch` at 12:43:55 on the late approval): a consumed grant's `grant_state` names the
    /// slot its grant named, which the server compares with the grant's; a void one names its own as before. A record
    /// written before the field loads and names none, as every consumed report did.
    #[test]
    fn a_consumed_grant_reports_the_slot_its_grant_named() {
        use crate::journal::{Consumed, JournalState, Rec};
        const SLOT: &str = "7f371062-5b6d-4e7f-8a9b-1c2d3e4f5a6b";
        let consumed = |id: &str, slot: Option<&str>| Consumed {
            grant_id: id.into(),
            nonce: format!("n-{id}"),
            grant_type: "app".into(),
            local_id: Some("L1".into()),
            lease_id: None,
            boot_id: "b1".into(),
            at_wall: 1_000,
            attempt_id: Some("a1".into()),
            slot_id: slot.map(String::from),
        };
        let mut st = JournalState::default();
        st.apply(&Rec::Consume(consumed("g1", Some(SLOT))));
        let (fate, attempt, slot, reason) = fate_report(&st, "g1").unwrap();
        assert_eq!(fate, GrantFate::Consumed);
        assert_eq!(
            (attempt.as_deref(), slot.as_deref(), reason),
            (Some("a1"), Some(SLOT), None)
        );
        // An older record has no `slot_id`: it still loads. Its slot is its attempt's while the journal holds the
        // attempt (W5E-N4), else none.
        let mut old = serde_json::to_value(Rec::Consume(consumed("g2", Some(SLOT)))).unwrap();
        assert_eq!(old["slot_id"], SLOT);
        old.as_object_mut().unwrap().remove("slot_id");
        let old: Rec = serde_json::from_value(old).expect("an old record loads");
        st.apply(&old);
        let (_, _, slot, _) = fate_report(&st, "g2").unwrap();
        assert_eq!(slot, None, "no attempt on record");
        st.apply(&Rec::AttemptOpen(crate::journal::AttemptRec {
            attempt_id: "a1".into(),
            local_id: "L1".into(),
            decision_id: Some(3),
            slot_id: Some(SLOT.into()),
            route: kajigger_jit_common::states::Route::ManagedLaunch,
            manifest_digest: "d".into(),
            boot_id: "b1".into(),
            at_wall: 900,
            ended: None,
        }));
        let (_, attempt, slot, _) = fate_report(&st, "g2").unwrap();
        assert_eq!((attempt.as_deref(), slot.as_deref()), (Some("a1"), Some(SLOT)));
        let none = serde_json::to_value(Rec::Consume(consumed("g3", None))).unwrap();
        assert!(none.get("slot_id").is_none(), "none is not written");
        assert!(fate_report(&st, "g4").is_none(), "unknown");
    }

    /// Lab 0.1.29 (renewal 8bdb2ceb on native lease 272e64a0, `grant.state_mismatch` with the lease's attempt against
    /// none): every `grant_state` names exactly its grant's attempt and slot. A renewal names none even on a lease
    /// that has an attempt; the grant that opened the lease names that attempt; a dropped credential's void names the
    /// attempt and slot its release consumed.
    #[test]
    fn each_grant_reports_its_own_attempt_and_slot_never_its_lease_s() {
        use crate::journal::{Consumed, JournalState, LeaseKind, LeaseOpen};
        use kajigger_jit_common::states::Route;
        const SLOT: &str = "7f371062-5b6d-4e7f-8a9b-1c2d3e4f5a6b";
        let consumed = |id: &str, kind: &str, attempt: Option<&str>, slot: Option<&str>| Consumed {
            grant_id: id.into(),
            nonce: format!("n-{id}"),
            grant_type: kind.into(),
            local_id: Some("L1".into()),
            lease_id: Some("lease-1".into()),
            boot_id: "boot-a".into(),
            at_wall: 1_000_000,
            attempt_id: attempt.map(String::from),
            slot_id: slot.map(String::from),
        };
        let mut st = JournalState::default();
        st.apply(&Rec::LeaseOpen(LeaseOpen {
            lease_id: "lease-1".into(),
            kind: LeaseKind::Native,
            local_id: Some("L1".into()),
            grant_id: Some("g-release".into()),
            requester_sid: Some("S-1-5-21-1-2-3-1001".into()),
            session_id: Some(2),
            account: None,
            deadline: Deadline::after(&now(), 600),
            grace_s: 60,
            technician: None,
            parent_lease: None,
            opened_wall: now().wall,
            route: Some(Route::NativeUac),
            attempt_id: Some("a-lease".into()),
        }));
        st.apply(&Rec::Consume(consumed(
            "g-release",
            "native_release",
            Some("a-lease"),
            Some(SLOT),
        )));
        st.apply(&Rec::Consume(consumed("g-renew", "renewal", None, None)));
        let ids = |g: &str| fate_report(&st, g).map(|(_, a, s, _)| (a, s));
        assert_eq!(ids("g-release"), Some((Some("a-lease".into()), Some(SLOT.into()))));
        assert_eq!(ids("g-renew"), Some((None, None)), "not the lease's attempt");
        // A dropped credential's void: the consumption's attempt and slot, not what the caller passed.
        let v = dropped_void(&st, "g-release", Some("a-other"), &now());
        assert_eq!(
            (v.attempt_id.as_deref(), v.slot_id.as_deref()),
            (Some("a-lease"), Some(SLOT))
        );
        assert_eq!(v.reason, Some(ReasonCode::CredentialDropped));
        let unknown = dropped_void(&st, "g-unknown", Some("a-other"), &now());
        assert_eq!(
            (unknown.attempt_id.as_deref(), unknown.slot_id),
            (Some("a-other"), None)
        );
    }

    fn now() -> Now {
        Now {
            wall: 1_000_000,
            interrupt_ms: 50_000,
            boot_id: "boot-a".into(),
        }
    }

    fn decision(state: DecisionState) -> DecisionInfo {
        DecisionInfo {
            decision_id: 7,
            state,
            slot_id: Some("s1".into()),
            redeem_until: Some(now().wall + 600),
            approver: Some("Tech".into()),
            execution_seconds: 900,
            child_policy: "none".into(),
            child_policy_enforced: false,
        }
    }

    fn attempt(state: AttemptState) -> AttemptInfo {
        AttemptInfo {
            attempt_id: "a1".into(),
            state,
            decision_id: 7,
            slot_id: "s1".into(),
            created: now(),
            expires: Deadline::after(&now(), 90),
            evidence_at: now().wall,
            scan: None,
            grant_id: None,
            intent_id: None,
        }
    }

    fn request(state: RequestState) -> Request {
        Request {
            local_id: "l1".into(),
            server_request_id: Some(1),
            kind: ReqKind::App,
            state,
            requester: Requester {
                sid: "S-1-5-21-1-2-3-1001".into(),
                name: "user".into(),
                logon_id: "0x0000000000000001".into(),
                session_id: 2,
            },
            display_name: "Setup".into(),
            path: r"C:\\Users\\user\\Downloads\\setup.exe".into(),
            arguments: String::new(),
            working_dir: None,
            reason: "update".into(),
            ticket: None,
            item_id: None,
            params: None,
            collected: None,
            evidence_at: None,
            manifest_digest: None,
            lease_id: "L1".into(),
            authorization: None,
            auto_run: false,
            user_message: None,
            reason_code: None,
            attempts: 1,
            created: now(),
            expires: Deadline::after(&now(), 1800),
            correlation_id: "c1".into(),
            parent_lease: None,
            reported: false,
            cooldown_until: None,
            decision: None,
            attempt: None,
        }
    }

    /// A request with a redeemable decision (also used by `lease`'s tests).
    pub(crate) fn approved() -> Request {
        Request {
            decision: Some(decision(DecisionState::Redeemable)),
            ..request(RequestState::Approved)
        }
    }

    #[test]
    fn a_decision_approves_waiting_requests_and_ends_only_unstarted_ones() {
        use DecisionEffect as E;
        use RequestState as R;
        for s in [R::Evaluating, R::AwaitingApproval, R::AwaitingConfirmation, R::Approved] {
            assert_eq!(decision_effect(s, DecisionState::Redeemable, None), E::Approve, "{s:?}");
        }
        // A redeemable decision never reopens a request that started or ended.
        for s in [R::Starting, R::Active, R::Denied, R::Expired, R::Revoked, R::Closed] {
            assert_eq!(decision_effect(s, DecisionState::Redeemable, None), E::Ignore, "{s:?}");
        }
        assert_eq!(decision_effect(R::Approved, DecisionState::Reserved, None), E::Note);
        assert_eq!(
            decision_effect(R::Approved, DecisionState::Revoked, None),
            E::End(R::Revoked, ReasonCode::PolicyDenied)
        );
        assert_eq!(
            decision_effect(R::Approved, DecisionState::Expired, None),
            E::End(R::Expired, ReasonCode::ApprovalExpired)
        );
        assert_eq!(
            decision_effect(
                R::Approved,
                DecisionState::Spent,
                Some(ReasonCode::ExecutionUnconfirmed)
            ),
            E::End(R::Expired, ReasonCode::ExecutionUnconfirmed)
        );
        // A running lease ends by revocation, not by a decision.
        for d in [DecisionState::Revoked, DecisionState::Expired, DecisionState::Spent] {
            assert_eq!(decision_effect(R::Active, d, None), E::Ignore, "{d:?}");
            assert_eq!(decision_effect(R::Starting, d, None), E::Ignore, "{d:?}");
        }
    }

    #[test]
    fn run_now_needs_a_usable_approval_and_a_connection() {
        let t = now().wall;
        assert_eq!(run_now_check(&approved(), t, true), Ok(RunNow::Attempt));
        assert_eq!(
            run_now_check(&approved(), t, false).unwrap_err().0,
            ReasonCode::ConnectivityRequired
        );
        // Not approved, or no decision.
        assert_eq!(
            run_now_check(&request(RequestState::AwaitingApproval), t, true)
                .unwrap_err()
                .0,
            ReasonCode::BadRequest
        );
        assert!(run_now_check(&request(RequestState::Approved), t, true).is_err());
        // An approval already in use waits for its attempt.
        for s in [AttemptState::Observed, AttemptState::Waiting, AttemptState::Ready] {
            let r = Request {
                attempt: Some(attempt(s)),
                ..approved()
            };
            assert!(run_now_check(&r, t, true).is_err(), "{s:?}");
            assert_eq!(r.next_action(t), NextAction::Wait, "{s:?}");
        }
        // An ended attempt leaves the approval usable again.
        for s in [AttemptState::Canceled, AttemptState::Stale, AttemptState::Expired] {
            let r = Request {
                attempt: Some(attempt(s)),
                ..approved()
            };
            assert_eq!(run_now_check(&r, t, true), Ok(RunNow::Attempt), "{s:?}");
            assert_eq!(r.next_action(t), NextAction::RunNow, "{s:?}");
        }
        // Past redeem_until, reserved, or without a slot: not redeemable.
        let late = t + 600;
        assert_eq!(
            run_now_check(&approved(), late, true).unwrap_err().0,
            ReasonCode::ApprovalExpired
        );
        assert_eq!(approved().next_action(late), NextAction::None);
        for d in [
            decision(DecisionState::Reserved),
            DecisionInfo {
                slot_id: None,
                ..decision(DecisionState::Redeemable)
            },
            DecisionInfo {
                redeem_until: None,
                ..decision(DecisionState::Redeemable)
            },
        ] {
            assert!(!d.redeemable(t));
            let r = Request {
                decision: Some(d),
                ..approved()
            };
            assert_eq!(run_now_check(&r, t, true).unwrap_err().0, ReasonCode::ApprovalExpired);
        }
        // A local automatic approval runs at once, online or not.
        let local = Request {
            authorization: Some(Authorization::Local(crate::policy::AutoApproval {
                rule_id: "r1".into(),
                rule_revision: 1,
                max_s: 600,
                child_policy: "none".into(),
                user_confirm: false,
                offline: true,
                finish_by: None,
            })),
            ..request(RequestState::Approved)
        };
        assert_eq!(run_now_check(&local, t, false), Ok(RunNow::Local));
        assert_eq!(local.next_action(t), NextAction::RunNow);
    }

    #[test]
    fn attempts_end_once_and_approvals_lapse_only_when_unused() {
        let t = now();
        let later = Now {
            wall: t.wall + 91,
            interrupt_ms: t.interrupt_ms + 91_000,
            ..t.clone()
        };
        // Only an open attempt expires, and only past its expiry.
        assert!(!attempt_expired(&attempt(AttemptState::Waiting), &t));
        assert!(attempt_expired(&attempt(AttemptState::Waiting), &later));
        assert!(attempt_expired(&attempt(AttemptState::Observed), &later));
        for s in [
            AttemptState::Ready,
            AttemptState::Released,
            AttemptState::Canceled,
            AttemptState::Stale,
            AttemptState::Expired,
        ] {
            assert!(!attempt_open(s), "{s:?}");
            assert!(!attempt_expired(&attempt(s), &later), "{s:?}");
        }
        // An approval lapses at redeem_until unless an attempt is using it.
        let due = t.wall + 600;
        assert!(!approval_lapsed(&approved(), due - 1));
        assert!(approval_lapsed(&approved(), due));
        let busy = Request {
            attempt: Some(attempt(AttemptState::Waiting)),
            ..approved()
        };
        assert!(!approval_lapsed(&busy, due));
        let ended = Request {
            attempt: Some(attempt(AttemptState::Expired)),
            ..approved()
        };
        assert!(approval_lapsed(&ended, due));
        // A started request never lapses this way.
        let started = Request {
            state: RequestState::Starting,
            ..approved()
        };
        assert!(!approval_lapsed(&started, due));
    }

    #[test]
    fn a_second_copy_of_the_grant_in_use_is_ignored() {
        // W3-L7: the attempt is ready on grant g1; a resend of g1 is ignored, another grant is not.
        let mut a = attempt(AttemptState::Ready);
        a.grant_id = Some("g1".into());
        let id = a.attempt_id.clone();
        assert!(same_grant_again(&a, Some(&id), "g1"));
        assert!(!same_grant_again(&a, Some(&id), "g2"));
        assert!(!same_grant_again(&a, Some("other"), "g1"));
        a.state = AttemptState::Waiting;
        assert!(!same_grant_again(&a, Some(&id), "g1"));
    }

    #[test]
    fn only_a_clean_bound_scan_counts_however_recent() {
        use crate::wire::{scan_result, ScanEvidence};
        let identity = crate::evidence::FileIdentity {
            volume_serial: 7,
            file_id: [1; 16],
        };
        let scan = |result: &str| ScanEvidence {
            engine: "defender".into(),
            result: result.into(),
            threat: None,
            engine_version: None,
            signatures_version: None,
            at: Some(util::rfc3339_unix(now().wall - 5)),
            sha256: Some("aa".into()),
            file_id: Some(crate::evidence::file_id_wire(identity)),
        };
        assert!(scan_counts(&scan(scan_result::NO_DETECTION), "aa", identity));
        // W3D-L3: a timeout or an error five seconds ago is no scan.
        for r in ["timeout", "error", "unavailable", scan_result::DETECTED] {
            assert!(!scan_counts(&scan(r), "aa", identity), "{r}");
        }
        // Other content, another file, or a result bound to nothing.
        assert!(!scan_counts(&scan(scan_result::NO_DETECTION), "bb", identity));
        let other = crate::evidence::FileIdentity {
            volume_serial: 7,
            file_id: [2; 16],
        };
        assert!(!scan_counts(&scan(scan_result::NO_DETECTION), "aa", other));
        let unbound = ScanEvidence {
            sha256: None,
            file_id: None,
            ..scan(scan_result::NO_DETECTION)
        };
        assert!(!scan_counts(&unbound, "aa", identity));
    }
}
