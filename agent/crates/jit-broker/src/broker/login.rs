//! QR technician sign-in (D10, design 12): the logon pipe operations, the challenge relay, the login grant and the
//! temporary account, the one-time credential release, binding the resulting logon, and the unlock of an existing
//! technician session.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;

use kajigger_jit_common::logon::{ChallengeState, Credential, LogonOp, LogonRequest, LogonResponse, Surface};
use kajigger_jit_common::ui::{ErrorBody, ReasonCode};

use crate::callers::{self, Caller};
use crate::clock::Deadline;
use crate::grant::{self, Checked};
use crate::journal::{Consumed, LeaseKind, LeaseOpen, Rec, Step};
use crate::sys;
use crate::util;
use crate::wire::{up, LoginChallengeBody};

use super::lease;
use super::model::{Challenge, LeaseState, Live};
use super::{Core, Shared};

/// How long `begin` waits for the server to answer with a challenge.
const BEGIN_WAIT: Duration = Duration::from_secs(15);
/// At most this many challenges per session per minute.
const BEGIN_RATE: usize = 5;

fn fail(id: u64, code: ReasonCode, msg: &str) -> LogonResponse {
    LogonResponse {
        id,
        ok: false,
        error: Some(ErrorBody {
            code,
            message: msg.into(),
            correlation_id: util::new_uuid(),
        }),
        ..Default::default()
    }
}

/// One logon-pipe request. `conn_id` identifies the connection; `caller` is what the connection says.
pub fn handle(shared: &Arc<Shared>, conn_id: u64, caller: &Caller, req: LogonRequest) -> LogonResponse {
    let id = req.id;
    match req.op {
        LogonOp::Begin { surface, session_id } => {
            if let Err(m) = callers::check_logon(caller, &shared.platform.system32, session_id) {
                log::warn!("a logon-pipe caller was refused: {m}");
                return fail(id, ReasonCode::PolicyDenied, "Not available.");
            }
            begin(shared, conn_id, surface, session_id, id)
        }
        LogonOp::Poll { challenge_id } => poll(shared, conn_id, caller, &challenge_id, id),
        LogonOp::Cancel { challenge_id } => {
            let local = {
                let core = shared.lock();
                core.challenges
                    .values()
                    .find(|c| c.conn_id == conn_id && c.server_id.as_deref() == Some(challenge_id.as_str()))
                    .map(|c| c.local_id.clone())
            };
            if let Some(local) = local {
                abandon(shared, &local, true);
            }
            LogonResponse {
                id,
                ok: true,
                ..Default::default()
            }
        }
    }
}

fn begin(shared: &Arc<Shared>, conn_id: u64, surface: Surface, session_id: u32, id: u64) -> LogonResponse {
    if shared.platform.refuses_temp_accounts() {
        return fail(
            id,
            ReasonCode::EnforcementUnavailable,
            "Temporary technician access is not available on this device.",
        );
    }
    let supervisor = shared.supervisor_alive();
    let now = shared.now();
    let local_id = {
        let mut core = shared.lock();
        if !(core.online && core.agent_connected) {
            return fail(
                id,
                ReasonCode::ConnectivityRequired,
                "This device is offline. Temporary technician access needs a connection.",
            );
        }
        if !supervisor {
            return fail(
                id,
                ReasonCode::EnforcementUnavailable,
                "Temporary technician access is not available right now.",
            );
        }
        if !core.policy.as_ref().is_some_and(|p| p.policy.settings.qr_login) {
            return fail(
                id,
                ReasonCode::PolicyDenied,
                "Temporary technician access is turned off for this device.",
            );
        }
        let blocked = if surface == Surface::Unlock {
            core.unlock_blocked()
        } else {
            core.work_blocked()
        };
        if let Some((code, msg)) = blocked {
            return fail(id, code, msg);
        }
        if !core.key_approved() || core.rollback {
            return fail(
                id,
                ReasonCode::EnforcementUnavailable,
                "Temporary technician access is not available right now.",
            );
        }
        if surface == Surface::Unlock && unlock_lease(&core, session_id).is_none() {
            return fail(
                id,
                ReasonCode::PolicyDenied,
                "Only a temporary technician session can be unlocked this way.",
            );
        }
        let recent = core
            .challenges
            .values()
            .filter(|c| c.session_id == session_id && now.wall - c.created_wall < 60)
            .count();
        if recent >= BEGIN_RATE {
            return fail(id, ReasonCode::RateLimited, "Too many attempts. Wait a minute.");
        }
        let qr_s = core
            .policy
            .as_ref()
            .map(|p| p.policy.settings.qr_challenge_s)
            .unwrap_or(60);
        let local_id = util::new_uuid();
        core.challenges.insert(
            local_id.clone(),
            Challenge {
                local_id: local_id.clone(),
                conn_id,
                surface,
                session_id,
                state: ChallengeState::Pending,
                message: None,
                reason: None,
                server_id: None,
                qr_url: None,
                match_code: None,
                // The local limit (policy `qr_challenge_s`, a few seconds of slack); the server's expiry replaces it
                // only when earlier. A challenge the server never decides on (denied, or refused without an answer)
                // therefore reads `expired` to the tile within this window instead of staying pending.
                expires: Deadline::after(&now, qr_s.clamp(15, 300) + 5),
                created_wall: now.wall,
                lease_id: None,
                released: false,
            },
        );
        let surface_text = if surface == Surface::Logon { "logon" } else { "unlock" };
        shared.emit(
            &mut core,
            up::LOGIN_CHALLENGE,
            json!({"local_challenge_id": local_id, "surface": surface_text, "session_id": session_id}),
        );
        local_id
    };
    let deadline = Instant::now() + BEGIN_WAIT;
    let mut core = shared.lock();
    loop {
        if let Some(c) = core.challenges.get(&local_id) {
            if c.state != ChallengeState::Pending {
                // The server refused it before showing a code (or it was canceled meanwhile).
                let msg = c
                    .message
                    .clone()
                    .unwrap_or_else(|| "Temporary technician access was refused.".into());
                let code = refusal_code(c.state, c.reason);
                core.challenges.remove(&local_id);
                return fail(id, code, &msg);
            }
            if let (Some(server_id), Some(url), Some(code)) = (&c.server_id, &c.qr_url, &c.match_code) {
                let left = c.expires.remaining_s(&shared.now());
                return LogonResponse {
                    id,
                    ok: true,
                    challenge_id: Some(server_id.clone()),
                    qr_text: Some(url.clone()),
                    match_code: Some(code.clone()),
                    expires_in_s: Some(left.min(u32::MAX as u64) as u32),
                    device_name: Some(util::clean_text_max(&shared.platform.computer_name, 64)),
                    company_name: core
                        .policy
                        .as_ref()
                        .map(|p| util::clean_text_max(&p.policy.branding.company_name, 128)),
                    ..Default::default()
                };
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            core.challenges.remove(&local_id);
            return fail(
                id,
                ReasonCode::ConnectivityRequired,
                "The server did not answer. Try again.",
            );
        }
        core = shared
            .changed
            .wait_timeout(core, left)
            .map(|(g, _)| g)
            .unwrap_or_else(|e| e.into_inner().0);
    }
}

/// The login lease whose account is signed in to `session_id` (for unlock).
fn unlock_lease(core: &Core, session_id: u32) -> Option<String> {
    let user = sys::sessions::get(session_id)?.user_sid?;
    core.leases
        .values()
        .find(|l| {
            l.kind == LeaseKind::Login
                && l.state == LeaseState::Active
                && !l.closing
                && l.account_sid.as_deref() == Some(user.as_str())
                && l.logon.as_ref().is_some_and(|(s, _)| *s == session_id)
        })
        .map(|l| l.lease_id.clone())
}

/// D10 (amended): the QR URL must be `https://<host>/jit/qr/<challenge_id>` (`http://` only when the agent itself talks
/// to an `http://` server). The host is not compared (the portal's public URL may differ from the agent's), but it
/// must be a plain host: no user information, no query, no fragment, nothing after the path. Pure.
pub fn qr_url_ok(url: &str, server_url: &str, challenge_id: &str) -> bool {
    let scheme = if url.starts_with("https://") {
        "https://"
    } else if url.starts_with("http://") && server_url.starts_with("http://") {
        "http://"
    } else {
        return false;
    };
    if url.len() > 512 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let rest = &url[scheme.len()..];
    let Some(slash) = rest.find('/') else { return false };
    let (host, path) = rest.split_at(slash);
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':' | b'[' | b']'));
    host_ok && path == format!("/jit/qr/{challenge_id}")
}

/// The server's answer to a `login_challenge` envelope.
pub fn on_server_challenge(shared: &Arc<Shared>, b: LoginChallengeBody) {
    let now = shared.now();
    let mut core = shared.lock();
    let server_url = core.file.server_url.clone().unwrap_or_default();
    let Some(c) = core.challenges.get_mut(&b.local_challenge_id) else {
        return;
    };
    if c.server_id.is_some() || c.state != ChallengeState::Pending {
        return;
    }
    let id_ok = !b.challenge_id.is_empty()
        && b.challenge_id.len() <= 128
        && b.challenge_id
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || x == b'-' || x == b'_');
    let code_ok = b.match_code.len() == 6 && b.match_code.bytes().all(|x| x.is_ascii_digit());
    if !id_ok || !code_ok || !qr_url_ok(&b.qr_url, &server_url, &b.challenge_id) {
        log::warn!("a login challenge from the server was refused (shape or URL)");
        c.state = ChallengeState::Failed;
        shared.changed.notify_all();
        return;
    }
    if let Some(t) = util::parse_unix(&b.expires_at) {
        c.expires = Deadline::from_wall(t, &now, Some(600)).earliest(&c.expires);
    }
    c.server_id = Some(b.challenge_id);
    c.qr_url = Some(b.qr_url);
    c.match_code = Some(b.match_code);
    shared.changed.notify_all();
}

fn poll(shared: &Arc<Shared>, conn_id: u64, caller: &Caller, challenge_id: &str, id: u64) -> LogonResponse {
    let now = shared.now();
    let mut core = shared.lock();
    let Some(local_id) = core
        .challenges
        .values()
        .find(|c| c.conn_id == conn_id && c.server_id.as_deref() == Some(challenge_id))
        .map(|c| c.local_id.clone())
    else {
        return fail(id, ReasonCode::BadRequest, "Unknown challenge.");
    };
    let (state, session, lease_id, released) = {
        let c = core.challenges.get_mut(&local_id).expect("present");
        if c.state == ChallengeState::Pending && c.expires.passed(&now) {
            c.state = ChallengeState::Expired;
        }
        (c.state, c.session_id, c.lease_id.clone(), c.released)
    };
    if callers::check_logon(caller, &shared.platform.system32, session).is_err() {
        return fail(id, ReasonCode::PolicyDenied, "Not available.");
    }
    let mut resp = LogonResponse {
        id,
        ok: true,
        state: Some(state),
        ..Default::default()
    };
    resp.message = core.challenges[&local_id].message.clone();
    if state == ChallengeState::Approved && !released {
        let Some(lease_id) = lease_id else { return resp };
        let cred = core
            .leases
            .get(&lease_id)
            .filter(|l| l.is_live() && !l.closing)
            .and_then(|l| {
                Some(Credential {
                    username: l.account.as_ref()?.name.clone(),
                    domain: shared.platform.computer_name.clone(),
                    password: l.password.as_ref()?.to_string(),
                })
            });
        match cred {
            Some(cred) => {
                core.challenges.get_mut(&local_id).expect("present").released = true;
                let _ = core.journal.append(Rec::LeaseStep {
                    lease_id: lease_id.clone(),
                    step: Step::CredentialReleased,
                    actor: Some("broker".into()),
                });
                let sid = core.leases.get(&lease_id).and_then(|l| l.account_sid.clone());
                let name = cred.username.clone();
                let server_id = challenge_id.to_string();
                shared.emit(
                    &mut core,
                    up::LOGIN_STATE,
                    json!({"local_challenge_id": local_id, "challenge_id": server_id, "state": "credential_released",
                           "account": {"sid": sid, "name": name}, "logon": null}),
                );
                resp.credential = Some(cred);
            }
            None => {
                core.challenges.get_mut(&local_id).expect("present").state = ChallengeState::Failed;
                resp.state = Some(ChallengeState::Failed);
            }
        }
    }
    resp
}

/// A `login` or `unlock` grant.
pub fn on_grant(shared: &Arc<Shared>, c: Checked) {
    let g = &c.grant;
    let Some(login) = g.login.clone() else {
        log::warn!("a login grant without login details was refused");
        return;
    };
    let supervisor = shared.supervisor_alive();
    let now = shared.now();
    let mut core = shared.lock();
    let Some(local) = core
        .challenges
        .values()
        .find(|ch| {
            ch.local_id == login.local_challenge_id && ch.server_id.as_deref() == Some(login.challenge_id.as_str())
        })
        .map(|ch| ch.local_id.clone())
    else {
        shared.report_event(
            &mut core,
            "grant_refused",
            "warning",
            "A sign-in grant names no pending challenge.",
            json!({}),
        );
        return;
    };
    let refuse = |core: &mut Core, msg: &str| {
        if let Some(ch) = core.challenges.get_mut(&local) {
            ch.state = ChallengeState::Failed;
            ch.message = Some(msg.to_string());
        }
        shared.changed.notify_all();
        shared.report_event(
            core,
            "grant_refused",
            "warning",
            msg,
            json!({"local_challenge_id": local}),
        );
    };
    {
        let ch = &core.challenges[&local];
        let surface_ok = match g.kind {
            crate::wire::GrantType::Login => ch.surface == Surface::Logon && login.surface == "logon",
            _ => ch.surface == Surface::Unlock && login.surface == "unlock",
        };
        if ch.state != ChallengeState::Pending
            || ch.expires.passed(&now)
            || !surface_ok
            || login.session_id != ch.session_id
        {
            return refuse(
                &mut core,
                "The sign-in grant does not match its challenge, or the challenge expired.",
            );
        }
    }
    if !supervisor {
        return refuse(
            &mut core,
            "The supervisor is not running; temporary sign-in is refused.",
        );
    }
    if shared.platform.refuses_temp_accounts() || !core.policy.as_ref().is_some_and(|p| p.policy.settings.qr_login) {
        return refuse(&mut core, "Temporary sign-in is not allowed on this device.");
    }
    let blocked = if g.kind == crate::wire::GrantType::Unlock {
        core.unlock_blocked()
    } else {
        core.work_blocked()
    };
    if let Some((_, msg)) = blocked {
        return refuse(&mut core, msg);
    }
    let policy = core.policy.clone().expect("checked");
    let secs = match grant::execution_seconds(&c, &policy) {
        Ok(s) => s,
        Err(e) => return refuse(&mut core, e.text()),
    };
    let consumed = Consumed {
        grant_id: g.grant_id.clone(),
        nonce: g.nonce.clone(),
        grant_type: g.kind.as_str().into(),
        local_id: Some(local.clone()),
        lease_id: None,
        boot_id: now.boot_id.clone(),
        at_wall: now.wall,
        attempt_id: g.attempt_id.clone(),
        slot_id: g.slot_id.clone(),
    };
    if g.kind == crate::wire::GrantType::Unlock {
        // Only the existing temporary account and session; the lease is never extended.
        let lease = login.lease_id.clone().unwrap_or_default();
        let ok = core.leases.get(&lease).is_some_and(|l| {
            l.kind == LeaseKind::Login
                && l.state == LeaseState::Active
                && !l.closing
                && l.account_sid.as_deref() == login.account_sid.as_deref()
                && l.logon.as_ref().is_some_and(|(s, _)| *s == login.session_id)
                && l.password.is_some()
                // Only the technician who holds the lease, unless the server marks a security takeover.
                && (login.takeover
                    || l.technician.as_ref().zip(g.technician.as_ref()).is_some_and(|(held, asking)| held.id == asking.id))
        });
        if !ok || unlock_lease(&core, login.session_id).as_deref() != Some(lease.as_str()) {
            return refuse(&mut core, "The unlock grant does not match the technician session.");
        }
        if core
            .journal
            .append(Rec::Consume(Consumed {
                lease_id: Some(lease.clone()),
                ..consumed
            }))
            .is_err()
        {
            return refuse(&mut core, "The journal cannot be written.");
        }
        let ch = core.challenges.get_mut(&local).expect("present");
        ch.lease_id = Some(lease);
        ch.state = ChallengeState::Approved;
        shared.changed.notify_all();
        return;
    }
    // A new login lease: the account is listed in the journal and the backstop armed before it exists.
    let lease_id = util::new_uuid();
    let plan = match lease::fresh_plan(&lease_id) {
        Ok(p) => p,
        Err(e) => return refuse(&mut core, &e.to_string()),
    };
    let logon_s = policy.policy.settings.qr_logon_s.clamp(15, 300);
    let logon_deadline = Deadline::after(&now, logon_s);
    let final_deadline = Deadline::from_wall(c.issued_at.saturating_add(secs as i64), &now, Some(secs));
    if core
        .journal
        .append(Rec::Consume(Consumed {
            lease_id: Some(lease_id.clone()),
            ..consumed
        }))
        .is_err()
    {
        return refuse(&mut core, "The journal cannot be written.");
    }
    let open = LeaseOpen {
        lease_id: lease_id.clone(),
        kind: LeaseKind::Login,
        local_id: Some(local.clone()),
        grant_id: Some(g.grant_id.clone()),
        requester_sid: None,
        session_id: Some(login.session_id),
        account: Some(plan.clone()),
        deadline: logon_deadline.clone(),
        grace_s: 0,
        technician: g.technician.as_ref().map(|t| t.name.clone()),
        parent_lease: None,
        opened_wall: now.wall,
        route: Some(kajigger_jit_common::states::Route::TechnicianLogin),
        attempt_id: None,
    };
    if core.journal.append(Rec::LeaseOpen(open)).is_err() {
        return refuse(&mut core, "The journal cannot be written.");
    }
    let mut live = Live::new(
        &lease_id,
        LeaseKind::Login,
        login.session_id,
        logon_deadline.clone(),
        0,
        now.clone(),
    );
    live.local_id = None;
    live.grant_id = Some(g.grant_id.clone());
    live.account = Some(plan.clone());
    live.max_total_s = policy.policy.settings.login_max_s;
    live.technician = g.technician.clone();
    core.leases.insert(lease_id.clone(), live);
    core.challenges.get_mut(&local).expect("present").lease_id = Some(lease_id.clone());
    drop(core);

    let created = create_account(shared, &lease_id, &plan, &final_deadline);
    let mut core = shared.lock();
    match created {
        Ok((sid, password))
            if core
                .challenges
                .get(&local)
                .is_none_or(|ch| ch.state != ChallengeState::Pending) =>
        {
            // Canceled or revoked while the account was being created: it is removed at once.
            drop(password);
            if let Some(l) = core.leases.get_mut(&lease_id) {
                l.account_sid = Some(sid);
            }
            drop(core);
            pending_final()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&lease_id);
            lease::request_close(shared, &lease_id, "the sign-in was canceled", true);
        }
        Ok((sid, password)) => {
            if let Some(l) = core.leases.get_mut(&lease_id) {
                l.account_sid = Some(sid.clone());
                l.password = Some(password);
                // Until the sign-in is bound, the lease ends at the grant-to-logon deadline.
                l.max_total_s = l.max_total_s.max(1);
            }
            pending_final()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(lease_id.clone(), final_deadline);
            if let Some(ch) = core.challenges.get_mut(&local) {
                ch.state = ChallengeState::Approved;
            }
            let server_id = login.challenge_id.clone();
            shared.emit(
                &mut core,
                up::LOGIN_STATE,
                json!({"local_challenge_id": local, "challenge_id": server_id, "state": "account_created",
                       "account": {"sid": sid, "name": plan.name}, "logon": null}),
            );
            lease::emit_lease(shared, &mut core, &lease_id);
            shared.changed.notify_all();
        }
        Err(e) => {
            log::warn!("the temporary sign-in account was not created: {e}");
            if let Some(ch) = core.challenges.get_mut(&local) {
                ch.state = ChallengeState::Failed;
                ch.message = Some("The temporary account could not be created.".into());
            }
            shared.changed.notify_all();
            let _ = core.journal.append(Rec::LeaseStep {
                lease_id: lease_id.clone(),
                step: Step::StartFailed { details: e.clone() },
                actor: Some("broker".into()),
            });
            drop(core);
            lease::close_now(shared, &lease_id, "the temporary account could not be created");
        }
    }
}

/// Deadlines a login lease gets once its sign-in is bound (kept apart from `Live` so an unbound lease cannot use it).
fn pending_final() -> &'static std::sync::Mutex<std::collections::HashMap<String, Deadline>> {
    static P: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, Deadline>>> =
        std::sync::OnceLock::new();
    P.get_or_init(Default::default)
}

/// The account of a login lease: backstop task (required), marker, hidden, created. Returns the SID and password.
fn create_account(
    shared: &Arc<Shared>,
    lease_id: &str,
    plan: &crate::journal::AccountPlan,
    final_deadline: &Deadline,
) -> Result<(String, zeroize::Zeroizing<String>), String> {
    let broker_exe = shared.paths.broker_exe();
    // Design 7.1: the fixed OS backstop is armed before the account exists. Its time covers the longest the lease
    // can last; the supervisor enforces the shorter grant-to-logon deadline.
    sys::tasks::create_lease_task(lease_id, final_deadline.wall + 120, &broker_exe)
        .map_err(|e| format!("backstop task: {e}"))?;
    sys::reg::write_account_marker(&plan.name, lease_id, None).map_err(|e| format!("marker: {e}"))?;
    sys::reg::hide_account(&plan.name).map_err(|e| format!("hiding: {e}"))?;
    let password = lease::new_password().map_err(|e| e.to_string())?;
    let sid = sys::accounts::create_temp_admin(&plan.name, &password, &plan.comment, final_deadline.wall + 300)
        .map_err(|e| format!("account: {e}"))?;
    {
        let mut core = shared.lock();
        if core
            .journal
            .append(Rec::LeaseStep {
                lease_id: lease_id.into(),
                step: Step::AccountCreated { sid: sid.clone() },
                actor: Some("broker".into()),
            })
            .is_err()
        {
            return Err("the journal cannot be written".into());
        }
    }
    let _ = sys::reg::write_account_marker(&plan.name, lease_id, Some(&sid));
    Ok((sid, password))
}

/// Whether a sign-in by `user` binds to the lease (pure): a QR sign-in lease with no sign-in bound yet, for that
/// account, still `starting` (it is until it is bound), not being closed, and with no close asked for. The state and
/// the close asked for count as much as the closing mark (W3R4-L1): a closure that panics clears its mark and leaves
/// the lease `closing` (W3R3-N2), and such a lease must not be made `active` with its final deadline.
pub fn binds_logon(l: &Live, user: &str) -> bool {
    l.kind == LeaseKind::Login
        && l.logon.is_none()
        && l.state == LeaseState::Starting
        && !l.closing
        && l.close_requested.is_none()
        && l.account_sid.as_deref() == Some(user)
}

/// A session signed in: bind it to a login lease waiting for its account.
pub fn on_logon(shared: &Arc<Shared>, session_id: u32) {
    let Some(entry) = sys::sessions::get(session_id) else {
        return;
    };
    let Some(user) = entry.user_sid else { return };
    let now = shared.now();
    let mut core = shared.lock();
    let Some(lease_id) = core
        .leases
        .values()
        .find(|l| binds_logon(l, &user))
        .map(|l| l.lease_id.clone())
    else {
        return;
    };
    if core.leases[&lease_id].deadline.passed(&now) {
        return;
    }
    let logon_id = entry.logon_id.map(util::logon_id_text).unwrap_or_default();
    let final_deadline = pending_final()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&lease_id);
    let Some(final_deadline) = final_deadline else { return };
    let _ = core.journal.append(Rec::LeaseStep {
        lease_id: lease_id.clone(),
        step: Step::LogonBound {
            session_id,
            logon_id: logon_id.clone(),
        },
        actor: Some("broker".into()),
    });
    let _ = core.journal.append(Rec::LeaseDeadline {
        lease_id: lease_id.clone(),
        deadline: final_deadline.clone(),
    });
    let (sid, name, local) = {
        let l = core.leases.get_mut(&lease_id).expect("present");
        l.logon = Some((session_id, logon_id.clone()));
        l.session_id = session_id;
        l.deadline = final_deadline;
        l.state = LeaseState::Active;
        (
            l.account_sid.clone(),
            l.account.as_ref().map(|a| a.name.clone()),
            core.challenges
                .values()
                .find(|c| c.lease_id.as_deref() == Some(lease_id.as_str()))
                .map(|c| (c.local_id.clone(), c.server_id.clone())),
        )
    };
    let (local_id, server_id) = local.unwrap_or_default();
    shared.emit(
        &mut core,
        up::LOGIN_STATE,
        json!({"local_challenge_id": local_id, "challenge_id": server_id, "state": "signed_in",
               "account": {"sid": sid, "name": name}, "logon": {"session_id": session_id, "logon_id": logon_id}}),
    );
    lease::emit_lease(shared, &mut core, &lease_id);
    // The technician's own session shows the countdown and End access (contract 3.1, kind `login`).
    let owner = core.leases.get(&lease_id).and_then(|l| l.owner());
    let view = core.lease_view(&lease_id);
    shared.ui_event_for(
        &mut core,
        session_id,
        owner,
        kajigger_jit_common::ui::EventKind::RequestUpdated,
        |e| e.request = view,
    );
    log::info!("lease {lease_id}: the technician signed in to session {session_id}");
}

/// Expired challenges, unused accounts past the grant-to-logon deadline, sign-ins not yet bound.
pub fn tick(shared: &Arc<Shared>) {
    let now = shared.now();
    let (unbound, expired_leases) = {
        let mut core = shared.lock();
        let mut changed = false;
        let mut expired = Vec::new();
        for c in core.challenges.values_mut() {
            if c.state == ChallengeState::Pending && c.expires.passed(&now) {
                c.state = ChallengeState::Expired;
                changed = true;
                if let Some(server_id) = c.server_id.clone() {
                    expired.push((c.local_id.clone(), server_id));
                }
            }
        }
        // The portal stops offering a code the device no longer accepts.
        for (local, server_id) in expired {
            shared.emit(
                &mut core,
                up::LOGIN_STATE,
                json!({"local_challenge_id": local, "challenge_id": server_id, "state": "expired", "account": null, "logon": null}),
            );
        }
        core.challenges
            .retain(|_, c| c.state == ChallengeState::Pending || now.wall - c.expires.wall < 600);
        if changed {
            shared.changed.notify_all();
        }
        let waiting: Vec<&Live> = core
            .leases
            .values()
            .filter(|l| l.kind == LeaseKind::Login && l.logon.is_none() && l.is_live() && !l.closing)
            .collect();
        let expired: Vec<String> = waiting
            .iter()
            .filter(|l| l.deadline.passed(&now))
            .map(|l| l.lease_id.clone())
            .collect();
        let unbound = waiting.iter().any(|l| l.account_sid.is_some());
        (unbound, expired)
    };
    for id in expired_leases {
        log::info!("lease {id}: nobody signed in before the deadline; the account is removed");
        {
            let mut core = shared.lock();
            let local = core
                .challenges
                .values()
                .find(|c| c.lease_id.as_deref() == Some(id.as_str()))
                .map(|c| (c.local_id.clone(), c.server_id.clone()));
            let (l, s) = local.unwrap_or_default();
            shared.emit(
                &mut core,
                up::LOGIN_STATE,
                json!({"local_challenge_id": l, "challenge_id": s, "state": "expired", "account": null, "logon": null}),
            );
        }
        pending_final().lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        lease::request_close(shared, &id, "nobody signed in in time", true);
    }
    // A missed session notification must not leave a sign-in unbound: look at the sessions every few seconds.
    if unbound && (now.interrupt_ms / 1000).is_multiple_of(3) {
        // Sessions that cannot be read bind nothing this round; the next round looks again.
        for s in sys::sessions::list().unwrap_or_default() {
            on_logon(shared, s.id);
        }
    }
}

/// A challenge is given up (the tile sent `cancel`, or its connection closed). A pending challenge fails. A sign-in
/// account already created for it and not yet signed in is disabled and removed at once (an unlock challenge never
/// touches its existing session). With `canceled` false (the connection closed), an account whose credential was
/// already released stays until its sign-in or the grant-to-logon deadline.
pub fn abandon(shared: &Arc<Shared>, local_id: &str, canceled: bool) {
    let close = {
        let mut core = shared.lock();
        let Some(c) = core.challenges.get_mut(local_id) else {
            return;
        };
        let unbound_logon = c.surface == Surface::Logon && (canceled || !c.released);
        let lease = c.lease_id.clone();
        let ended = c.state == ChallengeState::Pending || (c.state == ChallengeState::Approved && unbound_logon);
        if ended {
            c.state = ChallengeState::Failed;
            c.message = Some("Canceled.".into());
            shared.changed.notify_all();
        }
        // The server stops showing a challenge it knows as pending (review finding 13).
        if let (true, Some(server_id)) = (ended, c.server_id.clone()) {
            let local = c.local_id.clone();
            shared.emit(
                &mut core,
                up::LOGIN_STATE,
                json!({"local_challenge_id": local, "challenge_id": server_id, "state": "failed", "account": null, "logon": null}),
            );
        }
        // While the account is still being created the creation path sees the failed challenge and closes it.
        lease.filter(|l| {
            unbound_logon
                && core.leases.get(l).is_some_and(|x| {
                    x.kind == LeaseKind::Login && x.logon.is_none() && x.is_live() && x.account_sid.is_some()
                })
        })
    };
    if let Some(lease_id) = close {
        log::info!("lease {lease_id}: the sign-in was canceled; the account is removed");
        pending_final()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&lease_id);
        lease::request_close(shared, &lease_id, "the sign-in was canceled", true);
    }
}

/// The reason code `begin` returns for a challenge that ended before a code was shown (pure): the server's own
/// reason when it gave one, otherwise one that fits the state. Only the broker's own connection checks report
/// `connectivity_required`.
pub fn refusal_code(state: ChallengeState, reason: Option<ReasonCode>) -> ReasonCode {
    match reason {
        Some(r) if r != ReasonCode::Internal => r,
        _ => match state {
            ChallengeState::Denied | ChallengeState::Unavailable => ReasonCode::PolicyDenied,
            ChallengeState::Expired => ReasonCode::ExpiredGrant,
            _ => ReasonCode::Internal,
        },
    }
}

/// The server ended a challenge (`login_challenge_state`): denied, refused, or expired. It ends here at once; the
/// tile's next `poll` reads the state; no account is created for it afterward, and a sign-in account already made
/// for it and not yet signed in is removed (as for `cancel`). An unlock challenge never touches its session. This
/// frame can only take access away, so it is accepted unsigned.
pub fn on_challenge_state(shared: &Arc<Shared>, b: crate::wire::LoginChallengeStateBody) {
    let (state, default_msg) = match b.state.as_str() {
        "denied" => (ChallengeState::Denied, "The technician declined this sign-in."),
        "refused" => (
            ChallengeState::Unavailable,
            "Temporary technician access was refused for this device.",
        ),
        "expired" => (ChallengeState::Expired, "The code expired. Request a new one."),
        other => {
            log::warn!(
                "an unknown login challenge state was ignored: {}",
                util::clean_text_max(other, 32)
            );
            return;
        }
    };
    let close = {
        let mut core = shared.lock();
        let Some(c) = core.challenges.get_mut(&b.local_challenge_id) else {
            return;
        };
        // When both sides know the server's ID, it must match.
        if let (Some(theirs), Some(ours)) = (b.challenge_id.as_deref(), c.server_id.as_deref()) {
            if theirs != ours {
                log::warn!("a login challenge state for another challenge was ignored");
                return;
            }
        }
        let reason = b
            .reason_code
            .as_deref()
            .and_then(|r| serde_json::from_value::<ReasonCode>(serde_json::json!(r)).ok());
        let message = match reason {
            Some(ReasonCode::ConnectivityRequired) => {
                "This device must be online for temporary technician access.".to_string()
            }
            Some(ReasonCode::OutsideTechnicianScope) => "The technician may not sign in to this device.".to_string(),
            Some(ReasonCode::Halted) => "Administrator access is paused on this device.".to_string(),
            _ => default_msg.to_string(),
        };
        let ended = matches!(c.state, ChallengeState::Pending)
            || (c.state == ChallengeState::Approved && c.surface == Surface::Logon);
        if ended {
            c.state = state;
            c.message = Some(message);
            c.reason = reason;
        }
        let lease = c.lease_id.clone().filter(|_| ended && c.surface == Surface::Logon);
        shared.changed.notify_all();
        // A sign-in account already created (and not signed in) goes now; one still being created is removed by the
        // creation path, which sees the challenge is no longer pending.
        lease.filter(|l| {
            core.leases.get(l).is_some_and(|x| {
                x.kind == LeaseKind::Login && x.logon.is_none() && x.is_live() && x.account_sid.is_some()
            })
        })
    };
    if let Some(lease_id) = close {
        pending_final()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&lease_id);
        lease::request_close(shared, &lease_id, "the server ended the sign-in", true);
    }
}

/// Every pending challenge fails (revocation of everything or of a technician).
pub fn invalidate_all(core: &mut Core) {
    for c in core.challenges.values_mut() {
        if c.state == ChallengeState::Pending || (c.state == ChallengeState::Approved && !c.released) {
            c.state = ChallengeState::Failed;
            c.message = Some("Access was revoked.".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{qr_url_ok, refusal_code, ChallengeState, ReasonCode};

    /// W3R4-L1: a sign-in binds only to a QR sign-in lease still `starting`, not closing, with no close asked for. A
    /// lease whose closure panicked after it marked it (the mark cleared, the state left `closing`) is never bound,
    /// nor is one a revoke or the deadline asked to close.
    #[test]
    fn a_sign_in_binds_only_to_a_lease_still_starting() {
        use super::super::model::{LeaseState, Live};
        use super::binds_logon;
        use crate::journal::LeaseKind;
        let now = crate::clock::Now {
            wall: 1_800_000_000,
            interrupt_ms: 1_000,
            boot_id: "b".into(),
        };
        let deadline = crate::clock::Deadline::after(&now, 120);
        let mut l = Live::new("L1", LeaseKind::Login, 2, deadline, 60, now);
        l.account_sid = Some("S-1-5-21-1-2-3-1001".into());
        let user = "S-1-5-21-1-2-3-1001";
        assert!(binds_logon(&l, user));
        assert!(!binds_logon(&l, "S-1-5-21-1-2-3-1002"), "another account");

        // Its closure marked it and panicked; the mark was cleared, the state stays `closing`.
        l.state = LeaseState::Closing;
        assert!(!l.closing);
        assert!(!binds_logon(&l, user));
        // Marked and closing, as before.
        l.closing = true;
        assert!(!binds_logon(&l, user));
        l.closing = false;
        // Ended, or already bound (`active`).
        for state in [
            LeaseState::Active,
            LeaseState::AccessClosed,
            LeaseState::ClosureUnverified,
        ] {
            l.state = state;
            assert!(!binds_logon(&l, user), "{state:?}");
        }
        // Still starting, but a close was asked for (a revoke, the deadline).
        l.state = LeaseState::Starting;
        l.close_requested = Some(("revoked".into(), true));
        assert!(!binds_logon(&l, user));
        l.close_requested = None;
        // Not a sign-in lease, or a sign-in already bound.
        l.logon = Some((3, "0x1234".into()));
        assert!(!binds_logon(&l, user));
        l.logon = None;
        l.kind = LeaseKind::App;
        assert!(!binds_logon(&l, user));
    }

    #[test]
    fn a_server_refusal_keeps_its_reason() {
        // The lab case: refused for policy reads as a policy refusal, not as "cannot reach the server".
        assert_eq!(
            refusal_code(ChallengeState::Unavailable, Some(ReasonCode::PolicyDenied)),
            ReasonCode::PolicyDenied
        );
        assert_eq!(
            refusal_code(ChallengeState::Unavailable, Some(ReasonCode::OutsideTechnicianScope)),
            ReasonCode::OutsideTechnicianScope
        );
        assert_eq!(
            refusal_code(ChallengeState::Unavailable, Some(ReasonCode::ConnectivityRequired)),
            ReasonCode::ConnectivityRequired
        );
        assert_eq!(
            refusal_code(ChallengeState::Unavailable, None),
            ReasonCode::PolicyDenied
        );
        assert_eq!(
            refusal_code(ChallengeState::Unavailable, Some(ReasonCode::Internal)),
            ReasonCode::PolicyDenied
        );
        assert_eq!(refusal_code(ChallengeState::Denied, None), ReasonCode::PolicyDenied);
        assert_eq!(refusal_code(ChallengeState::Expired, None), ReasonCode::ExpiredGrant);
        // A malformed challenge from the server is the server's fault, not the connection's.
        assert_eq!(refusal_code(ChallengeState::Failed, None), ReasonCode::Internal);
    }

    #[test]
    fn qr_urls() {
        let id = "abc-123";
        assert!(qr_url_ok(
            "https://portal.example.com/jit/qr/abc-123",
            "https://rmm.example.com",
            id
        ));
        assert!(qr_url_ok(
            "https://portal.example.com:8443/jit/qr/abc-123",
            "https://x",
            id
        ));
        assert!(!qr_url_ok("http://portal.example.com/jit/qr/abc-123", "https://x", id));
        assert!(qr_url_ok(
            "http://10.0.0.5:8080/jit/qr/abc-123",
            "http://10.0.0.5:8080",
            id
        ));
        assert!(!qr_url_ok("https://evil.example/jit/qr/other", "https://x", id));
        assert!(!qr_url_ok("https://user@evil.example/jit/qr/abc-123", "https://x", id));
        assert!(!qr_url_ok("https://evil.example/jit/qr/abc-123?x=1", "https://x", id));
        assert!(!qr_url_ok("https://evil.example/jit/qr/abc-123#x", "https://x", id));
        assert!(!qr_url_ok("javascript:alert(1)//jit/qr/abc-123", "https://x", id));
        assert!(!qr_url_ok("https:///jit/qr/abc-123", "https://x", id));
    }
}
