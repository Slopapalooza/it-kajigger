//! The native route's approval and release (contract sections 11.2 steps 6 and 7, 11.4, 11.6), glued to WS3's native
//! lease (`broker::sidlease`). WS5b.
//!
//! - A redeemable `decision` for a request an attempt is waiting on sends `attempt` for that prompt ([`on_approved`]).
//!   One that comes after its prompt closed is kept with the request (`attempts::SentRequest`), and a fresh prompt from
//!   the same requester with the same manifest digest sends `attempt` naming it (contract 11.6, `native::evaluate`).
//! - The `native_release` grant that answers it is checked against the attempt (attempt, slot, route, manifest digest
//!   and class: `grant::check_attempt`), the prompt and its consumer (`grant::check_native`), and the requester; then
//!   `sidlease::prepare` holds it and prepares the account disabled, and only then does the tile say "Approved"
//!   ([`on_grant`]). A grant that fails a check is voided and reported, and the attempt ends.
//! - At the user's Yes (`release`) every check of section 11.4 is made again, in order (`release::check`), right
//!   before `sidlease::release` writes the one synced record and enables the account; the credential goes in the
//!   answer to `release` and nowhere else ([`release`]). A refused release is final, never retried: a held grant is
//!   voided, the prepared account closed, and the tile shows the request as not approved. Only a refusal that
//!   changes nothing (an automatic `release` the last status did not offer, an attempt that is not ready) keeps it.
//! - `ack`, a new provider instance, the prompt closing, and the released instance leaving go to the lease
//!   ([`ack`], [`instance_left`]).
//! - The file the prompt names stays held from the reading until the lease's first process is recorded or the lease
//!   closes (N13, W3V2-M1): [`hold_file`]. The route-wide process watch (`procwatch`) hands every process of a native
//!   lease's account to `sidlease::on_first_process`; no lease is prepared or released while that watch is not live.
//!
//! Lock order: core, then registry. `sidlease` takes the core lock itself, so it is never called with either held.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kajigger_jit_common::elevate::{AckOutcome, ElevResponse, ReleaseTrigger, RELEASE_WAIT_MS};
use kajigger_jit_common::logon::Credential;
use kajigger_jit_common::states::{AttemptState, Continuation, ExchangeState, PromptKind, Route, RouteState};
use kajigger_jit_common::ui::ReasonCode;

use super::attempts::{Attempt, HeldGrant, NativeDecision};
use super::correlate::{self, Account, Host};
use super::release::{self, Found};
use super::tile::Show;
use super::{consumer, host, observe, procwatch, registry, watch, Conn, Shared};
use crate::broker::sidlease::{self, HeldFile, PrepareInput};
use crate::evidence::observed::Examined;
use crate::grant::{self, Checked};
use crate::sys::pipe::ClientProcess;
use crate::wire::v2::{Attempt as AttemptBody, AttemptNative, Decision};
use crate::wire::{up, NativeAutoContinue};

/// How often the holder of a native lease's file looks at the lease.
const HOLD_LOOK: Duration = Duration::from_millis(500);
/// The attempt's grant window after `attempt`, beyond the policy's `attempt_grant_s` (as Run now allows).
const ATTEMPT_SLACK_S: u64 = 30;

/// A redeemable `decision` for a native request (section 11.2 step 6): every live attempt that sent it, is waiting,
/// and holds no grant sends `attempt` for its prompt, naming the decision and its slot.
pub fn on_approved(shared: &Arc<Shared>, d: &Decision) {
    if d.route != Route::NativeUac {
        log::warn!(
            "a decision for another route was ignored for native request {}",
            d.local_id
        );
        return;
    }
    let Some(slot_id) = d.slot_id.clone().filter(|s| crate::util::is_uuid(s)) else {
        log::warn!("a native decision without a slot was ignored");
        return;
    };
    let now = shared.now();
    let mut core = shared.lock();
    let grant_s = grant_s(&core);
    let bodies: Vec<AttemptBody> = {
        let mut reg = registry();
        let ids: Vec<String> = reg
            .by_local_id(&d.local_id)
            .iter()
            .filter(|a| a.is_live() && a.state == AttemptState::Waiting && a.held.is_none() && a.replaced_by.is_none())
            .map(|a| a.attempt_id.clone())
            .collect();
        ids.iter()
            .filter_map(|id| {
                let a = reg.get_mut(id)?;
                a.decision = Some(NativeDecision {
                    request_id: d.request_id,
                    decision_id: d.decision_id,
                    slot_id: slot_id.clone(),
                });
                attempt_body(a, now.wall, grant_s)
            })
            .collect()
    };
    for body in bodies {
        send_attempt(shared, &mut core, &body);
    }
}

/// The grant window an `attempt` asks for: the policy's `attempt_grant_s`.
pub(super) fn grant_s(core: &super::Core) -> u64 {
    core.policy
        .as_ref()
        .map(grant::attempt_grant_s)
        .unwrap_or(grant::ATTEMPT_GRANT_MAX_S)
}

/// The `attempt` of an attempt bound to a redeemable decision (its local ID, manifest digest and decision set): it
/// asks for the attempt's `native_release` grant. `None` while any of them is missing.
pub(super) fn attempt_body(a: &Attempt, now_wall: i64, grant_s: u64) -> Option<AttemptBody> {
    let (Some(local_id), Some(digest), Some(d)) = (a.local_id.clone(), a.manifest_digest.clone(), a.decision.as_ref())
    else {
        return None;
    };
    Some(AttemptBody {
        attempt_id: a.attempt_id.clone(),
        local_id,
        request_id: d.request_id,
        decision_id: d.decision_id,
        slot_id: d.slot_id.clone(),
        route: Route::NativeUac,
        manifest_version: 2,
        manifest_digest: digest,
        requester: a.requester.clone(),
        state: AttemptState::Waiting,
        created_at: crate::util::rfc3339_unix(now_wall),
        expires_at: crate::util::rfc3339_unix(now_wall + (grant_s + ATTEMPT_SLACK_S) as i64),
        intent_id: None,
        native: Some(AttemptNative {
            prompt_id: a.prompt_id.clone(),
            evidence_class: a.evidence_class,
            host: a.facts.clone(),
        }),
    })
}

/// Sends `attempt` (journaled like every upward message).
pub(super) fn send_attempt(shared: &Shared, core: &mut super::Core, body: &AttemptBody) {
    log::info!("native attempt {} asks for its grant", body.attempt_id);
    if let Ok(v) = serde_json::to_value(body) {
        shared.emit(core, up::ATTEMPT, v);
    }
}

/// A verified `native_release` grant (from `server::on_grant`): checked against its attempt, prompt, consumer and
/// requester, then held with the account prepared (`sidlease::prepare`). Only then does the tile say "Approved by
/// <name>", with the name and the lease length from the grant.
pub fn on_grant(shared: &Arc<Shared>, checked: Checked) {
    let g = &checked.grant;
    let now = shared.now();
    let found = {
        let reg = registry();
        g.attempt_id
            .as_deref()
            .and_then(|id| reg.get(id))
            .filter(|a| a.is_live() && a.state == AttemptState::Waiting && a.held.is_none() && a.replaced_by.is_none())
            .cloned()
    };
    let Some(a) = found else {
        log::info!("a native grant for no waiting attempt was voided");
        void(shared, &checked, None, ReasonCode::StaleAttempt);
        return;
    };
    // `sidlease::prepare` refuses while the process-creation watch is down (W3V2-M2).
    let refusal = grant_refusal(&checked.grant, &a, now.wall);
    if let Some(code) = refusal {
        log::warn!(
            "native grant {} refused for attempt {}: {code:?}",
            g.grant_id,
            a.attempt_id
        );
        void(shared, &checked, Some(&a.attempt_id), code);
        return;
    }
    // The first process is compared with the held file, by identity and normalized NT path, for every program
    // prompt whose file was opened (N13, W3V2-M1). A held file whose path cannot be read refuses the lease.
    let prompt_kind = a.observation.as_ref().map(|o| o.kind).unwrap_or(PromptKind::Unknown);
    let expected_file = match expected_file(prompt_kind, a.examined.as_deref(), held_file) {
        Ok(f) => f,
        Err((code, msg)) => {
            log::warn!("native attempt {}: the account was not prepared: {msg}", a.attempt_id);
            void(shared, &checked, Some(&a.attempt_id), code);
            return;
        }
    };
    let prepared = sidlease::prepare(
        shared,
        PrepareInput {
            local_id: a.local_id.as_deref().unwrap_or_default(),
            attempt_id: &a.attempt_id,
            session_id: a.facts.session_id,
            requester_sid: &a.requester.sid,
            requester_logon: &a.requester.logon_id,
            checked: &checked,
            prompt_kind,
            evidence_class: a.evidence_class,
            class_reason: a.class_reason,
            expected_file,
        },
    );
    let p = match prepared {
        Ok(p) => p,
        Err((code, msg)) => {
            log::warn!("native attempt {}: the account was not prepared: {msg}", a.attempt_id);
            void(shared, &checked, Some(&a.attempt_id), code);
            return;
        }
    };
    if let Some(e) = &a.examined {
        if !hold_file(shared, &p.lease_id, e.clone()) {
            // Without the hold the path is not pinned, and the comparison by path would mean nothing: fail closed.
            sidlease::abandon(shared, &p.lease_id, ReasonCode::EnforcementUnavailable);
            void(
                shared,
                &checked,
                Some(&a.attempt_id),
                ReasonCode::EnforcementUnavailable,
            );
            return;
        }
    }
    let approver = g
        .technician
        .as_ref()
        .map(|t| crate::util::clean_text_max(&t.name, 128))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "IT".into());
    let minutes = g.execution_seconds.div_ceil(60).max(1);
    let grant_auto = g.native.as_ref().is_some_and(|n| n.continuation == Continuation::Auto);
    let mut core = shared.lock();
    let setting_on = core
        .policy
        .as_ref()
        .is_some_and(|p| p.policy.settings.native_auto_continue == NativeAutoContinue::On);
    let route_auto = super::super::caps::capabilities().routes.native_uac.continuation == Some(Continuation::Auto);
    let auto = setting_on && route_auto && grant_auto;
    let kept = {
        let mut reg = registry();
        let kept = match reg
            .get_mut(&a.attempt_id)
            .filter(|x| x.is_live() && x.state == AttemptState::Waiting)
        {
            Some(x) => {
                x.lease_id = Some(p.lease_id.clone());
                x.account_name = Some(p.account_name.clone());
                x.account_sid = Some(p.account_sid.clone());
                x.held = Some(HeldGrant {
                    grant_id: p.grant_id.clone(),
                    policy_revision: g.policy_revision,
                    evidence_max_age_s: g.evidence.as_ref().map(|e| e.max_age_s),
                });
                x.auto_allowed = auto;
                x.state = AttemptState::Ready;
                true
            }
            None => false,
        };
        if kept {
            // The approved text adds that the work starts without a second Yes only where that can happen.
            let auto_text = auto && a.sent_by_user && !a.left_after_yes;
            reg.set_show(
                &a.attempt_id,
                Show::Approved {
                    approver,
                    minutes,
                    auto: auto_text,
                },
            );
        }
        kept
    };
    if kept {
        log::info!(
            "native attempt {} is approved; lease {} prepared",
            a.attempt_id,
            p.lease_id
        );
        super::send_update(shared, &mut core, &a.attempt_id, None);
        drop(core);
        super::notify();
    } else {
        // The prompt closed while the account was prepared: nothing waits for it.
        drop(core);
        sidlease::abandon(shared, &p.lease_id, ReasonCode::PromptClosed);
    }
}

/// What a `native_release` grant must name beyond what `grant::verify` checked: the attempt's slot, route, digest and
/// class; this prompt and its verified consumer; and the requester's SID, logon session and session. `None` when it
/// names all of them.
fn grant_refusal(g: &crate::wire::Grant, a: &super::attempts::Attempt, now_wall: i64) -> Option<ReasonCode> {
    let (Some(decision), Some(digest)) = (a.decision.as_ref(), a.manifest_digest.as_deref()) else {
        return Some(ReasonCode::StaleAttempt);
    };
    // C3: the evidence a native release relies on is the prompt read again at release (check 4), with the file held
    // and the host verified then; the grant's `evidence.max_age_s` is counted from that read
    // (`release::evidence_fresh`), never from the prompt's first read. Counted from the first read, the tile's time
    // plus the wait for an approval (up to 105 s) passed the server's 120 s and voided a good approval.
    let evidence_at = now_wall;
    let ev = a.evidence.as_ref();
    // The scan counts only when it is bound to the held content and found nothing (D28).
    let scan = ev.and_then(|e| {
        let covers = crate::evidence::scan_covers(&e.scan, &e.sha256, a.examined.as_ref().map(|x| x.identity()))
            && e.scan.result == crate::wire::scan_result::NO_DETECTION;
        let at = e.scan.at.as_deref().and_then(crate::util::parse_unix);
        at.filter(|_| covers).map(|t| (t, e.sha256.as_str()))
    });
    let facts = grant::AttemptFacts {
        attempt_id: &a.attempt_id,
        slot_id: &decision.slot_id,
        route: Route::NativeUac,
        manifest_digest: digest,
        evidence_at,
        scan,
        sha256: ev.map(|e| e.sha256.as_str()),
        class: Some(a.evidence_class),
    };
    let host = grant::NativeHost {
        prompt_id: &a.prompt_id,
        image: &a.facts.image,
        pid: a.facts.pid,
        created_at: &a.facts.created_at,
        session_id: a.facts.session_id,
    };
    let requester_same = g.requester.as_ref().is_some_and(|r| {
        r.sid.eq_ignore_ascii_case(&a.requester.sid)
            && r.logon_id.eq_ignore_ascii_case(&a.requester.logon_id)
            && r.session_id == a.requester.session_id
    });
    if g.local_id.as_deref() != a.local_id.as_deref() || g.decision_id != Some(decision.decision_id) {
        return Some(ReasonCode::StaleAttempt);
    }
    if let Err(e) = grant::check_attempt(g, &facts, now_wall).and_then(|_| grant::check_native(g, &host)) {
        return Some(e.code());
    }
    (!requester_same).then_some(ReasonCode::ChangedSession)
}

/// Voids a grant that will not be held, reports it, and ends its attempt (when it names a live one) with the reason;
/// the tile says the request was not approved.
fn void(shared: &Arc<Shared>, checked: &Checked, attempt_id: Option<&str>, code: ReasonCode) {
    let g = &checked.grant;
    let mut core = shared.lock();
    super::super::runnow::void_grant(
        shared,
        &mut core,
        &g.grant_id,
        g.attempt_id.as_deref(),
        g.slot_id.as_deref(),
        code,
    );
    if let Some(id) = attempt_id {
        let ended = registry().finish(id, AttemptState::Stale, code, Show::NotApproved, Instant::now());
        if ended {
            super::send_update(shared, &mut core, id, None);
        }
    }
    drop(core);
    super::notify();
}

/// What a native lease's first process is compared with (WS3 decision 43): for a program prompt whose file the broker
/// holds, that file (`held`); otherwise nothing. A held file whose location cannot be read refuses the lease like any
/// other prepare refusal: going on without it would skip the comparison (fail open). The user can still sign in with
/// an administrator's password (D5).
pub(super) fn expected_file<E: ?Sized>(
    prompt_kind: PromptKind,
    examined: Option<&E>,
    held: impl FnOnce(&E) -> std::io::Result<HeldFile>,
) -> Result<Option<HeldFile>, (ReasonCode, String)> {
    match examined.filter(|_| prompt_kind == PromptKind::Program) {
        None => Ok(None),
        Some(e) => held(e)
            .map(Some)
            .map_err(|_| (ReasonCode::EnforcementUnavailable, LOCATION_UNREAD.to_string())),
    }
}

/// The reason a native lease is refused when its held file's location cannot be read.
pub(super) const LOCATION_UNREAD: &str = "The program's location could not be read.";

/// The held file as WS3 compares the first process with it, all read from the held handle: its identity, its
/// normalized NT path (WS4 `Examined::nt_path`) and its NT path as opened, 8.3 short names kept
/// (`Examined::nt_path_opened`, W3V3-L2). Either path unreadable, or read as nothing, refuses the lease.
fn held_file(e: &Examined) -> std::io::Result<HeldFile> {
    Ok(HeldFile {
        identity: e.identity(),
        nt_path: some_path(e.nt_path()?)?,
        nt_path_opened: some_path(e.nt_path_opened()?)?,
    })
}

/// A path read from the held handle, refused when it is empty: an empty name would compare with nothing.
fn some_path(path: String) -> std::io::Result<String> {
    if path.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the held file's path read as empty",
        ));
    }
    Ok(path)
}

/// Keeps the file the prompt names held (deny write and delete) for `lease_id` until the lease's first process is
/// recorded or the lease closes (section 11.5, N13; W3V2-M1): the held handle pins the path against a rename, so it
/// is kept through `failed` too, when a late sign-in can still start a process. False when it cannot be kept.
fn hold_file(shared: &Arc<Shared>, lease_id: &str, file: Arc<Examined>) -> bool {
    let s = shared.clone();
    let id = lease_id.to_string();
    let spawned = std::thread::Builder::new().name("native-hold".into()).spawn(move || {
        let _held = file;
        loop {
            let done = {
                let core = s.lock();
                match core.journal.state().leases.get(&id) {
                    Some(v) => hold_done(
                        v.closed.is_some(),
                        v.exchange.as_ref().is_some_and(|x| x.first_process.is_some()),
                    ),
                    None => true,
                }
            };
            if done || s.stop.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(HOLD_LOOK);
        }
    });
    match spawned {
        Ok(_) => true,
        Err(e) => {
            log::warn!("native lease {lease_id}: the file could not stay held: {e}");
            false
        }
    }
}

/// Whether the held file can be let go (pure): the lease closed, or its first process is recorded.
fn hold_done(closed: bool, first_recorded: bool) -> bool {
    closed || first_recorded
}

/// How long the broker may take to answer `release`, from reading it: well below the provider's own wait
/// (`RELEASE_WAIT_MS`), so nothing is consumed for an answer the provider no longer waits for (WS5b review B5).
const RELEASE_BUDGET: Duration = Duration::from_millis(RELEASE_WAIT_MS as u64 - 1_000);
/// The reread at release (check 4), within the budget: a slow observer is refused before anything is consumed.
const REREAD_LIMIT: Duration = Duration::from_millis(2_000);
/// How long the release waits for the sign-in watch to open the Security log.
const SIGN_IN_WATCH_WAIT: Duration = Duration::from_millis(500);
/// Kept back from the budget for `sidlease::release` (its synced journal write) and the answer.
const RELEASE_RESERVE: Duration = Duration::from_millis(500);
/// The most a release's canary has from its ask (decision 86): the budget less the reserve, with the reread and the
/// sign-in watch running meanwhile. Shorter than `procwatch::MAX_DELAY`: a canary that lands after it still renews
/// the watch but comes too late for that release, which is refused (procwatch's module doc gives the trade).
pub(super) const CANARY_WINDOW: Duration = RELEASE_BUDGET.saturating_sub(RELEASE_RESERVE);

/// The provider's `release` (section 11.4): the reread, the watches, then every check in order on fresh facts
/// (`release::check`), then `sidlease::release` and the credential in the answer. Everything slow comes before the
/// checks and nothing slow after the journal write, all within [`RELEASE_BUDGET`] (B5); check 2 is read with the
/// others, under the core lock, right before `sidlease::release` (B6). Returns whether the connection goes on.
pub fn release(
    shared: &Arc<Shared>,
    link: &Conn,
    id: u64,
    attempt_id: &str,
    trigger: ReleaseTrigger,
    client: &ClientProcess,
) -> bool {
    let now = Instant::now();
    let deadline = now + RELEASE_BUDGET;
    let snapshot = {
        let reg = registry();
        let a = reg.get(attempt_id).cloned();
        let offers = a.as_ref().is_some_and(|a| a.status_at(now).auto_continue);
        a.map(|a| (a, offers))
    };
    let Some((a, offers_now)) = snapshot else {
        return link.answer(&refused(id, attempt_id, ReasonCode::StaleAttempt));
    };
    if let Err(r) = release::accept_trigger(trigger, a.last_sent_auto, offers_now) {
        return link.answer(&refused(id, attempt_id, r.reason));
    }
    // Only an attempt that can release is worth the slow steps; check 2 itself is read again below.
    let ready = ready_to_release(&a);
    // W1, X4: the canary is asked for now and its answer collected after the reread, so the two waits overlap.
    let ask = ready.then(|| procwatch::ask(shared));
    // Check 4 reads the prompt again, without opening anything, within its limit. The grant's evidence age is counted
    // from this reading (C3), on the monotonic clock since both ends are in this call (W5V2-N1), and only when the
    // observer returned a reading (W5V2-L1).
    let (reading_at, reread) = if ready {
        let raw = observe::read(
            &shared.paths.broker_exe(),
            a.facts.session_id,
            client.pid,
            a.window,
            false,
            REREAD_LIMIT,
        );
        let prompt = raw.and_then(|raw| observe::prompt_of(&raw, crate::util::rfc3339_unix(shared.now().wall)));
        (prompt.as_ref().map(|_| Instant::now()), prompt)
    } else {
        (None, None)
    };
    // The sign-in watch opens the Security log before anything is consumed, so no failed sign-in is missed.
    if let (true, Some(sid), Some(name)) = (ready, a.account_sid.clone(), a.account_name.clone()) {
        watch::start(
            shared,
            watch::Target {
                lease_id: a.lease_id.clone().unwrap_or_default(),
                account: Account {
                    sid,
                    name,
                    domain: shared.platform.computer_name.clone(),
                },
                host: Host {
                    pid: a.host.pid,
                    image: a.facts.image.clone(),
                },
            },
            SIGN_IN_WATCH_WAIT,
        );
    }
    // W1: a canary created during this release must be noticed before the credential can leave, so the first
    // process will be too.
    // At most `CANARY_WINDOW` from the ask (decision 86).
    let proof_time = deadline
        .saturating_duration_since(Instant::now())
        .saturating_sub(RELEASE_RESERVE)
        .min(CANARY_WINDOW);
    let watch_proven = ask.is_some_and(|t| procwatch::proven(shared, t, proof_time));
    let session = crate::sys::sessions::get(a.facts.session_id);
    let seen = session.as_ref().map(|e| {
        (
            e.state == crate::sys::sessions::ConnectState::Active,
            e.user_sid.as_deref(),
        )
    });
    let scope = host::scope(a.facts.session_id, a.window);
    let found = {
        let core = shared.lock();
        let reg = registry();
        let now_a = reg.get(attempt_id);
        Found {
            host_same: client.still_same()
                && a.host.pid == client.pid
                && a.host.created == client.created
                && now_a.is_some_and(|x| x.conn == a.conn),
            attempt_ready: now_a.is_some_and(|x| ready_to_release(x) && x.lease_id == a.lease_id),
            grant: match (now_a.and_then(|x| x.held.as_ref()), a.held.as_ref()) {
                (Some(now_held), Some(held)) if now_held.grant_id == held.grant_id => Ok(()),
                _ => Err(ReasonCode::StaleAttempt),
            },
            evidence_fresh: release::evidence_fresh(
                a.held.as_ref().and_then(|h| h.evidence_max_age_s),
                a.evidence_class,
                a.class_reason,
                reading_at,
                Instant::now(),
            ),
            evidence_same: release::unchanged(a.prompt.as_ref(), reread.as_ref())
                && a.examined.as_ref().is_none_or(|e| e.still_same()),
            policy_current: core
                .policy
                .as_ref()
                .is_some_and(|p| a.held.as_ref().is_some_and(|h| p.revision() >= h.policy_revision)),
            route_open: core.work_blocked().is_none() && shared.route_state(Route::NativeUac) == RouteState::Certified,
            session_same: super::same_session(&a.requester.sid, seen),
            in_scope: consumer::scope_issues(&scope).is_empty(),
            watch_proven,
        }
    };
    if let Err(r) = release::check(&found) {
        if r.void_grant {
            refuse_final(shared, &a, r.reason);
        }
        log::info!("native attempt {attempt_id}: release refused ({:?})", r.reason);
        return link.answer(&refused(id, attempt_id, r.reason));
    }
    if Instant::now() >= deadline {
        // The provider may no longer wait for the answer: nothing is consumed (B5).
        log::warn!("native attempt {attempt_id}: the release checks took too long; refused");
        refuse_final(shared, &a, ReasonCode::EnforcementUnavailable);
        return link.answer(&refused(id, attempt_id, ReasonCode::EnforcementUnavailable));
    }
    let lease_id = a.lease_id.clone().unwrap_or_default();
    let password = match sidlease::release(shared, &lease_id) {
        Ok(p) => p,
        Err((code, msg)) => {
            // Final, never retried (the coordinator's ruling): the tile shows the request as not approved.
            log::warn!("native attempt {attempt_id}: the release was refused: {msg}");
            refuse_final(shared, &a, code);
            return link.answer(&refused(id, attempt_id, code));
        }
    };
    // `released` only on an attempt still live and ready (B6): one that ended in the meantime gets no credential, and
    // its lease takes the `dropped` path at once (X6), so the account does not stay enabled until `native_auth_s`.
    let marked = {
        let mut core = shared.lock();
        let marked = {
            let mut reg = registry();
            let marked = match reg
                .get_mut(attempt_id)
                .filter(|x| x.is_live() && x.state == AttemptState::Ready)
            {
                Some(x) => {
                    x.state = AttemptState::Released;
                    // From here the lease's holder keeps the file (`hold_file`) and lets it go as section 11.5 says.
                    x.examined = None;
                    true
                }
                None => false,
            };
            if marked {
                reg.set_show(attempt_id, Show::Released);
                // A release uses the approval: no fresh prompt matches its request again (contract 11.6).
                reg.request_used(attempt_id);
            }
            marked
        };
        if marked {
            super::send_update(shared, &mut core, attempt_id, None);
        }
        marked
    };
    if !marked {
        log::warn!(
            "native attempt {attempt_id} ended during its release: the credential of lease {lease_id} is not sent"
        );
        // Windows never got it: the truth is `dropped`, which closes the credential now.
        sidlease::on_ack(shared, &lease_id, false);
        return link.answer(&refused(id, attempt_id, ReasonCode::StaleAttempt));
    }
    super::notify();
    log::info!("native attempt {attempt_id}: the credential of lease {lease_id} went to the verified prompt");
    let response = ElevResponse {
        credential: Some(Credential {
            username: a.account_name.clone().unwrap_or_default(),
            domain: shared.platform.computer_name.clone(),
            password: (*password).clone(),
        }),
        ..super::ok(id)
    };
    // Without an answer the credential counts as released; section 11.5 finds its outcome.
    link.answer_secret(&response)
}

/// Check 2 (pure): the attempt is live, `ready`, not replaced, and holds a prepared lease and its grant.
fn ready_to_release(a: &super::attempts::Attempt) -> bool {
    a.is_live() && a.state == AttemptState::Ready && a.replaced_by.is_none() && a.lease_id.is_some() && a.held.is_some()
}

/// A refused `release` that ends the attempt: the prepared account is closed and the held grant voided
/// (`sidlease::abandon`, harmless when the release already closed it), the attempt ends `stale`, and the tile shows
/// the request as not approved.
fn refuse_final(shared: &Arc<Shared>, a: &super::attempts::Attempt, code: ReasonCode) {
    if let Some(lease_id) = &a.lease_id {
        sidlease::abandon(shared, lease_id, code);
    }
    let mut core = shared.lock();
    let ended = registry().finish(
        &a.attempt_id,
        AttemptState::Stale,
        code,
        Show::NotApproved,
        Instant::now(),
    );
    if ended {
        super::send_update(shared, &mut core, &a.attempt_id, None);
    }
    drop(core);
    super::notify();
}

/// The refused answer to `release`, with the tile's current status.
fn refused(id: u64, attempt_id: &str, code: ReasonCode) -> ElevResponse {
    let status = registry().sent_status(attempt_id, Instant::now());
    ElevResponse {
        status,
        ..super::error(id, code, release_text(code))
    }
}

fn release_text(code: ReasonCode) -> &'static str {
    match code {
        ReasonCode::StaleAttempt => "This approval cannot be used now.",
        ReasonCode::ExpiredGrant => "The approval expired.",
        ReasonCode::EvidenceChanged => "The prompt changed since IT approved it.",
        ReasonCode::ChangedSession => "The session changed since IT approved it.",
        ReasonCode::ConsumerUnverified => "This prompt could not be verified again.",
        _ => "The approval could not be used.",
    }
}

/// The provider's `ack` after a release: what it did with the credential (section 11.4). Only the first counts.
pub fn ack(shared: &Arc<Shared>, attempt_id: &str, outcome: AckOutcome) {
    let lease_id = {
        let mut reg = registry();
        match reg.get_mut(attempt_id) {
            Some(a) if a.state == AttemptState::Released && a.acked.is_none() => {
                a.acked = Some(outcome == AckOutcome::Returned);
                a.lease_id.clone()
            }
            _ => None,
        }
    };
    if let Some(lease_id) = lease_id {
        sidlease::on_ack(shared, &lease_id, outcome == AckOutcome::Returned);
    }
}

/// How a provider instance left its prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// `bye`, or the connection ended, while the host process lives.
    Instance,
    /// The host process ended.
    Host,
    /// A newer provider instance in the same prompt replaced this one.
    Replaced,
}

/// A provider instance left (section 11.5, 11.6). Before the release, a prepared lease is abandoned (its grant voided,
/// its account closed). After it, the lease hears each of these once: a newer instance in the same prompt (`failed`
/// when no sign-in was seen), the host ending (`unconfirmed` or `unused` later), and the released instance leaving
/// while the host lives, after which the host is watched: still alive 5 seconds later with no logon session of the
/// account is a failed sign-in (N16, provisional), and its end is reported when it comes.
pub fn instance_left(shared: &Arc<Shared>, attempt_id: &str, how: Left, client: Option<&ClientProcess>) {
    let Some((state, lease_id)) = lease_of(attempt_id) else {
        return;
    };
    let host = client.filter(|c| c.running()).map(|c| (c.pid, c.created));
    match left_action(state == AttemptState::Released, how, host.is_some()) {
        LeftAction::Abandon(reason) => {
            if tell_once(attempt_id, TOLD_ENDED) {
                sidlease::abandon(shared, &lease_id, reason);
            }
        }
        LeftAction::NewInstance => {
            if tell_once(attempt_id, TOLD_REPLACED) {
                sidlease::on_new_instance(shared, &lease_id);
            }
        }
        LeftAction::HostEnded => host_ended(shared, attempt_id, &lease_id),
        LeftAction::WatchHost => {
            if let (Some(host), true) = (host, tell_once(attempt_id, TOLD_LEFT)) {
                watch_host(shared, attempt_id, &lease_id, host);
            }
        }
    }
}

/// What the lease hears when a provider instance leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LeftAction {
    /// Before the release: the prepared lease is abandoned with this reason.
    Abandon(ReasonCode),
    /// `sidlease::on_new_instance`.
    NewInstance,
    /// `sidlease::on_host_ended`.
    HostEnded,
    /// The host lives: it is watched for N16 and its end.
    WatchHost,
}

/// [`instance_left`]'s choice (pure): `released` is whether the attempt released; `host_running` whether the
/// prompt's host process still runs.
pub(super) fn left_action(released: bool, how: Left, host_running: bool) -> LeftAction {
    if !released {
        return LeftAction::Abandon(match how {
            Left::Replaced => ReasonCode::StaleAttempt,
            _ => ReasonCode::PromptClosed,
        });
    }
    match how {
        Left::Replaced => LeftAction::NewInstance,
        Left::Instance if host_running => LeftAction::WatchHost,
        Left::Instance | Left::Host => LeftAction::HostEnded,
    }
}

/// An attempt ended before its release (the request ended, the decision can no longer be used, the server ended the
/// attempt, the session changed): a prepared lease is abandoned, its grant voided and its account closed. A released
/// attempt's lease goes on (section 11.5).
pub fn ended(shared: &Arc<Shared>, attempt_id: &str, reason: ReasonCode) {
    let Some((state, lease_id)) = lease_of(attempt_id) else {
        return;
    };
    if state != AttemptState::Released && tell_once(attempt_id, TOLD_ENDED) {
        sidlease::abandon(shared, &lease_id, reason);
    }
}

const TOLD_ENDED: u8 = 1;
const TOLD_REPLACED: u8 = 2;
const TOLD_HOST: u8 = 4;
const TOLD_LEFT: u8 = 8;

/// The attempt's state and its prepared lease, if it has one.
fn lease_of(attempt_id: &str) -> Option<(AttemptState, String)> {
    let reg = registry();
    let a = reg.get(attempt_id)?;
    Some((a.state, a.lease_id.clone()?))
}

/// Records that the lease was told `what` about this attempt; false when it already was.
fn tell_once(attempt_id: &str, what: u8) -> bool {
    let mut reg = registry();
    let Some(a) = reg.get_mut(attempt_id) else { return false };
    if a.lease_told & what != 0 {
        return false;
    }
    a.lease_told |= what;
    true
}

fn host_ended(shared: &Arc<Shared>, attempt_id: &str, lease_id: &str) {
    if tell_once(attempt_id, TOLD_HOST) {
        sidlease::on_host_ended(shared, lease_id);
    }
}

/// How long the host of a released instance that left is watched at most.
const HOST_WATCH_MAX: Duration = Duration::from_secs(30 * 60);

/// Watches the host of a released instance that left, by its process ID and creation time, while the exchange is
/// still `released`: 5 seconds on, a living host and no logon session of the account is a failed sign-in (N16); the
/// host's end is reported when it comes.
fn watch_host(shared: &Arc<Shared>, attempt_id: &str, lease_id: &str, host: (u32, u64)) {
    let s = shared.clone();
    let attempt = attempt_id.to_string();
    let lease = lease_id.to_string();
    let spawned = std::thread::Builder::new().name("native-host".into()).spawn(move || {
        let start = Instant::now();
        let mut n16_done = false;
        loop {
            std::thread::sleep(HOLD_LOOK);
            let (pid, created) = host;
            let lives = crate::sys::pipe::process_basics(pid).is_ok_and(|b| b.created == created);
            let exchange = {
                let core = s.lock();
                core.journal
                    .state()
                    .leases
                    .get(&lease)
                    .and_then(|v| v.exchange.as_ref())
                    .map(|x| (x.state, x.authenticated_wall.is_some()))
            };
            let Some((state, signed_in)) = exchange else { return };
            if !lives {
                host_ended(&s, &attempt, &lease);
                return;
            }
            if state != ExchangeState::Released || start.elapsed() >= HOST_WATCH_MAX {
                return;
            }
            if !n16_done
                && start.elapsed() >= correlate::QUIET_END_WAIT
                && correlate::quiet_end_failed(lives, signed_in)
            {
                n16_done = true;
                log::info!("native lease {lease}: the released instance left and the prompt stayed open (N16)");
                sidlease::on_sign_in_failure(&s, &lease);
            }
        }
    });
    if let Err(e) = spawned {
        log::warn!("native lease {lease_id}: the prompt's host could not be watched: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Grant;
    use kajigger_jit_common::states::EvidenceClass;

    fn sample_grant() -> Grant {
        serde_json::from_str(include_str!(
            "../../../../../../docs/jit-samples/grant-native-release.json"
        ))
        .unwrap()
    }

    /// The attempt the sample grant answers.
    fn waiting() -> super::super::attempts::Attempt {
        use super::super::attempts::{tests::hello, tests::ids, Registry};
        let mut r = Registry::default();
        let id = r.begin(hello("i1", 4242, 1), Instant::now(), ids()).unwrap().attempt_id;
        let mut a = r.get(&id).unwrap().clone();
        a.attempt_id = "c3f1a9d2-4b6e-4f8a-9d21-7e5c0b3a8f44".into();
        a.prompt_id = "9d6c2b8e-1a4f-4c3d-b7e2-6f9a0d5c1e22".into();
        a.facts.created_at = "2026-12-07T18:00:00Z".into();
        a.requester.sid = "S-1-5-21-1111111111-2222222222-3333333333-1001".into();
        a.local_id = Some("5b0e8c2a-7d1f-4c55-9a43-0f3b8a2d6e11".into());
        a.manifest_digest = Some("b2259c40c1ae735f7422ce54eb5d0567f81c09e37c92caa356d71ae67fa5b09e".into());
        a.evidence_class = EvidenceClass::Displayed;
        a.state = AttemptState::Waiting;
        a.decision = Some(NativeDecision {
            request_id: 124,
            decision_id: 89,
            slot_id: "a8d4e2f1-6c3b-4d7a-8e95-2f1b0c9d7e33".into(),
        });
        a
    }

    fn at(text: &str) -> i64 {
        crate::util::parse_unix(text).unwrap()
    }

    /// The grant must name this attempt, its decision and slot, the digest, the class, this prompt and its verified
    /// consumer, and the requester; a missing decision refuses (never passes).
    #[test]
    fn a_native_grant_must_name_the_attempt_the_prompt_and_the_requester() {
        let g = sample_grant();
        let now = at("2026-12-07T18:01:10Z");
        let a = waiting();
        assert_eq!(a.facts.image, g.native.as_ref().unwrap().consumer.image);
        assert_eq!(grant_refusal(&g, &a, now), None);

        let mut no_decision = waiting();
        no_decision.decision = None;
        assert_eq!(grant_refusal(&g, &no_decision, now), Some(ReasonCode::StaleAttempt));
        let mut other_decision = waiting();
        other_decision.decision.as_mut().unwrap().decision_id = 90;
        assert_eq!(grant_refusal(&g, &other_decision, now), Some(ReasonCode::StaleAttempt));
        let mut other_slot = waiting();
        other_slot.decision.as_mut().unwrap().slot_id = "a8d4e2f1-6c3b-4d7a-8e95-2f1b0c9d7e34".into();
        assert!(grant_refusal(&g, &other_slot, now).is_some());
        let mut other_digest = waiting();
        other_digest.manifest_digest = Some("0".repeat(64));
        assert!(grant_refusal(&g, &other_digest, now).is_some());
        let mut weaker = waiting();
        weaker.evidence_class = EvidenceClass::Unidentified;
        assert_eq!(grant_refusal(&g, &weaker, now), Some(ReasonCode::EvidenceChanged));
        let mut other_host = waiting();
        other_host.facts.pid = 4243;
        assert_eq!(grant_refusal(&g, &other_host, now), Some(ReasonCode::EvidenceChanged));
        let mut other_prompt = waiting();
        other_prompt.prompt_id = "9d6c2b8e-1a4f-4c3d-b7e2-6f9a0d5c1e23".into();
        assert_eq!(grant_refusal(&g, &other_prompt, now), Some(ReasonCode::EvidenceChanged));
        let mut other_logon = waiting();
        other_logon.requester.logon_id = "0x0000000000a1b2c4".into();
        assert_eq!(grant_refusal(&g, &other_logon, now), Some(ReasonCode::ChangedSession));
        let mut no_requester = sample_grant();
        no_requester.requester = None;
        assert_eq!(grant_refusal(&no_requester, &a, now), Some(ReasonCode::ChangedSession));
    }

    /// C3: a grant is not stale because the prompt was first read longer ago than its evidence bound (the sample's
    /// 120 s): the tile's time plus the wait for an approval may pass it. The bound is counted at release, from the
    /// read made then (`release::evidence_fresh`).
    #[test]
    fn a_grant_is_not_stale_by_the_prompts_first_read() {
        let g = sample_grant();
        assert_eq!(g.evidence.as_ref().unwrap().max_age_s, 120);
        let now = at("2026-12-07T18:01:10Z");
        let mut a = waiting();
        a.prompt = Some(observe::Prompt {
            read_at: crate::util::rfc3339_unix(now - 150),
            layout_known: true,
            kind: PromptKind::Program,
            program_name: Some("setup.exe".into()),
            publisher: Some("Unknown".into()),
            publisher_verified: None,
            origin: Some("Hard drive on this computer".into()),
            details_line: None,
            details_opened: false,
            clsid: None,
        });
        assert_eq!(grant_refusal(&g, &a, now), None);
    }

    #[test]
    fn the_file_is_held_until_the_first_process_or_the_close() {
        assert!(
            !hold_done(false, false),
            "held through released, failed, unused and dropped"
        );
        assert!(hold_done(false, true), "the first process is recorded");
        assert!(hold_done(true, false), "the lease closed");
    }

    #[test]
    fn a_held_program_whose_location_cannot_be_read_refuses_the_lease() {
        let held = |path: &str| HeldFile {
            identity: crate::evidence::FileIdentity {
                volume_serial: 7,
                file_id: [1; 16],
            },
            nt_path: path.into(),
            nt_path_opened: path.into(),
        };
        let path = r"\Device\HarddiskVolume3\Tools\setup.exe";
        let read = |_: &str| Ok(held(path));
        let fails = |_: &str| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));

        // A held program file is compared by its location.
        let got = expected_file(PromptKind::Program, Some("file"), read).unwrap();
        assert_eq!(got.map(|h| h.nt_path), Some(path.to_string()));

        // Its location cannot be read: refused, never `None` (that would skip the comparison).
        let refused = expected_file(PromptKind::Program, Some("file"), fails).unwrap_err();
        assert_eq!(refused.0, ReasonCode::EnforcementUnavailable);
        assert_eq!(refused.1, LOCATION_UNREAD);

        // A path read as nothing is refused the same way, never passed on empty.
        assert!(some_path(path.into()).is_ok());
        assert!(some_path(String::new()).is_err());

        // No held file: goes on with nothing to compare, as before, and nothing is read.
        assert!(expected_file::<str>(PromptKind::Program, None, |_| unreachable!())
            .unwrap()
            .is_none());
        // Not a program prompt: its file is not the first process's, so nothing is read either.
        for kind in [
            PromptKind::InstallerPackage,
            PromptKind::PackagedApp,
            PromptKind::Unknown,
        ] {
            assert!(expected_file(kind, Some("file"), |_| unreachable!()).unwrap().is_none());
        }
    }
}
