//! What the broker says to the server (`register`, `state`) and what it does with each `jit_down` frame (contract
//! 4.3, 4.4). Control frames can only report, acknowledge, or take access away; anything that grants is a signed
//! statement verified with a pinned key.

use std::sync::Arc;

use serde_json::{json, Value};

use kajigger_jit_common::signed::Signed;
use kajigger_jit_common::ui::{EventKind, ReasonCode, RequestState};

use crate::grant::{self, GrantEnv};
use crate::journal::Rec;
use crate::keys;
use crate::policy::{self, Verified};
use crate::store::Store;
use crate::sys;
use crate::wire::{
    up, AckBody, DownFrame, GrantType, HaltBody, KeyStatus, KeyStatusBody, LoginChallengeBody, PinsBody,
    RequestStateBody, RevokeBody, SignedBody,
};

use super::{lease, login, runnow, techmode, ui, Core, Shared};
use kajigger_jit_common::states::AttemptState;

pub fn register_body(shared: &Shared, core: &Core) -> Value {
    // Contract 2 (D31, section 4.1): `proto` 2 and the capability report v2 (WS4's `caps`, with the bundle's
    // `route_overrides` in force). The report is plain data, so serializing it cannot fail; `null` stands in for a
    // panic.
    let caps = serde_json::to_value(super::caps::capabilities()).unwrap_or(Value::Null);
    register_json(&shared.key.public_b64(), &shared.platform.os, caps, core.pins.as_ref())
}

/// Sends `register` and keeps the capability report it carried, which [`report_changes`] compares with.
pub fn register(shared: &Shared, core: &mut Core) {
    let body = register_body(shared, core);
    let report = body["capabilities"].clone();
    if shared.emit(core, up::REGISTER, body) {
        core.reported = Some(report);
    }
}

/// Sends `register` again when the capability report is no longer the one the server has (D26): the policy now allows
/// other products' sign-in add-ons, `repair` registered the elevation provider, a UAC setting changed. The server
/// refuses work on a route the report does not call certified, so an old report keeps a route off that works here.
/// `admit` is asked last, once a report would go; a report it holds back is compared again at the next look.
pub fn report_changes(shared: &Shared, admit: impl FnOnce() -> bool) {
    // Read before the lock: this may read the device's facts again, which checks signatures.
    let report = serde_json::to_value(super::caps::capabilities()).unwrap_or(Value::Null);
    let mut core = shared.lock();
    let changed = super::register_on_report(
        core.reported.as_ref(),
        &report,
        core.file.key_status,
        core.retire.is_some(),
        core.online,
    );
    if changed && admit() {
        log::info!("what this device supports has changed: registering again");
        register(shared, &mut core);
    }
}

/// The `register` body from its parts (the cross-side wire test builds it from fixed ones).
pub fn register_json(
    public_key: &str,
    os: &sys::platform::OsInfo,
    capabilities: Value,
    pins: Option<&keys::Pins>,
) -> Value {
    json!({
        "public_key": public_key,
        "broker_version": kajigger_jit_common::JIT_VERSION,
        "proto": kajigger_jit_common::states::PROTO,
        "os": {"build": os.build, "product_type": os.product_type.as_str(), "arch": super::caps::arch_name(&os.arch)},
        "capabilities": capabilities,
        "pins": pins.map(|pins| json!({"policy_key_id": pins.policy_key_id, "grant_key_id": pins.grant_key_id})),
    })
}

/// The `state` envelope (contract 4.3).
pub fn send_state(shared: &Shared, core: &mut Core) {
    let now = shared.now();
    let leases: Vec<Value> = core
        .leases
        .values()
        .filter(|l| l.is_live() || now.wall - l.opened.wall < 3600)
        .map(|l| {
            json!({
                "lease_id": l.lease_id,
                "kind": serde_json::to_value(l.kind).unwrap_or(Value::Null),
                "state": l.state.wire(),
                "deadline": l.deadline.wall_text(),
            })
        })
        .collect();
    // Decision 84: the newer bundle refused, while the broker approves nothing on its own because of it.
    let refused = core
        .policy
        .as_ref()
        .and_then(|p| p.newer_refused.as_ref())
        .or(core.journal.state().policy_refused.as_ref())
        .map(|r| r.revision);
    let body = json!({
        "policy_revision": core.policy.as_ref().map(|p| p.revision()),
        "policy_status": core.policy_status,
        "policy_refused_revision": refused,
        "online": core.online,
        "halted": core.halted(),
        "clock": {"wall": now.wall_text(), "monotonic_ms": now.interrupt_ms, "rollback_detected": core.rollback},
        "leases": leases,
        "supervisor": core.supervisor,
        "key_status": serde_json::to_value(core.file.key_status).unwrap_or(Value::Null),
        "journal": if core.journal.healthy() && !core.journal.state().rebuilt_this_boot() { "ok" } else { "unavailable" },
        "draining": core.draining,
        "outbox_pending": core.outbox.len(),
    });
    core.last_state_ms = now.interrupt_ms;
    core.state_dirty = false;
    shared.emit(core, up::STATE, body);
}

/// A `request_state`, `decision` or `attempt_state` frame for a request the core does not know goes to WS5's native
/// registry, where native requests live (not in `core.requests`). Returns true when the frame was a native request's;
/// false sends it on to the core's handler, which ignores an unknown request as before. The core lock is released
/// before anything native is called (lock order: core, then the native registry, then a connection's waiter slot).
///
/// WS5 seam 7: a frame for a request the core does not know is offered to the native route, which returns true when
/// the request or attempt was native. The core lock is released before anything native runs.
fn native_frame(shared: &Arc<Shared>, frame: &str, body: &Value) -> bool {
    let local_id = body.get("local_id").and_then(Value::as_str).unwrap_or_default();
    if shared.lock().requests.contains_key(local_id) {
        return false;
    }
    let body = body.clone();
    match frame {
        "request_state" => serde_json::from_value::<crate::wire::RequestStateBody>(body)
            .is_ok_and(|b| super::native::on_request_state(shared, &b)),
        "decision" => serde_json::from_value::<crate::wire::v2::Decision>(body)
            .is_ok_and(|d| super::native::on_decision(shared, &d)),
        "attempt_state" => serde_json::from_value::<crate::wire::v2::AttemptStateBody>(body)
            .is_ok_and(|b| super::native::on_attempt_state(shared, &b)),
        _ => false,
    }
}

/// One `jit_down` payload from the agent. Never trusts it beyond its shape; never panics on bad input.
pub fn handle_down(shared: &Arc<Shared>, payload: Value) {
    let frame: DownFrame = match serde_json::from_value(payload) {
        Ok(f) => f,
        Err(_) => {
            log::warn!("an unreadable frame from the server was ignored");
            return;
        }
    };
    let body = frame.body;
    match frame.kind.as_str() {
        "ack" => {
            if let Ok(a) = serde_json::from_value::<AckBody>(body) {
                let mut core = shared.lock();
                let last_seq = core.outbox.last_seq();
                let answer = core
                    .retire
                    .as_mut()
                    .filter(|r| r.answered_by(a.seq, last_seq))
                    .map(|r| {
                        r.answered = true;
                        *r
                    });
                core.outbox.ack(a.seq, &shared.store);
                core.last_ack_ms = shared.now().interrupt_ms;
                shared.pump(&mut core);
                drop(core);
                if let Some(r) = answer {
                    write_retired(shared, r);
                }
            }
        }
        "pins" => on_pins(shared, body),
        "key_status" => on_key_status(shared, body),
        "rotate" => on_rotate(shared, body),
        "policy" => on_policy(shared, body),
        "request_state" if native_frame(shared, "request_state", &body) => {}
        "request_state" => on_request_state(shared, body),
        "grant" => on_grant(shared, body),
        // Contract 2 (D23, section 4.4): none of these grants anything.
        "decision" if native_frame(shared, "decision", &body) => {}
        "decision" => match serde_json::from_value::<crate::wire::v2::Decision>(body) {
            Ok(d) => runnow::on_decision(shared, d),
            Err(_) => log::warn!("a malformed decision was ignored"),
        },
        "launch_intent" => match serde_json::from_value::<crate::wire::v2::LaunchIntent>(body) {
            Ok(i) => runnow::on_launch_intent(shared, i),
            Err(_) => log::warn!("a malformed launch intent was ignored"),
        },
        "grant_query" => match serde_json::from_value::<crate::wire::v2::GrantQuery>(body) {
            Ok(q) => runnow::on_grant_query(shared, q),
            Err(_) => log::warn!("a malformed grant query was ignored"),
        },
        "attempt_state" if native_frame(shared, "attempt_state", &body) => {}
        "attempt_state" => match serde_json::from_value::<crate::wire::v2::AttemptStateBody>(body) {
            Ok(b) => runnow::on_attempt_state(shared, b),
            Err(_) => log::warn!("a malformed attempt state was ignored"),
        },
        "login_challenge" => match serde_json::from_value::<LoginChallengeBody>(body) {
            Ok(b) => login::on_server_challenge(shared, b),
            Err(_) => log::warn!("a malformed login challenge was ignored"),
        },
        "login_challenge_state" => match serde_json::from_value::<crate::wire::LoginChallengeStateBody>(body) {
            Ok(b) => login::on_challenge_state(shared, b),
            Err(_) => log::warn!("a malformed login challenge state was ignored"),
        },
        "revoke" => match serde_json::from_value::<RevokeBody>(body) {
            Ok(b) => lease::revoke(shared, b),
            Err(_) => log::warn!("a malformed revocation was ignored"),
        },
        "halt" => on_halt(shared, body),
        other => log::info!(
            "an unknown frame kind from the server was ignored: {}",
            crate::util::clean_text_max(other, 40)
        ),
    }
}

fn on_pins(shared: &Arc<Shared>, body: Value) {
    let Ok(b) = serde_json::from_value::<PinsBody>(body) else {
        log::warn!("malformed pins were ignored");
        return;
    };
    let mut core = shared.lock();
    let now = shared.now();
    match keys::take_pins(core.pins.as_ref(), &b, &shared.key.key_id, now.wall) {
        Ok(pins) => {
            if let Err(e) = keys::save_pins(&shared.paths.pins_file(), &shared.store, &pins) {
                log::error!("the pinned keys could not be stored: {e:#}");
                return;
            }
            log::info!(
                "pinned the policy key {} and the grant key {}",
                pins.policy_key_id,
                pins.grant_key_id
            );
            core.pins = Some(pins);
            register(shared, &mut core);
            core.state_dirty = true;
        }
        Err(e) => {
            // Normal when the server repeats its pins; anything else is worth a look.
            let same = core
                .pins
                .as_ref()
                .is_some_and(|p| p.policy_key_id == b.policy_key_id && p.grant_key_id == b.grant_key_id);
            if !same {
                shared.report_event(
                    &mut core,
                    "pins_refused",
                    "warning",
                    &format!("Pins were refused: {e}"),
                    json!({}),
                );
            }
        }
    }
}

/// Tells `uninstall` how the server answered this process's `retire` (`retired.json`, contract 4.1): accepted when
/// `key_status` `retired` came before the `ack`.
fn write_retired(shared: &Shared, r: super::Retire) {
    let path = shared.paths.retired_file();
    match sys::fs::write_file_atomic(
        &path,
        &super::retired_json(r.seq, r.retired),
        sys::fs::SDDL_PRIVATE_FILE,
    ) {
        Ok(()) if r.retired => log::info!("the server retired the broker key (seq {})", r.seq),
        Ok(()) => log::warn!(
            "the server acknowledged the retirement of the broker key (seq {}) without retiring it",
            r.seq
        ),
        Err(e) => log::error!("the answer to the key's retirement could not be stored: {e}"),
    }
}

fn on_key_status(shared: &Arc<Shared>, body: Value) {
    let Ok(b) = serde_json::from_value::<KeyStatusBody>(body) else {
        return;
    };
    let revoked = {
        let mut core = shared.lock();
        // Checked before the stored status, which a broker installed again over a kept data folder may already hold.
        if b.state == KeyStatus::Retired {
            // The answer to this process's own `retire` (the server sends it before the `ack`).
            if let Some(r) = core.retire.as_mut() {
                r.retired = true;
            }
        }
        if super::reregister_after(b.state, core.retire.is_some(), core.reregistered) {
            core.reregistered = true;
            log::info!(
                "the server says this broker key is retired, but this broker did not retire it: registering again"
            );
            register(shared, &mut core);
        }
        if core.file.key_status == b.state {
            return;
        }
        let before = core.file.key_status;
        core.file.key_status = b.state;
        if let Err(e) = keys::save_state(&shared.paths.state_file(), &shared.store, &core.file) {
            log::error!("the key status could not be stored: {e:#}");
        }
        core.state_dirty = true;
        log::info!("the server says this broker key is {:?}", b.state);
        // W1T3d3-L1: the `no_record` answers given while the key was not approved were dropped by the server; the
        // revokes it sends again from now on (at the `register` below, and at every connect) are answered afresh.
        if lease::forget_held_answers(&mut core.notes_reported, before, b.state) {
            log::info!("the key is approved: revokes of leases with no record here are answered again");
        }
        // CN1 (and WS1's W1C-L1 from this side): the server's record still describes the installation that had the
        // old key (it kept only the contract version of the held key's `register`), so it learns this one's report,
        // version, OS and pins now rather than at the next start. Once per server connection (W3T3-N1).
        if super::register_on_approval(before, b.state, core.approval_registered) {
            core.approval_registered = true;
            log::info!("the server accepted this broker's changed key: registering again");
            register(shared, &mut core);
        }
        b.state == KeyStatus::Revoked
    };
    if revoked {
        lease::close_all(shared, "this device's key was revoked", true);
    }
}

fn on_rotate(shared: &Arc<Shared>, body: Value) {
    let signed: Signed = match serde_json::from_value::<SignedBody>(body.clone()) {
        Ok(b) => b.signed,
        Err(_) => match serde_json::from_value::<Signed>(body) {
            Ok(s) => s,
            Err(_) => return,
        },
    };
    let mut core = shared.lock();
    let Some(pins) = core.pins.clone() else { return };
    match keys::rotate(&pins, &signed) {
        Ok(next) => {
            if let Err(e) = keys::save_pins(&shared.paths.pins_file(), &shared.store, &next) {
                log::error!("the rotated key could not be stored: {e:#}");
                return;
            }
            core.pins = Some(next);
            register(shared, &mut core);
            shared.report_event(
                &mut core,
                "key_rotated",
                "info",
                "A pinned server key was rotated.",
                json!({}),
            );
        }
        Err(e) => shared.report_event(
            &mut core,
            "rotation_refused",
            "warning",
            &format!("A key rotation was refused: {e}"),
            json!({}),
        ),
    }
}

fn on_policy(shared: &Arc<Shared>, body: Value) {
    let Ok(b) = serde_json::from_value::<SignedBody>(body) else {
        log::warn!("a malformed policy frame was ignored");
        return;
    };
    let now = shared.now();
    let mut core = shared.lock();
    // Prepared native leases a new policy withdraws (W3V-L1), closed once the lock is released.
    let mut withdrawn: Option<(&'static str, Vec<String>)> = None;
    let floor = core.journal.state().policy_floor;
    let floor_digest = core.journal.state().policy_digest.clone();
    let result = policy::verify(
        &b.signed,
        core.pins.as_ref(),
        &shared.key.key_id,
        core.file.device_id,
        core.policy.as_ref(),
        (floor, floor_digest.as_deref()),
        &now,
    );
    match result {
        Ok(Verified::New(p)) => {
            if let Err(e) = core.journal.append(Rec::Policy {
                revision: p.revision(),
                digest: p.digest.clone(),
                issued_at: p.issued_at,
            }) {
                log::error!("the policy was not accepted: {e}");
                core.policy_status = "journal_unavailable".into();
                core.state_dirty = true;
                return;
            }
            match serde_json::to_vec(&b.signed) {
                Ok(bytes) => {
                    if let Err(e) = shared.store.write(&shared.paths.policy_file(), &bytes, false) {
                        log::error!("the policy could not be stored (it is in force until restart): {e}");
                    }
                }
                Err(e) => log::error!("the policy could not be stored: {e}"),
            }
            if core.journal.state().control_halt && !p.policy.halt {
                let _ = core.journal.append(Rec::Halt {
                    on: false,
                    source: "policy".into(),
                });
            }
            if core.rollback {
                // The mark starts over from now; only a new backward jump flags a rollback again.
                log::info!("a new policy arrived: the clock rollback block ends");
                core.rollback = false;
                let _ = core.journal.append(Rec::ClockReset { mark: (&now).into() });
            }
            log::info!("policy revision {} is in force", p.revision());
            if p.clock_behind(&now) {
                // Offline approval stays off until the clock is right (B-32); the server learns it from the event.
                let behind = p.issued_at - now.wall;
                log::warn!("the device clock is {behind} s behind the server's: nothing is approved offline until it is corrected");
                shared.report_event(
                    &mut core,
                    "clock_behind",
                    "warning",
                    "The device clock is behind the server's; offline approval is off until it is corrected.",
                    json!({ "behind_s": behind }),
                );
            }
            let halt = p.policy.halt;
            let mut p = *p;
            // An authentic bundle newer than this one may still stand refused (decision 84; the journal keeps it until
            // a policy of at least its revision is accepted).
            p.newer_refused = core.journal.state().policy_refused.clone();
            let status = p.newer_refused.as_ref().map_or("ok".to_string(), |r| r.status.clone());
            core.policy = Some(p);
            super::route_overrides_in_force(core.policy.as_ref());
            // A policy that halts or turns the native route off (an override for this build) withdraws the prepared
            // native leases as a halt does (W3V-L1); `release` refuses them in any case.
            let route_off = shared.route_off(core.policy.as_ref(), kajigger_jit_common::states::Route::NativeUac);
            if let Some(why) = super::sidlease::policy_withdraws_native(halt, route_off) {
                withdrawn = Some((why, super::sidlease::withdraw_all_prepared(&mut core, why)));
            }
            core.policy_status = status;
            core.state_dirty = true;
            let sessions: Vec<u32> = core.events_sessions();
            for s in sessions {
                shared.ui_event(&mut core, s, EventKind::Notice, |e| {
                    e.text = Some("Your IT provider updated this device's administrator access settings.".into())
                });
            }
        }
        Ok(Verified::Same) => {
            // The bundle in force, again: a newer one refused still stands (decision 84).
            let status = core
                .policy
                .as_ref()
                .and_then(|p| p.newer_refused.as_ref())
                .map_or("ok".to_string(), |r| r.status.clone());
            if core.policy_status != status {
                core.policy_status = status;
                core.state_dirty = true;
            }
        }
        Err(e) => {
            log::warn!("a policy was refused: {}", e.status());
            core.policy_status = e.status().into();
            core.state_dirty = true;
            // Above the revision in force, or above the journal's floor when none is (a replayed older bundle never
            // counts).
            let in_force = core
                .policy
                .as_ref()
                .map_or(core.journal.state().policy_floor, |p| p.revision());
            let newer =
                policy::authentic_revision(&b.signed, core.pins.as_ref(), &shared.key.key_id, core.file.device_id)
                    .filter(|r| *r > in_force);
            let mut text = format!("A policy was refused: {}", e.status());
            if let Some(revision) = newer {
                let refused = policy::RefusedBundle {
                    revision,
                    status: e.status().into(),
                };
                // W3V12-N1: the server sends its bundle again at every register, so a refusal the journal already
                // holds is neither journaled nor reported again. It still stands (decision 84).
                let new = refused.is_new(core.journal.state().policy_refused.as_ref());
                if new {
                    if let Err(j) = core.journal.append(Rec::PolicyRefused {
                        revision,
                        status: refused.status.clone(),
                    }) {
                        // Still stopped for this run; a restart forgets it until the server sends the bundle again.
                        log::error!("the refused policy could not be journaled: {j}");
                    }
                }
                if let Some(p) = core.policy.as_mut() {
                    if p.newer_refused.as_ref().is_none_or(|r| revision >= r.revision) {
                        p.newer_refused = Some(refused);
                    }
                }
                if !new {
                    return;
                }
                log::warn!("policy revision {revision} was refused: the device approves nothing on its own until it is replaced");
                text.push_str(&format!(
                    ". It was revision {revision}, newer than the one in force, so the device approves nothing on its \
                     own until a policy of at least that revision is accepted."
                ));
            }
            shared.report_event(
                &mut core,
                "policy_refused",
                "warning",
                &text,
                json!({ "revision": newer }),
            );
        }
    }
    drop(core);
    if let Some((why, ids)) = withdrawn {
        for id in ids {
            super::lease::request_close(shared, &id, why, true);
        }
    }
}

impl Core {
    /// Sessions that have a UI connected recently (they have events or requests).
    pub fn events_sessions(&self) -> Vec<u32> {
        let mut s: Vec<u32> = self.requests.values().map(|r| r.requester.session_id).collect();
        s.extend(self.techmode.keys());
        s.sort_unstable();
        s.dedup();
        s
    }
}

fn on_request_state(shared: &Arc<Shared>, body: Value) {
    let Ok(b) = serde_json::from_value::<RequestStateBody>(body) else {
        return;
    };
    let now = shared.now();
    let mut core = shared.lock();
    let Some(r) = core.requests.get_mut(&b.local_id) else {
        return;
    };
    if let Some(id) = b.request_id {
        r.server_request_id = Some(id);
    }
    if let Some(m) = b.user_message.as_deref() {
        r.user_message = Some(crate::util::clean_text(m));
    }
    // The server can move the expiry earlier, never later.
    if let Some(t) = b.expires_at.as_deref().and_then(crate::util::parse_unix) {
        if t < r.expires.wall {
            r.expires = crate::clock::Deadline::from_wall(t, &now, None).earliest(&r.expires);
        }
    }
    let code = b
        .reason_code
        .as_deref()
        .and_then(|c| serde_json::from_value::<ReasonCode>(json!(c)).ok());
    let pending = r.is_pending();
    let target = match b.state.as_str() {
        "awaiting_approval" if matches!(r.state, RequestState::Evaluating | RequestState::AwaitingApproval) => {
            Some(RequestState::AwaitingApproval)
        }
        // The server asks the user to confirm first (a rule with user confirmation); `confirm` answers `confirmed`.
        "awaiting_confirmation" if matches!(r.state, RequestState::Evaluating | RequestState::AwaitingApproval) => {
            Some(RequestState::AwaitingConfirmation)
        }
        "denied" if pending => Some(RequestState::Denied),
        "expired" if pending => Some(RequestState::Expired),
        "canceled" if pending => Some(RequestState::Canceled),
        "superseded" if pending => Some(RequestState::Superseded),
        "failed" if pending => Some(RequestState::Failed),
        // Only a signed grant authorizes; a running lease ends only by revocation.
        _ => None,
    };
    if let Some(state) = target {
        r.state = state;
        if state.is_terminal() {
            r.authorization = None;
            r.reason_code = code.or(Some(if state == RequestState::Denied {
                ReasonCode::PolicyDenied
            } else {
                ReasonCode::ExpiredGrant
            }));
        }
        if state == RequestState::Denied {
            if let Some(until) = b.cooldown_until.as_deref().and_then(crate::util::parse_unix) {
                r.cooldown_until = Some(until);
                if let Some(fp) = r.fingerprint() {
                    core.cooldowns.insert(fp, until);
                }
            }
        }
        let (lease_id, terminal) = {
            let r = &core.requests[&b.local_id];
            (r.lease_id.clone(), r.state.is_terminal())
        };
        if terminal {
            ui::remove_staging_later(shared, &lease_id);
        }
    }
    shared.request_changed(&mut core, &b.local_id, false);
}

/// The common grant checks, then the type's own handler.
fn on_grant(shared: &Arc<Shared>, body: Value) {
    let Ok(b) = serde_json::from_value::<SignedBody>(body) else {
        log::warn!("a malformed grant frame was ignored");
        return;
    };
    let now = shared.now();
    // Read before the lock: the capability report takes its own.
    let os_build = shared.report_build();
    let checked = {
        let core = shared.lock();
        let grant_key = core.pins.as_ref().map(|p| p.grant_key_bytes());
        let state = core.journal.state();
        let env = GrantEnv {
            grant_key: grant_key.as_deref(),
            our_key_id: &shared.key.key_id,
            device_id: core.file.device_id,
            now: &now,
            received: &now,
            policy: core.policy.as_ref(),
            control_halt: state.control_halt,
            key_approved: core.key_approved(),
            rollback: core.rollback,
            is_consumed: &|id, nonce| state.is_consumed(id, nonce),
            is_revoked: &|id| state.is_revoked(id),
            os_build: &os_build,
            route_state: &|r| shared.route_state(r),
        };
        grant::verify(&b.signed, &env)
    };
    let checked = match checked {
        Ok(c) => c,
        Err(e) => {
            log::warn!("a grant was refused: {}", e.text());
            let mut core = shared.lock();
            // An attempt-bound grant that is ours (signature, audience, device, boot) but unusable is journaled void
            // and answered, so the server frees its slot (D23). Never for a grant whose signature does not verify,
            // nor for one that was already consumed or voided.
            if e != grant::GrantReject::Consumed {
                let key = core.pins.as_ref().map(|p| p.grant_key_bytes());
                if let Some(g) = key.as_deref().and_then(|k| grant::signed_grant(&b.signed, k)) {
                    let ours = g.aud == shared.key.key_id
                        && core.file.device_id == Some(g.device_id)
                        && g.boot_id == now.boot_id;
                    if ours && grant::attempt_bound(g.kind) && crate::util::is_uuid(&g.grant_id) {
                        runnow::void_grant(
                            shared,
                            &mut core,
                            &g.grant_id,
                            g.attempt_id.as_deref(),
                            g.slot_id.as_deref(),
                            e.code(),
                        );
                        if let (Some(local), Some(attempt)) = (g.local_id.as_deref(), g.attempt_id.as_deref()) {
                            runnow::end_attempt(
                                shared,
                                &mut core,
                                local,
                                attempt,
                                AttemptState::Stale,
                                Some(e.code()),
                                e.text(),
                            );
                        }
                        return;
                    }
                }
            }
            shared.report_event(
                &mut core,
                "grant_refused",
                "warning",
                e.text(),
                json!({"reason_code": e.code()}),
            );
            // Tell the requester when the grant names one of its requests and could be read.
            if let Some(local_id) = peek_local_id(&b.signed) {
                if core.requests.get(&local_id).is_some_and(|r| r.is_pending()) {
                    shared.finish_request(
                        &mut core,
                        &local_id,
                        RequestState::Failed,
                        Some(e.code()),
                        "The approval could not be used on this device.",
                    );
                }
            }
            return;
        }
    };
    match checked.grant.kind {
        GrantType::Launch | GrantType::Task => runnow::on_grant(shared, checked),
        GrantType::Login | GrantType::Unlock => login::on_grant(shared, checked),
        GrantType::Techmode => techmode::on_grant(shared, checked),
        GrantType::Renewal => lease::on_renewal(shared, checked),
        // WS5 grant seam: held for the prompt's attempt with the account prepared, or voided (`native::on_grant`).
        GrantType::NativeRelease => super::native::on_grant(shared, checked),
    }
}

/// The `local_id` of a grant whose signature could not be checked or that failed a check, for telling the
/// requester. Used only to fail a pending request, never to authorize anything.
fn peek_local_id(signed: &Signed) -> Option<String> {
    let bytes = kajigger_jit_common::signed::b64_decode(&signed.statement)?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.get("local_id")?
        .as_str()
        .filter(|s| crate::util::is_uuid(s))
        .map(String::from)
}

fn on_halt(shared: &Arc<Shared>, body: Value) {
    let Ok(b) = serde_json::from_value::<HaltBody>(body) else {
        return;
    };
    let mut core = shared.lock();
    if !b.on {
        log::info!("an unsigned request to end the halt was ignored; a newer signed policy ends it");
        return;
    }
    // Prepared native leases are withdrawn at once (W3-H1): a release is refused under the halt anyway, and the
    // prepared account need not wait for its grant to expire.
    let prepared = super::sidlease::withdraw_all_prepared(&mut core, "elevation was halted");
    if !core.journal.state().control_halt {
        if let Err(e) = core.journal.append(Rec::Halt {
            on: true,
            source: "server".into(),
        }) {
            log::error!("the halt could not be journaled: {e}");
        }
        core.state_dirty = true;
        shared.report_event(
            &mut core,
            "halted",
            "warning",
            "New elevation is halted on this device.",
            json!({}),
        );
    }
    drop(core);
    for id in prepared {
        super::lease::request_close(shared, &id, "elevation was halted", true);
    }
}
