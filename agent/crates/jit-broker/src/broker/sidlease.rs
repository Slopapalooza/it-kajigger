//! Leases tracked by account SID (D25, D27), and the native route's credential exchange (`docs/jit-admin.md`
//! sections 11.4 and 11.5).
//!
//! A native lease has no job object: Windows, not the broker, starts its first process. The broker tracks it by the
//! temporary account's SID instead: every process and logon session of that SID belongs to the lease, and access
//! closure ends them all, disables the account, removes it from Administrators, removes its logon rights, closes the
//! credential, and confirms each check. On startup, the account of every native lease found open in the journal is
//! disabled before any other closure work.
//!
//! The exchange, each step journaled before the next (section 11.5):
//! - [`prepare`]: the grant is checked against the attempt and the policy and held (`Rec::GrantHeld`), the account is
//!   listed, created *disabled*, its ownership journaled, the lease task armed, and only then is the exchange
//!   `prepared`. The supervisor must be running. Every refusal voids the grant.
//! - [`release`]: the backstops are moved for the new deadline; then, under one lock, every check that can change
//!   after `verify` is made again (a close asked for, revocation, halt, key, clock, policy, session, the held grant on
//!   both clocks), the grant is consumed and the exchange becomes `released` in one synced journal write
//!   (`Rec::NativeRelease`), and the account is enabled. Only then is the password handed to the caller, who sends
//!   it in the reply to `release` and nowhere else (WS5b). A refusal closes the lease and voids the grant.
//! - [`on_ack`]: `returned`, or `dropped` (the credential is closed and confirmed; only then is the exchange
//!   `dropped` and the grant journaled void: the one case a consumed grant is reported void). The first answer counts.
//! - The watcher ([`next_exchange`], [`next_workload`]): the account's LSA logon session (`authenticated`) closes the
//!   credential at once (gate review H15, H16); its first process (`started`) is compared with the file the broker
//!   held for a program prompt; with neither by `native_auth_s` the exchange ends `unused` or `unconfirmed`. A new
//!   provider instance in the same host with no sign-in is `failed`, and a sign-in that follows still wins (N4). The
//!   lease ends at its deadline, or early once the account has had no process for `native_quiet_s`. Both limits run
//!   on the interrupt clock.
//!
//! The 4625 event of logon type 11 with status `0xC000010B` that accompanies every good release (H17) is never read
//! as a failed sign-in: this module does not read the Security log at all; [`on_sign_in_failure`] is for a source that
//! has already excluded it.
// The prepare, release, and acknowledgement API is called by WS5b (`native/release.rs`); until it lands only the
// closure and startup parts run.
#![allow(dead_code)]

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use kajigger_jit_common::states::{ClassReason, EvidenceClass, ExchangeState, PromptKind, Route, WorkloadState};
use kajigger_jit_common::ui::ReasonCode;

use crate::clock::Deadline;
use crate::evidence::FileIdentity;
use crate::grant::Checked;
use crate::journal::{Consumed, Fate, Held, LeaseKind, LeaseOpen, LeaseView, Rec, Step};
use crate::sys::procs::{CurrentName, ImageFile, Owner, PendingHash, IMAGE_HASH_LIMIT};
use crate::util;
use crate::wire::v2::{AccessCheck, ExchangeReport, FirstProcess, WorkloadReport};

use super::model::{LeaseState, Live, NativeLive};
use super::{lease, runnow, Core, Shared};

/// How often the watcher looks for the sign-in and the first process while the outcome is open (a 50 ms sweep missed
/// 9 of 10 short programs in the prototype; the logon session is the primary signal, H15, H16).
const WATCH_FAST: Duration = Duration::from_millis(100);
/// How often it looks once the credential is closed.
const WATCH_SLOW: Duration = Duration::from_secs(1);
/// At most this many prepared native accounts per session at a time (section 4.3).
pub const MAX_PREPARED_PER_SESSION: usize = 2;
/// How long past `native_auth_s` a `failed` exchange waits for a late sign-in before its lease closes (N4).
pub const FAILED_SETTLE_S: u64 = 5;
/// How long the credential may fail to close before an event says so (W3-L1); it is tried again every round.
const CLOSE_ALERT_MS: u64 = 5_000;
/// The pause between the two looks before a `dropped` is honored (W3-L3): a sign-in Windows already validated can
/// show a moment after the close.
const DROPPED_SETTLE: Duration = Duration::from_millis(500);

/// What the broker knows about one SID-tracked lease.
#[derive(Debug, Clone)]
pub struct SidLease {
    pub lease_id: String,
    pub account_sid: String,
    /// The logon session LUID once the sign-in is seen (`0x` and 16 hex digits).
    pub logon_id: Option<String>,
}

/// A prepared native lease: the account exists, disabled, owned in the journal, its grant held.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub lease_id: String,
    pub account_sid: String,
    pub account_name: String,
    pub grant_id: String,
}

/// What [`prepare`] needs from the native attempt (WS5a/5b): who the prompt belongs to and the grant held for it.
pub struct PrepareInput<'a> {
    pub local_id: &'a str,
    /// Must be the grant's own `attempt_id` (W3-L6).
    pub attempt_id: &'a str,
    pub session_id: u32,
    pub requester_sid: &'a str,
    pub requester_logon: &'a str,
    pub checked: &'a Checked,
    /// What the prompt asks for (the observation's `kind`). Only a `program` prompt's first process is compared, and
    /// only it raises `native_first_process_unseen` at close when its account signed in and ran nothing seen.
    pub prompt_kind: PromptKind,
    /// The prompt's evidence class and its reason, as the request carried them: journaled with the exchange (ND-N1).
    pub evidence_class: EvidenceClass,
    pub class_reason: Option<ClassReason>,
    /// For a program prompt whose file the broker held (any evidence class, contract item 48): that file, by path and
    /// identity (section 11.5), compared with the first process's image as [`crate::sys::procs::first_image`] reads
    /// it. `None` otherwise. The hold must last until the first process is recorded: it is what keeps the held path
    /// naming the held file (W3V2-M1).
    pub expected_file: Option<HeldFile>,
}

/// The file the broker held for a program prompt, as the first process's image is compared with it (section 11.5,
/// "by path and file identity"; W3V2-M1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldFile {
    /// `Examined::identity()`: volume serial number and 128-bit file ID.
    pub identity: FileIdentity,
    /// The normalized NT path of the held handle (`evidence::win::nt_path`: `GetFinalPathNameByHandleW` with
    /// `FILE_NAME_NORMALIZED | VOLUME_NAME_NT`, `\Device\HarddiskVolume3\...`). While the file is held, its name, its
    /// folder and the folders above cannot be renamed, so no other file can come to stand at this path.
    pub nt_path: String,
    /// The held handle's NT path as it was opened (`Examined::nt_path_opened()`: `FILE_NAME_OPENED |
    /// VOLUME_NAME_NT`, 8.3 short names kept), read when the hold began (W3V3-L2). An honest program started by the
    /// same name the prompt showed has this as its start name, short names and all.
    pub nt_path_opened: String,
}

/// The first process's image as it was identified (the input of [`first_outcome`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenImage {
    pub identity: FileIdentity,
    /// The opened image's normalized NT path ([`ImageFile::normalized`]).
    pub nt_path: String,
    /// The kernel's name of the image as the process was created ([`ImageFile::nt_path`]).
    pub start_name: String,
    /// The image was renamed after the process started ([`CurrentName::Moved`]).
    pub moved: bool,
}

impl HeldFile {
    /// Whether an image is this file. All three must hold, each compared exactly, case included:
    ///
    /// - `identity`, read from the opened image, is the held file's;
    /// - `normalized`, the opened image's normalized path, is the held path (W3V2-M1, W3V3-M1). Both are read the same
    ///   way from an open handle, so both carry the on-disk spelling, and an honest start gives the identical string
    ///   however its path was typed. Ignoring case would let a decoy in a folder marked case-sensitive (`DIR` beside
    ///   `dir`) link the held file in under its own start name and pass;
    /// - `start_name`, the kernel's name of the image as the process was created (`PROCESS_NAME_NATIVE`), or the
    ///   notice's name for a process already gone, is the held path or the path the hold was opened by (W3V3-L2). It
    ///   is fixed when the process is created, so a name moved afterwards (an 8.3 short name given to the held folder,
    ///   a junction where the decoy's folder was) cannot make it name the held file. Ignoring case here would let a
    ///   junction `DIR` to `dir` in a case-sensitive folder pass the other two.
    ///
    /// A program started from the held file passes: by its long path (`nt_path`) or by the name the prompt showed
    /// (`nt_path_opened`, 8.3 short names kept).
    pub fn is(&self, identity: &FileIdentity, normalized: &str, start_name: &str) -> bool {
        *identity == self.identity
            && normalized == self.nt_path
            && (start_name == self.nt_path || start_name == self.nt_path_opened)
    }
}

// ------------------------------------------------------------------ prepare, release, acknowledge

/// Prepares a native lease for a verified `native_release` grant (section 11.2 step 6): checks the grant against the
/// attempt and the policy, holds it, creates the account disabled, journals its ownership, arms the lease task, and
/// checks the supervisor runs. The account is never enabled here. Every refusal voids the grant, so its slot is freed
/// at once (W3-L6); once the lease is open, a failure also closes it and what was created (W3-M1). A close, revoke,
/// or halt that arrives meanwhile closes the lease before it is `prepared` (W3-H1).
pub fn prepare(shared: &Arc<Shared>, p: PrepareInput) -> Result<Prepared, (ReasonCode, String)> {
    let g = &p.checked.grant;
    let now = shared.now();
    // Only a program prompt's first process is compared (contract item 48): a held file given for another kind (an
    // installer package's own file, say) is not what runs as the account.
    let expected_file = p.expected_file.filter(|_| p.prompt_kind == PromptKind::Program);
    let file_held = expected_file.is_some();
    if g.kind != crate::wire::GrantType::NativeRelease {
        // Not a grant this path may hold or void.
        return Err((ReasonCode::BadRequest, "not a native release grant".into()));
    }
    // Before the lease opens: the grant is voided (one that already has a fate keeps it), and nothing else exists.
    let refuse = |code: ReasonCode, msg: String| -> (ReasonCode, String) {
        let mut core = shared.lock();
        if core.journal.state().fate(&g.grant_id).is_none() {
            runnow::void_grant(
                shared,
                &mut core,
                &g.grant_id,
                g.attempt_id.as_deref(),
                g.slot_id.as_deref(),
                code,
            );
        }
        (code, msg)
    };
    if g.attempt_id.as_deref() != Some(p.attempt_id) {
        return Err(refuse(
            ReasonCode::StaleAttempt,
            "The grant is for another attempt.".into(),
        ));
    }
    let Some(native) = g.native.as_ref() else {
        return Err(refuse(ReasonCode::BadRequest, "no prompt".into()));
    };
    if p.checked.redeem.passed(&now) {
        return Err(refuse(ReasonCode::ExpiredGrant, "The approval expired.".into()));
    }
    // Before anything is made: the route, the supervisor and the process watch (W3V2-M2: the native route never runs
    // without the first process's check, so it falls back to the hand-off).
    let supervisor = shared.supervisor_alive();
    let early = {
        let core = shared.lock();
        prepare_refusal(
            false,
            None,
            supervisor,
            shared.route_off(core.policy.as_ref(), Route::NativeUac),
            shared.process_watch_live(),
        )
    };
    if let Some((code, msg)) = early {
        return Err(refuse(code, msg.into()));
    }
    // A held file that is not on a local disk volume could never match: its image is never opened (W3V2-L1). Both
    // of its names are checked, so a missing as-opened name refuses here instead of failing every honest start.
    if expected_file.as_ref().is_some_and(|h| {
        !crate::sys::procs::is_local_disk_path(&h.nt_path) || !crate::sys::procs::is_local_disk_path(&h.nt_path_opened)
    }) {
        return Err(refuse(
            ReasonCode::UnsupportedRoute,
            "The program is not on a local disk.".into(),
        ));
    }
    // Verification nit 2 of 1587e66: the check is never off without anyone seeing it.
    let measured = g.operation.as_ref().and_then(|o| o.sha256.as_deref());
    if held_file_missing(p.prompt_kind, measured, expected_file.is_some()) {
        log::error!("native prepare: a program prompt's file was measured but no held file was passed to the lease");
        return Err(refuse(ReasonCode::UnsupportedRoute, HELD_FILE_MISSING_TEXT.into()));
    }
    // The lease's length and grace within policy, as on the managed route (W3-L6).
    let bounds = {
        let core = shared.lock();
        match core.policy.as_ref() {
            None => Err((ReasonCode::ConnectivityRequired, "No access policy.".to_string())),
            Some(pol) => crate::grant::execution_seconds(p.checked, pol)
                .map(|s| {
                    let grace = g.closure_grace_seconds.min(pol.policy.settings.closure_grace_s.min(60));
                    (s, grace)
                })
                .map_err(|e| (e.code(), e.text().to_string())),
        }
    };
    let (exec_s, grace) = match bounds {
        Ok(b) => b,
        Err((code, msg)) => return Err(refuse(code, msg)),
    };
    let lease_id = util::new_uuid();
    let plan = match lease::fresh_plan(&lease_id) {
        Ok(plan) => plan,
        Err(e) => return Err(refuse(ReasonCode::LaunchFailed, e.to_string())),
    };
    let password = match lease::new_password() {
        Ok(pw) => pw,
        Err(e) => return Err(refuse(ReasonCode::LaunchFailed, e.to_string())),
    };
    let deadline = Deadline::after(&now, exec_s);
    {
        let mut core = shared.lock();
        if core.journal.state().fate(&g.grant_id).is_some() {
            return Err((ReasonCode::AlreadyConsumed, "This approval was already used.".into()));
        }
        let prepared_here = core
            .leases
            .values()
            .filter(|l| l.session_id == p.session_id && l.is_live() && unreleased(l))
            .count();
        let early = if prepared_here >= MAX_PREPARED_PER_SESSION {
            Some((
                ReasonCode::RateLimited,
                "Too many approvals are waiting in this session.",
            ))
        } else if core.journal.state().is_revoked(&g.grant_id) {
            Some((ReasonCode::PolicyDenied, "This approval was revoked."))
        } else {
            core.work_blocked()
        };
        if let Some((code, msg)) = early {
            runnow::void_grant(
                shared,
                &mut core,
                &g.grant_id,
                g.attempt_id.as_deref(),
                g.slot_id.as_deref(),
                code,
            );
            return Err((code, msg.into()));
        }
        let open = LeaseOpen {
            lease_id: lease_id.clone(),
            kind: LeaseKind::Native,
            local_id: Some(p.local_id.to_string()),
            grant_id: Some(g.grant_id.clone()),
            requester_sid: Some(p.requester_sid.to_string()),
            session_id: Some(p.session_id),
            account: Some(plan.clone()),
            deadline: deadline.clone(),
            grace_s: grace,
            technician: g.technician.as_ref().map(|t| t.name.clone()),
            parent_lease: None,
            opened_wall: now.wall,
            route: Some(Route::NativeUac),
            attempt_id: Some(p.attempt_id.to_string()),
        };
        let held = Held {
            grant_id: g.grant_id.clone(),
            nonce: g.nonce.clone(),
            lease_id: lease_id.clone(),
            attempt_id: Some(p.attempt_id.to_string()),
            slot_id: g.slot_id.clone(),
            redeem_by_wall: util::parse_unix(&g.redeem_by).unwrap_or(now.wall),
            boot_id: now.boot_id.clone(),
            // Both clocks (W3-L2).
            redeem: Some(p.checked.redeem.clone()),
        };
        // The lease and the held grant first: whatever is created from here on is found and removed from them.
        core.journal
            .append(Rec::LeaseOpen(open))
            .and_then(|_| core.journal.append(Rec::GrantHeld(held)))
            .map_err(|e| (ReasonCode::JournalUnavailable, e.to_string()))?;
        let mut live = Live::new(
            &lease_id,
            LeaseKind::Native,
            p.session_id,
            deadline.clone(),
            grace,
            now.clone(),
        );
        live.local_id = Some(p.local_id.to_string());
        live.grant_id = Some(g.grant_id.clone());
        live.requester_sid = Some(p.requester_sid.to_string());
        live.requester_logon = Some(p.requester_logon.to_string());
        live.account = Some(plan.clone());
        live.technician = g.technician.clone();
        live.launching = true;
        live.native = Some(NativeLive {
            grant_id: g.grant_id.clone(),
            attempt_id: p.attempt_id.to_string(),
            auth_s: native.auth_s,
            quiet_s: native.quiet_s,
            exec_s,
            class: native.evidence_class,
            expected_sha256: expected_file
                .as_ref()
                .and(g.operation.as_ref())
                .and_then(|o| o.sha256.as_deref())
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| util::is_sha256_hex(s)),
            expected_file,
            policy_revision: g.policy_revision,
            released: false,
            released_ms: None,
            watching: false,
            unheld_since_ms: None,
            mismatched: false,
            watch_epoch: None,
            watch_gap_logged: false,
            first_judged_ms: None,
            ambiguous_repeats: 0,
            host_ended: false,
            new_instance: false,
            sign_in_failed: false,
        });
        core.leases.insert(lease_id.clone(), live);
    }
    let created = (|| -> Result<String, String> {
        // The one-shot backstop is armed before anything is said (section 11.2 step 6, W3-L5); `release` moves it.
        crate::sys::tasks::create_lease_task(&lease_id, deadline.plus(grace).wall + 120, &shared.paths.broker_exe())
            .map_err(|e| format!("the lease task: {e}"))?;
        crate::sys::reg::write_account_marker(&plan.name, &lease_id, None)
            .map_err(|e| format!("account marker: {e}"))?;
        crate::sys::reg::hide_account(&plan.name).map_err(|e| format!("hiding the account: {e}"))?;
        let sid = crate::sys::accounts::create_temp_admin_disabled(
            &plan.name,
            &password,
            &plan.comment,
            deadline.plus(grace).wall + 300,
        )
        .map_err(|e| format!("creating the account: {e}"))?;
        if !lease_step(shared, &lease_id, Step::AccountCreated { sid: sid.clone() }) {
            return Err("the journal cannot be written".into());
        }
        let _ = crate::sys::reg::write_account_marker(&plan.name, &lease_id, Some(&sid));
        Ok(sid)
    })();
    let sid = match created {
        Ok(sid) => sid,
        Err(msg) => {
            log::warn!("native lease {lease_id} was not prepared: {msg}");
            fail_prepared(shared, &lease_id, ReasonCode::LaunchFailed);
            return Err((ReasonCode::LaunchFailed, msg));
        }
    };
    let supervisor = shared.supervisor_alive();
    // Under one lock: whatever arrived while the account was made (a close of any urgency, a revoke, a halt, the
    // route turned off, the process watch stopped) is acted on before `prepared` is journaled, and nothing new arrives
    // between the check and the record (W3-H1).
    let refused = {
        let mut core = shared.lock();
        let st = core.journal.state();
        let withdrawn = core
            .leases
            .get(&lease_id)
            .is_none_or(|l| l.close_requested.is_some() || l.closing || !l.is_live())
            || st.is_revoked(&g.grant_id)
            || st.is_revoked(&lease_id)
            || st.fate(&g.grant_id) != Some(Fate::Held);
        let route_off = shared.route_off(core.policy.as_ref(), Route::NativeUac);
        match prepare_refusal(
            withdrawn,
            core.work_blocked(),
            supervisor,
            route_off,
            shared.process_watch_live(),
        ) {
            Some(r) => Some(r),
            None => {
                let rec = Rec::LeaseStep {
                    lease_id: lease_id.clone(),
                    step: Step::ExchangePrepared {
                        grant_id: g.grant_id.clone(),
                        prompt_kind: Some(p.prompt_kind),
                        file_held,
                        evidence_class: Some(p.evidence_class),
                        class_reason: p.class_reason,
                    },
                    actor: Some("broker".into()),
                };
                if core.journal.append(rec).is_err() {
                    Some((
                        ReasonCode::JournalUnavailable,
                        "Administrator access is unavailable: the broker cannot record its work.",
                    ))
                } else {
                    if let Some(l) = core.leases.get_mut(&lease_id) {
                        l.account_sid = Some(sid.clone());
                        l.password = Some(password);
                        l.launching = false;
                    }
                    lease::emit_lease(shared, &mut core, &lease_id);
                    None
                }
            }
        }
    };
    if let Some((code, msg)) = refused {
        fail_prepared(shared, &lease_id, code);
        return Err((code, msg.into()));
    }
    Ok(Prepared {
        lease_id,
        account_sid: sid,
        account_name: plan.name,
        grant_id: g.grant_id.clone(),
    })
}

/// Whether `prepare` stops, before it makes anything and again before it says `prepared` (pure, W3-H1). `withdrawn`:
/// a close of any urgency (a revoke, a sign-out, a halt's withdrawal) was asked for while the account was made, the
/// grant or the lease was revoked, or the grant is no longer held. `blocked`: `work_blocked` (a halt among others).
/// `supervisor`: it still runs. `route_off`: the native route is off here (`Shared::route_off`). `watch_live`: the
/// process-creation watch runs ([`Shared::process_watch_live`], W3V2-M2).
pub fn prepare_refusal(
    withdrawn: bool,
    blocked: Option<(ReasonCode, &'static str)>,
    supervisor: bool,
    route_off: bool,
    watch_live: bool,
) -> Option<(ReasonCode, &'static str)> {
    if withdrawn {
        return Some((ReasonCode::PolicyDenied, "The approval was withdrawn."));
    }
    if blocked.is_some() {
        return blocked;
    }
    if !supervisor {
        return Some((
            ReasonCode::EnforcementUnavailable,
            "The supervisor service is not running.",
        ));
    }
    if route_off {
        return Some((ReasonCode::UnsupportedRoute, ROUTE_OFF_TEXT));
    }
    (!watch_live).then_some((ReasonCode::UnsupportedRoute, WATCH_DOWN_TEXT))
}

/// Why a native lease is refused while the native route is off here.
const ROUTE_OFF_TEXT: &str = "Administrator access through the Windows prompt is turned off on this device.";

/// Why a native lease is refused while the process-creation watch is not running (W3V2-M2).
pub const WATCH_DOWN_TEXT: &str = "The process watch is not running.";

/// What `prepare` says when a program prompt's file was measured but not passed to the lease ([`held_file_missing`]).
pub const HELD_FILE_MISSING_TEXT: &str = "The program's file was not held for the check.";

/// Whether `prepare` must refuse because the first process's check would be off unseen (verification nit 2 of
/// 1587e66, pure): a program prompt whose evidence measured the file (the grant's `operation.sha256`, read through
/// the hold) but whose held file was not passed on (`expected_file`). Without it the first process reads
/// `NotCompared`: no match, no mismatch, no warning.
pub fn held_file_missing(kind: PromptKind, measured_sha256: Option<&str>, expected_file: bool) -> bool {
    kind == PromptKind::Program && measured_sha256.is_some_and(|s| !s.is_empty()) && !expected_file
}

/// A prepare that cannot finish: the launch flag is cleared first, so the closure runs now instead of waiting for a
/// launch worker the native route does not have (W3-M1); then the lease is abandoned.
fn fail_prepared(shared: &Arc<Shared>, lease_id: &str, reason: ReasonCode) {
    if let Some(l) = shared.lock().leases.get_mut(lease_id) {
        l.launching = false;
    }
    abandon(shared, lease_id, reason);
}

/// A native lease whose credential has not been released yet.
pub fn unreleased(l: &Live) -> bool {
    l.kind == LeaseKind::Native && l.native.as_ref().is_some_and(|n| !n.released)
}

/// Records that a prepared lease is withdrawn (under the caller's lock): from this moment `release` refuses it.
pub fn withdraw(core: &mut Core, lease_id: &str, why: &str) {
    if let Some(l) = core.leases.get_mut(lease_id).filter(|l| unreleased(l)) {
        if l.close_requested.is_none() {
            l.close_requested = Some((why.to_string(), true));
        }
    }
}

/// Withdraws every prepared native lease under the caller's lock and returns their IDs; the caller closes each
/// (`lease::request_close`, urgent) once the lock is released. A halt, and a policy that halts or turns the native
/// route off, do this (W3-H1, W3V-L1): a release would be refused anyway, and the prepared account need not wait.
pub fn withdraw_all_prepared(core: &mut Core, why: &str) -> Vec<String> {
    let prepared: Vec<String> = core
        .leases
        .values()
        .filter(|l| l.is_live() && !l.closing && unreleased(l))
        .map(|l| l.lease_id.clone())
        .collect();
    for id in &prepared {
        withdraw(core, id, why);
    }
    prepared
}

/// Whether a policy now in force withdraws the prepared native leases, and why (pure, W3V-L1): it halts elevation,
/// or the native route is off with it (an override for this build, or not certified).
pub fn policy_withdraws_native(halt: bool, native_route_off: bool) -> Option<&'static str> {
    if halt {
        Some("elevation was halted")
    } else if native_route_off {
        Some("administrator access through the Windows prompt was turned off on this device")
    } else {
        None
    }
}

/// What `release` checks again under the lock of its journal write (W3-H1): everything `verify` checked that can
/// change between the grant's arrival and the Yes.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseFacts {
    /// A close was asked for (a revoke of any urgency, a sign-out, a halt, the deadline) or the lease is closing.
    pub close_requested: bool,
    /// The grant or the lease is revoked.
    pub revoked: bool,
    /// `work_blocked`: a halt (the server's or the policy's), the device key revoked, the journal or outbox
    /// unavailable, an update draining.
    pub blocked: Option<(ReasonCode, &'static str)>,
    /// The native route is off here now: not certified, or a bundle override for this build (section 11.4 check 5,
    /// W3V-L1; `Shared::route_off`).
    pub route_off: bool,
    pub key_approved: bool,
    pub rollback: bool,
    /// No policy, or one older than the grant's.
    pub policy_behind: bool,
    /// The requester is still signed in to the same session with the same logon (D6).
    pub same_session: bool,
    /// That session is active, not disconnected (section 11.4 check 5, W3V-L1).
    pub connected: bool,
    /// The process-creation watch runs ([`Shared::process_watch_live`], W3V2-M2): without it the first process is
    /// never checked, so nothing is released.
    pub watch_live: bool,
    /// The grant is held for this lease (not void, not consumed).
    pub held: bool,
    /// Its `redeem_by` passed on either clock (W3-L2).
    pub redeem_passed: bool,
}

/// Why `release` refuses (pure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The lease closes and its grant is voided.
    Abandon(ReasonCode, &'static str),
    /// The grant expired or is no longer held: voided if still held; the prepared lease stays for [`hold_again`].
    Expired,
}

/// Decides whether `release` refuses (pure, W3-H1). Anything that withdraws the approval closes the lease; only an
/// expired grant leaves it prepared.
pub fn release_refusal(f: &ReleaseFacts) -> Option<Refusal> {
    use ReasonCode as R;
    if f.close_requested || f.revoked {
        return Some(Refusal::Abandon(R::PolicyDenied, "The approval was withdrawn."));
    }
    if let Some((code, msg)) = f.blocked {
        return Some(Refusal::Abandon(code, msg));
    }
    if f.route_off {
        return Some(Refusal::Abandon(R::UnsupportedRoute, ROUTE_OFF_TEXT));
    }
    if !f.watch_live {
        return Some(Refusal::Abandon(R::UnsupportedRoute, WATCH_DOWN_TEXT));
    }
    if !f.key_approved {
        return Some(Refusal::Abandon(
            R::PolicyDenied,
            "This device's broker key is not approved.",
        ));
    }
    if f.rollback {
        return Some(Refusal::Abandon(
            R::EnforcementUnavailable,
            "The device clock moved backward; waiting for the server.",
        ));
    }
    if f.policy_behind {
        return Some(Refusal::Abandon(
            R::StaleEvidence,
            "This device does not have the policy the approval was made under.",
        ));
    }
    if !f.same_session {
        return Some(Refusal::Abandon(
            R::ChangedSession,
            "You are no longer signed in to the session that asked.",
        ));
    }
    if !f.connected {
        return Some(Refusal::Abandon(
            R::ChangedSession,
            "The session that asked is disconnected.",
        ));
    }
    if !f.held || f.redeem_passed {
        return Some(Refusal::Expired);
    }
    None
}

/// A prepared native lease `release` may act on: native, starting, not closing, not being prepared, not released.
fn prepared_lease<'a>(core: &'a Core, lease_id: &str) -> Option<&'a Live> {
    core.leases.get(lease_id).filter(|l| {
        l.kind == LeaseKind::Native && l.state == LeaseState::Starting && !l.closing && !l.launching && unreleased(l)
    })
}

/// The release (section 11.4). The backstops are moved for the new deadline first (W3-L5). Then, under one lock with
/// the journal write (W3-M2), every check is made again ([`release_refusal`]); the grant is consumed and the exchange
/// becomes `released` in one synced write, which the journal applies only for a grant still held for this lease; and
/// the account is enabled. Returns the password, which the caller sends in the reply to `release` and nowhere else.
/// A refusal that withdraws the approval closes the lease and voids the grant. When the account cannot be enabled the
/// credential is closed and the exchange ends as `dropped` (it never reached Windows).
pub fn release(shared: &Arc<Shared>, lease_id: &str) -> Result<Zeroizing<String>, (ReasonCode, String)> {
    let now = shared.now();
    let stale = || {
        (
            ReasonCode::StaleAttempt,
            "The approval is no longer prepared.".to_string(),
        )
    };
    let (name, exec_s, grace) = {
        let core = shared.lock();
        let l = prepared_lease(&core, lease_id).ok_or_else(stale)?;
        let n = l.native.as_ref().ok_or_else(stale)?;
        let name = l.account.as_ref().map(|a| a.name.clone()).ok_or_else(stale)?;
        (name, n.exec_s, l.grace_s)
    };
    // The account's expiration and the one-shot lease task, past the hard deadline this release sets. They call
    // Windows, so they run before the lock; a release refused below leaves them a little late, and the closure
    // removes both.
    let deadline = Deadline::after(&now, exec_s);
    let hard = deadline.plus(grace);
    let armed = crate::sys::accounts::set_expiration(&name, hard.wall + 300)
        .and_then(|_| crate::sys::tasks::create_lease_task(lease_id, hard.wall + 120, &shared.paths.broker_exe()));
    if let Err(e) = armed {
        log::warn!("native lease {lease_id}: the backstops could not be set for the release: {e}");
        withdraw(&mut shared.lock(), lease_id, "the backstops could not be set");
        abandon(shared, lease_id, ReasonCode::EnforcementUnavailable);
        return Err((
            ReasonCode::EnforcementUnavailable,
            "The approval could not be secured. Ask again.".into(),
        ));
    }
    let mut core = shared.lock();
    let at = shared.now();
    let l = prepared_lease(&core, lease_id).ok_or_else(stale)?;
    let n = l.native.clone().ok_or_else(stale)?;
    let (sid, password, local_id) = (l.account_sid.clone(), l.password.clone(), l.local_id.clone());
    let close_requested = l.close_requested.is_some() || l.closing;
    // The requester's session as it is now; one that cannot be read counts as changed (fail closed).
    let session = match (l.requester_sid.as_deref(), l.requester_logon.as_deref()) {
        (Some(req_sid), Some(req_logon)) => crate::sys::sessions::get(l.session_id).filter(|s| {
            s.user_sid.as_deref() == Some(req_sid) && s.logon_id.map(util::logon_id_text).as_deref() == Some(req_logon)
        }),
        _ => None,
    };
    let same_session = session.is_some();
    let connected = session.is_some_and(|s| s.state == crate::sys::sessions::ConnectState::Active);
    // The watch's epoch now: checked as `watch_live`, and kept with the release (D6).
    let watch_epoch = shared.process_watch_epoch();
    let st = core.journal.state();
    let held = st.held.get(&n.grant_id).filter(|h| h.lease_id == lease_id).cloned();
    let facts = ReleaseFacts {
        close_requested,
        revoked: st.is_revoked(&n.grant_id) || st.is_revoked(lease_id),
        blocked: core.work_blocked(),
        route_off: shared.route_off(core.policy.as_ref(), Route::NativeUac),
        key_approved: core.key_approved(),
        rollback: core.rollback,
        policy_behind: core
            .policy
            .as_ref()
            .is_none_or(|p| p.policy.revision < n.policy_revision),
        same_session,
        connected,
        watch_live: watch_epoch.is_some(),
        held: held.is_some(),
        redeem_passed: held.as_ref().is_none_or(|h| h.expired(&at)),
    };
    match release_refusal(&facts) {
        Some(Refusal::Abandon(code, msg)) => {
            // Marked under this lock, so no second release passes before the closure starts.
            withdraw(&mut core, lease_id, msg);
            drop(core);
            abandon(shared, lease_id, code);
            return Err((code, msg.into()));
        }
        Some(Refusal::Expired) => {
            if let Some(h) = held {
                runnow::void_grant(
                    shared,
                    &mut core,
                    &h.grant_id,
                    h.attempt_id.as_deref(),
                    h.slot_id.as_deref(),
                    ReasonCode::ExpiredGrant,
                );
            }
            return Err((ReasonCode::ExpiredGrant, "The approval expired.".into()));
        }
        None => {}
    }
    let (Some(sid), Some(password), Some(held)) = (sid, password, held) else {
        return Err((ReasonCode::Internal, "no account or credential".into()));
    };
    let consumed = Consumed {
        grant_id: n.grant_id.clone(),
        nonce: held.nonce.clone(),
        grant_type: "native_release".into(),
        local_id,
        lease_id: Some(lease_id.to_string()),
        boot_id: at.boot_id.clone(),
        at_wall: at.wall,
        attempt_id: Some(n.attempt_id.clone()),
        // The held grant's slot: the decision's, which a fresh prompt's attempt named too (contract 11.6).
        slot_id: held.slot_id.clone(),
    };
    // The one synced write: consumed and released together. Nothing has left the broker before it is on disk.
    core.journal
        .append(Rec::NativeRelease {
            lease_id: lease_id.to_string(),
            consumed,
            auth_s: Some(n.auth_s),
        })
        .map_err(|e| (ReasonCode::JournalUnavailable, e.to_string()))?;
    let st = core.journal.state();
    let released = st.fate(&n.grant_id) == Some(Fate::Consumed)
        && st
            .leases
            .get(lease_id)
            .and_then(|v| v.exchange.as_ref())
            .is_some_and(|x| x.released_wall.is_some());
    if !released {
        // The journal did not apply it (the grant was not held for this lease): nothing was released.
        return Err((ReasonCode::ExpiredGrant, "The approval is no longer held.".into()));
    }
    // The lease runs from the release: its deadline is counted from here.
    let _ = core.journal.append(Rec::LeaseDeadline {
        lease_id: lease_id.to_string(),
        deadline: deadline.clone(),
    });
    if let Some(l) = core.leases.get_mut(lease_id) {
        l.deadline = deadline;
        l.state = LeaseState::Active;
        if let Some(n) = l.native.as_mut() {
            n.released = true;
            n.released_ms = Some(at.interrupt_ms);
            n.unheld_since_ms = None;
            n.watch_epoch = watch_epoch;
        }
    }
    // Enabled under the same lock: a close asked for after this finds the lease released and disables the account
    // after it; one asked for before was refused above.
    let enabled = crate::sys::accounts::enable_by_sid(&sid);
    drop(core);
    if let Err(e) = enabled {
        log::warn!("native lease {lease_id}: the account could not be enabled: {e}");
        close_dropped(shared, lease_id);
        return Err((
            ReasonCode::LaunchFailed,
            "The temporary account could not be enabled.".into(),
        ));
    }
    // The server hears of the release now, not at the closure (S1.2).
    {
        let mut core = shared.lock();
        lease::emit_lease(shared, &mut core, lease_id);
    }
    spawn_watch(shared, lease_id);
    Ok(password)
}

/// The provider's `ack` (section 11.4): `returned` (Windows has the credential) or `dropped` (it did not return it).
/// Only the first answer counts (W3-L3). A `dropped` is handled on its own thread: the close and its second look take
/// a moment.
pub fn on_ack(shared: &Arc<Shared>, lease_id: &str, returned: bool) {
    let (released, answered) = {
        let core = shared.lock();
        core.journal
            .state()
            .leases
            .get(lease_id)
            .and_then(|v| v.exchange.as_ref())
            .map_or((false, false), |x| {
                (x.released_wall.is_some(), x.provider_returned.is_some())
            })
    };
    if !released || answered {
        return;
    }
    if returned {
        lease_step(shared, lease_id, Step::ProviderAck { returned: true });
        // `returned` is one of the facts that make the grant's fate known (section 11.4).
        let mut core = shared.lock();
        let grant = core.leases.get(lease_id).and_then(|l| l.grant_id.clone());
        if let Some(g) = grant {
            runnow::report_fate(shared, &mut core, &g);
        }
        return;
    }
    let s = shared.clone();
    let id = lease_id.to_string();
    let started = std::thread::Builder::new()
        .name("native-dropped".into())
        .spawn(move || close_dropped(&s, &id));
    if started.is_err() {
        spawn_watch(shared, lease_id);
    }
}

/// Whether `dropped` is honored (N3, pure): only while the exchange is still `released` and, after the close, no
/// logon session or process of the account exists, and the LSA described every logon session it listed
/// (`sessions_skipped` 0: a skipped one may have been the account's, so it counts as a session seen; decision 76).
/// Otherwise the credential may have reached Windows and the grant stays consumed.
pub fn dropped_honored(state: ExchangeState, sessions: usize, sessions_skipped: usize, processes: usize) -> bool {
    state == ExchangeState::Released && sessions == 0 && sessions_skipped == 0 && processes == 0
}

/// The account's logon sessions, the logon sessions the LSA listed but could not describe, and the account's
/// processes now; `None` when any cannot be read.
fn account_activity(sid: &str) -> Option<(usize, usize, usize)> {
    let (sessions, skipped) = crate::sys::lsa::sessions_of_counted(sid).ok()?;
    let processes = crate::sys::procs::list()
        .ok()?
        .iter()
        .filter(|p| of_account(p, sid, 0))
        .count();
    Some((sessions.len(), skipped, processes))
}

/// Whether a listed process counts as the account's (W3V2-L4): by its token user, else by the user Windows reports
/// (as [`crate::sys::procs::account_running`] reads it). One with no user either way outside session 0 may be the
/// account's ([`Owner::Untold`]) and counts too, unless it was created before `since` (a FILETIME; 0 counts every
/// one): see [`counts_as_account`].
fn of_account(p: &crate::sys::procs::ProcInfo, sid: &str, since: u64) -> bool {
    counts_as_account(p.owner(sid), p.created_at, since)
}

/// [`of_account`], pure. A process whose user cannot be told counts unless it was created before `since` (its
/// creation time known): the account could not run anything before the release, so a process older than that is
/// not its own, and counting it would read an unrelated process as the sign-in's work. With `since` 0 every such
/// process counts, which fails closed where nothing depends on when it started.
pub fn counts_as_account(owner: Owner, created_at: u64, since: u64) -> bool {
    match owner {
        Owner::Account => true,
        Owner::Other => false,
        Owner::Untold => created_at == 0 || created_at >= since,
    }
}

/// How far before the journaled release (whole seconds of wall time) a process whose user cannot be told still
/// counts as the account's in the watch: the release time is rounded to the second, and a small clock step should
/// not hide one. A wall clock moved back further than this is a rollback, which the release refuses.
pub const UNTOLD_MARGIN_S: i64 = crate::clock::ROLLBACK_TOLERANCE_S;

/// The FILETIME from which the watch counts a process whose user cannot be told ([`counts_as_account`]): the
/// journaled release less [`UNTOLD_MARGIN_S`]; 0 (every one) when no release time is journaled.
pub fn untold_since(released_wall: Option<i64>) -> u64 {
    released_wall.map_or(0, |w| {
        let unix = w.saturating_sub(UNTOLD_MARGIN_S).saturating_add(11_644_473_600);
        u64::try_from(unix).unwrap_or(0).saturating_mul(10_000_000)
    })
}

/// A `dropped` credential (or one that could not be enabled): closed and confirmed first; then two looks at the
/// account, 500 ms apart; then, under one lock, only while the exchange is still `released` with no answer journaled,
/// the exchange `dropped` and the grant void (`credential_dropped`), and the lease closes (W3-L3). If the close cannot
/// be confirmed, or the account signed in or runs a process after all (N3), or a look fails, the exchange stays
/// `released` and the watcher treats it as a release without an `ack`.
fn close_dropped(shared: &Arc<Shared>, lease_id: &str) {
    let Some(sid) = shared.lock().leases.get(lease_id).and_then(|l| l.account_sid.clone()) else {
        return;
    };
    if let Err(e) = close_credential(shared, lease_id, &sid) {
        log::warn!(
            "native lease {lease_id}: a dropped credential could not be confirmed closed ({e}); the release is watched \
             as one without an answer"
        );
        spawn_watch(shared, lease_id);
        return;
    }
    let first = account_activity(&sid);
    std::thread::sleep(DROPPED_SETTLE);
    let second = account_activity(&sid);
    // What cannot be read counts as used: the grant stays consumed. So does a logon session the LSA could not
    // describe (decision 76).
    let read = match (first, second) {
        (Some((s1, k1, p1)), Some((s2, k2, p2))) => Some((s1.max(s2), k1.max(k2), p1.max(p2))),
        _ => None,
    };
    let (sessions, skipped, processes) = read.unwrap_or((usize::MAX, usize::MAX, usize::MAX));
    let honored = {
        let mut core = shared.lock();
        let ids = core
            .leases
            .get(lease_id)
            .and_then(|l| l.native.as_ref().map(|n| (n.grant_id.clone(), n.attempt_id.clone())));
        let open = core
            .journal
            .state()
            .leases
            .get(lease_id)
            .and_then(|v| v.exchange.as_ref())
            .is_some_and(|x| x.provider_returned.is_none() && dropped_honored(x.state, sessions, skipped, processes));
        let mut journaled = open;
        if open {
            for step in [
                Step::ProviderAck { returned: false },
                Step::ExchangeEnded {
                    state: ExchangeState::Dropped,
                    reason: Some(ReasonCode::CredentialDropped),
                },
            ] {
                journaled = journaled
                    && core
                        .journal
                        .append(Rec::LeaseStep {
                            lease_id: lease_id.to_string(),
                            step,
                            actor: Some("broker".into()),
                        })
                        .is_ok();
            }
            if journaled {
                if let Some((grant_id, attempt_id)) = ids {
                    runnow::void_dropped(shared, &mut core, &grant_id, Some(&attempt_id));
                }
            }
        }
        journaled
    };
    if !honored {
        // Nit 5 of the final verification of 6474a08: a look that failed says so, not the largest number.
        let seen = match read {
            Some(_) => format!("{sessions} sessions, {skipped} not described, {processes} processes"),
            None => "the account's sessions and processes could not be read".to_string(),
        };
        log::warn!(
            "native lease {lease_id}: the provider said dropped, but the account signed in or could not be checked \
             ({seen}); the release is watched as one without an answer"
        );
        spawn_watch(shared, lease_id);
        return;
    }
    lease::close_now(shared, lease_id, "the credential did not reach Windows");
}

/// A prepared lease whose release will not happen (the prompt closed before Yes, a check failed, a close or revoke
/// arrived, a newer provider instance replaced it, preparing failed): the account (never enabled) is closed first,
/// then the held grant is journaled void and reported (section 11.4), once. A lease already released is not touched.
/// A lease still being prepared only records the close; `prepare` acts on it before it says `prepared`.
pub fn abandon(shared: &Arc<Shared>, lease_id: &str, reason: ReasonCode) {
    let ids = {
        let core = shared.lock();
        core.leases
            .get(lease_id)
            .filter(|l| unreleased(l))
            .and_then(|l| l.native.as_ref())
            .map(|n| (n.grant_id.clone(), n.attempt_id.clone()))
    };
    let Some((grant_id, attempt_id)) = ids else {
        return;
    };
    lease::close_now(shared, lease_id, "the approval was not used");
    let mut core = shared.lock();
    // Voided once: a grant an earlier abandon or the expiry already voided keeps that fate and its report.
    let held = core.journal.state().held.get(&grant_id).cloned();
    if let Some(h) = held {
        runnow::void_grant(
            shared,
            &mut core,
            &grant_id,
            h.attempt_id.as_deref().or(Some(&attempt_id)),
            h.slot_id.as_deref(),
            reason,
        );
    }
}

/// Whether a prepared lease has gone without a held grant long enough to be abandoned (pure, W3-L6).
pub fn unheld_too_long(since_ms: Option<u64>, now_ms: u64, limit_ms: u64) -> bool {
    since_ms.is_some_and(|t| now_ms.saturating_sub(t) >= limit_ms)
}

/// The ticker's part (every second). A held grant whose `redeem_by` passed on either clock without a Yes is journaled
/// void and reported; the prepared account stays (disabled) so that WS5b can hold a fresh grant for the same attempt
/// with [`hold_again`] (section 11.4, W3-L2). A prepared lease that has had no held grant for twice
/// `attempt_grant_s` is abandoned: nobody is holding a fresh one (W3-L6).
pub fn expire_held(shared: &Arc<Shared>) {
    let now = shared.now();
    let mut stale = Vec::new();
    {
        let mut core = shared.lock();
        let expired: Vec<Held> = core
            .journal
            .state()
            .held
            .values()
            .filter(|h| h.expired(&now))
            .cloned()
            .collect();
        for h in expired {
            runnow::void_grant(
                shared,
                &mut core,
                &h.grant_id,
                h.attempt_id.as_deref(),
                h.slot_id.as_deref(),
                ReasonCode::ExpiredGrant,
            );
        }
        let limit_ms = 2 * 1000 * core.policy.as_ref().map_or(60, crate::grant::attempt_grant_s);
        let held_for: std::collections::BTreeSet<String> =
            core.journal.state().held.values().map(|h| h.lease_id.clone()).collect();
        for l in core.leases.values_mut() {
            if !unreleased(l) || !l.is_live() || l.closing || l.launching || l.close_requested.is_some() {
                continue;
            }
            let id = l.lease_id.clone();
            let Some(n) = l.native.as_mut() else { continue };
            if held_for.contains(&id) {
                n.unheld_since_ms = None;
                continue;
            }
            let since = *n.unheld_since_ms.get_or_insert(now.interrupt_ms);
            if unheld_too_long(Some(since), now.interrupt_ms, limit_ms) {
                l.close_requested = Some(("the approval expired".into(), true));
                stale.push(id);
            }
        }
    }
    for id in stale {
        let s = shared.clone();
        let _ = std::thread::Builder::new()
            .name("close".into())
            .spawn(move || abandon(&s, &id, ReasonCode::ExpiredGrant));
    }
}

/// Holds a fresh grant for a prepared lease whose earlier grant expired unused (section 11.4): the same attempt, the
/// same prompt. The earlier grant must already be journaled void, the lease still prepared and not withdrawn, and the
/// grant a `native_release` for the same attempt, unexpired on both clocks, within policy (W3-L6). A refused grant is
/// voided, unless it already has a fate.
pub fn hold_again(shared: &Arc<Shared>, lease_id: &str, checked: &Checked) -> Result<(), (ReasonCode, String)> {
    let now = shared.now();
    let g = &checked.grant;
    if g.kind != crate::wire::GrantType::NativeRelease {
        return Err((ReasonCode::BadRequest, "not a native release grant".into()));
    }
    let mut core = shared.lock();
    if core.journal.state().fate(&g.grant_id).is_some() {
        return Err((ReasonCode::AlreadyConsumed, "This approval was already used.".into()));
    }
    let checks = (|| -> Result<(String, u64), (ReasonCode, String)> {
        let l = prepared_lease(&core, lease_id)
            .filter(|l| l.close_requested.is_none())
            .ok_or((ReasonCode::StaleAttempt, "The lease is not prepared.".to_string()))?;
        let n = l
            .native
            .as_ref()
            .ok_or((ReasonCode::StaleAttempt, "The lease is not prepared.".to_string()))?;
        if g.attempt_id.as_deref() != Some(n.attempt_id.as_str()) {
            return Err((ReasonCode::StaleAttempt, "The grant is for another attempt.".into()));
        }
        let st = core.journal.state();
        if st.fate(&n.grant_id) != Some(Fate::Void) {
            return Err((ReasonCode::StaleAttempt, "The earlier grant is still held.".into()));
        }
        if st.is_revoked(&g.grant_id) || st.is_revoked(lease_id) {
            return Err((ReasonCode::PolicyDenied, "This approval was revoked.".into()));
        }
        if checked.redeem.passed(&now) {
            return Err((ReasonCode::ExpiredGrant, "The approval expired.".into()));
        }
        if let Some((code, msg)) = core.work_blocked() {
            return Err((code, msg.into()));
        }
        let policy = core
            .policy
            .as_ref()
            .ok_or((ReasonCode::ConnectivityRequired, "No access policy.".to_string()))?;
        let exec_s = crate::grant::execution_seconds(checked, policy).map_err(|e| (e.code(), e.text().to_string()))?;
        Ok((n.attempt_id.clone(), exec_s))
    })();
    let (attempt, exec_s) = match checks {
        Ok(c) => c,
        Err((code, msg)) => {
            runnow::void_grant(
                shared,
                &mut core,
                &g.grant_id,
                g.attempt_id.as_deref(),
                g.slot_id.as_deref(),
                code,
            );
            return Err((code, msg));
        }
    };
    let held = Held {
        grant_id: g.grant_id.clone(),
        nonce: g.nonce.clone(),
        lease_id: lease_id.to_string(),
        attempt_id: Some(attempt),
        slot_id: g.slot_id.clone(),
        redeem_by_wall: util::parse_unix(&g.redeem_by).unwrap_or(now.wall),
        boot_id: now.boot_id.clone(),
        redeem: Some(checked.redeem.clone()),
    };
    core.journal
        .append(Rec::GrantHeld(held))
        .map_err(|e| (ReasonCode::JournalUnavailable, e.to_string()))?;
    if let Some(l) = core.leases.get_mut(lease_id) {
        l.grant_id = Some(g.grant_id.clone());
        if let Some(n) = l.native.as_mut() {
            n.grant_id = g.grant_id.clone();
            n.exec_s = exec_s;
            n.policy_revision = g.policy_revision;
            n.unheld_since_ms = None;
        }
    }
    Ok(())
}

/// The prompt's host process ended (WS5b watches its handle).
pub fn on_host_ended(shared: &Arc<Shared>, lease_id: &str) {
    if let Some(n) = shared.lock().leases.get_mut(lease_id).and_then(|l| l.native.as_mut()) {
        n.host_ended = true;
    }
}

/// A new provider instance appeared in the same host after the release (`consent.exe` makes one after rejecting a
/// credential, gate review H11).
pub fn on_new_instance(shared: &Arc<Shared>, lease_id: &str) {
    if let Some(n) = shared.lock().leases.get_mut(lease_id).and_then(|l| l.native.as_mut()) {
        n.new_instance = true;
    }
}

/// A failed sign-in for the account reported by a source that already excluded the logon type 11 `0xC000010B` 4625
/// every good release logs (H17).
#[allow(dead_code)] // WS5b decides whether a Security log source is used; the logon session is the primary signal.
pub fn on_sign_in_failure(shared: &Arc<Shared>, lease_id: &str) {
    if let Some(n) = shared.lock().leases.get_mut(lease_id).and_then(|l| l.native.as_mut()) {
        n.sign_in_failed = true;
    }
}

// ------------------------------------------------------------------ the watcher

/// What the exchange watcher saw this round (pure input to [`next_exchange`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct Seen {
    /// Seconds since the release on the interrupt clock (W3-L4).
    pub elapsed_s: u64,
    pub auth_s: u64,
    pub signed_in: bool,
    pub process_seen: bool,
    /// Logon sessions the LSA listed but could not describe this round: any of them may have been the account's
    /// (W3V7-L1).
    pub sessions_skipped: usize,
    pub provider_returned: Option<bool>,
    pub host_ended: bool,
    pub new_instance: bool,
    pub sign_in_failed: bool,
}

/// The next step of a released exchange (pure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeStep {
    Wait,
    /// A logon session of the account appeared: `authenticated`; the credential closes now.
    Authenticated,
    /// A process of the account appeared: `started`; the credential closes now.
    Started,
    /// Windows rejected it: `failed` (`sign_in_failed`). The lease stays open a little for a late sign-in (N4).
    Failed,
    /// `native_auth_s` passed with no sign of Windows taking it, and the LSA described every logon session it listed:
    /// `unused` (`credential_unused`).
    Unused,
    /// The provider returned it, the host then ended with no new instance, and no logon session was seen; or a logon
    /// session the LSA could not describe was listed at `native_auth_s` (decision 76): Windows most likely used it
    /// (`unconfirmed`, `sign_in_unobserved`).
    Unconfirmed,
    /// A `failed` exchange that no sign-in followed by [`FAILED_SETTLE_S`] past `native_auth_s`: the lease closes.
    Close,
}

/// Decides the next exchange step (pure, section 11.5). A sign-in or a process wins over every failure sign, also
/// after `failed` (N4); a new provider instance after the release with no sign-in is a rejection; at `native_auth_s`
/// with nothing seen the result is `unconfirmed` when the provider returned the credential and the host then ended by
/// itself, or when the round listed a logon session the LSA could not describe (it may have been the account's, so
/// the credential is never called unused then, decision 76); otherwise `unused`.
pub fn next_exchange(state: ExchangeState, s: &Seen) -> ExchangeStep {
    match state {
        ExchangeState::Released => {
            if s.signed_in {
                ExchangeStep::Authenticated
            } else if s.process_seen {
                ExchangeStep::Started
            } else if s.sign_in_failed || s.new_instance {
                ExchangeStep::Failed
            } else if s.elapsed_s >= s.auth_s {
                if s.sessions_skipped > 0 || (s.provider_returned == Some(true) && s.host_ended) {
                    ExchangeStep::Unconfirmed
                } else {
                    ExchangeStep::Unused
                }
            } else {
                ExchangeStep::Wait
            }
        }
        ExchangeState::Failed => {
            if s.signed_in {
                ExchangeStep::Authenticated
            } else if s.process_seen {
                ExchangeStep::Started
            } else if s.elapsed_s >= s.auth_s.saturating_add(FAILED_SETTLE_S) {
                ExchangeStep::Close
            } else {
                ExchangeStep::Wait
            }
        }
        ExchangeState::Authenticated if s.process_seen => ExchangeStep::Started,
        _ => ExchangeStep::Wait,
    }
}

/// What the work of a native lease is doing next (pure, section 11.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadStep {
    Wait,
    Running,
    /// No process for `native_quiet_s` after there was one: the lease ends early (`ended`).
    Ended,
    /// Signed in (or the outcome known) and no process seen for `native_quiet_s`: completion unknown; the lease ends
    /// early (`no_process`, never called finished).
    NoProcess,
    /// The lease's hard end passed (its deadline plus the closure grace, [`Live::hard_end`]): the account's processes
    /// are ended (`terminated`).
    Terminate,
}

/// Decides the workload (pure), on the interrupt clock (W3-L4). `since_ms`: when the outcome became known (sign-in,
/// process, or `unconfirmed`); `last_process_ms`: when a process of the account was last seen; `time_up`: the
/// lease's hard end passed ([`work_time_up`]).
pub fn next_workload(
    w: WorkloadState,
    processes: usize,
    since_ms: Option<u64>,
    last_process_ms: Option<u64>,
    now_ms: u64,
    quiet_s: u64,
    time_up: bool,
) -> WorkloadStep {
    if time_up
        && !matches!(
            w,
            WorkloadState::Ended | WorkloadState::NoProcess | WorkloadState::Terminated
        )
    {
        return WorkloadStep::Terminate;
    }
    let quiet = quiet_s.saturating_mul(1000);
    let quiet_since = |t: Option<u64>| t.is_some_and(|t| now_ms.saturating_sub(t) >= quiet);
    match w {
        WorkloadState::NotStarted if processes > 0 => WorkloadStep::Running,
        WorkloadState::NotStarted if quiet_since(since_ms) => WorkloadStep::NoProcess,
        WorkloadState::Running if processes == 0 && quiet_since(last_process_ms) => WorkloadStep::Ended,
        _ => WorkloadStep::Wait,
    }
}

/// Whether a native lease's work must end now (pure): at its hard end, the deadline plus the closure grace, the moment
/// `check_deadlines` closes the lease. Ending it at the deadline itself took the grace that a non-urgent revoke's
/// notice ("ends in 60 seconds") and the deadline's "Save your work now" promise. An urgent close has no grace: it
/// closes the lease at once ([`lease::ClosePlan::AtOnce`]), and the watch stops with it.
pub fn work_time_up(l: &Live, now: &crate::clock::Now) -> bool {
    l.hard_end().passed(now)
}

/// Starts the watcher of a released lease, one per lease (W3-L4). A watcher that cannot start closes the lease.
fn spawn_watch(shared: &Arc<Shared>, lease_id: &str) {
    {
        let mut core = shared.lock();
        let Some(n) = core.leases.get_mut(lease_id).and_then(|l| l.native.as_mut()) else {
            return;
        };
        if n.watching {
            return;
        }
        n.watching = true;
    }
    let s = shared.clone();
    let id = lease_id.to_string();
    let started = std::thread::Builder::new().name("native-watch".into()).spawn(move || {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| watch(&s, &id))).is_err() {
            log::error!("the watcher of native lease {id} failed; the lease is closed");
            lease::close_now(&s, &id, "the lease could not be watched");
        }
        if let Some(n) = s.lock().leases.get_mut(&id).and_then(|l| l.native.as_mut()) {
            n.watching = false;
        }
    });
    if started.is_err() {
        if let Some(n) = shared.lock().leases.get_mut(lease_id).and_then(|l| l.native.as_mut()) {
            n.watching = false;
        }
        lease::close_now(shared, lease_id, "the lease could not be watched");
    }
}

/// The watcher of one released native lease (its own thread): the sign-in, the first process, the credential's
/// close, the outcome's report, the workload, and the lease's end. A round whose sessions or processes cannot be read
/// decides nothing from them (W3-L4); past `native_auth_s` such an exchange settles `unconfirmed`.
fn watch(shared: &Arc<Shared>, lease_id: &str) {
    // Interrupt clock, this boot (W3-L4).
    let mut known_since_ms: Option<u64> = None;
    let mut last_process_ms: Option<u64> = None;
    let mut close_failing_since: Option<u64> = None;
    let mut close_alerted = false;
    let mut read_warned = false;
    let mut gap_logged = false;
    loop {
        let now = shared.now();
        // Decision 77: the clock watch is read every round, so a change is dated within a round.
        shared.clock_reading();
        let (sid, n, exchange, time_up, live) = {
            let core = shared.lock();
            let Some(l) = core.leases.get(lease_id) else { return };
            let Some(x) = core
                .journal
                .state()
                .leases
                .get(lease_id)
                .and_then(|v| v.exchange.clone())
            else {
                return;
            };
            (
                l.account_sid.clone(),
                l.native.clone(),
                x,
                work_time_up(l, &now),
                l.is_live() && !l.closing,
            )
        };
        let (Some(sid), Some(n)) = (sid, n) else { return };
        if !live {
            return;
        }
        // The credential, once the outcome is known, every round until its close is journaled, also while LSA or the
        // process list cannot be read (W3-L1).
        if exchange.state != ExchangeState::Released && exchange.credential_closed_wall.is_none() {
            match close_credential(shared, lease_id, &sid) {
                Ok(()) => close_failing_since = None,
                Err(e) => {
                    let since = *close_failing_since.get_or_insert(now.interrupt_ms);
                    if !close_alerted && now.interrupt_ms.saturating_sub(since) >= CLOSE_ALERT_MS {
                        close_alerted = true;
                        let mut core = shared.lock();
                        shared.report_event(
                            &mut core,
                            "closure_unverified",
                            "error",
                            "The released credential could not be closed; the broker keeps trying.",
                            serde_json::json!({"lease_id": lease_id, "error": util::clean_text_max(&e.to_string(), 200)}),
                        );
                    }
                }
            }
        }
        let elapsed_s = now
            .interrupt_ms
            .saturating_sub(n.released_ms.unwrap_or(now.interrupt_ms))
            / 1000;
        let read = crate::sys::lsa::sessions_of_counted(&sid).and_then(|(s, skipped)| {
            crate::sys::procs::list().map(|all| {
                let since = untold_since(exchange.released_wall);
                let mine: Vec<crate::sys::procs::ProcInfo> =
                    all.into_iter().filter(|p| of_account(p, &sid, since)).collect();
                (s, skipped, mine)
            })
        });
        let (sessions, sessions_skipped, procs) = match read {
            Ok(r) => r,
            Err(e) => {
                if !read_warned {
                    read_warned = true;
                    log::warn!("native lease {lease_id}: the account's sessions or processes cannot be read: {e}");
                }
                // The gap check needs nothing from the sweep, so it runs in a round that cannot read too (verification
                // nit 1 of 69ed508). It reads the journal itself (W3V5-L1), and since nothing could be read here, a
                // sign-in not on record is not ruled out (W3V5-L2).
                if watch_gap_round(shared, lease_id, &n, false, &mut gap_logged) {
                    return;
                }
                if exchange.state == ExchangeState::Released && elapsed_s >= n.auth_s {
                    settle(
                        shared,
                        lease_id,
                        &sid,
                        ExchangeState::Unconfirmed,
                        ReasonCode::SignInUnobserved,
                    );
                }
                if time_up {
                    lease_step(
                        shared,
                        lease_id,
                        Step::Workload {
                            state: WorkloadState::Terminated,
                            reason: None,
                        },
                    );
                    lease::close_now(shared, lease_id, "the time ran out");
                    return;
                }
                std::thread::sleep(WATCH_FAST);
                continue;
            }
        };
        let seen = Seen {
            elapsed_s,
            auth_s: n.auth_s,
            signed_in: !sessions.is_empty(),
            process_seen: !procs.is_empty(),
            sessions_skipped,
            provider_returned: exchange.provider_returned,
            host_ended: n.host_ended,
            new_instance: n.new_instance,
            sign_in_failed: n.sign_in_failed,
        };
        match next_exchange(exchange.state, &seen) {
            ExchangeStep::Wait => {}
            ExchangeStep::Authenticated => {
                let s = &sessions[0];
                lease_step(
                    shared,
                    lease_id,
                    Step::Authenticated {
                        session_id: s.session_id,
                        logon_id: s.logon_id.clone(),
                    },
                );
                outcome_known(shared, lease_id, &sid);
            }
            ExchangeStep::Started => {
                // The sweep never records the first process (W3V2-M2): it looks a round late and cannot know what
                // ended before it looked. Only the creation notice records it (`on_first_process`). A process of the
                // account still means Windows took the credential: the sign-in is journaled when its logon session
                // shows, and the credential closes now.
                let session = sessions.first().map(|s| (s.session_id, s.logon_id.as_str()));
                if let Some(step) = sweep_saw_process(exchange.state, session) {
                    lease_step(shared, lease_id, step);
                }
                if matches!(exchange.state, ExchangeState::Released | ExchangeState::Failed) {
                    outcome_known(shared, lease_id, &sid);
                }
            }
            ExchangeStep::Failed => settle(shared, lease_id, &sid, ExchangeState::Failed, ReasonCode::SignInFailed),
            ExchangeStep::Unused => {
                settle(
                    shared,
                    lease_id,
                    &sid,
                    ExchangeState::Unused,
                    ReasonCode::CredentialUnused,
                );
                lease::close_now(shared, lease_id, "the credential was not used");
                return;
            }
            ExchangeStep::Unconfirmed => settle(
                shared,
                lease_id,
                &sid,
                ExchangeState::Unconfirmed,
                ReasonCode::SignInUnobserved,
            ),
            ExchangeStep::Close => {
                lease::close_now(shared, lease_id, "Windows rejected the credential");
                return;
            }
        }
        let Some(x) = shared
            .lock()
            .journal
            .state()
            .leases
            .get(lease_id)
            .and_then(|v| v.exchange.clone())
        else {
            return;
        };
        // W3V3-L1, after the sweep's sign-ins and starts of this round are journaled. A sign-in is ruled out only by
        // what this round saw (W3V6-L1): an `unconfirmed` exchange journals no sign-in the sweep sees.
        if watch_gap_round(shared, lease_id, &n, rules_out_sign_in(&seen), &mut gap_logged) {
            return;
        }
        // The workload, once the outcome is known (a `failed` exchange waits for a late sign-in instead).
        if known_since_ms.is_none()
            && matches!(
                x.state,
                ExchangeState::Authenticated | ExchangeState::Started | ExchangeState::Unconfirmed
            )
        {
            known_since_ms = Some(now.interrupt_ms);
        }
        if !procs.is_empty() {
            last_process_ms = Some(now.interrupt_ms);
        }
        match next_workload(
            x.workload,
            procs.len(),
            known_since_ms,
            last_process_ms,
            now.interrupt_ms,
            n.quiet_s,
            time_up,
        ) {
            WorkloadStep::Wait => {}
            WorkloadStep::Running => {
                lease_step(
                    shared,
                    lease_id,
                    Step::Workload {
                        state: WorkloadState::Running,
                        reason: None,
                    },
                );
            }
            WorkloadStep::Ended => {
                lease_step(
                    shared,
                    lease_id,
                    Step::Workload {
                        state: WorkloadState::Ended,
                        reason: None,
                    },
                );
                lease::close_now(shared, lease_id, "the work ended");
                return;
            }
            WorkloadStep::NoProcess => {
                lease_step(
                    shared,
                    lease_id,
                    Step::Workload {
                        state: WorkloadState::NoProcess,
                        reason: None,
                    },
                );
                lease::close_now(shared, lease_id, "no process of the account was seen");
                return;
            }
            WorkloadStep::Terminate => {
                lease_step(
                    shared,
                    lease_id,
                    Step::Workload {
                        state: WorkloadState::Terminated,
                        reason: None,
                    },
                );
                lease::close_now(shared, lease_id, "the time ran out");
                return;
            }
        }
        let fast = x.state == ExchangeState::Released || x.credential_closed_wall.is_none();
        std::thread::sleep(if fast { WATCH_FAST } else { WATCH_SLOW });
    }
}

/// One watcher round's gap check (W3V3-L1), decided by [`gap_round`] on what the journal holds when it runs (W3V5-L1:
/// a first process recorded earlier in the round counts, whichever branch calls it). `ruled_out`: this round read the
/// account's sessions and processes and found none ([`rules_out_sign_in`], W3V6-L1). With a file held and a gap the
/// lease does not run on unchecked: it closes now, which ends the account's processes, and the close raises
/// `native_first_process_unseen` when the account signed in or its sign-in could not be ruled out (item 80 as amended
/// by the coordinator, W3V5-L2: no sign-in on record and none ruled out, so `sign_in_untold` is journaled first).
/// Returns true when it closed the
/// lease. With no file held nothing is compared and the lease runs on, but the gap is logged once (`gap_logged`), so
/// "no first process on record" does not read as "nothing ran" (verification nit 4 of 69ed508).
fn watch_gap_round(
    shared: &Arc<Shared>,
    lease_id: &str,
    n: &NativeLive,
    ruled_out: bool,
    gap_logged: &mut bool,
) -> bool {
    let now_epoch = shared.process_watch_epoch();
    let round = {
        let core = shared.lock();
        let Some(x) = core
            .journal
            .state()
            .leases
            .get(lease_id)
            .and_then(|v| v.exchange.as_ref())
        else {
            return false;
        };
        gap_round(
            n.expected_file.is_some(),
            n.released,
            x,
            n.watch_epoch,
            now_epoch,
            ruled_out,
        )
    };
    match round {
        GapRound::Close { sign_in_untold } => {
            log::warn!(
                "native lease {lease_id}: the process watch had a gap before the first process was checked; closing"
            );
            if sign_in_untold {
                log::warn!(
                    "native lease {lease_id}: no sign-in is on record and none is ruled out (nothing could be read, a \
                     logon session could not be described, the account had a session or process, or the provider \
                     kept the credential); the close warns as if it signed in"
                );
                lease_step(shared, lease_id, Step::SignInUntold);
            }
            lease_step(
                shared,
                lease_id,
                Step::Workload {
                    state: WorkloadState::Terminated,
                    reason: Some(ReasonCode::EnforcementUnavailable),
                },
            );
            lease::close_now(shared, lease_id, WATCH_GAP_TEXT);
            true
        }
        GapRound::Log => {
            if !*gap_logged {
                *gap_logged = true;
                log::warn!(
                    "native lease {lease_id}: the process watch had a gap before a first process was recorded; no \
                     file was held, so nothing is compared, but what ran first may not be named"
                );
            }
            false
        }
        GapRound::Nothing => false,
    }
}

/// What a watcher round's gap check does ([`gap_round`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapRound {
    /// No gap, or a gap after the first process was recorded.
    Nothing,
    /// A gap with no file held and no first process on record: nothing to compare, logged once.
    Log,
    /// Close the lease (W3V3-L1). `sign_in_untold`: no sign-in is on record and the round did not rule one out, so
    /// the close raises the unseen warning as for a sign-in (W3V5-L2, W3V6-L1).
    Close { sign_in_untold: bool },
}

/// Whether a watcher round that read the account's sessions and processes rules out a sign-in (pure, W3V6-L1 and
/// W3V7-L1, the coordinator's decisions): only when it found no session and no process of the account, and the LSA
/// described every logon session it listed (a skipped one may have been the account's, usually one that just ended).
/// What the round saw decides, not what is on record: an `unconfirmed` exchange journals no sign-in the sweep sees
/// ([`next_exchange`] waits), and it can become `unconfirmed` unlooked-at, when the reads fail through the whole
/// sign-in time. A round that cannot read rules out nothing. Nor does any round once the provider has answered
/// `returned`; [`gap_round`] applies that from the journal.
pub fn rules_out_sign_in(seen: &Seen) -> bool {
    !seen.signed_in && !seen.process_seen && seen.sessions_skipped == 0
}

/// A watcher round's gap check (pure; W3V3-L1, W3V5-L1, W3V5-L2, W3V6-L1, W3V7-L1) on `x`, the exchange as the
/// journal holds it when the check runs, never a copy from earlier in the round: a first process recorded since is on
/// record. `file_held`, `released` and `released_epoch` are the lease's; `now_epoch` the watch's now; `ruled_out`: the
/// round read the account's sessions and processes and found none ([`rules_out_sign_in`]). Once the provider has
/// answered `returned` (`x.provider_returned`, W3V7-L1, the coordinator's decision), nothing rules a sign-in out:
/// Windows may have signed the account in and out between two looks. A provider that has not answered yet does not
/// count, or every gap close while the user is still at the prompt would warn.
pub fn gap_round(
    file_held: bool,
    released: bool,
    x: &crate::journal::ExchangeView,
    released_epoch: Option<u64>,
    now_epoch: Option<u64>,
    ruled_out: bool,
) -> GapRound {
    let first_recorded = x.first_process.is_some();
    if gap_ends_lease(file_held, released, first_recorded, released_epoch, now_epoch) {
        GapRound::Close {
            sign_in_untold: (!ruled_out || x.provider_returned == Some(true)) && x.authenticated_wall.is_none(),
        }
    } else if gap_unrecorded(released, first_recorded, released_epoch, now_epoch) {
        GapRound::Log
    } else {
        GapRound::Nothing
    }
}

/// Ends an exchange without a sign-in: the credential is closed first (retried by the watcher if it fails), then
/// the end is journaled, the grant's fate reported, and the event raised.
fn settle(shared: &Arc<Shared>, lease_id: &str, sid: &str, state: ExchangeState, reason: ReasonCode) {
    let _ = close_credential(shared, lease_id, sid);
    lease_step(
        shared,
        lease_id,
        Step::ExchangeEnded {
            state,
            reason: Some(reason),
        },
    );
    outcome_known(shared, lease_id, sid);
    let mut core = shared.lock();
    shared.report_event(
        &mut core,
        reason_category(reason),
        "warning",
        settle_text(reason),
        serde_json::json!({"lease_id": lease_id, "reason_code": reason}),
    );
}

/// The warning [`settle`] raises for how a release ended (pure). Only `credential_unused` says the credential was not
/// used: an `unconfirmed` release may have been used (decision 76).
pub fn settle_text(code: ReasonCode) -> &'static str {
    match code {
        ReasonCode::SignInFailed => "Windows rejected the released credential.",
        ReasonCode::CredentialUnused => "The released credential was not used to sign in.",
        _ => "The released credential may have been used to sign in, but no sign-in was seen.",
    }
}

fn reason_category(code: ReasonCode) -> &'static str {
    match code {
        ReasonCode::SignInFailed => "sign_in_failed",
        ReasonCode::CredentialUnused => "credential_unused",
        _ => "sign_in_unobserved",
    }
}

/// What the sweep journals when it sees a process of the account (pure, W3V2-M2): the sign-in, when the exchange has
/// not got that far and a logon session (`session`: its ID and logon ID) shows. Never the first process: only the
/// creation notice records that ([`on_first_process`]), so a process the sweep finds a round late is never taken for
/// the first, and a notice that comes after the sweep still decides.
pub fn sweep_saw_process(state: ExchangeState, session: Option<(u32, &str)>) -> Option<Step> {
    let (session_id, logon_id) = session?;
    matches!(state, ExchangeState::Released | ExchangeState::Failed).then(|| Step::Authenticated {
        session_id,
        logon_id: logon_id.to_string(),
    })
}

/// Whether a creation notice is judged as the first process (pure, W3V2-M2). `recorded`: the first process already
/// on record (its creation time, 0 when unknown, and `matches`). Nothing on record: yes. A mismatch on record is
/// final. Otherwise only a notice for a process created before the recorded one (both times known): notices can
/// arrive out of order, and the first process is the one created first.
pub fn notice_decides(recorded: Option<(u64, Option<bool>)>, created_at: u64) -> bool {
    recorded.is_none_or(|r| crate::journal::ExchangeView::first_process_replaced(r, created_at, None))
}

/// How long before its judgment a noticed process may have been created (decision 77): the tie's
/// [`crate::sys::procs::NOTICE_BEFORE_LIMIT`] (10 s), the watch's delivery limit (4 s, the native route's
/// `procwatch::MAX_DELAY`) and the watch worker's queue,
/// with room. A wall-clock change this long before a judgment makes its wall-clock comparisons untold, and a notice
/// judged more than this after the recorded first process's judgment is for a process created after it.
pub const CLOCK_WINDOW: Duration = Duration::from_secs(120);

/// [`CLOCK_WINDOW`] in milliseconds.
pub fn clock_window_ms() -> u64 {
    u64::try_from(CLOCK_WINDOW.as_millis()).unwrap_or(u64::MAX)
}

/// How a creation notice stands against the first process on record ([`notice_order`], decision 77).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeOrder {
    /// Judged as the first process: nothing on record, or created before the recorded one by a steady wall clock.
    Decides,
    /// Not judged: a mismatch is on record (final), or the process was created after the recorded one.
    Later,
    /// The wall clock changed near both notices, so it cannot order them and the interrupt clock cannot tell either,
    /// and the record is a match: judged, but a mismatch reads untold (`clock_changed`) and a match leaves the record
    /// as it is.
    Ambiguous,
    /// As [`NoticeOrder::Ambiguous`], but the record is untold or compared nothing (`matches` null): a later notice
    /// could only repeat it, so the first record is kept and the notice is counted, not judged (nit 2 of the final
    /// verification of 6474a08).
    Repeats,
}

/// Orders a creation notice stamped `noticed_at` (its `TIME_CREATED`) against the first process on record (pure,
/// decision 77, lab item 14). `recorded`: its order (notice time) and `matches`; `judged_ms`: when the live judgment
/// wrote it (interrupt clock, `None` when not known in this broker's life); `now_ms`: this judgment's time.
///
/// While the wall clock was steady from a [`CLOCK_WINDOW`] before the recorded judgment until now, both notices'
/// times are on one clock and [`notice_decides`] compares them, as before. Otherwise a notice judged more than the
/// window after the recorded one is later by the interrupt clock alone (its process was created at most the window
/// before its judgment), and one within the window is [`NoticeOrder::Ambiguous`] against a match on record and
/// [`NoticeOrder::Repeats`] against a record with `matches` null. A mismatch on record stays final.
pub fn notice_order(
    recorded: Option<(u64, Option<bool>)>,
    judged_ms: Option<u64>,
    noticed_at: u64,
    now_ms: u64,
    clock: &crate::clock::ClockWatch,
) -> NoticeOrder {
    let Some(r) = recorded else {
        return NoticeOrder::Decides;
    };
    if r.1 == Some(false) {
        return NoticeOrder::Later;
    }
    let window = clock_window_ms();
    let steady = !clock.changed_since(judged_ms.map_or(0, |t| t.saturating_sub(window)));
    if steady {
        return if notice_decides(Some(r), noticed_at) {
            NoticeOrder::Decides
        } else {
            NoticeOrder::Later
        };
    }
    match judged_ms {
        Some(t) if now_ms > t.saturating_add(window) => NoticeOrder::Later,
        _ if r.1.is_none() => NoticeOrder::Repeats,
        _ => NoticeOrder::Ambiguous,
    }
}

/// Whether a notice may decide a lease's first process (D6, pure): the watch was live at the release
/// (`released_epoch`) and is still in that same life now (`now_epoch`). A lapse, a stop or a broker start in between
/// changes the epoch, and a notice lost in that gap could make a later process (an installer's helper) read as the
/// first one: a false mismatch, the install ended, the route held. So nothing decides, and the close raises the
/// unseen warning instead.
pub fn watch_unbroken(released_epoch: Option<u64>, now_epoch: Option<u64>) -> bool {
    matches!((released_epoch, now_epoch), (Some(then), Some(now)) if then == now)
}

/// Why a lease closes at a watch gap ([`gap_ends_lease`]).
pub const WATCH_GAP_TEXT: &str = "the process watch stopped before the first process was checked";

/// Whether the lease's watcher closes it at a watch gap (W3V3-L1, pure): released, a file held (so there is a check
/// to lose), no first process on record, and the watch no longer in the life it was in at the release
/// ([`watch_unbroken`]). Since W3V2-M2 the route never runs without the first process's check; this keeps that rule
/// when the watch stops after the release. A lease with no file held compares nothing and runs on.
pub fn gap_ends_lease(
    file_held: bool,
    released: bool,
    first_recorded: bool,
    released_epoch: Option<u64>,
    now_epoch: Option<u64>,
) -> bool {
    file_held && gap_unrecorded(released, first_recorded, released_epoch, now_epoch)
}

/// Whether a released lease with no first process on record had a watch gap since its release (pure): no later
/// notice will be judged for it ([`watch_unbroken`]).
pub fn gap_unrecorded(
    released: bool,
    first_recorded: bool,
    released_epoch: Option<u64>,
    now_epoch: Option<u64>,
) -> bool {
    released && !first_recorded && !watch_unbroken(released_epoch, now_epoch)
}

/// The longest a renewal keeps the process watch live (verification nit 1 of 1587e66): a caller's mistake cannot
/// make a stopped watch read live for longer, so the bound on a stale watch is WS3's own.
pub const WATCH_RENEW_MAX: Duration = Duration::from_secs(30);

/// The process-creation watch's liveness (WS5 delta review D1, D6; pure over the clock). Live while the deadline the
/// watch last renewed lies ahead, so a watch thread that panics or hangs lapses by itself. `epoch` numbers the
/// watch's lives: it moves on at every lapse and every clear, and a broker start begins at a new one
/// ([`WatchLiveness::at_start`]; nothing of a native lease from before a start runs on in memory, and the start
/// closes those leases).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchLiveness {
    until: Option<Instant>,
    epoch: u64,
}

impl WatchLiveness {
    /// Not live, in the first epoch of this broker run.
    pub fn at_start() -> Self {
        WatchLiveness { until: None, epoch: 1 }
    }

    /// A deadline that passed ends the life it belonged to: not live, next epoch.
    fn lapse(&mut self, now: Instant) {
        if self.until.is_some_and(|until| now >= until) {
            self.until = None;
            self.epoch += 1;
        }
    }

    /// Live until `until`, at most [`WATCH_RENEW_MAX`] from `now`; a renewal after a lapse starts the new epoch the
    /// lapse began. A deadline already passed clears.
    pub fn renew(&mut self, until: Instant, now: Instant) {
        let until = now.checked_add(WATCH_RENEW_MAX).map_or(until, |cap| until.min(cap));
        if until <= now {
            self.clear(now);
            return;
        }
        self.lapse(now);
        self.until = Some(until);
    }

    /// Not live from `now`; a life that was running ends, so the next renewal is a new epoch.
    pub fn clear(&mut self, now: Instant) {
        self.lapse(now);
        if self.until.take().is_some() {
            self.epoch += 1;
        }
    }

    /// The current life's epoch, or `None` when not live at `now`.
    pub fn live_epoch(&mut self, now: Instant) -> Option<u64> {
        self.lapse(now);
        self.until.map(|_| self.epoch)
    }
}

/// How the first process was found (the input of [`first_outcome`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstFound {
    /// Its image was identified through a handle to it, running or already ended.
    Identified(SeenImage),
    /// It was there, but its image was not identified (access refused, not on a local disk, its path leads elsewhere
    /// now, another user or one that cannot be read, its current name unreadable while it runs).
    Unidentified,
    /// Gone before any handle to it.
    Gone,
    /// The held file, but not tied to its notice by time, with the wall clock changed near the judgment (decisions 77
    /// and 80): a process created across the change. Untold, never a match.
    ClockUntold,
}

/// What the first process's check decides (section 11.5; decision 38 as revised).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstOutcome {
    /// No file was held: nothing is compared (`matches` null).
    NotCompared,
    /// The image is the held file.
    Matches,
    /// Run [`run_mismatch`].
    Mismatch,
    /// Missed: `matches` null and the warning `native_first_process_unseen`, no hold; the lease carries on.
    Unseen,
}

/// The first process's check, for a program prompt whose file the broker held (`expected`). Pure.
///
/// 1. Identified through a handle (also after it ended): it matches only when all three hold (W3V2-M1): the opened
///    image's normalized path is the held path, its identity is the held file's, and it was not renamed after it
///    started (`moved`; asked while it runs, since Windows no longer says once it ended).
/// 2. There but not identified: a mismatch.
/// 3. Gone before any handle while no process of the account runs: missed, never guessed (`Unseen`), unless the
///    creation notice named an image that is not the held file (`notice_names_held` false), which is a mismatch.
/// 4. Gone before any handle while a process of the account still runs, or when that cannot be told: a mismatch.
///    Something ran on that nobody can vouch for.
pub fn first_outcome(
    expected: Option<&HeldFile>,
    found: &FirstFound,
    account_running: Option<bool>,
    notice_names_held: Option<bool>,
) -> FirstOutcome {
    let Some(held) = expected else {
        return FirstOutcome::NotCompared;
    };
    match found {
        FirstFound::Identified(seen) if !seen.moved && held.is(&seen.identity, &seen.nt_path, &seen.start_name) => {
            FirstOutcome::Matches
        }
        FirstFound::Identified(_) | FirstFound::Unidentified => FirstOutcome::Mismatch,
        FirstFound::ClockUntold => FirstOutcome::Unseen,
        FirstFound::Gone => match (account_running, notice_names_held) {
            (Some(false), Some(false)) => FirstOutcome::Mismatch,
            (Some(false), _) => FirstOutcome::Unseen,
            _ => FirstOutcome::Mismatch,
        },
    }
}

/// What `native_first_process_not_compared` says (Fable's ND-L1): the lease held no file, so what ran was not compared
/// with anything.
pub const NOT_COMPARED_TEXT: &str = concat!(
    "A program ran as administrator through the Windows prompt, and the broker did not compare it with the program ",
    "the prompt named: it held no file for this request."
);

/// The warning `native_first_process_not_compared` a lease's first record owes (pure, Fable's ND-L1): when the lease
/// held no file, so its first process was recorded with nothing compared. Its details name the lease and the process
/// ID, and what the prompt asked for and how it was identified, so the technician sees why. No user data beyond the
/// lease ID (the coordinator): no image path, which can name a user's folders; the journal and the lease report keep
/// it. `None` when a file was held (that lease's first process is compared, or missed with
/// `native_first_process_unseen`).
pub fn not_compared_event(
    x: &crate::journal::ExchangeView,
    lease_id: &str,
    pid: u32,
) -> Option<(&'static str, serde_json::Value)> {
    if x.file_held {
        return None;
    }
    let name = |v: serde_json::Value| v.as_str().map(str::to_string);
    Some((
        NOT_COMPARED_TEXT,
        serde_json::json!({
            "lease_id": lease_id,
            "pid": pid,
            "prompt_kind": x.prompt_kind.and_then(|k| name(serde_json::to_value(k).ok()?)),
            "evidence_class": x.evidence_class.and_then(|c| name(serde_json::to_value(c).ok()?)),
            "class_reason": x.class_reason.and_then(|r| name(serde_json::to_value(r).ok()?)),
        }),
    ))
}

/// Raises `native_first_process_not_compared` (warning) for a lease whose first process was just recorded for the first
/// time with no file held ([`not_compared_event`]): once per lease, as the first record is written once; within its own
/// rate limit ([`crate::broker::native::admit_not_compared_event`]), and logged either way. A broker that stops between
/// the record and the event does not raise it later: the journal's record and the lease view still say that nothing
/// was compared.
fn raise_not_compared(shared: &Shared, lease_id: &str, pid: u32) {
    let mut core = shared.lock();
    let Some((text, details)) = core
        .journal
        .state()
        .leases
        .get(lease_id)
        .and_then(|v| v.exchange.as_ref())
        .and_then(|x| not_compared_event(x, lease_id, pid))
    else {
        return;
    };
    log::warn!("native lease {lease_id}: native_first_process_not_compared: {text} {details}");
    if crate::broker::native::admit_not_compared_event(Instant::now()) {
        shared.report_event(&mut core, "native_first_process_not_compared", "warning", text, details);
    }
}

/// What the warning says when the first process was missed: a program ran as administrator unchecked.
const UNSEEN_TEXT: &str =
    "A program ran as administrator without being checked: it ended before the broker could look at it.";

/// What the warning says when the first process was judged with the wall clock changed near it and could not be
/// checked (decision 77).
const CLOCK_UNTOLD_TEXT: &str = "A program ran as administrator without being checked: the device's clock changed as \
                                 it started, so the broker could not be sure which program ran first.";

/// What the warning says when a program prompt's account signed in and the broker saw nothing run as it.
const UNSEEN_AT_CLOSE_TEXT: &str =
    "The administrator account signed in, but the broker saw no program run with it, so what ran was not checked.";

/// What the close's warning says when the sign-in was not ruled out (W3V5-L2, W3V6-L1, W3V7-L1): a watch gap closed
/// the lease with no sign-in on record, and the round could not read, saw the account, could not describe a logon
/// session, or the provider had kept the credential. True in every case (nit 2 of 1883fb2): no program was checked.
const UNSEEN_UNTOLD_TEXT: &str =
    "The administrator account may have signed in, and the broker did not check any program that ran with it.";

/// The warning `native_first_process_unseen` a lease owes now, as its text and details (pure), or `None` when it owes
/// none ([`crate::journal::ExchangeView::unseen_at_close`]). A first process on record that was never checked (it
/// ended before the broker could look): [`UNSEEN_TEXT`] with its ID and image ([`unseen_details`]; `report_name` is
/// the notice's process name, which only the live judgment has). No first process on record: the sign-in `seen` or
/// `not_ruled_out` (W3V5-L2).
pub fn unseen_event(
    x: &crate::journal::ExchangeView,
    lease_id: &str,
    report_name: Option<&str>,
) -> Option<(&'static str, serde_json::Value)> {
    if !x.unseen_at_close() {
        return None;
    }
    Some(match &x.first_process {
        Some((pid, _, image, _)) if x.first_process_clock => {
            let mut details = unseen_details(lease_id, *pid, image, report_name);
            details["clock_changed"] = serde_json::Value::Bool(true);
            (CLOCK_UNTOLD_TEXT, details)
        }
        Some((pid, _, image, _)) => (UNSEEN_TEXT, unseen_details(lease_id, *pid, image, report_name)),
        None => {
            let signed_in = x.authenticated_wall.is_some();
            (
                if signed_in {
                    UNSEEN_AT_CLOSE_TEXT
                } else {
                    UNSEEN_UNTOLD_TEXT
                },
                serde_json::json!({
                    "lease_id": lease_id,
                    "sign_in": if signed_in { "seen" } else { "not_ruled_out" },
                }),
            )
        }
    })
}

/// Raises the warning `native_first_process_unseen` a lease owes ([`unseen_event`]), once per lease: decided and
/// marked under one lock, so the live judgment and a closure pass never both raise it. The event is stored first and
/// the once-per-lease mark journaled only once it is (W3V2-L5): a broker that stops in between raises it again (a
/// rare duplicate the server can drop by lease ID), and an event that could not be stored leaves the mark unwritten,
/// so the next closure pass or the next start raises it. That holds for a first process that ended before it was
/// checked too (verification nit 2 of a933684): its record is journaled before the warning, and a broker that stops
/// in between owes the warning at the close or the start. The workload stays as it is; nothing is held.
fn raise_unseen(shared: &Shared, lease_id: &str, report_name: Option<&str>) {
    let mut core = shared.lock();
    let Some((text, details)) = core
        .journal
        .state()
        .leases
        .get(lease_id)
        .and_then(|v| v.exchange.as_ref())
        .and_then(|x| unseen_event(x, lease_id, report_name))
    else {
        return;
    };
    log::warn!("native lease {lease_id}: native_first_process_unseen: {text} {details}");
    let stored = shared.report_event_stored(&mut core, "native_first_process_unseen", "warning", text, details);
    mark_raised(&mut core, lease_id, Step::FirstProcessUnseen, stored);
}

/// At a lease's close: raises `native_first_process_unseen` (warning) when the lease owes it (N11, never silence;
/// [`raise_unseen`]). Called through [`alerts_at_close`].
pub fn unseen_at_close(shared: &Shared, lease_id: &str) {
    raise_unseen(shared, lease_id, None);
}

/// Journals that a lease's once-per-lease alert was raised, only when its event was stored (W3V2-L5). An event not
/// stored is logged and left due, so a later pass raises it; a mark that cannot be journaled is logged, and the alert
/// may then be raised again.
fn mark_raised(core: &mut Core, lease_id: &str, step: Step, stored: bool) {
    let name = crate::journal::step_name(&step);
    if !stored {
        log::error!("native lease {lease_id}: the {name} event could not be stored; it is raised again later");
        return;
    }
    let rec = Rec::LeaseStep {
        lease_id: lease_id.to_string(),
        step,
        actor: Some("broker".into()),
    };
    if let Err(e) = core.journal.append(rec) {
        log::warn!("native lease {lease_id}: {name} could not be journaled, so it may be raised again: {e}");
    }
}

/// Every alert a native lease owes at its close (W3V2-L5, W3V2-L2): `native_first_process_unseen`
/// ([`unseen_at_close`]) and a `native_mismatch` never raised ([`mismatch_at_close`]). Called by every closure pass,
/// in this run (`lease::finish`) and for a lease known only from the journal (`lease::cleanup_journal_lease`, after a
/// restart and on retries), **before** the pass journals its verdict: a broker that stops in between finds the lease
/// still open and runs the closure, and these, again. Does nothing for other leases.
pub fn alerts_at_close(shared: &Shared, lease_id: &str) {
    unseen_at_close(shared, lease_id);
    mismatch_at_close(shared, lease_id);
}

/// Whether a lease the journal holds closed still owes an alert at start (pure, W3V2-L5): access closed, and the
/// unseen warning or the mismatch alert due. That is a broker that stopped after the event and before its mark, or an
/// event that could not be stored. Open leases are left to their closure, which raises them.
pub fn alert_due_after_start(v: &LeaseView) -> bool {
    !v.is_open()
        && v.exchange
            .as_ref()
            .is_some_and(|x| x.unseen_at_close() || x.mismatch_alert_due())
}

/// At a broker start: raises the alerts closed leases still owe ([`alert_due_after_start`]).
pub fn alerts_after_start(shared: &Shared) {
    let due: Vec<String> = shared
        .lock()
        .journal
        .state()
        .leases
        .values()
        .filter(|v| alert_due_after_start(v))
        .map(|v| v.open.lease_id.clone())
        .collect();
    for lease_id in due {
        log::warn!("native lease {lease_id}: an alert owed at its close is raised now");
        alerts_at_close(shared, &lease_id);
    }
}

/// The first process of the account, from the creation notice: journaled as `started`. For a program prompt whose
/// file the broker held (any evidence class, contract item 48) its image is identified from a handle to the process
/// ([`crate::sys::procs::first_image`]: the same process by PID and creation time, the kernel's name of its image,
/// on a local disk only, opened as itself and refused when its path leads elsewhere now) and compared with that file
/// by path, identity and current name, and the hash of what ran is recorded (the held file's, from the grant, when it
/// matches). [`first_outcome`] decides, and a match stands only while no older process of the account runs
/// ([`older_process`], W3V3-L3; that one is then recorded as the first); a mismatch runs [`run_mismatch`] at once.
/// With no file held nothing is opened:
/// the kernel's name of the image is recorded as text (W3V2-L1). `notice_image` is the NT name the creation notice
/// gave: text for the report when the image is not identified, and checked against the held file when the process is
/// gone. `noticed_at` is the notice's `TIME_CREATED`. The record carries the process's own creation time where it was
/// read from a handle, and the notice's time otherwise (verification nit 5 of 69ed508, [`ProcessTimes`]).
///
/// Across a wall-clock change (decisions 77 and 80, lab item 14; `clock` read at `now_ms`, the judgment's interrupt
/// time): the process is tied to its notice first, as always, and judged as usual when the tie holds (an unidentified
/// process is a mismatch, decision 66). Only when the tie fails is it opened untied, and only to recognize the held
/// file, which is untold ([`FirstFound::ClockUntold`]); anything else is judged gone, as the contract says
/// ([`untied_finding`]). A match where the change lies after the release stands only with no other
/// process of the account running, since their creation times no longer order them; and with the notice's order
/// `ambiguous` ([`NoticeOrder::Ambiguous`]) a mismatch reads untold and a match leaves the record as it is. Untold is
/// recorded with `matches` null and `clock_changed`, never a match and never a mismatch. Returns whether a record was
/// written and whether its process went unchecked (`Unseen`): the caller raises the warning ([`raise_unseen`]), so the
/// notice's report-only name never reaches the judgment.
#[allow(clippy::too_many_arguments)]
fn first_process_seen(
    shared: &Arc<Shared>,
    lease_id: &str,
    sid: &str,
    n: &NativeLive,
    pid: u32,
    noticed_at: u64,
    notice_image: Option<&str>,
    (now_ms, clock): (u64, &crate::clock::ClockWatch),
    ambiguous: bool,
) -> (bool, bool) {
    use crate::sys::procs::FirstImage;
    let held = n.expected_file.as_ref();
    let window = clock_window_ms();
    // Decision 80: with the wall clock changed near this judgment, a failed tie may be the change's doing.
    let clock_near = held.is_some() && noticed_at != 0 && clock.changed_since(now_ms.saturating_sub(window));
    let mut clock_untold = false;
    // The first process's own creation time, when it was identified (W3V3-L3 compares with it).
    let mut own_created = None;
    // Decision 80: tied first, as always; a process the tie holds is judged as usual, near a change too.
    let (found, image, named) = match crate::sys::procs::first_image(pid, noticed_at, sid, held.is_some()) {
        FirstImage::Identified(i, current, created) => {
            if let CurrentName::Moved(now) = &current {
                log::warn!(
                    "native lease {lease_id}: the first process's image ({pid}) was renamed after it started: {}",
                    util::clean_text_max(now, 300)
                );
            }
            own_created = Some(created);
            (FirstFound::Identified(seen_image(&i, &current)), Some(i), None)
        }
        FirstImage::Named(name) => (FirstFound::Unidentified, None, Some(name)),
        FirstImage::Unidentified(e) => {
            if held.is_some() {
                log::warn!("native lease {lease_id}: the image of the first process ({pid}) cannot be identified: {e}");
            }
            (FirstFound::Unidentified, None, None)
        }
        // Decision 80: the tie failed near a change. Opened untied only to recognize the held file (untold);
        // anything else is gone, as a process outside its notice's window always was.
        FirstImage::Gone if clock_near => {
            let untied = crate::sys::procs::first_image_untied(pid, sid, true);
            let there = !matches!(untied, FirstImage::Gone);
            let seen = match &untied {
                FirstImage::Identified(i, current, _) => Some(seen_image(i, current)),
                _ => None,
            };
            let found = untied_finding(held, seen.as_ref());
            if there {
                log::warn!(
                    "native lease {lease_id}: the process at the first process's ID ({pid}) is not tied to its notice \
                     by time and the wall clock changed near it: {}",
                    if found == FirstFound::ClockUntold {
                        "the held file, untold"
                    } else {
                        "not recognized as the held file, judged as gone"
                    }
                );
            }
            clock_untold = found == FirstFound::ClockUntold;
            (found, None, None)
        }
        FirstImage::Gone => (FirstFound::Gone, None, None),
    };
    let gone_with_file = found == FirstFound::Gone && held.is_some();
    let account_running = if gone_with_file {
        crate::sys::procs::account_running(sid)
    } else {
        None
    };
    // The notice's name names the held file when it opens (a local disk only) to the held file's identity and path,
    // and is itself the held path or the name the hold was opened by ([`HeldFile::is`]: exact, W3V3-M1 and L2).
    let notice_names_held = notice_image.filter(|_| gone_with_file).map(|p| {
        crate::sys::procs::identify_nt_path(p.to_string())
            .is_ok_and(|i| held.is_some_and(|h| h.is(&i.identity, &i.normalized, &i.nt_path)))
    });
    let mut outcome = first_outcome(held, &found, account_running, notice_names_held);
    // Verification nit 2 of 69ed508: every judgment against a held file logs the names it compared, so a false
    // mismatch in the lab or the field shows which name differed.
    if let Some(h) = held {
        let names = match &found {
            FirstFound::Identified(seen) => Some(judged_names(h, seen)),
            FirstFound::Gone => notice_image.map(|p| {
                format!(
                    "notice name {}; held path {}; held as opened {}",
                    util::clean_text_max(p, 300),
                    util::clean_text_max(&h.nt_path, 300),
                    util::clean_text_max(&h.nt_path_opened, 300)
                )
            }),
            FirstFound::Unidentified | FirstFound::ClockUntold => None,
        };
        // Written before the older-process check (W3V3-L3), which can still turn a match into a mismatch: the line
        // says whether the names match, not the verdict (verification nit 1 of 7901a39).
        if let Some(names) = names {
            if outcome == FirstOutcome::Matches {
                log::info!("native lease {lease_id}: first process {pid}, before the older-process check: {names}");
            } else {
                log::warn!("native lease {lease_id}: first process {pid} judged {outcome:?}: {names}");
            }
        }
    }
    // W3V3-L3: a match only while nothing of the account older than it still runs. The account is made for this
    // lease and enabled at the release, so an honest first process has nothing older beside it. One that does was
    // started by something that ran first, whose own notice was lost (or arranged a process ID's reuse): that is
    // the first process, and a mismatch. Fails closed when the processes cannot be listed.
    let times = ProcessTimes {
        created_at: own_created.unwrap_or(noticed_at),
        noticed_at,
    };
    // Decision 77: with the order ambiguous, a mismatch reads untold and a match (or nothing compared) leaves the
    // record as it is; the older-process check is not needed then.
    if ambiguous {
        match outcome {
            FirstOutcome::Matches | FirstOutcome::NotCompared => {
                log::info!(
                    "native lease {lease_id}: process {pid} judged {outcome:?} with its order against the recorded \
                     first process untold (the wall clock changed); the record stands"
                );
                return (false, false);
            }
            FirstOutcome::Mismatch | FirstOutcome::Unseen => {
                log::warn!(
                    "native lease {lease_id}: process {pid} judged {outcome:?} with its order against the recorded \
                     first process untold (the wall clock changed): untold"
                );
                outcome = FirstOutcome::Unseen;
                clock_untold = true;
            }
        }
    }
    let mut older: Option<crate::sys::procs::ProcInfo> = None;
    if outcome == FirstOutcome::Matches {
        let released_wall = shared
            .lock()
            .journal
            .state()
            .leases
            .get(lease_id)
            .and_then(|v| v.exchange.as_ref())
            .and_then(|x| x.released_wall);
        // Decision 77: the account's processes are ordered by their creation times only while the wall clock was
        // steady since the release; after a change, any other process of the account may be the older one.
        let steady = !clock.changed_since(n.released_ms.map_or(0, |r| r.saturating_sub(window)));
        match crate::sys::procs::list() {
            Ok(all) if !steady => {
                if let Some(p) = other_process(&all, sid, untold_since(released_wall), pid, times.created_at) {
                    log::warn!(
                        "native lease {lease_id}: the first process ({pid}) is the held file, but the wall clock \
                         changed since the release and another process of the account ({}) runs: untold",
                        p.pid
                    );
                    outcome = FirstOutcome::Unseen;
                    clock_untold = true;
                }
            }
            Ok(all) => {
                if let Some(p) = older_process(&all, sid, untold_since(released_wall), pid, times.created_at) {
                    log::warn!(
                        "native lease {lease_id}: the first process ({pid}) is the held file, but an older process of \
                         the account ({}) still runs",
                        p.pid
                    );
                    older = Some(p.clone());
                    outcome = FirstOutcome::Mismatch;
                }
            }
            Err(e) => {
                log::warn!("native lease {lease_id}: an older process of the account cannot be ruled out: {e}");
                outcome = FirstOutcome::Mismatch;
            }
        }
    }
    let text = image_text(image.as_ref(), named.as_deref().or(notice_image));
    let matches = match outcome {
        FirstOutcome::Mismatch => {
            match older {
                // The older process is what ran first: it is recorded, with its image when it can be identified.
                Some(p) => {
                    let file = match crate::sys::procs::first_image(p.pid, p.created_at, sid, true) {
                        crate::sys::procs::FirstImage::Identified(i, _, _) => Some(i),
                        _ => None,
                    };
                    let listed = p.image.as_ref().map(|i| i.display().to_string());
                    let older_text = image_text(file.as_ref(), listed.as_deref());
                    // Its own creation time, from the listing; no notice came for it.
                    let older_times = ProcessTimes {
                        created_at: p.created_at,
                        noticed_at: 0,
                    };
                    mismatch(shared, lease_id, sid, p.pid, older_times, &older_text, file);
                }
                None => mismatch(shared, lease_id, sid, pid, times, &text, image),
            }
            return (false, false);
        }
        FirstOutcome::Matches => Some(true),
        FirstOutcome::NotCompared | FirstOutcome::Unseen => None,
    };
    lease_step(
        shared,
        lease_id,
        Step::FirstProcess {
            pid,
            clock_changed: clock_untold,
            created_at: times.created_at,
            noticed_at: times.noticed_at,
            image: util::clean_text_max(&text, 512),
            matches,
            sha256: matches.and(n.expected_sha256.clone()),
        },
    );
    (true, outcome == FirstOutcome::Unseen)
}

/// Decision 80, pure: what the process at a notice's ID stands for when the tie by time failed with the wall clock
/// changed near the judgment and it was opened untied (`seen`: its image when identified, `None` when it was gone,
/// unidentified, or not the account's). The held file, not renamed: [`FirstFound::ClockUntold`], never a match.
/// Anything else, an unidentified process included: [`FirstFound::Gone`], as a process outside its notice's window
/// always was ([`first_outcome`] rule 3 or 4), so a program that changes the clock as it starts gains nothing by it,
/// and one at the ID that cannot be read is not turned into a mismatch it would not have been without the change.
pub fn untied_finding(held: Option<&HeldFile>, seen: Option<&SeenImage>) -> FirstFound {
    match (held, seen) {
        (Some(h), Some(seen)) if !seen.moved && h.is(&seen.identity, &seen.nt_path, &seen.start_name) => {
            FirstFound::ClockUntold
        }
        _ => FirstFound::Gone,
    }
}

/// What [`first_outcome`] compares of an identified image: its normalized path and identity, the name it started
/// under, and whether it was renamed since.
fn seen_image(i: &ImageFile, current: &CurrentName) -> SeenImage {
    SeenImage {
        identity: i.identity,
        nt_path: i.normalized.clone(),
        start_name: i.nt_path.clone(),
        moved: matches!(current, CurrentName::Moved(_)),
    }
}

/// The longest process name a report carries (WS5b review Y2).
pub const REPORT_NAME_MAX: usize = 260;

/// The details of `native_first_process_unseen` when the first process ended before it was checked (pure): the
/// lease, the process ID and `image` (what the report says ran: the identified image, or the notice's NT name). With
/// `report_name`, the process name the creation notice gave (WS5b review Y2; the alert is major under item 86, and a
/// bare ID tells the technician little), cleaned and capped at [`REPORT_NAME_MAX`] as `process_name`. That name is
/// for the technician only: it is never compared, and nothing is judged by it.
pub fn unseen_details(lease_id: &str, pid: u32, image: &str, report_name: Option<&str>) -> serde_json::Value {
    let mut details = serde_json::json!({
        "lease_id": lease_id,
        "pid": pid,
        "image": util::clean_text_max(image, 512),
    });
    if let Some(name) = report_name
        .map(|n| util::clean_text_max(n, REPORT_NAME_MAX))
        .filter(|n| !n.is_empty())
    {
        details["process_name"] = name.into();
    }
    details
}

/// The names a first process was judged by against the held file, as one log line (verification nit 2 of 69ed508):
/// first whether the names match ([`HeldFile::is`] and not renamed; before the older-process check, which can still
/// make it a mismatch) and each comparison as a boolean, since the names print cleaned and cut and two that differ
/// there can print alike (verification nit 1 of 7901a39); then the start name, the opened image's normalized path,
/// and the held file's two names.
pub fn judged_names(held: &HeldFile, seen: &SeenImage) -> String {
    let names_match = !seen.moved && held.is(&seen.identity, &seen.nt_path, &seen.start_name);
    format!(
        "names match {names_match}; start name is the held path {}; start name is the held as opened {}; opened path \
         is the held path {}; same identity {}; renamed {}; start name {}; opened as {}; held path {}; held as opened {}",
        seen.start_name == held.nt_path,
        seen.start_name == held.nt_path_opened,
        seen.nt_path == held.nt_path,
        seen.identity == held.identity,
        seen.moved,
        util::clean_text_max(&seen.start_name, 300),
        util::clean_text_max(&seen.nt_path, 300),
        util::clean_text_max(&held.nt_path, 300),
        util::clean_text_max(&held.nt_path_opened, 300),
    )
}

/// W3V3-L3 (pure): the oldest process of the account ([`counts_as_account`] from `since`, as the watch counts
/// them) still running that was created before the first process `pid`, whose own creation time (read from its
/// handle when it was identified) is `first_created`. A process of the account whose creation time cannot be read
/// counts as older: it cannot be shown to be younger.
pub fn older_process<'a>(
    all: &'a [crate::sys::procs::ProcInfo],
    sid: &str,
    since: u64,
    pid: u32,
    first_created: u64,
) -> Option<&'a crate::sys::procs::ProcInfo> {
    all.iter()
        .filter(|p| !(p.pid == pid && p.created_at == first_created))
        .filter(|p| of_account(p, sid, since))
        .filter(|p| p.created_at == 0 || p.created_at < first_created)
        .min_by_key(|p| p.created_at)
}

/// Any process of the account other than the first (`pid`, created at `first_created`), whenever it was created
/// (decision 77): after a wall-clock change, creation times no longer tell which is older. Pure, as [`older_process`].
pub fn other_process<'a>(
    all: &'a [crate::sys::procs::ProcInfo],
    sid: &str,
    since: u64,
    pid: u32,
    first_created: u64,
) -> Option<&'a crate::sys::procs::ProcInfo> {
    all.iter()
        .filter(|p| !(p.pid == pid && p.created_at == first_created))
        .find(|p| of_account(p, sid, since))
}

/// What ran, as text for the report: the kernel's name of the image when it was identified; otherwise the name read
/// from the process or the one the notice gave.
fn image_text(image: Option<&ImageFile>, listed: Option<&str>) -> String {
    match (image, listed) {
        (Some(i), _) => i.nt_path.clone(),
        (None, Some(l)) if !l.is_empty() => l.to_string(),
        (None, _) => "the image could not be identified".to_string(),
    }
}

/// The process-creation notice for a native lease's account (WS5b's watch, H26): the one source of a native lease's
/// first process (W3V2-M2; the sweep records none), checked by [`first_process_seen`], for process `pid` whose notice
/// gives `created_at` (the notice's `TIME_CREATED`, FILETIME, 0 when unknown; it tells the process from a later one
/// with the same PID, [`crate::sys::procs::created_near`]; the process opened by that PID must also run as the lease's
/// account, else it is a mismatch, decision 66). Call it for the processes the account starts, in creation order:
/// [`notice_order`] lets a notice for an earlier process replace a recorded match, but a mismatch is final, so a
/// later process judged first ends the lease. Across a wall-clock change the order and the tie by time are untold
/// rather than decided by the wall clock (decision 77): the clocks are read for each notice
/// ([`Shared::clock_reading`]), and what cannot be told is warned of, never matched.
/// `notice_image` is the image's NT name (`\Device\...`) from the creation event, when it gave one: if the
/// process is gone before the broker can open it, a name that is not the held file makes it a mismatch. Does nothing
/// when the lease is not running here, a mismatch is on record, or a process created earlier is. Nor when the watch
/// lapsed or stopped since the lease's release (D6, [`watch_unbroken`]): a notice may have been lost in the gap, so
/// no later notice is taken as the first process; the lease's watcher closes the lease at its next round
/// ([`gap_ends_lease`], W3V3-L1), and the close raises `native_first_process_unseen` (contract item 80) when the
/// account signed in or its sign-in could not be ruled out (W3V5-L2). A match is recorded only while no older process
/// of the account runs ([`older_process`], W3V3-L3). `report_name` is the process name the notice gave (its
/// `ProcessName`, WS5b review Y2): report text only, in the unseen warning ([`unseen_details`]), never compared and
/// never part of a judgment; rule 3 uses `notice_image`. Blocks through a mismatch's closure, so call it from the
/// watcher's own thread.
#[allow(dead_code)] // For WS5b's process-creation watch.
pub fn on_first_process(
    shared: &Arc<Shared>,
    lease_id: &str,
    pid: u32,
    created_at: u64,
    notice_image: Option<&str>,
    report_name: Option<&str>,
) {
    let watch_now = shared.process_watch_epoch();
    // Decision 77: the clocks read for this notice, before anything is compared.
    let (now_ms, clock) = shared.clock_reading();
    let (sid, n, order, had_first) = {
        let mut core = shared.lock();
        let recorded = core
            .journal
            .state()
            .leases
            .get(lease_id)
            .and_then(|v| v.exchange.as_ref())
            // Notice time with notice time (verification nit 5 of 69ed508): the record's `created_at` may be the
            // process's own time, which runs ahead of its notice's.
            .and_then(|x| x.first_process.as_ref().map(|f| (x.first_process_order, f.3)));
        let Some(l) = core.leases.get_mut(lease_id) else { return };
        let judged_ms = l.native.as_ref().and_then(|n| n.first_judged_ms);
        let order = notice_order(recorded, judged_ms, created_at, now_ms, &clock);
        if order == NoticeOrder::Later {
            return;
        }
        if order == NoticeOrder::Repeats {
            // Nit 2 of the final verification of 6474a08: the first record stays; later notices are counted.
            if let Some(n) = l.native.as_mut() {
                n.ambiguous_repeats = n.ambiguous_repeats.saturating_add(1);
                let count = n.ambiguous_repeats;
                if count.is_power_of_two() {
                    log::info!(
                        "native lease {lease_id}: process {pid} noticed while the wall clock's change leaves its order \
                         untold against an untold first process; the record stands, {count} such notice(s) counted"
                    );
                }
            }
            return;
        }
        if let Some(n) = l.native.as_mut() {
            if !watch_unbroken(n.watch_epoch, watch_now) {
                if !n.watch_gap_logged {
                    n.watch_gap_logged = true;
                    log::warn!(
                        "native lease {lease_id}: the process watch had a gap since the release; no notice is taken \
                         as the first process"
                    );
                }
                return;
            }
        }
        (l.account_sid.clone(), l.native.clone(), order, recorded.is_some())
    };
    let (Some(sid), Some(n)) = (sid, n) else { return };
    // The judgment never sees `report_name`; only the warning for a missed process carries it. That warning is
    // raised from the journal's record, stored and then marked (verification nit 2 of a933684).
    let ambiguous = order == NoticeOrder::Ambiguous;
    let (recorded, unseen) = first_process_seen(
        shared,
        lease_id,
        &sid,
        &n,
        pid,
        created_at,
        notice_image,
        (now_ms, &clock),
        ambiguous,
    );
    if recorded {
        if let Some(n) = shared.lock().leases.get_mut(lease_id).and_then(|l| l.native.as_mut()) {
            n.first_judged_ms = Some(now_ms);
        }
        // Fable's ND-L1: the first record of a lease that held no file says that nothing was compared.
        if !had_first {
            raise_not_compared(shared, lease_id, pid);
        }
    }
    if unseen {
        log::warn!("native lease {lease_id}: the first process ({pid}) was not checked");
        raise_unseen(shared, lease_id, report_name);
    }
}

/// What the lease and the alert say after a mismatch (section 11.5, the gate review's rerun ruling).
pub const MISMATCH_TEXT: &str =
    "A different program ran as administrator on this device before it was ended. Check the device.";

/// The most passes [`end_until_none`] makes on a mismatch. A process that survives them is left to the lease's
/// closure, which ends the account's processes again and reports any that remain as a failed access check.
pub const MISMATCH_PASSES: u32 = 20;

/// Ends the account's processes pass by pass until a pass finds none (pure over `pass`). `pass` ends every process of
/// the account it finds and returns how many it found; an error counts as a pass that found some, since nothing is
/// known. Returns the passes made and whether the last one found none. Stops after `max` passes.
pub fn end_until_none(mut pass: impl FnMut() -> io::Result<usize>, max: u32) -> (u32, bool) {
    for n in 1..=max {
        if matches!(pass(), Ok(0)) {
            return (n, true);
        }
    }
    (max, false)
}

/// The steps of a mismatch at the first process (section 11.5, the gate review's rerun ruling), each an action so
/// [`run_mismatch`] fixes their order. Nothing waits for `native_quiet_s` or the deadline.
pub trait MismatchActions {
    /// 1. The credential is closed: the account disabled, a new random password, disabled confirmed, journaled. Done
    ///    now when not done yet, and confirmed again when it was.
    fn close_credential(&mut self) -> io::Result<()>;
    /// 2. One pass: ends every process running as the account's SID and returns how many it found.
    fn end_processes(&mut self) -> io::Result<usize>;
    /// 3 and 4. Records the mismatch on the lease (the first process with the path and hash of what ran, workload
    /// `terminated` with `native_mismatch`) and ends the lease, whose report carries them and [`MISMATCH_TEXT`].
    /// `cleared`: the last pass found no process of the account.
    fn end_lease(&mut self, cleared: bool);
    /// 5. Raises the critical alert (`native_mismatch`) with the path and hash of what ran.
    fn alert(&mut self, cleared: bool);
}

/// Runs a mismatch's steps in order: close the credential, end the account's processes until a pass finds none, end
/// the lease (its report says why), raise the alert. A step that fails never stops the next: the processes end even
/// when the credential could not be closed, and the lease's closure closes it again and reports what failed.
pub fn run_mismatch(acts: &mut impl MismatchActions) {
    if let Err(e) = acts.close_credential() {
        log::warn!("native mismatch: the credential was not closed before the processes were ended: {e}");
    }
    let (_, cleared) = end_until_none(|| acts.end_processes(), MISMATCH_PASSES);
    acts.end_lease(cleared);
    acts.alert(cleared);
}

/// A first process's times as its record carries them (verification nit 5 of 69ed508). `created_at`: the process's
/// own creation time (FILETIME) when it was read from a handle to it or from the process list, else the notice's
/// `TIME_CREATED`. `noticed_at`: the notice's `TIME_CREATED`, 0 when no notice came for the process. The journal
/// orders records by the notice's time ([`crate::journal::ExchangeView::first_process_order`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessTimes {
    pub created_at: u64,
    pub noticed_at: u64,
}

/// A mismatch on this device's lease.
struct LiveMismatch<'a> {
    shared: &'a Arc<Shared>,
    lease_id: &'a str,
    sid: &'a str,
    pid: u32,
    times: ProcessTimes,
    image: String,
    /// The image's hash, being read through the identified image's handle since the mismatch was found.
    hash: Option<PendingHash>,
    sha256: Option<String>,
}

impl MismatchActions for LiveMismatch<'_> {
    fn close_credential(&mut self) -> io::Result<()> {
        close_credential(self.shared, self.lease_id, self.sid)
    }

    fn end_processes(&mut self) -> io::Result<usize> {
        let r = crate::sys::procs::kill_user(self.sid)?;
        Ok(r.terminated.len() + r.failed.len())
    }

    fn end_lease(&mut self, cleared: bool) {
        // The hash of what ran, read through the identified image's handle (never a path). Not identified, or not
        // read whole within the limit: absent (contract item 76).
        if let Some(hash) = self.hash.take() {
            self.sha256 = hash.wait(IMAGE_HASH_LIMIT);
        }
        if !cleared {
            log::error!(
                "native lease {}: processes of the account remained after {MISMATCH_PASSES} passes; the closure ends them again",
                self.lease_id
            );
        }
        lease_step(
            self.shared,
            self.lease_id,
            Step::FirstProcess {
                clock_changed: false,
                pid: self.pid,
                created_at: self.times.created_at,
                noticed_at: self.times.noticed_at,
                image: self.image.clone(),
                matches: Some(false),
                sha256: self.sha256.clone(),
            },
        );
        lease_step(
            self.shared,
            self.lease_id,
            Step::Workload {
                state: WorkloadState::Terminated,
                reason: Some(ReasonCode::NativeMismatch),
            },
        );
        lease::close_now(self.shared, self.lease_id, MISMATCH_TEXT);
    }

    fn alert(&mut self, cleared: bool) {
        raise_mismatch_alert(
            self.shared,
            self.lease_id,
            serde_json::json!({
                "lease_id": self.lease_id,
                "pid": self.pid,
                "image": self.image,
                "sha256": self.sha256,
                "processes_remained": !cleared,
            }),
        );
    }
}

/// Raises the critical alert `native_mismatch` once per lease: not again once `mismatch_alerted` is journaled, which
/// is journaled after the event was stored (W3V2-L5: a rare duplicate rather than silence; see [`mark_raised`]).
fn raise_mismatch_alert(shared: &Shared, lease_id: &str, details: serde_json::Value) {
    let mut core = shared.lock();
    let raised = core
        .journal
        .state()
        .leases
        .get(lease_id)
        .and_then(|v| v.exchange.as_ref())
        .is_some_and(|x| x.mismatch_alerted);
    if raised {
        return;
    }
    let stored = shared.report_event_stored(&mut core, "native_mismatch", "critical", MISMATCH_TEXT, details);
    mark_raised(&mut core, lease_id, Step::MismatchAlerted, stored);
}

/// At a lease's close ([`alerts_at_close`], every closure pass, also those after a restart): a mismatch on record
/// whose alert was never raised raises it now (W3V2-L2), from what the journal holds. That is a broker that stopped
/// between journaling the mismatch and its alert; a mismatch this broker is still running raises its own, after its
/// passes ([`run_mismatch`]).
pub fn mismatch_at_close(shared: &Shared, lease_id: &str) {
    let details = {
        let core = shared.lock();
        let running = core
            .leases
            .get(lease_id)
            .and_then(|l| l.native.as_ref())
            .is_some_and(|n| n.mismatched);
        let Some(x) = core
            .journal
            .state()
            .leases
            .get(lease_id)
            .and_then(|v| v.exchange.as_ref())
        else {
            return;
        };
        if running || !x.mismatch_alert_due() {
            return;
        }
        let first = x.first_process.as_ref();
        serde_json::json!({
            "lease_id": lease_id,
            "pid": first.map(|f| f.0),
            "image": first.map(|f| f.2.clone()),
            "sha256": x.first_process_sha256,
            "after_restart": true,
        })
    };
    log::error!("native lease {lease_id}: a mismatch on record had no alert; raising it now");
    raise_mismatch_alert(shared, lease_id, details);
}

/// A mismatch at the first process of a native lease (section 11.5) that WS5b's watcher found itself: the account's
/// first process is not the file the broker held. Prefer [`on_first_process`], which makes the check too. `image` is
/// what [`crate::sys::procs::first_image`] identified (`None` when it could not), `listed` the image name the notice
/// gave (text only, never opened). Runs [`run_mismatch`]: the mismatch is journaled first, then the credential is
/// closed, every process of the account's SID is ended until a pass finds none, the lease ends with workload
/// `terminated` and `native_mismatch`, and the critical alert is raised, with the image's NT name and its hash read
/// through the image's handle. Blocks until the lease's closure is done, so call it from the watcher's own thread.
/// Runs once per lease; a second call does nothing.
#[allow(dead_code)] // For WS5b's process-creation watch.
pub fn on_mismatch(
    shared: &Arc<Shared>,
    lease_id: &str,
    pid: u32,
    created_at: u64,
    image: Option<ImageFile>,
    listed: Option<&str>,
) {
    let sid = {
        let core = shared.lock();
        core.leases
            .get(lease_id)
            .and_then(|l| l.account_sid.clone())
            .or_else(|| {
                core.journal
                    .state()
                    .leases
                    .get(lease_id)
                    .and_then(|v| v.account_sid.clone())
            })
    };
    let Some(sid) = sid else {
        log::error!("native mismatch reported for lease {lease_id}, which has no account on record");
        return;
    };
    let text = image_text(image.as_ref(), listed);
    // The watcher's own judgment: the notice's time is all it gives.
    let times = ProcessTimes {
        created_at,
        noticed_at: created_at,
    };
    mismatch(shared, lease_id, &sid, pid, times, &text, image);
}

fn mismatch(
    shared: &Arc<Shared>,
    lease_id: &str,
    sid: &str,
    pid: u32,
    times: ProcessTimes,
    image: &str,
    file: Option<ImageFile>,
) {
    // Once per lease: the journal's `native_mismatch`, or the running broker's mark taken under the lock.
    {
        let mut core = shared.lock();
        let recorded = core
            .journal
            .state()
            .leases
            .get(lease_id)
            .and_then(|v| v.exchange.as_ref())
            .is_some_and(|x| x.workload_reason == Some(ReasonCode::NativeMismatch));
        let live = core.leases.get_mut(lease_id).and_then(|l| l.native.as_mut());
        match live {
            Some(n) if n.mismatched => return,
            Some(n) => n.mismatched = true,
            None if recorded => return,
            None => {}
        }
    }
    // On record before anything else (W3V2-L2): a broker that stops during the passes or the hash wait still closes
    // the lease as a mismatch on restart, and raises the alert then ([`mismatch_at_close`]). The hash is added once
    // it is read.
    let image = util::clean_text_max(image, 512);
    lease_step(
        shared,
        lease_id,
        Step::FirstProcess {
            pid,
            clock_changed: false,
            created_at: times.created_at,
            noticed_at: times.noticed_at,
            image: image.clone(),
            matches: Some(false),
            sha256: None,
        },
    );
    lease_step(
        shared,
        lease_id,
        Step::Workload {
            state: WorkloadState::Terminated,
            reason: Some(ReasonCode::NativeMismatch),
        },
    );
    // The hash is read from now on, while the program may still run (its image cannot be written then), through the
    // image's own handle; the lease's report waits for it at most `IMAGE_HASH_LIMIT`.
    let hash = file.as_ref().and_then(|f| match f.start_sha256() {
        Ok(h) => Some(h),
        Err(e) => {
            log::warn!("native lease {lease_id}: the image's hash cannot be read: {e}");
            None
        }
    });
    run_mismatch(&mut LiveMismatch {
        shared,
        lease_id,
        sid,
        pid,
        times,
        image,
        hash,
        sha256: None,
    });
}

/// The outcome is known (signed in, started, or ended): the credential is closed if it is not yet, and the grant's
/// `consumed` goes out.
fn outcome_known(shared: &Arc<Shared>, lease_id: &str, sid: &str) {
    let closed = shared
        .lock()
        .journal
        .state()
        .leases
        .get(lease_id)
        .and_then(|v| v.exchange.as_ref().map(|x| x.credential_closed_wall.is_some()))
        .unwrap_or(true);
    if !closed {
        let _ = close_credential(shared, lease_id, sid);
    }
    let mut core = shared.lock();
    let grant = core.leases.get(lease_id).and_then(|l| l.grant_id.clone());
    if let Some(g) = grant {
        runnow::report_fate(shared, &mut core, &g);
    }
}

// ------------------------------------------------------------------ closing

/// Closes a released credential (section 11.5): the account disabled first (by SID, whatever its name), then a new
/// random password, then disabled confirmed (`cleanup::close_credential_by_sid`, W3-L1); then `credential_closed` is
/// journaled. Closing ends no token or process that exists (H19).
pub fn close_credential(shared: &Shared, lease_id: &str, sid: &str) -> io::Result<()> {
    crate::cleanup::close_credential_by_sid(sid)?;
    if let Some(l) = shared.lock().leases.get_mut(lease_id) {
        l.password = None;
    }
    if !lease_step(shared, lease_id, Step::CredentialClosed) {
        return Err(io::Error::other("the journal cannot be written"));
    }
    Ok(())
}

/// The processes running as the lease's account.
#[allow(dead_code)] // The WS0 interface; the watcher reads the process list itself.
pub fn processes(lease: &SidLease) -> io::Result<Vec<u32>> {
    crate::sys::procs::of_user(&lease.account_sid)
}

/// Closes every way the account can still act and reports each check (D25): disable (first), credential, processes,
/// sign-ins, Administrators, logon rights. The account closure itself is `cleanup::close`, run by the lease's
/// closure; this is the SID-only part, for a caller that has nothing else.
#[allow(dead_code)] // The WS0 interface; the lease closure runs the same steps through `cleanup::close`.
pub fn close_access(lease: &SidLease) -> io::Result<Vec<AccessCheck>> {
    use crate::cleanup::{access_check, merge_check, CheckResult, NativeTarget};
    let mut checks = Vec::new();
    crate::sys::accounts::disable_by_sid(&lease.account_sid)?;
    merge_check(
        &mut checks,
        access_check(crate::cleanup::ACCOUNT_DISABLED, CheckResult::Pass, None),
    );
    let (ended, detail) = crate::cleanup::processes_check(&crate::sys::procs::kill_user(&lease.account_sid));
    merge_check(
        &mut checks,
        access_check(crate::cleanup::PROCESSES_ENDED, ended, detail),
    );
    let closed = crate::cleanup::close_credential_by_sid(&lease.account_sid).is_ok();
    let target = NativeTarget {
        released: true,
        credential_closed: closed,
        // No release time here: the release's held logon is never passed by this interface (answer 2).
        released_wall: None,
        held_until_wall: None,
    };
    for c in crate::cleanup::native_checks(target, Some(&lease.account_sid)) {
        merge_check(&mut checks, c);
    }
    Ok(checks)
}

/// Journals one step of a native lease. A step the server must see while the lease runs ([`reported_while_live`]) is
/// reported at once, under the same lock: a live elevated lease shows as live on the server within seconds, not only
/// at its closure (S1.2: the server still showed `prepared` 98 s after the release).
fn lease_step(shared: &Shared, lease_id: &str, s: Step) -> bool {
    let mut core = shared.lock();
    let report = reported_while_live(&s);
    let written = core
        .journal
        .append(Rec::LeaseStep {
            lease_id: lease_id.to_string(),
            step: s,
            actor: Some("broker".into()),
        })
        .is_ok();
    let live = core
        .leases
        .get(lease_id)
        .is_some_and(|l| l.is_live() && !l.closing && l.close_requested.is_none());
    if written && report && live {
        lease::emit_lease(shared, &mut core, lease_id);
    }
    written
}

/// Whether a step of a live native lease is reported to the server as soon as it is journaled (pure): the steps that
/// change the exchange or the work the server shows (section 11.5): the sign-in, the credential's close, the first
/// process, a settled exchange, and the work running. The release is reported by [`release`] itself, and a closing
/// lease by its closure.
pub fn reported_while_live(step: &Step) -> bool {
    matches!(
        step,
        Step::Authenticated { .. }
            | Step::CredentialClosed
            | Step::FirstProcess { .. }
            | Step::ExchangeEnded { .. }
            | Step::Workload {
                state: WorkloadState::Running,
                ..
            }
    )
}

// ------------------------------------------------------------------ reports

/// The `exchange` part of a native lease's envelope (section 11.5), from the journal. `None` for other leases.
pub fn exchange_report(view: &LeaseView) -> Option<ExchangeReport> {
    let x = view.exchange.as_ref()?;
    Some(ExchangeReport {
        state: x.state,
        prepared_at: Some(util::rfc3339_unix(x.prepared_wall)),
        released_at: x.released_wall.map(util::rfc3339_unix),
        authenticated_at: x.authenticated_wall.map(util::rfc3339_unix),
        started_at: x.started_wall.map(util::rfc3339_unix),
        credential_closed_at: x.credential_closed_wall.map(util::rfc3339_unix),
        reason_code: x.reason,
    })
}

/// The `workload` part of a native lease's envelope (section 11.5), from the journal. `None` for other leases.
pub fn workload_report(view: &LeaseView) -> Option<WorkloadReport> {
    let x = view.exchange.as_ref()?;
    Some(WorkloadReport {
        state: x.workload,
        reason_code: x.workload_reason,
        first_process: x
            .first_process
            .as_ref()
            .map(|(pid, created, image, matches)| FirstProcess {
                pid: *pid,
                image: image.clone(),
                created_at: if *created == 0 {
                    x.started_wall.map(util::rfc3339_unix).unwrap_or_default()
                } else {
                    filetime_text(*created)
                },
                matches: *matches,
                sha256: x.first_process_sha256.clone(),
            }),
        ended_at: x.workload_ended_wall.map(util::rfc3339_unix),
        untracked: Vec::new(),
    })
}

/// A FILETIME (100 ns since 1601) as RFC 3339.
fn filetime_text(ft: u64) -> String {
    util::rfc3339_unix((ft / 10_000_000) as i64 - 11_644_473_600)
}

// ------------------------------------------------------------------ startup

/// What startup does with a native lease an earlier broker left (pure, section 11.4). Every open native lease's
/// account was disabled before this ([`settle_all_after_start`]); the lease's access closure runs after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupPlan {
    /// A released credential whose close was never journaled: disable the account, give it a new password, journal
    /// `credential_closed`.
    pub close_credential: bool,
    /// A released exchange whose outcome was never journaled: `authenticated` when the account's logon session is
    /// there now, otherwise `unconfirmed` (`sign_in_unobserved`: Windows most likely used it).
    pub settle: Option<ExchangeState>,
    /// The grant's fate to report once the closure ran: `consumed` for a released credential, `void` for one held
    /// and never released (or a `dropped` one). `None`: already reported, or no grant.
    pub report: Option<crate::journal::Fate>,
    /// A `dropped` exchange whose grant's void was not journaled yet (the broker stopped between the two records).
    pub void_dropped: bool,
}

/// Decides [`StartupPlan`] from the journal alone and what the account shows now (pure). `signed_in_now`: a logon
/// session of the account was read. `quiet_now`: both its sessions and its processes were read, and there are none;
/// an unreadable list is never quiet (W3-L3).
pub fn startup_plan(
    view: &LeaseView,
    st: &crate::journal::JournalState,
    signed_in_now: bool,
    quiet_now: bool,
) -> StartupPlan {
    // The grant the exchange used, after a fresh hold too (`hold_again`): never the first, expired one.
    let grant = view.exchange_grant();
    let reported = grant.is_some_and(|g| st.fate_reported.contains(g));
    let Some(x) = view.exchange.as_ref() else {
        // Prepared before `exchange_prepared` was journaled: a held grant, never released.
        let held = grant.is_some_and(|g| st.fate(g) == Some(Fate::Held));
        return StartupPlan {
            close_credential: false,
            settle: None,
            report: held.then_some(Fate::Void),
            void_dropped: false,
        };
    };
    if x.released_wall.is_none() {
        let fate = grant.and_then(|g| st.fate(g));
        return StartupPlan {
            close_credential: false,
            settle: None,
            report: match fate {
                Some(Fate::Held) => Some(Fate::Void),
                Some(Fate::Void) if !reported => Some(Fate::Void),
                _ => None,
            },
            void_dropped: false,
        };
    }
    // `dropped` is journaled only after the credential was closed: an exchange the provider dropped, or one that
    // ended `dropped` before its void was journaled, ends `dropped` now unless the account signed in or runs a
    // process after all, or that cannot be read.
    let dropped = x.state == ExchangeState::Dropped
        || (x.state == ExchangeState::Released
            && x.provider_returned == Some(false)
            && x.credential_closed_wall.is_some()
            && quiet_now);
    if dropped {
        let voided = grant.is_some_and(|g| st.fate(g) == Some(Fate::Void));
        return StartupPlan {
            close_credential: x.credential_closed_wall.is_none(),
            settle: (x.state == ExchangeState::Released).then_some(ExchangeState::Dropped),
            report: (!reported).then_some(Fate::Void),
            void_dropped: !voided,
        };
    }
    StartupPlan {
        close_credential: x.credential_closed_wall.is_none(),
        settle: (x.state == ExchangeState::Released).then_some(if signed_in_now {
            ExchangeState::Authenticated
        } else {
            ExchangeState::Unconfirmed
        }),
        report: (!reported).then_some(Fate::Consumed),
        void_dropped: false,
    }
}

/// What startup does to a native lease's account, so the order can be tested without Windows.
pub trait StartupAccounts {
    /// Disables the account by SID.
    fn disable(&mut self, sid: &str) -> io::Result<()>;
    /// The account's LSA logon sessions now, and how many logon sessions the LSA listed but could not describe; an
    /// error when they cannot be read.
    fn sessions(&mut self, sid: &str) -> io::Result<(Vec<crate::sys::lsa::LogonSession>, usize)>;
    /// How many processes run as the account now; an error when the list cannot be read.
    fn processes(&mut self, sid: &str) -> io::Result<usize>;
    /// Disables the account, gives it a new random password, and confirms it is disabled.
    fn close_credential(&mut self, sid: &str) -> io::Result<()>;
}

struct WindowsAccounts;

impl StartupAccounts for WindowsAccounts {
    fn disable(&mut self, sid: &str) -> io::Result<()> {
        crate::sys::accounts::disable_by_sid(sid)
    }

    fn sessions(&mut self, sid: &str) -> io::Result<(Vec<crate::sys::lsa::LogonSession>, usize)> {
        crate::sys::lsa::sessions_of_counted(sid)
    }

    fn processes(&mut self, sid: &str) -> io::Result<usize> {
        crate::sys::procs::list().map(|all| all.iter().filter(|p| of_account(p, sid, 0)).count())
    }

    fn close_credential(&mut self, sid: &str) -> io::Result<()> {
        crate::cleanup::close_credential_by_sid(sid)
    }
}

/// The startup sequence for one native lease (section 11.4): the account is disabled before anything else, its
/// sessions and processes read, the plan made, and a released credential closed. Returns the plan and the steps to
/// journal, in order. `plan` gets whether the account has a logon session now and whether it is provably quiet
/// (sessions and processes both read, none of either, and every logon session the LSA listed described: a skipped
/// one may have been the account's, decision 76).
pub fn startup_steps(
    acc: &mut dyn StartupAccounts,
    sid: &str,
    plan: impl FnOnce(bool, bool) -> StartupPlan,
) -> (StartupPlan, Vec<Step>) {
    // Disabled first, by SID: nothing can sign in with it from here on. A failure is left to the closure, which
    // disables it again and reports the access check.
    if let Err(e) = acc.disable(sid) {
        log::warn!("startup: a native lease's account could not be disabled: {e}");
    }
    let sessions = acc.sessions(sid);
    let processes = acc.processes(sid);
    let signed_in = matches!(&sessions, Ok((s, _)) if !s.is_empty());
    let quiet = matches!((&sessions, &processes), (Ok((s, 0)), Ok(0)) if s.is_empty());
    let plan = plan(signed_in, quiet);
    let settle = match plan.settle {
        Some(ExchangeState::Authenticated) => {
            sessions
                .as_ref()
                .ok()
                .and_then(|(s, _)| s.first())
                .map(|s| Step::Authenticated {
                    session_id: s.session_id,
                    logon_id: s.logon_id.clone(),
                })
        }
        Some(state) => Some(Step::ExchangeEnded {
            state,
            reason: Some(if state == ExchangeState::Dropped {
                ReasonCode::CredentialDropped
            } else {
                ReasonCode::SignInUnobserved
            }),
        }),
        None => None,
    };
    let mut steps = Vec::new();
    // A sign-in found now happened before the close below, so it is journaled first: the fold reads a sign-in
    // journaled after the close as one after a failure (`signed_in_after_close`, W5SD-N1). The actions keep their
    // order (the account disabled first, then the credential closed).
    let (first, last) = match settle {
        Some(s @ Step::Authenticated { .. }) => (Some(s), None),
        other => (None, other),
    };
    steps.extend(first);
    if plan.close_credential {
        match acc.close_credential(sid) {
            Ok(()) => steps.push(Step::CredentialClosed),
            Err(e) => log::warn!("startup: a released credential could not be confirmed closed: {e}"),
        }
    }
    steps.extend(last);
    (plan, steps)
}

/// The native leases startup settles: every open one, and every closed one whose exchange is still `released` (the
/// supervisor or the sweep closed it while no broker ran, W3-M3).
pub fn to_settle_at_start(view: &LeaseView) -> bool {
    view.open.kind == LeaseKind::Native
        && (view.is_open()
            || view
                .exchange
                .as_ref()
                .is_some_and(|x| x.state == ExchangeState::Released))
}

/// At a broker start, before any closure runs (section 11.5, W3-M4, W3-M3): the account of every native lease an
/// earlier broker left open is disabled, all of them before anything else; then each native exchange to settle
/// ([`to_settle_at_start`]) has its released credential closed and its outcome journaled. The grants' fates go out
/// after the closures ([`void_held_after_start`]).
pub fn settle_all_after_start(shared: &Shared) {
    let views: Vec<LeaseView> = shared
        .lock()
        .journal
        .state()
        .leases
        .values()
        .filter(|v| to_settle_at_start(v))
        .cloned()
        .collect();
    for v in views.iter().filter(|v| v.is_open()) {
        if let Some(sid) = v.account_sid.as_deref() {
            if let Err(e) = crate::sys::accounts::disable_by_sid(sid) {
                log::warn!(
                    "startup: the account of native lease {} could not be disabled: {e}",
                    v.open.lease_id
                );
            }
        }
    }
    for v in &views {
        settle_after_start(shared, v);
    }
}

/// One native lease at a broker start ([`settle_all_after_start`]): disables the account, closes a released
/// credential, and settles an exchange whose outcome was never journaled.
pub fn settle_after_start(shared: &Shared, view: &LeaseView) {
    let lease_id = &view.open.lease_id;
    let Some(sid) = view.account_sid.as_deref() else { return };
    let (plan, steps) = startup_steps(&mut WindowsAccounts, sid, |signed_in, quiet| {
        startup_plan(view, shared.lock().journal.state(), signed_in, quiet)
    });
    for s in steps {
        lease_step(shared, lease_id, s);
    }
    if plan.void_dropped {
        if let Some(g) = view.exchange_grant() {
            let mut core = shared.lock();
            runnow::void_dropped(shared, &mut core, g, view.open.attempt_id.as_deref());
        }
    }
}

/// After a start, once the journal's open leases were closed: held grants whose lease is closed (an earlier broker
/// prepared the account and never released it) are journaled void and reported; their accounts were removed by the
/// closure. Every other journaled fate not yet reported goes out too.
pub fn void_held_after_start(shared: &Arc<Shared>) {
    let mut core = shared.lock();
    let held: Vec<Held> = core.journal.state().held.values().cloned().collect();
    for h in held {
        let open = core
            .journal
            .state()
            .leases
            .get(&h.lease_id)
            .is_some_and(|v| v.is_open());
        if open && core.leases.contains_key(&h.lease_id) {
            continue;
        }
        runnow::void_grant(
            shared,
            &mut core,
            &h.grant_id,
            h.attempt_id.as_deref(),
            h.slot_id.as_deref(),
            ReasonCode::StaleAttempt,
        );
    }
    runnow::report_unreported_fates(shared, &mut core);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen() -> Seen {
        Seen {
            elapsed_s: 0,
            auth_s: 30,
            ..Default::default()
        }
    }

    #[test]
    fn the_exchange_follows_the_sign_in_first() {
        use ExchangeState as X;
        assert_eq!(next_exchange(X::Released, &seen()), ExchangeStep::Wait);
        // H15: the logon session is the signal; it wins over every failure sign.
        let s = Seen {
            signed_in: true,
            new_instance: true,
            sign_in_failed: true,
            ..seen()
        };
        assert_eq!(next_exchange(X::Released, &s), ExchangeStep::Authenticated);
        // A process without a session seen yet still means it started.
        assert_eq!(
            next_exchange(
                X::Released,
                &Seen {
                    process_seen: true,
                    ..seen()
                }
            ),
            ExchangeStep::Started
        );
        assert_eq!(
            next_exchange(
                X::Authenticated,
                &Seen {
                    process_seen: true,
                    ..seen()
                }
            ),
            ExchangeStep::Started
        );
        assert_eq!(next_exchange(X::Authenticated, &seen()), ExchangeStep::Wait);
        // H11: a new provider instance after the release with no sign-in is a rejection.
        assert_eq!(
            next_exchange(
                X::Released,
                &Seen {
                    new_instance: true,
                    ..seen()
                }
            ),
            ExchangeStep::Failed
        );
        assert_eq!(
            next_exchange(
                X::Released,
                &Seen {
                    sign_in_failed: true,
                    ..seen()
                }
            ),
            ExchangeStep::Failed
        );
        // At native_auth_s with nothing seen: unconfirmed only when returned and the host ended by itself.
        let late = Seen {
            elapsed_s: 30,
            ..seen()
        };
        assert_eq!(next_exchange(X::Released, &late), ExchangeStep::Unused);
        // Decision 76: a logon session the LSA listed but could not describe may have been the account's: the
        // credential is never called unused then, and nothing is decided before native_auth_s.
        let skipped = Seen {
            sessions_skipped: 1,
            ..late
        };
        assert_eq!(next_exchange(X::Released, &skipped), ExchangeStep::Unconfirmed);
        assert_eq!(
            next_exchange(
                X::Released,
                &Seen {
                    provider_returned: Some(true),
                    ..skipped
                }
            ),
            ExchangeStep::Unconfirmed
        );
        assert_eq!(
            next_exchange(
                X::Released,
                &Seen {
                    sessions_skipped: 1,
                    ..seen()
                }
            ),
            ExchangeStep::Wait
        );
        // Only `unused` is warned as not used: `unconfirmed` may have been used.
        assert_eq!(
            settle_text(ReasonCode::CredentialUnused),
            "The released credential was not used to sign in."
        );
        for code in [ReasonCode::SignInUnobserved, ReasonCode::SignInFailed] {
            assert!(!settle_text(code).contains("not used"), "{code:?}");
        }
        assert_eq!(
            next_exchange(
                X::Released,
                &Seen {
                    provider_returned: Some(true),
                    ..late
                }
            ),
            ExchangeStep::Unused,
            "the host still runs: nobody took it"
        );
        assert_eq!(
            next_exchange(
                X::Released,
                &Seen {
                    provider_returned: Some(true),
                    host_ended: true,
                    ..late
                }
            ),
            ExchangeStep::Unconfirmed
        );
        assert_eq!(
            next_exchange(
                X::Released,
                &Seen {
                    host_ended: true,
                    ..late
                }
            ),
            ExchangeStep::Unused,
            "no `returned`: Windows never had it"
        );
        assert_eq!(
            next_exchange(
                X::Released,
                &Seen {
                    elapsed_s: 29,
                    ..seen()
                }
            ),
            ExchangeStep::Wait
        );
        // Ended exchanges never move again (`failed` is the exception, below).
        for x in [X::Unused, X::Dropped, X::Unconfirmed, X::Prepared, X::Started] {
            assert_eq!(
                next_exchange(
                    x,
                    &Seen {
                        signed_in: true,
                        process_seen: true,
                        ..late
                    }
                ),
                ExchangeStep::Wait
            );
        }
    }

    // ---------------------------------------------------------------- crash replay (section 11.4, H1)

    use crate::journal::{AccountPlan, Fate, JournalState, Voided};

    const L: &str = "L-native";
    const G: &str = "g-native";

    fn now() -> crate::clock::Now {
        crate::clock::Now {
            wall: 1_000_000,
            interrupt_ms: 50_000,
            boot_id: "boot-a".into(),
        }
    }

    fn step(s: Step) -> Rec {
        Rec::LeaseStep {
            lease_id: L.into(),
            step: s,
            actor: None,
        }
    }

    /// The records a native lease writes before the credential leaves the broker, in order.
    fn prepared() -> Vec<Rec> {
        vec![
            Rec::LeaseOpen(LeaseOpen {
                lease_id: L.into(),
                kind: LeaseKind::Native,
                local_id: Some("l1".into()),
                grant_id: Some(G.into()),
                requester_sid: Some("S-1-5-21-1-2-3-1001".into()),
                session_id: Some(2),
                account: Some(AccountPlan {
                    name: "itkjjit_0a1b2c3d".into(),
                    comment: "ITKJ JIT temporary account".into(),
                }),
                deadline: Deadline::after(&now(), 600),
                grace_s: 60,
                technician: None,
                parent_lease: None,
                opened_wall: now().wall,
                route: Some(Route::NativeUac),
                attempt_id: Some("a1".into()),
            }),
            Rec::GrantHeld(Held {
                grant_id: G.into(),
                nonce: "n1".into(),
                lease_id: L.into(),
                attempt_id: Some("a1".into()),
                slot_id: Some("s1".into()),
                redeem_by_wall: now().wall + 60,
                boot_id: "boot-a".into(),
                redeem: Some(Deadline::after(&now(), 60)),
            }),
            step(Step::AccountCreated {
                sid: "S-1-5-21-1-2-3-2001".into(),
            }),
            step(Step::ExchangePrepared {
                grant_id: G.into(),
                prompt_kind: Some(PromptKind::Program),
                file_held: true,
                evidence_class: None,
                class_reason: None,
            }),
            Rec::NativeRelease {
                lease_id: L.into(),
                auth_s: Some(30),
                consumed: Consumed {
                    grant_id: G.into(),
                    nonce: "n1".into(),
                    grant_type: "native_release".into(),
                    local_id: Some("l1".into()),
                    lease_id: Some(L.into()),
                    boot_id: "boot-a".into(),
                    at_wall: now().wall + 5,
                    attempt_id: None,
                    slot_id: None,
                },
            },
        ]
    }

    const RELEASE: usize = 4;

    fn closed() -> Rec {
        step(Step::Closed {
            verified: true,
            details: vec![],
            checks: vec![],
        })
    }

    /// The path where the account signs in and runs the work.
    fn signed_in_path() -> Vec<Rec> {
        let mut v = prepared();
        v.extend([
            step(Step::ProviderAck { returned: true }),
            step(Step::Authenticated {
                session_id: 2,
                logon_id: "0x0:0x1a2b3c".into(),
            }),
            step(Step::CredentialClosed),
            step(Step::FirstProcess {
                clock_changed: false,
                pid: 4242,
                created_at: 133_000_000_000_000_000,
                noticed_at: 0,
                image: r"C:\Windows\System32\mmc.exe".into(),
                matches: None,
                sha256: None,
            }),
            step(Step::Workload {
                state: WorkloadState::Ended,
                reason: None,
            }),
            closed(),
            Rec::GrantStateReported { grant_id: G.into() },
        ]);
        v
    }

    /// The path where the provider dropped the credential: closed first, then `dropped`, then the grant void.
    fn dropped_path() -> Vec<Rec> {
        let mut v = prepared();
        v.extend([
            step(Step::CredentialClosed),
            step(Step::ProviderAck { returned: false }),
            step(Step::ExchangeEnded {
                state: ExchangeState::Dropped,
                reason: Some(ReasonCode::CredentialDropped),
            }),
            Rec::GrantVoid(Voided {
                grant_id: G.into(),
                attempt_id: Some("a1".into()),
                slot_id: Some("s1".into()),
                reason: Some(ReasonCode::CredentialDropped),
                boot_id: "boot-a".into(),
                at_wall: now().wall + 6,
            }),
            closed(),
            Rec::GrantStateReported { grant_id: G.into() },
        ]);
        v
    }

    fn fold(recs: &[Rec]) -> JournalState {
        let mut st = JournalState::default();
        for r in recs {
            st.apply(r);
        }
        st
    }

    /// The records `settle_after_start` and the fate report write for `plan` (without touching Windows).
    fn apply_plan(st: &mut JournalState, plan: &StartupPlan) {
        if plan.close_credential {
            st.apply(&step(Step::CredentialClosed));
        }
        match plan.settle {
            Some(ExchangeState::Authenticated) => st.apply(&step(Step::Authenticated {
                session_id: 2,
                logon_id: "0x0:0x9".into(),
            })),
            Some(state) => st.apply(&step(Step::ExchangeEnded {
                state,
                reason: Some(ReasonCode::SignInUnobserved),
            })),
            None => {}
        }
        if plan.void_dropped {
            st.apply(&Rec::GrantVoid(Voided {
                grant_id: G.into(),
                attempt_id: Some("a1".into()),
                slot_id: Some("s1".into()),
                reason: Some(ReasonCode::CredentialDropped),
                boot_id: "boot-b".into(),
                at_wall: now().wall + 100,
            }));
        }
    }

    fn unreported(st: &JournalState) -> Option<Fate> {
        st.unreported_fates().into_iter().find(|(g, _)| g == G).map(|(_, f)| f)
    }

    /// Startup after a crash anywhere in an exchange: the plan matches the journal, applying it settles the exchange,
    /// the fate it reports is the one the journal then holds, and a second start does nothing more.
    fn check_every_crash_point(path: &[Rec], name: &str) {
        for k in 1..=path.len() {
            for (signed_in, quiet) in LOOKS {
                let mut st = fold(&path[..k]);
                let at = format!(
                    "{name}: crash after record {k} of {}, signed in now: {signed_in}, quiet: {quiet}",
                    path.len()
                );
                let view = st.leases[L].clone();
                let plan = startup_plan(&view, &st, signed_in, quiet);
                let x = view.exchange.as_ref();
                let released = k > RELEASE;
                // Never released: the account was never enabled; a held grant is reported void.
                if !released {
                    assert!(
                        !plan.close_credential && plan.settle.is_none() && !plan.void_dropped,
                        "{at}"
                    );
                    assert_eq!(plan.report, (k >= 2).then_some(Fate::Void), "{at}");
                    assert_eq!(st.fate(G), (k >= 2).then_some(Fate::Held), "{at}");
                    assert_eq!(unreported(&st), None, "{at}: a held grant has no fate to report yet");
                    continue;
                }
                let x = x.expect("released");
                assert_eq!(
                    plan.close_credential,
                    x.credential_closed_wall.is_none(),
                    "{at}: a released credential is closed at startup"
                );
                // H1: a native consumed grant is never reported before the outcome is known.
                if x.state == ExchangeState::Released && x.provider_returned != Some(true) {
                    assert_eq!(unreported(&st), None, "{at}");
                }
                apply_plan(&mut st, &plan);
                let after = &st.leases[L];
                let ax = after.exchange.as_ref().unwrap();
                assert!(ax.credential_closed_wall.is_some(), "{at}: the credential is closed");
                assert_ne!(ax.state, ExchangeState::Released, "{at}: the exchange is settled");
                // What the plan reports is the journal's fate, and only once.
                let reported = st.fate_reported.contains(G);
                match plan.report {
                    Some(f) => {
                        assert!(!reported, "{at}");
                        assert_eq!(st.fate(G), Some(f), "{at}");
                        assert_eq!(unreported(&st), Some(f), "{at}: the fate goes out after the closure");
                    }
                    None => assert!(reported, "{at}"),
                }
                // Consumed unless the provider dropped it, closed, with no sign-in.
                let expect = if ax.state == ExchangeState::Dropped {
                    Fate::Void
                } else {
                    Fate::Consumed
                };
                assert_eq!(st.fate(G), Some(expect), "{at}");
                if ax.state == ExchangeState::Dropped {
                    assert_eq!(after.logon, None, "{at}: dropped means nobody signed in");
                }
                let again = startup_plan(after, &st, signed_in, quiet);
                assert!(
                    !again.close_credential && again.settle.is_none() && !again.void_dropped,
                    "{at}: a second start only reports"
                );
                assert_eq!(again.report, plan.report, "{at}");
            }
        }
    }

    /// What startup can see of the account: signed in; provably quiet; or neither (nothing signed in that could be
    /// read, but a list could not be read or a process runs).
    const LOOKS: [(bool, bool); 3] = [(true, false), (false, true), (false, false)];

    #[test]
    fn a_crash_at_every_step_of_the_exchange_is_settled_at_startup() {
        check_every_crash_point(&signed_in_path(), "signed in");
        check_every_crash_point(&dropped_path(), "dropped");
        // Released, nothing more: Windows most likely used it unless a session shows it did.
        let st = fold(&prepared());
        let plan = startup_plan(&st.leases[L], &st, false, true);
        assert_eq!(plan.settle, Some(ExchangeState::Unconfirmed));
        assert_eq!(plan.report, Some(Fate::Consumed));
        let plan = startup_plan(&st.leases[L], &st, true, false);
        assert_eq!(plan.settle, Some(ExchangeState::Authenticated));
        // Closed and dropped by the provider, the broker stopped before `dropped`: void only when provably quiet.
        let d = dropped_path();
        let st = fold(&d[..RELEASE + 3]);
        let plan = startup_plan(&st.leases[L], &st, false, true);
        assert_eq!(plan.settle, Some(ExchangeState::Dropped));
        assert!(plan.void_dropped);
        assert_eq!(plan.report, Some(Fate::Void));
        let plan = startup_plan(&st.leases[L], &st, true, false);
        assert_eq!(plan.settle, Some(ExchangeState::Authenticated));
        assert_eq!(plan.report, Some(Fate::Consumed));
        // W3-L3: sessions or processes that cannot be read (or a process that runs) never count as quiet.
        let plan = startup_plan(&st.leases[L], &st, false, false);
        assert_eq!(plan.settle, Some(ExchangeState::Unconfirmed));
        assert!(!plan.void_dropped);
        assert_eq!(plan.report, Some(Fate::Consumed));
    }

    #[derive(Default)]
    struct Fake {
        calls: Vec<&'static str>,
        signed_in: bool,
        close_fails: bool,
        unreadable: bool,
        processes: usize,
        skipped: usize,
    }

    impl StartupAccounts for Fake {
        fn disable(&mut self, _: &str) -> io::Result<()> {
            self.calls.push("disable");
            Err(io::Error::other("refused"))
        }
        fn sessions(&mut self, _: &str) -> io::Result<(Vec<crate::sys::lsa::LogonSession>, usize)> {
            self.calls.push("sessions");
            if self.unreadable {
                return Err(io::Error::other("LSA failed"));
            }
            let seen = if self.signed_in {
                vec![crate::sys::lsa::LogonSession {
                    logon_id: "0x00000000001a2b3c".into(),
                    session_id: 3,
                    logon_type: 2,
                    logon_time: 0,
                }]
            } else {
                vec![]
            };
            Ok((seen, self.skipped))
        }
        fn processes(&mut self, _: &str) -> io::Result<usize> {
            self.calls.push("processes");
            Ok(self.processes)
        }
        fn close_credential(&mut self, _: &str) -> io::Result<()> {
            self.calls.push("close_credential");
            if self.close_fails {
                Err(io::Error::other("refused"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn startup_disables_a_native_account_before_anything_else() {
        let sid = "S-1-5-21-1-2-3-2001";
        // Every crash point: the account is disabled first, even when disabling fails or nothing else is due.
        for path in [signed_in_path(), dropped_path()] {
            for k in 1..=path.len() {
                let st = fold(&path[..k]);
                let view = st.leases[L].clone();
                for signed_in in [false, true] {
                    let mut fake = Fake {
                        signed_in,
                        ..Fake::default()
                    };
                    let (plan, steps) = startup_steps(&mut fake, sid, |s, q| startup_plan(&view, &st, s, q));
                    assert_eq!(
                        &fake.calls[..3],
                        ["disable", "sessions", "processes"],
                        "after record {k}"
                    );
                    assert_eq!(fake.calls.contains(&"close_credential"), plan.close_credential);
                    assert_eq!(steps.contains(&Step::CredentialClosed), plan.close_credential);
                }
            }
        }
        // Released and signed in: the account disabled, then the credential closed; the journal has the sign-in that
        // was seen first, then the close (W5SD-N1), so the fold never reads an honest lease as signed in after it.
        let st = fold(&prepared());
        let view = st.leases[L].clone();
        let mut fake = Fake {
            signed_in: true,
            ..Fake::default()
        };
        let (_, steps) = startup_steps(&mut fake, sid, |s, q| startup_plan(&view, &st, s, q));
        assert_eq!(fake.calls, ["disable", "sessions", "processes", "close_credential"]);
        assert_eq!(
            steps,
            [
                Step::Authenticated {
                    session_id: 3,
                    logon_id: "0x00000000001a2b3c".into()
                },
                Step::CredentialClosed,
            ]
        );
        let mut recs = prepared();
        recs.extend(steps.into_iter().map(step));
        let x = fold(&recs).leases[L].exchange.clone().unwrap();
        assert!(
            !x.signed_in_after_close,
            "an honest lease found at startup is not a sign-in after the close"
        );
        assert!(x.authenticated_wall.is_some() && x.credential_closed_wall.is_some());
        // A close that cannot be confirmed is not journaled: the closure checks the credential again.
        let mut fake = Fake {
            close_fails: true,
            ..Fake::default()
        };
        let (_, steps) = startup_steps(&mut fake, sid, |s, q| startup_plan(&view, &st, s, q));
        assert_eq!(
            steps,
            [Step::ExchangeEnded {
                state: ExchangeState::Unconfirmed,
                reason: Some(ReasonCode::SignInUnobserved)
            }]
        );
    }

    #[test]
    fn dropped_counts_only_when_nothing_of_the_account_runs() {
        use ExchangeState as X;
        // N3: honored only while released, with no logon session and no process of the account after the close.
        assert!(dropped_honored(X::Released, 0, 0, 0));
        assert!(!dropped_honored(X::Released, 1, 0, 0));
        assert!(!dropped_honored(X::Released, 0, 0, 1));
        // Decision 76: a logon session the LSA listed but could not describe may have been the account's, so it
        // counts as a session seen: never "nothing happened".
        for skipped in [1, 2] {
            assert!(!dropped_honored(X::Released, 0, skipped, 0));
            assert_eq!(
                dropped_honored(X::Released, 0, skipped, 0),
                dropped_honored(X::Released, 1, 0, 0),
                "the path of a session seen"
            );
        }
        for x in [
            X::Authenticated,
            X::Started,
            X::Failed,
            X::Unused,
            X::Unconfirmed,
            X::Dropped,
            X::Prepared,
        ] {
            assert!(!dropped_honored(x, 0, 0, 0), "{x:?}");
        }
        // N4: a logon session seen after `failed` wins; the grant stays consumed.
        let mut recs = prepared();
        recs.push(step(Step::ExchangeEnded {
            state: X::Failed,
            reason: Some(ReasonCode::SignInFailed),
        }));
        recs.push(step(Step::Authenticated {
            session_id: 2,
            logon_id: "0x0:0x1".into(),
        }));
        let st = fold(&recs);
        let x = st.leases[L].exchange.as_ref().unwrap();
        assert_eq!((x.state, x.reason), (X::Authenticated, None));
        assert_eq!(st.fate(G), Some(Fate::Consumed));
        // An ended exchange other than `failed` stays ended.
        let mut recs = prepared();
        recs.push(step(Step::ExchangeEnded {
            state: X::Unused,
            reason: Some(ReasonCode::CredentialUnused),
        }));
        recs.push(step(Step::Authenticated {
            session_id: 2,
            logon_id: "0x0:0x1".into(),
        }));
        assert_eq!(fold(&recs).leases[L].exchange.as_ref().unwrap().state, X::Unused);
    }

    #[test]
    fn a_dropped_grant_is_never_reported_consumed() {
        let d = dropped_path();
        for k in RELEASE + 1..=d.len() {
            let st = fold(&d[..k]);
            assert_ne!(unreported(&st), Some(Fate::Consumed), "after record {k}");
        }
        // Its void is not accepted once a consumption was reported (the first fate reported is final).
        let mut recs = signed_in_path();
        recs.push(d[RELEASE + 4].clone());
        let st = fold(&recs);
        assert_eq!(st.fate(G), Some(Fate::Consumed));
    }

    #[test]
    fn the_workload_ends_early_only_after_the_quiet_period() {
        use WorkloadState as W;
        let quiet = 15;
        // Interrupt milliseconds (W3-L4). Running, then nothing for 15 s: ended.
        assert_eq!(
            next_workload(W::NotStarted, 1, Some(0), Some(0), 0, quiet, false),
            WorkloadStep::Running
        );
        assert_eq!(
            next_workload(W::Running, 1, Some(0), Some(10_000), 10_000, quiet, false),
            WorkloadStep::Wait
        );
        assert_eq!(
            next_workload(W::Running, 0, Some(0), Some(10_000), 24_999, quiet, false),
            WorkloadStep::Wait
        );
        assert_eq!(
            next_workload(W::Running, 0, Some(0), Some(10_000), 25_000, quiet, false),
            WorkloadStep::Ended
        );
        // Signed in, no process ever: completion unknown after the quiet period (Windows Installer, H18).
        assert_eq!(
            next_workload(W::NotStarted, 0, Some(0), None, 14_999, quiet, false),
            WorkloadStep::Wait
        );
        assert_eq!(
            next_workload(W::NotStarted, 0, Some(0), None, 15_000, quiet, false),
            WorkloadStep::NoProcess
        );
        // Not signed in yet: nothing to decide.
        assert_eq!(
            next_workload(W::NotStarted, 0, None, None, 100_000, quiet, false),
            WorkloadStep::Wait
        );
        // A huge quiet period never wraps into an early end (nit).
        assert_eq!(
            next_workload(W::NotStarted, 0, Some(0), None, 100_000, u64::MAX, false),
            WorkloadStep::Wait
        );
        // The deadline ends running work.
        assert_eq!(
            next_workload(W::Running, 3, Some(0), Some(99_000), 100_000, quiet, true),
            WorkloadStep::Terminate
        );
        assert_eq!(
            next_workload(W::NotStarted, 0, None, None, 100_000, quiet, true),
            WorkloadStep::Terminate
        );
        assert_eq!(
            next_workload(W::Ended, 0, Some(0), Some(0), 100_000, quiet, true),
            WorkloadStep::Wait
        );
    }

    /// A released native lease as `release` leaves it: active, its deadline `exec_s` 600 out, the closure grace 60.
    fn released_lease(at: &crate::clock::Now) -> Live {
        let mut l = Live::new(L, LeaseKind::Native, 2, Deadline::after(at, 600), 60, at.clone());
        l.state = LeaseState::Active;
        l.native = Some(NativeLive {
            grant_id: G.into(),
            attempt_id: "a1".into(),
            auth_s: 30,
            quiet_s: 15,
            exec_s: 600,
            class: kajigger_jit_common::states::EvidenceClass::Displayed,
            expected_file: None,
            expected_sha256: None,
            policy_revision: 1,
            released: true,
            released_ms: Some(at.interrupt_ms),
            watching: true,
            unheld_since_ms: None,
            mismatched: false,
            watch_epoch: Some(1),
            watch_gap_logged: false,
            first_judged_ms: None,
            ambiguous_repeats: 0,
            host_ended: false,
            new_instance: false,
            sign_in_failed: false,
        });
        l
    }

    /// `secs` after `t` on both clocks.
    fn later(t: &crate::clock::Now, secs: u64) -> crate::clock::Now {
        crate::clock::Now {
            wall: t.wall + secs as i64,
            interrupt_ms: t.interrupt_ms + secs * 1000,
            boot_id: t.boot_id.clone(),
        }
    }

    /// The watch's verdict on running work at `t`.
    fn watch_at(l: &Live, t: &crate::clock::Now) -> WorkloadStep {
        next_workload(
            WorkloadState::Running,
            2,
            Some(0),
            Some(t.interrupt_ms),
            t.interrupt_ms,
            15,
            work_time_up(l, t),
        )
    }

    /// A non-urgent revoke: the notice now ("ends in 60 seconds"), the deadline moved to now, and the watch ends the
    /// work only once the grace is over, the moment `check_deadlines` closes the lease. (The watch used to end it at
    /// the moved deadline, at once, so the notice gave no time at all.)
    #[test]
    fn a_non_urgent_revoke_ends_native_work_only_after_the_grace() {
        let t0 = now();
        let mut l = released_lease(&t0);
        let revoked = later(&t0, 120);
        let lease::ClosePlan::AfterGrace { deadline, notice } = lease::close_plan(&l, false, "revoked", &revoked)
        else {
            panic!("a non-urgent revoke ends after the grace");
        };
        assert_eq!(notice, "Administrator access ends in 60 seconds (revoked).");
        assert_eq!(deadline.wall, revoked.wall, "the deadline moves to now");
        l.deadline = deadline;
        for s in [0, 1, 30, 59] {
            let t = later(&revoked, s);
            assert!(!work_time_up(&l, &t), "{s} s into the grace");
            assert_eq!(watch_at(&l, &t), WorkloadStep::Wait, "{s} s into the grace");
        }
        let t = later(&revoked, 60);
        assert!(work_time_up(&l, &t));
        assert_eq!(watch_at(&l, &t), WorkloadStep::Terminate);
        assert!(
            l.hard_end().passed(&t),
            "the same moment check_deadlines closes the lease"
        );
        // A second non-urgent revoke never moves the end later, and its notice says what is really left.
        let again = lease::close_plan(&l, false, "revoked", &later(&revoked, 30));
        assert_eq!(
            again,
            lease::ClosePlan::AfterGrace {
                deadline: l.deadline.clone(),
                notice: "Administrator access ends in 30 seconds (revoked).".into(),
            }
        );
    }

    /// A non-urgent revoke after the deadline passed keeps the earlier end; its notice gives the seconds really left
    /// until the hard end, not the whole grace.
    #[test]
    fn a_revoke_inside_the_grace_gives_the_seconds_really_left() {
        let t0 = now();
        let l = released_lease(&t0);
        let notice = |secs: u64| match lease::close_plan(&l, false, "revoked", &later(&t0, secs)) {
            lease::ClosePlan::AfterGrace { deadline, notice } => {
                assert_eq!(deadline, l.deadline, "the earlier end stays");
                notice
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(notice(600), "Administrator access ends in 60 seconds (revoked).");
        assert_eq!(notice(620), "Administrator access ends in 40 seconds (revoked).");
        assert_eq!(notice(659), "Administrator access ends in 1 second (revoked).");
        assert_eq!(notice(660), "Administrator access ends now (revoked).");
    }

    /// An urgent revoke has no grace: the lease closes at once (and the watch stops with it). A native lease not
    /// released yet is withdrawn, urgent or not (W3-H1).
    #[test]
    fn an_urgent_revoke_closes_native_work_at_once() {
        let t0 = now();
        let l = released_lease(&t0);
        assert_eq!(
            lease::close_plan(&l, true, "revoked", &later(&t0, 120)),
            lease::ClosePlan::AtOnce
        );
        let mut prepared = released_lease(&t0);
        prepared.native.as_mut().unwrap().released = false;
        for urgent in [true, false] {
            assert_eq!(
                lease::close_plan(&prepared, urgent, "revoked", &t0),
                lease::ClosePlan::Withdraw
            );
        }
    }

    /// The ordinary deadline: at it, "Save your work now" with the 60 seconds left; the watch ends the work only at the
    /// deadline plus the grace, when `check_deadlines` closes the lease.
    #[test]
    fn at_the_deadline_native_work_gets_its_grace() {
        let t0 = now();
        let l = released_lease(&t0);
        let at_deadline = later(&t0, 600);
        let (warning, _) = lease::due_warning(
            true,
            l.deadline.remaining_s(&at_deadline),
            l.hard_end().remaining_s(&at_deadline),
            600,
            &[300, 60],
            |_| false,
        );
        assert_eq!(
            warning.map(|w| w.text()).as_deref(),
            Some("Administrator access ends in 60 seconds. Save your work now.")
        );
        assert_eq!(watch_at(&l, &later(&t0, 599)), WorkloadStep::Wait);
        assert_eq!(watch_at(&l, &at_deadline), WorkloadStep::Wait, "the deadline alone");
        assert_eq!(watch_at(&l, &later(&t0, 659)), WorkloadStep::Wait);
        assert_eq!(watch_at(&l, &later(&t0, 660)), WorkloadStep::Terminate);
        // A machine restart since the release counts as passed, as for any deadline.
        let rebooted = crate::clock::Now {
            boot_id: "boot-b".into(),
            ..later(&t0, 1)
        };
        assert!(work_time_up(&l, &rebooted));
    }

    fn facts() -> ReleaseFacts {
        ReleaseFacts {
            close_requested: false,
            revoked: false,
            blocked: None,
            route_off: false,
            key_approved: true,
            rollback: false,
            policy_behind: false,
            same_session: true,
            connected: true,
            watch_live: true,
            held: true,
            redeem_passed: false,
        }
    }

    const HALTED: (ReasonCode, &str) = (
        ReasonCode::Halted,
        "Administrator access is paused on this device by your IT provider.",
    );

    #[test]
    fn release_refuses_and_closes_after_any_withdrawal_between_prepare_and_release() {
        use ReasonCode as R;
        assert_eq!(release_refusal(&facts()), None);
        let withdrawn = Some(Refusal::Abandon(R::PolicyDenied, "The approval was withdrawn."));
        // W3-H1: a revoke that is not urgent and a sign-out leave `close_requested` (the lease is withdrawn under the
        // lock of the revoke or of `request_close`); an urgent revoke as well.
        assert_eq!(
            release_refusal(&ReleaseFacts {
                close_requested: true,
                ..facts()
            }),
            withdrawn,
            "a close asked for, of any urgency"
        );
        assert_eq!(
            release_refusal(&ReleaseFacts {
                revoked: true,
                ..facts()
            }),
            withdrawn,
            "the grant or the lease revoked"
        );
        // A halt, from the server or the policy.
        assert_eq!(
            release_refusal(&ReleaseFacts {
                blocked: Some(HALTED),
                ..facts()
            }),
            Some(Refusal::Abandon(HALTED.0, HALTED.1))
        );
        for f in [
            ReleaseFacts {
                key_approved: false,
                ..facts()
            },
            ReleaseFacts {
                rollback: true,
                ..facts()
            },
            ReleaseFacts {
                policy_behind: true,
                ..facts()
            },
            ReleaseFacts {
                same_session: false,
                ..facts()
            },
        ] {
            assert!(matches!(release_refusal(&f), Some(Refusal::Abandon(..))), "{f:?}");
        }
        // W3V-L1, section 11.4 check 5: the native route turned off here (not certified, or a bundle override), and
        // a disconnected session, close the lease too, even when the grant has also expired.
        assert_eq!(
            release_refusal(&ReleaseFacts {
                route_off: true,
                redeem_passed: true,
                ..facts()
            })
            .map(|r| match r {
                Refusal::Abandon(code, _) => Some(code),
                Refusal::Expired => None,
            }),
            Some(Some(R::UnsupportedRoute))
        );
        assert_eq!(
            release_refusal(&ReleaseFacts {
                connected: false,
                ..facts()
            }),
            Some(Refusal::Abandon(
                R::ChangedSession,
                "The session that asked is disconnected."
            ))
        );
        // W3V2-M2: the process watch down: refused, and the lease closes, so the prompt falls back to the hand-off.
        assert_eq!(
            release_refusal(&ReleaseFacts {
                watch_live: false,
                ..facts()
            }),
            Some(Refusal::Abandon(R::UnsupportedRoute, WATCH_DOWN_TEXT))
        );
        assert_eq!(
            release_refusal(&ReleaseFacts {
                watch_live: false,
                redeem_passed: true,
                ..facts()
            }),
            Some(Refusal::Abandon(R::UnsupportedRoute, WATCH_DOWN_TEXT)),
            "even when the grant has also expired"
        );
        // A halt is named before a route that is off.
        assert_eq!(
            release_refusal(&ReleaseFacts {
                blocked: Some(HALTED),
                route_off: true,
                ..facts()
            }),
            Some(Refusal::Abandon(HALTED.0, HALTED.1))
        );
        // A withdrawal wins over an expiry: the lease closes instead of waiting for a fresh grant.
        assert_eq!(
            release_refusal(&ReleaseFacts {
                close_requested: true,
                held: false,
                redeem_passed: true,
                ..facts()
            }),
            withdrawn
        );
        // Only an expired grant, or one no longer held, leaves the lease prepared for `hold_again`.
        assert_eq!(
            release_refusal(&ReleaseFacts {
                redeem_passed: true,
                ..facts()
            }),
            Some(Refusal::Expired)
        );
        assert_eq!(
            release_refusal(&ReleaseFacts { held: false, ..facts() }),
            Some(Refusal::Expired)
        );
    }

    /// W3V-L1: a policy that halts, or with which the native route is off, withdraws the prepared native leases as a
    /// halt does; any other policy leaves them.
    #[test]
    fn a_policy_that_turns_the_native_route_off_withdraws_prepared_leases() {
        assert_eq!(policy_withdraws_native(false, false), None);
        assert_eq!(policy_withdraws_native(true, false), Some("elevation was halted"));
        assert_eq!(policy_withdraws_native(true, true), Some("elevation was halted"));
        assert!(policy_withdraws_native(false, true).is_some_and(|w| w.contains("turned off")));
    }

    #[test]
    fn prepare_stops_before_prepared_after_a_withdrawal_or_halt_during_it() {
        assert_eq!(prepare_refusal(false, None, true, false, true), None);
        // A revoke of any urgency or a sign-out while the account was made (`close_requested`), a revoked grant or
        // lease, or a grant voided meanwhile.
        assert_eq!(
            prepare_refusal(true, None, true, false, true),
            Some((ReasonCode::PolicyDenied, "The approval was withdrawn."))
        );
        assert_eq!(
            prepare_refusal(true, Some(HALTED), false, true, false).map(|r| r.0),
            Some(ReasonCode::PolicyDenied)
        );
        // A halt during prepare.
        assert_eq!(prepare_refusal(false, Some(HALTED), true, true, false), Some(HALTED));
        assert_eq!(
            prepare_refusal(false, None, false, true, false).map(|r| r.0),
            Some(ReasonCode::EnforcementUnavailable)
        );
        // Nit 2 of the verification: the native route off is refused at prepare, before an account is made.
        assert_eq!(
            prepare_refusal(false, None, true, true, true),
            Some((ReasonCode::UnsupportedRoute, ROUTE_OFF_TEXT))
        );
    }

    /// W3V2-M2: with the process-creation watch down, `prepare` refuses (before anything is made, and again before
    /// it says `prepared`), so the native route never runs without the first process's check and the prompt falls
    /// back to the hand-off.
    #[test]
    fn a_native_lease_is_refused_while_the_process_watch_is_down() {
        assert_eq!(
            prepare_refusal(false, None, true, false, false),
            Some((ReasonCode::UnsupportedRoute, WATCH_DOWN_TEXT))
        );
        assert_eq!(WATCH_DOWN_TEXT, "The process watch is not running.");
        // A withdrawal, a halt and a stopped supervisor are named first.
        assert_eq!(
            prepare_refusal(false, None, false, false, false).map(|r| r.0),
            Some(ReasonCode::EnforcementUnavailable)
        );
    }

    /// WS5 delta review D1: the watch is live only before the deadline its thread last renewed, so a thread that
    /// panics or hangs lapses by itself; each lapse or clear ends that life once, and a renewal after it is a new one.
    #[test]
    fn the_process_watch_is_live_until_its_deadline() {
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let mut w = WatchLiveness::at_start();
        // A broker start: not live, first epoch.
        assert_eq!(w.live_epoch(t0), None);
        assert_eq!(w, WatchLiveness { until: None, epoch: 1 });
        w.renew(t0 + 10 * s, t0);
        assert_eq!(w.live_epoch(t0 + 9 * s), Some(1));
        // Live means before the deadline: at it and after it, not live.
        assert_eq!(w.live_epoch(t0 + 10 * s), None);
        assert_eq!(w.live_epoch(t0 + 11 * s), None);
        assert_eq!(
            w.epoch, 2,
            "the lapse moves the epoch on once, however often it is read"
        );
        // The thread comes back: live in the new epoch.
        w.renew(t0 + 30 * s, t0 + 20 * s);
        assert_eq!(w.live_epoch(t0 + 21 * s), Some(2));
        // A renewal in time extends the same life.
        w.renew(t0 + 50 * s, t0 + 25 * s);
        assert_eq!(w.live_epoch(t0 + 40 * s), Some(2));
        // A renewal that arrives after its deadline passed: the lapse counts, then the new life.
        w.renew(t0 + 70 * s, t0 + 60 * s);
        assert_eq!(w.live_epoch(t0 + 61 * s), Some(3));
        // A clear ends the life; a second clear changes nothing.
        w.clear(t0 + 62 * s);
        assert_eq!(w.live_epoch(t0 + 62 * s), None);
        assert_eq!(w.epoch, 4);
        w.clear(t0 + 63 * s);
        assert_eq!(w.epoch, 4);
        // A deadline already passed is a clear, not a life.
        w.renew(t0 + 64 * s, t0 + 64 * s);
        assert_eq!(w.live_epoch(t0 + 64 * s), None);
        assert_eq!(w.epoch, 4);
        w.renew(t0 + 80 * s, t0 + 65 * s);
        assert_eq!(w.live_epoch(t0 + 66 * s), Some(4));
        w.renew(t0 + 60 * s, t0 + 67 * s);
        assert_eq!(w.live_epoch(t0 + 67 * s), None);
        assert_eq!(w.epoch, 5);
        // Verification nit 1 of 1587e66: a deadline an hour ahead keeps it live for `WATCH_RENEW_MAX` only.
        let t1 = t0 + 100 * s;
        w.renew(t1 + 3600 * s, t1);
        assert_eq!(w.live_epoch(t1 + WATCH_RENEW_MAX - Duration::from_millis(1)), Some(5));
        assert_eq!(w.live_epoch(t1 + WATCH_RENEW_MAX), None);
        assert_eq!(WATCH_RENEW_MAX, Duration::from_secs(30));
    }

    /// WS5 delta review D6 and W7: a notice decides a lease's first process only while the watch is in the life it
    /// was in at the release. After a lapse, a stop or a broker start, no later process is judged as the first.
    #[test]
    fn no_first_process_is_judged_across_a_watch_gap() {
        assert!(watch_unbroken(Some(3), Some(3)));
        assert!(!watch_unbroken(Some(3), Some(4)), "the watch lapsed and came back");
        assert!(!watch_unbroken(Some(3), None), "the watch is down now");
        assert!(!watch_unbroken(None, Some(3)), "the watch was down at the release");
        assert!(!watch_unbroken(None, None));
        // The same through the clock: a lease released while live, then the watch thread hangs and recovers.
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let mut w = WatchLiveness::at_start();
        w.renew(t0 + 10 * s, t0);
        let released = w.live_epoch(t0 + s);
        w.renew(t0 + 20 * s, t0 + 5 * s);
        assert!(
            watch_unbroken(released, w.live_epoch(t0 + 15 * s)),
            "renewed in time: the notice decides"
        );
        w.renew(t0 + 50 * s, t0 + 30 * s);
        assert!(
            !watch_unbroken(released, w.live_epoch(t0 + 31 * s)),
            "a gap from 20 s to 30 s: it does not"
        );
        // A broker start: the epoch begins again at 1, but no native lease from before the start is in memory (it is
        // made only by `prepare`) and the start closes those leases, so an equal number cannot match an old lease.
        assert_eq!(WatchLiveness::at_start().live_epoch(t0), None);
    }

    /// W3V2-M2: the sweep never records a first process. Seeing a process of the account, it journals only the
    /// sign-in, when the exchange has not got that far and a logon session shows.
    #[test]
    fn a_process_the_sweep_sees_never_becomes_the_first() {
        use ExchangeState as X;
        for state in [
            X::Prepared,
            X::Released,
            X::Failed,
            X::Authenticated,
            X::Started,
            X::Dropped,
            X::Unused,
            X::Unconfirmed,
        ] {
            for session in [Some((2, "0x00000000000a1b2c")), None] {
                let step = sweep_saw_process(state, session);
                assert!(!matches!(step, Some(Step::FirstProcess { .. })), "{state:?}");
                let signs_in = matches!(state, X::Released | X::Failed) && session.is_some();
                assert_eq!(
                    step,
                    signs_in.then(|| Step::Authenticated {
                        session_id: 2,
                        logon_id: "0x00000000000a1b2c".into()
                    }),
                    "{state:?} {session:?}"
                );
            }
        }
        // A sweep's sign-in and workload leave the first process open for the notice, which still decides.
        let mut st = JournalState::default();
        for r in prepared() {
            st.apply(&r);
        }
        st.apply(&step(
            sweep_saw_process(X::Released, Some((2, "0x00000000000a1b2c"))).unwrap(),
        ));
        st.apply(&step(Step::Workload {
            state: WorkloadState::Running,
            reason: None,
        }));
        let x = st.leases[L].exchange.clone().unwrap();
        assert_eq!(x.state, X::Authenticated);
        assert_eq!(x.workload, WorkloadState::Running);
        assert!(x.first_process.is_none(), "the sweep recorded no first process");
        assert!(notice_decides(None, 100));
    }

    /// W3V2-L4: the account's processes by token user or reported user; one whose user cannot be told counts too
    /// (fail closed), unless the watch knows it was created before the release (less the margin).
    #[test]
    fn a_process_whose_user_cannot_be_told_counts_as_the_accounts() {
        let release = untold_since(Some(1_800_000_000));
        // 1 800 000 000 Unix seconds less the margin, as a FILETIME.
        assert_eq!(
            release,
            (1_800_000_000 - UNTOLD_MARGIN_S + 11_644_473_600) as u64 * 10_000_000
        );
        assert_eq!(untold_since(None), 0, "no release journaled: every one counts");
        assert!(
            counts_as_account(Owner::Account, 1, release),
            "the account's own, whenever made"
        );
        assert!(!counts_as_account(Owner::Other, release + 1, release));
        assert!(
            counts_as_account(Owner::Untold, release, release),
            "made at the release"
        );
        assert!(counts_as_account(Owner::Untold, release + 10, release), "made after it");
        assert!(
            counts_as_account(Owner::Untold, 0, release),
            "its creation time unknown"
        );
        assert!(
            !counts_as_account(Owner::Untold, release - 1, release),
            "made before the release"
        );
        assert!(counts_as_account(Owner::Untold, 1, 0), "no bound: every one counts");
    }

    /// W3V2-L5: the alerts a lease owes at its close are raised before its verdict, so a broker that stops after the
    /// event and before `Closed` finds the lease open, and its closure raises them again. A closed lease that still
    /// owes one (its event not stored, or a stop between the event and its mark) raises it at the next start.
    #[test]
    fn a_lease_closed_while_it_still_owes_an_alert_raises_it_at_start() {
        let mut signed_in = prepared();
        signed_in.push(step(Step::Authenticated {
            session_id: 2,
            logon_id: "0x0:0x1a2b3c".into(),
        }));
        // Stopped after the unseen warning's event, before its mark and the verdict: still open, so the closure runs
        // again, and the warning with it.
        let st = fold(&signed_in);
        let v = &st.leases[L];
        assert!(v.is_open());
        assert!(v.exchange.as_ref().unwrap().unseen_at_close());
        assert!(!alert_due_after_start(v), "an open lease raises it in its closure");
        // Closed with the warning never marked: due at start.
        let mut unmarked = signed_in.clone();
        unmarked.push(closed());
        assert!(alert_due_after_start(&fold(&unmarked).leases[L]));
        // Marked: nothing owed.
        let mut marked = signed_in.clone();
        marked.extend([step(Step::FirstProcessUnseen), closed()]);
        assert!(!alert_due_after_start(&fold(&marked).leases[L]));
        // A mismatch on record whose alert was never marked: due at start too, once closed.
        let mut mismatch = prepared();
        mismatch.extend([
            step(Step::FirstProcess {
                clock_changed: false,
                pid: 9,
                created_at: 1,
                noticed_at: 0,
                image: r"\Device\HarddiskVolume3\x.exe".into(),
                matches: Some(false),
                sha256: None,
            }),
            step(Step::Workload {
                state: WorkloadState::Terminated,
                reason: Some(ReasonCode::NativeMismatch),
            }),
            closed(),
        ]);
        assert!(alert_due_after_start(&fold(&mismatch).leases[L]));
        mismatch.push(step(Step::MismatchAlerted));
        assert!(!alert_due_after_start(&fold(&mismatch).leases[L]));
    }

    /// W3V2-M2: which creation notice decides. Nothing on record: the first. A notice for a process created before
    /// the recorded one replaces it (notices can come out of order); a later one does not; a mismatch is final.
    #[test]
    fn a_notice_decides_unless_an_earlier_process_or_a_mismatch_is_on_record() {
        assert!(notice_decides(None, 0));
        assert!(notice_decides(Some((200, Some(true))), 100));
        assert!(notice_decides(Some((200, None)), 100));
        assert!(!notice_decides(Some((200, Some(true))), 300));
        assert!(!notice_decides(Some((200, Some(true))), 200));
        assert!(!notice_decides(Some((200, Some(false))), 100), "a mismatch is final");
        // An unknown creation time on either side decides nothing.
        assert!(!notice_decides(Some((0, Some(true))), 100));
        assert!(!notice_decides(Some((200, Some(true))), 0));
    }

    #[test]
    fn a_failed_exchange_waits_for_a_late_sign_in_then_closes() {
        use ExchangeState as X;
        // N4: a sign-in or a process after `failed` wins.
        let s = Seen {
            signed_in: true,
            ..seen()
        };
        assert_eq!(next_exchange(X::Failed, &s), ExchangeStep::Authenticated);
        let s = Seen {
            process_seen: true,
            ..seen()
        };
        assert_eq!(next_exchange(X::Failed, &s), ExchangeStep::Started);
        // Nothing until `native_auth_s` plus the settle time: the lease then closes.
        let at = |elapsed_s| Seen { elapsed_s, ..seen() };
        assert_eq!(
            next_exchange(X::Failed, &at(30 + FAILED_SETTLE_S - 1)),
            ExchangeStep::Wait
        );
        assert_eq!(next_exchange(X::Failed, &at(30 + FAILED_SETTLE_S)), ExchangeStep::Close);
        // The journal folds the late sign-in as the outcome, and the grant stays consumed.
        let mut recs = prepared();
        recs.push(step(Step::ExchangeEnded {
            state: X::Failed,
            reason: Some(ReasonCode::SignInFailed),
        }));
        recs.push(step(Step::FirstProcess {
            clock_changed: false,
            pid: 7,
            created_at: 0,
            noticed_at: 0,
            image: "x".into(),
            matches: None,
            sha256: None,
        }));
        let st = fold(&recs);
        let x = st.leases[L].exchange.as_ref().unwrap();
        assert_eq!((x.state, x.reason), (X::Started, None));
        assert_eq!(st.fate(G), Some(Fate::Consumed));
    }

    #[test]
    fn a_held_grant_expires_on_either_clock() {
        let n = now();
        let h = Held {
            grant_id: G.into(),
            nonce: "n1".into(),
            lease_id: L.into(),
            attempt_id: Some("a1".into()),
            slot_id: None,
            redeem_by_wall: n.wall + 60,
            boot_id: n.boot_id.clone(),
            redeem: Some(Deadline::after(&n, 60)),
        };
        assert!(!h.expired(&n));
        // W3-L2: the wall clock set back an hour; the interrupt clock still ends it.
        let back = crate::clock::Now {
            wall: n.wall - 3_600,
            interrupt_ms: n.interrupt_ms + 60_000,
            boot_id: n.boot_id.clone(),
        };
        assert!(h.expired(&back));
        let fwd = crate::clock::Now {
            wall: n.wall + 60,
            interrupt_ms: n.interrupt_ms + 1_000,
            boot_id: n.boot_id.clone(),
        };
        assert!(h.expired(&fwd));
        // A record written before the field existed: the wall clock only.
        let old = Held { redeem: None, ..h };
        assert!(!old.expired(&back));
        assert!(old.expired(&fwd));
    }

    #[test]
    fn the_journal_releases_only_a_grant_held_for_the_lease() {
        let release = prepared()[RELEASE].clone();
        // W3-M2: the expiry voided the grant just before; the release record that follows is not applied.
        let mut recs = prepared()[..RELEASE].to_vec();
        recs.push(Rec::GrantVoid(Voided {
            grant_id: G.into(),
            attempt_id: Some("a1".into()),
            slot_id: Some("s1".into()),
            reason: Some(ReasonCode::ExpiredGrant),
            boot_id: "boot-a".into(),
            at_wall: now().wall + 4,
        }));
        recs.push(release.clone());
        let st = fold(&recs);
        assert_eq!(st.fate(G), Some(Fate::Void));
        let x = st.leases[L].exchange.as_ref().unwrap();
        assert_eq!((x.state, x.released_wall), (ExchangeState::Prepared, None));
        // A grant held for another lease is not released by this one.
        let mut recs = prepared()[..RELEASE].to_vec();
        recs.push(Rec::NativeRelease {
            lease_id: "L-other".into(),
            auth_s: Some(30),
            consumed: Consumed {
                lease_id: Some("L-other".into()),
                ..match &release {
                    Rec::NativeRelease { consumed, .. } => consumed.clone(),
                    _ => unreachable!(),
                }
            },
        });
        assert_eq!(fold(&recs).fate(G), Some(Fate::Held));
        // A second release record changes nothing.
        let once = fold(&prepared());
        let mut twice = prepared();
        twice.push(release);
        let twice = fold(&twice);
        assert_eq!(twice.fate(G), Some(Fate::Consumed));
        assert_eq!(
            twice.leases[L].exchange.as_ref().unwrap().released_wall,
            once.leases[L].exchange.as_ref().unwrap().released_wall
        );
    }

    #[test]
    fn a_dropped_void_applies_only_once_the_exchange_is_dropped() {
        // W3-L3: closed, then a `credential_dropped` void without `dropped` journaled first: not applied.
        let mut recs = prepared();
        recs.push(step(Step::CredentialClosed));
        recs.push(Rec::GrantVoid(Voided {
            grant_id: G.into(),
            attempt_id: Some("a1".into()),
            slot_id: None,
            reason: Some(ReasonCode::CredentialDropped),
            boot_id: "boot-a".into(),
            at_wall: now().wall + 6,
        }));
        assert_eq!(fold(&recs).fate(G), Some(Fate::Consumed));
        // The full path (closed, `dropped`, then the void) is.
        assert_eq!(fold(&dropped_path()).fate(G), Some(Fate::Void));
    }

    /// WS5b's follow-up to b316807: the first grant held for a prepared lease expires and is voided, a fresh one is
    /// held (`hold_again`) and released, the provider drops the credential, and the broker stops before the void is
    /// journaled. The journal names the fresh grant as the lease's (its reports name it too), and the restart voids
    /// that grant, the one the exchange used, not the first one, which was already void.
    #[test]
    fn a_restart_voids_the_fresh_grant_a_dropped_credential_used() {
        const G2: &str = "5e8f2a1c-7b3d-4c9e-a6f0-1d2c3b4a5f6e";
        let mut recs = prepared()[..RELEASE].to_vec();
        recs.push(Rec::GrantVoid(Voided {
            grant_id: G.into(),
            attempt_id: Some("a1".into()),
            slot_id: Some("s1".into()),
            reason: Some(ReasonCode::ExpiredGrant),
            boot_id: "boot-a".into(),
            at_wall: now().wall + 61,
        }));
        recs.push(Rec::GrantHeld(Held {
            grant_id: G2.into(),
            nonce: "n2".into(),
            lease_id: L.into(),
            attempt_id: Some("a1".into()),
            slot_id: Some("s1".into()),
            redeem_by_wall: now().wall + 120,
            boot_id: "boot-a".into(),
            redeem: Some(Deadline::after(&now(), 120)),
        }));
        recs.push(Rec::NativeRelease {
            lease_id: L.into(),
            auth_s: Some(30),
            consumed: Consumed {
                grant_id: G2.into(),
                nonce: "n2".into(),
                grant_type: "native_release".into(),
                local_id: Some("l1".into()),
                lease_id: Some(L.into()),
                boot_id: "boot-a".into(),
                at_wall: now().wall + 70,
                attempt_id: Some("a1".into()),
                slot_id: Some("s1".into()),
            },
        });
        recs.push(step(Step::CredentialClosed));
        recs.push(step(Step::ProviderAck { returned: false }));
        let mut st = fold(&recs);
        let view = st.leases[L].clone();
        assert_eq!(
            view.open.grant_id.as_deref(),
            Some(G2),
            "the lease's reports name the fresh grant"
        );
        assert_eq!(view.exchange_grant(), Some(G2));
        assert_eq!((st.fate(G), st.fate(G2)), (Some(Fate::Void), Some(Fate::Consumed)));
        // The restart: provably quiet, so the dropped credential's grant is voided, and that is the fresh one.
        let plan = startup_plan(&view, &st, false, true);
        assert_eq!(plan.settle, Some(ExchangeState::Dropped));
        assert!(plan.void_dropped, "the fresh grant is not void yet");
        assert_eq!(plan.report, Some(Fate::Void));
        st.apply(&step(Step::ExchangeEnded {
            state: ExchangeState::Dropped,
            reason: Some(ReasonCode::CredentialDropped),
        }));
        st.apply(&Rec::GrantVoid(Voided {
            grant_id: view.exchange_grant().unwrap().into(),
            attempt_id: Some("a1".into()),
            slot_id: Some("s1".into()),
            reason: Some(ReasonCode::CredentialDropped),
            boot_id: "boot-b".into(),
            at_wall: now().wall + 100,
        }));
        assert_eq!((st.fate(G), st.fate(G2)), (Some(Fate::Void), Some(Fate::Void)));
        assert!(!startup_plan(&st.leases[L], &st, false, true).void_dropped, "once");
    }

    #[test]
    fn startup_settles_open_native_leases_and_closed_ones_still_released() {
        let mut recs = prepared();
        // Open: settled whatever its exchange.
        assert!(to_settle_at_start(&fold(&recs).leases[L]));
        // W3-M3: the supervisor closed it while the exchange was still `released`.
        recs.push(closed());
        assert!(to_settle_at_start(&fold(&recs).leases[L]));
        // Closed with its outcome journaled: nothing to settle.
        let done = signed_in_path();
        assert!(!to_settle_at_start(&fold(&done).leases[L]));
        // Startup reads an unreadable session list as neither signed in nor quiet, and a running process as not
        // quiet: a dropped credential is then not voided. Decision 76: neither is a logon session the LSA listed but
        // could not describe, with nothing else of the account seen.
        let st = fold(&dropped_path()[..RELEASE + 3]);
        let view = st.leases[L].clone();
        let mut quiet = Fake::default();
        let (plan, _) = startup_steps(&mut quiet, "S-1-5-21-1-2-3-2001", |s, q| startup_plan(&view, &st, s, q));
        assert!(plan.void_dropped, "the same lease is voided when provably quiet");
        for fake in [
            Fake {
                unreadable: true,
                ..Fake::default()
            },
            Fake {
                processes: 1,
                ..Fake::default()
            },
            Fake {
                skipped: 1,
                ..Fake::default()
            },
        ] {
            let mut fake = fake;
            let (plan, _) = startup_steps(&mut fake, "S-1-5-21-1-2-3-2001", |s, q| startup_plan(&view, &st, s, q));
            assert!(!plan.void_dropped);
            assert_eq!(plan.settle, Some(ExchangeState::Unconfirmed));
        }
    }

    #[test]
    fn a_prepared_lease_without_a_held_grant_is_abandoned_after_the_limit() {
        // W3-L6: twice `attempt_grant_s` (60 s by default) without a held grant.
        assert!(!unheld_too_long(None, 1_000_000, 120_000));
        assert!(!unheld_too_long(Some(1_000), 120_999, 120_000));
        assert!(unheld_too_long(Some(1_000), 121_000, 120_000));
    }

    // ---------------------------------------------------------------- mismatch at the first process (section 11.5)

    const HELD_ID: FileIdentity = FileIdentity {
        volume_serial: 0x1234,
        file_id: [7; 16],
    };
    const HELD_PATH: &str = r"\Device\HarddiskVolume3\Users\pat\Downloads\Setup Tool\setup.exe";
    /// The name the hold was opened by: the prompt showed the path with 8.3 short names.
    const HELD_OPENED: &str = r"\Device\HarddiskVolume3\Users\pat\DOWNLO~1\SETUPT~1\setup.exe";

    fn held() -> HeldFile {
        HeldFile {
            identity: HELD_ID,
            nt_path: HELD_PATH.into(),
            nt_path_opened: HELD_OPENED.into(),
        }
    }

    /// An image opened at `nt_path`, started by that same name.
    fn identified(identity: FileIdentity, nt_path: &str, moved: bool) -> FirstFound {
        identified_as(identity, nt_path, nt_path, moved)
    }

    fn identified_as(identity: FileIdentity, normalized: &str, start_name: &str, moved: bool) -> FirstFound {
        FirstFound::Identified(SeenImage {
            identity,
            nt_path: normalized.into(),
            start_name: start_name.into(),
            moved,
        })
    }

    /// Decision 38 as revised, case 1, with W3V2-M1: a first process identified through a handle to it (running, or
    /// already ended while the handle is open) matches only when its image is at the held path, is the held file by
    /// volume and file ID, and was not renamed after it started; anything else is a mismatch, whatever else is known.
    #[test]
    fn a_first_process_identified_through_a_handle_matches_only_the_held_file() {
        let other_file = FileIdentity {
            file_id: [8; 16],
            ..HELD_ID
        };
        let other_volume = FileIdentity {
            volume_serial: 0x5678,
            ..HELD_ID
        };
        let h = held();
        for running in [Some(true), Some(false), None] {
            for notice in [Some(true), Some(false), None] {
                let outcome = |found: FirstFound| first_outcome(Some(&h), &found, running, notice);
                assert_eq!(outcome(identified(HELD_ID, HELD_PATH, false)), FirstOutcome::Matches);
                // Started by the name the prompt showed, short names and all: the same file.
                assert_eq!(
                    outcome(identified_as(HELD_ID, HELD_PATH, HELD_OPENED, false)),
                    FirstOutcome::Matches
                );
                // W3V3-M1: the paths compare exactly; a case-only difference is another file in a case-sensitive
                // folder.
                assert_eq!(
                    outcome(identified(HELD_ID, &HELD_PATH.to_ascii_uppercase(), false)),
                    FirstOutcome::Mismatch
                );
                assert_eq!(
                    outcome(identified(other_file, HELD_PATH, false)),
                    FirstOutcome::Mismatch
                );
                assert_eq!(
                    outcome(identified(other_volume, HELD_PATH, false)),
                    FirstOutcome::Mismatch
                );
            }
        }
        // No held file: nothing is compared, whatever was found.
        for found in [
            identified(HELD_ID, HELD_PATH, false),
            FirstFound::Unidentified,
            FirstFound::Gone,
        ] {
            assert_eq!(
                first_outcome(None, &found, Some(true), Some(false)),
                FirstOutcome::NotCompared
            );
        }
    }

    /// W3V2-M1, the swap the verification reproduced: a decoy renames its running image and hard-links the held
    /// file under its start name. Its start name then opens the held file, with the held identity; but through the
    /// link, whose path is the decoy's, not the held path, and the image was renamed. Either alone is a mismatch. A
    /// folder renamed above the image keeps its current name (Windows does not follow it), and the path still tells.
    #[test]
    fn a_decoy_that_links_the_held_file_under_its_own_name_is_a_mismatch() {
        let h = held();
        let decoy_path = r"\Device\HarddiskVolume3\Users\pat\AppData\Local\Temp\x\setup.exe";
        for found in [
            identified(HELD_ID, decoy_path, true),
            identified(HELD_ID, decoy_path, false),
            identified(HELD_ID, HELD_PATH, true),
            // Another volume with the same serial number and file ID: the device in the path differs.
            identified(
                HELD_ID,
                r"\Device\HarddiskVolume9\Users\pat\Downloads\Setup Tool\setup.exe",
                false,
            ),
            // A named stream of the held file has its identity; its path is not the held path.
            identified(HELD_ID, &format!("{HELD_PATH}:payload"), false),
        ] {
            assert_eq!(
                first_outcome(Some(&h), &found, Some(true), None),
                FirstOutcome::Mismatch,
                "{found:?}"
            );
        }
        assert!(h.is(&HELD_ID, HELD_PATH, HELD_PATH));
        assert!(!h.is(&HELD_ID, decoy_path, decoy_path));
    }

    /// W3V3-M1 and W3V3-L2: every name compares exactly, and the start name must be one the hold had. The shapes are
    /// those `procs`'s `a_case_sensitive_folder_tells_only_by_exact_names` produces on this PC.
    #[test]
    fn the_held_file_is_told_by_exact_names_from_the_hold() {
        let h = held();
        // An honest start, by the long name or by the name the prompt showed.
        assert!(h.is(&HELD_ID, HELD_PATH, HELD_PATH));
        assert!(h.is(&HELD_ID, HELD_PATH, HELD_OPENED));
        // W3V3-M1, a decoy in a case-sensitive folder: `Setup Tool` beside `SETUP TOOL`, the held file linked into a
        // new folder of the decoy's name. Its path differs from the held one only by case.
        let decoy = HELD_PATH.replace("Setup Tool", "SETUP TOOL");
        assert!(!h.is(&HELD_ID, &decoy, &decoy));
        // The same with a junction where the decoy's folder was: the open leads to the held file itself, so its
        // normalized path is the held path; the start name still differs by case, and that is what tells.
        assert!(!h.is(&HELD_ID, HELD_PATH, &decoy));
        // W3V3-L2: a short name given to the held folder after the start, so the decoy's start name now opens the
        // held file: not a name the hold had.
        let moved_short = HELD_OPENED.replace("SETUPT~1", "SETUPT~2");
        assert!(!h.is(&HELD_ID, HELD_PATH, &moved_short));
        // Another case of the long name or of the as-opened name is not either.
        assert!(!h.is(&HELD_ID, HELD_PATH, &HELD_PATH.to_ascii_lowercase()));
        assert!(!h.is(&HELD_ID, HELD_PATH, &HELD_OPENED.to_ascii_lowercase()));
        for found in [
            identified(HELD_ID, &decoy, false),
            identified_as(HELD_ID, HELD_PATH, &decoy, false),
            identified_as(HELD_ID, HELD_PATH, &moved_short, false),
        ] {
            assert_eq!(
                first_outcome(Some(&h), &found, Some(true), None),
                FirstOutcome::Mismatch,
                "{found:?}"
            );
        }
    }

    fn proc_info(pid: u32, user: Option<&str>, session_id: u32, created_at: u64) -> crate::sys::procs::ProcInfo {
        crate::sys::procs::ProcInfo {
            pid,
            session_id,
            user_sid: user.map(String::from),
            reported_sid: None,
            created_at,
            image: None,
        }
    }

    /// W3V3-L3: a match stands only while nothing of the account older than the first process runs. The account's
    /// own older process, an untold one since the release, and one whose creation time cannot be read are older;
    /// the first process itself, its children, other users and untold processes from before the release are not.
    #[test]
    fn an_older_process_of_the_account_makes_the_match_a_mismatch() {
        const SID: &str = "S-1-5-21-1-2-3-1009";
        const OTHER: &str = "S-1-5-21-1-2-3-1001";
        let s = 10_000_000u64; // one second in FILETIME ticks
        let since = 1_000 * s;
        let t = 2_000 * s; // the first process's own creation time
        let first = proc_info(40, Some(SID), 2, t);
        let child = proc_info(41, Some(SID), 2, t + s);
        let other_older = proc_info(30, Some(OTHER), 2, t - 5 * s);
        let untold_before_release = proc_info(31, None, 2, since - s);
        let none: Vec<crate::sys::procs::ProcInfo> =
            vec![first.clone(), child.clone(), other_older, untold_before_release];
        assert!(older_process(&none, SID, since, 40, t).is_none());
        for older in [
            proc_info(20, Some(SID), 2, t - 5 * s),
            // By the user Windows reports, the token unreadable.
            crate::sys::procs::ProcInfo {
                reported_sid: Some(SID.into()),
                ..proc_info(21, None, 2, t - s)
            },
            proc_info(22, None, 2, since + s),
            proc_info(23, Some(SID), 2, 0),
            // One tick older than the first process's own time.
            proc_info(24, Some(SID), 2, t - 1),
        ] {
            let mut all = none.clone();
            all.push(older.clone());
            assert_eq!(older_process(&all, SID, since, 40, t).map(|p| p.pid), Some(older.pid));
        }
        // The oldest is the one named.
        let mut all = none.clone();
        all.push(proc_info(25, Some(SID), 2, t - 2 * s));
        all.push(proc_info(26, Some(SID), 2, t - 9 * s));
        assert_eq!(older_process(&all, SID, since, 40, t).map(|p| p.pid), Some(26));
        // The first process gone from the list (it ended): its own time, read from its handle, still decides.
        let without_first = vec![child.clone(), proc_info(27, Some(SID), 2, t)];
        assert!(
            older_process(&without_first, SID, since, 40, t).is_none(),
            "created at the same tick"
        );
        let before = vec![child.clone(), proc_info(28, Some(SID), 2, t - 1)];
        assert_eq!(older_process(&before, SID, since, 40, t).map(|p| p.pid), Some(28));
        // A later process on the first process's ID (reused) is not the first, and not older either.
        let reused = vec![proc_info(40, Some(SID), 2, t + 5 * s)];
        assert!(older_process(&reused, SID, since, 40, t).is_none());
    }

    /// Decision 77, lab item 14: the wall clock set back 5 s while an honest install runs. The clock watch, read each
    /// second, sees the step; a child noticed after it, whose `TIME_CREATED` now reads earlier than the recorded
    /// first process's, is no longer taken as created first (a false mismatch before): within the window its order is
    /// untold, past the window it is later by the interrupt clock. A steady clock orders by the notices' times, as
    /// before, and a mismatch on record stays final.
    #[test]
    fn a_clock_step_makes_the_notice_order_untold_never_first() {
        use crate::clock::ClockWatch;
        const FT: u64 = 134_000_000_000_000_000;
        const MS: u64 = 10_000;
        let w = clock_window_ms();
        let mut clock = ClockWatch::default();
        for t in 1..=5u64 {
            assert!(!clock.read_at(FT + t * 1_000 * MS, t * 1_000));
        }
        // The installer noticed and matched at 5 s on the interrupt clock, stamped FT + 4.6 s.
        let installer = (FT + 4_600 * MS, Some(true));
        let judged = Some(5_000);
        // Steady: a later child is later, an earlier notice decides, a mismatch on record is final.
        let child_steady = FT + 5_400 * MS;
        assert_eq!(
            notice_order(Some(installer), judged, child_steady, 5_500, &clock),
            NoticeOrder::Later
        );
        assert_eq!(
            notice_order(Some(installer), judged, FT + 4_500 * MS, 5_500, &clock),
            NoticeOrder::Decides
        );
        assert_eq!(
            notice_order(None, None, child_steady, 5_500, &clock),
            NoticeOrder::Decides
        );
        // The step: set back 5 s between the readings at 5 s and 6 s.
        assert!(clock.read_at(FT + 6_000 * MS - 5_000 * MS, 6_000));
        // A child created at 6.2 s is stamped FT + 1.2 s, before the installer's stamp: before decision 77 it decided
        // and its image (not the held file) was a mismatch. Now its order is untold within the window.
        let child = FT + 1_200 * MS;
        assert!(
            notice_decides(Some(installer), child),
            "the old rule took it as created first"
        );
        assert_eq!(
            notice_order(Some(installer), judged, child, 6_300, &clock),
            NoticeOrder::Ambiguous
        );
        // Past the window from the installer's judgment, it was created after it, whatever its stamp.
        assert_eq!(
            notice_order(Some(installer), judged, child, 5_000 + w + 1, &clock),
            NoticeOrder::Later
        );
        assert_eq!(
            notice_order(Some(installer), judged, child, 5_000 + w, &clock),
            NoticeOrder::Ambiguous
        );
        // A mismatch on record stays final across the step; with nothing on record a notice decides.
        assert_eq!(
            notice_order(Some((installer.0, Some(false))), judged, child, 6_300, &clock),
            NoticeOrder::Later
        );
        // Nit 2 of the final verification of 6474a08: with an untold record (`matches` null) a notice in the window
        // could only repeat it, so it is counted, not judged, and the first record stays; past the window it is later.
        let untold = (installer.0, None);
        assert_eq!(
            notice_order(Some(untold), judged, child, 6_300, &clock),
            NoticeOrder::Repeats
        );
        assert_eq!(
            notice_order(Some(untold), judged, child, 5_000 + w, &clock),
            NoticeOrder::Repeats
        );
        assert_eq!(
            notice_order(Some(untold), judged, child, 5_000 + w + 1, &clock),
            NoticeOrder::Later
        );
        // On a steady clock an untold record is ordered by the stamps, as before.
        assert_eq!(
            notice_order(Some(untold), judged, child_steady, 5_500, &ClockWatch::default()),
            NoticeOrder::Later
        );
        assert_eq!(notice_order(None, None, child, 6_300, &clock), NoticeOrder::Decides);
        // A record judged a window after the step is on the new clock: steady again, ordered by the stamps.
        let after = 6_000 + w + 1_000;
        let mut later_clock = clock.clone();
        later_clock.read_at(FT + after * MS - 5_000 * MS, after);
        let recorded = (FT + (after - 500) * MS - 5_000 * MS, Some(true));
        assert_eq!(
            notice_order(
                Some(recorded),
                Some(after),
                recorded.0 + 100 * MS,
                after + 200,
                &later_clock
            ),
            NoticeOrder::Later
        );
        assert_eq!(
            notice_order(
                Some(recorded),
                Some(after),
                recorded.0 - 100 * MS,
                after + 200,
                &later_clock
            ),
            NoticeOrder::Decides
        );
        // A record whose judgment this broker did not see: steady only if no change was ever seen.
        assert_eq!(
            notice_order(Some(installer), None, child, 6_300, &clock),
            NoticeOrder::Ambiguous
        );
        assert_eq!(
            notice_order(Some(installer), None, child_steady, 5_500, &ClockWatch::default()),
            NoticeOrder::Later
        );
    }

    /// Decisions 77 and 80, lab item 14: a process created just before a backward step and stamped just after it lies
    /// outside its notice's window (the lab's -3.2 s), so the tie fails. Opened untied, the held file is untold: warned
    /// of, never a match. Anything else is judged as gone, as before, so a program that steps the clock as it starts
    /// is still a mismatch while the account runs.
    #[test]
    fn a_process_untied_by_a_clock_step_is_untold_when_it_is_the_held_file() {
        let s = 10_000_000u64;
        let notice = 134_000_000_000_000_000u64;
        let created = notice + 3 * s + 2_208_000; // created 3.22 s "after" its notice, by the stepped clock
        assert!(!crate::sys::procs::created_near(created, notice));
        let h = held();
        let honest = SeenImage {
            identity: HELD_ID,
            nt_path: HELD_PATH.into(),
            start_name: HELD_PATH.into(),
            moved: false,
        };
        let found = untied_finding(Some(&h), Some(&honest));
        assert_eq!(found, FirstFound::ClockUntold);
        assert_eq!(first_outcome(Some(&h), &found, Some(true), None), FirstOutcome::Unseen);
        // Not the held file, or renamed: gone, as an untied process always was; with the account running that is a
        // mismatch.
        let decoy = SeenImage {
            identity: FileIdentity {
                volume_serial: 0x1234,
                file_id: [8; 16],
            },
            ..honest.clone()
        };
        let moved = SeenImage {
            moved: true,
            ..honest.clone()
        };
        for seen in [&decoy, &moved] {
            assert_eq!(untied_finding(Some(&h), Some(seen)), FirstFound::Gone);
        }
        assert_eq!(
            first_outcome(Some(&h), &FirstFound::Gone, Some(true), None),
            FirstOutcome::Mismatch
        );
        // No file held: nothing to recognize, gone (and nothing is compared).
        assert_eq!(untied_finding(None, Some(&honest)), FirstFound::Gone);
        // Never a match, whatever the account shows.
        for running in [None, Some(false), Some(true)] {
            for named in [None, Some(false), Some(true)] {
                assert_ne!(
                    first_outcome(Some(&h), &FirstFound::ClockUntold, running, named),
                    FirstOutcome::Matches
                );
            }
        }
    }

    /// Decision 80 (W3V8-L1): near a clock change the tie comes first. When it fails, a process at the ID that cannot
    /// be identified (another user, unreadable, ended unreadably) is not the held file and is judged gone, not a
    /// mismatch: with no process of the account running it is missed (`Unseen`), as a gone process always was, where
    /// an unidentified one tied to its notice is a mismatch (decision 66).
    #[test]
    fn an_unidentifiable_process_untied_near_a_change_is_gone_not_a_mismatch() {
        let h = held();
        let found = untied_finding(Some(&h), None);
        assert_eq!(found, FirstFound::Gone);
        assert_eq!(first_outcome(Some(&h), &found, Some(false), None), FirstOutcome::Unseen);
        // The same process tied to its notice: a mismatch, near a change too (decision 66 applies).
        assert_eq!(
            first_outcome(Some(&h), &FirstFound::Unidentified, Some(false), None),
            FirstOutcome::Mismatch
        );
        // Gone keeps its own rules: a notice naming another file, or the account still running, is a mismatch.
        assert_eq!(
            first_outcome(Some(&h), &found, Some(false), Some(false)),
            FirstOutcome::Mismatch
        );
        assert_eq!(
            first_outcome(Some(&h), &found, Some(true), None),
            FirstOutcome::Mismatch
        );
    }

    /// Decision 77: after a clock change since the release, creation times no longer tell which of the account's
    /// processes is older, so any other one of them makes the match untold; the first itself, other users and untold
    /// processes from before the release do not count.
    #[test]
    fn after_a_clock_change_any_other_process_of_the_account_may_be_older() {
        const SID: &str = "S-1-5-21-1-2-3-1009";
        let s = 10_000_000u64;
        let since = 1_000 * s;
        let t = 2_000 * s;
        let first = proc_info(40, Some(SID), 2, t);
        let quiet = vec![
            first.clone(),
            proc_info(30, Some("S-1-5-21-1-2-3-1001"), 2, t - 5 * s),
            proc_info(31, None, 2, since - s),
        ];
        assert!(other_process(&quiet, SID, since, 40, t).is_none());
        // A child stamped later (no older one by the times) is still another process of the account.
        let mut with_child = quiet.clone();
        with_child.push(proc_info(41, Some(SID), 2, t + s));
        assert!(older_process(&with_child, SID, since, 40, t).is_none());
        assert_eq!(other_process(&with_child, SID, since, 40, t).map(|p| p.pid), Some(41));
    }

    /// Decision 77: the warning for a first process judged across a clock change says so, with `clock_changed` in its
    /// details; it is owed until marked, open or closed, like any unchecked first process.
    #[test]
    fn a_first_process_untold_by_a_clock_change_warns_as_such() {
        let mut recs = prepared();
        recs.push(step(Step::FirstProcess {
            clock_changed: false,
            pid: 4241,
            created_at: 133_000_000_000_000_000,
            noticed_at: 133_000_000_000_100_000,
            image: HELD_PATH.into(),
            matches: Some(true),
            sha256: Some("ab".repeat(32)),
        }));
        recs.push(step(Step::FirstProcess {
            clock_changed: true,
            pid: 4242,
            created_at: 133_000_000_000_200_000,
            noticed_at: 133_000_000_000_200_000,
            image: r"\Device\HarddiskVolume3\Windows\System32\cmd.exe".into(),
            matches: None,
            sha256: None,
        }));
        let st = fold(&recs);
        let x = st.leases[L].exchange.as_ref().unwrap();
        assert_eq!(x.first_process.as_ref().map(|f| (f.0, f.3)), Some((4242, None)));
        let (text, details) = unseen_event(x, L, Some("cmd.exe")).unwrap();
        assert_eq!(text, CLOCK_UNTOLD_TEXT);
        assert_eq!(details["clock_changed"], true);
        assert_eq!(details["pid"].as_u64(), Some(4242));
        assert_eq!(details["process_name"], "cmd.exe");
        let mut closed_unmarked = recs.clone();
        closed_unmarked.push(closed());
        assert!(alert_due_after_start(&fold(&closed_unmarked).leases[L]));
        recs.push(step(Step::FirstProcessUnseen));
        assert!(unseen_event(fold(&recs).leases[L].exchange.as_ref().unwrap(), L, None).is_none());
    }

    /// W3V3-L1: a released lease with a file held and no first process on record closes once the watch is no longer
    /// in the life it was in at the release; a recorded first process, a lease not released and one with no file
    /// held run on.
    #[test]
    fn a_watch_gap_closes_a_lease_whose_first_process_is_unchecked() {
        assert!(gap_ends_lease(true, true, false, Some(3), Some(4)));
        assert!(gap_ends_lease(true, true, false, Some(3), None));
        assert!(gap_ends_lease(true, true, false, None, Some(3)));
        assert!(!gap_ends_lease(true, true, false, Some(3), Some(3)), "no gap");
        assert!(
            !gap_ends_lease(true, true, true, Some(3), Some(4)),
            "the first process was checked"
        );
        assert!(!gap_ends_lease(true, false, false, None, None), "not released");
        assert!(!gap_ends_lease(false, true, false, Some(3), None), "nothing to compare");
        // Verification nit 4 of 69ed508: with no file held the lease runs on, but the gap is still seen (and logged).
        assert!(gap_unrecorded(true, false, Some(3), None));
        assert!(!gap_unrecorded(true, true, Some(3), None));
        assert!(!gap_unrecorded(true, false, Some(3), Some(3)));
        assert!(!gap_unrecorded(false, false, None, None));
    }

    /// W3V5-L1: the gap check decides on the exchange as the journal holds it when the check runs. A first process
    /// judged and recorded as a match earlier in the round, with the epoch changed in the same stretch, keeps the
    /// lease: in a round that could read and in one that could not. The copy taken at the top of the round would have
    /// closed it.
    #[test]
    fn a_first_process_recorded_during_the_round_keeps_the_lease_at_a_gap() {
        let mut recs = prepared();
        let at_top = fold(&recs).leases[L].exchange.clone().unwrap();
        recs.push(step(Step::FirstProcess {
            clock_changed: false,
            pid: 4242,
            created_at: 133_000_000_000_000_000,
            noticed_at: 133_000_000_000_100_000,
            image: HELD_PATH.into(),
            matches: Some(true),
            sha256: Some("ab".repeat(32)),
        }));
        let now = fold(&recs).leases[L].exchange.clone().unwrap();
        assert!(matches!(
            gap_round(true, true, &at_top, Some(3), Some(4), false),
            GapRound::Close { .. }
        ));
        for ruled_out in [true, false] {
            assert_eq!(
                gap_round(true, true, &now, Some(3), Some(4), ruled_out),
                GapRound::Nothing
            );
        }
        // No gap: nothing either way; no file held: the gap is only logged.
        assert_eq!(
            gap_round(true, true, &at_top, Some(3), Some(3), false),
            GapRound::Nothing
        );
        assert_eq!(gap_round(false, true, &at_top, Some(3), Some(4), true), GapRound::Log);
        assert_eq!(gap_round(false, true, &now, Some(3), Some(4), true), GapRound::Nothing);
    }

    /// W3V5-L2 (the coordinator's decision): a gap that closes the lease with no sign-in on record and none ruled out
    /// (here a round that could not read) does not lose `native_first_process_unseen`: `sign_in_untold` is journaled
    /// and the close warns as for a sign-in, also after a restart. A round that read and found nothing of the account
    /// rules a sign-in out, and a sign-in on record needs no mark.
    #[test]
    fn a_gap_close_that_cannot_rule_out_a_sign_in_still_warns() {
        let released = prepared();
        let x = fold(&released).leases[L].exchange.clone().unwrap();
        assert_eq!(
            gap_round(true, true, &x, Some(3), Some(4), false),
            GapRound::Close { sign_in_untold: true }
        );
        assert_eq!(
            gap_round(true, true, &x, Some(3), Some(4), true),
            GapRound::Close { sign_in_untold: false }
        );
        let mut signed_in = released.clone();
        signed_in.push(step(Step::Authenticated {
            session_id: 2,
            logon_id: "0x0:0x1a2b3c".into(),
        }));
        let x = fold(&signed_in).leases[L].exchange.clone().unwrap();
        assert_eq!(
            gap_round(true, true, &x, Some(3), Some(4), false),
            GapRound::Close { sign_in_untold: false }
        );
        // What the gap's close journals, and what the close then owes.
        let gap_close = |mut recs: Vec<Rec>, untold: bool| {
            if untold {
                recs.push(step(Step::SignInUntold));
            }
            recs.push(step(Step::Workload {
                state: WorkloadState::Terminated,
                reason: Some(ReasonCode::EnforcementUnavailable),
            }));
            recs
        };
        let owed = |recs: &[Rec]| fold(recs).leases[L].exchange.as_ref().unwrap().unseen_at_close();
        assert!(owed(&gap_close(released.clone(), true)), "the sign-in not ruled out");
        assert!(
            !owed(&gap_close(released.clone(), false)),
            "ruled out by a round that read"
        );
        assert!(owed(&gap_close(signed_in, false)), "signed in");
        // Raised once: the mark ends it, and a closed lease owes it at start until marked.
        let mut marked = gap_close(released.clone(), true);
        marked.push(step(Step::FirstProcessUnseen));
        assert!(!owed(&marked));
        let mut unmarked = gap_close(released, true);
        unmarked.push(closed());
        assert!(alert_due_after_start(&fold(&unmarked).leases[L]));
    }

    /// W3V6-L1 (the coordinator's decision), the exact sequence: the reads fail through the whole sign-in time, so
    /// the exchange settles `unconfirmed` with nobody having looked; the reads come back with the account signed in,
    /// which `unconfirmed` does not journal; then a gap closes the lease. The round could read, but it saw the
    /// account's session, so the sign-in is not ruled out: `sign_in_untold` is journaled and the close warns. Only a
    /// round that read and found no session and no process of the account rules a sign-in out.
    #[test]
    fn a_gap_close_after_an_unconfirmed_exchange_warns_when_the_round_saw_the_account() {
        use ExchangeState as X;
        let mut recs = prepared();
        // Reads failed through the sign-in time: settled `unconfirmed` (`settle` in the round that cannot read).
        recs.push(step(Step::ExchangeEnded {
            state: X::Unconfirmed,
            reason: Some(ReasonCode::SignInUnobserved),
        }));
        let x = fold(&recs).leases[L].exchange.clone().unwrap();
        assert_eq!(x.state, X::Unconfirmed);
        // The reads come back: the account's session and a process of it are there, and nothing is journaled.
        let back = Seen {
            elapsed_s: 90,
            auth_s: 30,
            signed_in: true,
            process_seen: true,
            ..Default::default()
        };
        assert_eq!(next_exchange(X::Unconfirmed, &back), ExchangeStep::Wait);
        assert!(x.authenticated_wall.is_none(), "no sign-in on record");
        // The gap: the round saw the account, so the sign-in is not ruled out.
        assert!(!rules_out_sign_in(&back));
        assert_eq!(
            gap_round(true, true, &x, Some(3), Some(4), rules_out_sign_in(&back)),
            GapRound::Close { sign_in_untold: true }
        );
        // A session alone, or a process alone, rules nothing out either; a round that found neither does.
        for (signed_in, process_seen) in [(true, false), (false, true)] {
            assert!(!rules_out_sign_in(&Seen {
                signed_in,
                process_seen,
                ..back
            }));
        }
        let empty = Seen {
            signed_in: false,
            process_seen: false,
            ..back
        };
        assert!(rules_out_sign_in(&empty));
        assert_eq!(
            gap_round(true, true, &x, Some(3), Some(4), rules_out_sign_in(&empty)),
            GapRound::Close { sign_in_untold: false }
        );
        // What the close then raises: the warning, saying the sign-in was not ruled out.
        recs.extend([
            step(Step::SignInUntold),
            step(Step::Workload {
                state: WorkloadState::Terminated,
                reason: Some(ReasonCode::EnforcementUnavailable),
            }),
        ]);
        let x = fold(&recs).leases[L].exchange.clone().unwrap();
        let (text, details) = unseen_event(&x, L, None).expect("the warning is due");
        assert_eq!(text, UNSEEN_UNTOLD_TEXT);
        assert_eq!(details["sign_in"], "not_ruled_out");
    }

    /// Fable's ND-L1: a lease that held no file says, with its first process, that nothing was compared, and how the
    /// prompt was identified; a lease that held one does not.
    #[test]
    fn a_first_process_with_no_file_held_says_nothing_was_compared() {
        let mut recs: Vec<Rec> = prepared()
            .into_iter()
            .map(|r| match r {
                Rec::LeaseStep {
                    lease_id,
                    step: Step::ExchangePrepared { grant_id, .. },
                    actor,
                } => Rec::LeaseStep {
                    lease_id,
                    step: Step::ExchangePrepared {
                        grant_id,
                        prompt_kind: Some(PromptKind::Unknown),
                        file_held: false,
                        evidence_class: Some(EvidenceClass::Unidentified),
                        class_reason: Some(ClassReason::LayoutUnknown),
                    },
                    actor,
                },
                r => r,
            })
            .collect();
        recs.push(step(Step::FirstProcess {
            pid: 4242,
            clock_changed: false,
            created_at: 7,
            noticed_at: 7,
            image: r"\Device\HarddiskVolume3\Windows\System32\cmd.exe".into(),
            matches: None,
            sha256: None,
        }));
        let x = fold(&recs).leases[L].exchange.clone().unwrap();
        assert_eq!(
            (x.evidence_class, x.class_reason),
            (Some(EvidenceClass::Unidentified), Some(ClassReason::LayoutUnknown))
        );
        let (text, details) = not_compared_event(&x, L, 4242).expect("the warning is due");
        assert_eq!(text, NOT_COMPARED_TEXT);
        assert!(!text.contains("  "));
        assert_eq!(
            details,
            serde_json::json!({
                "lease_id": L,
                "pid": 4242,
                "prompt_kind": "unknown",
                "evidence_class": "unidentified",
                "class_reason": "layout_unknown",
            })
        );
        // A lease that held its file compares the first process: no such warning.
        let held = fold(&prepared()).leases[L].exchange.clone().unwrap();
        assert!(held.file_held);
        assert!(not_compared_event(&held, L, 4242).is_none());
    }

    /// W3V7-L1 (the coordinator's decisions): a round rules out no sign-in it did not see. (1) A logon session the
    /// LSA listed but could not describe may have been the account's: a round that skipped any rules nothing out,
    /// though it found no session and no process. (2) Once the provider has answered `returned`, Windows may have
    /// signed the account in and out between two looks: a gap close never rules a sign-in out, whatever the round
    /// saw. A provider that has not answered, or answered `dropped`, leaves it to the round.
    #[test]
    fn a_round_rules_out_no_sign_in_it_did_not_see() {
        let empty = Seen {
            elapsed_s: 5,
            auth_s: 30,
            ..Default::default()
        };
        assert!(rules_out_sign_in(&empty));
        for skipped in [1, 3] {
            assert!(!rules_out_sign_in(&Seen {
                sessions_skipped: skipped,
                ..empty
            }));
        }
        let released = prepared();
        let x = fold(&released).leases[L].exchange.clone().unwrap();
        assert_eq!(
            gap_round(
                true,
                true,
                &x,
                Some(3),
                Some(4),
                rules_out_sign_in(&Seen {
                    sessions_skipped: 1,
                    ..empty
                })
            ),
            GapRound::Close { sign_in_untold: true }
        );
        // The provider's answer, from the journal as the check reads it.
        let answered = |returned: Option<bool>| {
            let mut recs = released.clone();
            if let Some(returned) = returned {
                recs.push(step(Step::ProviderAck { returned }));
            }
            fold(&recs).leases[L].exchange.clone().unwrap()
        };
        assert_eq!(
            gap_round(
                true,
                true,
                &answered(Some(true)),
                Some(3),
                Some(4),
                rules_out_sign_in(&empty)
            ),
            GapRound::Close { sign_in_untold: true },
            "returned: nothing seen does not rule a sign-in out"
        );
        for returned in [None, Some(false)] {
            assert_eq!(
                gap_round(
                    true,
                    true,
                    &answered(returned),
                    Some(3),
                    Some(4),
                    rules_out_sign_in(&empty)
                ),
                GapRound::Close { sign_in_untold: false },
                "{returned:?}: a round that saw nothing rules it out"
            );
        }
        // A sign-in on record needs no mark, answered or not.
        let mut signed_in = released.clone();
        signed_in.extend([
            step(Step::ProviderAck { returned: true }),
            step(Step::Authenticated {
                session_id: 2,
                logon_id: "0x0:0x1a2b3c".into(),
            }),
        ]);
        let x = fold(&signed_in).leases[L].exchange.clone().unwrap();
        assert_eq!(
            gap_round(true, true, &x, Some(3), Some(4), false),
            GapRound::Close { sign_in_untold: false }
        );
        // Nit 2 of 1883fb2: the untold text says what is true whether or not the round saw the account.
        assert_eq!(
            UNSEEN_UNTOLD_TEXT,
            "The administrator account may have signed in, and the broker did not check any program that ran with it."
        );
    }

    /// Verification nit 2 of a933684: the warning for a first process that ended before it was checked comes from
    /// the journal's record, stored and then marked. A broker that stops after the record and before the mark owes
    /// it: an open lease raises it at its close, a closed one at the next start, with the record's ID and image;
    /// once marked, nothing is owed. A first process that was checked owes nothing.
    #[test]
    fn a_missed_first_process_owes_its_warning_until_it_is_marked() {
        let mut recs = prepared();
        recs.push(step(Step::FirstProcess {
            clock_changed: false,
            pid: 4242,
            created_at: 133_000_000_000_000_000,
            noticed_at: 133_000_000_000_100_000,
            image: HELD_PATH.into(),
            matches: None,
            sha256: None,
        }));
        let st = fold(&recs);
        let v = &st.leases[L];
        let (text, details) = unseen_event(v.exchange.as_ref().unwrap(), L, Some("setup.exe")).unwrap();
        assert_eq!(text, UNSEEN_TEXT);
        assert_eq!(details, unseen_details(L, 4242, HELD_PATH, Some("setup.exe")));
        assert!(!alert_due_after_start(v), "open: its closure raises it");
        // Closed by a pass that stopped before the warning: raised at the next start, from the record alone.
        let mut closed_unmarked = recs.clone();
        closed_unmarked.push(closed());
        let st = fold(&closed_unmarked);
        assert!(alert_due_after_start(&st.leases[L]));
        let (text, details) = unseen_event(st.leases[L].exchange.as_ref().unwrap(), L, None).unwrap();
        assert_eq!(text, UNSEEN_TEXT);
        assert_eq!(
            (details["pid"].as_u64(), details["image"].as_str()),
            (Some(4242), Some(HELD_PATH))
        );
        // Marked: nothing owed, open or closed.
        let mut marked = recs.clone();
        marked.push(step(Step::FirstProcessUnseen));
        assert!(unseen_event(fold(&marked).leases[L].exchange.as_ref().unwrap(), L, None).is_none());
        marked.push(closed());
        assert!(!alert_due_after_start(&fold(&marked).leases[L]));
        // Checked (a match): nothing owed.
        let mut checked = prepared();
        checked.push(step(Step::FirstProcess {
            clock_changed: false,
            pid: 4242,
            created_at: 133_000_000_000_000_000,
            noticed_at: 133_000_000_000_100_000,
            image: HELD_PATH.into(),
            matches: Some(true),
            sha256: Some("ab".repeat(32)),
        }));
        assert!(unseen_event(fold(&checked).leases[L].exchange.as_ref().unwrap(), L, None).is_none());
    }

    /// WS5b review Y2: the notice's process name is report text only. It reaches nothing but the unseen warning's
    /// details, as `process_name`, cleaned and capped; the details are otherwise the same with or without it, and a
    /// name that reads as the held file changes nothing. The judgment ([`first_outcome`], [`notice_decides`],
    /// [`gap_round`]) takes no name, and [`on_first_process`] passes it only to [`unseen_details`].
    #[test]
    fn a_report_name_changes_no_outcome() {
        let image = r"\Device\HarddiskVolume3\Users\pat\Downloads\setup.exe";
        let bare = unseen_details(L, 4242, image, None);
        assert!(bare.get("process_name").is_none());
        let long = "a".repeat(REPORT_NAME_MAX + 40);
        for name in [
            HELD_PATH,
            HELD_OPENED,
            "setup.exe",
            "\u{202E}exe.gpj\u{7}",
            long.as_str(),
            "",
            "\u{7}",
        ] {
            let mut d = unseen_details(L, 4242, image, Some(name));
            let shown = d
                .as_object_mut()
                .unwrap()
                .remove("process_name")
                .map(|v| v.as_str().unwrap().to_string());
            assert_eq!(d, bare, "{name:?}");
            match shown {
                Some(shown) => {
                    assert_eq!(shown, util::clean_text_max(name, REPORT_NAME_MAX));
                    assert!(shown.chars().count() <= REPORT_NAME_MAX);
                    assert!(!shown.chars().any(char::is_control));
                }
                None => assert!(util::clean_text_max(name, REPORT_NAME_MAX).is_empty(), "{name:?}"),
            }
        }
        // The judgment is the same for every name, since none is passed to it.
        let h = held();
        for found in [FirstFound::Unidentified, FirstFound::Gone] {
            for running in [Some(true), Some(false), None] {
                for notice in [Some(true), Some(false), None] {
                    assert_ne!(first_outcome(Some(&h), &found, running, notice), FirstOutcome::Matches);
                }
            }
        }
    }

    /// Verification nit 2 of 69ed508: the log line of a judgment names all the strings compared.
    #[test]
    fn a_judgment_logs_the_names_it_compared() {
        let h = held();
        let seen = SeenImage {
            identity: HELD_ID,
            nt_path: HELD_PATH.into(),
            start_name: HELD_OPENED.into(),
            moved: false,
        };
        let line = judged_names(&h, &seen);
        for part in [
            "names match true;".to_string(),
            "start name is the held path false;".to_string(),
            "start name is the held as opened true;".to_string(),
            "opened path is the held path true;".to_string(),
            "same identity true;".to_string(),
            "renamed false;".to_string(),
            format!("start name {HELD_OPENED}"),
            format!("opened as {HELD_PATH}"),
            format!("held path {HELD_PATH}"),
            format!("held as opened {HELD_OPENED}"),
        ] {
            assert!(line.contains(&part), "{line}");
        }
        // Verification nit 1 of 7901a39: a name that differs from the held one only in a character the log removes
        // prints alike, but the booleans tell.
        let control = SeenImage {
            start_name: format!("{HELD_PATH}\u{7}"),
            ..seen.clone()
        };
        let line = judged_names(&h, &control);
        for part in [
            "names match false;",
            "start name is the held path false;",
            "start name is the held as opened false;",
            "opened path is the held path true;",
        ] {
            assert!(line.contains(part), "{line}");
        }
        let renamed = SeenImage {
            start_name: HELD_PATH.into(),
            moved: true,
            ..seen
        };
        let line = judged_names(&h, &renamed);
        assert!(line.contains("names match false;") && line.contains("start name is the held path true;"));
    }

    /// Verification nit 2 of 1587e66: a program prompt whose file was measured must come with its held file.
    #[test]
    fn a_measured_program_prompt_without_its_held_file_is_refused() {
        assert!(held_file_missing(PromptKind::Program, Some("ab"), false));
        assert!(!held_file_missing(PromptKind::Program, Some("ab"), true));
        assert!(
            !held_file_missing(PromptKind::Program, None, false),
            "nothing was measured or held"
        );
        assert!(!held_file_missing(PromptKind::Program, Some(""), false));
        assert!(!held_file_missing(PromptKind::InstallerPackage, Some("ab"), false));
        assert!(!held_file_missing(PromptKind::ComClass, Some("ab"), false));
        assert_eq!(HELD_FILE_MISSING_TEXT, "The program's file was not held for the check.");
    }

    /// Case 2: a first process that was there (opened, or opening it refused) but whose image was not identified
    /// (access refused, its path leads elsewhere now, another user or one that cannot be read, decision 66) is a
    /// mismatch.
    #[test]
    fn a_first_process_there_but_unidentified_is_a_mismatch() {
        for running in [Some(true), Some(false), None] {
            for notice in [Some(true), Some(false), None] {
                assert_eq!(
                    first_outcome(Some(&held()), &FirstFound::Unidentified, running, notice),
                    FirstOutcome::Mismatch
                );
            }
        }
    }

    /// Case 3: gone before any handle, with no process of the account running: missed (`matches` null, the warning,
    /// no hold), never guessed; but a notice that named an image other than the held file is a mismatch.
    #[test]
    fn a_first_process_gone_with_nothing_left_running_is_unseen() {
        let h = held();
        assert_eq!(
            first_outcome(Some(&h), &FirstFound::Gone, Some(false), None),
            FirstOutcome::Unseen
        );
        assert_eq!(
            first_outcome(Some(&h), &FirstFound::Gone, Some(false), Some(true)),
            FirstOutcome::Unseen
        );
        assert_eq!(
            first_outcome(Some(&h), &FirstFound::Gone, Some(false), Some(false)),
            FirstOutcome::Mismatch
        );
        // What the report says ran when the image was not identified: the notice's or listed name, never empty.
        assert_eq!(
            image_text(None, Some(r"\Device\HarddiskVolume3\app.exe")),
            r"\Device\HarddiskVolume3\app.exe"
        );
        assert_eq!(image_text(None, Some("")), "the image could not be identified");
        assert_eq!(image_text(None, None), "the image could not be identified");
    }

    /// Case 4: gone before any handle while a process of the account still runs, or when that cannot be told: a
    /// mismatch, whatever the notice said.
    #[test]
    fn a_first_process_gone_while_the_account_still_runs_is_a_mismatch() {
        for running in [Some(true), None] {
            for notice in [Some(true), Some(false), None] {
                assert_eq!(
                    first_outcome(Some(&held()), &FirstFound::Gone, running, notice),
                    FirstOutcome::Mismatch
                );
            }
        }
    }

    /// "Repeat until a pass finds none": each pass ends what it finds; an error is a pass that found some; the loop
    /// stops at the first empty pass, or after the limit, which leaves the rest to the closure.
    #[test]
    fn processes_are_ended_until_a_pass_finds_none() {
        let run = |found: Vec<io::Result<usize>>, max: u32| {
            let mut found = found.into_iter();
            let mut passes = 0;
            let r = end_until_none(
                || {
                    passes += 1;
                    found.next().unwrap_or(Ok(1))
                },
                max,
            );
            (r, passes)
        };
        assert_eq!(run(vec![Ok(0)], 20), ((1, true), 1));
        assert_eq!(
            run(vec![Ok(3), Ok(1), Err(io::Error::other("snapshot")), Ok(2), Ok(0)], 20),
            ((5, true), 5)
        );
        // A process that never ends (or a list that cannot be read) stops at the limit, never cleared.
        assert_eq!(run(vec![], 20), ((20, false), 20));
        let errors = (0..30).map(|_| Err(io::Error::other("x"))).collect();
        assert_eq!(run(errors, MISMATCH_PASSES).0, (MISMATCH_PASSES, false));
    }

    #[derive(Default)]
    struct Recorder {
        log: Vec<String>,
        close_fails: bool,
        found: Vec<usize>,
    }

    impl MismatchActions for Recorder {
        fn close_credential(&mut self) -> io::Result<()> {
            self.log.push("close_credential".into());
            if self.close_fails {
                Err(io::Error::other("refused"))
            } else {
                Ok(())
            }
        }
        fn end_processes(&mut self) -> io::Result<usize> {
            let n = if self.found.is_empty() { 1 } else { self.found.remove(0) };
            self.log.push(format!("end_processes {n}"));
            Ok(n)
        }
        fn end_lease(&mut self, cleared: bool) {
            self.log.push(format!("end_lease {cleared}"));
        }
        fn alert(&mut self, cleared: bool) {
            self.log.push(format!("alert {cleared}"));
        }
    }

    /// The rerun ruling's order: the credential closed, every process of the SID ended until a pass finds none, the
    /// lease ended (its report says why), then the alert. A failed step never stops the next.
    #[test]
    fn a_mismatch_runs_its_steps_in_order() {
        let mut r = Recorder {
            found: vec![2, 1, 0],
            ..Default::default()
        };
        run_mismatch(&mut r);
        assert_eq!(
            r.log,
            [
                "close_credential",
                "end_processes 2",
                "end_processes 1",
                "end_processes 0",
                "end_lease true",
                "alert true"
            ]
        );
        // The credential could not be closed: the processes still end at once, and the rest follows.
        let mut r = Recorder {
            close_fails: true,
            found: vec![0],
            ..Default::default()
        };
        run_mismatch(&mut r);
        assert_eq!(
            r.log,
            ["close_credential", "end_processes 0", "end_lease true", "alert true"]
        );
        // Processes that survive every pass: the lease still ends and the alert says they remained.
        let mut r = Recorder::default();
        run_mismatch(&mut r);
        assert_eq!(r.log.len(), 1 + MISMATCH_PASSES as usize + 2);
        assert!(r.log[1..=MISMATCH_PASSES as usize]
            .iter()
            .all(|l| l == "end_processes 1"));
        assert_eq!(&r.log[r.log.len() - 2..], ["end_lease false", "alert false"]);
    }

    /// What a mismatch leaves on record: the first process with `matches` false and the hash of what ran, workload
    /// `terminated` with `native_mismatch` that no later record changes, and the ruling's sentence in every report.
    #[test]
    fn a_mismatch_is_reported_on_the_lease_and_never_reads_as_a_clean_close() {
        let first = |matches: Option<bool>, sha256: Option<&str>| {
            step(Step::FirstProcess {
                clock_changed: false,
                pid: 7,
                created_at: 0,
                noticed_at: 0,
                image: r"C:\Users\pat\AppData\Local\Temp\copy.exe".into(),
                matches,
                sha256: sha256.map(String::from),
            })
        };
        let sha = "ab".repeat(32);
        let mut recs = prepared();
        recs.extend([
            step(Step::CredentialClosed),
            first(Some(false), Some(&sha)),
            step(Step::Workload {
                state: WorkloadState::Terminated,
                reason: Some(ReasonCode::NativeMismatch),
            }),
            // A late record of the watcher's loop changes nothing.
            step(Step::Workload {
                state: WorkloadState::Ended,
                reason: None,
            }),
            step(Step::Closed {
                verified: true,
                details: vec!["the account was deleted".into()],
                checks: vec![],
            }),
        ]);
        let st = fold(&recs);
        let view = &st.leases[L];
        let w = workload_report(view).unwrap();
        assert_eq!(w.state, WorkloadState::Terminated);
        assert_eq!(w.reason_code, Some(ReasonCode::NativeMismatch));
        let fp = w.first_process.unwrap();
        assert_eq!(fp.matches, Some(false));
        assert_eq!(fp.sha256.as_deref(), Some(sha.as_str()));
        let body = lease::lease_body(view, None, now().wall + 60);
        assert_eq!(body.details[0], MISMATCH_TEXT);
        assert_eq!(body.details.len(), 2);
        let v = serde_json::to_value(&body).unwrap();
        assert_eq!(v["workload"]["reason_code"], "native_mismatch");
        assert_eq!(v["workload"]["first_process"]["sha256"], sha.as_str());

        // The sweep saw the process first and the notice then reported the mismatch: the mismatch and its hash win.
        let mut recs = prepared();
        recs.extend([first(None, None), first(Some(false), Some(&sha))]);
        let st = fold(&recs);
        let fp = workload_report(&st.leases[L]).unwrap().first_process.unwrap();
        assert_eq!((fp.matches, fp.sha256.as_deref()), (Some(false), Some(sha.as_str())));

        // A clean lease reports neither the reason nor the sentence, and no hash where nothing was compared.
        let st = fold(&signed_in_path());
        let w = workload_report(&st.leases[L]).unwrap();
        assert_eq!(w.reason_code, None);
        assert_eq!(w.first_process.as_ref().unwrap().sha256, None);
        let v = serde_json::to_value(&w).unwrap();
        assert!(v.get("reason_code").is_none());
        assert!(v["first_process"].get("sha256").is_none());
        assert!(!lease::lease_body(&st.leases[L], None, now().wall + 60)
            .details
            .iter()
            .any(|d| d == MISMATCH_TEXT));
    }

    // ---------------------------------------------------------------- prompt reports (S1.2)

    /// S1.2: the server still showed the lease `prepared` 98 s after the release; nothing between the prepare and
    /// the closure reported it. The steps that change what the server shows of a live lease are reported at once;
    /// the others wait for the next report.
    #[test]
    fn the_steps_a_live_native_lease_reports_at_once() {
        let reported = [
            Step::Authenticated {
                session_id: 2,
                logon_id: "0x0:0x9".into(),
            },
            Step::CredentialClosed,
            Step::FirstProcess {
                clock_changed: false,
                pid: 1,
                created_at: 0,
                noticed_at: 0,
                image: String::new(),
                matches: None,
                sha256: None,
            },
            Step::ExchangeEnded {
                state: ExchangeState::Failed,
                reason: Some(ReasonCode::SignInFailed),
            },
            Step::Workload {
                state: WorkloadState::Running,
                reason: None,
            },
        ];
        for s in &reported {
            assert!(reported_while_live(s), "{s:?}");
        }
        // The end of the work closes the lease, and the closure reports it.
        let later = [
            Step::Workload {
                state: WorkloadState::Ended,
                reason: None,
            },
            Step::Workload {
                state: WorkloadState::NoProcess,
                reason: None,
            },
            Step::Workload {
                state: WorkloadState::Terminated,
                reason: None,
            },
            Step::ProviderAck { returned: true },
            Step::SignInUntold,
            Step::AccountCreated {
                sid: "S-1-5-21-9".into(),
            },
        ];
        for s in &later {
            assert!(!reported_while_live(s), "{s:?}");
        }
    }

    /// What the release's report says: the lease is active and its exchange released, with the release's time. It
    /// needs the live lease: from the journal alone an open lease reads as closing.
    #[test]
    fn a_released_lease_reports_itself_active_with_its_release() {
        let st = fold(&prepared());
        let view = &st.leases[L];
        let mut live = Live::new(L, LeaseKind::Native, 2, Deadline::after(&now(), 600), 60, now());
        live.state = LeaseState::Active;
        let v = serde_json::to_value(lease::lease_body(view, Some(&live), now().wall + 6)).unwrap();
        assert_eq!(v["state"], "active");
        assert_eq!(v["exchange"]["state"], "released");
        assert_eq!(
            v["exchange"]["released_at"],
            util::rfc3339_unix(now().wall + 5).as_str()
        );
        // Signed in and started: the next reports say so.
        let st = fold(&signed_in_path()[..RELEASE + 5]);
        let v = serde_json::to_value(lease::lease_body(&st.leases[L], Some(&live), now().wall + 9)).unwrap();
        assert_eq!(v["state"], "active");
        assert_eq!(v["exchange"]["state"], "started");
        assert!(v["exchange"]["authenticated_at"].is_string());
    }
}
