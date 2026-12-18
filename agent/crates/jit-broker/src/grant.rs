//! Grant verification (contract section 5, grant v2). A grant is accepted only if every check passes; the broker
//! then consumes it in the journal before any mutation (the native route holds it until the release instead).
//!
//! [`verify`] does the checks common to every grant type (signature under `itkj-jit-grant-v2` only, version 2,
//! audience, device, boot, time, replay, revocation, policy, halt, route, adapter and enforcement revisions). The
//! bindings are checked right before use against what the broker itself recorded: [`check_binding`] (request,
//! requester, session, operation), [`check_attempt`] (the attempt, its slot and route, the manifest digest, and how
//! fresh the evidence is), and [`check_native`] (the one verified prompt a `native_release` grant names).

use serde_json::Value;

use kajigger_jit_common::signed::{self, domain, Signed};
use kajigger_jit_common::states::{EvidenceClass, Identity, Route, RouteState, GRANT_VERSION, MANIFEST_VERSION};
use kajigger_jit_common::ui::ReasonCode;

use crate::clock::{Deadline, Now};
use crate::policy::ActivePolicy;
use crate::wire::{Grant, GrantType, RouteOverride};

/// The enforcement profile revision this broker reports (the baseline profile, D26).
pub const ENFORCEMENT_REV: u32 = 1;
/// The longest an attempt-bound grant may be redeemable (D23, `attempt_grant_s`).
pub const ATTEMPT_GRANT_MAX_S: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantReject {
    NoPins,
    Signature,
    Malformed(&'static str),
    WrongAudience,
    WrongDevice,
    WrongBoot,
    Expired,
    Consumed,
    Revoked,
    PolicyBehind,
    Halted,
    KeyNotApproved,
    ClockUntrusted,
    StrictRequired,
    Mismatch(&'static str),
    SessionChanged,
    TooLong,
    /// The route is not certified here, a bundle override turns it off, or the revisions differ (D26).
    UnsupportedRoute,
    /// The grant does not answer the live attempt (D23).
    StaleAttempt,
    /// The evidence is older than the grant allows, or no scan of the exact content is recent enough.
    StaleEvidence,
    /// Native route: the prompt, its host, or its evidence class is not the one the grant names.
    EvidenceChanged,
}

impl GrantReject {
    pub fn code(&self) -> ReasonCode {
        match self {
            GrantReject::Expired | GrantReject::WrongBoot => ReasonCode::ExpiredGrant,
            GrantReject::Consumed => ReasonCode::AlreadyConsumed,
            GrantReject::Halted => ReasonCode::Halted,
            GrantReject::StrictRequired | GrantReject::ClockUntrusted => ReasonCode::EnforcementUnavailable,
            GrantReject::Mismatch(_) => ReasonCode::ChangedArtifact,
            GrantReject::SessionChanged => ReasonCode::ChangedSession,
            GrantReject::PolicyBehind => ReasonCode::StaleEvidence,
            GrantReject::Revoked | GrantReject::KeyNotApproved | GrantReject::TooLong => ReasonCode::PolicyDenied,
            GrantReject::UnsupportedRoute => ReasonCode::UnsupportedRoute,
            GrantReject::StaleAttempt => ReasonCode::StaleAttempt,
            GrantReject::StaleEvidence => ReasonCode::StaleEvidence,
            GrantReject::EvidenceChanged => ReasonCode::EvidenceChanged,
            _ => ReasonCode::BadRequest,
        }
    }

    pub fn text(&self) -> &'static str {
        match self {
            GrantReject::NoPins => "no grant key is pinned",
            GrantReject::Signature => "the grant signature does not verify with the pinned grant key",
            GrantReject::Malformed(m) => m,
            GrantReject::WrongAudience => "the grant is addressed to another broker key",
            GrantReject::WrongDevice => "the grant is for another device",
            GrantReject::WrongBoot => "the grant is for another boot of this device",
            GrantReject::Expired => "the grant expired",
            GrantReject::Consumed => "the grant was already used",
            GrantReject::Revoked => "the grant was revoked",
            GrantReject::PolicyBehind => "this device does not have the policy the grant was made under",
            GrantReject::Halted => "elevation is halted on this device",
            GrantReject::KeyNotApproved => "this device's broker key is not approved",
            GrantReject::ClockUntrusted => "the device clock moved backward; waiting for a fresh policy",
            GrantReject::StrictRequired => "the grant requires strict enforcement, which this device does not have",
            GrantReject::Mismatch(m) => m,
            GrantReject::SessionChanged => "the user or session changed",
            GrantReject::TooLong => "the grant asks for more time than policy allows",
            GrantReject::UnsupportedRoute => "the grant's route is not available on this device",
            GrantReject::StaleAttempt => "the grant does not answer the attempt this device has open",
            GrantReject::StaleEvidence => "the evidence is older than the grant allows",
            GrantReject::EvidenceChanged => "what the prompt shows, or its host, is not what the grant names",
        }
    }
}

/// What a grant is checked against.
pub struct GrantEnv<'a> {
    pub grant_key: Option<&'a [u8]>,
    pub our_key_id: &'a str,
    pub device_id: Option<i64>,
    pub now: &'a Now,
    /// When the grant arrived (its redemption window on the interrupt clock starts here).
    pub received: &'a Now,
    pub policy: Option<&'a ActivePolicy>,
    pub control_halt: bool,
    pub key_approved: bool,
    pub rollback: bool,
    pub is_consumed: &'a dyn Fn(&str, &str) -> bool,
    pub is_revoked: &'a dyn Fn(&str) -> bool,
    /// The Windows build the device runs (for the bundle's `route_overrides`, D26).
    pub os_build: &'a str,
    /// The state this device reports for a route (D26). Only `certified` accepts a grant.
    pub route_state: &'a dyn Fn(Route) -> RouteState,
}

/// A grant that passed the common checks.
#[derive(Debug, Clone)]
pub struct Checked {
    pub grant: Grant,
    /// The redemption deadline on both clocks.
    pub redeem: Deadline,
    pub issued_at: i64,
}

fn expected_mode(t: GrantType) -> &'static [&'static str] {
    match t {
        GrantType::Launch => &["elevated_app"],
        GrantType::Task => &["task"],
        GrantType::Login | GrantType::Unlock => &["technician_login"],
        GrantType::Techmode => &["technician_mode"],
        GrantType::Renewal => &["elevated_app", "technician_mode", "technician_login"],
        // Contract 2 (section 5): one release of a temporary administrator's credential to one verified prompt.
        GrantType::NativeRelease => &["elevated_app"],
    }
}

/// The checks every grant passes (section 5).
pub fn verify(signed: &Signed, env: &GrantEnv) -> Result<Checked, GrantReject> {
    let key = env.grant_key.ok_or(GrantReject::NoPins)?;
    // Grants are verified under their one domain (section 4.2).
    let bytes = signed::verify(signed, domain::GRANT_V2, key).map_err(|_| GrantReject::Signature)?;
    let g: Grant = serde_json::from_slice(&bytes).map_err(|_| GrantReject::Malformed("the grant is malformed"))?;
    if g.v != GRANT_VERSION {
        return Err(GrantReject::Malformed("unsupported grant version"));
    }
    if !crate::util::is_uuid(&g.grant_id) {
        return Err(GrantReject::Malformed("the grant ID is not a UUID"));
    }
    if signed::b64_decode(&g.nonce).is_none_or(|n| n.len() != 16) {
        return Err(GrantReject::Malformed("the grant nonce is not 16 bytes"));
    }
    if g.aud != env.our_key_id {
        return Err(GrantReject::WrongAudience);
    }
    if env.device_id.is_none_or(|d| d != g.device_id) {
        return Err(GrantReject::WrongDevice);
    }
    if g.boot_id != env.now.boot_id || g.boot_id != env.received.boot_id {
        return Err(GrantReject::WrongBoot);
    }
    if !expected_mode(g.kind).contains(&g.privilege_mode.as_str()) {
        return Err(GrantReject::Malformed(
            "the privilege mode does not match the grant type",
        ));
    }
    match g.required_enforcement.as_str() {
        "baseline" => {}
        "strict" => return Err(GrantReject::StrictRequired),
        _ => return Err(GrantReject::Malformed("unknown enforcement profile")),
    }
    let issued_at = crate::util::parse_unix(&g.issued_at).ok_or(GrantReject::Malformed("bad issued_at"))?;
    let redeem_by = crate::util::parse_unix(&g.redeem_by).ok_or(GrantReject::Malformed("bad redeem_by"))?;
    if redeem_by < issued_at {
        return Err(GrantReject::Malformed("redeem_by is before issued_at"));
    }
    let policy = env.policy.ok_or(GrantReject::PolicyBehind)?;
    if policy.policy.revision < g.policy_revision {
        return Err(GrantReject::PolicyBehind);
    }
    check_v2_fields(&g, env, policy)?;
    // The redemption window may not exceed policy on the interrupt clock, whatever the wall clocks say. An
    // attempt-bound grant lives at most `attempt_grant_s` (D23).
    let cap = if attempt_bound(g.kind) {
        let max = attempt_grant_s(policy);
        if redeem_by - issued_at > max as i64 {
            return Err(GrantReject::Malformed(
                "the grant is redeemable for longer than attempt_grant_s",
            ));
        }
        max
    } else {
        policy.policy.settings.redeem_s.max(60)
    };
    let redeem = Deadline::from_wall(redeem_by, env.received, Some(cap));
    if redeem.passed(env.now) {
        return Err(GrantReject::Expired);
    }
    if (env.is_consumed)(&g.grant_id, &g.nonce) {
        return Err(GrantReject::Consumed);
    }
    if (env.is_revoked)(&g.grant_id) {
        return Err(GrantReject::Revoked);
    }
    // A lease the device was told to revoke (even one it had no record of) is never opened or extended later.
    let named_lease = g
        .lease_id
        .as_deref()
        .or(g.techmode.as_ref().map(|t| t.lease_id.as_str()))
        .or(g.login.as_ref().and_then(|l| l.lease_id.as_deref()));
    if named_lease.is_some_and(|l| (env.is_revoked)(l)) {
        return Err(GrantReject::Revoked);
    }
    if policy.policy.halt || env.control_halt {
        return Err(GrantReject::Halted);
    }
    if !env.key_approved {
        return Err(GrantReject::KeyNotApproved);
    }
    if env.rollback {
        return Err(GrantReject::ClockUntrusted);
    }
    if g.kind == GrantType::Launch && g.max_launches != 1 {
        return Err(GrantReject::Malformed("a launch grant allows exactly one launch"));
    }
    if matches!(g.kind, GrantType::Techmode | GrantType::Unlock | GrantType::Renewal)
        && !g
            .lease_id
            .as_deref()
            .or(g.techmode.as_ref().map(|t| t.lease_id.as_str()))
            .or(g.login.as_ref().and_then(|l| l.lease_id.as_deref()))
            .is_some_and(crate::util::is_uuid)
    {
        return Err(GrantReject::Malformed("the grant needs a lease ID"));
    }
    if g.closure_grace_seconds > policy.policy.settings.closure_grace_s.min(60) {
        return Err(GrantReject::TooLong);
    }
    Ok(Checked {
        grant: g,
        redeem,
        issued_at,
    })
}

/// The grant inside a signed statement whose signature verifies under the v2 domain, without any other check: only
/// to journal an unusable attempt-bound grant void (D23). Never authorizes anything.
pub fn signed_grant(signed: &Signed, key: &[u8]) -> Option<Grant> {
    let bytes = signed::verify(signed, domain::GRANT_V2, key).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Grant types that answer one attempt and its slot (D23): a launch, a task, a native release.
pub fn attempt_bound(t: GrantType) -> bool {
    matches!(t, GrantType::Launch | GrantType::Task | GrantType::NativeRelease)
}

/// `attempt_grant_s` from the bundle, never more than 60 (D23).
pub fn attempt_grant_s(policy: &ActivePolicy) -> u64 {
    policy.policy.settings.attempt_grant_s.clamp(1, ATTEMPT_GRANT_MAX_S)
}

/// The route and identity each grant type must name (D22). `None`: any (a renewal carries its lease's route).
fn expected_route(t: GrantType) -> Option<(Route, Identity)> {
    match t {
        GrantType::Launch => Some((Route::ManagedLaunch, Identity::TempAccount)),
        GrantType::Task => Some((Route::FixedTask, Identity::BrokerTask)),
        GrantType::NativeRelease => Some((Route::NativeUac, Identity::TempAccount)),
        GrantType::Login | GrantType::Unlock => Some((Route::TechnicianLogin, Identity::TempLogin)),
        GrantType::Techmode | GrantType::Renewal => None,
    }
}

/// The contract 2 fields every v2 grant is checked for (section 5): an attempt-bound grant names its attempt, slot,
/// route, identity, revisions, manifest v2 digest, and evidence bounds; others name no attempt. The route must be
/// certified here and not turned off by a bundle override for this build (D26). A `native_release` grant names its
/// prompt, holds no lease, and its class agrees with its evidence bounds.
fn check_v2_fields(g: &Grant, env: &GrantEnv, policy: &ActivePolicy) -> Result<(), GrantReject> {
    if attempt_bound(g.kind) {
        if !g.attempt_id.as_deref().is_some_and(crate::util::is_uuid) {
            return Err(GrantReject::Malformed("the grant names no attempt"));
        }
        if g.slot_id.as_deref().is_none_or(|s| s.is_empty() || s.len() > 128) {
            return Err(GrantReject::Malformed("the grant names no slot"));
        }
        if g.route.is_none() || g.identity.is_none() || g.adapter_rev.is_none() || g.enforcement_rev.is_none() {
            return Err(GrantReject::Malformed(
                "the grant names no route, identity, or revision",
            ));
        }
        let op = g
            .operation
            .as_ref()
            .ok_or(GrantReject::Malformed("the grant names no operation"))?;
        if op.manifest_version != Some(MANIFEST_VERSION)
            || !op
                .manifest_digest
                .as_deref()
                .is_some_and(|d| d.len() == 64 && d.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(GrantReject::Malformed("the grant names no manifest v2 digest"));
        }
        if g.evidence.is_none() {
            return Err(GrantReject::Malformed("the grant names no evidence bounds"));
        }
    } else if g.attempt_id.is_some() || g.slot_id.is_some() {
        return Err(GrantReject::Malformed("this grant type answers no attempt"));
    }
    if let (Some((route, identity)), Some(r)) = (expected_route(g.kind), g.route) {
        if r != route || g.identity.is_some_and(|i| i != identity) {
            return Err(GrantReject::Malformed("the route does not match the grant type"));
        }
    }
    // A grant that omits `route` is checked under its type's route (W3-L10): an override still turns it off.
    if let Some(route) = g.route.or(expected_route(g.kind).map(|(r, _)| r)) {
        if (env.route_state)(route) != RouteState::Certified
            || route_overridden(crate::policy::overrides_in_force(&policy.policy), route, env.os_build)
        {
            return Err(GrantReject::UnsupportedRoute);
        }
    }
    if g.adapter_rev.is_some_and(|r| r != crate::manifest::ADAPTER_REV)
        || g.enforcement_rev.is_some_and(|r| r != ENFORCEMENT_REV)
    {
        return Err(GrantReject::UnsupportedRoute);
    }
    // The child policy is read, then observed and reported (the baseline profile): a grant that names an unknown one,
    // or says this device enforces it, asks for what it cannot do.
    if g.child_policy
        .as_deref()
        .is_some_and(|p| !matches!(p, "none" | "each_needs_rule" | "manifest"))
    {
        return Err(GrantReject::Malformed("unknown child policy"));
    }
    if g.child_policy_enforced {
        return Err(GrantReject::StrictRequired);
    }
    match (g.kind, g.native.as_ref()) {
        (GrantType::NativeRelease, None) => return Err(GrantReject::Malformed("the grant names no prompt")),
        (GrantType::NativeRelease, Some(n)) => {
            if g.lease_id.is_some() || g.max_launches != 1 {
                return Err(GrantReject::Malformed(
                    "a native release releases once and opens its own lease",
                ));
            }
            if g.evidence
                .as_ref()
                .and_then(|e| e.class)
                .is_some_and(|c| c != n.evidence_class)
            {
                return Err(GrantReject::Malformed("the grant's evidence classes disagree"));
            }
            // A native prompt is `displayed` or `unidentified` (the gate review's rerun ruling): the requesting
            // program chooses the location line, so a native grant that says `identified` is invalid.
            if n.evidence_class == EvidenceClass::Identified {
                return Err(GrantReject::Malformed("a native prompt is never identified"));
            }
            if n.auth_s == 0 || n.auth_s > 300 || n.quiet_s == 0 {
                return Err(GrantReject::Malformed("the grant's native limits are out of range"));
            }
        }
        (_, Some(_)) => return Err(GrantReject::Malformed("only a native release names a prompt")),
        (_, None) => {}
    }
    Ok(())
}

/// Whether a bundle override turns `route` off on `build` (pure, D26), by the capability report's compare
/// ([`build_within`]), so the route the broker refuses is the route it reports off.
pub fn route_overridden(overrides: &[RouteOverride], route: Route, build: &str) -> bool {
    overrides
        .iter()
        .any(|o| o.route == route && build_within(build, o.min_build.as_deref(), o.max_build.as_deref()))
}

/// Whether `build` lies within an override's bounds: the one compare, which the capability report (`broker::caps`)
/// uses too, and the server's. Builds compare by their numeric parts; bounds are inclusive and null is
/// open. A bound compares only as many parts as it has (`10.0.26200` covers every `10.0.26200.x`), and a build only as
/// many as it has (`10.0.26200` matches every bound whose first three parts match). A bound or build that cannot be
/// read matches: the override fails closed, turning the route off. As on the server (`parseBound`), a bound of fewer
/// than three parts (`26200`) cannot be read, so it is never compared with a build's first parts.
pub fn build_within(build: &str, min: Option<&str>, max: Option<&str>) -> bool {
    let parts = |text: &str| -> Option<Vec<u64>> {
        let p: Option<Vec<u64>> = text.trim().split('.').map(|p| p.parse().ok()).collect();
        p.filter(|p| !p.is_empty() && p.len() <= 4)
    };
    let Some(have) = parts(build) else {
        return true;
    };
    let cmp = |bound: &str| -> Option<std::cmp::Ordering> {
        let bound = parts(bound).filter(|b| b.len() >= 3)?;
        let n = bound.len().min(have.len());
        Some(have[..n].cmp(&bound[..n]))
    };
    let above_min = min.is_none_or(|m| cmp(m).is_none_or(|o| o != std::cmp::Ordering::Less));
    let below_max = max.is_none_or(|m| cmp(m).is_none_or(|o| o != std::cmp::Ordering::Greater));
    above_min && below_max
}

/// What the broker recorded about the attempt a grant must answer (D23).
#[derive(Debug, Clone)]
pub struct AttemptFacts<'a> {
    pub attempt_id: &'a str,
    pub slot_id: &'a str,
    pub route: Route,
    pub manifest_digest: &'a str,
    /// When the evidence was measured for this attempt (wall clock).
    pub evidence_at: i64,
    /// The scan of the exact content this attempt holds: its time and the SHA-256 it covered.
    pub scan: Option<(i64, &'a str)>,
    pub sha256: Option<&'a str>,
    /// Native route: the class the broker gave the prompt.
    pub class: Option<EvidenceClass>,
}

/// How strong an evidence class is (`identified` strongest).
fn class_rank(c: EvidenceClass) -> u8 {
    match c {
        EvidenceClass::Identified => 2,
        EvidenceClass::Displayed => 1,
        EvidenceClass::Unidentified => 0,
    }
}

/// The grant answers this attempt exactly (D23, section 5): attempt, slot, route, and manifest digest are the
/// attempt's; the evidence is no older than `evidence.max_age_s`; when `require_scan` is set, a scan of the exact
/// content is no older than `scan_max_age_s`; and the class is not weaker than the one the approval was made on.
pub fn check_attempt(g: &Grant, a: &AttemptFacts, now_wall: i64) -> Result<(), GrantReject> {
    if g.attempt_id.as_deref() != Some(a.attempt_id) || g.slot_id.as_deref() != Some(a.slot_id) {
        return Err(GrantReject::StaleAttempt);
    }
    if g.route != Some(a.route) {
        return Err(GrantReject::StaleAttempt);
    }
    let op = g
        .operation
        .as_ref()
        .ok_or(GrantReject::Malformed("the grant names no operation"))?;
    if op.manifest_digest.as_deref() != Some(a.manifest_digest) {
        return Err(GrantReject::Mismatch(
            "the file or its arguments changed since the request",
        ));
    }
    let ev = g
        .evidence
        .as_ref()
        .ok_or(GrantReject::Malformed("the grant names no evidence bounds"))?;
    if now_wall - a.evidence_at > ev.max_age_s as i64 || now_wall < a.evidence_at - 300 {
        return Err(GrantReject::StaleEvidence);
    }
    if ev.require_scan {
        let fresh = a.scan.is_some_and(|(at, sha)| {
            now_wall - at <= ev.scan_max_age_s as i64 && a.sha256.is_some_and(|s| s.eq_ignore_ascii_case(sha))
        });
        if !fresh {
            return Err(GrantReject::StaleEvidence);
        }
    }
    // A native attempt or grant that says `identified` is invalid (the rerun ruling): it never meets a class bound.
    if a.route == Route::NativeUac
        && (a.class == Some(EvidenceClass::Identified) || ev.class == Some(EvidenceClass::Identified))
    {
        return Err(GrantReject::EvidenceChanged);
    }
    if let Some(want) = ev.class {
        if a.class.is_none_or(|have| class_rank(have) < class_rank(want)) {
            return Err(GrantReject::EvidenceChanged);
        }
    }
    Ok(())
}

/// The verified host of a native prompt, as the broker recorded it at `hello` (D27).
#[allow(dead_code)] // WS5b checks a held grant with it at release.
#[derive(Debug, Clone)]
pub struct NativeHost<'a> {
    pub prompt_id: &'a str,
    pub image: &'a str,
    pub pid: u32,
    /// RFC 3339, as reported in `native_attempt`.
    pub created_at: &'a str,
    pub session_id: u32,
}

/// A `native_release` grant names exactly this prompt and its verified consumer (section 11.4, check 3): prompt ID,
/// image (case-insensitive), process ID, creation time, and session.
#[allow(dead_code)] // WS5b checks a held grant with it at release.
pub fn check_native(g: &Grant, host: &NativeHost) -> Result<(), GrantReject> {
    if g.kind != GrantType::NativeRelease {
        return Err(GrantReject::Malformed("not a native release grant"));
    }
    let n = g
        .native
        .as_ref()
        .ok_or(GrantReject::Malformed("the grant names no prompt"))?;
    let c = &n.consumer;
    if n.prompt_id != host.prompt_id
        || !c.image.eq_ignore_ascii_case(host.image)
        || c.pid != host.pid
        || c.created_at != host.created_at
        || c.session_id != host.session_id
    {
        return Err(GrantReject::EvidenceChanged);
    }
    Ok(())
}

/// The maximum lease length policy allows for a grant type.
pub fn max_seconds(t: GrantType, mode: &str, policy: &ActivePolicy) -> u64 {
    let s = &policy.policy.settings;
    match (t, mode) {
        (GrantType::Login | GrantType::Unlock, _) | (GrantType::Renewal, "technician_login") => s.login_max_s,
        (GrantType::Techmode, _) | (GrantType::Renewal, "technician_mode") => s.techmode_max_s,
        _ => s.app_max_s,
    }
}

/// `execution_seconds` must be positive and within policy.
pub fn execution_seconds(c: &Checked, policy: &ActivePolicy) -> Result<u64, GrantReject> {
    let max = max_seconds(c.grant.kind, &c.grant.privilege_mode, policy);
    match c.grant.execution_seconds {
        0 => Err(GrantReject::Malformed("the grant has no execution time")),
        s if s > max => Err(GrantReject::TooLong),
        s => Ok(s),
    }
}

/// What the broker itself recorded about the request a grant is for.
#[derive(Debug, Clone)]
pub struct Binding<'a> {
    pub local_id: &'a str,
    pub server_request_id: Option<i64>,
    pub requester_sid: &'a str,
    /// `0x` and 16 hex digits.
    pub logon_id: &'a str,
    pub session_id: u32,
    pub manifest_digest: &'a str,
    pub sha256: Option<&'a str>,
    pub arguments: &'a str,
    pub working_dir: Option<&'a str>,
    pub item_id: Option<&'a str>,
    pub params: Option<&'a Value>,
}

/// The request, requester, session, and operation a launch or task grant names must be the pending ones exactly.
pub fn check_binding(g: &Grant, b: &Binding) -> Result<(), GrantReject> {
    if g.local_id.as_deref() != Some(b.local_id) {
        return Err(GrantReject::Mismatch("the grant is for another request"));
    }
    if let (Some(server), Some(granted)) = (b.server_request_id, g.request_id) {
        if server != granted {
            return Err(GrantReject::Mismatch("the grant is for another request"));
        }
    }
    let r = g
        .requester
        .as_ref()
        .ok_or(GrantReject::Malformed("the grant names no requester"))?;
    if r.sid != b.requester_sid || !r.logon_id.eq_ignore_ascii_case(b.logon_id) || r.session_id != b.session_id {
        return Err(GrantReject::SessionChanged);
    }
    let op = g
        .operation
        .as_ref()
        .ok_or(GrantReject::Malformed("the grant names no operation"))?;
    if op.manifest_digest.as_deref() != Some(b.manifest_digest) {
        return Err(GrantReject::Mismatch(
            "the file or its arguments changed since the request",
        ));
    }
    if let Some(sha) = b.sha256 {
        if op.sha256.as_deref().is_none_or(|s| !s.eq_ignore_ascii_case(sha)) {
            return Err(GrantReject::Mismatch("the file changed since the request"));
        }
    }
    if op.arguments.as_deref().unwrap_or("") != b.arguments {
        return Err(GrantReject::Mismatch("the arguments changed since the request"));
    }
    if op.working_dir.as_deref().filter(|w| !w.is_empty()) != b.working_dir.filter(|w| !w.is_empty()) {
        return Err(GrantReject::Mismatch("the working folder changed since the request"));
    }
    if op.item_id.as_deref() != b.item_id {
        return Err(GrantReject::Mismatch("the grant is for another task"));
    }
    let canonical = |v: Option<&Value>| v.filter(|v| !v.is_null()).map(crate::manifest::canonical_json);
    if canonical(op.params.as_ref()) != canonical(b.params) {
        return Err(GrantReject::Mismatch("the task parameters changed since the request"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tests::keypair;
    use crate::policy::tests::{active, now, policy_json};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    const GID: &str = "6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f";

    const AID: &str = "c3f1a9d2-4b6e-4f8a-9d21-7e5c0b3a8f44";
    const MD: &str = "252e1f2bed43b069b662c99903419b3567fa91e9d0eba371710d5e8ef874a06a";

    fn grant_json(n: &Now) -> Value {
        json!({
            "v": 2, "type": "launch", "grant_id": GID, "nonce": signed::b64_encode(&[9u8; 16]), "issuer": "s",
            "aud": "broker", "device_id": 42, "client_id": 7, "boot_id": n.boot_id,
            "request_id": 123, "request_version": 3, "decision_id": 88, "local_id": "local-1",
            "attempt_id": AID, "slot_id": "slot-1", "route": "managed_launch", "adapter_rev": 1,
            "identity": "temp_account", "enforcement_rev": 1,
            "evidence": {"max_age_s": 600, "scan_max_age_s": 600, "require_scan": true, "class": null},
            "requester": {"sid": "S-1-5-21-1-2-3-1001", "logon_id": "0x0000000000a1b2c3", "session_id": 2},
            "technician": {"id": 5, "name": "Sam"},
            "operation": {"manifest_version": 2, "manifest_digest": MD, "sha256": "aa", "arguments": "/S",
                          "working_dir": null, "item_id": null, "params": null},
            "privilege_mode": "elevated_app", "child_policy": "none", "child_policy_enforced": false,
            "required_enforcement": "baseline",
            "policy_revision": 10, "issued_at": crate::util::rfc3339_unix(n.wall - 10),
            "redeem_by": crate::util::rfc3339_unix(n.wall + 50),
            "execution_seconds": 1800, "closure_grace_seconds": 60, "max_launches": 1,
            "lease_id": null, "login": null, "techmode": null, "native": null
        })
    }

    fn sign(k: &Ed25519KeyPair, v: &Value) -> Signed {
        signed::sign(domain::GRANT_V2, &serde_json::to_vec(v).unwrap(), k)
    }

    fn certified(_: Route) -> RouteState {
        RouteState::Certified
    }

    struct Fixture {
        key: Ed25519KeyPair,
        policy: ActivePolicy,
    }

    impl Fixture {
        fn new() -> Fixture {
            Fixture {
                key: keypair(),
                policy: active(policy_json(10)),
            }
        }

        fn check(&self, v: &Value, now: &Now) -> Result<Checked, GrantReject> {
            self.check_with(v, now, &|_, _| false, &|_| false)
        }

        fn check_with(
            &self,
            v: &Value,
            now: &Now,
            consumed: &dyn Fn(&str, &str) -> bool,
            revoked: &dyn Fn(&str) -> bool,
        ) -> Result<Checked, GrantReject> {
            let public = self.key.public_key().as_ref().to_vec();
            let received = super::super::policy::tests::now();
            let env = GrantEnv {
                grant_key: Some(&public),
                our_key_id: "broker",
                device_id: Some(42),
                now,
                received: &received,
                policy: Some(&self.policy),
                control_halt: false,
                key_approved: true,
                rollback: false,
                is_consumed: consumed,
                is_revoked: revoked,
                os_build: "10.0.26200.7840",
                route_state: &certified,
            };
            verify(&sign(&self.key, v), &env)
        }
    }

    #[test]
    fn a_good_grant_passes() {
        let f = Fixture::new();
        let n = now();
        let c = f.check(&grant_json(&n), &n).unwrap();
        assert_eq!(execution_seconds(&c, &f.policy), Ok(1800));
    }

    #[test]
    fn every_common_check_refuses() {
        let f = Fixture::new();
        let n = now();
        let mut cases: Vec<(Value, GrantReject)> = Vec::new();
        let mut v = grant_json(&n);
        v["aud"] = json!("other");
        cases.push((v, GrantReject::WrongAudience));
        let mut v = grant_json(&n);
        v["device_id"] = json!(43);
        cases.push((v, GrantReject::WrongDevice));
        let mut v = grant_json(&n);
        v["boot_id"] = json!("previous-boot");
        cases.push((v, GrantReject::WrongBoot));
        let mut v = grant_json(&n);
        v["redeem_by"] = json!(crate::util::rfc3339_unix(n.wall - 1));
        cases.push((v, GrantReject::Expired));
        let mut v = grant_json(&n);
        v["policy_revision"] = json!(11);
        cases.push((v, GrantReject::PolicyBehind));
        let mut v = grant_json(&n);
        v["required_enforcement"] = json!("strict");
        cases.push((v, GrantReject::StrictRequired));
        let mut v = grant_json(&n);
        v["privilege_mode"] = json!("technician_login");
        cases.push((
            v,
            GrantReject::Malformed("the privilege mode does not match the grant type"),
        ));
        let mut v = grant_json(&n);
        v["max_launches"] = json!(2);
        cases.push((v, GrantReject::Malformed("a launch grant allows exactly one launch")));
        let mut v = grant_json(&n);
        v["nonce"] = json!("AAAA");
        cases.push((v, GrantReject::Malformed("the grant nonce is not 16 bytes")));
        let mut v = grant_json(&n);
        v["grant_id"] = json!("../../x");
        cases.push((v, GrantReject::Malformed("the grant ID is not a UUID")));
        let mut v = grant_json(&n);
        v["closure_grace_seconds"] = json!(600);
        cases.push((v, GrantReject::TooLong));
        for (v, want) in cases {
            assert_eq!(f.check(&v, &n).err(), Some(want));
        }
        // Signed with another key.
        let other = keypair();
        let public = f.key.public_key().as_ref().to_vec();
        let env = GrantEnv {
            grant_key: Some(&public),
            our_key_id: "broker",
            device_id: Some(42),
            now: &n,
            received: &n,
            policy: Some(&f.policy),
            control_halt: false,
            key_approved: true,
            rollback: false,
            is_consumed: &|_, _| false,
            is_revoked: &|_| false,
            os_build: "10.0.26200.7840",
            route_state: &certified,
        };
        assert_eq!(
            verify(&sign(&other, &grant_json(&n)), &env).err(),
            Some(GrantReject::Signature)
        );
        // Signed by the right key under the first grant domain: refused, for as long as that constant exists.
        let v1 = signed::sign(domain::GRANT, &serde_json::to_vec(&grant_json(&n)).unwrap(), &f.key);
        assert_eq!(verify(&v1, &env).err(), Some(GrantReject::Signature));
    }

    #[test]
    fn replay_and_revocation_are_refused() {
        let f = Fixture::new();
        let n = now();
        let v = grant_json(&n);
        assert_eq!(
            f.check_with(&v, &n, &|id, _| id == GID, &|_| false).err(),
            Some(GrantReject::Consumed)
        );
        let nonce = signed::b64_encode(&[9u8; 16]);
        assert_eq!(
            f.check_with(&v, &n, &|_, no| no == nonce, &|_| false).err(),
            Some(GrantReject::Consumed)
        );
        assert_eq!(
            f.check_with(&v, &n, &|_, _| false, &|id| id == GID).err(),
            Some(GrantReject::Revoked)
        );
        // A grant naming a lease the device was told to revoke (with or without a record of it) is refused too.
        let lease = "0f3c9a7e-1b2d-4c5f-8a9b-0c1d2e3f4a5b";
        let mut v = grant_json(&n);
        v["lease_id"] = json!(lease);
        assert!(f.check_with(&v, &n, &|_, _| false, &|id| id == "other").is_ok());
        assert_eq!(
            f.check_with(&v, &n, &|_, _| false, &|id| id == lease).err(),
            Some(GrantReject::Revoked)
        );
    }

    #[test]
    fn a_revoke_that_came_before_its_grant_frame_refuses_the_grant_after_a_restart_too() {
        // Contract item 82: a revoke that raced its grant frame is sent again, so it can arrive first. `lease::revoke`
        // journals a grant revoke whether or not the grant was seen; here the journal has seen nothing else.
        use crate::journal::{Journal, Rec};
        let f = Fixture::new();
        let n = now();
        let dir = crate::store::test_dir("grant-revoked-first");
        {
            let (mut j, _) = Journal::open(&dir, false, "boot-a").unwrap();
            assert!(!j.state().is_consumed(GID, "") && j.state().leases.is_empty());
            j.append(Rec::RevokeGrant {
                grant_id: GID.into(),
                boot_id: n.boot_id.clone(),
            })
            .unwrap();
        }
        // The broker restarts before the grant frame arrives.
        let (j, _) = Journal::open(&dir, false, "boot-a").unwrap();
        let st = j.state();
        let check = |v: &Value| f.check_with(v, &n, &|id, no| st.is_consumed(id, no), &|id| st.is_revoked(id));
        assert_eq!(check(&grant_json(&n)).err(), Some(GrantReject::Revoked));
        // Only that grant.
        let mut other = grant_json(&n);
        other["grant_id"] = json!("7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d");
        assert!(check(&other).is_ok());
        drop(j);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn the_redemption_window_holds_on_the_interrupt_clock() {
        let f = Fixture::new();
        let n = now();
        // The wall clock was set back an hour, but six minutes of interrupt time passed: expired.
        let later = Now {
            wall: n.wall - 3600,
            interrupt_ms: n.interrupt_ms + 360_000,
            boot_id: n.boot_id.clone(),
        };
        assert_eq!(f.check(&grant_json(&n), &later).err(), Some(GrantReject::Expired));
        // A grant with no attempt whose redeem_by is far ahead is still capped by policy (300 s by default).
        let mut v = grant_json(&n);
        v["type"] = json!("renewal");
        v["lease_id"] = json!("0f3c9a7e-1b2d-4c5f-8a9b-0c1d2e3f4a5b");
        v["attempt_id"] = Value::Null;
        v["slot_id"] = Value::Null;
        v["redeem_by"] = json!(crate::util::rfc3339_unix(n.wall + 86_400));
        let in_window = Now {
            wall: n.wall + 200,
            interrupt_ms: n.interrupt_ms + 200_000,
            boot_id: n.boot_id.clone(),
        };
        assert!(f.check(&v, &in_window).is_ok());
        let past_cap = Now {
            wall: n.wall + 400,
            interrupt_ms: n.interrupt_ms + 400_000,
            boot_id: n.boot_id.clone(),
        };
        assert_eq!(f.check(&v, &past_cap).err(), Some(GrantReject::Expired));
        // An attempt-bound grant is capped at attempt_grant_s on the interrupt clock, whatever the wall clock says.
        let after_a_minute = Now {
            wall: n.wall - 3600,
            interrupt_ms: n.interrupt_ms + 61_000,
            boot_id: n.boot_id.clone(),
        };
        assert_eq!(
            f.check(&grant_json(&n), &after_a_minute).err(),
            Some(GrantReject::Expired)
        );
    }

    #[test]
    fn execution_time_is_bounded_by_policy() {
        let f = Fixture::new();
        let n = now();
        let mut v = grant_json(&n);
        v["execution_seconds"] = json!(7200);
        let c = f.check(&v, &n).unwrap();
        assert_eq!(execution_seconds(&c, &f.policy), Err(GrantReject::TooLong));
        v["execution_seconds"] = json!(0);
        let c = f.check(&v, &n).unwrap();
        assert!(execution_seconds(&c, &f.policy).is_err());
    }

    #[test]
    fn bindings_must_match_exactly() {
        let f = Fixture::new();
        let n = now();
        let c = f.check(&grant_json(&n), &n).unwrap();
        let good = Binding {
            local_id: "local-1",
            server_request_id: Some(123),
            requester_sid: "S-1-5-21-1-2-3-1001",
            logon_id: "0x0000000000A1B2C3",
            session_id: 2,
            manifest_digest: MD,
            sha256: Some("aa"),
            arguments: "/S",
            working_dir: None,
            item_id: None,
            params: None,
        };
        assert_eq!(check_binding(&c.grant, &good), Ok(()));
        let bad = [
            Binding {
                local_id: "local-2",
                ..good.clone()
            },
            Binding {
                server_request_id: Some(124),
                ..good.clone()
            },
            Binding {
                manifest_digest: "other",
                ..good.clone()
            },
            Binding {
                sha256: Some("bb"),
                ..good.clone()
            },
            Binding {
                arguments: "/S /evil",
                ..good.clone()
            },
            Binding {
                working_dir: Some("C:\\x"),
                ..good.clone()
            },
        ];
        for b in bad {
            assert!(
                matches!(check_binding(&c.grant, &b), Err(GrantReject::Mismatch(_))),
                "{b:?}"
            );
        }
        for b in [
            Binding {
                requester_sid: "S-1-5-21-1-2-3-1002",
                ..good.clone()
            },
            Binding {
                logon_id: "0x0000000000a1b2c4",
                ..good.clone()
            },
            Binding {
                session_id: 3,
                ..good.clone()
            },
        ] {
            assert_eq!(check_binding(&c.grant, &b), Err(GrantReject::SessionChanged));
        }
    }

    #[test]
    fn contract_2_fields_are_required_and_checked() {
        let f = Fixture::new();
        let n = now();
        assert!(f.check(&grant_json(&n), &n).is_ok());
        let mal = |m: &str| Some(GrantReject::Malformed(Box::leak(m.to_string().into_boxed_str())));
        let mut cases: Vec<(Value, Option<GrantReject>)> = Vec::new();
        let mut v = grant_json(&n);
        v["v"] = json!(1);
        cases.push((v, mal("unsupported grant version")));
        let mut v = grant_json(&n);
        v["attempt_id"] = Value::Null;
        cases.push((v, mal("the grant names no attempt")));
        let mut v = grant_json(&n);
        v["slot_id"] = Value::Null;
        cases.push((v, mal("the grant names no slot")));
        let mut v = grant_json(&n);
        v["enforcement_rev"] = Value::Null;
        cases.push((v, mal("the grant names no route, identity, or revision")));
        let mut v = grant_json(&n);
        v["operation"]["manifest_version"] = json!(1);
        cases.push((v, mal("the grant names no manifest v2 digest")));
        let mut v = grant_json(&n);
        v["evidence"] = Value::Null;
        cases.push((v, mal("the grant names no evidence bounds")));
        let mut v = grant_json(&n);
        v["route"] = json!("fixed_task");
        cases.push((v, mal("the route does not match the grant type")));
        let mut v = grant_json(&n);
        v["identity"] = json!("broker_task");
        cases.push((v, mal("the route does not match the grant type")));
        let mut v = grant_json(&n);
        v["adapter_rev"] = json!(2);
        cases.push((v, Some(GrantReject::UnsupportedRoute)));
        let mut v = grant_json(&n);
        v["enforcement_rev"] = json!(2);
        cases.push((v, Some(GrantReject::UnsupportedRoute)));
        // The child policy is observed and reported here, never enforced.
        let mut v = grant_json(&n);
        v["child_policy"] = json!("each_needs_rule");
        cases.push((v, None));
        let mut v = grant_json(&n);
        v["child_policy"] = json!("block_all");
        cases.push((v, mal("unknown child policy")));
        let mut v = grant_json(&n);
        v["child_policy_enforced"] = json!(true);
        cases.push((v, Some(GrantReject::StrictRequired)));
        // An attempt-bound grant lives at most attempt_grant_s (60).
        let mut v = grant_json(&n);
        v["redeem_by"] = json!(crate::util::rfc3339_unix(n.wall + 290));
        cases.push((v, mal("the grant is redeemable for longer than attempt_grant_s")));
        // A sign-in grant names no attempt.
        let mut v = grant_json(&n);
        v["type"] = json!("login");
        v["privilege_mode"] = json!("technician_login");
        v["route"] = json!("technician_login");
        v["identity"] = json!("temp_login");
        cases.push((v, mal("this grant type answers no attempt")));
        // Only a native release names a prompt.
        let mut v = grant_json(&n);
        v["native"] = json!({"prompt_id": "p", "consumer": {"image": "i", "pid": 1, "created_at": "t", "session_id": 2},
                             "evidence_class": "displayed", "auth_s": 30, "quiet_s": 15, "continuation": "user_yes"});
        cases.push((v, mal("only a native release names a prompt")));
        for (v, want) in cases {
            assert_eq!(f.check(&v, &n).err(), want, "{}", v);
        }
    }

    #[test]
    fn a_route_not_certified_or_overridden_refuses_its_grants() {
        let f = Fixture::new();
        let n = now();
        let public = f.key.public_key().as_ref().to_vec();
        let received = super::super::policy::tests::now();
        let env_with = |state: &dyn Fn(Route) -> RouteState, build: &str, signed: &Signed| {
            let env = GrantEnv {
                grant_key: Some(&public),
                our_key_id: "broker",
                device_id: Some(42),
                now: &n,
                received: &received,
                policy: Some(&f.policy),
                control_halt: false,
                key_approved: true,
                rollback: false,
                is_consumed: &|_, _| false,
                is_revoked: &|_| false,
                os_build: build,
                route_state: state,
            };
            verify(signed, &env).err()
        };
        let signed = sign(&f.key, &grant_json(&n));
        assert_eq!(env_with(&certified, "10.0.26200.7840", &signed), None);
        for state in [RouteState::Unsupported, RouteState::Off, RouteState::Handoff] {
            assert_eq!(
                env_with(&move |_| state, "10.0.26200.7840", &signed),
                Some(GrantReject::UnsupportedRoute),
                "{state:?}"
            );
        }
        // A bundle override for this build turns the route off whatever the device reports (D26).
        let mut policy = f.policy.clone();
        policy.policy.route_overrides = vec![crate::wire::RouteOverride {
            route: Route::ManagedLaunch,
            min_build: Some("10.0.26100".into()),
            max_build: Some("10.0.26200.9999".into()),
            reason: Some("os_build".into()),
        }];
        let env = GrantEnv {
            grant_key: Some(&public),
            our_key_id: "broker",
            device_id: Some(42),
            now: &n,
            received: &received,
            policy: Some(&policy),
            control_halt: false,
            key_approved: true,
            rollback: false,
            is_consumed: &|_, _| false,
            is_revoked: &|_| false,
            os_build: "10.0.26200.7840",
            route_state: &certified,
        };
        assert_eq!(verify(&signed, &env).err(), Some(GrantReject::UnsupportedRoute));
        // W3-L10: a sign-in grant that omits `route` is checked under its type's route.
        let mut v = grant_json(&n);
        v["type"] = json!("login");
        v["privilege_mode"] = json!("technician_login");
        for k in ["route", "identity", "attempt_id", "slot_id"] {
            v[k] = Value::Null;
        }
        let login = sign(&f.key, &v);
        let login_off = |r: Route| {
            if r == Route::TechnicianLogin {
                RouteState::Off
            } else {
                RouteState::Certified
            }
        };
        assert_eq!(
            env_with(&login_off, "10.0.26200.7840", &login),
            Some(GrantReject::UnsupportedRoute)
        );
        assert_ne!(
            env_with(&certified, "10.0.26200.7840", &login),
            Some(GrantReject::UnsupportedRoute)
        );
    }

    #[test]
    fn route_overrides_compare_builds_by_their_numbers() {
        let o = |min: Option<&str>, max: Option<&str>| crate::wire::RouteOverride {
            route: Route::NativeUac,
            min_build: min.map(String::from),
            max_build: max.map(String::from),
            reason: None,
        };
        let b = "10.0.26200.7840";
        assert!(route_overridden(&[o(None, None)], Route::NativeUac, b));
        assert!(!route_overridden(&[o(None, None)], Route::ManagedLaunch, b));
        assert!(route_overridden(&[o(Some("10.0.26200"), None)], Route::NativeUac, b));
        assert!(!route_overridden(
            &[o(Some("10.0.26200.7841"), None)],
            Route::NativeUac,
            b
        ));
        assert!(
            route_overridden(&[o(None, Some("10.0.26200.7840"))], Route::NativeUac, b),
            "inclusive"
        );
        assert!(!route_overridden(&[o(None, Some("10.0.26100.9"))], Route::NativeUac, b));
        // A bound covers every build it prefixes, as in the capability report and on the server.
        assert!(route_overridden(&[o(None, Some("10.0.26200"))], Route::NativeUac, b));
        assert!(route_overridden(
            &[o(Some("10.0.26200"), Some("10.0.26200"))],
            Route::NativeUac,
            b
        ));
        // A build without its update revision matches every bound whose first three parts match (fail closed).
        assert!(route_overridden(
            &[o(Some("10.0.26200.7900"), None)],
            Route::NativeUac,
            "10.0.26200"
        ));

        // Verification nits 1 and 2 of d35b0ba. The report's text for a build whose update revision cannot be read
        // (`10.0.26200`, what the gate now compares) is inside a lower bound of the same release; the `.0` the platform
        // reads would not be. A bound of fewer than three parts cannot be read, as on the server, so it applies.
        let min = [o(Some("10.0.26200.8000"), None)];
        assert!(route_overridden(&min, Route::NativeUac, "10.0.26200"));
        assert!(!route_overridden(&min, Route::NativeUac, "10.0.26200.0"));
        for short in ["26200", "10.0", "99"] {
            assert!(
                route_overridden(&[o(Some(short), None)], Route::NativeUac, b),
                "{short}"
            );
            assert!(
                route_overridden(&[o(None, Some(short))], Route::NativeUac, b),
                "{short}"
            );
        }

        // 9 < 10 as numbers, not as text.
        assert!(!route_overridden(
            &[o(Some("10.0.26200.10000"), None)],
            Route::NativeUac,
            b
        ));
        // Unreadable bounds or build: the route is off (fail closed).
        assert!(route_overridden(&[o(Some("x"), None)], Route::NativeUac, b));
        assert!(route_overridden(
            &[o(Some("10.0.1"), None)],
            Route::NativeUac,
            "unknown"
        ));
        assert!(!route_overridden(&[], Route::NativeUac, "unknown"));
    }

    #[test]
    fn a_grant_answers_only_its_attempt_with_fresh_evidence() {
        let f = Fixture::new();
        let n = now();
        let g = f.check(&grant_json(&n), &n).unwrap().grant;
        let good = AttemptFacts {
            attempt_id: AID,
            slot_id: "slot-1",
            route: Route::ManagedLaunch,
            manifest_digest: MD,
            evidence_at: n.wall - 30,
            scan: Some((n.wall - 30, "aa")),
            sha256: Some("aa"),
            class: None,
        };
        assert_eq!(check_attempt(&g, &good, n.wall), Ok(()));
        let cases = [
            (
                AttemptFacts {
                    attempt_id: "c3f1a9d2-4b6e-4f8a-9d21-7e5c0b3a8f45",
                    ..good.clone()
                },
                GrantReject::StaleAttempt,
            ),
            (
                AttemptFacts {
                    slot_id: "slot-2",
                    ..good.clone()
                },
                GrantReject::StaleAttempt,
            ),
            (
                AttemptFacts {
                    route: Route::FixedTask,
                    ..good.clone()
                },
                GrantReject::StaleAttempt,
            ),
            (
                AttemptFacts {
                    evidence_at: n.wall - 601,
                    ..good.clone()
                },
                GrantReject::StaleEvidence,
            ),
            (
                AttemptFacts {
                    scan: None,
                    ..good.clone()
                },
                GrantReject::StaleEvidence,
            ),
            (
                AttemptFacts {
                    scan: Some((n.wall - 601, "aa")),
                    ..good.clone()
                },
                GrantReject::StaleEvidence,
            ),
            // A scan of other content is not evidence for this file.
            (
                AttemptFacts {
                    scan: Some((n.wall - 30, "bb")),
                    ..good.clone()
                },
                GrantReject::StaleEvidence,
            ),
        ];
        for (a, want) in cases {
            assert_eq!(check_attempt(&g, &a, n.wall), Err(want), "{a:?}");
        }
        assert!(matches!(
            check_attempt(
                &g,
                &AttemptFacts {
                    manifest_digest: "ff",
                    ..good.clone()
                },
                n.wall
            ),
            Err(GrantReject::Mismatch(_))
        ));
        // No scan needed when the grant does not require one.
        let mut v = grant_json(&n);
        v["evidence"]["require_scan"] = json!(false);
        let g2 = f.check(&v, &n).unwrap().grant;
        assert_eq!(
            check_attempt(
                &g2,
                &AttemptFacts {
                    scan: None,
                    ..good.clone()
                },
                n.wall
            ),
            Ok(())
        );
        // The evidence class may not be weaker than the one the approval was made on.
        let mut v = grant_json(&n);
        v["evidence"]["class"] = json!("identified");
        let g3 = f.check(&v, &n).unwrap().grant;
        for (class, ok) in [
            (Some(EvidenceClass::Identified), true),
            (Some(EvidenceClass::Displayed), false),
            (None, false),
        ] {
            assert_eq!(
                check_attempt(&g3, &AttemptFacts { class, ..good.clone() }, n.wall).is_ok(),
                ok
            );
        }
    }

    /// The shared sample (`docs/jit-samples/grant-native-release.json`), with this test's key, audience, boot and
    /// times: it verifies, and it names exactly its consumer.
    #[test]
    fn a_native_release_grant_names_its_prompt_and_consumer() {
        let f = Fixture::new();
        let n = now();
        let mut v: Value =
            serde_json::from_str(include_str!("../../../../docs/jit-samples/grant-native-release.json")).unwrap();
        v["aud"] = json!("broker");
        v["boot_id"] = json!(n.boot_id);
        v["policy_revision"] = json!(10);
        v["issued_at"] = json!(crate::util::rfc3339_unix(n.wall - 5));
        v["redeem_by"] = json!(crate::util::rfc3339_unix(n.wall + 55));
        v["grant_id"] = json!(GID);
        let g = f.check(&v, &n).unwrap().grant;
        let host = NativeHost {
            prompt_id: &g.native.as_ref().unwrap().prompt_id.clone(),
            image: r"c:\windows\system32\CONSENT.EXE",
            pid: 4242,
            created_at: &g.native.as_ref().unwrap().consumer.created_at.clone(),
            session_id: g.native.as_ref().unwrap().consumer.session_id,
        };
        let host = NativeHost {
            image: &g.native.as_ref().unwrap().consumer.image.clone().to_ascii_uppercase(),
            ..host
        };
        assert_eq!(check_native(&g, &host), Ok(()));
        for bad in [
            NativeHost {
                pid: 4243,
                ..host.clone()
            },
            NativeHost {
                session_id: 3,
                ..host.clone()
            },
            NativeHost {
                created_at: "2026-12-07T18:00:01Z",
                ..host.clone()
            },
            NativeHost {
                prompt_id: "other",
                ..host.clone()
            },
            NativeHost {
                image: r"C:\Users\pat\consent.exe",
                ..host.clone()
            },
        ] {
            assert_eq!(check_native(&g, &bad), Err(GrantReject::EvidenceChanged));
        }
        // A native release opens its own lease and releases once.
        let mut bad = v.clone();
        bad["max_launches"] = json!(2);
        assert!(f.check(&bad, &n).is_err());
        let mut bad = v.clone();
        bad["native"] = Value::Null;
        assert_eq!(
            f.check(&bad, &n).err(),
            Some(GrantReject::Malformed("the grant names no prompt"))
        );
        let mut bad = v.clone();
        bad["evidence"]["class"] = json!("identified");
        assert!(f.check(&bad, &n).is_err(), "the two classes disagree");
        // The rerun ruling: a native prompt is never `identified`, even when both classes say so.
        bad["native"]["evidence_class"] = json!("identified");
        assert_eq!(
            f.check(&bad, &n).err(),
            Some(GrantReject::Malformed("a native prompt is never identified"))
        );
        // Nor does a native attempt that reads `identified` meet any class bound.
        let g = f.check(&v, &n).unwrap().grant;
        let native = g.native.as_ref().unwrap();
        let facts = AttemptFacts {
            attempt_id: g.attempt_id.as_deref().unwrap(),
            slot_id: g.slot_id.as_deref().unwrap(),
            route: Route::NativeUac,
            manifest_digest: g.operation.as_ref().unwrap().manifest_digest.as_deref().unwrap(),
            evidence_at: n.wall - 5,
            scan: None,
            sha256: None,
            class: Some(native.evidence_class),
        };
        let mut relaxed = g.clone();
        relaxed.evidence.as_mut().unwrap().require_scan = false;
        assert_eq!(check_attempt(&relaxed, &facts, n.wall), Ok(()));
        assert_eq!(
            check_attempt(
                &relaxed,
                &AttemptFacts {
                    class: Some(EvidenceClass::Identified),
                    ..facts.clone()
                },
                n.wall
            ),
            Err(GrantReject::EvidenceChanged)
        );
        // A launch grant is never a native release.
        let launch = f.check(&grant_json(&n), &n).unwrap().grant;
        assert!(check_native(&launch, &host).is_err());
    }
}
