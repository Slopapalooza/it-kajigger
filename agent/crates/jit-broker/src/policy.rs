//! The signed policy (contract section 6) and the broker's local decisions (D13, D14).
//!
//! The server decides almost everything. Locally the broker decides only:
//! - denials from the signed policy: the halt switch, hard denies, guardrails, a malware detection;
//! - automatic approval by a signed rule that names the exact digest and the exact arguments (online, or offline when
//!   the rule allows it and the policy is fresh enough).
//!
//! Anything else goes to the server.

use std::collections::BTreeMap;

use serde_json::Value;
use sha2::{Digest, Sha256};

use kajigger_jit_common::signed::{self, domain, Signed};
use kajigger_jit_common::states::Route;
use kajigger_jit_common::ui::ReasonCode;

use crate::clock::{Deadline, Now};
use crate::keys::Pins;
use crate::wire::{scan_result, signature_state, AutoRule, CatalogItem, Evidence, Match, Policy, RouteOverride};

/// A policy older than this at receipt is refused (a replayed old statement).
pub const MAX_RECEIPT_AGE_S: i64 = 7 * 86_400;
/// A policy issued further ahead of the device clock than this shows the clock is behind the server's (B-32): its
/// age cannot be measured, so it counts as too old for offline use until the clock is right again. Smaller skew is
/// normal.
pub const CLOCK_AHEAD_TOLERANCE_S: i64 = 300;
/// Hard limit on any offline lease (D14), whatever the policy says.
pub const OFFLINE_LEASE_CAP_S: u64 = 1800;
/// Offline launches a rule may approve per policy revision when it does not say (D30).
pub const DEFAULT_MAX_LAUNCHES: u32 = 10;
/// The `route_overrides` in force under `policy`: the one place the capability report, every approval
/// ([`crate::broker::Shared::route_off`]) and every grant check read them.
pub fn overrides_in_force(policy: &Policy) -> &[RouteOverride] {
    &policy.route_overrides
}

#[derive(Debug, Clone)]
pub struct ActivePolicy {
    pub policy: Policy,
    /// SHA-256 (hex) of the statement bytes.
    pub digest: String,
    pub issued_at: i64,
    pub received: Now,
    /// A newer bundle the broker refused though it was authentic (decision 84): while set, the broker approves
    /// nothing on its own under this one ([`evaluate`]) and reports the refusal in `state`.
    pub newer_refused: Option<RefusedBundle>,
}

/// An authentic bundle the broker refused, newer than the one in force (decision 84, W3V9-L2): signed with the pinned
/// policy key, for this device and this broker key, of a higher revision, and refused for any other reason
/// (`status`, as [`PolicyReject::status`]). The server's grants stop by themselves (each names the newer revision);
/// the broker's own automatic approvals stop until a bundle of at least that revision is accepted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RefusedBundle {
    pub revision: i64,
    pub status: String,
}

impl RefusedBundle {
    /// Whether this refusal is news against the one the journal holds (pure, W3V12-N1): not when it is the same
    /// revision refused for the same reason, which the server's resend at every register would otherwise journal
    /// and report again. Another revision or another reason is news.
    pub fn is_new(&self, journaled: Option<&RefusedBundle>) -> bool {
        journaled != Some(self)
    }
}

impl ActivePolicy {
    /// Age of the policy for offline use: the larger of the wall-clock age and, within the boot it arrived in, the
    /// interrupt time since receipt plus its age at receipt. A wall clock set back cannot make it younger, and one that
    /// is behind the server's (the policy was issued more than [`CLOCK_AHEAD_TOLERANCE_S`] ahead of it) gives no age
    /// at all: the policy counts as too old (B-32).
    pub fn age_s(&self, now: &Now) -> u64 {
        if self.clock_behind(now) {
            return u64::MAX;
        }
        let wall_age = (now.wall - self.issued_at).max(0) as u64;
        if now.boot_id != self.received.boot_id {
            return wall_age;
        }
        let at_receipt = (self.received.wall - self.issued_at).max(0) as u64;
        let since = now.interrupt_ms.saturating_sub(self.received.interrupt_ms) / 1000;
        wall_age.max(at_receipt + since)
    }

    pub fn revision(&self) -> i64 {
        self.policy.revision
    }

    /// Whether the device clock is behind the server's by more than [`CLOCK_AHEAD_TOLERANCE_S`] (B-32).
    pub fn clock_behind(&self, now: &Now) -> bool {
        self.issued_at - now.wall > CLOCK_AHEAD_TOLERANCE_S
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyReject {
    NoPins,
    Signature(String),
    Malformed,
    WrongAudience,
    WrongDevice,
    /// A lower revision, or the same revision with different content.
    Rollback,
    TooOld,
}

impl PolicyReject {
    /// `policy_status` in the `state` envelope.
    pub fn status(&self) -> &'static str {
        match self {
            PolicyReject::NoPins => "no_pins",
            PolicyReject::Signature(_) => "bad_signature",
            PolicyReject::Malformed => "malformed",
            PolicyReject::WrongAudience => "wrong_audience",
            PolicyReject::WrongDevice => "wrong_device",
            PolicyReject::Rollback => "rollback",
            PolicyReject::TooOld => "too_old",
        }
    }
}

pub enum Verified {
    New(Box<ActivePolicy>),
    /// The policy already in force, received again.
    Same,
}

/// Verifies a policy statement. `floor` is the highest revision the journal ever accepted (with its digest).
///
/// Only contract 2 bundles are read (decision 79): `v` must be [`kajigger_jit_common::states::POLICY_VERSION`]. Every
/// field of section 6 must be there, `null` only where the contract marks a value optional (the parser has no
/// defaults, decision 83), and every hard deny must name an evidence list ([`Match::names_a_list`]); anything else is
/// malformed.
pub fn verify(
    signed: &Signed,
    pins: Option<&Pins>,
    our_key_id: &str,
    device_id: Option<i64>,
    current: Option<&ActivePolicy>,
    floor: (i64, Option<&str>),
    now: &Now,
) -> Result<Verified, PolicyReject> {
    let pins = pins.ok_or(PolicyReject::NoPins)?;
    let bytes = signed::verify(signed, domain::POLICY, &pins.policy_key_bytes())
        .map_err(|e| PolicyReject::Signature(e.to_string()))?;
    let digest = crate::util::hex(&Sha256::digest(&bytes));
    let policy: Policy = serde_json::from_slice(&bytes).map_err(|_| PolicyReject::Malformed)?;
    if policy.v != kajigger_jit_common::states::POLICY_VERSION
        || !policy.hard_denies.iter().all(|d| d.matches.names_a_list())
    {
        return Err(PolicyReject::Malformed);
    }
    if policy.aud != our_key_id {
        return Err(PolicyReject::WrongAudience);
    }
    if device_id.is_some_and(|d| d != policy.device_id) {
        return Err(PolicyReject::WrongDevice);
    }
    let issued_at = crate::util::parse_unix(&policy.issued_at).ok_or(PolicyReject::Malformed)?;
    let (floor_rev, floor_digest) = floor;
    if let Some(cur) = current {
        if policy.revision == cur.policy.revision && digest == cur.digest {
            return Ok(Verified::Same);
        }
    }
    if policy.revision < floor_rev || (policy.revision == floor_rev && floor_digest.is_some_and(|d| d != digest)) {
        return Err(PolicyReject::Rollback);
    }
    if let Some(cur) = current {
        if policy.revision <= cur.policy.revision {
            return Err(PolicyReject::Rollback);
        }
    }
    if now.wall - issued_at > MAX_RECEIPT_AGE_S {
        return Err(PolicyReject::TooOld);
    }
    Ok(Verified::New(Box::new(ActivePolicy {
        policy,
        digest,
        issued_at,
        received: now.clone(),
        newer_refused: None,
    })))
}

/// For a bundle [`verify`] refused: its revision when it is authentic and meant for this broker (decision 84), read
/// from the statement itself so that a bundle the typed parse refuses still counts. Authentic means its signature
/// verifies under the pinned policy key, its `aud` is this broker's key, and its `device_id` this device's (when the
/// device ID is known). `None` for anything else: a forged or misdirected bundle changes nothing.
pub fn authentic_revision(
    signed: &Signed,
    pins: Option<&Pins>,
    our_key_id: &str,
    device_id: Option<i64>,
) -> Option<i64> {
    let bytes = signed::verify(signed, domain::POLICY, &pins?.policy_key_bytes()).ok()?;
    let statement: Value = serde_json::from_slice(&bytes).ok()?;
    if statement.get("aud").and_then(Value::as_str) != Some(our_key_id) {
        return None;
    }
    let device = statement.get("device_id").and_then(Value::as_i64)?;
    if device_id.is_some_and(|d| d != device) {
        return None;
    }
    statement.get("revision").and_then(Value::as_i64)
}

/// What a request is, for local evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalKind {
    App,
    Task,
    /// An application started from the Technician Mode palette.
    TechmodeLaunch,
    /// A task started from the Technician Mode palette (decision 87): it runs, and is matched by its item, as a task.
    TechmodeTask,
}

impl EvalKind {
    /// The rule `kind` that covers a request of this kind: the request's own kind (D29, C12, decision 87). Kinds match
    /// exactly, as on the server: a launch from the Technician Mode palette, of an application or a task, is covered
    /// only by a `techmode_launch` rule, never by an `app` or `task` rule, and a `techmode_launch` rule covers nothing
    /// else.
    pub fn rule_kind(self) -> &'static str {
        match self {
            EvalKind::App => "app",
            EvalKind::Task => "task",
            EvalKind::TechmodeLaunch | EvalKind::TechmodeTask => "techmode_launch",
        }
    }

    /// The route a request of this kind runs by (D22): the broker starts applications itself and runs tasks inside.
    pub fn route(self) -> Route {
        match self {
            EvalKind::App | EvalKind::TechmodeLaunch => Route::ManagedLaunch,
            EvalKind::Task | EvalKind::TechmodeTask => Route::FixedTask,
        }
    }

    /// Whether the request runs a catalog task (from the catalog or the palette): matched by item, with no file.
    pub fn is_task(self) -> bool {
        matches!(self, EvalKind::Task | EvalKind::TechmodeTask)
    }
}

/// The journal key of a rule's offline launch count: per rule and policy revision (D30).
pub fn launch_key(rule_id: &str, policy_revision: i64) -> String {
    format!("{policy_revision}:{rule_id}")
}

pub struct EvalInput<'a> {
    pub policy: Option<&'a ActivePolicy>,
    /// The control-frame halt (journal); the policy's own `halt` is read from the policy.
    pub control_halt: bool,
    pub key_approved: bool,
    pub online: bool,
    pub is_vm: bool,
    /// The wall clock moved backward (D15): time cannot be trusted for local approvals.
    pub rollback: bool,
    pub kind: EvalKind,
    /// The request's route is off here: not certified, or a bundle override turns it off for this build
    /// (`Shared::route_off`, W3D-M1). Nothing runs on it, whoever approves.
    pub route_off: bool,
    /// App requests. Its `signature.revocation` (WS4's `collect`) decides whether a rule that names signers may
    /// approve ([`publisher_confirmed`], N6).
    pub evidence: Option<&'a Evidence>,
    /// The file the scan must have covered: the launch file (`Collected::identity`). `None` checks the content only.
    pub scan_identity: Option<crate::evidence::FileIdentity>,
    pub arguments: &'a str,
    /// Task requests and catalog apps.
    pub item: Option<&'a CatalogItem>,
    pub now: &'a Now,
    /// The argument text approvers see differs from the exact text (redacted or shortened): no automatic approval.
    pub arguments_altered: bool,
    /// A catalog app item without a pinned digest (contract 6): it runs only with a technician's confirmation, never
    /// through an automatic rule or the convenience setting.
    pub technician_only: bool,
    /// Set only for a Technician Mode palette launch (app or task) under an active lease with the "shared desktop
    /// convenience" setting (D11): it may start without a per-launch confirmation, still under every denial and
    /// guardrail.
    pub convenience: Option<Convenience>,
    /// Offline launches each rule approved, by [`launch_key`] (journal, D30).
    pub offline_launches: &'a BTreeMap<String, u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Convenience {
    pub lease_id: String,
    /// Seconds left on the Technician Mode lease (the launch never outlives it).
    pub max_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Deny {
        code: ReasonCode,
        rule_id: Option<String>,
        message: String,
    },
    Auto(AutoApproval),
    /// The server decides.
    Forward,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoApproval {
    pub rule_id: String,
    pub rule_revision: i64,
    /// Lease length in seconds.
    pub max_s: u64,
    pub child_policy: String,
    pub user_confirm: bool,
    pub offline: bool,
    /// Offline: no lease this approval opens runs past it (the rule's `finish_by`, D30).
    pub finish_by: Option<Deadline>,
}

fn deny(code: ReasonCode, rule_id: Option<&str>, message: impl Into<String>) -> Decision {
    Decision::Deny {
        code,
        rule_id: rule_id.map(String::from),
        message: message.into(),
    }
}

fn list_has(list: &[String], value: &str) -> bool {
    list.iter().any(|v| v.eq_ignore_ascii_case(value))
}

/// Whether a rule's `match.path` names the evidence's final path: the same length, compared one character at a time
/// ignoring case the way NTFS does (as `evidence::parse::same_path`). Never a pattern.
fn same_rule_path(rule: &str, path_final: &str) -> bool {
    fn fold(c: char) -> char {
        let mut upper = c.to_uppercase();
        match (upper.next(), upper.next()) {
            (Some(u), None) => u,
            _ => c,
        }
    }
    !rule.is_empty()
        && rule.chars().count() == path_final.chars().count()
        && rule.chars().zip(path_final.chars()).all(|(x, y)| fold(x) == fold(y))
}

/// Whether a hard-deny `match` applies. A match with no list at all never applies (an empty deny would deny
/// everything by accident). A signer list matches the signer subject whatever the signature's state and revocation
/// ([`restricting_signer_sha256`], contract item 77): a restricting rule matches broadly.
fn deny_matches(m: &Match, ev: Option<&Evidence>, args: &str, item_id: Option<&str>) -> bool {
    let mut constrained = false;
    let mut hit = |list: &[String], value: Option<&str>| -> bool {
        if list.is_empty() {
            return true;
        }
        constrained = true;
        value.is_some_and(|v| list_has(list, v))
    };
    let ok = hit(&m.sha256, ev.map(|e| e.sha256.as_str()))
        && hit(
            &m.original_filename,
            ev.and_then(|e| e.version.original_filename.as_deref()),
        )
        && hit(
            &m.signer_subject_sha256,
            ev.and_then(restricting_signer_sha256).as_deref(),
        )
        && hit(&m.item_id, item_id);
    let args_ok = m.arguments_exact.as_deref().is_none_or(|a| a == args);
    constrained && ok && args_ok
}

/// SHA-256 (hex) of the signer subject, only for a trusted signature: what a rule that can approve matches on (an
/// untrusted signature names nobody it could vouch for). Approvals also need [`publisher_confirmed`] (N6).
pub fn signer_subject_sha256(ev: &Evidence) -> Option<String> {
    if ev.signature.state != signature_state::TRUSTED {
        return None;
    }
    restricting_signer_sha256(ev)
}

/// SHA-256 (hex) of the signer subject whenever the signature carries one, whatever its state (`trusted`,
/// `untrusted_root`, `invalid` with a revoked certificate included) and revocation (`good`, `revoked`, `offline`,
/// anything else): what a restricting rule matches on (contract item 77). A revoked certificate is when a deny by
/// signer matters most, so matching it can only deny more. `unsigned`, and `error` with no subject, name nobody.
pub fn restricting_signer_sha256(ev: &Evidence) -> Option<String> {
    ev.signature
        .subject
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| crate::util::hex(&Sha256::digest(s.as_bytes())))
}

/// Whether the signature names its publisher well enough for an automatic approval that rests on the publisher
/// (D28, contract item 64, N6): `trusted`, and the local certificate cache says no certificate of either chain is
/// revoked (`revocation` `good`). `offline`, `not_checked`, or no reading is not enough: a
/// technician decides instead. A match on the SHA-256 digest alone does not need this.
pub fn publisher_confirmed(ev: &Evidence) -> bool {
    ev.signature.state == signature_state::TRUSTED
        && ev.signature.revocation.as_deref() == Some(crate::evidence::signer::revocation::GOOD)
}

/// Whether a rule may approve a request on `route` at all (D29): it lists the route, and the route is not
/// `native_uac`. Automatic rules do not apply to the native route (gate review C1 and its rerun ruling, D28): the
/// requesting program chooses what the prompt's location line says, so nothing read from a prompt approves it without
/// a person. The capability report says the same (`caps::native_auto_rules()` is `Off`), but this does not rely on it.
/// A rule that lists no routes covers none.
pub fn rule_covers(rule: &AutoRule, route: Route) -> bool {
    rule.routes.contains(&route) && route != Route::NativeUac
}

/// [`rule_covers`] for a native prompt: never, since the rerun ruling (no native prompt is `identified`, and
/// automatic rules do not apply to the route). Kept as the one place WS5b's native evaluation asks, so a later
/// contract that brings automatic rules back changes it here. Where a rule would have approved a native prompt, the
/// broker sends the request on and the server records why (`native_auto_rules_off`).
#[allow(dead_code)] // For the native route (WS5b).
pub fn native_rule_covers(rule: &AutoRule) -> bool {
    rule_covers(rule, Route::NativeUac)
}

/// Whether an automatic rule names this exact request (D13: exact digest and exact arguments; a publisher-only or
/// path-only rule never approves locally). A rule that also names signers rests on the publisher, so it matches only
/// a signature whose revocation is `good` ([`publisher_confirmed`], N6); anything else goes to a technician.
fn auto_matches(rule: &AutoRule, kind: EvalKind, ev: Option<&Evidence>, args: &str, item_id: Option<&str>) -> bool {
    if rule.kind != kind.rule_kind() {
        return false;
    }
    let m = &rule.matches;
    match kind {
        EvalKind::App | EvalKind::TechmodeLaunch => {
            let Some(ev) = ev else { return false };
            let Some(exact) = m.arguments_exact.as_deref() else {
                return false;
            };
            // The working folder is the program's own unless the rule names the requested one (it passed the same
            // protected-volume test when the evidence was collected).
            let folder_ok = match (ev.working_dir.as_deref(), rule.working_dir.as_deref()) {
                (None, _) => true,
                (Some(asked), Some(allowed)) => asked.eq_ignore_ascii_case(allowed),
                (Some(_), None) => false,
            };
            folder_ok
                && !m.sha256.is_empty()
                && list_has(&m.sha256, &ev.sha256)
                && exact == args
                && m.path.as_deref().is_none_or(|p| same_rule_path(p, &ev.path_final))
                && (m.original_filename.is_empty()
                    || ev
                        .version
                        .original_filename
                        .as_deref()
                        .is_some_and(|o| list_has(&m.original_filename, o)))
                && (m.signer_subject_sha256.is_empty()
                    || (publisher_confirmed(ev)
                        && signer_subject_sha256(ev).is_some_and(|s| list_has(&m.signer_subject_sha256, &s))))
        }
        EvalKind::Task | EvalKind::TechmodeTask => item_id.is_some_and(|id| m.item_id.iter().any(|x| x == id)),
    }
}

/// Local evaluation (D13, D14). Pure.
pub fn evaluate(input: &EvalInput) -> Decision {
    let Some(active) = input.policy else {
        return deny(
            ReasonCode::ConnectivityRequired,
            None,
            "This device has not received its access policy yet. Connect to the network and try again.",
        );
    };
    let p = &active.policy;
    if p.halt || input.control_halt {
        return deny(
            ReasonCode::Halted,
            None,
            "Administrator access is paused on this device by your IT provider.",
        );
    }
    // A route that is off on this device runs nothing (D26): a technician's grant is refused at `verify`, and the
    // broker's own automatic approvals and the convenience setting stop here, before any rule is read (W3D-M1).
    if input.route_off {
        return deny(
            ReasonCode::UnsupportedRoute,
            None,
            "This kind of administrator access is turned off on this device by your IT provider.",
        );
    }
    let item_id = input.item.map(|i| i.item_id.as_str());
    let ev = input.evidence;
    if let Some(ev) = ev {
        if ev.scan.result == scan_result::DETECTED {
            return deny(
                ReasonCode::MalwareDetected,
                None,
                "Microsoft Defender reported a threat in this file.",
            );
        }
        if ev.posture.quarantined == Some(true) {
            return deny(
                ReasonCode::PolicyDenied,
                None,
                "This device is isolated by your security tools.",
            );
        }
    }
    for d in &p.hard_denies {
        if deny_matches(&d.matches, ev, input.arguments, item_id) {
            let msg = if d.user_message.is_empty() {
                "Your IT provider does not allow administrator access for this program.".to_string()
            } else {
                crate::util::clean_text(&d.user_message)
            };
            return deny(ReasonCode::PolicyDenied, Some(&d.id), msg);
        }
    }
    let g = &p.guardrails;
    if g.require_strict_descendants {
        // D8: strict descendant control is not available in this build; rules that need it fail closed.
        return deny(
            ReasonCode::EnforcementUnavailable,
            None,
            "This device cannot enforce the controls your IT provider requires for administrator access.",
        );
    }
    // A clean scan counts only when it covered this content and this launch file (D28); a scan that names nothing or
    // other content counts as not scanned. A detection denies whatever it covered (above). The broker's own scans
    // finish before it evaluates, so no scan of this content is ever still running here (`scan_pending`).
    let scan_ok = ev.is_some_and(|e| {
        crate::evidence::scan_covers(&e.scan, &e.sha256, input.scan_identity)
            && e.scan.result == scan_result::NO_DETECTION
    });
    if !input.kind.is_task() && g.require_scan && !scan_ok && g.deny_on_scan_unavailable {
        return deny(
            ReasonCode::ScanUnavailable,
            None,
            "The file could not be scanned for malware.",
        );
    }
    // Local automatic approval: only a signed rule naming the exact digest (apps) or the item (tasks), or the
    // convenience setting of an active Technician Mode lease; a catalog item never approves itself (D21). Nothing is
    // approved automatically when part of the argument text was hidden or shortened for approvers (D21), nor while a
    // newer authentic bundle stands refused (decision 84): the rules in force may be the ones it replaced.
    if input.key_approved
        && !input.rollback
        && active.newer_refused.is_none()
        && !input.arguments_altered
        && !input.technician_only
    {
        let signed_ok = ev.is_some_and(|e| e.signature.state == signature_state::TRUSTED);
        // Scan and signature guardrails apply to every automatic start of an application, convenience included.
        let app_guardrails_ok =
            input.kind.is_task() || ((!g.deny_unsigned_auto || signed_ok) && (!g.require_scan || scan_ok));
        for rule in &p.auto_rules {
            // D29: a rule covers only the routes it lists; a rule that lists none approves nothing.
            if !rule_covers(rule, input.kind.route()) {
                continue;
            }
            if !auto_matches(rule, input.kind, ev, input.arguments, item_id) || !app_guardrails_ok {
                continue;
            }
            if rule_expired(rule, input) {
                continue;
            }
            if rule.child_policy == "manifest" {
                // Approved workflow manifests are not supported locally.
                continue;
            }
            if let Some(a) = approve(rule, input) {
                return Decision::Auto(a);
            }
        }
        if let Some(c) = input.convenience.as_ref() {
            if app_guardrails_ok && c.max_s > 0 {
                return Decision::Auto(AutoApproval {
                    rule_id: format!("techmode:{}", c.lease_id),
                    rule_revision: 0,
                    max_s: c.max_s.min(p.settings.app_max_s),
                    child_policy: "none".into(),
                    user_confirm: false,
                    offline: false,
                    finish_by: None,
                });
            }
        }
    }
    Decision::Forward
}

/// A rule past its `until` (or with one that cannot be read) never approves. Both clocks count: the interrupt-time
/// part is measured from when the policy arrived, so a wall clock set back cannot revive the rule.
fn rule_expired(rule: &AutoRule, input: &EvalInput) -> bool {
    let Some(until) = rule.until.as_deref() else {
        return false;
    };
    let Some(until) = crate::util::parse_unix(until) else {
        return true;
    };
    let Some(active) = input.policy else { return true };
    crate::clock::Deadline::from_wall(until, &active.received, None).passed(input.now)
}

/// The offline bounds of a rule (D30), pure: `None` when it may not approve now, otherwise the deadline no lease it
/// opens may pass. Every bound is required: a rule without `start_by` or `finish_by` (or with one that cannot be read)
/// approves nothing offline. Both clocks count, from when the policy arrived.
fn offline_bounds(rule: &AutoRule, active: &ActivePolicy, input: &EvalInput) -> Option<Deadline> {
    let start_by = crate::util::parse_unix(rule.start_by.as_deref()?)?;
    let finish_by = crate::util::parse_unix(rule.finish_by.as_deref()?)?;
    if Deadline::from_wall(start_by, &active.received, None).passed(input.now) {
        return None;
    }
    let finish = Deadline::from_wall(finish_by, &active.received, None);
    if finish.passed(input.now) {
        return None;
    }
    let limit = rule.max_launches.unwrap_or(DEFAULT_MAX_LAUNCHES);
    let used = input
        .offline_launches
        .get(&launch_key(&rule.id, active.policy.revision))
        .copied()
        .unwrap_or(0);
    (used < limit).then_some(finish)
}

fn approve(rule: &AutoRule, input: &EvalInput) -> Option<AutoApproval> {
    let active = input.policy?;
    let p = &active.policy;
    let mut max_s = if rule.max_s == 0 {
        p.settings.app_max_s
    } else {
        rule.max_s.min(p.settings.app_max_s)
    };
    let offline = !input.online;
    let mut finish_by = None;
    if offline {
        if !rule.offline {
            return None;
        }
        if input.is_vm && !p.guardrails.offline_allow_vm {
            return None;
        }
        if active.age_s(input.now) > p.offline.max_policy_age_s {
            return None;
        }
        let finish = offline_bounds(rule, active, input)?;
        max_s = max_s
            .min(p.offline.max_lease_s)
            .min(OFFLINE_LEASE_CAP_S)
            .min(finish.remaining_s(input.now));
        finish_by = Some(finish);
    }
    if max_s == 0 {
        return None;
    }
    Some(AutoApproval {
        rule_id: rule.id.clone(),
        rule_revision: rule.revision,
        max_s,
        child_policy: if rule.child_policy.is_empty() {
            "none".into()
        } else {
            rule.child_policy.clone()
        },
        user_confirm: rule.user_confirm,
        offline,
        finish_by,
    })
}

/// The item's category (contract 6), fixed by its kind and adapter, never typed by hand.
pub fn category_of(item: &CatalogItem) -> &'static str {
    if item.kind == "app" {
        return "applications";
    }
    match item.adapter.as_deref() {
        Some("software.install") => "software",
        Some("network.set_dns") => "settings",
        Some("diagnostics.collect") => "diagnostics",
        _ => "tasks",
    }
}

/// A catalog app item without `sha256` (contract 6): only a technician's confirmation runs it.
pub fn unpinned_app(item: &CatalogItem) -> bool {
    item.kind == "app" && catalog_app(item).is_none_or(|(_, sha, _)| sha.is_none())
}

/// The catalog items a user may run from the UI (not Technician Mode only).
pub fn catalog_for_user(p: &Policy) -> impl Iterator<Item = &CatalogItem> {
    p.catalog.iter().filter(|i| !i.techmode_only)
}

pub fn catalog_item<'a>(p: &'a Policy, item_id: &str) -> Option<&'a CatalogItem> {
    p.catalog.iter().find(|i| i.item_id == item_id)
}

/// A catalog app item's fixed artifact: `allowed = {"path": "...", "sha256": "<hex>", "arguments": "..."}`.
pub fn catalog_app(item: &CatalogItem) -> Option<(String, Option<String>, String)> {
    let path = item.allowed.get("path")?.as_str()?.to_string();
    // The digest is optional (contract 6); when given it pins the file.
    let sha = match item.allowed.get("sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if crate::util::is_sha256_hex(&s.to_ascii_lowercase()) => Some(s.to_ascii_lowercase()),
        Some(_) => return None,
    };
    let args = match item.allowed.get("arguments") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return None,
    };
    Some((path, sha, args))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::keys::tests::{keypair, pins_for};
    use crate::wire::{HardDeny, ScanEvidence, SignatureEvidence, VersionEvidence};
    use ring::signature::Ed25519KeyPair;
    use serde_json::json;

    pub fn now() -> Now {
        Now {
            wall: 1_765_040_000,
            interrupt_ms: 1_000_000,
            boot_id: "boot".into(),
        }
    }

    /// A contract 2 bundle, as the server sends it: every field (decision 83), with design 17's settings, no rules,
    /// denies, catalog items or overrides, and empty tenant texts.
    pub fn policy_json(revision: i64) -> Value {
        json!({ "v": kajigger_jit_common::states::POLICY_VERSION, "revision": revision, "device_id": 42, "client_id": 7, "aud": "broker",
                "issued_at": crate::util::rfc3339_unix(now().wall - 60), "route_overrides": [], "halt": false,
                "settings": serde_json::to_value(crate::wire::Settings::default()).unwrap(),
                "guardrails": serde_json::to_value(crate::wire::Guardrails::default()).unwrap(),
                "offline": serde_json::to_value(crate::wire::OfflineSettings::default()).unwrap(),
                "hard_denies": [], "auto_rules": [], "catalog": [],
                "branding": serde_json::to_value(kajigger_jit_common::ui::Branding::default()).unwrap() })
    }

    /// Fills what a test leaves out of a bundle's rules, hard denies, catalog items and overrides, the way the server
    /// writes an unused field (every key is required, decision 83): empty lists, nulls, zeros, `false` and empty text.
    /// A test that checks a missing field signs its bundle without this.
    pub fn complete(mut v: Value) -> Value {
        fn fill(at: &mut Value, with: Value) {
            if let (Some(at), Value::Object(with)) = (at.as_object_mut(), with) {
                for (k, x) in with {
                    at.entry(k).or_insert(x);
                }
            }
        }
        let unused_match = json!({ "sha256": [], "original_filename": [], "signer_subject_sha256": [],
                                   "arguments_exact": null, "item_id": [], "path": null });
        let lists = [
            (
                "auto_rules",
                json!({ "revision": 0, "offline": false, "max_s": 0, "child_policy": "", "user_confirm": false,
                                   "working_dir": null, "until": null, "routes": [], "start_by": null, "finish_by": null,
                                   "max_launches": null, "match": {} }),
            ),
            (
                "hard_denies",
                json!({ "revision": 0, "category": "", "user_message": "", "match": {} }),
            ),
            (
                "catalog",
                json!({ "description": "", "adapter": null, "allowed": {}, "auto": false, "techmode_only": false,
                                "route": null }),
            ),
            (
                "route_overrides",
                json!({ "min_build": null, "max_build": null, "reason": null }),
            ),
        ];
        for (list, with) in lists {
            for item in v[list].as_array_mut().into_iter().flatten() {
                fill(item, with.clone());
                if item.get("match").is_some() {
                    fill(&mut item["match"], unused_match.clone());
                }
            }
        }
        v
    }

    pub fn sign_policy(k: &Ed25519KeyPair, v: &Value) -> Signed {
        signed::sign(domain::POLICY, &serde_json::to_vec(v).unwrap(), k)
    }

    /// One automatic rule, from a test's rule ([`complete`]d).
    pub fn auto_rule(r: Value) -> AutoRule {
        let v = complete(json!({ "auto_rules": [r] }));
        serde_json::from_value(v["auto_rules"][0].clone()).unwrap()
    }

    /// The bundle in force, from a test's bundle ([`complete`]d).
    pub fn active(v: Value) -> ActivePolicy {
        let policy: Policy = serde_json::from_value(complete(v)).unwrap();
        let issued_at = crate::util::parse_unix(&policy.issued_at).unwrap();
        ActivePolicy {
            policy,
            digest: "d".into(),
            issued_at,
            received: now(),
            newer_refused: None,
        }
    }

    pub fn evidence(sha: &str) -> Evidence {
        Evidence {
            sha256: sha.into(),
            signature: SignatureEvidence {
                state: "trusted".into(),
                subject: Some("CN=Contoso".into()),
                ..Default::default()
            },
            version: VersionEvidence {
                original_filename: Some("setup.exe".into()),
                ..Default::default()
            },
            // Bound to this content, as `collect` binds every completed scan (D28).
            scan: ScanEvidence {
                engine: "defender".into(),
                result: "no_detection".into(),
                sha256: Some(sha.into()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    pub static NO_LAUNCHES: BTreeMap<String, u32> = BTreeMap::new();

    /// The offline bounds every offline test rule carries (D30): start within the hour, finish within two.
    pub fn bounds() -> Value {
        json!({ "start_by": crate::util::rfc3339_unix(now().wall + 3600),
                "finish_by": crate::util::rfc3339_unix(now().wall + 7200) })
    }

    fn with_bounds(mut rule: Value) -> Value {
        for (k, v) in bounds().as_object().unwrap() {
            rule[k] = v.clone();
        }
        rule
    }

    pub fn input<'a>(p: &'a ActivePolicy, ev: &'a Evidence, args: &'a str, n: &'a Now) -> EvalInput<'a> {
        EvalInput {
            policy: Some(p),
            control_halt: false,
            key_approved: true,
            online: true,
            is_vm: false,
            rollback: false,
            kind: EvalKind::App,
            route_off: false,
            evidence: Some(ev),
            scan_identity: None,
            arguments: args,
            item: None,
            now: n,
            arguments_altered: false,
            technician_only: false,
            convenience: None,
            offline_launches: &NO_LAUNCHES,
        }
    }

    pub fn with_rule(offline: bool) -> ActivePolicy {
        let mut v = policy_json(10);
        v["auto_rules"] = json!([with_bounds(json!({ "id": "r-1", "revision": 2, "kind": "app",
            "routes": ["managed_launch"],
            "match": { "sha256": ["aa"], "arguments_exact": "/S" }, "offline": offline, "max_s": 900 }))]);
        active(v)
    }

    /// B-32: a policy issued well ahead of the device clock has no measurable age, so it is too old for offline
    /// use; small skew is normal, and a corrected clock measures it again.
    #[test]
    fn a_clock_behind_the_servers_gives_the_policy_no_offline_age() {
        let p = active(policy_json(10));
        let n = now();
        assert_eq!(p.age_s(&n), 60);
        let skewed = Now { wall: p.issued_at - CLOCK_AHEAD_TOLERANCE_S, ..n.clone() };
        assert!(!p.clock_behind(&skewed));
        assert_eq!(p.age_s(&skewed), 60, "small skew is normal: the age within the boot still counts");
        let behind = Now { wall: p.issued_at - 3 * 86_400, boot_id: "other".into(), ..n.clone() };
        assert!(p.clock_behind(&behind));
        assert_eq!(p.age_s(&behind), u64::MAX);
        let corrected = Now { wall: p.issued_at + 600, boot_id: "other".into(), ..n };
        assert_eq!(p.age_s(&corrected), 600);
    }

    #[test]
    fn verification_refuses_rollback_replay_audience_and_age() {
        let (pk, gk) = (keypair(), keypair());
        let pins = pins_for(&pk, &gk, "broker");
        let n = now();
        let s10 = sign_policy(&pk, &policy_json(10));
        let Ok(Verified::New(a10)) = verify(&s10, Some(&pins), "broker", Some(42), None, (0, None), &n) else {
            panic!("first policy refused")
        };
        // The same statement again is the same policy.
        assert!(matches!(
            verify(
                &s10,
                Some(&pins),
                "broker",
                Some(42),
                Some(&a10),
                (10, Some(&a10.digest)),
                &n
            ),
            Ok(Verified::Same)
        ));
        // A lower revision, or the same revision with other content, is a rollback.
        let s9 = sign_policy(&pk, &policy_json(9));
        assert_eq!(
            verify(
                &s9,
                Some(&pins),
                "broker",
                Some(42),
                Some(&a10),
                (10, Some(&a10.digest)),
                &n
            )
            .err(),
            Some(PolicyReject::Rollback)
        );
        let mut other = policy_json(10);
        other["halt"] = json!(true);
        let s10b = sign_policy(&pk, &other);
        assert_eq!(
            verify(
                &s10b,
                Some(&pins),
                "broker",
                Some(42),
                Some(&a10),
                (10, Some(&a10.digest)),
                &n
            )
            .err(),
            Some(PolicyReject::Rollback)
        );
        // After a restart without the policy file, the journal floor still refuses the rollback.
        assert_eq!(
            verify(&s9, Some(&pins), "broker", Some(42), None, (10, Some(&a10.digest)), &n).err(),
            Some(PolicyReject::Rollback)
        );
        // Signed by the grant key: refused.
        let wrong_key = sign_policy(&gk, &policy_json(11));
        assert!(matches!(
            verify(&wrong_key, Some(&pins), "broker", Some(42), None, (0, None), &n),
            Err(PolicyReject::Signature(_))
        ));
        // Another broker's policy, another device's policy.
        let s11 = sign_policy(&pk, &policy_json(11));
        assert_eq!(
            verify(&s11, Some(&pins), "other", Some(42), None, (0, None), &n).err(),
            Some(PolicyReject::WrongAudience)
        );
        assert_eq!(
            verify(&s11, Some(&pins), "broker", Some(43), None, (0, None), &n).err(),
            Some(PolicyReject::WrongDevice)
        );
        // Too old.
        let mut old = policy_json(12);
        old["issued_at"] = json!(crate::util::rfc3339_unix(n.wall - MAX_RECEIPT_AGE_S - 10));
        assert_eq!(
            verify(
                &sign_policy(&pk, &old),
                Some(&pins),
                "broker",
                Some(42),
                None,
                (0, None),
                &n
            )
            .err(),
            Some(PolicyReject::TooOld)
        );
        // No pins yet.
        assert_eq!(
            verify(&s11, None, "broker", Some(42), None, (0, None), &n).err(),
            Some(PolicyReject::NoPins)
        );
    }

    /// Decision 79: only version 2 bundles are read; any other version is malformed.
    #[test]
    fn only_contract_2_bundles_are_read() {
        let (pk, gk) = (keypair(), keypair());
        let pins = pins_for(&pk, &gk, "broker");
        let n = now();
        let at = |v: u32, revision: i64| {
            let mut p = policy_json(revision);
            p["v"] = json!(v);
            sign_policy(&pk, &p)
        };
        assert_eq!(kajigger_jit_common::states::POLICY_VERSION, 2);
        match verify(&at(2, 10), Some(&pins), "broker", Some(42), None, (0, None), &n) {
            Ok(Verified::New(p)) => assert_eq!((p.policy.v, p.revision()), (2, 10)),
            Err(e) => panic!("v 2 refused: {e:?}"),
            Ok(Verified::Same) => panic!("v 2 read as the same policy"),
        }
        for v in [0, 1, 3, u32::MAX] {
            assert_eq!(
                verify(&at(v, 12), Some(&pins), "broker", Some(42), None, (0, None), &n).err(),
                Some(PolicyReject::Malformed),
                "v {v}"
            );
        }
    }

    /// The contract's sample bundle, set up to verify here (this broker, this device, issued a minute ago).
    fn sample_here() -> Value {
        let mut v: Value = serde_json::from_slice(include_bytes!("../../../../docs/jit-samples/policy.json")).unwrap();
        v["aud"] = json!("broker");
        v["device_id"] = json!(42);
        v["issued_at"] = json!(crate::util::rfc3339_unix(now().wall - 60));
        v
    }

    /// Every key path of a bundle (pure, for the test below): objects and the first item of each list of objects,
    /// but not inside a catalog item's free-form `allowed`.
    fn key_paths(v: &Value, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        match v {
            Value::Object(o) => {
                for (k, x) in o {
                    at.push(k.clone());
                    out.push(at.clone());
                    if k != "allowed" {
                        key_paths(x, at, out);
                    }
                    at.pop();
                }
            }
            Value::Array(a) if a.first().is_some_and(Value::is_object) => {
                at.push("0".into());
                key_paths(&a[0], at, out);
                at.pop();
            }
            _ => {}
        }
    }

    /// Decision 83 (W3V9-L1): every field of section 6 is required, so the parser has no default to judge. Leaving
    /// any key of the full sample out is `malformed`; so is `null`, except where the contract marks the value optional
    /// (and for `match` lists, which read as empty). A hard deny whose match names no list is `malformed`. One field came
    /// after contract 2 shipped and may be absent, because older servers do not send it: `native_other_providers`, which
    /// then reads as its stricter value.
    #[test]
    fn every_field_of_the_bundle_is_required() {
        let (pk, gk) = (keypair(), keypair());
        let pins = pins_for(&pk, &gk, "broker");
        let n = now();
        let check = |p: &Value| {
            verify(
                &sign_policy(&pk, p),
                Some(&pins),
                "broker",
                Some(42),
                None,
                (0, None),
                &n,
            )
        };
        let full = sample_here();
        assert!(check(&full).is_ok(), "the full sample");
        let mut paths = Vec::new();
        key_paths(&full, &mut Vec::new(), &mut paths);
        assert!(paths.len() > 90, "{}", paths.len());
        let nullable = |path: &[String]| -> bool {
            let joined = path.join(".");
            let last = path.last().unwrap().as_str();
            joined == "client_id"
                || (path[0] == "route_overrides" && ["min_build", "max_build", "reason"].contains(&last))
                || (path.len() == 4 && path[2] == "match")
                || (path[0] == "auto_rules"
                    && ["working_dir", "until", "start_by", "finish_by", "max_launches"].contains(&last))
                || (path[0] == "catalog" && ["adapter", "route"].contains(&last))
        };
        for path in &paths {
            let (last, parents) = path.split_last().unwrap();
            let mut without = full.clone();
            value_at(&mut without, parents)
                .as_object_mut()
                .unwrap()
                .remove(last)
                .expect("the key is there");
            if path.join(".") == "settings.native_other_providers" {
                match check(&without) {
                    Ok(Verified::New(p)) => assert!(!p.policy.settings.native_other_providers),
                    _ => panic!("a bundle from a server that does not send it is refused"),
                }
            } else {
                assert_eq!(check(&without).err(), Some(PolicyReject::Malformed), "without {path:?}");
            }

            let mut null = full.clone();
            *value_at(&mut null, path) = Value::Null;
            // The sample's deny names one list; null empties it, so the deny names none.
            let deny_list = path[0] == "hard_denies" && path.last().unwrap() == "original_filename";
            if nullable(path) && !deny_list {
                assert!(check(&null).is_ok(), "null {path:?}");
            } else {
                assert_eq!(check(&null).err(), Some(PolicyReject::Malformed), "null {path:?}");
            }
        }
        // A hard deny that names no list is malformed, not skipped; one list is enough.
        let mut p = full.clone();
        p["hard_denies"][0]["match"]["original_filename"] = json!([]);
        assert_eq!(check(&p).err(), Some(PolicyReject::Malformed));
        p["hard_denies"][0]["match"]["arguments_exact"] = json!("/x");
        assert_eq!(
            check(&p).err(),
            Some(PolicyReject::Malformed),
            "arguments alone are not a list"
        );
        for list in ["sha256", "signer_subject_sha256", "item_id"] {
            let mut p = full.clone();
            p["hard_denies"][0]["match"]["original_filename"] = json!([]);
            p["hard_denies"][0]["match"][list] = json!(["aa"]);
            assert!(check(&p).is_ok(), "{list}");
        }
        // Empty lists are fine: no rules, denies, catalog items or overrides.
        let mut p = full.clone();
        for list in ["hard_denies", "auto_rules", "catalog", "route_overrides"] {
            p[list] = json!([]);
        }
        assert!(check(&p).is_ok());
    }

    /// The value at `path` (for the test above; a number names a list item).
    fn value_at<'a>(v: &'a mut Value, path: &[String]) -> &'a mut Value {
        let mut cur = v;
        for k in path {
            cur = match k.parse::<usize>() {
                Ok(i) => &mut cur[i],
                Err(_) => &mut cur[k.as_str()],
            };
        }
        cur
    }

    /// The contract's own sample bundle (`docs/jit-samples/policy.json`, which the server's `buildPolicyV2` is checked
    /// against) passes the broker's verification unchanged, byte for byte, signed with a test key: the sample, the
    /// server and the verifier cannot drift apart again.
    #[test]
    fn the_contract_sample_bundle_passes_verification() {
        let bytes = include_bytes!("../../../../docs/jit-samples/policy.json");
        let sample: Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(sample["v"], json!(kajigger_jit_common::states::POLICY_VERSION));
        let aud = sample["aud"].as_str().unwrap();
        let device = sample["device_id"].as_i64().unwrap();
        let issued = crate::util::parse_unix(sample["issued_at"].as_str().unwrap()).unwrap();
        let (pk, gk) = (keypair(), keypair());
        let pins = pins_for(&pk, &gk, aud);
        let n = Now {
            wall: issued + 60,
            ..now()
        };
        let signed = signed::sign(domain::POLICY, bytes, &pk);
        let p = match verify(&signed, Some(&pins), aud, Some(device), None, (0, None), &n) {
            Ok(Verified::New(p)) => p,
            Err(e) => panic!("the contract sample was refused: {e:?}"),
            Ok(Verified::Same) => unreachable!(),
        };
        assert_eq!(p.revision(), sample["revision"].as_i64().unwrap());
        assert_eq!(p.digest, crate::util::hex(&Sha256::digest(bytes)));
        assert!(!p.policy.auto_rules.is_empty() && !p.policy.route_overrides.is_empty());
        // Its checks still apply to it: another broker, another device.
        assert_eq!(
            verify(&signed, Some(&pins), "other", Some(device), None, (0, None), &n).err(),
            Some(PolicyReject::WrongAudience)
        );
        assert_eq!(
            verify(&signed, Some(&pins), aud, Some(device + 1), None, (0, None), &n).err(),
            Some(PolicyReject::WrongDevice)
        );
    }

    #[test]
    fn exact_rules_approve_locally_and_nothing_else_does() {
        let p = with_rule(false);
        let n = now();
        let ev = evidence("aa");
        assert!(matches!(evaluate(&input(&p, &ev, "/S", &n)), Decision::Auto(a) if a.max_s == 900 && !a.offline));
        // Other arguments, another digest: the server decides.
        assert_eq!(evaluate(&input(&p, &ev, "/S /X", &n)), Decision::Forward);
        assert_eq!(evaluate(&input(&p, &evidence("bb"), "/S", &n)), Decision::Forward);
        // Unsigned, unscanned, key not approved, clock rolled back: no local approval.
        let mut unsigned = evidence("aa");
        unsigned.signature = SignatureEvidence {
            state: "unsigned".into(),
            ..Default::default()
        };
        assert_eq!(evaluate(&input(&p, &unsigned, "/S", &n)), Decision::Forward);
        let mut unscanned = evidence("aa");
        unscanned.scan.result = "unavailable".into();
        assert_eq!(evaluate(&input(&p, &unscanned, "/S", &n)), Decision::Forward);
        let mut i = input(&p, &ev, "/S", &n);
        i.key_approved = false;
        assert_eq!(evaluate(&i), Decision::Forward);
        let mut i = input(&p, &ev, "/S", &n);
        i.rollback = true;
        assert_eq!(evaluate(&i), Decision::Forward);
        // A rule without arguments_exact never approves.
        let mut v = policy_json(10);
        v["auto_rules"] =
            json!([{ "id": "r-2", "kind": "app", "routes": ["managed_launch"], "match": { "sha256": ["aa"] } }]);
        assert_eq!(evaluate(&input(&active(v), &ev, "", &n)), Decision::Forward);
    }

    #[test]
    fn rules_cover_only_the_routes_they_list() {
        let n = now();
        let ev = evidence("aa");
        let rule = |routes: Value| {
            let mut v = policy_json(10);
            v["auto_rules"] = json!([{ "id": "r-1", "kind": "app", "routes": routes,
                "match": { "sha256": ["aa"], "arguments_exact": "/S" } }]);
            active(v)
        };
        assert!(matches!(
            evaluate(&input(&rule(json!(["managed_launch"])), &ev, "/S", &n)),
            Decision::Auto(_)
        ));
        // D29: a rule that lists no routes approves nothing, nor one for another route.
        assert_eq!(evaluate(&input(&rule(json!([])), &ev, "/S", &n)), Decision::Forward);
        assert_eq!(
            evaluate(&input(&rule(json!(["native_uac", "fixed_task"])), &ev, "/S", &n)),
            Decision::Forward
        );
        let mut v = policy_json(10);
        v["auto_rules"] = json!([{ "id": "r-1", "kind": "app",
            "match": { "sha256": ["aa"], "arguments_exact": "/S" } }]);
        assert_eq!(evaluate(&input(&active(v), &ev, "/S", &n)), Decision::Forward);
    }

    #[test]
    fn no_rule_covers_a_native_prompt() {
        let parse = auto_rule;
        let native = |m: Value| parse(json!({ "id": "r-n", "kind": "app", "routes": ["native_uac"], "match": m }));
        // The rerun ruling: automatic rules do not apply to the native route, however exact the rule. A path, a
        // digest, exact arguments, and a signer change nothing.
        for m in [
            json!({ "sha256": ["aa"] }),
            json!({ "sha256": ["aa"], "path": "" }),
            json!({ "sha256": ["aa"], "path": r"C:\Program Files\Tool\tool.exe", "arguments_exact": "/S" }),
        ] {
            let rule = native(m);
            assert!(!rule_covers(&rule, Route::NativeUac));
            assert!(!native_rule_covers(&rule));
            // Listing the route is still required for the others.
            assert!(!rule_covers(&rule, Route::ManagedLaunch));
        }
        let managed = parse(json!({ "id": "r-m", "kind": "app", "routes": ["managed_launch"],
            "match": { "sha256": ["aa"] } }));
        assert!(rule_covers(&managed, Route::ManagedLaunch));
        assert!(!rule_covers(&managed, Route::NativeUac));
        let both = parse(
            json!({ "id": "r-b", "kind": "app", "routes": ["managed_launch", "native_uac"],
            "match": { "sha256": ["aa"], "path": r"C:\Program Files\Tool\tool.exe" } }),
        );
        assert!(rule_covers(&both, Route::ManagedLaunch));
        assert!(!native_rule_covers(&both));
    }

    /// N6 (contract item 64): a rule that names signers approves only when the signature's revocation is `good`;
    /// `offline`, `not_checked`, or no reading sends the request to a technician. A rule on the digest alone does not
    /// depend on revocation. Online and offline approvals apply the same test.
    #[test]
    fn a_signer_rule_approves_only_with_revocation_good() {
        let n = now();
        let signed = |revocation: Option<&str>| {
            let mut ev = evidence("aa");
            ev.signature.revocation = revocation.map(String::from);
            ev
        };
        let digest = signer_subject_sha256(&signed(None)).unwrap();
        let rule = |signer: bool, offline: bool| {
            let mut m = json!({ "sha256": ["aa"], "arguments_exact": "/S" });
            if signer {
                m["signer_subject_sha256"] = json!([digest.clone()]);
            }
            let mut v = policy_json(10);
            v["auto_rules"] = json!([with_bounds(json!({ "id": "r-1", "revision": 2, "kind": "app",
                "routes": ["managed_launch"], "match": m, "offline": offline, "max_s": 900 }))]);
            active(v)
        };
        for offline in [false, true] {
            let p = rule(true, offline);
            let decide = |ev: &Evidence| {
                let mut i = input(&p, ev, "/S", &n);
                i.online = !offline;
                evaluate(&i)
            };
            assert!(
                matches!(decide(&signed(Some("good"))), Decision::Auto(_)),
                "offline {offline}"
            );
            for r in [
                Some("offline"),
                Some("not_checked"),
                Some("revoked"),
                Some("GOOD "),
                None,
            ] {
                assert_eq!(decide(&signed(r)), Decision::Forward, "{r:?}, offline {offline}");
            }
            // A digest-only rule approves whatever the revocation reading.
            let p = rule(false, offline);
            for r in [Some("good"), Some("offline"), Some("not_checked"), None] {
                let ev = signed(r);
                let mut i = input(&p, &ev, "/S", &n);
                i.online = !offline;
                assert!(matches!(evaluate(&i), Decision::Auto(_)), "{r:?}, offline {offline}");
            }
        }
        // `good` alone is not enough: the signature must be trusted.
        let mut untrusted = signed(Some("good"));
        untrusted.signature.state = "untrusted_root".into();
        assert!(!publisher_confirmed(&untrusted));
        assert!(publisher_confirmed(&signed(Some("good"))));
    }

    #[test]
    fn offline_rules_keep_their_bounds() {
        let n = now();
        let ev = evidence("aa");
        let rule = |extra: Value| {
            let mut r = json!({ "id": "r-1", "kind": "app", "routes": ["managed_launch"],
                "match": { "sha256": ["aa"], "arguments_exact": "/S" }, "offline": true, "max_s": 1800 });
            for (k, v) in extra.as_object().unwrap() {
                r[k] = v.clone();
            }
            let mut v = policy_json(10);
            v["auto_rules"] = json!([r]);
            active(v)
        };
        let at = |s: i64| crate::util::rfc3339_unix(n.wall + s);
        let eval = |p: &ActivePolicy, now: &Now, launches: &BTreeMap<String, u32>| {
            let mut i = input(p, &ev, "/S", now);
            i.online = false;
            i.offline_launches = launches;
            evaluate(&i)
        };
        let none = BTreeMap::new();
        let p = rule(json!({ "start_by": at(600), "finish_by": at(1200) }));
        // finish_by caps the lease: 1200 s left, not the rule's 1800.
        let Decision::Auto(a) = eval(&p, &n, &none) else {
            panic!("approved")
        };
        assert_eq!(a.max_s, 1200);
        assert_eq!(a.finish_by.as_ref().map(|d| d.wall), Some(n.wall + 1200));
        // Online, the bounds are the server's business.
        let mut i = input(&p, &ev, "/S", &n);
        i.offline_launches = &none;
        assert!(matches!(evaluate(&i), Decision::Auto(a) if !a.offline && a.finish_by.is_none()));
        // Without either bound, or with one that cannot be read, nothing is approved offline.
        for extra in [
            json!({ "finish_by": at(1200) }),
            json!({ "start_by": at(600) }),
            json!({ "start_by": "soon", "finish_by": at(1200) }),
        ] {
            assert_eq!(eval(&rule(extra.clone()), &n, &none), Decision::Forward, "{extra}");
        }
        // Past start_by: no start, by either clock (a wall clock set back does not reopen it).
        let late = Now {
            wall: n.wall + 600,
            interrupt_ms: n.interrupt_ms + 600_000,
            ..n.clone()
        };
        assert_eq!(eval(&p, &late, &none), Decision::Forward);
        let set_back = Now {
            wall: n.wall - 3600,
            interrupt_ms: n.interrupt_ms + 600_000,
            ..n.clone()
        };
        assert_eq!(eval(&p, &set_back, &none), Decision::Forward);
        // The launch count: 10 by default, per rule and policy revision.
        let mut used = BTreeMap::new();
        used.insert(launch_key("r-1", 10), 9);
        assert!(matches!(eval(&p, &n, &used), Decision::Auto(_)));
        used.insert(launch_key("r-1", 10), DEFAULT_MAX_LAUNCHES);
        assert_eq!(eval(&p, &n, &used), Decision::Forward);
        let mut other = BTreeMap::new();
        other.insert(launch_key("r-1", 9), 50);
        other.insert(launch_key("r-2", 10), 50);
        assert!(matches!(eval(&p, &n, &other), Decision::Auto(_)));
        let one = rule(json!({ "start_by": at(600), "finish_by": at(1200), "max_launches": 1 }));
        let mut used = BTreeMap::new();
        used.insert(launch_key("r-1", 10), 1);
        assert_eq!(eval(&one, &n, &used), Decision::Forward);
        let zero = rule(json!({ "start_by": at(600), "finish_by": at(1200), "max_launches": 0 }));
        assert_eq!(eval(&zero, &n, &none), Decision::Forward);
    }

    #[test]
    fn a_rule_path_narrows_to_that_exact_file() {
        let n = now();
        let mut v = policy_json(10);
        v["auto_rules"] = json!([{ "id": "r-3", "kind": "app", "routes": ["managed_launch"],
            "match": { "sha256": ["aa"], "arguments_exact": "/S", "path": "C:\\Program Files\\Contoso\\setup.exe" } }]);
        let p = active(v);
        let mut ev = evidence("aa");
        ev.path_final = r"c:\PROGRAM FILES\contoso\Setup.exe".into();
        assert!(matches!(evaluate(&input(&p, &ev, "/S", &n)), Decision::Auto(_)));
        for other in [
            r"C:\Program Files\Contoso\setup.exe.bak",
            r"D:\Program Files\Contoso\setup.exe",
            "",
        ] {
            ev.path_final = other.into();
            assert_eq!(evaluate(&input(&p, &ev, "/S", &n)), Decision::Forward, "{other}");
        }
        assert!(!same_rule_path("", ""));
        assert!(!same_rule_path(r"C:\*\setup.exe", r"C:\x\setup.exe"));
    }

    #[test]
    fn offline_needs_an_offline_rule_fresh_policy_and_no_vm() {
        let n = now();
        let ev = evidence("aa");
        let online_only = with_rule(false);
        let mut i = input(&online_only, &ev, "/S", &n);
        i.online = false;
        assert_eq!(evaluate(&i), Decision::Forward);
        let offline = with_rule(true);
        let mut i = input(&offline, &ev, "/S", &n);
        i.online = false;
        assert!(matches!(evaluate(&i), Decision::Auto(a) if a.offline && a.max_s == 900));
        i.is_vm = true;
        assert_eq!(evaluate(&i), Decision::Forward);
        // Stale policy: a day and a bit since issue, by interrupt time even though the wall clock was set back.
        let later = Now {
            wall: n.wall - 3600,
            interrupt_ms: n.interrupt_ms + 90_000_000,
            boot_id: n.boot_id.clone(),
        };
        let mut i = input(&offline, &ev, "/S", &later);
        i.online = false;
        assert_eq!(evaluate(&i), Decision::Forward);
    }

    #[test]
    fn denials_come_first() {
        let n = now();
        let mut v = policy_json(10);
        v["hard_denies"] =
            json!([{ "id": "bl-1", "match": { "original_filename": ["SETUP.EXE"] }, "user_message": "No.\nReally" }]);
        v["auto_rules"] = json!([{ "id": "r-1", "kind": "app", "routes": ["managed_launch"],
            "match": { "sha256": ["aa"], "arguments_exact": "" } }]);
        let p = active(v);
        let ev = evidence("aa");
        match evaluate(&input(&p, &ev, "", &n)) {
            Decision::Deny { code, rule_id, message } => {
                assert_eq!(code, ReasonCode::PolicyDenied);
                assert_eq!(rule_id.as_deref(), Some("bl-1"));
                assert_eq!(message, "No.Really");
            }
            other => panic!("{other:?}"),
        }
        let mut halted = policy_json(10);
        halted["halt"] = json!(true);
        assert!(matches!(
            evaluate(&input(&active(halted), &ev, "", &n)),
            Decision::Deny {
                code: ReasonCode::Halted,
                ..
            }
        ));
        let plain = active(policy_json(10));
        let mut i = input(&plain, &ev, "", &n);
        i.control_halt = true;
        assert!(matches!(
            evaluate(&i),
            Decision::Deny {
                code: ReasonCode::Halted,
                ..
            }
        ));
        let mut bad = evidence("aa");
        bad.scan.result = "detected".into();
        assert!(matches!(
            evaluate(&input(&plain, &bad, "", &n)),
            Decision::Deny {
                code: ReasonCode::MalwareDetected,
                ..
            }
        ));
        let mut strict = policy_json(10);
        strict["guardrails"]["require_strict_descendants"] = json!(true);
        assert!(matches!(
            evaluate(&input(&active(strict), &ev, "", &n)),
            Decision::Deny {
                code: ReasonCode::EnforcementUnavailable,
                ..
            }
        ));
        let mut scan_req = policy_json(10);
        scan_req["guardrails"]["require_scan"] = json!(true);
        scan_req["guardrails"]["deny_on_scan_unavailable"] = json!(true);
        let mut unscanned = evidence("aa");
        unscanned.scan.result = "timeout".into();
        assert!(matches!(
            evaluate(&input(&active(scan_req.clone()), &unscanned, "", &n)),
            Decision::Deny {
                code: ReasonCode::ScanUnavailable,
                ..
            }
        ));
        // D28: a clean result that names other content, or names nothing, counts as not scanned.
        let refused = |ev: &Evidence, identity| {
            let p = active(scan_req.clone());
            let mut i = input(&p, ev, "", &n);
            i.scan_identity = identity;
            matches!(
                evaluate(&i),
                Decision::Deny {
                    code: ReasonCode::ScanUnavailable,
                    ..
                }
            )
        };
        let mut elsewhere = evidence("aa");
        elsewhere.scan.sha256 = Some("bb".into());
        assert!(refused(&elsewhere, None));
        let mut unbound = evidence("aa");
        unbound.scan.sha256 = None;
        assert!(refused(&unbound, None));
        // Bound to this content: counts, and with the launch file's identity only when it names that file.
        let launch = crate::evidence::FileIdentity {
            volume_serial: 7,
            file_id: [1; 16],
        };
        let mut bound = evidence("aa");
        bound.scan.sha256 = Some("AA".into());
        assert!(!refused(&bound, None));
        assert!(
            refused(&bound, Some(launch)),
            "a bound scan that names no file is not about the launch file"
        );
        bound.scan.file_id = Some(crate::evidence::file_id_wire(launch));
        assert!(!refused(&bound, Some(launch)));
        let other = crate::evidence::FileIdentity {
            volume_serial: 7,
            file_id: [2; 16],
        };
        assert!(
            refused(&bound, Some(other)),
            "a scan of another file is not about the launch file"
        );
    }

    #[test]
    fn an_empty_deny_match_denies_nothing() {
        let d = HardDeny {
            id: "x".into(),
            revision: 1,
            matches: Match::default(),
            category: String::new(),
            user_message: String::new(),
        };
        assert!(!deny_matches(&d.matches, Some(&evidence("aa")), "", None));
    }

    /// Contract item 77: a restricting rule that names a signer matches the signer subject whenever the signature
    /// carries one, whatever its state and revocation; only a signature with no subject (`unsigned`, `error`) names
    /// nobody. A rule that can approve still matches only a trusted signature (and needs `good`, N6).
    #[test]
    fn a_deny_by_signer_matches_whatever_the_signature_state_and_revocation() {
        let signed = |state: &str, revocation: Option<&str>| {
            let mut ev = evidence("aa");
            ev.signature.state = state.into();
            ev.signature.revocation = revocation.map(String::from);
            ev
        };
        let digest = restricting_signer_sha256(&evidence("aa")).unwrap();
        let m = Match {
            signer_subject_sha256: vec![digest.clone()],
            ..Default::default()
        };
        for state in ["trusted", "untrusted_root", "invalid", "error"] {
            for revocation in [
                Some("good"),
                Some("revoked"),
                Some("offline"),
                Some("not_checked"),
                Some("unknown"),
                None,
            ] {
                let ev = signed(state, revocation);
                assert!(deny_matches(&m, Some(&ev), "", None), "{state}, {revocation:?}");
            }
        }
        // No subject names nobody: unsigned, or an error that found no signer.
        for state in ["unsigned", "error"] {
            let mut ev = signed(state, None);
            ev.signature.subject = None;
            assert!(!deny_matches(&m, Some(&ev), "", None), "{state}");
            ev.signature.subject = Some(String::new());
            assert!(!deny_matches(&m, Some(&ev), "", None), "{state}, empty subject");
        }
        // Another signer is not this one.
        let mut other = signed("invalid", Some("revoked"));
        other.signature.subject = Some("CN=Fabrikam".into());
        assert!(!deny_matches(&m, Some(&other), "", None));
        // The approving side is unchanged: trusted only.
        assert_eq!(signer_subject_sha256(&evidence("aa")), Some(digest));
        for state in ["untrusted_root", "invalid", "error"] {
            assert_eq!(signer_subject_sha256(&signed(state, Some("good"))), None, "{state}");
        }
    }

    /// Item 77 through `evaluate`: a hard deny by signer denies a file whose certificate was revoked, whose root is
    /// not trusted, or whose revocation could not be read, before any rule could approve it.
    #[test]
    fn a_hard_deny_by_signer_denies_revoked_untrusted_and_offline_signatures() {
        let n = now();
        let digest = restricting_signer_sha256(&evidence("aa")).unwrap();
        let mut v = policy_json(10);
        v["hard_denies"] = json!([{ "id": "bl-signer", "match": { "signer_subject_sha256": [digest] } }]);
        v["auto_rules"] = json!([with_bounds(json!({ "id": "r-1", "revision": 2, "kind": "app",
            "routes": ["managed_launch"],
            "match": { "sha256": ["aa"], "arguments_exact": "/S" }, "offline": false, "max_s": 900 }))]);
        let p = active(v);
        for (state, revocation) in [
            ("invalid", Some("revoked")),
            ("untrusted_root", Some("good")),
            ("untrusted_root", None),
            ("trusted", Some("offline")),
            ("trusted", Some("good")),
        ] {
            let mut ev = evidence("aa");
            ev.signature.state = state.into();
            ev.signature.revocation = revocation.map(String::from);
            assert!(
                matches!(
                    evaluate(&input(&p, &ev, "/S", &n)),
                    Decision::Deny { code: ReasonCode::PolicyDenied, rule_id: Some(ref id), .. } if id == "bl-signer"
                ),
                "{state}, {revocation:?}"
            );
        }
        // An unsigned copy of the same digest names no signer, so the signer deny does not catch it (what happens to it
        // is the unsigned guardrail's business), and a trusted file of another signer is approved by the digest rule.
        let mut unsigned = evidence("aa");
        unsigned.signature.state = "unsigned".into();
        unsigned.signature.subject = None;
        assert!(!matches!(
            evaluate(&input(&p, &unsigned, "/S", &n)),
            Decision::Deny { rule_id: Some(ref id), .. } if id == "bl-signer"
        ));
        let mut other = evidence("aa");
        other.signature.subject = Some("CN=Fabrikam".into());
        other.signature.revocation = Some("good".into());
        assert!(matches!(evaluate(&input(&p, &other, "/S", &n)), Decision::Auto(_)));
    }

    #[test]
    fn no_policy_means_no_local_work() {
        let n = now();
        let ev = evidence("aa");
        let p = with_rule(true);
        let mut i = input(&p, &ev, "/S", &n);
        i.policy = None;
        assert!(matches!(
            evaluate(&i),
            Decision::Deny {
                code: ReasonCode::ConnectivityRequired,
                ..
            }
        ));
    }

    #[test]
    fn catalog_tasks() {
        let n = now();
        let mut v = policy_json(10);
        v["catalog"] = json!([
            { "item_id": "c-1", "kind": "task", "title": "Spooler", "adapter": "print.restart_spooler", "auto": true },
            { "item_id": "c-2", "kind": "task", "title": "DNS", "adapter": "network.flush_dns", "auto": false },
        ]);
        v["auto_rules"] = json!([with_bounds(
            json!({ "id": "r-t", "kind": "task", "routes": ["fixed_task"],
            "match": { "item_id": ["c-2"] }, "offline": true })
        )]);
        let p = active(v);
        let mk_on = |item_id: &str, online: bool, route_off: bool| {
            let item = catalog_item(&p.policy, item_id).unwrap().clone();
            let i = EvalInput {
                policy: Some(&p),
                control_halt: false,
                key_approved: true,
                online,
                is_vm: false,
                rollback: false,
                kind: EvalKind::Task,
                route_off,
                evidence: None,
                scan_identity: None,
                arguments: "",
                item: Some(&item),
                now: &n,
                arguments_altered: false,
                technician_only: false,
                convenience: None,
                offline_launches: &NO_LAUNCHES,
            };
            evaluate(&i)
        };
        let mk = |item_id: &str, online: bool| mk_on(item_id, online, false);
        // D21: `auto` on a catalog item approves nothing by itself.
        assert_eq!(mk("c-1", true), Decision::Forward);
        assert_eq!(mk("c-1", false), Decision::Forward);
        assert!(matches!(mk("c-2", true), Decision::Auto(a) if a.rule_id == "r-t" && !a.offline));
        assert!(matches!(mk("c-2", false), Decision::Auto(a) if a.rule_id == "r-t" && a.offline));
        // W3D-M1: `fixed_task` off by an override: the same rule approves nothing, online or offline.
        for online in [true, false] {
            assert!(matches!(
                mk_on("c-2", online, true),
                Decision::Deny {
                    code: ReasonCode::UnsupportedRoute,
                    ..
                }
            ));
        }
    }

    #[test]
    fn a_route_turned_off_stops_the_brokers_own_approvals() {
        // W3D-M1: `managed_launch` off by a bundle override (or not certified): an automatic rule, online or
        // offline, and the Technician Mode convenience setting approve nothing; the request is refused.
        let n = now();
        let ev = evidence("aa");
        let p = with_rule(true);
        for online in [true, false] {
            let mut i = input(&p, &ev, "/S", &n);
            i.online = online;
            assert!(matches!(evaluate(&i), Decision::Auto(_)), "online: {online}");
            i.route_off = true;
            assert!(
                matches!(
                    evaluate(&i),
                    Decision::Deny {
                        code: ReasonCode::UnsupportedRoute,
                        ..
                    }
                ),
                "online: {online}"
            );
        }
        let plain = active(policy_json(10));
        let mut i = input(&plain, &ev, "", &n);
        i.convenience = Some(Convenience {
            lease_id: "L".into(),
            max_s: 600,
        });
        i.route_off = true;
        assert!(matches!(
            evaluate(&i),
            Decision::Deny {
                code: ReasonCode::UnsupportedRoute,
                ..
            }
        ));
    }

    #[test]
    fn hidden_or_shortened_arguments_are_never_approved_automatically() {
        let p = with_rule(false);
        let n = now();
        let ev = evidence("aa");
        let mut i = input(&p, &ev, "/S", &n);
        i.arguments_altered = true;
        assert_eq!(evaluate(&i), Decision::Forward);
    }

    #[test]
    fn convenience_applies_guardrails_and_only_to_palette_launches() {
        let plain = active(policy_json(10));
        let n = now();
        let ev = evidence("bb");
        let conv = Some(Convenience {
            lease_id: "L".into(),
            max_s: 600,
        });
        let mut i = input(&plain, &ev, "", &n);
        i.kind = EvalKind::TechmodeLaunch;
        i.convenience = conv.clone();
        assert!(matches!(evaluate(&i), Decision::Auto(a) if a.rule_id == "techmode:L" && a.max_s == 600));
        // Unsigned or unscanned: not without a technician.
        let mut unsigned = evidence("bb");
        unsigned.signature.state = "unsigned".into();
        let mut i = input(&plain, &unsigned, "", &n);
        i.kind = EvalKind::TechmodeLaunch;
        i.convenience = conv.clone();
        assert_eq!(evaluate(&i), Decision::Forward);
        let mut unscanned = evidence("bb");
        unscanned.scan.result = "error".into();
        let mut i = input(&plain, &unscanned, "", &n);
        i.kind = EvalKind::TechmodeLaunch;
        i.convenience = conv.clone();
        assert_eq!(evaluate(&i), Decision::Forward);
        // Denials still win.
        let mut bad = evidence("bb");
        bad.scan.result = "detected".into();
        let mut i = input(&plain, &bad, "", &n);
        i.kind = EvalKind::TechmodeLaunch;
        i.convenience = conv.clone();
        assert!(matches!(evaluate(&i), Decision::Deny { .. }));
        // Without the convenience setting the technician confirms.
        let mut i = input(&plain, &ev, "", &n);
        i.kind = EvalKind::TechmodeLaunch;
        assert_eq!(evaluate(&i), Decision::Forward);
        let _ = conv;
    }

    /// Decision 84 (W3V9-L2): while a newer authentic bundle stands refused, the broker approves nothing on its own
    /// under the one in force, by rule or by Technician Mode's convenience setting; denials still apply.
    #[test]
    fn a_refused_newer_bundle_stops_the_brokers_own_approvals() {
        let n = now();
        let ev = evidence("aa");
        let mut p = with_rule(false);
        assert!(matches!(evaluate(&input(&p, &ev, "/S", &n)), Decision::Auto(_)));
        p.newer_refused = Some(RefusedBundle {
            revision: 11,
            status: "malformed".into(),
        });
        assert_eq!(evaluate(&input(&p, &ev, "/S", &n)), Decision::Forward);
        let mut i = input(&p, &ev, "", &n);
        i.kind = EvalKind::TechmodeLaunch;
        i.convenience = Some(Convenience {
            lease_id: "L".into(),
            max_s: 600,
        });
        assert_eq!(evaluate(&i), Decision::Forward);
        let mut v = policy_json(10);
        v["hard_denies"] = json!([{ "id": "bl-1", "match": { "sha256": ["aa"] } }]);
        let mut denied = active(v);
        denied.newer_refused = p.newer_refused.clone();
        assert!(matches!(
            evaluate(&input(&denied, &ev, "/S", &n)),
            Decision::Deny { .. }
        ));
    }

    /// Decision 84: a refused bundle counts only when it is authentic and meant for this broker; its revision is read
    /// even when the typed parse refuses it.
    #[test]
    fn a_refused_bundle_counts_only_when_authentic_and_ours() {
        let (pk, gk) = (keypair(), keypair());
        let pins = pins_for(&pk, &gk, "broker");
        let mut broken = policy_json(20);
        broken.as_object_mut().unwrap().remove("hard_denies");
        let signed = sign_policy(&pk, &broken);
        assert_eq!(
            verify(&signed, Some(&pins), "broker", Some(42), None, (0, None), &now()).err(),
            Some(PolicyReject::Malformed)
        );
        assert_eq!(authentic_revision(&signed, Some(&pins), "broker", Some(42)), Some(20));
        assert_eq!(authentic_revision(&signed, Some(&pins), "broker", None), Some(20));
        assert_eq!(authentic_revision(&signed, Some(&pins), "other", Some(42)), None);
        assert_eq!(authentic_revision(&signed, Some(&pins), "broker", Some(43)), None);
        assert_eq!(authentic_revision(&signed, None, "broker", Some(42)), None);
        let forged = sign_policy(&keypair(), &broken);
        assert_eq!(authentic_revision(&forged, Some(&pins), "broker", Some(42)), None);
        let mut no_revision = broken.clone();
        no_revision["revision"] = json!("20");
        assert_eq!(
            authentic_revision(&sign_policy(&pk, &no_revision), Some(&pins), "broker", Some(42)),
            None
        );
    }

    /// Catalog task c-2 with one automatic rule for it, of `kind` and listing `routes` (decision 87).
    pub fn task_rule_policy(kind: &str, routes: Value) -> ActivePolicy {
        let mut v = policy_json(10);
        v["catalog"] = json!([
            { "item_id": "c-2", "kind": "task", "title": "DNS", "adapter": "network.flush_dns", "auto": false },
        ]);
        v["auto_rules"] = json!([with_bounds(
            json!({ "id": format!("r-{kind}"), "kind": kind, "routes": routes,
            "match": { "item_id": ["c-2"] }, "offline": false })
        )]);
        active(v)
    }

    /// The local decision for catalog task c-2, evaluated as `kind`, online (decision 87).
    pub fn evaluate_task(p: &ActivePolicy, kind: EvalKind, n: &Now) -> Decision {
        let item = catalog_item(&p.policy, "c-2");
        evaluate(&EvalInput {
            policy: Some(p),
            control_halt: false,
            key_approved: true,
            online: true,
            is_vm: false,
            rollback: false,
            kind,
            route_off: false,
            evidence: None,
            scan_identity: None,
            arguments: "",
            item,
            now: n,
            arguments_altered: false,
            technician_only: false,
            convenience: None,
            offline_launches: &NO_LAUNCHES,
        })
    }

    /// Decision 87 (W3V10-L1): a task started from the palette is covered only by a `techmode_launch` rule, as on
    /// the server, and a `task` rule covers only the task started from the catalog.
    #[test]
    fn a_palette_task_is_covered_only_by_techmode_launch_rules() {
        let n = now();
        let task = task_rule_policy("task", json!(["fixed_task"]));
        assert!(matches!(evaluate_task(&task, EvalKind::Task, &n), Decision::Auto(a) if a.rule_id == "r-task"));
        assert_eq!(evaluate_task(&task, EvalKind::TechmodeTask, &n), Decision::Forward);
        let palette = task_rule_policy("techmode_launch", json!(["fixed_task"]));
        assert!(matches!(
            evaluate_task(&palette, EvalKind::TechmodeTask, &n),
            Decision::Auto(a) if a.rule_id == "r-techmode_launch"
        ));
        assert_eq!(evaluate_task(&palette, EvalKind::Task, &n), Decision::Forward);
        // It runs as the fixed task: a `techmode_launch` rule that lists only the managed launch does not cover it.
        let managed = task_rule_policy("techmode_launch", json!(["managed_launch"]));
        assert_eq!(evaluate_task(&managed, EvalKind::TechmodeTask, &n), Decision::Forward);
    }

    #[test]
    fn rule_kinds_match_exactly() {
        let n = now();
        let ev = evidence("aa");
        // An `app` rule approves an application launch and not the same program started from the palette.
        let app = with_rule(false);
        assert!(matches!(evaluate(&input(&app, &ev, "/S", &n)), Decision::Auto(_)));
        let mut i = input(&app, &ev, "/S", &n);
        i.kind = EvalKind::TechmodeLaunch;
        assert_eq!(evaluate(&i), Decision::Forward);
        // A `techmode_launch` rule approves the palette launch and not the plain application launch.
        let mut v = policy_json(10);
        v["auto_rules"] = json!([with_bounds(
            json!({ "id": "r-t", "revision": 2, "kind": "techmode_launch",
            "routes": ["managed_launch"],
            "match": { "sha256": ["aa"], "arguments_exact": "/S" }, "offline": false, "max_s": 900 })
        )]);
        let palette = active(v);
        let mut i = input(&palette, &ev, "/S", &n);
        i.kind = EvalKind::TechmodeLaunch;
        assert!(matches!(evaluate(&i), Decision::Auto(a) if a.rule_id == "r-t"));
        assert_eq!(evaluate(&input(&palette, &ev, "/S", &n)), Decision::Forward);
    }

    #[test]
    fn automatic_rules_run_in_the_program_folder_unless_they_name_one() {
        let n = now();
        let p = with_rule(false);
        let mut ev = evidence("aa");
        assert!(matches!(evaluate(&input(&p, &ev, "/S", &n)), Decision::Auto(_)));
        ev.working_dir = Some(r"C:\Tools".into());
        assert_eq!(evaluate(&input(&p, &ev, "/S", &n)), Decision::Forward);
        let mut v = policy_json(10);
        v["auto_rules"] = json!([{ "id": "r-1", "kind": "app", "routes": ["managed_launch"], "working_dir": "C:\\Tools",
            "match": { "sha256": ["aa"], "arguments_exact": "/S" } }]);
        let named = active(v);
        assert!(matches!(evaluate(&input(&named, &ev, "/S", &n)), Decision::Auto(_)));
    }

    #[test]
    fn unpinned_app_items_never_run_without_a_technician() {
        let n = now();
        let p = with_rule(false);
        let ev = evidence("aa");
        let mut i = input(&p, &ev, "/S", &n);
        i.technician_only = true;
        assert_eq!(evaluate(&i), Decision::Forward);
        i.kind = EvalKind::TechmodeLaunch;
        i.convenience = Some(Convenience {
            lease_id: "L".into(),
            max_s: 60,
        });
        assert_eq!(evaluate(&i), Decision::Forward);
        let item = |allowed: serde_json::Value| CatalogItem {
            item_id: "c".into(),
            kind: "app".into(),
            title: "t".into(),
            description: String::new(),
            adapter: None,
            allowed,
            auto: false,
            techmode_only: false,
            route: None,
        };
        assert!(unpinned_app(&item(json!({"path": r"C:\x.exe"}))));
        assert!(!unpinned_app(&item(
            json!({"path": r"C:\x.exe", "sha256": "a".repeat(64)})
        )));
    }

    #[test]
    fn rules_past_until_never_approve() {
        let n = now();
        let ev = evidence("aa");
        let rule = |until: &str| {
            let mut v = policy_json(10);
            v["auto_rules"] = json!([{ "id": "r-1", "kind": "app", "routes": ["managed_launch"], "until": until,
                "match": { "sha256": ["aa"], "arguments_exact": "/S" } }]);
            active(v)
        };
        let future = rule(&crate::util::rfc3339_unix(n.wall + 3600));
        assert!(matches!(evaluate(&input(&future, &ev, "/S", &n)), Decision::Auto(_)));
        let past = rule(&crate::util::rfc3339_unix(n.wall - 1));
        assert_eq!(evaluate(&input(&past, &ev, "/S", &n)), Decision::Forward);
        // Two hours of interrupt time later with the wall clock set back: expired all the same.
        let later = Now {
            wall: n.wall - 60,
            interrupt_ms: n.interrupt_ms + 7_200_000,
            boot_id: n.boot_id.clone(),
        };
        assert_eq!(evaluate(&input(&future, &ev, "/S", &later)), Decision::Forward);
        let bad = rule("next week");
        assert_eq!(evaluate(&input(&bad, &ev, "/S", &n)), Decision::Forward);
    }

    #[test]
    fn categories_follow_kind_and_adapter() {
        let item = |kind: &str, adapter: Option<&str>| CatalogItem {
            item_id: "c".into(),
            kind: kind.into(),
            title: "t".into(),
            description: String::new(),
            adapter: adapter.map(String::from),
            allowed: json!({}),
            auto: false,
            techmode_only: false,
            route: None,
        };
        assert_eq!(category_of(&item("app", None)), "applications");
        assert_eq!(category_of(&item("task", Some("software.install"))), "software");
        assert_eq!(category_of(&item("task", Some("network.set_dns"))), "settings");
        assert_eq!(category_of(&item("task", Some("diagnostics.collect"))), "diagnostics");
        for a in [
            "service.restart",
            "print.restart_spooler",
            "print.clear_queue",
            "network.flush_dns",
            "network.renew_dhcp",
        ] {
            assert_eq!(category_of(&item("task", Some(a))), "tasks");
        }
    }
}
