//! Contract 2 relay bodies (`docs/jit-admin.md` sections 4.3, 4.4, 11 and 12; samples in `docs/jit-samples/`).
//!
//! The bodies the parent module does not hold. Some are not sent or read yet, hence the `allow` below. Every field
//! is always written (null when absent), as in the samples.
//! Down bodies are unsigned: they can only report, acknowledge, or end something; only a signed grant grants.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;

use kajigger_jit_common::elevate::TilePhase;
use kajigger_jit_common::states::{
    AttemptEnd, AttemptState, AutoRules, ClassReason, Continuation, DecisionState, DisposalState, EvidenceClass,
    ExchangeState, GrantFate, Identity, LeaseState, ObservationLevel, PromptKind, Route, RouteState, WorkloadState,
};
use kajigger_jit_common::ui::ReasonCode;

use super::{ArgumentsEvidence, Evidence, Requester, Technician};

// ------------------------------------------------------------------ down (server to broker)

/// `decision` (contract 2, D23): what the server decided on a request. Unsigned, so it authorizes nothing: the
/// broker uses it to show "approved, Run now" and to know which slot a Run now attempt names. A grant still needs
/// a signed, attempt-bound `grant`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Decision {
    pub local_id: String,
    pub request_id: i64,
    pub decision_id: i64,
    pub state: DecisionState,
    pub route: Route,
    pub approved_at: Option<String>,
    /// The last moment Run now can start an attempt against this decision.
    pub redeem_until: Option<String>,
    pub slot_id: Option<String>,
    /// `technician | rule | system`
    pub actor: String,
    pub approver: Option<Technician>,
    pub limits: DecisionLimits,
    pub reason_code: Option<ReasonCode>,
    pub user_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecisionLimits {
    pub execution_seconds: u64,
    pub child_policy: String,
    /// Whether the route can enforce `child_policy` on this device (false: observed and reported only).
    pub child_policy_enforced: bool,
    pub max_launches: u32,
}

/// `launch_intent` (contract 2, gap 40): a technician picked a catalog item inside an open Technician Mode lease.
/// The server already recorded the launch as a request with a decision; the broker measures the item and answers
/// with an `attempt` carrying `intent_id` and these IDs. The item starts only on the attempt-bound grant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LaunchIntent {
    pub intent_id: String,
    /// The launch's request, minted by the server (a UUID).
    pub local_id: String,
    pub request_id: i64,
    pub decision_id: i64,
    pub slot_id: String,
    pub lease_id: String,
    pub item_id: String,
    pub params: Option<Value>,
    pub technician: Technician,
    pub requested_at: String,
    pub expires_at: String,
}

/// `grant_query` (contract 2, D23): the server asks for a grant's fate. The broker answers with `grant_state`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantQuery {
    pub grant_id: String,
    pub attempt_id: Option<String>,
    pub slot_id: Option<String>,
}

/// `attempt_state` (contract 2, D23): the server moved an attempt to an end state. It can only end an attempt;
/// it can never make one ready, so `ready` or `released` does not parse.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttemptStateBody {
    pub attempt_id: String,
    pub local_id: String,
    pub state: AttemptEnd,
    pub reason_code: Option<ReasonCode>,
    pub message: Option<String>,
}

// ------------------------------------------------------------------ up (broker to server)

/// `register`, contract 2 (section 4.3, D31). `proto` 2 says the broker speaks contract 2; the server answers an
/// older broker with `update_required` and nothing else.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegisterBody {
    pub public_key: String,
    pub broker_version: String,
    pub proto: u32,
    pub os: OsFacts,
    pub capabilities: Capabilities,
    pub pins: Option<PinIds>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OsFacts {
    pub build: String,
    /// `workstation | server | domain_controller`
    pub product_type: String,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinIds {
    pub policy_key_id: String,
    pub grant_key_id: String,
}

/// The capability report v2 (D26, section 12): facts the broker detected, and the state of each route on this
/// device. The server decides what it offers from this report and the certification table; the broker refuses
/// a route it reports as anything but `certified` (or `handoff` for the fallback).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Capabilities {
    pub v: u32,
    /// The certification table revision the broker matched against (`docs/jit-capability-matrix.md`).
    pub matrix_rev: String,
    pub os: CapOs,
    pub security: SecurityFacts,
    pub providers: Providers,
    pub routes: RouteReports,
    pub surfaces: Vec<SurfaceRow>,
    pub is_vm: bool,
    pub offline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapOs {
    pub build: String,
    pub feature_release: Option<String>,
    pub product_type: String,
    pub arch: String,
}

/// Security configuration as detected. `null` means the broker could not tell.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityFacts {
    pub admin_protection: bool,
    pub uac: UacFacts,
    /// `off | audit | enforced | unknown`
    pub app_control: String,
    /// `off | audit | enforced | unknown`
    pub applocker: String,
    pub credential_guard: Option<bool>,
    pub lsa_protection: Option<bool>,
    pub hvci: Option<bool>,
    /// `workgroup | domain | entra | hybrid | unknown`
    pub join: String,
    pub credential_providers: CredentialProviderFacts,
    pub logon_rights: LogonRightFacts,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UacFacts {
    pub enabled: bool,
    /// The standard-user prompt behavior: `credential | credential_secure | deny | unknown`.
    pub user_prompt: String,
    pub secure_desktop: bool,
    pub enumerate_admins: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialProviderFacts {
    /// Credential providers registered by anything other than Windows and this module.
    pub third_party: u32,
    /// How many of `third_party` are not validly signed or can be changed by someone other than an administrator. The
    /// native route is off while there is one, whatever the policy says. Absent in reports of older brokers.
    #[serde(default)]
    pub unverified: u32,
    /// Credential provider filters registered.
    pub filters: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogonRightFacts {
    /// Whether a temporary account may sign in interactively: `allowed | denied | unknown`.
    pub temp_account_interactive: String,
    pub smartcard_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Providers {
    pub scan: ScanProvider,
    pub enforcement: EnforcementProvider,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanProvider {
    /// `defender | none`
    pub engine: String,
    pub on_demand: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnforcementProvider {
    /// `baseline | strict`
    pub profile: String,
    pub rev: u32,
    pub strict: bool,
}

/// One entry per route (D22). A contract 2 broker reports all four.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteReports {
    pub fixed_task: RouteReport,
    pub managed_launch: RouteReport,
    pub native_uac: RouteReport,
    pub technician_login: RouteReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteReport {
    pub state: RouteState,
    pub adapter_rev: u32,
    /// Why the state is not `certified`: a route reason from `docs/jit-admin.md` section 12.1, such as `os_build`.
    pub reason: Option<String>,
    pub identity: Identity,
    /// Native route only: what the broker can read from the prompt.
    pub observation: Option<ObservationLevel>,
    /// Native route only: how the program continues after release.
    pub continuation: Option<Continuation>,
    /// Native route only: whether automatic rules may approve a prompt here (D28). `off` until the matrix row
    /// records reruns R1 and R2.
    pub auto_rules: Option<AutoRules>,
    /// Native route only, where it is `certified`: whether the end-to-end lab ran the acceptance tests on this Windows
    /// feature release. The portal says so wherever this is not true. Null elsewhere.
    pub acceptance_tested: Option<bool>,
}

/// One row of the surface table (section 12): how a way of asking for administrator rights is handled here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SurfaceRow {
    pub surface: String,
    pub route: Option<Route>,
    /// `explicit | prompt_only | no`
    pub detected: String,
    /// `file | observed | none`
    pub evidence: String,
    pub exact_binding: bool,
    pub broker_launch: bool,
    pub native_continuation: bool,
    pub execution_prevention: bool,
    pub closure_verified: bool,
    /// What the user is offered instead: a route name, or `technician`.
    pub alternative: Option<String>,
}

/// `request`, contract 2 (section 4.3). Carries the route and manifest v2 digest; a native request carries the
/// prompt it came from instead of file evidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestBody {
    pub local_id: String,
    pub requester: Requester,
    /// `app | task | techmode_launch` (a native request is `app`, route `native_uac`)
    pub kind: String,
    pub route: Route,
    pub manifest_version: u32,
    /// The broker computes it (D24); the server stores it and never recomputes it.
    pub manifest_digest: String,
    /// The file the broker opened and checked. On the native route it is present whenever the broker opened the
    /// file, whatever the evidence class, so hard denies, the blocklist and the scan apply (D28); null when no file
    /// was opened.
    pub evidence: Option<Evidence>,
    pub reason: String,
    pub ticket: Option<String>,
    pub item_id: Option<String>,
    pub params: Option<Value>,
    pub local_decision: Option<LocalDecision>,
    pub attempts: u32,
    pub native: Option<NativeRequest>,
    /// Fallback only (section 11.9): the hand-off attempt this request came from.
    pub handoff_attempt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalDecision {
    /// `approve | deny`
    pub action: String,
    pub rule_id: Option<String>,
    pub rule_revision: Option<i64>,
}

/// The native part of a request (D27, D28).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeRequest {
    pub attempt_id: String,
    pub prompt_id: String,
    pub evidence_class: EvidenceClass,
    /// Why the class is below `identified`, for the approver. Null for `identified`.
    pub class_reason: Option<ClassReason>,
    pub observation: Observation,
    pub host: HostFacts,
    /// How the requester was decided: `session_user` (the prompt's session user; the initiator is not known).
    pub requester_basis: String,
    /// The process that asked for elevation, when known; `unknown` otherwise.
    pub initiator: String,
    /// The user's Yes sent this request (`submit`); false when the broker sent it early under `allowed`. The server
    /// offers automatic continuation (`grant.native.continuation: auto`) only when it is true (section 11.4).
    pub sent_by_user: bool,
}

/// What the observer read from the prompt (D28). Text from the prompt is untrusted and shown as read.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Observation {
    pub read_at: String,
    /// `uia`
    pub reader: String,
    /// What the prompt asks for. It decides who may approve (section 11.3).
    pub kind: PromptKind,
    /// For a Windows Installer package, the package path the prompt names.
    pub program_name: Option<String>,
    pub publisher: Option<String>,
    pub publisher_verified: Option<bool>,
    pub origin: Option<String>,
    pub path: Option<String>,
    /// The command line after the program, in the shape of [`super::ArgumentsEvidence`] (`exact`, `display`, `redacted`, `truncated`). Null
    /// when the prompt did not show one, which never equals an empty command line. A cut or unparsed command line
    /// makes the prompt `displayed` at best.
    pub arguments: Option<ArgumentsEvidence>,
    /// COM elevation only: the class ID the prompt shows.
    pub clsid: Option<String>,
    /// The observer opened the prompt's own "Show more details" to read the path (U4, section 11.3).
    #[serde(default)]
    pub details_opened: bool,
}

/// Facts about the process that hosts the prompt, as the broker verified them (D27).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostFacts {
    pub image: String,
    pub pid: u32,
    pub created_at: String,
    pub session_id: u32,
    pub user_sid: String,
    /// `system | high | medium | low | untrusted`
    pub integrity: String,
    pub signer: Option<String>,
    pub parent_image: Option<String>,
    pub parent_service: Option<String>,
    /// Whether every fact matched the expected `consent.exe` (D27). The broker releases nothing otherwise.
    pub verified: bool,
}

/// `attempt` (D23): Run now, a launch intent, or a fresh native prompt asks for one attempt-bound grant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Attempt {
    pub attempt_id: String,
    pub local_id: String,
    pub request_id: i64,
    pub decision_id: i64,
    pub slot_id: String,
    pub route: Route,
    pub manifest_version: u32,
    /// Must equal the decision's digest; a fresh native attempt needs the same digest (D24). An attempt that answers
    /// a `launch_intent` reports what the broker measured, which the grant then binds.
    pub manifest_digest: String,
    pub requester: Requester,
    pub state: AttemptState,
    pub created_at: String,
    pub expires_at: String,
    /// Set when a `launch_intent` started this attempt.
    pub intent_id: Option<String>,
    pub native: Option<AttemptNative>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttemptNative {
    pub prompt_id: String,
    pub evidence_class: EvidenceClass,
    pub host: HostFacts,
}

/// `attempt_update` (D23).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttemptUpdate {
    pub attempt_id: String,
    pub local_id: String,
    pub state: AttemptState,
    pub reason_code: Option<ReasonCode>,
    pub message: Option<String>,
    pub grant_id: Option<String>,
    pub lease_id: Option<String>,
    pub at: String,
}

/// `grant_state` (D23): consumed or void, journaled before it is sent. The server frees the slot on it, and only
/// on it; with no answer the decision ends `execution_unconfirmed`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GrantStateBody {
    pub grant_id: String,
    pub attempt_id: Option<String>,
    pub slot_id: Option<String>,
    pub state: GrantFate,
    pub reason_code: Option<ReasonCode>,
    pub at: String,
}

/// `native_attempt` (D27): the provider tile reported a prompt and the broker verified its host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NativeAttempt {
    pub attempt_id: String,
    pub prompt_id: String,
    /// The request this prompt was matched to, if any.
    pub local_id: Option<String>,
    pub requester: Requester,
    pub host: HostFacts,
    pub state: AttemptState,
    pub evidence_class: EvidenceClass,
    pub observation: Observation,
    /// What the tile showed first.
    pub preview: TilePhase,
    pub reason_code: Option<ReasonCode>,
    pub at: String,
}

/// The lease's kind on the relay (from the grant type). `native` is new (D27).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseKind {
    App,
    Task,
    Login,
    Techmode,
    Native,
}

/// `lease`, contract 2 (D25): access closure and disposal reported apart; the native route adds the credential
/// exchange and the workload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LeaseBody {
    pub lease_id: String,
    pub grant_id: Option<String>,
    pub local_id: Option<String>,
    pub attempt_id: Option<String>,
    pub route: Route,
    pub kind: LeaseKind,
    pub state: LeaseState,
    pub started_at: String,
    pub deadline: String,
    pub account: Option<LeaseAccount>,
    pub logon_id: Option<String>,
    pub process: Option<LeaseProcess>,
    pub children: Vec<LeaseChild>,
    pub parent_lease: Option<String>,
    /// The approving technician's display name.
    pub technician: Option<String>,
    pub access: AccessReport,
    pub disposal: DisposalReport,
    pub exchange: Option<ExchangeReport>,
    pub workload: Option<WorkloadReport>,
    /// The broker has no record of this lease.
    pub no_record: bool,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseAccount {
    pub sid: String,
    pub name: String,
    /// `enabled | disabled | deleted | unknown`
    pub state: String,
    /// `none | present | pending_restart | deleted`
    pub profile: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseProcess {
    pub pid: u32,
    pub image: String,
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseChild {
    pub pid: u32,
    pub image: String,
}

/// Access closure (D25): every way the account could still act, checked. `access_closed` needs every check to pass
/// or not apply.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessReport {
    pub checks: Vec<AccessCheck>,
    pub closed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessCheck {
    /// `processes_ended | sessions_logged_off | account_disabled | admin_membership_removed |
    /// logon_rights_removed | desktop_access_removed | credential_closed`
    pub check: String,
    /// `pass | fail | not_applicable | unknown` (`unknown`: the check could not be made, which counts as not passed)
    pub result: String,
    pub detail: Option<String>,
}

/// Disposal (D25): removing what is left once access is closed. Retries here never reopen access.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DisposalReport {
    pub state: DisposalState,
    pub steps: Vec<DisposalStep>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DisposalStep {
    /// `account_deleted | profile_deleted | staging_deleted | lease_task_deleted`
    pub step: String,
    /// `done | pending | failed`
    pub result: String,
    pub attempts: u32,
    pub detail: Option<String>,
}

/// The credential exchange of a native lease (D27), each step journaled before the next.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExchangeReport {
    pub state: ExchangeState,
    pub prepared_at: Option<String>,
    /// Written and synced before the credential leaves the broker.
    pub released_at: Option<String>,
    pub authenticated_at: Option<String>,
    pub started_at: Option<String>,
    /// When the broker made the released credential unusable (password changed, account disabled).
    pub credential_closed_at: Option<String>,
    pub reason_code: Option<ReasonCode>,
}

/// What ran under a native lease (D27). Windows starts it, so the broker observes rather than contains it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadReport {
    pub state: WorkloadState,
    /// Why the broker ended the work, when it was for a mismatch at the first process: `native_mismatch` (section
    /// 11.5, the gate review's rerun ruling: "terminated with `reason_code: native_mismatch`"). Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ReasonCode>,
    pub first_process: Option<FirstProcess>,
    pub ended_at: Option<String>,
    /// Processes under the account the broker saw but could not tie to the first one.
    pub untracked: Vec<LeaseChild>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirstProcess {
    pub pid: u32,
    pub image: String,
    /// When the process was created: its own creation time where the broker read it from the process, else the
    /// creation notice's time, which lags the creation by up to about a second; with neither, when the broker
    /// recorded the start.
    pub created_at: String,
    /// Program prompts whose file the broker held, of any class (N13): whether the image is that file, by path and
    /// file identity (volume serial and file ID). Null when no file was held, or when the first process ended before
    /// the broker could open it and nothing of the account was still running. That second case raises the warning
    /// event `native_first_process_unseen` (contract item 80). The event's only other case has no first process at
    /// all: a held program prompt whose account signed in and ran nothing the broker saw (raised at close, with
    /// `first_process` null).
    pub matches: Option<bool>,
    /// The SHA-256 of the image that ran, filled whenever the image was compared; required on `native_mismatch`
    /// (contract item 75). Absent when nothing was compared, or the file could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}
