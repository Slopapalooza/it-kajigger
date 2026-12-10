//! The UI pipe protocol (`docs/jit-admin.md` section 3.1).
//!
//! A request is `{"id": n, "op": "...", ...}`; the answer repeats `id` and carries `ok` and the fields of that
//! operation. Unknown fields are ignored both ways so either side can be newer.
//!
//! Unknown values (D31). The UI pipe carries no authority from the broker to the UI: what the UI reads is for display.
//! An unknown request state reads as `failed`, an unknown reason code as `internal`, an unknown event kind as
//! `notice`, and an unknown value of a contract 2 view field (`route`, `next_action`, `decision`, `attempt`,
//! `lease_state`, `disposal`, `exchange`, `evidence_class`, `workload`) as absent, so one new value from a newer
//! broker never fails a whole answer. The shared enums in `crate::states` stay strict: between the server and the
//! broker those values carry authority, and an unknown one makes the frame invalid.

use serde::{Deserialize, Serialize};

use crate::states::{
    AttemptState, DecisionState, DisposalState, EvidenceClass, ExchangeState, LeaseState, NextAction, Route,
    WorkloadState,
};

/// Display-only parsing for the UI pipe (D31): a value this build does not know, or of the wrong shape, reads as
/// absent instead of failing the answer. Use it only on fields the UI shows, never on values that carry authority.
fn lenient<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let raw = Option::<serde_json::Value>::deserialize(d)?;
    Ok(raw.and_then(|v| T::deserialize(v).ok()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiRequest {
    pub id: u64,
    #[serde(flatten)]
    pub op: UiOp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UiOp {
    Hello {
        #[serde(default)]
        ui_version: String,
    },
    RequestApp {
        path: String,
        /// The exact argument string, as it will be passed (empty for none).
        #[serde(default)]
        arguments: String,
        #[serde(default)]
        working_dir: Option<String>,
        #[serde(default)]
        reason: String,
        #[serde(default)]
        ticket: Option<String>,
        /// Hand-off fallback only (contract 11.9): the native attempt whose prompt the user closed to get here.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handoff_attempt: Option<String>,
    },
    ListRequests,
    Cancel {
        request_id: String,
    },
    Confirm {
        request_id: String,
    },
    RunNow {
        request_id: String,
    },
    EndAccess {
        lease_id: String,
    },
    Catalog,
    RunTask {
        item_id: String,
        #[serde(default)]
        params: serde_json::Map<String, serde_json::Value>,
    },
    TechmodeRequest {
        #[serde(default)]
        note: String,
    },
    TechmodeStatus,
    TechmodeLaunch {
        item_id: String,
        /// Choices for a parameterized task item (as for `run_task`).
        #[serde(default)]
        params: serde_json::Map<String, serde_json::Value>,
    },
    WaitEvents {
        #[serde(default)]
        after_seq: u64,
        #[serde(default)]
        timeout_ms: u32,
    },
}

/// Longest `wait_events` the broker honors.
pub const MAX_WAIT_MS: u32 = 25_000;

/// One answer. Only the fields of the operation that was asked are present.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UiResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<UserInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branding: Option<Branding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<Features>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    /// `hello` only: the UI's version is not the broker's; the UI exits at once without notices, and the broker then
    /// starts the installed UI in that session (contract 3.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RequestView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests: Option<Vec<RequestView>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<CatalogItemView>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub techmode: Option<TechModeView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<UiEvent>>,
    /// The answer was cut to fit the frame limit: more events (or requests) are waiting; ask again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more: Option<bool>,
}

impl UiResponse {
    pub fn ok(id: u64) -> Self {
        UiResponse {
            id,
            ok: true,
            ..Default::default()
        }
    }

    pub fn err(id: u64, code: ReasonCode, message: impl Into<String>, correlation_id: impl Into<String>) -> Self {
        UiResponse {
            id,
            ok: false,
            error: Some(ErrorBody {
                code,
                message: message.into(),
                correlation_id: correlation_id.into(),
            }),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: ReasonCode,
    /// Safe to show to the user.
    pub message: String,
    pub correlation_id: String,
}

/// Reason categories (design 18.2 plus the module's own; contract 3.1 and 7). Unknown codes from a newer broker read
/// as `Internal`. The same list, as strings, is in the server's `wire.go` and the web's `contract.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    PolicyDenied,
    MalwareDetected,
    StaleEvidence,
    ScanUnavailable,
    AuthenticationRequired,
    OutsideTechnicianScope,
    ChangedArtifact,
    ChangedSession,
    ExpiredGrant,
    AlreadyConsumed,
    EnforcementUnavailable,
    ConnectivityRequired,
    LaunchFailed,
    /// Contract 1 only: retired by contract 2 (D25), which reports `access_closure_unverified` or
    /// `disposal_pending` instead. Still read so a contract 1 record shows its words.
    CleanupPending,
    RateLimited,
    Cooldown,
    UnsupportedArtifact,
    Halted,
    JournalUnavailable,
    BadRequest,
    // Contract 2 (D22 to D31).
    /// The attempt no longer matches its decision, slot, evidence, or session.
    StaleAttempt,
    /// The device does not report the route certified, or a bundle override turned it off.
    UnsupportedRoute,
    /// A grant was issued and the broker never said whether it was consumed or void; the slot stays spent.
    ExecutionUnconfirmed,
    /// A lease's access checks did not all pass: an access incident.
    AccessClosureUnverified,
    /// Access closed; removing the account, profile, or files is not finished (maintenance).
    DisposalPending,
    /// A scan of the exact content is still running.
    ScanPending,
    /// The decision's redemption window passed before an attempt used it.
    ApprovalExpired,
    /// The module speaks an older contract; the server issues it nothing until it is updated.
    UpdateRequired,
    /// Native route: the host of the prompt is not a verified consent process (design v2's "consumer mismatch").
    ConsumerUnverified,
    /// Native route: the broker could not tell which program the prompt is for (`unidentified`).
    ProgramUnidentified,
    /// Native route: what the prompt shows, or the file it named, changed between approval and release.
    EvidenceChanged,
    /// Native route: the prompt closed; its attempt ended.
    PromptClosed,
    /// Native route: no decision within `native_wait_s`; the request stays with IT.
    NativeWaitExpired,
    /// Native route: the credential was released and nobody signed in with it within `native_auth_s`.
    CredentialUnused,
    /// Native route: Windows rejected the released credential (a new provider instance in the same prompt with no
    /// sign-in, a 4625 for the account from the verified host other than type 11 `0xC000010B`, or the released
    /// instance gone while the host lives with no sign-in 5 seconds later).
    SignInFailed,
    /// Native route: the first process of the account is not the file the broker held for the program prompt, of
    /// any class; it was ended (detection, not prevention).
    NativeMismatch,
    /// Native route: the provider got the credential and did not return it to Windows; it was closed.
    CredentialDropped,
    /// Native route: Windows took the credential and the prompt closed, but no sign-in was seen; the work may have run.
    SignInUnobserved,
    /// Native route: the broker could not examine the file the prompt names, or that file did not pass a check
    /// (`class_reason` says which), and the tenant requires it (`native_displayed: deny`).
    ProgramUnexamined,
    /// Native route: a `native_mismatch` on this device holds its native route until a technician clears the hold.
    NativeRouteHeld,
    /// A grant other than the one holding the decision's slot was used, so the decision is spent, the grant holding
    /// the slot is revoked, and IT is alerted (delegation item 81).
    GrantReused,
    /// The Technician Mode lease ended: its decisions that were not used are revoked, and their attempts end with
    /// this code (C18).
    TechmodeEnded,
    /// The device moved to another client: the server canceled its open requests and revoked its unused approvals with
    /// this code (contract section 6, "Device moves").
    DeviceClientChanged,
    #[serde(other)]
    Internal,
}

/// Every reason code of contract 2 by its contract name, in declaration order (the server and web lists are tested
/// against the same names).
pub const REASON_CODES: &[&str] = &[
    "policy_denied",
    "malware_detected",
    "stale_evidence",
    "scan_unavailable",
    "authentication_required",
    "outside_technician_scope",
    "changed_artifact",
    "changed_session",
    "expired_grant",
    "already_consumed",
    "enforcement_unavailable",
    "connectivity_required",
    "launch_failed",
    "cleanup_pending",
    "rate_limited",
    "cooldown",
    "unsupported_artifact",
    "halted",
    "journal_unavailable",
    "bad_request",
    "stale_attempt",
    "unsupported_route",
    "execution_unconfirmed",
    "access_closure_unverified",
    "disposal_pending",
    "scan_pending",
    "approval_expired",
    "update_required",
    "consumer_unverified",
    "program_unidentified",
    "evidence_changed",
    "prompt_closed",
    "native_wait_expired",
    "credential_unused",
    "sign_in_failed",
    "native_mismatch",
    "credential_dropped",
    "sign_in_unobserved",
    "program_unexamined",
    "native_route_held",
    "grant_reused",
    "techmode_ended",
    "device_client_changed",
    "internal",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub sid: String,
    pub name: String,
}

/// Tenant texts for prompts (design 11). Plain text only; the UI never renders markup from these.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Branding {
    #[serde(default)]
    pub company_name: String,
    #[serde(default)]
    pub support_phone: String,
    #[serde(default)]
    pub support_email: String,
    #[serde(default)]
    pub request_text: String,
    #[serde(default)]
    pub denied_text: String,
    #[serde(default)]
    pub approved_text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Features {
    #[serde(default)]
    pub request: bool,
    #[serde(default)]
    pub catalog: bool,
    #[serde(default)]
    pub techmode: bool,
    /// For example `Ctrl+Alt+Shift+F12`; empty when Technician Mode is off.
    #[serde(default)]
    pub techmode_hotkey: String,
    /// The UI must ask for a reason before sending `request_app`.
    #[serde(default)]
    pub reason_required: bool,
    /// The native route is on and certified here (contract 12): the UI explains "Request access from IT" in a
    /// Windows prompt and shows native requests.
    #[serde(default)]
    pub native_uac: bool,
}

/// What a request is about, for display only: the broker produces it and nothing reads authority from it. A kind
/// this build does not know (from a newer broker) reads as `Other` and is shown neutrally, so it never fails the
/// view (D31). The broker never sends `other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    App,
    Task,
    Techmode,
    /// A QR technician sign-in, shown in the temporary account's own session (countdown, End access).
    Login,
    /// An unknown kind from a newer broker, shown neutrally ("Administrator access").
    #[serde(other)]
    Other,
}

/// The state the per-session UI shows for a request (contract 3.1): the request's own state until it is approved,
/// then its lease's. Unknown states from a newer broker read as `Failed` only for display.
///
/// Contract 2 names: `approved` (a redeemable decision; contract 1 said `authorized`), `access_closed` (`closed`),
/// `closure_unverified` (`cleanup_pending`, which also covered disposal), and `revoked`. The broker no longer
/// uses the contract 1 names; they stay readable until the per-session UI (`jit-ui`) stops matching on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestState {
    Captured,
    Evaluating,
    AwaitingApproval,
    AwaitingConfirmation,
    /// Contract 1 name of `approved`.
    Authorized,
    /// A redeemable decision: the user may choose Run now (or start the program again, native route).
    Approved,
    Starting,
    Active,
    Closing,
    /// Contract 1 name of `access_closed`.
    Closed,
    /// Every access check passed (disposal may continue; see `RequestView.disposal`).
    AccessClosed,
    /// Contract 1: access ended or not, cleanup unfinished. Contract 2 splits it (D25).
    CleanupPending,
    /// An access check failed or could not be made.
    ClosureUnverified,
    Denied,
    Canceled,
    Expired,
    Superseded,
    /// The decision was taken back before or while it was used.
    Revoked,
    #[serde(other)]
    Failed,
}

impl RequestState {
    /// No further change happens to a request in this state.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            RequestState::Closed
                | RequestState::AccessClosed
                | RequestState::Denied
                | RequestState::Canceled
                | RequestState::Expired
                | RequestState::Superseded
                | RequestState::Revoked
                | RequestState::Failed
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestView {
    pub request_id: String,
    #[serde(default)]
    pub server_request_id: Option<i64>,
    pub kind: RequestKind,
    pub display_name: String,
    #[serde(default)]
    pub path: String,
    pub state: RequestState,
    #[serde(default)]
    pub user_message: Option<String>,
    #[serde(default)]
    pub reason_code: Option<ReasonCode>,
    #[serde(default)]
    pub attempts: u32,
    pub created_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub lease_id: Option<String>,
    /// When the running access ends (an active lease).
    #[serde(default)]
    pub deadline: Option<String>,
    pub correlation_id: String,
    /// After a denial: the same request is refused with `cooldown` until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_until: Option<String>,
    // Contract 2 (section 3.1). Absent from a contract 1 broker. An unknown value reads as absent (D31).
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub route: Option<Route>,
    /// When the approval can no longer be used ("approval expires", apart from the request's `expires_at`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_expires_at: Option<String>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub next_action: Option<NextAction>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub decision: Option<DecisionState>,
    /// The latest attempt on this request.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub attempt: Option<AttemptState>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub lease_state: Option<LeaseState>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub disposal: Option<DisposalState>,
    /// Native route: the credential exchange of the lease.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub exchange: Option<ExchangeState>,
    /// Native route: what the broker could verify about the program.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub evidence_class: Option<EvidenceClass>,
    /// Native route: what the lease's work is doing (section 11.5). Only `ended` lets the UI say the program
    /// finished; `no_process` means completion is unknown.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadState>,
}

/// A catalog entry as the UI shows it. `params` lists the choices policy allows; the UI never offers free text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogItemView {
    pub item_id: String,
    pub kind: RequestKind,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub params: Vec<ParamChoice>,
    /// True when running it needs a technician's approval first.
    #[serde(default)]
    pub needs_approval: bool,
    /// `applications | software | settings | tasks | diagnostics` (contract 6), for grouping in the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// The route running it uses (contract 2: `fixed_task` or `managed_launch`). An unknown value reads as absent.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub route: Option<Route>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamChoice {
    pub name: String,
    pub label: String,
    pub choices: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TechModeState {
    None,
    Requested,
    Active,
    Paused,
    #[serde(other)]
    Ended,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechModeView {
    pub state: TechModeState,
    #[serde(default)]
    pub technician: Option<String>,
    #[serde(default)]
    pub deadline: Option<String>,
    #[serde(default)]
    pub items: Vec<CatalogItemView>,
    /// The labeled "shared desktop convenience" setting (D11): anyone at the desktop may launch the items.
    #[serde(default)]
    pub convenience: bool,
    #[serde(default)]
    pub request_id: Option<String>,
    /// The Technician Mode lease (for `end_access`), once it is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    RequestUpdated,
    CountdownWarning,
    LeaseEnded,
    TechmodeUpdated,
    /// Native route: an approval arrived after its prompt closed; `text` tells the user to start the program again
    /// and choose "Request access from IT" (contract 11.6).
    NativeRetry,
    /// Hand-off fallback only (contract 11.9): the prompt closed after the user chose the tile; open the request form.
    NativeHandoff,
    #[serde(other)]
    Notice,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiEvent {
    pub seq: u64,
    pub kind: EventKind,
    #[serde(default)]
    pub request: Option<RequestView>,
    #[serde(default)]
    pub techmode: Option<TechModeView>,
    #[serde(default)]
    pub text: Option<String>,
    /// `native_handoff` only (contract 2, section 11.9): the native attempt whose prompt closed. The UI sends it back
    /// as `handoff_attempt` in `request_app`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_use_the_contract_shape() {
        let r = UiRequest {
            id: 7,
            op: UiOp::Cancel {
                request_id: "abc".into(),
            },
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v, serde_json::json!({"id": 7, "op": "cancel", "request_id": "abc"}));
        let back: UiRequest = serde_json::from_value(serde_json::json!({"id": 1, "op": "list_requests"})).unwrap();
        assert!(matches!(back.op, UiOp::ListRequests));
    }

    #[test]
    fn unknown_reason_codes_and_states_degrade() {
        let c: ReasonCode = serde_json::from_str("\"something_new\"").unwrap();
        assert_eq!(c, ReasonCode::Internal);
        let s: RequestState = serde_json::from_str("\"something_new\"").unwrap();
        assert_eq!(s, RequestState::Failed);
    }

    #[test]
    fn answers_omit_absent_fields() {
        let v = serde_json::to_value(UiResponse::ok(3)).unwrap();
        assert_eq!(v, serde_json::json!({"id": 3, "ok": true}));
    }

    fn round_trip<T: Serialize + serde::de::DeserializeOwned>(sample: &str) -> T {
        let want: serde_json::Value = serde_json::from_str(sample).unwrap();
        let parsed: T = serde_json::from_str(sample).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), want, "sample: {sample}");
        parsed
    }

    #[test]
    fn contract_2_views_round_trip_through_the_samples() {
        let v: RequestView = round_trip(include_str!("../../../../docs/jit-samples/ui-request-view.json"));
        assert_eq!(v.route, Some(Route::NativeUac));
        assert_eq!(v.next_action, Some(NextAction::RestartProgram));
        assert_eq!(v.reason_code, Some(ReasonCode::PromptClosed));
        let f: Features = round_trip(include_str!("../../../../docs/jit-samples/ui-features.json"));
        assert!(f.native_uac);
        let e: UiEvent = round_trip(include_str!("../../../../docs/jit-samples/ui-event-native-retry.json"));
        assert_eq!(e.kind, EventKind::NativeRetry);
    }

    #[test]
    fn unknown_view_values_read_as_absent_and_shared_enums_stay_strict() {
        let v: RequestView = serde_json::from_value(serde_json::json!({
            "request_id": "r", "kind": "hologram", "display_name": "x", "state": "approved",
            "created_at": "2026-12-08T09:00:00Z", "correlation_id": "c",
            "route": "teleport", "next_action": "dance", "decision": "pondering", "attempt": "maybe",
            "lease_state": "floating", "disposal": 7, "exchange": "bartered", "evidence_class": "vibes",
            "workload": "napping"
        }))
        .unwrap();
        assert!(v.route.is_none() && v.next_action.is_none() && v.decision.is_none() && v.attempt.is_none());
        assert!(v.lease_state.is_none() && v.disposal.is_none() && v.exchange.is_none());
        assert!(v.evidence_class.is_none() && v.workload.is_none());
        assert_eq!(v.kind, RequestKind::Other);
        let item: CatalogItemView = serde_json::from_value(serde_json::json!({
            "item_id": "c-9", "kind": "hologram", "title": "x", "route": "teleport"
        }))
        .unwrap();
        assert_eq!(item.kind, RequestKind::Other);
        assert!(item.route.is_none());
        let known: RequestView = serde_json::from_value(serde_json::json!({
            "request_id": "r", "kind": "app", "display_name": "x", "state": "active",
            "created_at": "2026-12-08T09:00:00Z", "correlation_id": "c",
            "route": "native_uac", "exchange": "started", "workload": "no_process", "decision": null
        }))
        .unwrap();
        assert_eq!(known.route, Some(Route::NativeUac));
        assert_eq!(known.exchange, Some(ExchangeState::Started));
        assert_eq!(known.workload, Some(WorkloadState::NoProcess));
        assert!(known.decision.is_none());
        // Between the server and the broker these values carry authority: an unknown one is refused (D31).
        assert!(serde_json::from_str::<DecisionState>("\"pondering\"").is_err());
        assert!(serde_json::from_str::<Route>("\"teleport\"").is_err());
        assert!(serde_json::from_str::<WorkloadState>("\"napping\"").is_err());
    }

    #[test]
    fn a_native_handoff_event_names_its_attempt() {
        let e: UiEvent = round_trip(include_str!(
            "../../../../docs/jit-samples/ui-event-native-handoff.json"
        ));
        assert_eq!(e.kind, EventKind::NativeHandoff);
        assert_eq!(e.attempt_id.as_deref(), Some("c3f1a9d2-4b6e-4f8a-9d21-7e5c0b3a8f44"));
        let retry: UiEvent =
            serde_json::from_str(include_str!("../../../../docs/jit-samples/ui-event-native-retry.json")).unwrap();
        assert!(retry.attempt_id.is_none());
    }

    #[test]
    fn every_reason_code_has_its_contract_name() {
        for name in REASON_CODES {
            let c: ReasonCode = serde_json::from_value(serde_json::Value::from(*name)).unwrap();
            assert_eq!(serde_json::to_value(c).unwrap(), *name, "{name}");
        }
    }
}
