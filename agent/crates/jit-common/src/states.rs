//! Names shared by every component of contract 2 (`docs/jit-admin.md` D22 to D31 and section 7): routes, identity
//! classes, evidence classes, and the states of the request, attempt, decision, grant, and lease records.
//!
//! The values that carry authority (route, identity, closure, evidence class) have no fallback: an unknown value
//! is a parse error, so a grant or bundle that names one is refused, never read as something weaker. State names
//! are display and bookkeeping; they too are exact, because every component of one module build speaks one
//! contract (the UI is replaced when its version is not the broker's, contract 3.1).

use serde::{Deserialize, Serialize};

/// The contract version a broker speaks (`register.proto`, D31).
pub const PROTO: u32 = 2;
/// The manifest version of contract 2 (D24).
pub const MANIFEST_VERSION: u32 = 2;
/// The grant statement version of contract 2 (section 5).
pub const GRANT_VERSION: u32 = 2;
/// The policy bundle version of contract 2 (section 6).
pub const POLICY_VERSION: u32 = 2;
/// The capability report version (section 12, `docs/jit-capability-matrix.md`).
pub const CAPABILITIES_VERSION: u32 = 2;

/// An execution route (D22). Chosen before approval and bound into the manifest, decision, grant, and lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// A typed task adapter run inside the broker (D9).
    FixedTask,
    /// The broker starts the program under a temporary account, in a job object, from a file it holds open (D4, D6).
    ManagedLaunch,
    /// The user's own Windows elevation prompt continues with a temporary administrator's credential (D27).
    NativeUac,
    /// QR technician sign-in and unlock (D10).
    TechnicianLogin,
}

impl Route {
    pub const ALL: [Route; 4] = [
        Route::FixedTask,
        Route::ManagedLaunch,
        Route::NativeUac,
        Route::TechnicianLogin,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Route::FixedTask => "fixed_task",
            Route::ManagedLaunch => "managed_launch",
            Route::NativeUac => "native_uac",
            Route::TechnicianLogin => "technician_login",
        }
    }
}

/// Whose rights the work runs with (D22, manifest v2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    /// A temporary local administrator created for one lease (managed launch, native route).
    TempAccount,
    /// The broker itself, through a typed adapter (fixed tasks).
    BrokerTask,
    /// A temporary account a technician signs in with (QR sign-in).
    TempLogin,
}

/// How access is closed for a lease (manifest v2, D25).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Closure {
    /// The job object is closed (kill on close); the account is then disabled and removed.
    Job,
    /// Work is found and ended by the account's SID; there is no job object (native route).
    Sid,
    /// The task ends inside the broker.
    Task,
    /// The technician's session is logged off.
    Session,
}

/// What the broker could verify about a program raised in a native prompt (D27).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    /// Windows showed a path; the broker opened and hashed that file, and the publisher Windows showed is consistent
    /// with the signature the broker verified. An automatic rule may match it only for a program prompt whose full
    /// command line was read and whose file passed D6's location test in place (D28).
    Identified,
    /// Only what the prompt showed (name, publisher). A technician may approve, unless `native_displayed` is `deny`;
    /// never automatic.
    Displayed,
    /// Not even that. Denied unless the tenant allows technician review (`native_unidentified`).
    Unidentified,
}

/// What kind of elevation a native prompt asks for (section 11.3, from what the prompt shows). An unknown value is
/// refused: it decides who may approve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptKind {
    /// A program (`runas`, an elevation manifest). The only kind an automatic rule may match.
    Program,
    /// A Windows Installer package. The prompt shows the package, not the properties or transforms the caller
    /// passed: a technician decides, never a rule.
    InstallerPackage,
    /// COM elevation: the prompt shows a class ID and the program that receives the elevated object is unknown.
    /// Refused on the native route (`unsupported_route`).
    ComClass,
    /// A packaged app: a technician decides, never a rule.
    PackagedApp,
    /// The broker could not tell. A prompt is `program` only on a positive reading; anything else is `unknown`.
    Unknown,
}

/// Why a native prompt has the evidence class it has (D28, section 11.3; never null on the native route, which is
/// `displayed` or `unidentified` since the gate review's rerun ruling). The approval wording depends on it, so an
/// unknown value is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassReason {
    /// The prompt did not show the program's location.
    PathNotShown,
    /// The location line is not one quoted first token or one path.
    PathUnparsed,
    /// A path was read and the broker could not open the file as D6 requires.
    FileUnreadable,
    /// The requesting user can write the file or a folder above it (evidence present).
    LocationUserWritable,
    /// The publisher shown and the signer the broker verified disagree (evidence present).
    PublisherInconsistent,
    /// The command line was cut, redacted, unparsed, or longer than the matrix row certifies (evidence present when
    /// the file was opened).
    CommandLineIncomplete,
    /// An installer package: `displayed` at most this round (evidence present when the package was opened).
    NotAProgram,
    /// COM elevation: there is no file.
    NotAFile,
    /// The prompt's text blocks are not a layout the observer knows; the class is `unidentified`.
    LayoutUnknown,
    /// The broker read no details line from the prompt, whatever the reason (the opening of "Show more details" not
    /// certified, its guard's checks failed, or the opening or the reading after it failed); the class is
    /// `unidentified`. The prompt kind, the location, and the command line are unknown, no file was examined, and the
    /// first process cannot be compared (coordinator decision of 2026-12-09, from Fable's ND-H1).
    DetailsNotRead,
    /// Every step of section 11.3 passed for the file the location line names (evidence present), and nothing shows
    /// that Windows starts that file: the location line is the requesting program's own command line (rerun R2).
    LocationFromRequester,
}

/// Request (the support case of design v2; "request" in tables, API paths, and UI). Section 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseState {
    Captured,
    Evaluating,
    AwaitingApproval,
    AwaitingConfirmation,
    /// It stops here; what happens afterward is on the decision, attempt, grant, and lease.
    Approved,
    Denied,
    Canceled,
    Superseded,
    Expired,
}

/// A decision: approval that may be redeemed by one attempt (D23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionState {
    /// Approved and unused; an attempt may reserve its slot until `redeem_until`.
    Redeemable,
    /// An attempt reserved the slot and a grant for it is outstanding.
    Reserved,
    /// The broker consumed the grant (or reported it consumed), or a reserved slot was never answered for by
    /// `redeem_until` (reason `execution_unconfirmed`: it may have run).
    Spent,
    /// The redemption window passed with the slot free (reason `approval_expired`).
    Expired,
    /// Taken back by a technician, an emergency control, or the policy.
    Revoked,
}

/// An attempt: one try to act on a decision, made by the user (Run now, Yes in a prompt) or a technician (D23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    /// The broker saw the trigger and has not checked it yet.
    Observed,
    /// The file was measured again (managed launch) or the prompt's host was verified (native route).
    Verified,
    /// Sent to the server; waiting for a grant (or, native route, for a technician).
    Waiting,
    /// A grant bound to this attempt was verified: consumed in the journal (managed launch), or held, still
    /// unconsumed, with the account prepared and disabled (native route, consumed at release).
    Ready,
    /// Native route only: the credential was handed to the verified prompt.
    Released,
    /// The user canceled, or (native route) the prompt closed (`prompt_closed`).
    Canceled,
    /// Something it was bound to changed or is no longer usable (evidence, session, decision, slot).
    Stale,
    /// Its time ran out without a grant.
    Expired,
}

/// The states `attempt_state` may set (D23): the server can end an attempt and never make one ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptEnd {
    Canceled,
    Stale,
    Expired,
}

impl From<AttemptEnd> for AttemptState {
    fn from(end: AttemptEnd) -> Self {
        match end {
            AttemptEnd::Canceled => AttemptState::Canceled,
            AttemptEnd::Stale => AttemptState::Stale,
            AttemptEnd::Expired => AttemptState::Expired,
        }
    }
}

/// A grant as the server tracks it (D23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    Issued,
    Consumed,
    /// The broker said, signed, that it journaled the grant as void.
    Invalidated,
    Expired,
}

/// The broker's signed answer about one grant (`grant_state`, D23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantFate {
    /// Consumed in the journal; work followed or was attempted.
    Consumed,
    /// Journaled as void before this answer: the broker never consumed it and never will. The one exception is a
    /// native release whose credential the provider `dropped`: void with `credential_dropped`, sent only after the
    /// credential was closed (section 11.4). One statement per grant; the server keeps the first.
    Void,
}

/// A lease's access state (D25). Access closure is a security fact; disposal is tracked apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Starting,
    Active,
    Closing,
    /// Every access check passed.
    AccessClosed,
    /// A check failed or could not be made: an access incident.
    ClosureUnverified,
}

/// Removing what a closed lease left behind (D25): maintenance, not security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisposalState {
    NotRequired,
    Pending,
    Retrying,
    Complete,
    /// Retries stopped; someone has to look.
    Intervention,
}

/// The credential exchange of a native lease (D27): each is a separate fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExchangeState {
    /// The account exists, disabled, and is journaled; nothing was handed out.
    Prepared,
    /// The credential was handed to the verified prompt (journaled before it left the broker).
    Released,
    /// Windows signed the account in (an LSA logon session for its SID).
    Authenticated,
    /// A process of the account exists.
    Started,
    /// Windows rejected the released credential: a new provider instance in the same prompt with no logon session
    /// seen, or a 4625 for the account whose caller is the verified host, other than the type 11 `0xC000010B` a good
    /// release also logs (section 11.5). Security-log events can tell sooner but are never required, because audit
    /// policy can turn them off. A logon session seen afterward wins (`authenticated`).
    Failed,
    /// No sign-in within `native_auth_s` and no sign of Windows having taken it; the credential was closed unused.
    Unused,
    /// The provider got the credential and did not return it to Windows; the credential was closed (section 11.4).
    Dropped,
    /// The provider returned it and the prompt's host then ended with no new provider instance, but no logon session
    /// was seen within `native_auth_s`: Windows most likely used it (`sign_in_unobserved`).
    Unconfirmed,
}

/// What the work of a native lease is doing, apart from access closure (D27).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadState {
    NotStarted,
    Running,
    /// No process of the account for `native_quiet_s`. The only state the UI may call "finished".
    Ended,
    /// Signed in, but no process of the account was seen: completion is unknown (normal for Windows Installer, whose
    /// work runs in its service, and for programs that end within milliseconds).
    NoProcess,
    /// The broker ended the account's processes (deadline, revocation, mismatch).
    Terminated,
}

/// What the per-session UI offers the user next (section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NextAction {
    None,
    Wait,
    Confirm,
    RunNow,
    /// Native route: the approval outlived the prompt; start the program again and choose the tile.
    RestartProgram,
    EndAccess,
    ContactIt,
}

/// A route's state in the capability report (section 12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteState {
    Certified,
    /// Native route only: the credential-free hand-off fallback (section 11.9).
    Handoff,
    Unsupported,
    /// Turned off by policy (RMM policy, tenant setting, or a bundle override).
    Off,
}

/// What the observer can read from a native prompt on this configuration (section 12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationLevel {
    /// The program's path (so `identified` is possible).
    Path,
    /// Name and publisher only (`displayed` at best).
    NamePublisher,
    None,
}

/// How a native prompt continues after approval on this configuration (section 12). `auto` also allows `user_yes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Continuation {
    /// The user's own Yes on the "Approved" tile releases the credential.
    UserYes,
    /// Measured working here (gate P1): after approval the provider may ask Windows to submit its tile without a
    /// second Yes, where the user's Yes sent the request on that attempt and `native_auto_continue` is on (U2,
    /// section 11.4).
    Auto,
}

/// Whether automatic rules may approve a native prompt on this configuration (D28, section 12). The broker reports
/// what its certification table says; `on` only where the matrix row records the prototype reruns R1 (what the
/// arguments run) and R2 (the prompt's path is the file Windows starts). Until then every native prompt goes to a
/// technician, and evaluation records why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoRules {
    On,
    /// The default, and what an unknown value reads as.
    #[default]
    #[serde(other)]
    Off,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_names_are_the_contract_names() {
        for r in Route::ALL {
            assert_eq!(serde_json::to_value(r).unwrap(), r.as_str());
        }
    }

    #[test]
    fn values_that_carry_authority_have_no_fallback() {
        assert!(serde_json::from_str::<Route>("\"native_uac_v2\"").is_err());
        assert!(serde_json::from_str::<Identity>("\"system\"").is_err());
        assert!(serde_json::from_str::<EvidenceClass>("\"probably\"").is_err());
        assert!(serde_json::from_str::<Closure>("\"none\"").is_err());
        assert!(serde_json::from_str::<PromptKind>("\"script\"").is_err());
        assert_eq!(serde_json::to_value(ClassReason::NotAProgram).unwrap(), "not_a_program");
        assert_eq!(
            serde_json::from_str::<ClassReason>("\"location_user_writable\"").unwrap(),
            ClassReason::LocationUserWritable
        );
        assert!(serde_json::from_str::<ClassReason>("\"looked_fine\"").is_err());
        assert_eq!(
            serde_json::to_value(ClassReason::DetailsNotRead).unwrap(),
            "details_not_read"
        );
        assert_eq!(
            serde_json::to_value(ClassReason::LocationFromRequester).unwrap(),
            "location_from_requester"
        );
    }

    #[test]
    fn auto_rules_read_unknown_values_as_off() {
        assert_eq!(serde_json::from_str::<AutoRules>("\"on\"").unwrap(), AutoRules::On);
        assert_eq!(
            serde_json::from_str::<AutoRules>("\"sometimes\"").unwrap(),
            AutoRules::Off
        );
        assert_eq!(AutoRules::default(), AutoRules::Off);
    }

    #[test]
    fn attempt_state_frames_can_only_end_an_attempt() {
        assert!(serde_json::from_str::<AttemptEnd>("\"ready\"").is_err());
        assert!(serde_json::from_str::<AttemptEnd>("\"released\"").is_err());
        let end: AttemptEnd = serde_json::from_str("\"stale\"").unwrap();
        assert_eq!(AttemptState::from(end), AttemptState::Stale);
    }
}
