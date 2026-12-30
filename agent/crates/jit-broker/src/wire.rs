//! Broker-to-server wire types (`docs/jit-admin.md` sections 4.3 to 6).
//!
//! Everything here crosses the agent relay. Statements from the server (policy, grants, rotations) are parsed only
//! after their signature verified; control frames are parsed always but can only report, acknowledge, or take access
//! away. Unknown fields are ignored so the server can be newer; fields that carry authority are required.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use kajigger_jit_common::states::{Continuation, EvidenceClass, Identity, Route};

// ------------------------------------------------------------------ up (broker to server)

/// The statement inside every `jit_up` envelope (signed with the broker key, domain `itkj-jit-up-v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpStatement {
    pub v: u32,
    pub seq: u64,
    pub kind: String,
    pub at: String,
    pub boot_id: String,
    pub body: Value,
}

/// Envelope kinds (section 4.3).
pub mod up {
    pub const REGISTER: &str = "register";
    pub const STATE: &str = "state";
    pub const REQUEST: &str = "request";
    pub const REQUEST_UPDATE: &str = "request_update";
    pub const LEASE: &str = "lease";
    pub const LOGIN_CHALLENGE: &str = "login_challenge";
    pub const LOGIN_STATE: &str = "login_state";
    pub const TECHMODE_REQUEST: &str = "techmode_request";
    pub const EVENT: &str = "event";
    /// Releases the broker key before `uninstall` removes it (section 4.1).
    pub const RETIRE: &str = "retire";
    /// Contract 2 (D23): Run now, a launch intent, or a fresh native prompt asks for an attempt-bound grant.
    /// Body [`super::v2::Attempt`]. Contract 2 kinds are sent from WS3 and WS5a.
    #[allow(dead_code)]
    pub const ATTEMPT: &str = "attempt";
    /// Contract 2 (D23): an attempt moved on. Body [`super::v2::AttemptUpdate`].
    #[allow(dead_code)]
    pub const ATTEMPT_UPDATE: &str = "attempt_update";
    /// Contract 2 (D23): the broker's answer to a grant, consumed or void; the only thing that frees a slot.
    /// Body [`super::v2::GrantStateBody`].
    #[allow(dead_code)]
    pub const GRANT_STATE: &str = "grant_state";
    /// Contract 2 (D27): a verified Windows elevation prompt the provider tile reported.
    /// Body [`super::v2::NativeAttempt`].
    #[allow(dead_code)]
    pub const NATIVE_ATTEMPT: &str = "native_attempt";
}

/// Contract 2 `jit_down` kinds (section 4.4). None of them grants anything: only a signed grant does.
#[allow(dead_code)]
pub mod down {
    /// The request's approval, with its slot and redemption window. Body [`super::v2::Decision`].
    pub const DECISION: &str = "decision";
    /// A technician asked to start a catalog item inside a Technician Mode lease. Body [`super::v2::LaunchIntent`].
    pub const LAUNCH_INTENT: &str = "launch_intent";
    /// The server asks what became of a grant it issued. Body [`super::v2::GrantQuery`].
    pub const GRANT_QUERY: &str = "grant_query";
    /// The server ended or moved an attempt (stale, expired, canceled). Body [`super::v2::AttemptStateBody`].
    pub const ATTEMPT_STATE: &str = "attempt_state";
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Requester {
    pub sid: String,
    pub name: String,
    /// The logon session LUID as `0x` and 16 hex digits.
    pub logon_id: String,
    pub session_id: u32,
}

// ------------------------------------------------------------------ down (server to broker)

/// A `jit_down` control frame: `{"kind": "...", "body": {...}}`.
#[derive(Debug, Clone, Deserialize)]
pub struct DownFrame {
    pub kind: String,
    #[serde(default)]
    pub body: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AckBody {
    pub seq: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PinsBody {
    pub policy_key: String,
    pub grant_key: String,
    pub policy_key_id: String,
    pub grant_key_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Approved,
    ChangedPending,
    Revoked,
    /// The server released this key after a `retire` (section 4.3): not approved, no grants.
    Retired,
    /// Before the server said anything, or a value this broker does not know: treated as not approved.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeyStatusBody {
    pub state: KeyStatus,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SignedBody {
    pub signed: kajigger_jit_common::signed::Signed,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RequestStateBody {
    pub local_id: String,
    #[serde(default)]
    pub request_id: Option<i64>,
    pub state: String,
    #[serde(default)]
    pub user_message: Option<String>,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub cooldown_until: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginChallengeBody {
    pub local_challenge_id: String,
    pub challenge_id: String,
    pub qr_url: String,
    pub match_code: String,
    pub expires_at: String,
}

/// `login_challenge_state`: the server ended a QR challenge (denied, refused, or expired).
#[derive(Debug, Clone, Deserialize)]
pub struct LoginChallengeStateBody {
    pub local_challenge_id: String,
    #[serde(default)]
    pub challenge_id: Option<String>,
    pub state: String,
    #[serde(default)]
    pub reason_code: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RevokeBody {
    pub scope: String,
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub urgent: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HaltBody {
    pub on: bool,
}

/// `itkj-jit-rotate-v1` statement.
#[derive(Debug, Clone, Deserialize)]
pub struct Rotation {
    pub v: u32,
    pub purpose: String,
    pub old_key_id: String,
    pub new_key: String,
    pub issued_at: String,
}

// ------------------------------------------------------------------ grants (section 5)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantType {
    Launch,
    Task,
    Login,
    Unlock,
    Techmode,
    Renewal,
    /// Contract 2 (D27): release a temporary administrator's credential to one verified Windows elevation prompt.
    /// Only under the `itkj-jit-grant-v2` domain, like every grant.
    NativeRelease,
}

impl GrantType {
    pub fn as_str(self) -> &'static str {
        match self {
            GrantType::Launch => "launch",
            GrantType::Task => "task",
            GrantType::Login => "login",
            GrantType::Unlock => "unlock",
            GrantType::Techmode => "techmode",
            GrantType::Renewal => "renewal",
            GrantType::NativeRelease => "native_release",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantRequester {
    pub sid: String,
    pub logon_id: String,
    pub session_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Technician {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Operation {
    /// The manifest version `manifest_digest` was computed under (D24). Required on attempt-bound grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_version: Option<u32>,
    #[serde(default)]
    pub manifest_digest: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub arguments: Option<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub item_id: Option<String>,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantLogin {
    pub challenge_id: String,
    pub local_challenge_id: String,
    pub surface: String,
    pub session_id: u32,
    #[serde(default)]
    pub rights: Vec<String>,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub account_sid: Option<String>,
    /// Unlock by another technician than the one who holds the lease: only when the server marks it as a security
    /// takeover.
    #[serde(default)]
    pub takeover: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantTechmode {
    pub lease_id: String,
    #[serde(default)]
    pub items: Vec<String>,
    #[serde(default)]
    pub convenience: bool,
    #[serde(default = "yes")]
    pub pause_on_lock: bool,
    #[serde(default = "default_inactivity")]
    pub inactivity_seconds: u64,
}

fn yes() -> bool {
    true
}

fn default_inactivity() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub v: u32,
    #[serde(rename = "type")]
    pub kind: GrantType,
    pub grant_id: String,
    pub nonce: String,
    #[serde(default)]
    pub issuer: String,
    pub aud: String,
    pub device_id: i64,
    #[serde(default)]
    pub client_id: Option<i64>,
    pub boot_id: String,
    #[serde(default)]
    pub request_id: Option<i64>,
    #[serde(default)]
    pub request_version: Option<i64>,
    #[serde(default)]
    pub decision_id: Option<i64>,
    #[serde(default)]
    pub local_id: Option<String>,
    #[serde(default)]
    pub requester: Option<GrantRequester>,
    #[serde(default)]
    pub technician: Option<Technician>,
    #[serde(default)]
    pub operation: Option<Operation>,
    pub privilege_mode: String,
    #[serde(default)]
    pub child_policy: Option<String>,
    pub required_enforcement: String,
    pub policy_revision: i64,
    pub issued_at: String,
    pub redeem_by: String,
    #[serde(default)]
    pub execution_seconds: u64,
    #[serde(default)]
    pub closure_grace_seconds: u64,
    #[serde(default)]
    pub max_launches: u32,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub login: Option<GrantLogin>,
    #[serde(default)]
    pub techmode: Option<GrantTechmode>,
    // Section 5: required on attempt-bound grants (`check_v2_fields`), absent on the others.
    /// The attempt this grant answers (D23). A v2 grant redeems only against this attempt.
    #[serde(default)]
    pub attempt_id: Option<String>,
    /// The decision's slot (D23). The slot is freed only by the broker's `grant_state` for this grant.
    #[serde(default)]
    pub slot_id: Option<String>,
    #[serde(default)]
    pub route: Option<Route>,
    /// The route adapter revision the server certified the route at (D26).
    #[serde(default)]
    pub adapter_rev: Option<u32>,
    #[serde(default)]
    pub identity: Option<Identity>,
    #[serde(default)]
    pub enforcement_rev: Option<u32>,
    #[serde(default)]
    pub evidence: Option<GrantEvidence>,
    /// Whether the route enforces `child_policy` (false: observed and reported only).
    #[serde(default)]
    pub child_policy_enforced: bool,
    /// Set only on `native_release` grants (D27).
    #[serde(default)]
    pub native: Option<GrantNative>,
}

/// How fresh the evidence behind a v2 grant must be when the broker redeems it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantEvidence {
    pub max_age_s: u64,
    pub scan_max_age_s: u64,
    pub require_scan: bool,
    /// The evidence class the approval was given for (native route). A weaker class at release refuses.
    pub class: Option<EvidenceClass>,
}

/// The one Windows prompt a `native_release` grant may release a credential to (D27).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantNative {
    pub prompt_id: String,
    pub consumer: NativeConsumer,
    pub evidence_class: EvidenceClass,
    /// Seconds the released credential may take to sign in; then it is closed (section 11.5).
    pub auth_s: u64,
    /// Seconds with no process of the account at all before the lease may end early (section 11.5).
    pub quiet_s: u64,
    /// `auto` only when the server told the approver that the work starts without a second Yes: the tenant turned
    /// `native_auto_continue` on, the device reports `continuation: auto`, the user's Yes sent the request, and this
    /// grant answers the attempt that request named (never a fresh attempt). The broker offers `auto_continue` on
    /// the tile only under a grant that says `auto` (section 11.4).
    pub continuation: Continuation,
}

/// The verified `consent.exe` instance, identified by image, process ID, creation time and session (D27).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeConsumer {
    pub image: String,
    pub pid: u32,
    pub created_at: String,
    pub session_id: u32,
}

// ------------------------------------------------------------------ policy (section 6)

/// Deserializers for the policy bundle, whose every field is required (decision 83): the server writes them all, and
/// a parser default would be one more value to judge as looser or stricter than what the server meant. A field the
/// contract marks optional must still be present; these let it be `null`.
mod present {
    use serde::{de::Error, Deserialize, Deserializer};

    /// A key that must be present and may be `null` (serde reads a missing `Option` as `None` unless the field has
    /// its own deserializer).
    pub fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
        Option::<T>::deserialize(d)
    }

    /// A `match` list: present, and `null` reads as empty (section 6: "empty or null when unused").
    pub fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
        Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
    }

    /// Any JSON value but `null`.
    pub fn value<'de, D: Deserializer<'de>>(d: D) -> Result<serde_json::Value, D::Error> {
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::Null => Err(D::Error::custom("null where a value is required")),
            v => Ok(v),
        }
    }

    /// The tenant texts, every one of them required (the shared UI type takes defaults for the per-session UI).
    pub fn branding<'de, D: Deserializer<'de>>(d: D) -> Result<kajigger_jit_common::ui::Branding, D::Error> {
        #[derive(Deserialize)]
        struct Texts {
            company_name: String,
            support_phone: String,
            support_email: String,
            request_text: String,
            denied_text: String,
            approved_text: String,
        }
        let t = Texts::deserialize(d)?;
        Ok(kajigger_jit_common::ui::Branding {
            company_name: t.company_name,
            support_phone: t.support_phone,
            support_email: t.support_email,
            request_text: t.request_text,
            denied_text: t.denied_text,
            approved_text: t.approved_text,
        })
    }
}

/// A policy bundle (section 6). Every field is required (decision 83): a bundle that leaves one out, or sets one to
/// `null` where the contract does not mark it optional, is `malformed`. `Default` values below are for code that
/// builds settings itself, never for a bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub v: u32,
    pub revision: i64,
    pub device_id: i64,
    #[serde(deserialize_with = "present::nullable")]
    pub client_id: Option<i64>,
    pub aud: String,
    pub issued_at: String,
    pub halt: bool,
    pub settings: Settings,
    pub guardrails: Guardrails,
    pub offline: OfflineSettings,
    pub hard_denies: Vec<HardDeny>,
    pub auto_rules: Vec<AutoRule>,
    pub catalog: Vec<CatalogItem>,
    #[serde(deserialize_with = "present::branding")]
    pub branding: kajigger_jit_common::ui::Branding,
    /// Contract 2 (D26): routes the server turned off for a range of Windows builds, whatever the device reports. The
    /// server writes `[]` when there is none.
    pub route_overrides: Vec<RouteOverride>,
}

/// One route turned off for a Windows build range (D26). Bounds are inclusive; null is open.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteOverride {
    pub route: Route,
    #[serde(deserialize_with = "present::nullable")]
    pub min_build: Option<String>,
    #[serde(deserialize_with = "present::nullable")]
    pub max_build: Option<String>,
    #[serde(deserialize_with = "present::nullable")]
    pub reason: Option<String>,
}

/// What the native route does with a prompt the broker could neither identify nor read (D28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeUnidentified {
    /// Send it to a technician, who sees that nothing about the program was read.
    Technician,
    /// Refuse it; the user is offered the managed launch instead. The default, and what an unknown value reads as.
    #[default]
    #[serde(other)]
    Deny,
}

/// Whether a native prompt may continue without a second Yes after approval (U2, section 11.4). Built only where
/// the matrix reports `continuation: auto`; anywhere else it changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeAutoContinue {
    On,
    /// The default, and what an unknown value reads as: the user's own Yes on the "Approved" tile releases.
    #[default]
    #[serde(other)]
    Off,
}

/// The largest `native_wait_s` the server accepts (plan decision U8 as changed by the prototype's gate review): Windows
/// closes the prompt about 122 seconds after it opens or after the last input in it (pointer movement included), and
/// never earlier than 122 seconds after the Yes that sent the request. WS5a: the broker also caps the wait with it.
#[allow(dead_code)]
pub const NATIVE_WAIT_MAX_S: u64 = 105;

/// Whether a technician may approve a native prompt of class `displayed` (D28, section 7.2). A native prompt is never
/// `identified` (the gate review's rerun ruling). `deny` passes only a prompt whose named file passed every check
/// (`class_reason` `location_from_requester`): it makes sure the blocklist and the scan ran on that file, and does not
/// stop a program that names one file and starts another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeDisplayed {
    /// A technician decides any `displayed` prompt, told what was checked and what was not. The default.
    #[default]
    Technician,
    /// Refused (`program_unexamined`) unless `class_reason` is `location_from_requester`. What an unknown value reads
    /// as.
    #[serde(other)]
    Deny,
}

/// Seconds without contact with the server before a technician's lease begins closure (D30, J5); 0 turns it off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceLossClose {
    pub techmode: u64,
    pub login: u64,
}

impl Default for PresenceLossClose {
    fn default() -> Self {
        PresenceLossClose {
            techmode: 120,
            login: 0,
        }
    }
}

/// The bundle's settings (section 6). Every field is required (decision 83); `Default` holds design 17's values for
/// code that builds settings itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub pending_lifetime_s: u64,
    pub redeem_s: u64,
    pub qr_challenge_s: u64,
    pub qr_logon_s: u64,
    pub app_max_s: u64,
    pub techmode_default_s: u64,
    pub techmode_max_s: u64,
    pub login_default_s: u64,
    pub login_max_s: u64,
    pub inactivity_s: u64,
    pub denial_cooldown_s: u64,
    pub closure_grace_s: u64,
    pub warn_before_s: Vec<u64>,
    pub qr_login: bool,
    pub techmode: bool,
    pub techmode_hotkey: String,
    pub request_rate_per_hour: u32,
    // Contract 2 (section 6). Defaults as in section 7.
    /// Lifetime of an attempt-bound grant (D23), at most 60.
    pub attempt_grant_s: u64,
    /// Seconds from the tile's request (the `submit` that sent it; under `allowed`, the `hello`), counted by the
    /// broker on a monotonic clock, until the tile says the request is still with IT (`still_waiting`). Advice to
    /// the user and the technician, never a safety control: release still needs the live host. The tile does not
    /// end. At most [`NATIVE_WAIT_MAX_S`]; the broker uses the smaller of this and the matrix row's wait bound
    /// (section 11.6).
    pub native_wait_s: u64,
    /// How long a released credential may take to sign in before it is closed (D27).
    pub native_auth_s: u64,
    /// Seconds with no process of the account at all before a native lease may end early (D27).
    pub native_quiet_s: u64,
    pub native_unidentified: NativeUnidentified,
    pub native_displayed: NativeDisplayed,
    pub native_auto_continue: NativeAutoContinue,
    /// Whether the native route stays on where another product's sign-in add-on is registered, as long as each one is
    /// validly signed and only administrators can change it. The one setting that may be absent: servers before 0.1.28
    /// do not send it, and it then reads as `false`.
    #[serde(default)]
    pub native_other_providers: bool,
    pub presence_loss_close_s: PresenceLossClose,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            pending_lifetime_s: 1800,
            redeem_s: 300,
            qr_challenge_s: 60,
            qr_logon_s: 60,
            app_max_s: 1800,
            techmode_default_s: 900,
            techmode_max_s: 3600,
            login_default_s: 1800,
            login_max_s: 3600,
            inactivity_s: 300,
            denial_cooldown_s: 300,
            closure_grace_s: 60,
            warn_before_s: vec![300, 60],
            qr_login: false,
            techmode: true,
            techmode_hotkey: "Ctrl+Alt+Shift+F12".into(),
            request_rate_per_hour: 10,
            attempt_grant_s: 60,
            native_wait_s: 100,
            native_auth_s: 30,
            native_quiet_s: 15,
            native_unidentified: NativeUnidentified::Deny,
            native_displayed: NativeDisplayed::Technician,
            native_auto_continue: NativeAutoContinue::Off,
            native_other_providers: false,
            presence_loss_close_s: PresenceLossClose::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Guardrails {
    pub require_scan: bool,
    pub deny_on_scan_unavailable: bool,
    pub deny_unsigned_auto: bool,
    pub require_strict_descendants: bool,
    pub offline_allow_vm: bool,
}

impl Default for Guardrails {
    fn default() -> Self {
        Guardrails {
            require_scan: true,
            deny_on_scan_unavailable: false,
            deny_unsigned_auto: true,
            require_strict_descendants: false,
            offline_allow_vm: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineSettings {
    pub max_policy_age_s: u64,
    pub max_lease_s: u64,
}

impl Default for OfflineSettings {
    fn default() -> Self {
        OfflineSettings {
            max_policy_age_s: 86_400,
            max_lease_s: 1800,
        }
    }
}

/// A `match` object. Every key is required (decision 83; section 6 writes them all, lists empty or null when
/// unused, and a null list reads as empty). Every list that is not empty must contain the evidence value; an empty
/// list does not constrain.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Match {
    #[serde(deserialize_with = "present::list")]
    pub sha256: Vec<String>,
    #[serde(deserialize_with = "present::list")]
    pub original_filename: Vec<String>,
    /// Hex SHA-256 of the UTF-8 signer subject exactly as reported in `evidence.signature.subject`.
    #[serde(deserialize_with = "present::list")]
    pub signer_subject_sha256: Vec<String>,
    /// Exact argument string ("" means no arguments). Automatic rules require it.
    #[serde(deserialize_with = "present::nullable")]
    pub arguments_exact: Option<String>,
    /// Catalog item IDs (extension for automatic task rules).
    #[serde(deserialize_with = "present::list")]
    pub item_id: Vec<String>,
    /// Contract 2 (D29): the file's exact full path (`C:\...`, normalized by the server), compared with the
    /// evidence's `path_final` ignoring case as NTFS does, never a pattern. `None` does not constrain. Only automatic
    /// rules carry it, and one that covers `native_uac` must (H24); a hard deny ignores it.
    #[serde(deserialize_with = "present::nullable")]
    pub path: Option<String>,
}

impl Match {
    /// Whether the match names an evidence list (`sha256`, `original_filename`, `signer_subject_sha256` or
    /// `item_id`). A hard deny that names none is `malformed` (decision 83).
    pub fn names_a_list(&self) -> bool {
        !(self.sha256.is_empty()
            && self.original_filename.is_empty()
            && self.signer_subject_sha256.is_empty()
            && self.item_id.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardDeny {
    pub id: String,
    pub revision: i64,
    #[serde(rename = "match")]
    pub matches: Match,
    pub category: String,
    pub user_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoRule {
    pub id: String,
    pub revision: i64,
    pub kind: String,
    #[serde(rename = "match")]
    pub matches: Match,
    pub offline: bool,
    pub max_s: u64,
    pub child_policy: String,
    pub user_confirm: bool,
    /// The working folder the program may run in. Without it, an automatic start runs in the program's own folder
    /// and a request naming another folder is not approved automatically (review finding 1).
    #[serde(deserialize_with = "present::nullable")]
    pub working_dir: Option<String>,
    /// After this time (RFC 3339) the rule never approves, by the wall clock or the interrupt-time clock. Null: no
    /// expiry.
    #[serde(deserialize_with = "present::nullable")]
    pub until: Option<String>,
    // Contract 2 (D29, D30).
    /// The routes this rule covers. Empty covers none; no rule covers `native_uac` unless it lists it.
    pub routes: Vec<Route>,
    /// Offline: a launch must start by this time (RFC 3339).
    #[serde(deserialize_with = "present::nullable")]
    pub start_by: Option<String>,
    /// Offline: a lease this rule approved ends by this time (RFC 3339).
    #[serde(deserialize_with = "present::nullable")]
    pub finish_by: Option<String>,
    /// Offline: how many launches this rule may approve per policy revision.
    #[serde(deserialize_with = "present::nullable")]
    pub max_launches: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogItem {
    pub item_id: String,
    pub kind: String,
    pub title: String,
    pub description: String,
    #[serde(deserialize_with = "present::nullable")]
    pub adapter: Option<String>,
    #[serde(deserialize_with = "present::value")]
    pub allowed: Value,
    pub auto: bool,
    pub techmode_only: bool,
    /// Contract 2 (D22): the route the item runs by.
    #[serde(deserialize_with = "present::nullable")]
    pub route: Option<Route>,
}

// ------------------------------------------------------------------ evidence (section 5.1)

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct FileIdWire {
    pub volume_serial: String,
    pub file_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Location {
    pub protected: bool,
    pub staged: bool,
    pub reasons: Vec<String>,
    /// Contract 2: `protected` holds only because of D6's allowance for the file's own trusted owner. The native
    /// route's location test (D28) does not allow it: there the file counts as in a place the requesting user can
    /// write. Left out when not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_allowance: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SignatureEvidence {
    /// `trusted | untrusted_root | unsigned | invalid | error`
    pub state: String,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub thumbprint: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
    /// Section 5.1 (WS4): `good | revoked | not_checked | offline`. Left out when not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<String>,
    /// Section 5.1 (WS4): `embedded | catalog`. Left out when not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VersionEvidence {
    #[serde(default)]
    pub product_name: Option<String>,
    #[serde(default)]
    pub company_name: Option<String>,
    #[serde(default)]
    pub original_filename: Option<String>,
    #[serde(default)]
    pub file_version: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OriginEvidence {
    #[serde(default)]
    pub zone_id: Option<i64>,
    #[serde(default)]
    pub host_url: Option<String>,
    #[serde(default)]
    pub referrer_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanEvidence {
    /// `defender | none`
    pub engine: String,
    /// `no_detection | detected | unavailable | timeout | error`
    pub result: String,
    #[serde(default)]
    pub threat: Option<String>,
    #[serde(default)]
    pub engine_version: Option<String>,
    #[serde(default)]
    pub signatures_version: Option<String>,
    #[serde(default)]
    pub at: Option<String>,
    /// Contract 2 (section 5.1, WS4): the content the scan covered. A result for other content is not reused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<FileIdWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Posture {
    pub defender_active: bool,
    pub realtime: bool,
    /// Whether the file was quarantined: `null` (unknown) until a check exists (gap 19).
    pub quarantined: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ArgumentsEvidence {
    pub exact: String,
    pub display: String,
    /// How many values `display` shows as `****` (contract D21).
    #[serde(default)]
    pub redacted: u32,
    /// Whether `display` was cut (it then ends with a visible marker; contract D21).
    #[serde(default)]
    pub truncated: bool,
    /// Length of `exact` in characters.
    #[serde(default)]
    pub exact_length: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Evidence {
    pub path_requested: String,
    pub path_resolved: String,
    pub path_final: String,
    pub file_id: FileIdWire,
    pub size: u64,
    pub sha256: String,
    pub location: Location,
    pub signature: SignatureEvidence,
    pub version: VersionEvidence,
    pub origin: OriginEvidence,
    pub scan: ScanEvidence,
    pub posture: Posture,
    pub arguments: ArgumentsEvidence,
    #[serde(default)]
    pub working_dir: Option<String>,
    /// `exe | msi`
    pub file_type: String,
    pub collected_at: String,
}

pub mod scan_result {
    pub const NO_DETECTION: &str = "no_detection";
    pub const DETECTED: &str = "detected";
    pub const UNAVAILABLE: &str = "unavailable";
    pub const TIMEOUT: &str = "timeout";
    pub const ERROR: &str = "error";
}

pub mod signature_state {
    pub const TRUSTED: &str = "trusted";
    pub const UNTRUSTED_ROOT: &str = "untrusted_root";
    pub const UNSIGNED: &str = "unsigned";
    pub const INVALID: &str = "invalid";
    pub const ERROR: &str = "error";
}

// ------------------------------------------------------------------ contract 2 relay bodies

pub mod v2;

#[cfg(test)]
mod tests {
    use super::v2::*;
    use super::*;
    use kajigger_jit_common::elevate::TilePhase;
    use kajigger_jit_common::states::{
        AttemptState, DecisionState, DisposalState, ExchangeState, GrantFate, LeaseState, RouteState,
    };
    use kajigger_jit_common::ui::ReasonCode;

    #[test]
    fn a_grant_parses_from_the_contract_example() {
        let g: Grant = serde_json::from_value(serde_json::json!({
            "v": 1, "type": "launch", "grant_id": "g1", "nonce": "AAAAAAAAAAAAAAAAAAAAAA==", "issuer": "s1",
            "aud": "abcd", "device_id": 42, "client_id": 7, "boot_id": "b1", "request_id": 123,
            "request_version": 3, "decision_id": 88, "local_id": "l1",
            "requester": {"sid": "S-1-5-21-1", "logon_id": "0x0000000000a1b2c3", "session_id": 2},
            "technician": {"id": 5, "name": "Sam Ortiz"},
            "operation": {"manifest_digest": "aa", "sha256": "bb", "arguments": "/quiet", "working_dir": "C:\\x",
                          "item_id": null, "params": null},
            "privilege_mode": "elevated_app", "child_policy": "none", "required_enforcement": "baseline",
            "policy_revision": 17, "issued_at": "2026-12-06T18:00:00Z", "redeem_by": "2026-12-06T18:05:00Z",
            "execution_seconds": 1800, "closure_grace_seconds": 60, "max_launches": 1, "lease_id": null,
            "login": null, "techmode": null, "something_new": true
        }))
        .unwrap();
        assert_eq!(g.kind, GrantType::Launch);
        assert_eq!(g.requester.unwrap().session_id, 2);
    }

    /// Decision 83: a bundle takes no defaults; the `Default` values are design 17's, for code that builds settings.
    #[test]
    fn a_bundle_takes_no_defaults() {
        let v = serde_json::json!({
            "v": 2, "revision": 5, "device_id": 42, "aud": "k", "issued_at": "2026-12-06T18:00:00Z",
            "route_overrides": []
        });
        assert!(serde_json::from_value::<Policy>(v).is_err());
        for (object, key) in [
            ("settings", "redeem_s"),
            ("guardrails", "require_scan"),
            ("offline", "max_lease_s"),
        ] {
            let mut full = serde_json::json!({
                "settings": Settings::default(), "guardrails": Guardrails::default(), "offline": OfflineSettings::default()
            });
            full[object].as_object_mut().unwrap().remove(key);
            let parsed = match object {
                "settings" => serde_json::from_value::<Settings>(full[object].clone()).is_ok(),
                "guardrails" => serde_json::from_value::<Guardrails>(full[object].clone()).is_ok(),
                _ => serde_json::from_value::<OfflineSettings>(full[object].clone()).is_ok(),
            };
            assert!(!parsed, "{object}.{key}");
        }
        assert_eq!(Settings::default().redeem_s, 300);
        assert!(Guardrails::default().require_scan);
        assert!(!Guardrails::default().offline_allow_vm);
        assert_eq!(OfflineSettings::default().max_policy_age_s, 86_400);
    }

    #[test]
    fn unknown_key_status_is_not_approved() {
        let s: KeyStatusBody = serde_json::from_value(serde_json::json!({"state": "weird"})).unwrap();
        assert_eq!(s.state, KeyStatus::Unknown);
    }

    #[test]
    fn a_retired_key_status_is_read_and_written_as_retired() {
        let s: KeyStatusBody = serde_json::from_value(serde_json::json!({"state": "retired"})).unwrap();
        assert_eq!(s.state, KeyStatus::Retired);
        assert_eq!(serde_json::to_value(KeyStatus::Retired).unwrap(), "retired");
    }

    // ---------------------------------------------------------------- contract 2 samples (docs/jit-samples)

    /// Parses a shared sample into `T`, writes it back, and requires the same JSON: every field the contract names
    /// is read, and nothing is added or dropped.
    fn round_trip<T: serde::de::DeserializeOwned + Serialize>(name: &str, text: &str) -> T {
        let sample: Value = serde_json::from_str(text).unwrap_or_else(|e| panic!("{name} is not JSON: {e}"));
        let parsed: T = serde_json::from_value(sample.clone()).unwrap_or_else(|e| panic!("{name} does not parse: {e}"));
        let written = serde_json::to_value(&parsed).unwrap();
        assert_eq!(written, sample, "{name} changed in a round trip");
        parsed
    }

    macro_rules! sample {
        ($file:literal) => {
            (
                $file,
                include_str!(concat!("../../../../docs/jit-samples/", $file)),
            )
        };
    }

    #[test]
    fn up_bodies_round_trip_through_the_samples() {
        let (n, t) = sample!("up-register.json");
        let r: RegisterBody = round_trip(n, t);
        assert_eq!(r.proto, kajigger_jit_common::states::PROTO);
        assert_eq!(r.capabilities.routes.native_uac.state, RouteState::Certified);

        let (n, t) = sample!("up-request-managed.json");
        let r: RequestBody = round_trip(n, t);
        assert_eq!(r.route, Route::ManagedLaunch);
        assert_eq!(r.evidence.unwrap().posture.quarantined, None);

        let (n, t) = sample!("up-request-native.json");
        let r: RequestBody = round_trip(n, t);
        assert!(r.evidence.is_none());
        let native = r.native.unwrap();
        assert_eq!(native.evidence_class, EvidenceClass::Displayed);
        assert_eq!(
            native.observation.kind,
            kajigger_jit_common::states::PromptKind::Program
        );
        assert!(native.observation.arguments.is_none() && native.sent_by_user);

        // Contract item 107: a prompt whose details were not read.
        let (n, t) = sample!("up-request-native-details-not-read.json");
        let r: RequestBody = round_trip(n, t);
        assert!(r.evidence.is_none());
        let native = r.native.unwrap();
        assert_eq!(native.evidence_class, EvidenceClass::Unidentified);
        assert_eq!(
            native.class_reason,
            Some(kajigger_jit_common::states::ClassReason::DetailsNotRead)
        );
        assert_eq!(
            native.observation.kind,
            kajigger_jit_common::states::PromptKind::Unknown
        );

        let (n, t) = sample!("up-attempt-managed.json");
        let a: Attempt = round_trip(n, t);
        assert!(a.native.is_none());
        let (n, t) = sample!("up-attempt-native.json");
        let a: Attempt = round_trip(n, t);
        assert!(a.native.unwrap().host.verified);

        let (n, t) = sample!("up-attempt-update.json");
        let u: AttemptUpdate = round_trip(n, t);
        assert_eq!(u.state, AttemptState::Released);

        let (n, t) = sample!("up-grant-state.json");
        let g: GrantStateBody = round_trip(n, t);
        assert_eq!(g.state, GrantFate::Void);
        assert_eq!(g.reason_code, Some(ReasonCode::StaleAttempt));

        let (n, t) = sample!("up-native-attempt.json");
        let a: NativeAttempt = round_trip(n, t);
        assert_eq!(a.preview, TilePhase::AskReason);

        let (n, t) = sample!("up-lease-managed.json");
        let l: LeaseBody = round_trip(n, t);
        assert_eq!(l.state, LeaseState::AccessClosed);
        assert_eq!(l.disposal.state, DisposalState::Retrying);

        let (n, t) = sample!("up-lease-native.json");
        let l: LeaseBody = round_trip(n, t);
        assert_eq!(l.kind, LeaseKind::Native);
        assert_eq!(l.exchange.unwrap().state, ExchangeState::Started);
        let first = l.workload.unwrap().first_process.unwrap();
        assert_eq!(first.matches, None, "a displayed prompt has no file to compare");
    }

    #[test]
    fn down_bodies_round_trip_through_the_samples() {
        let (n, t) = sample!("down-decision.json");
        let d: Decision = round_trip(n, t);
        assert_eq!(d.state, DecisionState::Redeemable);
        let (n, t) = sample!("down-launch-intent.json");
        let _: LaunchIntent = round_trip(n, t);
        let (n, t) = sample!("down-grant-query.json");
        let _: GrantQuery = round_trip(n, t);
        let (n, t) = sample!("down-attempt-state.json");
        let s: AttemptStateBody = round_trip(n, t);
        assert_eq!(s.state, kajigger_jit_common::states::AttemptEnd::Stale);
        let mut ready: Value = serde_json::from_str(t).unwrap();
        ready["state"] = "ready".into();
        assert!(
            serde_json::from_value::<AttemptStateBody>(ready).is_err(),
            "attempt_state can never make one ready"
        );
    }

    #[test]
    fn grant_v2_and_policy_v2_round_trip_through_the_samples() {
        let (n, t) = sample!("grant-launch.json");
        let g: Grant = round_trip(n, t);
        assert_eq!(g.v, kajigger_jit_common::states::GRANT_VERSION);
        assert_eq!(g.route, Some(Route::ManagedLaunch));
        assert!(g.native.is_none());

        let (n, t) = sample!("grant-native-release.json");
        let g: Grant = round_trip(n, t);
        assert_eq!(g.kind, GrantType::NativeRelease);
        assert_eq!(g.kind.as_str(), "native_release");
        let native = g.native.unwrap();
        assert_eq!(native.consumer.pid, 4242);
        assert_eq!(native.continuation, kajigger_jit_common::states::Continuation::UserYes);
        assert!(g.lease_id.is_none());

        let (n, t) = sample!("policy.json");
        let p: Policy = round_trip(n, t);
        assert_eq!(p.v, kajigger_jit_common::states::POLICY_VERSION);
        assert_eq!(p.auto_rules[0].routes, vec![Route::ManagedLaunch, Route::NativeUac]);
        assert_eq!(p.route_overrides[0].route, Route::NativeUac);
        assert_eq!(p.settings.native_unidentified, NativeUnidentified::Deny);
        assert!(!p.settings.native_other_providers);
        // Servers before 0.1.28 do not send it; anything but a boolean is malformed.
        let mut older: Value = serde_json::from_str(t).unwrap();
        older["settings"]
            .as_object_mut()
            .unwrap()
            .remove("native_other_providers");
        let older: Policy = serde_json::from_value(older).unwrap();
        assert!(!older.settings.native_other_providers);
        let mut odd: Value = serde_json::from_str(t).unwrap();
        odd["settings"]["native_other_providers"] = "yes".into();
        assert!(serde_json::from_value::<Policy>(odd).is_err());
    }

    /// Manifest v2 (D24): SHA-256 over `itkj-jit-manifest-v2`, a newline, and the manifest as canonical JSON (keys
    /// sorted, no whitespace). WS3 computes it in `manifest.rs`; these vectors pin the form.
    #[test]
    fn manifest_v2_vectors_hash_their_canonical_form() {
        use sha2::{Digest, Sha256};
        for (n, t) in [sample!("manifest-v2-managed.json"), sample!("manifest-v2-native.json")] {
            let v: Value = serde_json::from_str(t).unwrap();
            let canonical = serde_json::to_string(&v["manifest"]).unwrap();
            assert_eq!(canonical, v["canonical"].as_str().unwrap(), "{n}: canonical form");
            let mut h = Sha256::new();
            h.update(b"itkj-jit-manifest-v2\n");
            h.update(canonical.as_bytes());
            let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, v["digest"].as_str().unwrap(), "{n}: digest");
        }
    }

    #[test]
    fn unknown_native_setting_values_fail_closed() {
        let with = |key: &str, value: &str| -> Settings {
            let mut v = serde_json::to_value(Settings::default()).unwrap();
            v[key] = serde_json::json!(value);
            serde_json::from_value(v).unwrap()
        };
        let s = with("native_unidentified", "allow");
        assert_eq!(s.native_unidentified, NativeUnidentified::Deny);
        let s = with("native_auto_continue", "always");
        assert_eq!(s.native_auto_continue, NativeAutoContinue::Off);
        assert_eq!(Settings::default().native_auto_continue, NativeAutoContinue::Off);
        let s = with("native_displayed", "rule");
        assert_eq!(s.native_displayed, NativeDisplayed::Deny);
        assert_eq!(Settings::default().native_displayed, NativeDisplayed::Technician);
        assert_eq!(Settings::default().native_wait_s, 100);
        assert!(Settings::default().native_wait_s <= NATIVE_WAIT_MAX_S);
    }

    #[test]
    fn optional_evidence_fields_are_left_out_when_not_known() {
        // The optional evidence fields stay out of a body that does not know them; `quarantined` writes what it is.
        let e = Evidence {
            posture: Posture {
                defender_active: true,
                realtime: true,
                quarantined: Some(false),
            },
            ..Default::default()
        };
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["posture"]["quarantined"], serde_json::json!(false));
        assert!(v["signature"].get("revocation").is_none());
        assert!(v["signature"].get("source").is_none());
        assert!(v["scan"].get("sha256").is_none());
        assert!(v["scan"].get("file_id").is_none());
        assert!(v["location"].get("owner_allowance").is_none());
        let op = serde_json::to_value(Operation::default()).unwrap();
        assert!(op.get("manifest_version").is_none());
    }

    #[test]
    fn a_native_release_grant_names_its_consumer_exactly() {
        // Every field of the consumer is required: a grant without one cannot name a prompt.
        let missing_pid = serde_json::json!({
            "prompt_id": "p", "consumer": {"image": "C:\\Windows\\System32\\consent.exe", "created_at": "t", "session_id": 2},
            "evidence_class": "displayed", "auth_s": 30, "quiet_s": 15
        });
        assert!(serde_json::from_value::<GrantNative>(missing_pid).is_err());
        let unknown_class = serde_json::json!({
            "prompt_id": "p", "consumer": {"image": "i", "pid": 1, "created_at": "t", "session_id": 2},
            "evidence_class": "guessed", "auth_s": 30, "quiet_s": 15
        });
        assert!(serde_json::from_value::<GrantNative>(unknown_class).is_err());
    }
}
