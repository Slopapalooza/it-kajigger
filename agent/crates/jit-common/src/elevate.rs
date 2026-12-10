//! The elevation pipe protocol (`docs/jit-admin.md` section 3.4), used only by the elevation provider
//! (`itkj_jit_elevprov.dll`) inside the Windows consent process.
//!
//! One provider instance makes one connection and one attempt. The broker verifies the process behind the
//! connection before it answers `hello`, keeps that process open until the connection ends, and refuses a second
//! `hello` on the connection. The credential exists only in the answer to `release` (D27); nothing else on any pipe
//! carries one. Every text the provider shows comes from the broker in a [`TileStatus`]; the provider renders it as
//! plain text.
//!
//! Provider rules from the prototype's gate review (section 3.4): no timer, thread, pipe call, or field update before
//! `SetSelected` (H1); the tile is offered only for `CPUS_CREDUI` inside `consent.exe`, and no lab switch ships (H4);
//! the provider trusts the pipe only if its server is LocalSystem in session 0 running the installed broker image,
//! and opens it at identification level (H5); one Yes makes at most one `release`, and the provider asks Windows to
//! enumerate again only for an automatic continuation the broker offered (H6). A serialized credential Windows hands
//! the provider (`SetSerialization`, after a rejected password or a rejected release) belongs to Windows: the
//! provider never copies, keeps, unpacks or changes it, and answers `E_NOTIMPL` (D5).
//!
//! Requests on one connection may overlap: the broker answers each by its `id`, a pending `status` wait never
//! delays another request, and the provider sends `selection` at once, never queued behind a pending `status`. Once
//! the user leaves the tile after the Yes that sent the request, the provider latches: it never asks Windows to
//! enumerate again and never sends `release` with trigger `auto` on that instance, whatever the status offers (N12).

use serde::{Deserialize, Serialize};

use crate::logon::Credential;
use crate::ui::ErrorBody;

/// Longest `status` long poll the broker honors.
pub const MAX_STATUS_WAIT_MS: u32 = 25_000;
/// The one bounded wait the provider makes on the prompt's thread: for the answer to `release`.
pub const RELEASE_WAIT_MS: u32 = 5_000;
/// Longest reason the broker accepts in `submit`, in characters.
pub const MAX_REASON_CHARS: usize = 500;
/// Longest `TileStatus.text` and `TileStatus.detail`, in characters.
pub const MAX_TEXT_CHARS: usize = 200;
pub const MAX_DETAIL_CHARS: usize = 400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevRequest {
    pub id: u64,
    #[serde(flatten)]
    pub op: ElevOp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ElevOp {
    /// First message: the user selected the tile. `instance` is a fresh random nonce of the provider instance
    /// (base64 of 16 bytes), the key of its attempt: a `hello` with a new instance from a host process that already
    /// has a live attempt supersedes that attempt (section 11.6). `window` is the prompt's window handle the provider
    /// received, as an integer (0 when it has none).
    Hello {
        instance: String,
        #[serde(default)]
        window: u64,
        #[serde(default)]
        provider_version: String,
    },
    /// Long poll: answers when the status's `seq` is above `after_seq`, or after `timeout_ms` (at most
    /// [`MAX_STATUS_WAIT_MS`]) with the current status. A pending `status` never delays another request.
    Status {
        #[serde(default)]
        after_seq: u64,
        #[serde(default)]
        timeout_ms: u32,
    },
    /// The user left the tile (`false`) or selected it again (`true`) after `hello`; sent at once, never queued
    /// behind a pending `status`. While it is not selected the observer operates no control. Leaving it after the
    /// Yes that sent the request ends automatic continuation for the rest of the attempt, even if the user comes
    /// back (section 11.4): the broker decides, and the provider also latches (N12).
    Selection { selected: bool },
    /// The user chose Yes while the tile asked for a reason: send the request. A repeated `submit` on the attempt
    /// sends nothing more and is answered with the current status.
    Submit {
        #[serde(default)]
        reason: String,
    },
    /// Ask for the credential: the broker rechecks and answers with it. `user_yes` (the default) when the user chose
    /// Yes on the "Approved" tile; `auto` only while the last status offered `auto_continue`, the tile is selected,
    /// and the provider's latch is not set (N12). An unknown trigger is refused.
    Release {
        #[serde(default)]
        trigger: ReleaseTrigger,
    },
    /// What the provider did with the credential from `release`.
    Ack { outcome: AckOutcome },
    /// What Windows reported back after the serialization (`ReportResult`). Optional and not expected: the elevation
    /// prompt was never seen calling it (prototype P4); the broker learns the outcome from the logon session and the
    /// security log (section 11.5).
    #[serde(rename = "result")]
    ReportResult { status: i32, substatus: i32 },
    /// The provider instance is going away (the prompt closed or Windows released the tile).
    Bye,
}

/// What caused a `release` (U2, section 11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseTrigger {
    /// The user chose Yes on the "Approved" tile.
    #[default]
    UserYes,
    /// Automatic continuation: Windows submitted the still-selected tile after approval, following the user's Yes
    /// that sent the request on this attempt. Never sent once the user left the tile after that Yes.
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckOutcome {
    /// The provider returned the credential to Windows.
    Returned,
    /// The provider got the credential and did not return it (the wait ended, the prompt was closing).
    Dropped,
}

/// One answer. Only the fields of the operation that was asked are present.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ElevResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
    /// `hello` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    /// `hello`, `status`, `submit`, and a refused `release`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TileStatus>,
    /// `release` only, and only when every recheck passed (D27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<Credential>,
}

/// What the tile shows and what the user's Yes does now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TileStatus {
    /// Rises with every change.
    pub seq: u64,
    pub phase: TilePhase,
    /// One line, plain text, at most [`MAX_TEXT_CHARS`]. Written by the broker from its own wording and signed facts
    /// (the approver's name from the grant); never text read from the prompt or the user's reason.
    pub text: String,
    /// More words, plain text, at most [`MAX_DETAIL_CHARS`], under the same rule as `text`.
    pub detail: Option<String>,
    pub yes: YesAction,
    /// The reason field is shown and editable.
    pub reason_needed: bool,
    /// The broker accepts `release` with trigger `auto` on this attempt now: `phase` is `approved`,
    /// `native_auto_continue` is on, the configuration reports `continuation: auto`, the grant says `auto`, the
    /// user's Yes sent this attempt's request, the provider has reported no `selection {selected: false}` since that
    /// Yes, and the wait budget has not run out (U2, section 11.4). Once withheld it stays false for the attempt.
    /// False otherwise, and when absent.
    #[serde(default)]
    pub auto_continue: bool,
}

/// Where the attempt is, as the tile sees it (section 3.4). An unknown phase reads as `unavailable`, which offers
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TilePhase {
    /// Verifying the prompt and reading what it shows.
    Checking,
    /// Local policy expects an automatic approval; the request went to the server and no grant is held yet. `yes` is
    /// `none`.
    Allowed,
    /// A technician must decide: the user may type a reason, and Yes sends it.
    AskReason,
    /// Sent to IT; waiting.
    Sent,
    /// Waiting longer than `native_wait_s`: the user may choose No without losing the request.
    StillWaiting,
    /// A verified grant is held for this attempt and the account is prepared, still disabled: Yes releases the
    /// credential (section 11.4).
    Approved,
    /// The credential was handed to Windows.
    Released,
    Denied,
    /// The attempt is over (prompt replaced, decision spent, an error): nothing more happens on this tile.
    Ended,
    /// Fallback variant only (section 11.9): choose No; the request window opens on the desktop.
    Handoff,
    /// Not available on this prompt (offline, off, refused). Also any phase this provider does not know.
    #[serde(other)]
    Unavailable,
}

/// What the user's Yes does now. An unknown value reads as `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YesAction {
    /// Yes returns no credential and the prompt stays open.
    Submit,
    Release,
    #[serde(other)]
    None,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;

    fn round_trip<T: Serialize + DeserializeOwned>(sample: &str) {
        let want: serde_json::Value = serde_json::from_str(sample).unwrap();
        let parsed: T = serde_json::from_str(sample).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), want, "sample: {sample}");
    }

    macro_rules! sample {
        ($name:literal) => {
            include_str!(concat!("../../../../docs/jit-samples/", $name))
        };
    }

    #[test]
    fn requests_round_trip_through_the_contract_samples() {
        round_trip::<ElevRequest>(sample!("elevate-hello.json"));
        round_trip::<ElevRequest>(sample!("elevate-status.json"));
        round_trip::<ElevRequest>(sample!("elevate-submit.json"));
        round_trip::<ElevRequest>(sample!("elevate-release.json"));
        round_trip::<ElevRequest>(sample!("elevate-release-auto.json"));
        round_trip::<ElevRequest>(sample!("elevate-selection.json"));
        round_trip::<ElevRequest>(sample!("elevate-ack.json"));
        round_trip::<ElevRequest>(sample!("elevate-result.json"));
        round_trip::<ElevRequest>(sample!("elevate-bye.json"));
    }

    #[test]
    fn answers_round_trip_through_the_contract_samples() {
        round_trip::<ElevResponse>(sample!("elevate-hello-answer.json"));
        round_trip::<ElevResponse>(sample!("elevate-status-answer.json"));
        round_trip::<ElevResponse>(sample!("elevate-release-answer.json"));
        round_trip::<ElevResponse>(sample!("elevate-error-answer.json"));
    }

    #[test]
    fn the_credential_is_only_in_a_release_answer_and_never_printed() {
        let r: ElevResponse = serde_json::from_str(sample!("elevate-release-answer.json")).unwrap();
        let printed = format!("{r:?}");
        assert!(printed.contains("****"));
        assert!(!printed.contains("example-only"));
        let hello: ElevResponse = serde_json::from_str(sample!("elevate-hello-answer.json")).unwrap();
        assert!(hello.credential.is_none());
    }

    #[test]
    fn unknown_phases_and_actions_offer_nothing() {
        let s: TileStatus = serde_json::from_value(serde_json::json!({
            "seq": 9, "phase": "something_new", "text": "x", "detail": null, "yes": "launch", "reason_needed": false
        }))
        .unwrap();
        assert_eq!(s.phase, TilePhase::Unavailable);
        assert_eq!(s.yes, YesAction::None);
    }

    #[test]
    fn an_unknown_op_is_refused() {
        assert!(serde_json::from_value::<ElevRequest>(serde_json::json!({"id": 1, "op": "credential"})).is_err());
    }

    #[test]
    fn a_release_without_a_trigger_is_the_users_yes_and_an_unknown_trigger_is_refused() {
        let r: ElevRequest = serde_json::from_value(serde_json::json!({"id": 4, "op": "release"})).unwrap();
        assert!(matches!(
            r.op,
            ElevOp::Release {
                trigger: ReleaseTrigger::UserYes
            }
        ));
        let bad = serde_json::json!({"id": 4, "op": "release", "trigger": "timer"});
        assert!(serde_json::from_value::<ElevRequest>(bad).is_err());
    }

    #[test]
    fn automatic_continuation_is_off_unless_the_status_offers_it() {
        let s: TileStatus = serde_json::from_value(serde_json::json!({
            "seq": 4, "phase": "approved", "text": "x", "detail": null, "yes": "release", "reason_needed": false
        }))
        .unwrap();
        assert!(!s.auto_continue);
    }
}
