//! What the elevation provider's tile shows (contract section 3.4): the broker's own wording only.
//!
//! `text` and `detail` never contain text read from the prompt or the user's reason, so no program can put words on
//! the secure desktop in IT's voice. The approver's name and the lease length come from a verified grant (WS5b).
//! Pure.

use kajigger_jit_common::elevate::{TilePhase, TileStatus, YesAction, MAX_DETAIL_CHARS, MAX_TEXT_CHARS};
use kajigger_jit_common::ui::ReasonCode;

use crate::util::clean_text_max;

/// What the tile should show, before it is numbered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Show {
    Checking,
    /// A technician decides. `auto` adds that the work starts as soon as IT approves (section 11.4).
    AskReason {
        auto: bool,
    },
    /// An automatic approval is expected; the request went out with no Yes. Never shown while no rule covers a native
    /// prompt (rerun ruling item 5); kept for the contract's phase list.
    #[allow(dead_code)]
    Allowed,
    Sent,
    StillWaiting,
    /// Local policy refuses this prompt.
    Denied(ReasonCode),
    /// The server's decision was not an approval.
    NotApproved,
    /// The tile cannot help with this prompt.
    Unavailable(ReasonCode),
    /// Nothing more happens on this tile.
    Ended(ReasonCode),
    /// A verified grant is held (WS5b). `approver` and `minutes` come from the grant.
    Approved {
        approver: String,
        minutes: u64,
        auto: bool,
    },
    Released,
}

impl Show {
    pub fn phase(&self) -> TilePhase {
        match self {
            Show::Checking => TilePhase::Checking,
            Show::AskReason { .. } => TilePhase::AskReason,
            Show::Allowed => TilePhase::Allowed,
            Show::Sent => TilePhase::Sent,
            Show::StillWaiting => TilePhase::StillWaiting,
            Show::Denied(_) | Show::NotApproved => TilePhase::Denied,
            Show::Unavailable(_) => TilePhase::Unavailable,
            Show::Ended(_) => TilePhase::Ended,
            Show::Approved { .. } => TilePhase::Approved,
            Show::Released => TilePhase::Released,
        }
    }

    /// Whether the attempt is over for the tile: nothing the user does on it changes anything any more.
    #[cfg(test)]
    pub fn is_final(&self) -> bool {
        matches!(
            self,
            Show::Denied(_) | Show::NotApproved | Show::Unavailable(_) | Show::Ended(_) | Show::Released
        )
    }
}

const CANNOT_ANSWER: &str = "Admin Access cannot answer this prompt.";
const NO_OR_ADMIN: &str = "Choose No, or sign in with an administrator's password.";
const CHOOSE_NO: &str = "Choose No to close this prompt.";

fn denied_detail(code: ReasonCode) -> &'static str {
    match code {
        ReasonCode::ProgramUnidentified => {
            "Windows did not show enough about this program for IT to decide here. Choose No, and ask IT for help \
             with this program."
        }
        ReasonCode::ProgramUnexamined => {
            "IT approves programs from this prompt only when the program can be examined. Choose No, and ask IT for \
             help with this program."
        }
        ReasonCode::UnsupportedRoute => {
            "IT cannot approve this kind of request from this prompt. Choose No, and ask IT to help you in a support \
             session."
        }
        ReasonCode::Halted => "Administrator access is paused on this device by your IT provider. Choose No.",
        _ => "Your IT provider's rules do not allow this. Choose No.",
    }
}

fn unavailable_detail(code: ReasonCode) -> &'static str {
    match code {
        ReasonCode::ConnectivityRequired => {
            "This device cannot reach IT right now. Choose No, or sign in with an administrator's password."
        }
        ReasonCode::RateLimited => {
            "There were too many requests from this session. Try again in a few minutes, or sign in with an \
             administrator's password."
        }
        ReasonCode::Halted => {
            "Administrator access is paused on this device by your IT provider. Choose No, or sign in with an \
             administrator's password."
        }
        _ => NO_OR_ADMIN,
    }
}

fn ended_detail(code: ReasonCode) -> &'static str {
    match code {
        ReasonCode::StaleAttempt => "Windows replaced this option. Choose Request access from IT again.",
        ReasonCode::ExpiredGrant | ReasonCode::ApprovalExpired => {
            "The approval expired. Choose No, then start the program again."
        }
        ReasonCode::ChangedSession => "Your session changed. Choose No, then start the program again.",
        ReasonCode::EvidenceChanged => "What this prompt shows changed after IT approved it. Choose No.",
        _ => CHOOSE_NO,
    }
}

/// The status numbered `seq`. `auto_continue` is set by the caller only where section 11.4 allows it (WS5b).
pub fn status(seq: u64, show: &Show) -> TileStatus {
    let (text, detail, yes, reason_needed): (String, Option<String>, YesAction, bool) = match show {
        Show::Checking => ("Checking with IT...".into(), None, YesAction::None, false),
        Show::AskReason { auto } => (
            "Tell IT why you need this, then choose Yes to send.".into(),
            auto.then(|| "The work starts as soon as IT approves.".into()),
            YesAction::Submit,
            true,
        ),
        Show::Allowed => (
            "Allowed by IT policy. The answer is coming.".into(),
            None,
            YesAction::None,
            false,
        ),
        Show::Sent => (
            "Sent to IT. Waiting.".into(),
            Some("Keep this window open.".into()),
            YesAction::None,
            false,
        ),
        Show::StillWaiting => (
            "Your request is still with IT.".into(),
            Some("You can choose No now without losing it. If IT approves later, start the program again.".into()),
            YesAction::None,
            false,
        ),
        Show::Denied(code) => (
            "IT does not allow this here.".into(),
            Some(denied_detail(*code).into()),
            YesAction::None,
            false,
        ),
        Show::NotApproved => (
            "IT did not approve this request.".into(),
            Some(CHOOSE_NO.into()),
            YesAction::None,
            false,
        ),
        Show::Unavailable(code) => (
            CANNOT_ANSWER.into(),
            Some(unavailable_detail(*code).into()),
            YesAction::None,
            false,
        ),
        Show::Ended(code) => (
            "This request has ended.".into(),
            Some(ended_detail(*code).into()),
            YesAction::None,
            false,
        ),
        Show::Approved {
            approver,
            minutes,
            auto,
        } => {
            // The name is cut so the sentence around it always fits.
            let name = clean_text_max(approver, 80);
            let name = if name.trim().is_empty() { "IT".to_string() } else { name };
            let text = if *auto {
                format!("Approved by {name}. The work starts without another Yes.")
            } else {
                format!("Approved by {name}. Choose Yes to continue.")
            };
            let detail = format!("Access lasts up to {minutes} minutes.");
            (text, Some(detail), YesAction::Release, false)
        }
        Show::Released => ("Sent to Windows.".into(), None, YesAction::None, false),
    };
    TileStatus {
        seq,
        phase: show.phase(),
        text: clean_text_max(&text, MAX_TEXT_CHARS),
        detail: detail.map(|d| clean_text_max(&d, MAX_DETAIL_CHARS)),
        yes,
        reason_needed,
        auto_continue: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Show> {
        let mut v = vec![
            Show::Checking,
            Show::AskReason { auto: false },
            Show::AskReason { auto: true },
            Show::Allowed,
            Show::Sent,
            Show::StillWaiting,
            Show::NotApproved,
            Show::Released,
            Show::Approved {
                approver: "Sam Tech".into(),
                minutes: 15,
                auto: false,
            },
            Show::Approved {
                approver: "x".repeat(500),
                minutes: 15,
                auto: true,
            },
        ];
        for code in [
            ReasonCode::ProgramUnidentified,
            ReasonCode::ProgramUnexamined,
            ReasonCode::UnsupportedRoute,
            ReasonCode::Halted,
            ReasonCode::RateLimited,
            ReasonCode::ConnectivityRequired,
            ReasonCode::StaleAttempt,
            ReasonCode::ExpiredGrant,
            ReasonCode::ChangedSession,
            ReasonCode::EvidenceChanged,
            ReasonCode::Internal,
        ] {
            v.extend([Show::Denied(code), Show::Unavailable(code), Show::Ended(code)]);
        }
        v
    }

    #[test]
    fn every_status_fits_and_offers_the_right_yes() {
        for show in all() {
            let s = status(7, &show);
            assert_eq!(s.seq, 7);
            assert!(!s.text.is_empty());
            assert!(s.text.chars().count() <= MAX_TEXT_CHARS, "{show:?}");
            assert!(s.detail.as_ref().is_none_or(|d| d.chars().count() <= MAX_DETAIL_CHARS));
            assert!(!s.auto_continue, "only the release logic sets it");
            let want = match show.phase() {
                TilePhase::AskReason => YesAction::Submit,
                TilePhase::Approved => YesAction::Release,
                _ => YesAction::None,
            };
            assert_eq!(s.yes, want, "{show:?}");
            assert_eq!(s.reason_needed, show.phase() == TilePhase::AskReason);
        }
    }

    #[test]
    fn the_checking_status_matches_the_sample() {
        let sample: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../../docs/jit-samples/elevate-hello-answer.json"
        ))
        .unwrap();
        assert_eq!(
            serde_json::to_value(status(1, &Show::Checking)).unwrap(),
            sample["status"]
        );
    }

    #[test]
    fn the_approver_name_is_cleaned_and_bounded() {
        let s = status(
            3,
            &Show::Approved {
                approver: "Sam\u{202e}\u{0007} Tech".into(),
                minutes: 30,
                auto: false,
            },
        );
        assert_eq!(s.text, "Approved by Sam Tech. Choose Yes to continue.");
        assert_eq!(s.detail.as_deref(), Some("Access lasts up to 30 minutes."));
        let s = status(
            3,
            &Show::Approved {
                approver: " ".into(),
                minutes: 30,
                auto: true,
            },
        );
        assert_eq!(s.text, "Approved by IT. The work starts without another Yes.");
    }

    #[test]
    fn final_phases() {
        assert!(Show::Denied(ReasonCode::PolicyDenied).is_final());
        assert!(Show::Ended(ReasonCode::StaleAttempt).is_final());
        assert!(Show::Released.is_final());
        assert!(!Show::Sent.is_final());
        assert!(!Show::StillWaiting.is_final());
    }
}
