//! The tile's state on the prompt's thread (`docs/jit-admin.md` section 3.4), kept free of COM so every rule can be
//! tested on any platform.
//!
//! - Nothing happens before the user selects the tile (gate review H1): the first `SetSelected` starts the worker and
//!   the timer, and nothing else does.
//! - The tile shows only what the broker's last status says, cleaned and cut (it has no wording of its own beyond its
//!   title), and offers nothing without a status.
//! - One Yes asks for at most one thing: a request (`submit`, once per status) or one release (H6).
//! - Automatic continuation (U2, H27) is asked for at most once per attempt, only when the broker's status offers it,
//!   the user's own Yes sent this attempt's request, the tile has not been left since that Yes, and the tile is
//!   selected now. Windows then asks for the default tile; the tile claims it only if all of that still holds, and
//!   only the serialization that follows is sent as `auto`. If the tile was left in between, that serialization
//!   releases nothing: it was Windows', not the user's.
//! - `GetSerialization` is the user's Yes otherwise; Windows calls it for the selected tile only.

use kajigger_jit_common::elevate::{
    ReleaseTrigger, TilePhase, TileStatus, YesAction, MAX_DETAIL_CHARS, MAX_REASON_CHARS, MAX_TEXT_CHARS,
};

use crate::text::clean;

/// What the user's Yes (`GetSerialization`) does now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Yes {
    /// Nothing: no credential, the prompt stays open.
    Nothing,
    /// Send the request with this reason; no credential, the prompt stays open.
    Submit(String),
    /// Ask the broker for the credential.
    Release(ReleaseTrigger),
}

/// What the selected tile shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shown {
    pub text: String,
    pub detail: Option<String>,
    pub reason_visible: bool,
}

/// Result of a selection change: whether this is the first selection (start the worker and the timer), and the
/// `selection` report to send to the broker, if any (the first selection is reported by `hello` itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectionChange {
    pub first: bool,
    pub report: Option<bool>,
}

#[derive(Debug, Default)]
pub struct Tile {
    selected: bool,
    started: bool,
    status: Option<TileStatus>,
    /// The user's Yes sent this attempt's request (`submit`).
    sent_by_yes: bool,
    /// The tile was left after that Yes: no automatic continuation for the rest of this instance, whatever the
    /// status offers later (H27; the provider's own latch, N12). Never cleared.
    left_after_yes: bool,
    /// `CredentialsChanged` was raised on this attempt (once at most).
    auto_raised: bool,
    /// The default with automatic submission was claimed on this attempt (once at most).
    auto_claimed: bool,
    /// Windows was told this tile is the default with automatic submission; the next serialization is automatic.
    auto_armed: bool,
    /// The status `seq` a `submit` was sent for (a double Yes sends nothing more).
    submitted_seq: Option<u64>,
    reason: String,
    /// The credential went to Windows, or the attempt is over: the tile offers nothing more.
    done: bool,
}

impl Tile {
    pub fn new() -> Tile {
        Tile::default()
    }

    pub fn started(&self) -> bool {
        self.started
    }

    pub fn selected(&self) -> bool {
        self.selected
    }

    /// `SetSelected`.
    pub fn select(&mut self) -> SelectionChange {
        let first = !self.started;
        let was = self.selected;
        self.selected = true;
        self.started = true;
        SelectionChange {
            first,
            report: (!first && !was).then_some(true),
        }
    }

    /// `SetDeselected`. Leaving the tile after the Yes that sent the request withholds automatic continuation for
    /// the rest of the attempt, whatever happens next (an automatic serialization already claimed then releases
    /// nothing).
    pub fn deselect(&mut self) -> SelectionChange {
        let was = self.selected;
        self.selected = false;
        if self.sent_by_yes {
            self.left_after_yes = true;
        }
        SelectionChange {
            first: false,
            report: (self.started && was).then_some(false),
        }
    }

    /// Takes a status from the broker. An older or repeated `seq` changes nothing.
    pub fn set_status(&mut self, s: TileStatus) {
        if self.status.as_ref().is_some_and(|cur| cur.seq >= s.seq) {
            return;
        }
        if s.phase == TilePhase::Ended {
            self.done = true;
        }
        self.status = Some(s);
    }

    /// The worker lost the broker: the tile offers nothing more and keeps showing the last status it had.
    pub fn broken(&mut self) {
        self.done = true;
        self.auto_armed = false;
    }

    pub fn status(&self) -> Option<&TileStatus> {
        self.status.as_ref()
    }

    /// The user's typed reason, cut to the contract's limit. Control characters are kept out.
    pub fn set_reason(&mut self, text: &str) {
        self.reason = text
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_REASON_CHARS)
            .collect();
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The user chose Yes.
    pub fn yes(&mut self) -> Yes {
        let armed = std::mem::take(&mut self.auto_armed);
        if self.done {
            return Yes::Nothing;
        }
        let Some(s) = &self.status else {
            return Yes::Nothing;
        };
        match (s.phase, s.yes) {
            (TilePhase::AskReason, YesAction::Submit) => {
                if self.submitted_seq == Some(s.seq) {
                    return Yes::Nothing;
                }
                self.submitted_seq = Some(s.seq);
                // A later request on this instance never clears the latch below (N12).
                self.sent_by_yes = true;
                Yes::Submit(self.reason.clone())
            }
            (TilePhase::Approved, YesAction::Release) => match (armed, self.auto_allowed()) {
                (true, true) => Yes::Release(ReleaseTrigger::Auto),
                // Windows submitting the tile it was told is the default, after the user left it: not a Yes.
                (true, false) => Yes::Nothing,
                (false, _) => Yes::Release(ReleaseTrigger::UserYes),
            },
            _ => Yes::Nothing,
        }
    }

    /// The credential was handed to Windows: nothing more is offered on this tile.
    pub fn released(&mut self) {
        self.done = true;
        self.auto_armed = false;
    }

    fn auto_allowed(&self) -> bool {
        let Some(s) = &self.status else {
            return false;
        };
        !self.done
            && self.selected
            && self.sent_by_yes
            && !self.left_after_yes
            && s.phase == TilePhase::Approved
            && s.yes == YesAction::Release
            && s.auto_continue
    }

    /// On the timer tick: whether to ask Windows to enumerate again (`CredentialsChanged`) for automatic
    /// continuation. True at most once per attempt (H6).
    pub fn take_auto_signal(&mut self) -> bool {
        if self.auto_raised || !self.auto_allowed() {
            return false;
        }
        self.auto_raised = true;
        true
    }

    /// `GetCredentialCount`: whether to claim the default with automatic submission. Only after the signal was
    /// raised and while every condition still holds; arms the next serialization as automatic.
    pub fn claim_auto_default(&mut self) -> bool {
        let claim = self.auto_raised && !self.auto_claimed && self.auto_allowed();
        if claim {
            self.auto_claimed = true;
            self.auto_armed = true;
        }
        claim
    }

    /// What the selected tile shows now.
    pub fn shown(&self) -> Shown {
        let Some(s) = &self.status else {
            return Shown::default();
        };
        Shown {
            text: clean(&s.text, MAX_TEXT_CHARS),
            detail: s
                .detail
                .as_deref()
                .map(|d| clean(d, MAX_DETAIL_CHARS))
                .filter(|d| !d.is_empty()),
            reason_visible: !self.done && s.reason_needed && s.phase == TilePhase::AskReason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(seq: u64, phase: TilePhase, yes: YesAction) -> TileStatus {
        TileStatus {
            seq,
            phase,
            text: format!("text {seq}"),
            detail: None,
            yes,
            reason_needed: phase == TilePhase::AskReason,
            auto_continue: false,
        }
    }

    fn approved(seq: u64, auto: bool) -> TileStatus {
        TileStatus {
            auto_continue: auto,
            ..status(seq, TilePhase::Approved, YesAction::Release)
        }
    }

    /// A tile the user selected, whose request their own Yes sent.
    fn sent_tile() -> Tile {
        let mut t = Tile::new();
        t.select();
        t.set_status(status(1, TilePhase::AskReason, YesAction::Submit));
        t.set_reason("printer driver");
        assert_eq!(t.yes(), Yes::Submit("printer driver".into()));
        t.set_status(status(2, TilePhase::Sent, YesAction::None));
        t
    }

    #[test]
    fn only_the_first_selection_starts_anything() {
        let mut t = Tile::new();
        assert!(!t.started());
        assert_eq!(t.shown(), Shown::default());
        assert_eq!(t.yes(), Yes::Nothing);
        let c = t.select();
        assert!(c.first && c.report.is_none());
        let c = t.deselect();
        assert_eq!((c.first, c.report), (false, Some(false)));
        let c = t.select();
        assert_eq!((c.first, c.report), (false, Some(true)));
        // A repeated SetSelected reports nothing new.
        assert_eq!(t.select().report, None);
    }

    #[test]
    fn a_deselection_before_any_selection_reports_nothing() {
        let mut t = Tile::new();
        assert_eq!(t.deselect().report, None);
        assert!(!t.started());
    }

    #[test]
    fn without_a_status_the_tile_offers_nothing() {
        let mut t = Tile::new();
        t.select();
        assert_eq!(t.yes(), Yes::Nothing);
        assert!(!t.take_auto_signal() && !t.claim_auto_default());
    }

    #[test]
    fn yes_does_what_the_status_says_and_nothing_on_a_mismatch() {
        let mut t = Tile::new();
        t.select();
        for (phase, yes) in [
            (TilePhase::Checking, YesAction::Submit),
            (TilePhase::Sent, YesAction::Release),
            (TilePhase::Approved, YesAction::Submit),
            (TilePhase::Unavailable, YesAction::Release),
            (TilePhase::Denied, YesAction::None),
            (TilePhase::Allowed, YesAction::None),
        ] {
            let seq = t.status().map_or(1, |s| s.seq + 1);
            t.set_status(status(seq, phase, yes));
            assert_eq!(t.yes(), Yes::Nothing, "{phase:?} {yes:?}");
        }
    }

    #[test]
    fn a_double_yes_sends_one_request() {
        let mut t = Tile::new();
        t.select();
        t.set_status(status(1, TilePhase::AskReason, YesAction::Submit));
        assert_eq!(t.yes(), Yes::Submit(String::new()));
        assert_eq!(t.yes(), Yes::Nothing);
        // The broker may ask again (a new status), and then one more Yes sends again.
        t.set_status(status(2, TilePhase::AskReason, YesAction::Submit));
        assert!(matches!(t.yes(), Yes::Submit(_)));
    }

    #[test]
    fn each_yes_on_the_approved_tile_asks_for_one_release() {
        let mut t = sent_tile();
        t.set_status(approved(3, false));
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::UserYes));
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::UserYes));
        t.released();
        assert_eq!(t.yes(), Yes::Nothing);
    }

    #[test]
    fn older_statuses_are_ignored_and_ended_offers_nothing() {
        let mut t = Tile::new();
        t.select();
        t.set_status(status(5, TilePhase::AskReason, YesAction::Submit));
        t.set_status(approved(4, true));
        assert_eq!(t.status().unwrap().phase, TilePhase::AskReason);
        t.set_status(status(6, TilePhase::Ended, YesAction::Release));
        assert_eq!(t.yes(), Yes::Nothing);
        t.set_status(approved(7, false));
        assert_eq!(t.yes(), Yes::Nothing);
    }

    #[test]
    fn a_broken_link_offers_nothing() {
        let mut t = sent_tile();
        t.set_status(approved(3, true));
        t.broken();
        assert_eq!(t.yes(), Yes::Nothing);
        assert!(!t.take_auto_signal());
    }

    #[test]
    fn automatic_continuation_follows_the_users_own_yes_once() {
        let mut t = sent_tile();
        t.set_status(approved(3, true));
        assert!(t.take_auto_signal());
        assert!(!t.take_auto_signal(), "raised at most once per attempt");
        assert!(t.claim_auto_default());
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::Auto));
        // The next Yes is the user's own.
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::UserYes));
        assert!(!t.claim_auto_default());
    }

    #[test]
    fn no_automatic_continuation_unless_the_broker_offers_it() {
        let mut t = sent_tile();
        t.set_status(approved(3, false));
        assert!(!t.take_auto_signal());
        assert!(!t.claim_auto_default());
    }

    #[test]
    fn no_automatic_continuation_for_a_request_sent_without_the_users_yes() {
        let mut t = Tile::new();
        t.select();
        t.set_status(status(1, TilePhase::Allowed, YesAction::None));
        t.set_status(approved(2, true));
        assert!(!t.take_auto_signal());
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::UserYes));
    }

    #[test]
    fn leaving_the_tile_after_the_yes_withholds_automatic_continuation_for_good() {
        let mut t = sent_tile();
        t.deselect();
        t.select();
        t.set_status(approved(3, true));
        assert!(!t.take_auto_signal());
        assert!(!t.claim_auto_default());
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::UserYes));
    }

    #[test]
    fn the_latch_holds_for_the_rest_of_the_instance_even_after_a_later_request() {
        // N12: once left after the Yes that sent the request, no later status or request on this instance lifts it.
        let mut t = sent_tile();
        t.deselect();
        t.select();
        t.set_status(status(3, TilePhase::AskReason, YesAction::Submit));
        assert!(matches!(t.yes(), Yes::Submit(_)));
        t.set_status(approved(4, true));
        assert!(!t.take_auto_signal());
        assert!(!t.claim_auto_default());
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::UserYes));
    }

    #[test]
    fn leaving_between_the_signal_and_the_serialization_withholds_it() {
        let mut t = sent_tile();
        t.set_status(approved(3, true));
        assert!(t.take_auto_signal());
        t.deselect();
        t.select();
        assert!(!t.claim_auto_default());
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::UserYes));
    }

    #[test]
    fn leaving_after_the_claim_makes_the_automatic_serialization_release_nothing() {
        let mut t = sent_tile();
        t.set_status(approved(3, true));
        assert!(t.take_auto_signal());
        assert!(t.claim_auto_default());
        t.deselect();
        t.select();
        assert_eq!(t.yes(), Yes::Nothing, "Windows' serialization is not the user's Yes");
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::UserYes));
    }

    #[test]
    fn the_status_losing_the_offer_withholds_it() {
        let mut t = sent_tile();
        t.set_status(approved(3, true));
        assert!(t.take_auto_signal());
        t.set_status(approved(4, false));
        assert!(!t.claim_auto_default());
        assert_eq!(t.yes(), Yes::Release(ReleaseTrigger::UserYes));
    }

    #[test]
    fn shown_text_is_cleaned_and_cut_and_the_reason_field_follows_the_status() {
        let mut t = Tile::new();
        t.select();
        let mut s = status(1, TilePhase::AskReason, YesAction::Submit);
        s.text = format!("Tell IT\u{202e} why{}", "x".repeat(400));
        s.detail = Some("\u{200b}".into());
        t.set_status(s);
        let shown = t.shown();
        assert!(shown.text.starts_with("Tell IT why"));
        assert_eq!(shown.text.chars().count(), MAX_TEXT_CHARS);
        assert_eq!(shown.detail, None);
        assert!(shown.reason_visible);
        t.set_status(status(2, TilePhase::Sent, YesAction::None));
        assert!(!t.shown().reason_visible);
    }

    #[test]
    fn the_reason_is_cut_and_has_no_control_characters() {
        let mut t = Tile::new();
        t.set_reason(&format!("a\r\nb{}", "c".repeat(600)));
        assert!(t.reason().starts_with("abc"));
        assert_eq!(t.reason().chars().count(), MAX_REASON_CHARS);
    }
}
