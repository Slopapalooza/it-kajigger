//! Releasing a temporary administrator's credential to the verified prompt (D27, contract section 11.4). WS5b.
//!
//! Order, each step journaled before the next: the temporary account is prepared (`prepared`); the `native_release`
//! grant, its attempt, its slot and its consumer are checked again; `released` is written and synced; the credential
//! goes to the provider in the reply to `release` and nowhere else; the provider's `ack` says whether it reached
//! Windows (`result` is not expected). A `release` on an attempt that is not `ready` is refused and changes nothing; a
//! consumed grant is never reported void except after `dropped`, and only while the exchange is still `released` and,
//! after the close, no logon session or process of the account exists (`credential_dropped`); otherwise the grant stays
//! consumed. At release, a field the observer read at approval and that the prompt no longer shows (details collapsed)
//! counts as unchanged, because the host is the same verified process and the file handle is held; a field shown at
//! both readings must be equal. A `release` with trigger `auto` is accepted only when the held grant says
//! `continuation: auto` and the last status sent on the attempt offered `auto_continue` (U2, section 11.4). Release
//! also needs the session active with the same user (H10).
//!
//! The decisions are here and pure; the side effects are WS3's (`broker::sidlease`: the held grant, the one synced
//! `NativeRelease` write that consumes it, enabling the account, closing it, and the `ack`).
//!
//! At the user's Yes (`release`) the broker checks, in this order and right before the credential leaves it: the host
//! (alive, the verified process, this connection); the attempt (live, `ready`, not replaced); the held grant (WS3
//! verifies it); the evidence (the observer reads the prompt again without opening anything; the grant's
//! `evidence.max_age_s` is counted from that read, C3; and every field read at approval and read again is the same,
//! N8); and policy, session and scope. [`check`] applies the order to what was found. A refusal on an attempt that is
//! not `ready` changes nothing; any later refusal closes the prepared account and voids the held grant (reported
//! `void`). A `release` with trigger `auto` is accepted only when the last status sent on the attempt offered automatic
//! continuation and its conditions still hold ([`accept_trigger`]); otherwise it is refused as `stale_attempt` and
//! nothing is voided, so the tile goes on offering Yes.

use std::time::{Duration, Instant};

use kajigger_jit_common::elevate::ReleaseTrigger;
use kajigger_jit_common::states::{ClassReason, EvidenceClass};
use kajigger_jit_common::ui::ReasonCode;

use super::observe::Prompt;

/// What decides whether the tile offers automatic continuation (section 11.4, U2, H27).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutoFacts {
    /// The tile shows `approved`: a verified grant is held.
    pub approved: bool,
    /// `native_auto_continue` is `on` in the current policy.
    pub setting_on: bool,
    /// The capability report says the native route continues automatically on this device.
    pub route_auto: bool,
    /// The held grant says `native.continuation: auto`.
    pub grant_auto: bool,
    /// The user's Yes sent this attempt's request (`submit`).
    pub sent_by_user: bool,
    /// The provider reported the tile left after that Yes. Never cleared for the attempt.
    pub left_after_yes: bool,
    /// The wait budget (section 11.6) still has time.
    pub budget_left: bool,
}

/// Whether the tile's status offers `auto_continue`: all of the conditions hold.
pub fn offers_auto(f: &AutoFacts) -> bool {
    f.approved && f.setting_on && f.route_auto && f.grant_auto && f.sent_by_user && !f.left_after_yes && f.budget_left
}

/// The wait budget has time left at `now`. Without a start (nothing sent yet) there is none.
pub fn budget_left(waiting_since: Option<Instant>, budget: std::time::Duration, now: Instant) -> bool {
    waiting_since.is_some_and(|since| now.saturating_duration_since(since) < budget)
}

/// A refused `release`: the reason the provider gets, and whether the held grant is voided and the prepared account
/// closed (section 11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    pub reason: ReasonCode,
    pub void_grant: bool,
}

impl Refused {
    /// Refused, nothing changes.
    fn keep(reason: ReasonCode) -> Refused {
        Refused {
            reason,
            void_grant: false,
        }
    }

    /// Refused, and the held grant is voided.
    fn void(reason: ReasonCode) -> Refused {
        Refused {
            reason,
            void_grant: true,
        }
    }
}

/// Whether the trigger may release at all. `user_yes` always may (the checks follow); `auto` only when the last status
/// the provider got offered it and the conditions still hold now. A refused `auto` keeps the grant.
pub fn accept_trigger(trigger: ReleaseTrigger, last_sent_offered_auto: bool, offers_now: bool) -> Result<(), Refused> {
    match trigger {
        ReleaseTrigger::UserYes => Ok(()),
        ReleaseTrigger::Auto if last_sent_offered_auto && offers_now => Ok(()),
        ReleaseTrigger::Auto => Err(Refused::keep(ReasonCode::StaleAttempt)),
    }
}

/// What the broker found for each check, in the order of section 11.4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// 1. The host process is alive, is the verified one (process ID and creation time), and the connection is the
    ///    attempt's.
    pub host_same: bool,
    /// 2. The attempt is live, `ready`, and no newer provider instance replaced it.
    pub attempt_ready: bool,
    /// 3. The held grant verifies, names this attempt, prompt and consumer, and `redeem_by` has not passed on either
    ///    clock (WS3). `Err` carries its reason (`expired_grant` and the like).
    pub grant: Result<(), ReasonCode>,
    /// 4. The reading made at release is within the grant's `evidence.max_age_s`; without a reading, only an
    ///    `unidentified` approval passes ([`evidence_fresh`], C3, W5V2-L1).
    pub evidence_fresh: bool,
    /// 4. The evidence is unchanged ([`unchanged`]).
    pub evidence_same: bool,
    /// 5. The policy revision is current.
    pub policy_current: bool,
    /// 5. No halt and no route override applies.
    pub route_open: bool,
    /// 5. The session is active (not disconnected) with the same user.
    pub session_same: bool,
    /// 5. The prompt is still in the certified scope.
    pub in_scope: bool,
    /// 5. The process-creation watch reported a canary started for this release (WS5b review W1), so the first
    ///    process will be seen.
    pub watch_proven: bool,
}

/// The first failing check, in order, or `Ok` to release. Only the second check leaves the grant alone (a `release`
/// on an attempt that is not ready changes nothing); every other refusal voids it.
pub fn check(f: &Found) -> Result<(), Refused> {
    if !f.host_same {
        return Err(Refused::void(ReasonCode::ConsumerUnverified));
    }
    if !f.attempt_ready {
        return Err(Refused::keep(ReasonCode::StaleAttempt));
    }
    if let Err(reason) = f.grant {
        return Err(Refused::void(reason));
    }
    if !f.evidence_fresh {
        return Err(Refused::void(ReasonCode::StaleEvidence));
    }
    if !f.evidence_same {
        return Err(Refused::void(ReasonCode::EvidenceChanged));
    }
    if !f.policy_current {
        return Err(Refused::void(ReasonCode::StaleAttempt));
    }
    if !f.session_same {
        return Err(Refused::void(ReasonCode::ChangedSession));
    }
    if !f.route_open || !f.in_scope {
        return Err(Refused::void(ReasonCode::UnsupportedRoute));
    }
    if !f.watch_proven {
        return Err(Refused::void(ReasonCode::EnforcementUnavailable));
    }
    Ok(())
}

/// Whether the evidence is fresh enough for the grant (check 4, C3): the grant's `evidence.max_age_s` counted from the
/// reading made at release, not from the prompt's first reading. The server's bound (120 s) assumes the prompt is read
/// again at release; counted from the first reading, the tile's time plus the wait for an approval could pass it while
/// the prompt was unchanged. Both ends are taken within one `release` call, so the monotonic clock counts it and a
/// wall-clock step cannot void a good approval (W5V2-N1). `reading_at` is set only when the observer returned a
/// reading (W5V2-L1). No bound (a grant held without one) is never fresh; no reading is fresh only for an
/// `unidentified` approval of a prompt from which nothing usable was read (item 101), never for one whose name and
/// publisher were read and whose details were not (`details_not_read`, contract item 107).
pub fn evidence_fresh(
    max_age_s: Option<u64>,
    class: EvidenceClass,
    reason: Option<ClassReason>,
    reading_at: Option<Instant>,
    now: Instant,
) -> bool {
    let Some(max) = max_age_s else {
        return false;
    };
    match reading_at {
        Some(at) => now.saturating_duration_since(at) <= Duration::from_secs(max),
        // W5V2-L1 (the coordinator's decision): an `unidentified` approval exists only where an administrator set
        // `native_unidentified` to `technician`, and the technician approved it knowing nothing was read. Refusing it
        // for want of a reading at release would quietly disable that setting, so it releases without one, as before
        // C3. Every other class needs the reading: without one it is `stale_evidence`. So does `details_not_read`
        // (contract item 107): its name and publisher were read and are in its digest, so they are compared again.
        None => class == EvidenceClass::Unidentified && reason != Some(ClassReason::DetailsNotRead),
    }
}

/// Whether what the prompt shows now is what it showed at approval (check 4, security review round 2, N8). Every field
/// read at approval and read again must be the same, exactly as read. A field read at approval and not shown now
/// counts as unchanged (the process is the same verified one; after the opening, focus is on the details link and a
/// key collapses the details again); a field not read at approval is not compared. A reading that fails now, or that
/// no longer matches a known layout, is a change whenever the approval reading had a field: the broker cannot say the
/// fields are the same.
pub fn unchanged(at_approval: Option<&Prompt>, now: Option<&Prompt>) -> bool {
    let Some(before) = at_approval.filter(|p| p.layout_known && has_field(p)) else {
        return true;
    };
    let Some(now) = now.filter(|p| p.layout_known) else {
        return false;
    };
    let same = |a: &Option<String>, b: &Option<String>| match (a, b) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    same(&before.program_name, &now.program_name)
        && same(&before.publisher, &now.publisher)
        && same(&before.origin, &now.origin)
        && same(&before.details_line, &now.details_line)
        && same(&before.clsid, &now.clsid)
        && (before.publisher_verified.is_none()
            || now.publisher_verified.is_none()
            || before.publisher_verified == now.publisher_verified)
}

fn has_field(p: &Prompt) -> bool {
    p.program_name.is_some()
        || p.publisher.is_some()
        || p.origin.is_some()
        || p.details_line.is_some()
        || p.clsid.is_some()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kajigger_jit_common::states::PromptKind;

    use super::*;

    fn auto_all() -> AutoFacts {
        AutoFacts {
            approved: true,
            setting_on: true,
            route_auto: true,
            grant_auto: true,
            sent_by_user: true,
            left_after_yes: false,
            budget_left: true,
        }
    }

    #[test]
    fn automatic_continuation_needs_every_condition() {
        assert!(offers_auto(&auto_all()));
        let each: [fn(&mut AutoFacts); 7] = [
            |f| f.approved = false,
            |f| f.setting_on = false,
            |f| f.route_auto = false,
            |f| f.grant_auto = false,
            |f| f.sent_by_user = false,
            |f| f.left_after_yes = true,
            |f| f.budget_left = false,
        ];
        for withhold in each {
            let mut f = auto_all();
            withhold(&mut f);
            assert!(!offers_auto(&f), "{f:?}");
        }
        assert!(!offers_auto(&AutoFacts::default()));
    }

    #[test]
    fn the_budget_runs_from_the_request() {
        let t0 = Instant::now();
        let b = Duration::from_secs(60);
        assert!(!budget_left(None, b, t0));
        assert!(budget_left(Some(t0), b, t0 + Duration::from_secs(59)));
        assert!(!budget_left(Some(t0), b, t0 + Duration::from_secs(60)));
    }

    #[test]
    fn an_automatic_release_needs_the_offer_it_answers() {
        assert_eq!(accept_trigger(ReleaseTrigger::UserYes, false, false), Ok(()));
        assert_eq!(accept_trigger(ReleaseTrigger::Auto, true, true), Ok(()));
        for (sent, now) in [(false, true), (true, false), (false, false)] {
            // Refused as stale, and the grant is kept: the tile goes on offering Yes.
            assert_eq!(
                accept_trigger(ReleaseTrigger::Auto, sent, now),
                Err(Refused {
                    reason: ReasonCode::StaleAttempt,
                    void_grant: false
                })
            );
        }
    }

    /// H27: a user who leaves the tile after the Yes and comes back is never continued automatically, whatever the
    /// order of the reports; their own Yes still releases.
    #[test]
    fn leaving_after_the_yes_withholds_for_the_rest_of_the_attempt() {
        let mut f = auto_all();
        let offered = offers_auto(&f);
        assert!(offered);
        f.left_after_yes = true;
        assert!(!offers_auto(&f));
        // An `auto` the provider sent from the old offer, after the leave arrived: refused, grant kept.
        assert_eq!(
            accept_trigger(ReleaseTrigger::Auto, offered, offers_auto(&f)),
            Err(Refused {
                reason: ReasonCode::StaleAttempt,
                void_grant: false
            })
        );
        assert_eq!(accept_trigger(ReleaseTrigger::UserYes, false, offers_auto(&f)), Ok(()));
    }

    fn all_pass() -> Found {
        Found {
            host_same: true,
            attempt_ready: true,
            grant: Ok(()),
            evidence_fresh: true,
            evidence_same: true,
            policy_current: true,
            route_open: true,
            session_same: true,
            in_scope: true,
            watch_proven: true,
        }
    }

    #[test]
    fn checks_run_in_order_and_only_a_not_ready_attempt_keeps_its_grant() {
        assert_eq!(check(&all_pass()), Ok(()));
        type Case = (fn(&mut Found), ReasonCode, bool);
        let cases: [Case; 11] = [
            (|f| f.host_same = false, ReasonCode::ConsumerUnverified, true),
            (|f| f.attempt_ready = false, ReasonCode::StaleAttempt, false),
            (
                |f| f.grant = Err(ReasonCode::ExpiredGrant),
                ReasonCode::ExpiredGrant,
                true,
            ),
            (
                |f| f.grant = Err(ReasonCode::StaleAttempt),
                ReasonCode::StaleAttempt,
                true,
            ),
            (|f| f.evidence_fresh = false, ReasonCode::StaleEvidence, true),
            (|f| f.evidence_same = false, ReasonCode::EvidenceChanged, true),
            (|f| f.policy_current = false, ReasonCode::StaleAttempt, true),
            (|f| f.session_same = false, ReasonCode::ChangedSession, true),
            (|f| f.route_open = false, ReasonCode::UnsupportedRoute, true),
            (|f| f.in_scope = false, ReasonCode::UnsupportedRoute, true),
            (|f| f.watch_proven = false, ReasonCode::EnforcementUnavailable, true),
        ];
        for (fail, reason, void_grant) in cases {
            let mut f = all_pass();
            fail(&mut f);
            assert_eq!(check(&f), Err(Refused { reason, void_grant }), "{f:?}");
        }
        // Several failures: the first in order wins.
        let mut f = all_pass();
        f.session_same = false;
        f.evidence_same = false;
        f.grant = Err(ReasonCode::ExpiredGrant);
        assert_eq!(check(&f).unwrap_err().reason, ReasonCode::ExpiredGrant);
        f.attempt_ready = false;
        assert_eq!(check(&f), Err(Refused::keep(ReasonCode::StaleAttempt)));
        f.host_same = false;
        assert_eq!(check(&f).unwrap_err().reason, ReasonCode::ConsumerUnverified);
    }

    /// C3: the grant's evidence age is counted from the reading at release, on the monotonic clock (W5V2-N1). A first
    /// reading long before (the tile's time plus the wait for an approval) does not enter; no bound never releases.
    #[test]
    fn the_evidence_age_is_counted_from_the_reading_at_release() {
        let at = Instant::now();
        let secs = Duration::from_secs;
        for (class, reason) in [
            (EvidenceClass::Displayed, Some(ClassReason::LocationFromRequester)),
            (EvidenceClass::Unidentified, Some(ClassReason::LayoutUnknown)),
            (EvidenceClass::Unidentified, Some(ClassReason::DetailsNotRead)),
        ] {
            assert!(evidence_fresh(Some(120), class, reason, Some(at), at), "{class:?}");
            assert!(
                evidence_fresh(Some(120), class, reason, Some(at), at + secs(2)),
                "{class:?}"
            );
            assert!(
                evidence_fresh(Some(120), class, reason, Some(at), at + secs(120)),
                "{class:?}"
            );
            assert!(
                !evidence_fresh(Some(120), class, reason, Some(at), at + secs(121)),
                "{class:?}"
            );
            assert!(
                !evidence_fresh(None, class, reason, Some(at), at),
                "{class:?}: no bound"
            );
            assert!(!evidence_fresh(None, class, reason, None, at), "{class:?}: no bound");
        }
        assert!(evidence_fresh(
            Some(u64::MAX),
            EvidenceClass::Displayed,
            Some(ClassReason::LocationFromRequester),
            Some(at),
            at + secs(1_000_000)
        ));
    }

    /// W5V2-L1: with no reading at release a `displayed` approval is stale (as is any class but `unidentified`); an
    /// `unidentified` approval, made knowing nothing was read, releases without one as before C3.
    #[test]
    fn without_a_reading_at_release_only_an_unidentified_approval_is_fresh() {
        let now = Instant::now();
        assert!(!evidence_fresh(
            Some(120),
            EvidenceClass::Displayed,
            Some(ClassReason::PathNotShown),
            None,
            now
        ));
        assert!(!evidence_fresh(Some(120), EvidenceClass::Identified, None, None, now));
        assert!(evidence_fresh(
            Some(120),
            EvidenceClass::Unidentified,
            Some(ClassReason::LayoutUnknown),
            None,
            now
        ));
        assert!(evidence_fresh(Some(120), EvidenceClass::Unidentified, None, None, now));
        // Contract item 107: a prompt whose name and publisher were read and whose details were not needs the
        // reading at release, as a `displayed` one does.
        assert!(!evidence_fresh(
            Some(120),
            EvidenceClass::Unidentified,
            Some(ClassReason::DetailsNotRead),
            None,
            now
        ));
        // A `displayed` approval refused this way says why: stale evidence, before the comparison.
        let mut f = all_pass();
        f.evidence_fresh = false;
        f.evidence_same = false;
        assert_eq!(check(&f), Err(Refused::void(ReasonCode::StaleEvidence)));
    }

    fn prompt(name: &str, line: Option<&str>) -> Prompt {
        Prompt {
            read_at: "2026-12-08T10:00:00Z".into(),
            layout_known: true,
            kind: PromptKind::Program,
            program_name: Some(name.into()),
            publisher: Some("Unknown".into()),
            publisher_verified: None,
            origin: Some("Hard drive on this computer".into()),
            details_line: line.map(str::to_string),
            details_opened: line.is_some(),
            clsid: None,
        }
    }

    #[test]
    fn evidence_compares_only_what_was_read_both_times() {
        let line = Some("\"C:\\a.exe\" /x");
        let approved = prompt("a.exe", line);
        assert!(unchanged(Some(&approved), Some(&approved)));
        // The details collapsed again: the line is not shown now, which counts as unchanged (N8).
        let collapsed = prompt("a.exe", None);
        assert!(unchanged(Some(&approved), Some(&collapsed)));
        // A line shown now and not read at approval is not compared.
        assert!(unchanged(Some(&collapsed), Some(&approved)));
        // Any field read both times and different is a change, exactly as read.
        assert!(!unchanged(Some(&approved), Some(&prompt("b.exe", line))));
        assert!(!unchanged(Some(&approved), Some(&prompt("a.exe ", line))));
        assert!(!unchanged(
            Some(&approved),
            Some(&prompt("a.exe", Some("\"C:\\a.exe\" /y")))
        ));
        let mut other_publisher = approved.clone();
        other_publisher.publisher = Some("Contoso".into());
        assert!(!unchanged(Some(&approved), Some(&other_publisher)));
        let mut verified = approved.clone();
        verified.publisher_verified = Some(true);
        let mut unverified = approved.clone();
        unverified.publisher_verified = Some(false);
        assert!(!unchanged(Some(&verified), Some(&unverified)));
    }

    #[test]
    fn a_reading_that_fails_at_release_is_a_change() {
        let approved = prompt("a.exe", None);
        assert!(!unchanged(Some(&approved), None));
        let mut unknown = approved.clone();
        unknown.layout_known = false;
        assert!(!unchanged(Some(&approved), Some(&unknown)));
        // Nothing was read at approval (unidentified): nothing to compare.
        assert!(unchanged(None, None));
        assert!(unchanged(Some(&unknown), None));
    }
}
