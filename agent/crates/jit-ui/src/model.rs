//! What each window and notification says, decided from what the broker returned. No Windows calls here, so the
//! wording and the rules (which buttons a state offers, what a timeout means) are unit tested.
//!
//! The UI never decides authorization: every state, deadline, and message comes from the broker. All of its text is
//! untrusted and passes through [`text::plain`] or [`text::line`] before it is shown.

use kajigger_jit_common::states::{
    AttemptState, DecisionState, DisposalState, EvidenceClass, ExchangeState, LeaseState, NextAction, Route,
    WorkloadState,
};
use kajigger_jit_common::ui::{
    Branding, CatalogItemView, ErrorBody, EventKind, ParamChoice, ReasonCode, RequestKind, RequestState, RequestView,
    TechModeState, TechModeView, UiEvent,
};

use crate::text::{self, MAX_LINE, MAX_NAME, MAX_NOTE};

/// Who to call, for the "not available" message and the windows. From the broker's branding when it answered, else
/// from the agent's public status file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contact {
    pub company: String,
    pub phone: String,
    pub email: String,
}

impl Contact {
    pub fn new(company: &str, phone: &str, email: &str) -> Contact {
        Contact {
            company: text::line(company, MAX_NAME),
            phone: text::line(phone, 60),
            email: text::line(email, 254),
        }
    }

    pub fn from_branding(b: &Branding) -> Contact {
        Contact::new(&b.company_name, &b.support_phone, &b.support_email)
    }

    /// `self`, with empty fields taken from `other`.
    pub fn or(&self, other: &Contact) -> Contact {
        let pick = |a: &String, b: &String| if a.is_empty() { b.clone() } else { a.clone() };
        Contact {
            company: pick(&self.company, &other.company),
            phone: pick(&self.phone, &other.phone),
            email: pick(&self.email, &other.email),
        }
    }

    /// "Bayside IT" or "your IT provider".
    pub fn provider(&self) -> String {
        if self.company.is_empty() {
            "your IT provider".to_string()
        } else {
            self.company.clone()
        }
    }

    /// "Contact Bayside IT: 555 0100, help@bayside.example", or nothing when no way to reach them is known.
    pub fn support_line(&self) -> Option<String> {
        let ways: Vec<&str> = [self.phone.as_str(), self.email.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        if ways.is_empty() {
            return None;
        }
        Some(format!("Contact {}: {}", self.provider(), ways.join(", ")))
    }
}

/// What the user sees when the broker cannot be reached. Never an error dump.
pub fn unavailable_text(contact: &Contact) -> String {
    let mut text = "Admin Access is not available on this computer right now.".to_string();
    match contact.support_line() {
        Some(line) => text.push_str(&format!("\n\nFor help, {}{}.", line[..1].to_lowercase(), &line[1..])),
        None => text.push_str("\n\nIf you need help, contact your IT provider."),
    }
    text
}

pub const UNAVAILABLE_TITLE: &str = "Admin Access";

/// What a call that got no answer in time means. It never means yes.
pub const NO_ANSWER_TEXT: &str =
    "No answer was received in time. Nothing was approved by this. Open My requests to see the current state.";

/// What the user sees a request as: one phase decided from its state and the contract 2 fields (route, next action,
/// decision, attempt, disposal). Headlines, list rows, notes, timers, buttons, and notifications all follow it, so a
/// change that keeps the state but changes what the user can do (an approval that outlived its Windows prompt) is
/// still a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    Checking,
    Waiting,
    /// Native route: the wait budget passed while the Windows prompt was open; the request stays with IT.
    StillWithIt,
    NeedsConfirmation,
    /// Approved; the user may choose Run now.
    Ready,
    /// Run now was chosen and the server's go-ahead (a grant) is on its way; on the native route, the approval is
    /// being made ready for the open Windows prompt (the prompt still says "Sent to IT. Waiting.").
    StartPending,
    /// Native route: the approval is ready in the open Windows prompt; the user continues there (Yes, or nothing
    /// where the prompt continues by itself).
    ContinueInPrompt,
    /// The approval was used, and whether the program started could not be confirmed (decision `spent`,
    /// `execution_unconfirmed`). Nothing more can be started with it.
    StartUnconfirmed,
    /// Native route: approved after the prompt closed; the user starts the program again.
    StartAgain,
    Starting,
    Active,
    Closing,
    Ended,
    /// Access ended; removing the temporary account or files continues (D25 disposal).
    EndedCleanup,
    /// An access check failed or could not be made (gap 9).
    EndNotConfirmed,
    Revoked,
    Denied,
    Canceled,
    RequestExpired,
    /// The approval's redemption window passed before it was used (apart from the request expiring).
    ApprovalExpired,
    Superseded,
    Failed,
}

impl Phase {
    /// Running access, shown with its countdown.
    pub fn running(self) -> bool {
        matches!(self, Phase::Starting | Phase::Active | Phase::Closing)
    }

    /// Nothing more happens; an old request in one of these is not news.
    pub fn finished(self) -> bool {
        matches!(
            self,
            Phase::Ended
                | Phase::EndedCleanup
                | Phase::EndNotConfirmed
                | Phase::StartUnconfirmed
                | Phase::Revoked
                | Phase::Denied
                | Phase::Canceled
                | Phase::RequestExpired
                | Phase::ApprovalExpired
                | Phase::Superseded
                | Phase::Failed
        )
    }

    /// The state as words; status never relies on color alone.
    pub fn headline(self) -> &'static str {
        match self {
            Phase::Checking => "Checking your request",
            Phase::Waiting => "Waiting for approval",
            Phase::StillWithIt => "Still with IT: waiting for approval",
            Phase::NeedsConfirmation => "Your confirmation is needed",
            Phase::Ready => "Approved: ready to run",
            Phase::StartPending => "Approved: getting ready to start",
            Phase::ContinueInPrompt => "Approved: continue in the Windows prompt",
            Phase::StartUnconfirmed => "Approval used: start not confirmed",
            Phase::StartAgain => "Approved: start the program again",
            Phase::Starting => "Starting",
            Phase::Active => "Administrator access is active",
            Phase::Closing => "Ending administrator access",
            Phase::Ended => "Administrator access has ended",
            Phase::EndedCleanup => "Access ended; cleanup continues",
            Phase::EndNotConfirmed => "Access could not be confirmed ended",
            Phase::Revoked => "Approval withdrawn",
            Phase::Denied => "Declined",
            Phase::Canceled => "Canceled",
            Phase::RequestExpired => "Request expired",
            Phase::ApprovalExpired => "Approval expired",
            Phase::Superseded => "Joined an earlier request",
            Phase::Failed => "Could not be completed",
        }
    }

    /// The status tone: which glyph and status light the window shows next to the words.
    pub fn tone(self) -> Tone {
        match self {
            Phase::Checking | Phase::Waiting | Phase::StillWithIt => Tone::Waiting,
            Phase::NeedsConfirmation
            | Phase::Ready
            | Phase::StartPending
            | Phase::ContinueInPrompt
            | Phase::StartAgain => Tone::YourMove,
            Phase::StartUnconfirmed => Tone::Warning,
            Phase::Starting | Phase::Active | Phase::Closing => Tone::Running,
            Phase::Ended | Phase::EndedCleanup => Tone::Ended,
            Phase::EndNotConfirmed | Phase::Failed => Tone::Alert,
            Phase::Revoked
            | Phase::Denied
            | Phase::Canceled
            | Phase::RequestExpired
            | Phase::ApprovalExpired
            | Phase::Superseded => Tone::Closed,
        }
    }

    /// Short words for list rows.
    pub fn short(self) -> &'static str {
        match self {
            Phase::Checking => "Checking",
            Phase::Waiting => "Waiting for approval",
            Phase::StillWithIt => "Still with IT",
            Phase::NeedsConfirmation => "Needs your confirmation",
            Phase::Ready => "Approved, not run yet",
            Phase::StartPending => "Getting ready to start",
            Phase::ContinueInPrompt => "Approved: continue in prompt",
            Phase::StartUnconfirmed => "Start not confirmed",
            Phase::StartAgain => "Approved: start it again",
            Phase::Starting => "Starting",
            Phase::Active => "Active",
            Phase::Closing => "Ending",
            Phase::Ended => "Ended",
            Phase::EndedCleanup => "Ended, cleanup continues",
            Phase::EndNotConfirmed => "End not confirmed",
            Phase::Revoked => "Withdrawn",
            Phase::Denied => "Declined",
            Phase::Canceled => "Canceled",
            Phase::RequestExpired => "Expired",
            Phase::ApprovalExpired => "Approval expired",
            Phase::Superseded => "Joined an earlier request",
            Phase::Failed => "Failed",
        }
    }
}

/// How a state looks next to its words: a glyph and one of the brand kit's status lights. Never the only signal: the
/// headline always says the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Asked, nothing decided yet (gray).
    Waiting,
    /// Over without access: declined, withdrawn, canceled, expired (gray).
    Closed,
    /// The user's next step: run it, confirm it, continue in the prompt (the accent color).
    YourMove,
    /// Something to check that is not an alert (amber).
    Warning,
    /// Administrator rights are raised (amber).
    Running,
    /// Access ended; back to standard rights (green).
    Ended,
    /// Something went wrong and IT has to look (red, used for nothing else).
    Alert,
    /// A technician is connected (sky).
    Technician,
}

/// The tone of a request's status window: a technician's own sign-in shows the technician tone while it runs.
pub fn status_tone(r: &RequestView) -> Tone {
    let ph = phase(r);
    if r.kind == RequestKind::Login && ph.running() {
        Tone::Technician
    } else {
        ph.tone()
    }
}

/// What the notification icon shows: its crown takes the brand kit's status light, and its tooltip says the same in
/// words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    /// Not known yet (the broker has not answered): the product's own amber crown.
    Starting,
    /// Nothing open, or only requests waiting for someone else: green.
    Ready,
    /// A request needs the user's answer: amber.
    YourMove,
    /// Administrator rights are raised: amber.
    Active,
    /// Technician Mode or a technician's sign-in is running: sky.
    Technician,
    /// Access could not be confirmed ended, in the last day: red.
    Alert,
    /// Admin Access is not available: a gray gizmo with closed eyes.
    Offline,
}

/// The icon light of a tray state, as the resource ID of the icon the build script embeds for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayLight {
    Product = 1,
    Green = 2,
    Sky = 3,
    Red = 4,
    Offline = 5,
}

impl TrayState {
    pub fn light(self) -> TrayLight {
        match self {
            TrayState::Starting | TrayState::YourMove | TrayState::Active => TrayLight::Product,
            TrayState::Ready => TrayLight::Green,
            TrayState::Technician => TrayLight::Sky,
            TrayState::Alert => TrayLight::Red,
            TrayState::Offline => TrayLight::Offline,
        }
    }

    /// The tooltip: the state in words, so the color is never the only sign.
    pub fn tooltip(self) -> &'static str {
        match self {
            TrayState::Starting | TrayState::Ready => "Admin Access",
            TrayState::YourMove => "Admin Access (your answer is needed)",
            TrayState::Active => "Admin Access (access is active)",
            TrayState::Technician => "Admin Access (Technician Mode is on)",
            TrayState::Alert => "Admin Access (access could not be confirmed ended)",
            TrayState::Offline => "Admin Access (not available right now)",
        }
    }
}

/// How long a request whose end could not be confirmed keeps the icon red.
pub const TRAY_ALERT_SECONDS: i64 = 24 * 3600;

/// The tray state from the broker's availability, the known requests, and Technician Mode. The most urgent wins:
/// not available, an unconfirmed end, a technician, raised rights, the user's answer, then ready.
pub fn tray_state<'a>(
    available: Option<bool>,
    requests: impl IntoIterator<Item = &'a RequestView>,
    techmode: Option<TechModeState>,
    now: i64,
) -> TrayState {
    match available {
        Some(false) => return TrayState::Offline,
        None => return TrayState::Starting,
        Some(true) => {}
    }
    let mut state = TrayState::Ready;
    let rank = |s: TrayState| match s {
        TrayState::Alert => 5,
        TrayState::Technician => 4,
        TrayState::Active => 3,
        TrayState::YourMove => 2,
        _ => 1,
    };
    if matches!(techmode, Some(TechModeState::Active | TechModeState::Paused)) {
        state = TrayState::Technician;
    }
    for r in requests {
        let ph = phase(r);
        let s = match status_tone(r) {
            Tone::Alert if ph == Phase::EndNotConfirmed => {
                let recent = text::parse_time(&r.created_at).is_some_and(|t| now - t < TRAY_ALERT_SECONDS);
                if recent {
                    TrayState::Alert
                } else {
                    continue;
                }
            }
            Tone::Technician => TrayState::Technician,
            Tone::Running => TrayState::Active,
            Tone::YourMove => TrayState::YourMove,
            _ => continue,
        };
        if rank(s) > rank(state) {
            state = s;
        }
    }
    state
}

/// The request came from "Request access from IT" in a Windows prompt (the native route).
pub fn is_native(r: &RequestView) -> bool {
    r.route == Some(Route::NativeUac)
}

pub fn phase(r: &RequestView) -> Phase {
    match r.state {
        RequestState::Captured | RequestState::Evaluating => Phase::Checking,
        RequestState::AwaitingApproval => {
            if is_native(r) && r.reason_code == Some(ReasonCode::NativeWaitExpired) {
                Phase::StillWithIt
            } else {
                Phase::Waiting
            }
        }
        RequestState::AwaitingConfirmation => Phase::NeedsConfirmation,
        RequestState::Authorized | RequestState::Approved => approved_phase(r),
        // A running request whose lease has moved on is shown as the lease is: a native request's listed view keeps
        // `active` after its lease closed, with only `lease_state` saying so (lab 0.1.29). Only forward, never back.
        RequestState::Starting | RequestState::Active | RequestState::Closing => match r.lease_state {
            Some(LeaseState::AccessClosed) => match r.disposal {
                Some(DisposalState::Pending | DisposalState::Retrying | DisposalState::Intervention) => {
                    Phase::EndedCleanup
                }
                _ => Phase::Ended,
            },
            Some(LeaseState::ClosureUnverified) => Phase::EndNotConfirmed,
            Some(LeaseState::Closing) => Phase::Closing,
            Some(LeaseState::Active) if r.state == RequestState::Starting => Phase::Active,
            // A native lease has a lease state for as long as the broker knows it; a running native request whose
            // lease it no longer knows (its journal pruned the closed lease) has ended (W6L-L1).
            None if is_native(r) && r.lease_id.as_deref().is_some_and(|l| !l.is_empty()) => Phase::Ended,
            _ => match r.state {
                RequestState::Starting => Phase::Starting,
                RequestState::Active => Phase::Active,
                _ => Phase::Closing,
            },
        },
        RequestState::Closed | RequestState::AccessClosed => match r.disposal {
            Some(DisposalState::Pending | DisposalState::Retrying | DisposalState::Intervention) => Phase::EndedCleanup,
            _ => Phase::Ended,
        },
        RequestState::CleanupPending => Phase::EndedCleanup,
        RequestState::ClosureUnverified => Phase::EndNotConfirmed,
        RequestState::Revoked => Phase::Revoked,
        RequestState::Denied => Phase::Denied,
        RequestState::Canceled => Phase::Canceled,
        RequestState::Expired => {
            if r.reason_code == Some(ReasonCode::ApprovalExpired) || r.decision == Some(DecisionState::Expired) {
                Phase::ApprovalExpired
            } else {
                Phase::RequestExpired
            }
        }
        RequestState::Superseded => Phase::Superseded,
        RequestState::Failed => Phase::Failed,
    }
}

fn approved_phase(r: &RequestView) -> Phase {
    if r.decision == Some(DecisionState::Spent) {
        return Phase::StartUnconfirmed;
    }
    let attempt_ended = matches!(
        r.attempt,
        Some(AttemptState::Canceled | AttemptState::Stale | AttemptState::Expired)
    );
    if is_native(r) {
        // The prompt that asked is gone (or never got the approval): the next prompt uses it.
        if r.next_action == Some(NextAction::RestartProgram) || attempt_ended {
            Phase::StartAgain
        } else if matches!(r.attempt, Some(AttemptState::Ready | AttemptState::Released)) {
            Phase::ContinueInPrompt
        } else {
            // Observed, verified, waiting, or not said: the prompt does not show the approval yet.
            Phase::StartPending
        }
    } else if r.next_action == Some(NextAction::Wait)
        || r.decision == Some(DecisionState::Reserved)
        || (!attempt_ended && matches!(r.attempt, Some(AttemptState::Waiting | AttemptState::Ready)))
    {
        Phase::StartPending
    } else {
        Phase::Ready
    }
}

/// What the broker could verify about the program of a native request. A native prompt is `displayed` or
/// `unidentified` (gate review rerun ruling, R2): its location line is whatever the requesting program said, so
/// nothing here ever says the program was checked. While the request is still being checked, no class is not a
/// result.
pub fn evidence_text(class: Option<EvidenceClass>, ph: Phase) -> &'static str {
    match class {
        // One text for every `class_reason`, `location_from_requester` included (the file the requesting program
        // named passed every check, and nothing shows Windows starts that file): the UI pipe does not carry the
        // reason, and this is true of each. `identified` is invalid on the native route; an older broker's is read
        // the same way rather than as a check.
        Some(EvidenceClass::Identified | EvidenceClass::Displayed) => {
            "Not possible from the prompt. Windows showed the program's name and publisher, but the prompt cannot \
             show which file Windows starts."
        }
        Some(EvidenceClass::Unidentified) => "Not done. Admin Access could not tell which program this is.",
        None if ph == Phase::Checking => "Not known yet.",
        None => "Not done. Admin Access did not report a check of this file.",
    }
}

/// The credential exchange of a native lease, in words. The started program is never named: which file Windows
/// started is not known from the prompt (rerun R2), so all that is known is that something started under the account.
pub fn exchange_text(x: ExchangeState) -> &'static str {
    match x {
        ExchangeState::Started => "a program started under the temporary account",
        ExchangeState::Prepared => "waiting for you to choose Yes in the Windows prompt",
        ExchangeState::Released => "signing in the temporary administrator",
        ExchangeState::Authenticated => "the temporary administrator is signed in",
        ExchangeState::Failed => "the sign-in failed, so nothing ran",
        ExchangeState::Unused => "the approval was not used, so nothing ran",
        ExchangeState::Dropped => "the Windows prompt did not take the approval, so nothing ran",
        ExchangeState::Unconfirmed => "Windows took the approval; the start could not be confirmed",
    }
}

/// What the program under the temporary account is doing. Only `ended` says it finished: with `no_process` (normal
/// for Windows Installer, whose work runs in its service) whether it finished is not known.
pub fn workload_text(w: WorkloadState) -> &'static str {
    match w {
        WorkloadState::NotStarted => "not started yet",
        WorkloadState::Running => "running",
        WorkloadState::Ended => "finished",
        WorkloadState::NoProcess => "no program was seen running, so whether it finished is not known",
        WorkloadState::Terminated => "closed by Admin Access",
    }
}

/// Where the request came from, for native requests.
pub const NATIVE_SOURCE: &str = "the Windows prompt (More choices, then Request access from IT)";

/// The broker's default text for a `native_retry` event with no text of its own (contract 11.6).
pub const NATIVE_RETRY_TEXT: &str =
    "Approved. Start the program again, choose More choices, then Request access from IT.";

/// The explanation at the top of the request form opened by a `native_handoff` event (fallback only, contract 11.9).
pub const HANDOFF_TEXT: &str = "You closed the Windows prompt. Choose the program you were trying to start and send \
     the request. Admin Access asks IT for you and tells you when you can run it.";

/// The timer a request's status window shows, if any: when the request, the approval, or the access ends.
pub fn status_timer(r: &RequestView) -> Option<(text::Timer, i64)> {
    let at = |s: Option<&String>| s.map(String::as_str).and_then(text::parse_time);
    match phase(r) {
        Phase::Waiting | Phase::StillWithIt | Phase::NeedsConfirmation => {
            at(r.expires_at.as_ref()).map(|t| (text::Timer::Request, t))
        }
        // A contract 1 broker has no approval time of its own: the request's expiry bounds it.
        Phase::Ready | Phase::StartPending | Phase::ContinueInPrompt | Phase::StartAgain => {
            at(r.approval_expires_at.as_ref().or(r.expires_at.as_ref())).map(|t| (text::Timer::Approval, t))
        }
        p if p.running() => at(r.deadline.as_ref()).map(|t| (text::Timer::Access, t)),
        _ => None,
    }
}

/// The access class, a mandatory field on every running-access display (design 11).
pub fn access_class(kind: RequestKind) -> &'static str {
    match kind {
        RequestKind::App => "Elevated application (runs as a temporary administrator account)",
        RequestKind::Task => "Restricted task (one approved change)",
        RequestKind::Techmode => "Technician Mode",
        RequestKind::Login => "Technician sign-in (temporary administrator account)",
        // A kind from a newer broker: nothing more is claimed than what it is.
        RequestKind::Other => "Administrator access",
    }
}

/// Plain words for a reason category, used when the broker sends no message of its own. Each says what happened
/// and what the user can do next.
pub fn reason_text(code: ReasonCode) -> &'static str {
    match code {
        ReasonCode::PolicyDenied => "Your organization's rules do not allow this.",
        ReasonCode::MalwareDetected => {
            "Security scanning found a threat in this file, so it cannot be run with administrator rights."
        }
        ReasonCode::StaleEvidence => "The information about this file is out of date. Please ask again.",
        ReasonCode::ScanUnavailable => "The file could not be checked for malware right now.",
        ReasonCode::AuthenticationRequired => "A technician needs to sign in first.",
        ReasonCode::OutsideTechnicianScope => "That is not part of what the technician allowed.",
        ReasonCode::ChangedArtifact => {
            "The file changed after the request, so the approval no longer applies. Please ask again."
        }
        ReasonCode::ChangedSession => {
            "You signed in again or switched sessions, so the approval no longer applies. Please ask again."
        }
        ReasonCode::ExpiredGrant => "The approval ran out before it was used. Please ask again.",
        ReasonCode::AlreadyConsumed => "This approval was already used.",
        ReasonCode::EnforcementUnavailable => "This computer cannot enforce the limits this access needs.",
        ReasonCode::ConnectivityRequired => "This needs a connection to your IT provider, and the computer is offline.",
        ReasonCode::LaunchFailed => "The program could not be started.",
        ReasonCode::CleanupPending => "Earlier access is still being cleaned up. Please try again shortly.",
        ReasonCode::RateLimited => "There have been too many requests. Please wait a while and try again.",
        ReasonCode::Cooldown => "This was declined recently. You can ask again later.",
        ReasonCode::UnsupportedArtifact => {
            "Only programs (.exe) and Windows Installer packages (.msi) on a local drive can be requested."
        }
        ReasonCode::Halted => "Admin Access is paused on this computer by your IT provider.",
        ReasonCode::JournalUnavailable => "Admin Access cannot keep its records right now, so it is turned off.",
        ReasonCode::BadRequest => "The request was incomplete.",
        ReasonCode::Internal => "Something went wrong.",
        // Contract 2 (section 7.3).
        ReasonCode::StaleAttempt => "That try no longer matched the approval, so nothing was started. Try again.",
        ReasonCode::UnsupportedRoute => {
            "Asking from the Windows prompt is not available on this computer. Instead, open the Admin Access icon \
             near the clock and choose Request administrator access."
        }
        ReasonCode::ExecutionUnconfirmed => {
            "It could not be confirmed whether the program started; it may have run. Your IT provider has been told."
        }
        ReasonCode::AccessClosureUnverified => {
            "Removing the administrator access could not be confirmed. Your IT provider has been told."
        }
        ReasonCode::DisposalPending => {
            "Administrator access has ended. The temporary account and its files are still being deleted."
        }
        ReasonCode::ScanPending => {
            "The file is still being checked for malware. The request goes on when that is done."
        }
        ReasonCode::ApprovalExpired => "The approval was not used in time, so nothing was started. You can ask again.",
        ReasonCode::UpdateRequired => {
            "Admin Access on this computer needs an update before it can do this. Contact your IT provider."
        }
        ReasonCode::ConsumerUnverified => {
            "The Windows prompt could not be verified, so nothing was given to it. Start the program again."
        }
        ReasonCode::ProgramUnidentified => {
            "Admin Access could not tell which program the Windows prompt is for, so it cannot ask IT from there. \
             Instead, open the Admin Access icon near the clock and choose Request administrator access."
        }
        ReasonCode::EvidenceChanged => {
            "What the Windows prompt showed changed after the approval, so it was not used. Please ask again."
        }
        ReasonCode::PromptClosed => {
            "The Windows prompt closed. If IT approves, start the program again and choose Request access from IT."
        }
        ReasonCode::NativeWaitExpired => {
            "IT has not answered yet. The request stays with IT, and you can choose No in the Windows prompt. If it \
             is approved later, start the program again."
        }
        ReasonCode::CredentialUnused => {
            "Windows did not use the approval, so nothing ran. Ask again if you still need it."
        }
        ReasonCode::SignInFailed => {
            "Windows could not sign in the temporary administrator, so nothing ran. Ask again, or contact your IT \
             provider."
        }
        ReasonCode::NativeMismatch => {
            "The program that started was not the one that was approved, so it was closed. Your IT provider has been \
             told."
        }
        ReasonCode::CredentialDropped => {
            "The Windows prompt did not take the approval, so nothing ran. Start the program again to use it."
        }
        ReasonCode::SignInUnobserved => {
            "Windows took the approval, but Admin Access could not confirm that the program started. It may have run."
        }
        // N15 and the rerun ruling: a `displayed` prompt under `native_displayed: deny` whose file did not pass every
        // check (`class_reason` other than `location_from_requester`).
        ReasonCode::ProgramUnexamined => {
            "Admin Access could not confirm which file this Windows prompt would start, and your IT provider allows \
             only confirmed programs from the prompt. Instead, open the Admin Access icon near the clock and choose \
             Request administrator access."
        }
        // Delegation item 68: after a `native_mismatch` the server holds the device's native route.
        ReasonCode::NativeRouteHeld => {
            "Your IT provider has paused approvals from Windows prompts on this device until they check it. Contact \
             your IT provider."
        }
        // Delegation item 81: evidence of use came from a grant that no longer holds the decision's slot.
        ReasonCode::GrantReused => {
            "Admin Access saw this approval used in an unexpected way, so it was withdrawn and your IT provider has \
             been told. Ask again if you still need it."
        }
        // C18: the server revokes the unused decisions of a Technician Mode lease when the lease ends.
        ReasonCode::TechmodeEnded => "Technician Mode ended, so this request was closed.",
        // Contract section 6, "Device moves": nothing of one organization carries over to another.
        ReasonCode::DeviceClientChanged => {
            "This device moved to another organization, so its admin access requests and approvals ended."
        }
    }
}

/// A refused call, for a window's message line: the broker's safe text (or the category's), and a reference the
/// help desk can look up.
pub fn error_text(err: &ErrorBody) -> String {
    let message = text::plain(&err.message, MAX_LINE);
    let mut out = if message.is_empty() {
        reason_text(err.code).to_string()
    } else {
        message
    };
    let reference = text::line(&err.correlation_id, 64);
    if !reference.is_empty() {
        out.push_str(&format!("\nReference: {reference}"));
    }
    out
}

/// The one action a state offers besides canceling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Primary {
    RunNow,
    Confirm,
    EndAccess,
}

impl Primary {
    pub fn label(self) -> &'static str {
        match self {
            Primary::RunNow => "&Run now",
            Primary::Confirm => "&Confirm...",
            Primary::EndAccess => "&End access",
        }
    }
}

/// Everything the status window shows for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusView {
    pub title: String,
    pub headline: String,
    /// The glyph and status light next to the headline.
    pub tone: Tone,
    /// One line under the headline: what the request is for.
    pub subject: String,
    /// Multi-line, read-only details (the request ID can be selected and copied).
    pub details: String,
    pub primary: Option<Primary>,
    pub can_cancel: bool,
    /// The timer line: when the request, the approval, or the running access ends (see [`status_timer`]).
    pub timer: Option<(text::Timer, i64)>,
    /// A line under the timer.
    pub note: String,
}

/// Facts the status window needs besides the request itself.
pub struct StatusContext<'a> {
    pub contact: &'a Contact,
    pub device: &'a str,
    pub branding: &'a Branding,
    /// When the broker says a declined request can be asked again (optional extension, see the README).
    pub cooldown_until: Option<i64>,
    pub clock: &'a dyn Fn(i64) -> String,
}

pub fn display_name(r: &RequestView) -> String {
    let name = text::line(&r.display_name, MAX_NAME);
    if !name.is_empty() {
        return name;
    }
    let file = text::path(text::file_name(&r.path), MAX_NAME);
    if file.is_empty() {
        "Admin Access request".to_string()
    } else {
        file
    }
}

pub fn status_view(r: &RequestView, cx: &StatusContext) -> StatusView {
    let name = display_name(r);
    let ph = phase(r);
    let native = is_native(r);
    let mut lines: Vec<String> = Vec::new();
    let provider = cx.contact.provider();
    let who = capitalize(&provider);

    if ph.running() {
        // The mandatory fields of running access (design 11): company, device, application, access class, expiry.
        lines.push(format!(
            "Company: {}",
            if cx.contact.company.is_empty() {
                "(not set)"
            } else {
                &cx.contact.company
            }
        ));
        if !cx.device.is_empty() {
            lines.push(format!("Computer: {}", text::line(cx.device, MAX_NAME)));
        }
    }
    // Native names and paths are what the Windows prompt showed (contract 11.3): labeled as such.
    let shown = if native { " (as shown by Windows)" } else { "" };
    lines.push(format!("{}{shown}: {name}", subject_label(r.kind)));
    let path = text::path(&r.path, 1024);
    if !path.is_empty() && r.kind == RequestKind::App {
        lines.push(format!("File{shown}: {path}"));
    }
    lines.push(format!("Access: {}", access_class_of(r)));
    if native {
        lines.push(format!("Asked from: {NATIVE_SOURCE}"));
        lines.push(format!("File check: {}", evidence_text(r.evidence_class, ph)));
    }
    lines.push(format!("Status: {}", ph.headline()));
    if let (true, Some(x)) = (native, r.exchange) {
        lines.push(format!("Windows: {}", exchange_text(x)));
    }
    if let Some(w) = r.workload {
        lines.push(format!("Program run: {}", workload_text(w)));
    }
    if matches!(ph, Phase::Ended | Phase::EndedCleanup | Phase::EndNotConfirmed) {
        match r.disposal {
            Some(DisposalState::Pending | DisposalState::Retrying) => {
                lines.push("Cleanup: the temporary account and its files are still being deleted.".into())
            }
            Some(DisposalState::Intervention) => lines.push(format!(
                "Cleanup: the temporary account or its files could not be deleted yet. {who} has been told."
            )),
            Some(DisposalState::Complete) => lines.push("Cleanup: done.".into()),
            Some(DisposalState::NotRequired) | None => {}
        }
    }
    let id = text::line(&r.request_id, 64);
    match r.server_request_id {
        Some(n) => lines.push(format!("Request ID: {id} (number {n} at {provider})")),
        None => lines.push(format!("Request ID: {id}")),
    }
    if r.attempts > 1 {
        lines.push(format!(
            "Asked {} times. Asking again joins this request; it does not start a new one.",
            r.attempts
        ));
    }
    if let Some(at) = text::parse_time(&r.created_at) {
        lines.push(format!("Asked at: {}", (cx.clock)(at)));
    }

    let message = r
        .user_message
        .as_deref()
        .map(|m| text::plain(m, MAX_NOTE))
        .unwrap_or_default();
    let mut primary = None;
    match ph {
        Phase::NeedsConfirmation => primary = Some(Primary::Confirm),
        // Run now only where the broker says it is the next step (or a contract 1 broker says nothing).
        Phase::Ready if run_now_offered(r) => primary = Some(Primary::RunNow),
        Phase::Active if r.lease_id.is_some() => primary = Some(Primary::EndAccess),
        _ => {}
    }
    let note = phase_note(ph, r, cx, &who);
    if ph == Phase::Denied {
        if let Some(until) = cx.cooldown_until {
            lines.push(format!("You can ask again after {}.", (cx.clock)(until)));
        } else if r.reason_code == Some(ReasonCode::Cooldown) {
            lines.push(reason_text(ReasonCode::Cooldown).to_string());
        }
    }
    if !message.is_empty() {
        let label = if ph == Phase::Denied {
            "Message from "
        } else {
            "Note from "
        };
        lines.push(String::new());
        lines.push(format!("{label}{provider}:"));
        lines.push(message);
    } else if ph == Phase::Denied {
        let custom = text::plain(&cx.branding.denied_text, MAX_NOTE);
        if !custom.is_empty() {
            lines.push(String::new());
            lines.push(custom);
        }
    }
    if let Some(line) = reason_line(ph, r.reason_code) {
        lines.push(line);
    }
    if matches!(ph, Phase::Denied | Phase::Failed) || r.next_action == Some(NextAction::ContactIt) {
        if let Some(support) = cx.contact.support_line() {
            lines.push(String::new());
            lines.push(format!("{support}."));
        }
    }
    let can_cancel = matches!(
        ph,
        Phase::Checking
            | Phase::Waiting
            | Phase::StillWithIt
            | Phase::NeedsConfirmation
            | Phase::Ready
            | Phase::ContinueInPrompt
            | Phase::StartAgain
    );
    StatusView {
        title: format!("Admin Access: {name}"),
        headline: ph.headline().to_string(),
        tone: status_tone(r),
        subject: name.clone(),
        details: lines.join("\n"),
        primary,
        can_cancel,
        timer: status_timer(r),
        note,
    }
}

/// Run now is offered on an approval only where the broker says it is the next step, or a contract 1 broker says
/// nothing.
fn run_now_offered(r: &RequestView) -> bool {
    matches!(r.next_action, None | Some(NextAction::RunNow))
}

/// Nothing ran with administrator rights: the approval never reached a sign-in, or Windows did not use it.
pub fn nothing_ran(r: &RequestView) -> bool {
    matches!(
        r.exchange,
        Some(ExchangeState::Failed | ExchangeState::Unused | ExchangeState::Dropped)
    ) || matches!(
        r.reason_code,
        Some(
            ReasonCode::SignInFailed
                | ReasonCode::CredentialUnused
                | ReasonCode::CredentialDropped
                | ReasonCode::ConsumerUnverified
                | ReasonCode::EvidenceChanged
                | ReasonCode::StaleAttempt
        )
    )
}

/// The reason line under the details, where the reason says something the phase does not.
fn reason_line(ph: Phase, code: Option<ReasonCode>) -> Option<String> {
    let code = code?;
    let shown = match ph {
        Phase::Denied
        | Phase::Failed
        | Phase::RequestExpired
        | Phase::ApprovalExpired
        | Phase::EndNotConfirmed
        | Phase::Revoked
        | Phase::Canceled => true,
        // How the access ended matters most after it ended (a program that was closed, a sign-in that failed).
        Phase::Ended | Phase::EndedCleanup | Phase::Closing | Phase::StartUnconfirmed => {
            code != ReasonCode::DisposalPending
        }
        // An approval whose last try did not go through: why, so the next try can go better.
        Phase::Ready | Phase::StartAgain | Phase::StartPending | Phase::ContinueInPrompt => {
            !matches!(code, ReasonCode::PromptClosed | ReasonCode::NativeWaitExpired)
        }
        _ => false,
    };
    (shown && code != ReasonCode::Cooldown).then(|| {
        let label = if matches!(
            ph,
            Phase::Ready | Phase::StartAgain | Phase::StartPending | Phase::ContinueInPrompt
        ) {
            "Last try"
        } else {
            "Reason"
        };
        format!("{label}: {}", reason_text(code))
    })
}

/// The line under the status: what happens next, and what the user can do.
fn phase_note(ph: Phase, r: &RequestView, cx: &StatusContext, who: &str) -> String {
    let native = is_native(r);
    let running_note = "Closing this window does not end access. Choose End access when you are done.";
    match ph {
        Phase::Checking if native => {
            "Admin Access is reading what the Windows prompt shows. This takes a few seconds.".into()
        }
        Phase::Checking => "Admin Access is checking the file. This can take a minute.".into(),
        Phase::Waiting if native => format!(
            "{who} has your request. You can choose No in the Windows prompt; the request stays open. If it is \
             approved after the prompt closes, you will be asked to start the program again."
        ),
        Phase::Waiting => {
            format!("{who} has been asked. You can close this window; you will be told when there is an answer.")
        }
        Phase::StillWithIt => format!(
            "No answer yet. The request stays with {}. You can choose No in the Windows prompt now; if it is \
             approved later, you will be asked to start the program again.",
            cx.contact.provider()
        ),
        Phase::NeedsConfirmation => {
            "A rule allows this once you confirm it. Nothing starts until you choose Confirm.".into()
        }
        Phase::Ready if r.next_action == Some(NextAction::ContactIt) => format!(
            "Contact {} to go on with this approval. Nothing starts from here.",
            cx.contact.provider()
        ),
        Phase::Ready if !run_now_offered(r) => {
            "Nothing starts from here yet. This window updates when there is a next step.".into()
        }
        Phase::Ready => {
            let custom = text::plain(&cx.branding.approved_text, MAX_NOTE);
            if custom.is_empty() {
                "Nothing starts until you choose Run now. If you do not need it anymore, cancel the request.".into()
            } else {
                format!("{custom}\nNothing starts until you choose Run now.")
            }
        }
        Phase::StartPending if native => {
            "Approved. Admin Access is getting it ready in the Windows prompt; keep the prompt open.".into()
        }
        Phase::StartPending => "Getting the go-ahead to start. This takes a few seconds.".into(),
        Phase::ContinueInPrompt => "Continue in the Windows prompt: choose Yes if it asks. The program runs as a \
             temporary administrator, not as you."
            .into(),
        Phase::StartUnconfirmed => {
            format!("It may have run. Nothing more can be started with it. {who} has been told.")
        }
        Phase::StartAgain => "Start the program again. When Windows asks for an administrator, choose More \
             choices, then Request access from IT. The approval is used then; you do not need to ask again."
            .into(),
        Phase::Starting if native && r.exchange == Some(ExchangeState::Prepared) => {
            "Continue in the Windows prompt: choose Yes if it asks.".into()
        }
        Phase::Starting if native => {
            "Windows is signing in the temporary administrator and starting the program.".into()
        }
        Phase::Starting | Phase::Active if native => format!(
            "The program runs as a temporary administrator, not as you. Anything it saves in that account's \
             profile is deleted afterward. {running_note}"
        ),
        Phase::Starting | Phase::Active => running_note.into(),
        Phase::Closing => "Administrator rights are being removed. This window updates when that is done.".into(),
        Phase::Ended if nothing_ran(r) => "Nothing ran with administrator rights.".into(),
        Phase::Ended if r.workload == Some(WorkloadState::Ended) => {
            "The program finished. Administrator rights for this request have been removed.".into()
        }
        Phase::Ended => "Administrator rights for this request have been removed.".into(),
        Phase::EndedCleanup => format!(
            "{} Deleting the temporary account or files is not finished; {} is told if it does not complete.",
            if nothing_ran(r) {
                "Nothing ran with administrator rights."
            } else {
                "Administrator rights have been removed."
            },
            cx.contact.provider()
        ),
        Phase::EndNotConfirmed => {
            format!("Administrator rights were being removed, but this could not be confirmed. {who} has been told.")
        }
        Phase::Revoked => "The approval was withdrawn. Nothing more can be started with it.".into(),
        Phase::Canceled => "Nothing was started.".into(),
        Phase::RequestExpired => "It was not approved in time, so nothing was started. You can ask again.".into(),
        Phase::ApprovalExpired => {
            "The approval was not used in time, so nothing was started. You can ask again.".into()
        }
        Phase::Superseded => "An earlier request for the same thing was already open, so this one joined it. Open \
             that request in My requests to follow it."
            .into(),
        Phase::Denied | Phase::Failed => String::new(),
    }
}

/// The access class of a request: a native request runs what Windows starts, as a temporary administrator.
pub fn access_class_of(r: &RequestView) -> &'static str {
    if is_native(r) {
        "Program started by Windows (runs as a temporary administrator account)"
    } else {
        access_class(r.kind)
    }
}

/// What the request is about, as the label before its name.
fn subject_label(kind: RequestKind) -> &'static str {
    match kind {
        RequestKind::App => "Program",
        RequestKind::Task => "Task",
        RequestKind::Techmode => "Technician Mode",
        RequestKind::Login => "Technician session",
        RequestKind::Other => "Name",
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// The question asked (Yes/No, default No) before an action that starts or ends something, so a stray Enter or
/// click never does it.
pub fn confirm_question(primary: Primary, kind: RequestKind, name: &str) -> String {
    match primary {
        Primary::RunNow => format!(
            "Start {name} with administrator rights now?\n\nIt runs as a temporary administrator account until it \
             closes or the approved time is up."
        ),
        Primary::Confirm => format!(
            "Start {name} with administrator rights?\n\nA rule set by your IT provider allows this after you \
             confirm. Choose Start only if you started this request yourself and you trust it."
        ),
        Primary::EndAccess if kind == RequestKind::Login => "End this technician session now?\n\nThis temporary \
             account is signed out and removed, and everything running in it is closed. Save your work first."
            .to_string(),
        Primary::EndAccess => format!(
            "End administrator access for {name} now?\n\nThe program started with administrator rights will be closed. \
             Save your work in it first."
        ),
    }
}

/// The buttons of the question [`confirm_question`] asks: the verb that does it, and the one that does not (the
/// default, which Enter and Esc also choose).
pub fn confirm_buttons(primary: Primary, kind: RequestKind) -> (&'static str, &'static str) {
    match primary {
        Primary::RunNow => ("&Run now", "&Not now"),
        Primary::Confirm => ("&Start", "&Not now"),
        Primary::EndAccess if kind == RequestKind::Login => ("&End session", "&Not now"),
        Primary::EndAccess => ("&End access", "&Not now"),
    }
}

/// One row of "My requests".
pub fn list_line(r: &RequestView, clock: &dyn Fn(i64) -> String) -> String {
    let when = text::parse_time(&r.created_at).map(clock).unwrap_or_default();
    let mut row = format!("{}: {}", phase(r).short(), display_name(r));
    if !when.is_empty() {
        row.push_str(&format!(" ({when})"));
    }
    row
}

/// What the request form checks before sending. The broker checks again; this only spares a round trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormInput {
    pub reason: String,
    pub ticket: Option<String>,
}

pub const MAX_REASON: usize = 1000;
pub const MAX_TICKET: usize = 32;
/// The contract limit for program arguments: 8 KiB counted as UTF-8 bytes (8192 pass, 8193 are refused).
pub const MAX_ARGUMENTS_BYTES: usize = 8192;
/// The arguments box's own limit, in UTF-16 units. No text of at most 8192 UTF-8 bytes needs more units than that,
/// so the box never stops a valid entry; `check_arguments` enforces the byte limit.
pub const MAX_ARGUMENTS_UNITS: usize = MAX_ARGUMENTS_BYTES;

/// Checks the argument string in UTF-8 bytes, as the broker does, so the user learns why it is refused.
pub fn check_arguments(arguments: &str) -> Result<(), String> {
    if arguments.len() > MAX_ARGUMENTS_BYTES {
        return Err(
            "The arguments are too long (at most 8 KiB; characters outside basic Latin count as more \
                    than one)."
                .to_string(),
        );
    }
    Ok(())
}

pub fn check_form(reason: &str, ticket: &str, reason_required: bool) -> Result<FormInput, String> {
    let reason = text::plain(reason, MAX_REASON);
    if reason_required && reason.is_empty() {
        return Err("Please say why you need administrator access. A technician reads this.".to_string());
    }
    let ticket = ticket.trim();
    if ticket.chars().count() > MAX_TICKET {
        return Err(format!("A ticket number can be at most {MAX_TICKET} characters."));
    }
    if !ticket
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " #-_./".contains(c))
    {
        return Err("A ticket number can contain letters, digits, spaces, and # - _ . / only.".to_string());
    }
    Ok(FormInput {
        reason,
        ticket: if ticket.is_empty() {
            None
        } else {
            Some(ticket.to_string())
        },
    })
}

/// Catalog parameters are offered as fixed choices only; there is never a free-text field. Items whose parameters
/// cannot be shown that way are listed but cannot be run from here.
pub const MAX_PARAMS: usize = 4;

pub fn catalog_runnable(item: &CatalogItemView) -> Result<(), String> {
    if item.params.len() > MAX_PARAMS {
        return Err("This task has more settings than this window can show. Ask your IT provider to run it.".into());
    }
    if item
        .params
        .iter()
        .any(|p| p.choices.is_empty() || p.name.trim().is_empty())
    {
        return Err("This task has no choices to pick from. Ask your IT provider to run it.".into());
    }
    Ok(())
}

/// The parameters to send: for each, the choice at the picked position. `None` if any pick is missing or out of
/// range, so nothing outside the offered choices is ever sent.
pub fn catalog_params(
    item: &CatalogItemView,
    picks: &[Option<usize>],
) -> Option<serde_json::Map<String, serde_json::Value>> {
    if catalog_runnable(item).is_err() || picks.len() != item.params.len() {
        return None;
    }
    let mut out = serde_json::Map::new();
    for (param, pick) in item.params.iter().zip(picks) {
        let choice = param.choices.get((*pick)?)?;
        out.insert(param.name.clone(), serde_json::Value::String(choice.clone()));
    }
    Some(out)
}

/// The first row of every settings drop-down: a prompt, not a value. Nothing is preselected, not even when there is
/// only one choice, because a settings change must name what it applies (the server has no defaults on purpose).
pub fn choice_prompt(label: &str) -> String {
    let label = text::line(label, 60);
    let first_word = label.split_whitespace().next().unwrap_or("");
    // "DNS servers" keeps its capitals; "Network adapter" reads as "Choose network adapter".
    let keep = first_word.chars().filter(|c| c.is_alphabetic()).all(char::is_uppercase) && first_word.len() > 1;
    let mut chars = label.chars();
    let label = match chars.next() {
        Some(c) if !keep => c.to_lowercase().chain(chars).collect(),
        _ => label,
    };
    if label.is_empty() {
        "Choose one".into()
    } else {
        format!("Choose {label}")
    }
}

/// The rows of a settings drop-down: the prompt, then the choices policy allows.
pub fn choice_rows(param: &ParamChoice) -> Vec<String> {
    std::iter::once(choice_prompt(&param.label))
        .chain(param.choices.iter().map(|c| text::line(c, MAX_NAME)))
        .collect()
}

/// The choice a drop-down row stands for: `None` for the prompt row or no selection.
pub fn pick_of_row(row: Option<usize>) -> Option<usize> {
    row.and_then(|r| r.checked_sub(1))
}

/// Catalog categories (contract section 6) in the order they are shown: wire value and display name.
pub const CATEGORIES: [(&str, &str); 5] = [
    ("applications", "Applications"),
    ("software", "Software installs"),
    ("settings", "Settings changes"),
    ("tasks", "Tasks"),
    ("diagnostics", "Diagnostics"),
];
/// Where an item without a known category goes.
pub const OTHER_CATEGORY: &str = "Other";

/// The position of a category in [`CATEGORIES`], or `CATEGORIES.len()` for a missing or unknown one ("Other").
pub fn category_index(key: Option<&str>) -> usize {
    let key = key.map(str::trim).unwrap_or_default();
    CATEGORIES
        .iter()
        .position(|(k, _)| k.eq_ignore_ascii_case(key))
        .unwrap_or(CATEGORIES.len())
}

pub fn category_name(index: usize) -> &'static str {
    CATEGORIES.get(index).map(|(_, name)| *name).unwrap_or(OTHER_CATEGORY)
}

/// The choices of the category drop-down: all items first, then each category that has items, in the fixed order,
/// with how many items it has. `None` stands for all categories.
pub fn category_filters(cats: &[usize]) -> Vec<(Option<usize>, String)> {
    let mut out = vec![(None, format!("All categories ({})", cats.len()))];
    for index in 0..=CATEGORIES.len() {
        let count = cats.iter().filter(|c| **c == index).count();
        if count > 0 {
            out.push((Some(index), format!("{} ({count})", category_name(index))));
        }
    }
    out
}

/// The items to list for a category filter, as positions into the item list: grouped in category order, keeping
/// the broker's order within a category.
pub fn visible_items(cats: &[usize], filter: Option<usize>) -> Vec<usize> {
    let mut out: Vec<usize> = (0..cats.len())
        .filter(|i| filter.is_none_or(|f| cats[*i] == f))
        .collect();
    out.sort_by_key(|i| cats[*i]);
    out
}

/// A list row. With all categories shown, the row starts with its category, so the grouping is read out too.
pub fn grouped_line(item: &CatalogItemView, category: usize, with_category: bool) -> String {
    if with_category {
        format!("{}: {}", category_name(category), catalog_line(item))
    } else {
        catalog_line(item)
    }
}

pub fn catalog_line(item: &CatalogItemView) -> String {
    let title = text::line(&item.title, MAX_NAME);
    if item.needs_approval {
        format!("{title} (needs approval)")
    } else {
        title
    }
}

pub fn catalog_description(item: &CatalogItemView) -> String {
    let mut out = text::plain(&item.description, MAX_NOTE);
    if let Err(why) = catalog_runnable(item) {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(&why);
    } else {
        // How it runs, where that matters to the user: a whole program as an administrator, or one fixed change.
        let how = match item.route {
            Some(Route::ManagedLaunch) => Some("It starts the program as a temporary administrator account."),
            Some(Route::FixedTask) => Some("It makes one fixed change; nothing else runs with administrator rights."),
            _ => None,
        };
        let approval = item
            .needs_approval
            .then_some("A technician approves this before it runs.");
        for line in how.into_iter().chain(approval) {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(line);
        }
    }
    out
}

/// The Technician Mode window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TechView {
    pub headline: String,
    pub tone: Tone,
    /// The technician and their company, when Technician Mode names them.
    pub subject: String,
    pub details: String,
    pub deadline: Option<i64>,
    /// Items in the palette may be launched (as proposals, unless convenience mode is on).
    pub can_launch: bool,
    pub can_end: bool,
    pub can_ask: bool,
}

pub const TECHMODE_ASKED: &str = "A technician has been asked; this alone gives no access.";

pub fn tech_view(t: Option<&TechModeView>, cx: &StatusContext, launches: &[RequestView]) -> TechView {
    let provider = cx.contact.provider();
    let state = t.map(|t| t.state).unwrap_or(TechModeState::None);
    let mut lines = Vec::new();
    let technician = t
        .and_then(|t| t.technician.as_deref())
        .map(|n| text::line(n, MAX_NAME))
        .unwrap_or_default();
    let mut deadline = None;
    let headline = match state {
        TechModeState::None | TechModeState::Ended => {
            lines.push(
                "Technician Mode lets a technician from ".to_string()
                    + &provider
                    + " run approved tasks on this computer for a limited time. It starts only when the technician \
                   starts it from their portal.",
            );
            if state == TechModeState::Ended {
                "Technician Mode has ended"
            } else {
                "Technician Mode is not active"
            }
        }
        TechModeState::Requested => {
            lines.push(TECHMODE_ASKED.to_string());
            lines.push(String::new());
            lines.push(format!(
                "Technician Mode starts only when a technician from {provider} starts it."
            ));
            "Waiting for a technician"
        }
        TechModeState::Active | TechModeState::Paused => {
            deadline = t.and_then(|t| t.deadline.as_deref()).and_then(text::parse_time);
            lines.push(format!(
                "Technician: {}",
                if technician.is_empty() {
                    "(name not given)"
                } else {
                    &technician
                }
            ));
            lines.push(format!(
                "Company: {}",
                if cx.contact.company.is_empty() {
                    "(not set)"
                } else {
                    &cx.contact.company
                }
            ));
            if !cx.device.is_empty() {
                lines.push(format!("Computer: {}", text::line(cx.device, MAX_NAME)));
            }
            lines.push(format!("Access: {}", access_class(RequestKind::Techmode)));
            let count = t.map(|t| t.items.len()).unwrap_or(0);
            lines.push(format!(
                "Scope: {count} approved {} (listed below)",
                if count == 1 { "item" } else { "items" }
            ));
            if t.is_some_and(|t| t.convenience) {
                lines.push(String::new());
                lines.push(
                    "Shared desktop convenience mode: anyone using this computer can start the listed items \
                     until Technician Mode ends, without the technician confirming each one."
                        .to_string(),
                );
            } else {
                lines.push(String::new());
                lines.push("Each launch from this list is confirmed by the technician in their portal first.".into());
            }
            if state == TechModeState::Paused {
                lines.push(String::new());
                lines.push(
                    "Paused: new launches wait until the technician resumes (for example after the computer \
                            was locked or idle)."
                        .to_string(),
                );
                "Technician Mode is paused"
            } else {
                "Technician Mode is active"
            }
        }
    };
    let active = state == TechModeState::Active;
    for r in launches {
        if r.kind == RequestKind::Techmode && r.request_id == t.and_then(|t| t.request_id.clone()).unwrap_or_default() {
            continue;
        }
        let line = match r.state {
            RequestState::AwaitingApproval | RequestState::Evaluating | RequestState::Captured => {
                format!("{}: waiting for technician confirmation", display_name(r))
            }
            _ => format!("{}: {}", display_name(r), phase(r).short()),
        };
        lines.push(line);
    }
    let tone = match state {
        TechModeState::Active | TechModeState::Paused => Tone::Technician,
        TechModeState::Ended => Tone::Ended,
        _ => Tone::Waiting,
    };
    let subject = if technician.is_empty() {
        capitalize(&provider)
    } else {
        format!("{technician}, {provider}")
    };
    TechView {
        headline: headline.to_string(),
        tone,
        subject,
        details: lines.join("\n"),
        deadline,
        can_launch: active && t.is_some_and(|t| !t.items.is_empty()),
        can_end: matches!(state, TechModeState::Active | TechModeState::Paused),
        can_ask: matches!(state, TechModeState::None | TechModeState::Ended),
    }
}

/// How far along a request is. A snapshot (the answer to a call) never moves a request back to an earlier step than
/// an event already showed; events arrive in order and always apply.
pub fn state_rank(state: RequestState) -> u8 {
    match state {
        RequestState::Captured => 0,
        RequestState::Evaluating => 1,
        RequestState::AwaitingApproval | RequestState::AwaitingConfirmation => 2,
        RequestState::Authorized | RequestState::Approved => 3,
        RequestState::Starting => 4,
        RequestState::Active => 5,
        RequestState::Closing => 6,
        RequestState::CleanupPending | RequestState::ClosureUnverified => 7,
        RequestState::Closed
        | RequestState::AccessClosed
        | RequestState::Revoked
        | RequestState::Denied
        | RequestState::Canceled
        | RequestState::Expired
        | RequestState::Superseded
        | RequestState::Failed => 8,
    }
}

/// Starting, active, or ending: running access, shown with its countdown.
pub fn running(state: RequestState) -> bool {
    matches!(
        state,
        RequestState::Starting | RequestState::Active | RequestState::Closing
    )
}

/// Merges an incoming view of a request into the known one; `None` keeps the known one.
///
/// `older_possible`: an event about this request was applied after the call that returned `new` was sent, so `new`
/// may be older than what is shown. It then applies only if it moves the request forward. A view that lacks the
/// lease or deadline of the same running access keeps the known ones, so the countdown and End access stay.
pub fn merge_request(old: Option<&RequestView>, mut new: RequestView, older_possible: bool) -> Option<RequestView> {
    let Some(old) = old else { return Some(new) };
    // The same state counts too: an event after the call was sent may have changed the contract 2 fields (an
    // approval that outlived its Windows prompt), and the possibly older snapshot must not undo that.
    if older_possible && state_rank(new.state) <= state_rank(old.state) {
        return None;
    }
    if running(old.state) && running(new.state) && (new.lease_id.is_none() || new.lease_id == old.lease_id) {
        if new.lease_id.is_none() {
            new.lease_id = old.lease_id.clone();
        }
        if new.deadline.is_none() {
            new.deadline = old.deadline.clone();
        }
    }
    if new.cooldown_until.is_none() && new.state == old.state {
        new.cooldown_until = old.cooldown_until.clone();
    }
    Some(new)
}

/// A notification for a request whose state changed. `open` asks for the status window to open (without taking
/// focus) because the user has something to do or running access should be visible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub title: String,
    pub text: String,
    pub warning: bool,
    pub open: bool,
}

pub fn request_notice(old: Option<Phase>, r: &RequestView, cx: &StatusContext) -> Option<Notice> {
    let now = phase(r);
    if old == Some(now) || r.kind == RequestKind::Techmode {
        return None;
    }
    let name = display_name(r);
    let provider = cx.contact.provider();
    let message = r
        .user_message
        .as_deref()
        .map(|m| text::line(m, MAX_LINE))
        .unwrap_or_default();
    let n = |title: String, text: String, warning: bool, open: bool| {
        Some(Notice {
            title,
            text,
            warning,
            open,
        })
    };
    // How it ended, where the broker gave a reason (a program that was closed, a sign-in that failed).
    let end_reason = r
        .reason_code
        .filter(|c| !matches!(c, ReasonCode::DisposalPending | ReasonCode::Cooldown))
        .map(reason_text);
    let ended = |cleanup: bool| {
        let (title, warning) = if nothing_ran(r) {
            (format!("Did not start: {name}"), true)
        } else {
            ("Administrator access has ended".to_string(), end_reason.is_some())
        };
        let text = match (end_reason, cleanup) {
            (Some(why), _) => format!("{name}: {why}"),
            (None, true) => format!("{name}: the temporary account is still being deleted."),
            (None, false) => name.clone(),
        };
        n(title, text, warning, warning)
    };
    match now {
        Phase::NeedsConfirmation => n(
            format!("Please confirm: {name}"),
            "Open the request to confirm it. Nothing starts until you do.".into(),
            false,
            true,
        ),
        // The go-ahead was voided or the start failed: say so, not "approved" again.
        Phase::Ready if old == Some(Phase::StartPending) => n(
            format!("Could not start: {name}"),
            format!(
                "{} You can choose Run now again.",
                r.reason_code
                    .map(reason_text)
                    .unwrap_or("The last try did not start the program.")
            ),
            true,
            true,
        ),
        Phase::Ready => n(
            format!("Approved: {name}"),
            "Choose Run now in the request window. Nothing starts until you do.".into(),
            false,
            true,
        ),
        Phase::StartAgain => n(
            format!("Approved: {name}"),
            "Start the program again, choose More choices, then Request access from IT.".into(),
            false,
            true,
        ),
        Phase::Active => {
            let until = r.deadline.as_deref().and_then(text::parse_time).map(cx.clock);
            let (title, who) = if r.kind == RequestKind::Login {
                ("Technician session is active", "This temporary account".to_string())
            } else {
                ("Administrator access is active", name)
            };
            n(
                title.into(),
                match until {
                    Some(t) => format!("{who} has administrator rights until {t}."),
                    None => format!("{who} has administrator rights."),
                },
                false,
                true,
            )
        }
        Phase::Denied => n(
            format!("Declined: {name}"),
            if message.is_empty() {
                format!("Ask {provider} for help.")
            } else {
                message
            },
            true,
            false,
        ),
        Phase::StartUnconfirmed => n(
            format!("Start not confirmed: {name}"),
            reason_text(ReasonCode::ExecutionUnconfirmed).to_string(),
            true,
            true,
        ),
        // Ended and ended-with-cleanup are one end: under contract 2 nearly every lease passes through both, in
        // either order, and the second is not news.
        Phase::Ended | Phase::EndedCleanup if matches!(old, Some(Phase::Ended | Phase::EndedCleanup)) => None,
        Phase::Ended => ended(false),
        Phase::EndedCleanup => ended(true),
        Phase::EndNotConfirmed => n(
            "Ending administrator access is not confirmed".into(),
            format!("{name}: {} has been told.", capitalize(&provider)),
            true,
            true,
        ),
        Phase::Revoked => n(
            format!("Approval withdrawn: {name}"),
            "Nothing more can be started with it.".into(),
            true,
            false,
        ),
        Phase::Failed => n(
            format!("Could not complete: {name}"),
            if message.is_empty() {
                r.reason_code
                    .map(reason_text)
                    .unwrap_or("Something went wrong.")
                    .to_string()
            } else {
                message
            },
            true,
            false,
        ),
        Phase::RequestExpired => n(
            format!("Expired: {name}"),
            "Nothing was started. You can ask again.".into(),
            false,
            false,
        ),
        Phase::ApprovalExpired => n(
            format!("Approval expired: {name}"),
            "It was not used in time, so nothing was started. You can ask again.".into(),
            false,
            false,
        ),
        _ => None,
    }
}

pub fn techmode_notice(old: Option<TechModeState>, t: &TechModeView, cx: &StatusContext) -> Option<Notice> {
    if old == Some(t.state) {
        return None;
    }
    let technician = t
        .technician
        .as_deref()
        .map(|n| text::line(n, MAX_NAME))
        .filter(|n| !n.is_empty());
    let who = technician.unwrap_or_else(|| format!("A technician from {}", cx.contact.provider()));
    match t.state {
        TechModeState::Active => {
            let until = t.deadline.as_deref().and_then(text::parse_time).map(cx.clock);
            Some(Notice {
                title: "Technician Mode started".into(),
                text: match until {
                    Some(at) => format!("{who} can run approved tasks on this computer until {at}."),
                    None => format!("{who} can run approved tasks on this computer."),
                },
                warning: false,
                open: true,
            })
        }
        TechModeState::Paused => Some(Notice {
            title: "Technician Mode paused".into(),
            text: "New launches wait until the technician resumes.".into(),
            warning: false,
            open: false,
        }),
        TechModeState::Ended if old.is_some_and(|o| o != TechModeState::None) => Some(Notice {
            title: "Technician Mode ended".into(),
            text: "The technician's access to this computer has ended.".into(),
            warning: false,
            open: false,
        }),
        _ => None,
    }
}

// ------------------------------------------------------------------ which notification to show

/// What a notification is about. A notification whose subject has moved on by the time it would be shown is dropped,
/// so "Approved, choose Run now" never appears for a request that already ran, ended, or was canceled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// A request that was in this phase when the notification was made.
    Request(String, Phase),
    /// A countdown warning for a request: current only while the request runs.
    Running(String),
    /// Technician Mode in this state.
    Techmode(TechModeState),
    /// A countdown warning for Technician Mode: current only while it is active or paused.
    TechmodeRunning,
    /// A general notice from the broker (policy and settings changes, extensions); the text is the key.
    General(String),
    /// The broker's general warning that access ends soon: current only while some access runs.
    AccessEnding(String),
    /// A countdown warning that names no request while Technician Mode is not running: a native lease's warning
    /// arrives this way (the broker has no request view for it, lab 0.1.29). The broker sends it only for a live
    /// lease, so it is current when it arrives.
    LeaseEnding(String),
}

/// How long a status window the UI opened by itself stays after its request has finished, if the user never
/// switched to it. The end was also notified; the window is only there to be seen.
pub const AUTO_CLOSE_S: i64 = 120;

/// The most one tick adds to [`AutoClose::present_s`]: ticks come once a second, so a longer gap is a sleep, a
/// hibernation, a stalled thread or a clock step, none of which the user spent looking at the window (W6G-L1).
pub const AUTO_CLOSE_MAX_STEP_S: i64 = 2;

/// The clock that closes a status window the UI opened by itself, a while after its request finished (lab 0.1.29:
/// windows opened for late approvals and leases stayed on the desktop long after their leases ended). It counts the
/// seconds the session was present since the request was first seen finished, at most
/// [`AUTO_CLOSE_MAX_STEP_S`] per tick, so wall-clock jumps never close a window early.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AutoClose {
    /// The request was seen finished. Kept when the request later drops out of the list (W6G-L2): a request the
    /// broker no longer lists did not start running again.
    pub seen_finished: bool,
    /// Seconds the session was present since then.
    pub present_s: i64,
    /// Wall time of the last tick.
    pub last: Option<i64>,
}

impl AutoClose {
    /// Notes the request's state as soon as the UI learns it, not only at the next tick (W6G-L2, W6H-N1): an end
    /// that arrives once (a native end without a release is never listed) and leaves the list before the window's
    /// next tick still counts. Nothing else changes; [`AutoClose::tick`] does the counting.
    pub fn note(&mut self, request: Option<&RequestView>) {
        if request.is_some_and(|r| phase(r).finished()) {
            self.seen_finished = true;
        }
    }

    /// One tick. `finished`: the request's phase is finished (`Some(true)`), not finished (`Some(false)`), or the
    /// request is not known any more (`None`). `present`: the session is unlocked and connected. Returns whether
    /// [`AUTO_CLOSE_S`] present seconds have passed since the request was seen finished. Time away does not count,
    /// and a return starts the count again, so a user back from a lock still finds the window.
    pub fn tick(&mut self, finished: Option<bool>, present: bool, now: i64) -> bool {
        let step = self
            .last
            .map_or(0, |last| now.saturating_sub(last).clamp(0, AUTO_CLOSE_MAX_STEP_S));
        self.last = Some(now);
        match finished {
            Some(true) => self.seen_finished = true,
            Some(false) => {
                self.seen_finished = false;
                self.present_s = 0;
            }
            None => {}
        }
        if !present {
            self.present_s = 0;
        } else if self.seen_finished {
            self.present_s = self.present_s.saturating_add(step);
        }
        self.seen_finished && self.present_s >= AUTO_CLOSE_S
    }
}

/// What a `countdown_warning` is about: its request, Technician Mode while that runs, or otherwise a lease the UI
/// cannot name. Before lab 0.1.29 a warning without a request was always taken for Technician Mode and dropped
/// when Technician Mode was not running, so a native lease's warnings were never shown.
pub fn countdown_subject(request_id: Option<String>, tech: Option<TechModeState>, text: &str) -> Subject {
    match request_id {
        Some(id) => Subject::Running(id),
        None if matches!(tech, Some(TechModeState::Active | TechModeState::Paused)) => Subject::TechmodeRunning,
        None => Subject::LeaseEnding(text.to_string()),
    }
}

/// A notification made from one event, held until the whole batch of events has been applied.
#[derive(Debug, Clone)]
pub struct Queued {
    pub notice: Notice,
    pub subject: Subject,
}

/// The same general notice is shown once within this many seconds, however often the broker repeats it (one
/// "settings updated" per policy revision).
pub const GENERAL_REPEAT_S: u64 = 600;

/// The state a notification is checked against just before it is shown.
pub struct Current<'a> {
    /// A request's phase now, by request ID.
    pub request: &'a dyn Fn(&str) -> Option<Phase>,
    /// Technician Mode's state now.
    pub tech: Option<TechModeState>,
    /// Some administrator access runs now (a request, a technician session, or Technician Mode).
    pub any_running: bool,
}

/// True while the subject is still as it was when the notification was made.
pub fn still_current(subject: &Subject, now: &Current) -> bool {
    match subject {
        Subject::Request(id, state) => (now.request)(id) == Some(*state),
        Subject::Running(id) => (now.request)(id).is_some_and(Phase::running),
        Subject::Techmode(state) => now.tech == Some(*state),
        Subject::TechmodeRunning => matches!(now.tech, Some(TechModeState::Active | TechModeState::Paused)),
        Subject::AccessEnding(_) => now.any_running,
        Subject::General(_) | Subject::LeaseEnding(_) => true,
    }
}

/// The broker's general "Administrator access ends in N seconds" notice names no request. It is shown only while
/// some access still runs, so a broker that restarts after a lease closed cannot warn about it.
pub fn general_subject(text: &str) -> Subject {
    if text.starts_with("Administrator access ends") {
        Subject::AccessEnding(text.to_string())
    } else {
        Subject::General(text.to_string())
    }
}

fn is_general(s: &Subject) -> bool {
    matches!(s, Subject::General(_) | Subject::AccessEnding(_))
}

/// Picks at most one notification to show from a batch of events. Drops those whose subject has moved on and
/// general notices shown within [`GENERAL_REPEAT_S`] (`recent`); of the rest, the newest about a request or
/// Technician Mode wins over general notices, and the newest general notice is shown only when nothing else is.
/// Windows still open for every current notification that asks to (see [`opens`]); only the balloons are cut.
pub fn pick_notice(queue: &[Queued], now: &Current, recent: &[String]) -> Option<Queued> {
    let specific = queue
        .iter()
        .rfind(|q| !is_general(&q.subject) && still_current(&q.subject, now));
    let general = || {
        queue.iter().rfind(|q| match &q.subject {
            Subject::General(t) | Subject::AccessEnding(t) => !recent.contains(t) && still_current(&q.subject, now),
            _ => false,
        })
    };
    specific.or_else(general).cloned()
}

/// The notifications in a batch whose windows should open: current ones that ask to.
pub fn opens<'a>(queue: &'a [Queued], now: &Current) -> Vec<&'a Subject> {
    let mut out: Vec<&Subject> = Vec::new();
    for q in queue.iter().filter(|q| q.notice.open && still_current(&q.subject, now)) {
        if !out.contains(&&q.subject) {
            out.push(&q.subject);
        }
    }
    out
}

/// Whether notifications can be shown in this session: not while it is locked or disconnected, when Windows would
/// queue them and show them all at once later.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Presence {
    pub locked: bool,
    pub disconnected: bool,
}

impl Presence {
    pub fn away(self) -> bool {
        self.locked || self.disconnected
    }

    /// The presence to use right before a notification, from the known one and the live session state (`None` when
    /// Windows cannot say), and whether the notification may be shown. Only a session that is present and was
    /// already known to be present shows it: a return noticed only now waits for the resync it starts.
    pub fn check(self, live: Option<Presence>) -> (Presence, bool) {
        let next = live.unwrap_or(self);
        (next, !self.away() && !next.away())
    }

    /// The presence after a `WM_WTSSESSION_CHANGE` code; other codes change nothing.
    pub fn after(self, code: u32) -> Presence {
        let mut p = self;
        match code {
            1 | 3 => p.disconnected = false, // WTS_CONSOLE_CONNECT, WTS_REMOTE_CONNECT
            2 | 4 => p.disconnected = true,  // WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT
            7 => p.locked = true,            // WTS_SESSION_LOCK
            8 => p.locked = false,           // WTS_SESSION_UNLOCK
            _ => {}
        }
        p
    }
}

/// Facts for the About box.
pub struct AboutFacts<'a> {
    pub contact: &'a Contact,
    pub device: &'a str,
    pub ui_version: &'a str,
    pub broker_version: Option<&'a str>,
    pub user: Option<&'a str>,
    pub available: bool,
    pub online: Option<bool>,
    /// The hotkey text and whether it could be registered.
    pub hotkey: Option<(&'a str, bool)>,
    /// The native route is on here (`features.native_uac`): explain how to ask from a Windows prompt.
    pub native_uac: bool,
}

/// How to ask from a Windows prompt, where the native route is on.
pub const NATIVE_HOWTO: &str = "When Windows asks for an administrator's password, you can choose More choices, \
     then Request access from IT. IT gets your request, and the Windows prompt tells you what to do once it is \
     approved. The program then runs as a temporary administrator, not as you.\n\n\
     Request access from IT appears only when the program asking for administrator rights is the active window. \
     If Admin Access opens Show more details in the prompt, Yes is two Tab presses further on; the sign-in choices \
     and the password option can still be reached with the keyboard.";

pub fn about_text(f: &AboutFacts) -> String {
    let mut lines = vec![
        "Admin Access lets you ask for administrator rights for specific work. A technician, or a rule your IT \
         provider set, approves each request, and the rights end on their own."
            .to_string(),
        String::new(),
    ];
    if f.native_uac {
        lines.push(NATIVE_HOWTO.to_string());
        lines.push(String::new());
    }
    if !f.contact.company.is_empty() {
        lines.push(format!("Managed by: {}", f.contact.company));
    }
    if let Some(support) = f.contact.support_line() {
        lines.push(support);
    }
    if !f.device.is_empty() {
        lines.push(format!("Computer: {}", text::line(f.device, MAX_NAME)));
    }
    if let Some(user) = f.user {
        lines.push(format!("Signed in as: {}", text::line(user, MAX_NAME)));
    }
    if !f.available {
        lines.push("Status: not available right now".to_string());
    } else if let Some(online) = f.online {
        lines.push(format!(
            "Status: {}",
            if online {
                "connected to your IT provider"
            } else {
                "offline (only pre-approved work is possible)"
            }
        ));
    }
    if let Some((key, registered)) = f.hotkey {
        if registered {
            lines.push(format!("Technician Mode request key: {}", text::line(key, 60)));
        } else {
            lines.push(format!(
                "Technician Mode request key: {} (not available; another program uses it)",
                text::line(key, 60)
            ));
        }
    }
    lines.push(String::new());
    lines.push(format!("Admin Access version {}", f.ui_version));
    if let Some(v) = f.broker_version {
        lines.push(format!("Broker version {}", text::line(v, 40)));
    }
    lines.join("\n")
}

/// A `native_handoff` event (fallback only, contract 11.9): the request form opens for the prompt the user closed.
/// The attempt ID is optional: the form works the same without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handoff {
    pub attempt: Option<String>,
}

/// What the request form holds: the chosen file (empty until one is chosen) and the hand-off that opened it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormState {
    pub path: String,
    pub handoff: Option<Handoff>,
}

/// The form after a file was chosen (`path`) or a hand-off arrived. A hand-off never clears a file the user already
/// chose, and choosing a file keeps the hand-off; a newer hand-off replaces an older one's attempt.
pub fn next_form(current: Option<&FormState>, path: &str, handoff: Option<Handoff>) -> FormState {
    let mut f = current.cloned().unwrap_or_default();
    if !path.is_empty() {
        f.path = path.to_string();
    }
    if handoff.is_some() {
        f.handoff = handoff;
    }
    f
}

/// The explanation at the top of the request form.
pub fn form_info(f: &FormState, request_text: &str) -> String {
    let custom = text::plain(request_text, 300);
    if f.handoff.is_some() {
        HANDOFF_TEXT.to_string()
    } else if custom.is_empty() {
        "A technician reviews the request. Nothing runs with administrator rights until it is approved and you \
         choose Run now."
            .to_string()
    } else {
        custom
    }
}

/// Why the form cannot be sent yet, if it cannot.
pub fn form_missing(f: &FormState) -> Option<&'static str> {
    f.path
        .is_empty()
        .then_some("Choose the program first: select Choose a file.")
}

/// The hand-off a batch of events calls for: the newest `native_handoff`, where requests are allowed. Its
/// `attempt_id` is kept only if it looks like one; the form works the same without it.
pub fn handoff_of(events: &[UiEvent], requests_allowed: bool) -> Option<Handoff> {
    if !requests_allowed {
        return None;
    }
    let e = events.iter().rfind(|e| e.kind == EventKind::NativeHandoff)?;
    Some(Handoff {
        attempt: e.attempt_id.clone().filter(|a| text::is_request_id(a)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_jit_common::ui::ParamChoice;

    fn clock(t: i64) -> String {
        format!("T{t}")
    }

    fn req(state: RequestState) -> RequestView {
        RequestView {
            request_id: "0f3c2a10-5b1e-4d2a-9c3b-1a2b3c4d5e6f".into(),
            server_request_id: Some(123),
            kind: RequestKind::App,
            display_name: "Contoso Setup".into(),
            path: r"C:\Users\pat\Downloads\setup.exe".into(),
            state,
            user_message: None,
            reason_code: None,
            attempts: 1,
            created_at: "2026-12-06T18:00:00Z".into(),
            expires_at: Some("2026-12-06T18:30:00Z".into()),
            lease_id: None,
            deadline: None,
            correlation_id: "c".into(),
            cooldown_until: None,
            route: None,
            approval_expires_at: None,
            next_action: None,
            decision: None,
            attempt: None,
            lease_state: None,
            disposal: None,
            exchange: None,
            evidence_class: None,
            workload: None,
        }
    }

    #[test]
    fn every_phase_has_a_tone_and_red_means_alert() {
        use Phase::*;
        let all = [
            Checking,
            Waiting,
            StillWithIt,
            NeedsConfirmation,
            Ready,
            StartPending,
            ContinueInPrompt,
            StartUnconfirmed,
            StartAgain,
            Starting,
            Active,
            Closing,
            Ended,
            EndedCleanup,
            EndNotConfirmed,
            Revoked,
            Denied,
            Canceled,
            RequestExpired,
            ApprovalExpired,
            Superseded,
            Failed,
        ];
        for ph in all {
            // Running access always shows the raised-rights tone; nothing else does.
            assert_eq!(ph.running(), ph.tone() == Tone::Running, "{ph:?}");
        }
        let alerts: Vec<_> = all.into_iter().filter(|p| p.tone() == Tone::Alert).collect();
        assert_eq!(alerts, vec![EndNotConfirmed, Failed]);
        assert_eq!(Ready.tone(), Tone::YourMove);
        assert_eq!(Waiting.tone(), Tone::Waiting);
        assert_eq!(Denied.tone(), Tone::Closed);
        assert_eq!(Ended.tone(), Tone::Ended);
    }

    #[test]
    fn the_tray_shows_the_most_urgent_state() {
        let now = text::parse_time("2026-12-09T12:00:00Z").unwrap();
        let with = |state: RequestState, kind: RequestKind, created: &str| {
            let mut r = req(state);
            r.kind = kind;
            r.created_at = created.to_string();
            r
        };
        let today = "2026-12-09T09:00:00Z";
        let waiting = with(RequestState::AwaitingApproval, RequestKind::App, today);
        let ready = with(RequestState::Approved, RequestKind::App, today);
        let active = with(RequestState::Active, RequestKind::App, today);
        let login = with(RequestState::Active, RequestKind::Login, today);
        let failed_end = with(RequestState::ClosureUnverified, RequestKind::App, today);
        let old_failed_end = with(
            RequestState::ClosureUnverified,
            RequestKind::App,
            "2026-12-07T09:00:00Z",
        );
        let denied = with(RequestState::Denied, RequestKind::App, today);
        let state = |rs: &[&RequestView], t: Option<TechModeState>| tray_state(Some(true), rs.iter().copied(), t, now);
        assert_eq!(tray_state(Some(false), [&active], None, now), TrayState::Offline);
        assert_eq!(tray_state(None, [&active], None, now), TrayState::Starting);
        assert_eq!(state(&[], None), TrayState::Ready);
        assert_eq!(state(&[&waiting, &denied, &old_failed_end], None), TrayState::Ready);
        assert_eq!(state(&[&waiting, &ready], None), TrayState::YourMove);
        assert_eq!(state(&[&ready, &active], None), TrayState::Active);
        assert_eq!(state(&[&active, &login], None), TrayState::Technician);
        assert_eq!(state(&[&active], Some(TechModeState::Active)), TrayState::Technician);
        assert_eq!(state(&[&login, &failed_end], None), TrayState::Alert);
        // The light is never the only sign: every state that changes the light has its own words.
        for s in [
            TrayState::YourMove,
            TrayState::Active,
            TrayState::Technician,
            TrayState::Alert,
            TrayState::Offline,
        ] {
            assert_ne!(s.tooltip(), "Admin Access", "{s:?}");
        }
        assert_eq!(TrayState::Alert.light(), TrayLight::Red);
        assert_eq!(TrayState::Active.light() as i32, 1);
    }

    #[test]
    fn every_question_names_its_action_and_the_safe_answer_is_not_now() {
        for p in [Primary::RunNow, Primary::Confirm, Primary::EndAccess] {
            for kind in [RequestKind::App, RequestKind::Task, RequestKind::Login] {
                let (yes, no) = confirm_buttons(p, kind);
                assert_eq!(no, "&Not now");
                assert!(
                    yes.starts_with('&') && !yes.contains("Yes") && !yes.contains("OK"),
                    "{yes}"
                );
                // The question tells the user which button does it.
                let q = confirm_question(p, kind, "Setup");
                assert!(!q.contains("Choose Yes"), "{q}");
            }
        }
        assert_eq!(
            confirm_buttons(Primary::EndAccess, RequestKind::Login).0,
            "&End session"
        );
        assert!(confirm_question(Primary::Confirm, RequestKind::App, "Setup").contains("Choose Start"));
    }

    #[test]
    fn status_view_carries_tone_and_subject() {
        with_cx(|cx| {
            let v = status_view(&req(RequestState::AwaitingApproval), cx);
            assert_eq!(v.tone, Tone::Waiting);
            assert_eq!(v.subject, "Contoso Setup");
            let mut r = req(RequestState::Active);
            r.lease_id = Some("lease".into());
            assert_eq!(status_view(&r, cx).tone, Tone::Running);
            // A technician's own sign-in shows the technician tone while it runs.
            r.kind = RequestKind::Login;
            assert_eq!(status_view(&r, cx).tone, Tone::Technician);
        });
    }

    fn with_cx<T>(f: impl FnOnce(&StatusContext) -> T) -> T {
        let contact = Contact::new("Bayside IT", "555 0100", "");
        let branding = Branding::default();
        let cx = StatusContext {
            contact: &contact,
            device: "PC-042",
            branding: &branding,
            cooldown_until: None,
            clock: &clock,
        };
        f(&cx)
    }

    #[test]
    fn unavailable_names_the_support_contact_when_known() {
        assert_eq!(
            unavailable_text(&Contact::default()),
            "Admin Access is not available on this computer right now.\n\nIf you need help, contact your IT provider."
        );
        let text = unavailable_text(&Contact::new("Bayside IT", "555 0100", "help@bayside.example"));
        assert!(
            text.ends_with("For help, contact Bayside IT: 555 0100, help@bayside.example."),
            "{text}"
        );
        let merged = Contact::new("", "", "x@y.example").or(&Contact::new("Bayside IT", "1", "z@y.example"));
        assert_eq!(merged, Contact::new("Bayside IT", "1", "x@y.example"));
    }

    #[test]
    fn each_state_offers_only_its_actions() {
        with_cx(|cx| {
            let v = status_view(&req(RequestState::AwaitingApproval), cx);
            assert_eq!((v.primary, v.can_cancel), (None, true));
            assert!(v
                .details
                .contains("Request ID: 0f3c2a10-5b1e-4d2a-9c3b-1a2b3c4d5e6f (number 123 at Bayside IT)"));
            assert!(v.note.starts_with("Bayside IT has been asked"));

            let v = status_view(&req(RequestState::Authorized), cx);
            assert_eq!((v.primary, v.can_cancel), (Some(Primary::RunNow), true));
            assert!(v.note.contains("Nothing starts until you choose Run now"));

            let v = status_view(&req(RequestState::AwaitingConfirmation), cx);
            assert_eq!(v.primary, Some(Primary::Confirm));

            // Active without a lease ID cannot be ended from here (nothing to name), but still shows the countdown.
            let mut active = req(RequestState::Active);
            active.deadline = Some("2026-12-06T18:30:00Z".into());
            let v = status_view(&active, cx);
            assert_eq!((v.primary, v.can_cancel), (None, false));
            assert_eq!(
                v.timer,
                text::parse_time("2026-12-06T18:30:00Z").map(|d| (text::Timer::Access, d))
            );
            active.lease_id = Some("L1".into());
            let v = status_view(&active, cx);
            assert_eq!(v.primary, Some(Primary::EndAccess));
            for field in [
                "Company: Bayside IT",
                "Computer: PC-042",
                "Program: Contoso Setup",
                "Access: Elevated application",
            ] {
                assert!(v.details.contains(field), "missing {field}");
            }
            assert!(v.note.contains("does not end access"));

            for s in [
                RequestState::Closed,
                RequestState::Denied,
                RequestState::Canceled,
                RequestState::Expired,
                RequestState::Failed,
            ] {
                let v = status_view(&req(s), cx);
                assert_eq!((v.primary, v.can_cancel), (None, false), "{s:?}");
            }
        });
    }

    #[test]
    fn denial_shows_the_note_and_cooldown() {
        let contact = Contact::new("Bayside IT", "555 0100", "");
        let branding = Branding {
            denied_text: "Use Company Software.".into(),
            ..Branding::default()
        };
        let mut cx = StatusContext {
            contact: &contact,
            device: "",
            branding: &branding,
            cooldown_until: Some(99),
            clock: &clock,
        };
        let mut r = req(RequestState::Denied);
        r.user_message = Some("Please install the approved printer package.\u{202E}<a href=x>".into());
        let v = status_view(&r, &cx);
        assert!(v
            .details
            .contains("Message from Bayside IT:\nPlease install the approved printer package.[U+202E]<a href=x>"));
        assert!(v.details.contains("You can ask again after T99."));
        assert!(v.details.contains("Contact Bayside IT: 555 0100."));
        assert!(!v.details.contains("Use Company Software."));
        r.user_message = None;
        r.reason_code = Some(ReasonCode::Cooldown);
        cx.cooldown_until = None;
        let v = status_view(&r, &cx);
        assert!(v.details.contains("Use Company Software."));
        assert!(v.details.contains("You can ask again later."));
    }

    #[test]
    fn repeated_requests_say_they_joined() {
        with_cx(|cx| {
            let mut r = req(RequestState::AwaitingApproval);
            r.attempts = 3;
            assert!(status_view(&r, cx)
                .details
                .contains("Asked 3 times. Asking again joins this request"));
        });
    }

    #[test]
    fn errors_use_safe_text_and_a_reference() {
        let e = ErrorBody {
            code: ReasonCode::Cooldown,
            message: String::new(),
            correlation_id: "abc".into(),
        };
        assert_eq!(
            error_text(&e),
            "This was declined recently. You can ask again later.\nReference: abc"
        );
        let e = ErrorBody {
            code: ReasonCode::Internal,
            message: "Try later\u{7}".into(),
            correlation_id: String::new(),
        };
        assert_eq!(error_text(&e), "Try later");
        assert!(NO_ANSWER_TEXT.contains("Nothing was approved"));
    }

    #[test]
    fn the_form_checks_reason_and_ticket() {
        assert!(check_form("  ", "", true).is_err());
        assert_eq!(
            check_form("", "", false).unwrap(),
            FormInput {
                reason: String::new(),
                ticket: None
            }
        );
        assert_eq!(
            check_form(" printer \r\n", " #12345 ", true).unwrap().ticket.as_deref(),
            Some("#12345")
        );
        assert!(check_form("x", "12<script>", false).is_err());
        assert!(check_form("x", &"1".repeat(33), false).is_err());
    }

    #[test]
    fn a_running_request_follows_its_lease_forward() {
        // Lab 0.1.29: a native request's listed view keeps `active` after its lease closed.
        let mut r = req(RequestState::Active);
        r.route = Some(Route::NativeUac);
        assert_eq!(phase(&r), Phase::Active);
        r.lease_state = Some(LeaseState::Active);
        assert_eq!(phase(&r), Phase::Active);
        r.lease_state = Some(LeaseState::Closing);
        assert_eq!(phase(&r), Phase::Closing);
        r.lease_state = Some(LeaseState::AccessClosed);
        assert_eq!(phase(&r), Phase::Ended);
        r.disposal = Some(DisposalState::Pending);
        assert_eq!(phase(&r), Phase::EndedCleanup);
        r.lease_state = Some(LeaseState::ClosureUnverified);
        assert_eq!(phase(&r), Phase::EndNotConfirmed);
        // Never back: a lease still starting does not undo an active request, and a closing one stays closing.
        r.lease_state = Some(LeaseState::Starting);
        assert_eq!(phase(&r), Phase::Active);
        r.state = RequestState::Closing;
        r.lease_state = Some(LeaseState::Active);
        assert_eq!(phase(&r), Phase::Closing);
        r.state = RequestState::Starting;
        assert_eq!(phase(&r), Phase::Active);
        // A finished request is not touched by its lease.
        r.state = RequestState::Revoked;
        r.lease_state = Some(LeaseState::Active);
        assert_eq!(phase(&r), Phase::Revoked);
    }

    #[test]
    fn a_status_window_closes_after_two_present_minutes_of_its_ended_request() {
        let run = |c: &mut AutoClose, finished: Option<bool>, present: bool, from: i64, secs: i64| {
            (from..from + secs).any(|t| c.tick(finished, present, t))
        };
        // Finished and present: closes after AUTO_CLOSE_S ticks, not before.
        let mut c = AutoClose::default();
        assert!(!run(&mut c, Some(true), true, 0, AUTO_CLOSE_S));
        assert!(c.tick(Some(true), true, AUTO_CLOSE_S));
        // Still running: never.
        let mut c = AutoClose::default();
        assert!(!run(&mut c, Some(false), true, 0, 1_000));
        // W6G-L1: a clock jump (sleep, hibernation, clock step) adds at most two seconds, forward or back.
        let mut c = AutoClose::default();
        assert!(!c.tick(Some(true), true, 1_000));
        assert!(!c.tick(Some(true), true, 1_000 + 86_400));
        assert_eq!(c.present_s, AUTO_CLOSE_MAX_STEP_S);
        assert!(!c.tick(Some(true), true, 500));
        assert_eq!(c.present_s, AUTO_CLOSE_MAX_STEP_S);
        // Time away does not count, and a return starts the count again.
        let mut c = AutoClose::default();
        assert!(!run(&mut c, Some(true), true, 0, 100));
        assert!(!run(&mut c, Some(true), false, 100, 1_000));
        assert!(!run(&mut c, Some(true), true, 1_100, AUTO_CLOSE_S - 1));
        assert!(c.tick(Some(true), true, 1_100 + AUTO_CLOSE_S - 1));
        // A request that runs again (an approval used after all) stops the count.
        let mut c = AutoClose::default();
        assert!(!run(&mut c, Some(true), true, 0, 100));
        assert!(!c.tick(Some(false), true, 100));
        assert_eq!((c.seen_finished, c.present_s), (false, 0));
    }

    #[test]
    fn a_status_window_still_closes_when_its_request_leaves_the_list() {
        // W6G-L2, case 1: a native lease closed during a long lock, and the request left the list before the return.
        let mut c = AutoClose::default();
        assert!(!c.tick(Some(false), true, 0));
        assert!(!c.tick(Some(true), false, 1));
        let closed = (2..2 + AUTO_CLOSE_S + 2).any(|t| c.tick(None, true, t));
        assert!(closed);
        // Case 2: a native request that ended without a release is listed finished once, then not at all.
        let mut c = AutoClose::default();
        assert!(!c.tick(Some(true), true, 0));
        let closed = (1..1 + AUTO_CLOSE_S + 1).any(|t| c.tick(None, true, t));
        assert!(closed);
        // A request never seen finished that leaves the list keeps its window: nothing says it ended.
        let mut c = AutoClose::default();
        assert!(!c.tick(Some(false), true, 0));
        assert!(!(1..1_000).any(|t| c.tick(None, true, t)));
    }

    #[test]
    fn an_end_the_list_drops_before_the_next_tick_still_closes_the_window() {
        // W6H-N1: the window ticked while the request ran; then the end arrives and the next list drops the request,
        // both between two ticks. The end is noted on arrival, so the following ticks (request unknown) count.
        let mut running = req(RequestState::Active);
        running.route = Some(Route::NativeUac);
        running.lease_id = Some("dc3fdc3e-0000-4000-8000-000000000001".into());
        running.lease_state = Some(LeaseState::Active);
        let mut ended = running.clone();
        ended.lease_state = Some(LeaseState::AccessClosed);
        assert!(phase(&ended).finished());
        let mut c = AutoClose::default();
        assert!(!c.tick(Some(false), true, 0));
        c.note(Some(&running));
        assert!(!c.seen_finished);
        c.note(Some(&ended));
        let closed = (1..1 + AUTO_CLOSE_S + 2).any(|t| c.tick(None, true, t));
        assert!(closed);
        // Unknown requests note nothing.
        let mut c = AutoClose::default();
        c.note(None);
        assert!(!(0..1_000).any(|t| c.tick(None, true, t)));
    }

    #[test]
    fn a_native_lease_the_broker_forgot_has_ended() {
        // W6L-L1: after the journal pruned a closed lease, the native view is `active` with a lease ID and no lease
        // state. It must not read as active again.
        let mut r = req(RequestState::Active);
        r.route = Some(Route::NativeUac);
        r.lease_id = Some("dc3fdc3e-0000-4000-8000-000000000001".into());
        assert_eq!(phase(&r), Phase::Ended);
        r.lease_state = Some(LeaseState::Active);
        assert_eq!(phase(&r), Phase::Active);
        // Only on the native route, and only with a lease ID.
        r.lease_state = None;
        r.route = None;
        assert_eq!(phase(&r), Phase::Active);
        r.route = Some(Route::NativeUac);
        r.lease_id = None;
        assert_eq!(phase(&r), Phase::Active);
        r.lease_id = Some(String::new());
        assert_eq!(phase(&r), Phase::Active);
    }

    #[test]
    fn a_countdown_warning_without_a_request_is_shown() {
        let text = "Administrator access ends in 2 minutes. Save your work.";
        let none = |_: &str| None;
        let now = Current {
            request: &none,
            tech: None,
            any_running: false,
        };
        // Lab 0.1.29: a native lease's warnings come without a request and were taken for Technician Mode.
        let s = countdown_subject(None, None, text);
        assert_eq!(s, Subject::LeaseEnding(text.into()));
        assert!(still_current(&s, &now));
        let q = Queued {
            notice: Notice {
                title: "Administrator access ends soon".into(),
                text: text.into(),
                warning: true,
                open: false,
            },
            subject: s,
        };
        assert!(pick_notice(std::slice::from_ref(&q), &now, &[]).is_some());
        // It is about a lease, not a general notice: a general one in the same batch does not win over it.
        let general = Queued {
            notice: q.notice.clone(),
            subject: Subject::General("Settings were updated.".into()),
        };
        assert_eq!(
            pick_notice(&[q.clone(), general], &now, &[]).unwrap().subject,
            q.subject
        );
        // With a request, it is that request's; while Technician Mode runs, Technician Mode's.
        assert_eq!(
            countdown_subject(Some("ab-12".into()), None, text),
            Subject::Running("ab-12".into())
        );
        for t in [TechModeState::Active, TechModeState::Paused] {
            assert_eq!(countdown_subject(None, Some(t), text), Subject::TechmodeRunning);
        }
        assert_eq!(
            countdown_subject(None, Some(TechModeState::Ended), text),
            Subject::LeaseEnding(text.into())
        );
    }

    #[test]
    fn arguments_are_limited_in_utf8_bytes_like_the_broker() {
        let too_long = "The arguments are too long (at most 8 KiB";
        // ASCII: one byte each.
        assert_eq!(check_arguments(&"a".repeat(8192)), Ok(()));
        let err = check_arguments(&"a".repeat(8193)).unwrap_err();
        assert!(err.starts_with(too_long), "{err}");
        // Two-byte characters ("é"): 4096 of them are 8192 bytes, one more ASCII byte is over.
        let two = "é".repeat(4096);
        assert_eq!(two.len(), 8192);
        assert_eq!(check_arguments(&two), Ok(()));
        assert!(check_arguments(&format!("{two}a")).unwrap_err().starts_with(too_long));
        // Persian is two bytes per letter too; 4097 letters are refused although they are only 4097 UTF-16 units.
        assert!(check_arguments(&"س".repeat(4097)).is_err());
        assert_eq!(check_arguments(""), Ok(()));
        // The box itself never stops a valid entry: a UTF-16 unit is never fewer than one UTF-8 byte.
        for s in ["a".repeat(8192), two, "中".repeat(2730), "😀".repeat(2048)] {
            assert!(s.len() <= MAX_ARGUMENTS_BYTES);
            assert!(s.encode_utf16().count() <= MAX_ARGUMENTS_UNITS);
        }
    }

    #[test]
    fn catalog_parameters_come_only_from_choices() {
        let item = CatalogItemView {
            item_id: "c-3".into(),
            kind: RequestKind::Task,
            title: "Restart a service".into(),
            description: String::new(),
            params: vec![ParamChoice {
                name: "service".into(),
                label: "Service".into(),
                choices: vec!["Spooler".into(), "W32Time".into()],
            }],
            needs_approval: false,
            category: None,
            route: None,
        };
        let p = catalog_params(&item, &[Some(1)]).unwrap();
        assert_eq!(p.get("service").unwrap(), "W32Time");
        assert!(catalog_params(&item, &[None]).is_none());
        assert!(catalog_params(&item, &[Some(2)]).is_none());
        assert!(catalog_params(&item, &[]).is_none());
        let mut empty = item.clone();
        empty.params[0].choices.clear();
        assert!(catalog_runnable(&empty).is_err());
        assert!(catalog_params(&empty, &[Some(0)]).is_none());
        let mut many = item.clone();
        many.params = vec![item.params[0].clone(); MAX_PARAMS + 1];
        assert!(catalog_description(&many).contains("more settings"));
        let mut approval = item;
        approval.needs_approval = true;
        assert_eq!(catalog_line(&approval), "Restart a service (needs approval)");
    }

    #[test]
    fn technician_mode_views() {
        with_cx(|cx| {
            let v = tech_view(None, cx, &[]);
            assert!(v.can_ask && !v.can_end && !v.can_launch);
            let requested = TechModeView {
                state: TechModeState::Requested,
                technician: None,
                deadline: None,
                items: vec![],
                convenience: false,
                request_id: None,
                lease_id: None,
            };
            let v = tech_view(Some(&requested), cx, &[]);
            assert!(v.details.starts_with(TECHMODE_ASKED));
            assert!(!v.can_ask && !v.can_end);
            let item = CatalogItemView {
                item_id: "c".into(),
                kind: RequestKind::Task,
                title: "t".into(),
                description: String::new(),
                params: vec![],
                needs_approval: false,
                category: None,
                route: None,
            };
            let mut active = TechModeView {
                state: TechModeState::Active,
                technician: Some("Sam Ortiz".into()),
                deadline: Some("2026-12-06T19:00:00Z".into()),
                items: vec![item],
                convenience: false,
                request_id: Some("tm".into()),
                lease_id: None,
            };
            let mut launch = req(RequestState::AwaitingApproval);
            launch.kind = RequestKind::Task;
            launch.display_name = "Clear print queue".into();
            let v = tech_view(Some(&active), cx, &[launch]);
            assert!(v.can_launch && v.can_end);
            assert!(v.details.contains("Technician: Sam Ortiz"));
            assert!(v.details.contains("confirmed by the technician"));
            assert!(v
                .details
                .contains("Clear print queue: waiting for technician confirmation"));
            assert_eq!(v.deadline, text::parse_time("2026-12-06T19:00:00Z"));
            active.convenience = true;
            assert!(tech_view(Some(&active), cx, &[])
                .details
                .contains("Shared desktop convenience mode"));
            active.state = TechModeState::Paused;
            let v = tech_view(Some(&active), cx, &[]);
            assert!(!v.can_launch && v.can_end);
        });
    }

    #[test]
    fn notices_follow_state_changes_only() {
        with_cx(|cx| {
            let r = req(RequestState::Authorized);
            let n = request_notice(Some(Phase::Waiting), &r, cx).unwrap();
            assert!(n.open && n.title == "Approved: Contoso Setup");
            assert!(request_notice(Some(Phase::Ready), &r, cx).is_none());
            assert!(request_notice(None, &req(RequestState::AwaitingApproval), cx).is_none());
            let mut d = req(RequestState::Denied);
            d.user_message = Some("Use the catalog".into());
            let n = request_notice(None, &d, cx).unwrap();
            assert_eq!((n.text.as_str(), n.warning, n.open), ("Use the catalog", true, false));
            let t = TechModeView {
                state: TechModeState::Active,
                technician: Some("Sam".into()),
                deadline: None,
                items: vec![],
                convenience: false,
                request_id: None,
                lease_id: None,
            };
            assert!(techmode_notice(Some(TechModeState::Requested), &t, cx)
                .unwrap()
                .text
                .starts_with("Sam can run"));
            let ended = TechModeView {
                state: TechModeState::Ended,
                ..t
            };
            assert!(techmode_notice(None, &ended, cx).is_none());
            assert!(techmode_notice(Some(TechModeState::Active), &ended, cx).is_some());
        });
    }

    #[test]
    fn about_lists_the_facts() {
        let contact = Contact::new("Bayside IT", "555 0100", "");
        let text = about_text(&AboutFacts {
            contact: &contact,
            device: "PC-042",
            ui_version: "0.1.21",
            broker_version: Some("0.1.21"),
            user: Some("PC-042\\pat"),
            available: true,
            online: Some(false),
            hotkey: Some(("Ctrl+Alt+Shift+F12", false)),
            native_uac: false,
        });
        assert!(text.contains("Managed by: Bayside IT"));
        assert!(text.contains("offline"));
        assert!(text.contains("another program uses it"));
        assert!(text.contains("Admin Access version 0.1.21"));
    }

    #[test]
    fn snapshots_never_move_a_request_back_or_drop_its_countdown() {
        let mut active = req(RequestState::Active);
        active.lease_id = Some("lease".into());
        active.deadline = Some("2026-12-06T19:00:00Z".into());
        // The run_now answer (Starting) arrives after the event that said Active: ignored.
        let starting = req(RequestState::Starting);
        assert!(merge_request(Some(&active), starting.clone(), true).is_none());
        // Without a newer event it applies, and keeps the known lease and deadline of the same access.
        let merged = merge_request(Some(&active), starting, false).unwrap();
        assert_eq!(merged.state, RequestState::Starting);
        assert_eq!(merged.lease_id.as_deref(), Some("lease"));
        assert_eq!(merged.deadline.as_deref(), Some("2026-12-06T19:00:00Z"));
        // A list entry without a deadline keeps the countdown.
        let bare = req(RequestState::Active);
        let merged = merge_request(Some(&active), bare.clone(), false).unwrap();
        assert_eq!(merged.deadline.as_deref(), Some("2026-12-06T19:00:00Z"));
        // A possibly older snapshot in the same state keeps what the event showed (its contract 2 fields too).
        assert!(merge_request(Some(&active), bare, true).is_none());
        let mut approved = req(RequestState::Approved);
        approved.next_action = Some(NextAction::RestartProgram);
        let mut older = req(RequestState::Approved);
        older.next_action = Some(NextAction::Wait);
        assert!(merge_request(Some(&approved), older, true).is_none());
        // Forward moves apply even from a possibly older snapshot.
        assert_eq!(
            merge_request(Some(&active), req(RequestState::Closed), true)
                .unwrap()
                .state,
            RequestState::Closed
        );
        // A different lease is different access: nothing is carried over.
        let mut other = req(RequestState::Active);
        other.lease_id = Some("other".into());
        assert!(merge_request(Some(&active), other, false).unwrap().deadline.is_none());
        // Ended access does not keep a deadline.
        assert!(merge_request(Some(&active), req(RequestState::Closed), false)
            .unwrap()
            .deadline
            .is_none());
        assert!(merge_request(None, req(RequestState::Captured), true).is_some());
    }

    #[test]
    fn technician_sessions_show_running_access_and_end_access() {
        with_cx(|cx| {
            let mut r = req(RequestState::Active);
            r.kind = RequestKind::Login;
            r.display_name = "itkjjit_7f3a".into();
            r.path = String::new();
            r.lease_id = Some("lease".into());
            r.deadline = Some("2026-12-06T19:00:00Z".into());
            let v = status_view(&r, cx);
            assert_eq!(v.primary, Some(Primary::EndAccess));
            assert!(matches!(v.timer, Some((text::Timer::Access, _))));
            assert!(v.details.contains("Technician session: itkjjit_7f3a"));
            assert!(v.details.contains("Access: Technician sign-in"));
            assert!(v.details.contains("Company: Bayside IT") && v.details.contains("Computer: PC-042"));
            let n = request_notice(None, &r, cx).unwrap();
            assert!(n.open && n.title == "Technician session is active");
            assert!(confirm_question(Primary::EndAccess, r.kind, "x").starts_with("End this technician session"));
        });
    }

    #[test]
    fn every_start_or_end_asks_first() {
        for p in [Primary::RunNow, Primary::Confirm, Primary::EndAccess] {
            assert!(confirm_question(p, RequestKind::App, "Setup").contains('?'));
        }
        assert!(confirm_question(Primary::RunNow, RequestKind::App, "Setup").starts_with("Start Setup"));
    }

    #[test]
    fn catalog_items_are_grouped_by_category() {
        assert_eq!(category_index(Some("tasks")), 3);
        assert_eq!(category_index(Some("Settings")), 2);
        assert_eq!(category_index(None), CATEGORIES.len());
        assert_eq!(category_index(Some("made-up")), CATEGORIES.len());
        assert_eq!(category_name(CATEGORIES.len()), "Other");
        // Broker order: a task, an unknown, an app, another task, a settings change.
        let cats = [3, 5, 0, 3, 2];
        let filters = category_filters(&cats);
        let labels: Vec<&str> = filters.iter().map(|(_, l)| l.as_str()).collect();
        assert_eq!(
            labels,
            [
                "All categories (5)",
                "Applications (1)",
                "Settings changes (1)",
                "Tasks (2)",
                "Other (1)"
            ]
        );
        assert_eq!(visible_items(&cats, None), [2, 4, 0, 3, 1]);
        assert_eq!(visible_items(&cats, Some(3)), [0, 3]);
        assert!(visible_items(&cats, Some(1)).is_empty());
        let item = CatalogItemView {
            item_id: "dns".into(),
            kind: RequestKind::Task,
            title: "Set DNS servers".into(),
            description: String::new(),
            params: vec![],
            needs_approval: false,
            category: None,
            route: None,
        };
        assert_eq!(grouped_line(&item, 2, true), "Settings changes: Set DNS servers");
        assert_eq!(grouped_line(&item, 2, false), "Set DNS servers");
    }

    fn queued(title: &str, open: bool, subject: Subject) -> Queued {
        Queued {
            notice: Notice {
                title: title.into(),
                text: title.into(),
                warning: false,
                open,
            },
            subject,
        }
    }

    fn cur<'a>(request: &'a dyn Fn(&str) -> Option<Phase>, tech: Option<TechModeState>) -> Current<'a> {
        Current {
            request,
            tech,
            any_running: false,
        }
    }

    #[test]
    fn access_ending_notices_need_running_access() {
        let text = "Administrator access ends in 60 seconds. Save your work now.";
        let subject = general_subject(text);
        assert_eq!(subject, Subject::AccessEnding(text.into()));
        assert_eq!(
            general_subject("Your IT provider updated this device's administrator access settings."),
            Subject::General("Your IT provider updated this device's administrator access settings.".into())
        );
        let batch = vec![queued(text, false, subject)];
        let none = |_: &str| None;
        // A broker that restarted after the lease closed: nothing runs, so no warning.
        assert!(pick_notice(&batch, &cur(&none, None), &[]).is_none());
        let running = Current {
            request: &none,
            tech: None,
            any_running: true,
        };
        assert!(pick_notice(&batch, &running, &[]).is_some());
    }

    #[test]
    fn locked_or_disconnected_sessions_are_away() {
        let p = Presence::default();
        assert!(!p.away());
        let locked = p.after(7);
        assert!(locked.away());
        // Disconnected while locked, then reconnected: still locked until unlocked.
        let p = locked.after(4).after(3);
        assert!(p.away());
        assert!(!p.after(8).away());
        assert!(p.after(2).after(8).away());
        assert_eq!(p.after(5), p); // logon and other codes change nothing

        // Right before a notification: the live state wins over the messages.
        let here = Presence::default();
        let gone = Presence {
            locked: false,
            disconnected: true,
        };
        assert_eq!(here.check(Some(here)), (here, true));
        // Disconnected without a message seen: nothing is shown.
        assert_eq!(here.check(Some(gone)), (gone, false));
        // Back without a message seen: still nothing now; the resync shows what applies.
        assert_eq!(gone.check(Some(here)), (here, false));
        // Windows cannot say: the known presence decides.
        assert_eq!(here.check(None), (here, true));
        assert_eq!(gone.check(None), (gone, false));
    }

    #[test]
    fn notifications_for_requests_that_moved_on_are_dropped() {
        let id = "a".to_string();
        // One batch: approved (choose Run now), then it ran and ended. Only the end is shown, and the approval's
        // window is not opened.
        let batch = vec![
            queued("run now", true, Subject::Request(id.clone(), Phase::NeedsConfirmation)),
            queued("ends soon", true, Subject::Running(id.clone())),
            queued("ended", false, Subject::Request(id.clone(), Phase::Ended)),
        ];
        let ended = |_: &str| Some(Phase::Ended);
        let pick = pick_notice(&batch, &cur(&ended, None), &[]).unwrap();
        assert_eq!(pick.notice.title, "ended");
        assert!(opens(&batch, &cur(&ended, None)).is_empty());

        // Still waiting for the user: the approval is shown and its window opens.
        let waiting = |_: &str| Some(Phase::NeedsConfirmation);
        let pick = pick_notice(&batch[..1], &cur(&waiting, None), &[]).unwrap();
        assert_eq!(pick.notice.title, "run now");
        assert_eq!(opens(&batch, &cur(&waiting, None)).len(), 1);

        // Canceled or unknown since: nothing.
        let gone = |_: &str| None;
        assert!(pick_notice(&batch[..2], &cur(&gone, None), &[]).is_none());
        let canceled = |_: &str| Some(Phase::Canceled);
        assert!(pick_notice(&batch[..2], &cur(&canceled, None), &[]).is_none());

        // A Technician Mode countdown warning only while it runs.
        let warn = vec![queued("ends soon", false, Subject::TechmodeRunning)];
        assert!(pick_notice(&warn, &cur(&gone, Some(TechModeState::Active)), &[]).is_some());
        assert!(pick_notice(&warn, &cur(&gone, Some(TechModeState::Ended)), &[]).is_none());
        assert!(still_current(
            &Subject::Techmode(TechModeState::Requested),
            &cur(&gone, Some(TechModeState::Requested))
        ));
        assert!(!still_current(
            &Subject::Techmode(TechModeState::Requested),
            &cur(&gone, Some(TechModeState::Active))
        ));
    }

    #[test]
    fn settings_notices_are_shown_once() {
        let text = "Your IT provider updated this device's administrator access settings.".to_string();
        let none = |_: &str| None;
        // Five policy revisions in one batch: one notification.
        let batch: Vec<Queued> = (0..5)
            .map(|_| queued(&text, false, Subject::General(text.clone())))
            .collect();
        assert_eq!(pick_notice(&batch, &cur(&none, None), &[]).unwrap().notice.text, text);
        // Shown lately: not again.
        assert!(pick_notice(&batch, &cur(&none, None), std::slice::from_ref(&text)).is_none());
        // A request notice wins over a general one in the same batch, even when the general one came later.
        let active = |_: &str| Some(Phase::Active);
        let mixed = vec![
            queued("active", false, Subject::Request("a".into(), Phase::Active)),
            queued(&text, false, Subject::General(text.clone())),
        ];
        assert_eq!(
            pick_notice(&mixed, &cur(&active, None), &[]).unwrap().notice.title,
            "active"
        );
    }

    #[test]
    fn settings_choices_start_unselected() {
        let dns = ParamChoice {
            name: "server_set".into(),
            label: "DNS servers".into(),
            choices: vec!["Lab DNS".into(), "Automatic (DHCP)".into()],
        };
        let adapter = ParamChoice {
            name: "adapter".into(),
            label: "Network adapter".into(),
            choices: vec!["ITKJLabDNS".into()],
        };
        assert_eq!(choice_rows(&dns), ["Choose DNS servers", "Lab DNS", "Automatic (DHCP)"]);
        // One choice is still not picked for the user.
        assert_eq!(choice_rows(&adapter), ["Choose network adapter", "ITKJLabDNS"]);
        assert_eq!(choice_prompt(""), "Choose one");

        let item = CatalogItemView {
            item_id: "dns".into(),
            kind: RequestKind::Task,
            title: "Set DNS servers".into(),
            description: String::new(),
            params: vec![adapter, dns],
            needs_approval: true,
            category: Some("settings".into()),
            route: None,
        };
        let picks = |rows: [Option<usize>; 2]| rows.map(pick_of_row).to_vec();
        // As the window opens: both on their prompt rows. Nothing to send.
        assert!(catalog_params(&item, &picks([Some(0), Some(0)])).is_none());
        // Adapter picked, DNS still on its prompt: still nothing.
        assert!(catalog_params(&item, &picks([Some(1), Some(0)])).is_none());
        assert!(catalog_params(&item, &picks([Some(1), None])).is_none());
        // Both picked: exactly the offered values.
        let p = catalog_params(&item, &picks([Some(1), Some(2)])).unwrap();
        assert_eq!(p["adapter"], "ITKJLabDNS");
        assert_eq!(p["server_set"], "Automatic (DHCP)");
        assert!(catalog_params(&item, &picks([Some(1), Some(3)])).is_none());
    }

    const ALL_PHASES: [Phase; 22] = [
        Phase::Checking,
        Phase::Waiting,
        Phase::StillWithIt,
        Phase::NeedsConfirmation,
        Phase::Ready,
        Phase::StartPending,
        Phase::ContinueInPrompt,
        Phase::StartAgain,
        Phase::StartUnconfirmed,
        Phase::Starting,
        Phase::Active,
        Phase::Closing,
        Phase::Ended,
        Phase::EndedCleanup,
        Phase::EndNotConfirmed,
        Phase::Revoked,
        Phase::Denied,
        Phase::Canceled,
        Phase::RequestExpired,
        Phase::ApprovalExpired,
        Phase::Superseded,
        Phase::Failed,
    ];

    fn native(state: RequestState) -> RequestView {
        let mut r = req(state);
        r.route = Some(Route::NativeUac);
        r
    }

    #[test]
    fn every_phase_has_its_own_words() {
        let mut headlines = std::collections::HashSet::new();
        let mut shorts = std::collections::HashSet::new();
        for p in ALL_PHASES {
            assert!(!p.headline().is_empty() && p.headline().len() <= 60, "{p:?}");
            assert!(!p.short().is_empty() && p.short().len() <= 40, "{p:?}");
            assert!(headlines.insert(p.headline()), "duplicate headline {p:?}");
            assert!(shorts.insert(p.short()), "duplicate short {p:?}");
            // Running and finished never overlap; waiting phases are neither.
            assert!(!(p.running() && p.finished()), "{p:?}");
        }
        assert_eq!(ALL_PHASES.iter().filter(|p| p.running()).count(), 3);
        assert_eq!(Phase::StillWithIt.headline(), "Still with IT: waiting for approval");
        assert_eq!(Phase::StartAgain.headline(), "Approved: start the program again");
        assert_eq!(
            Phase::ContinueInPrompt.headline(),
            "Approved: continue in the Windows prompt"
        );
    }

    #[test]
    fn phases_follow_state_and_contract_2_fields() {
        use RequestState as S;
        for (state, want) in [
            (S::Captured, Phase::Checking),
            (S::Evaluating, Phase::Checking),
            (S::AwaitingApproval, Phase::Waiting),
            (S::AwaitingConfirmation, Phase::NeedsConfirmation),
            (S::Authorized, Phase::Ready),
            (S::Approved, Phase::Ready),
            (S::Starting, Phase::Starting),
            (S::Active, Phase::Active),
            (S::Closing, Phase::Closing),
            (S::Closed, Phase::Ended),
            (S::AccessClosed, Phase::Ended),
            (S::CleanupPending, Phase::EndedCleanup),
            (S::ClosureUnverified, Phase::EndNotConfirmed),
            (S::Revoked, Phase::Revoked),
            (S::Denied, Phase::Denied),
            (S::Canceled, Phase::Canceled),
            (S::Expired, Phase::RequestExpired),
            (S::Superseded, Phase::Superseded),
            (S::Failed, Phase::Failed),
        ] {
            assert_eq!(phase(&req(state)), want, "{state:?}");
        }

        // Native: the wait passed (native_wait_s, 100 s by default); the request stays with IT.
        let mut r = native(S::AwaitingApproval);
        assert_eq!(phase(&r), Phase::Waiting);
        r.reason_code = Some(ReasonCode::NativeWaitExpired);
        assert_eq!(phase(&r), Phase::StillWithIt);
        // The same reason on a managed request changes nothing.
        let mut m = req(S::AwaitingApproval);
        m.reason_code = Some(ReasonCode::NativeWaitExpired);
        assert_eq!(phase(&m), Phase::Waiting);

        // Native approval: getting ready until the prompt has it (contract 11.2 step 6), then in the open prompt,
        // or on the next attempt.
        let mut r = native(S::Approved);
        assert_eq!(phase(&r), Phase::StartPending);
        for a in [AttemptState::Observed, AttemptState::Verified, AttemptState::Waiting] {
            r.attempt = Some(a);
            assert_eq!(phase(&r), Phase::StartPending, "{a:?}");
        }
        for a in [AttemptState::Ready, AttemptState::Released] {
            r.attempt = Some(a);
            assert_eq!(phase(&r), Phase::ContinueInPrompt, "{a:?}");
        }
        r.next_action = Some(NextAction::RestartProgram);
        assert_eq!(phase(&r), Phase::StartAgain);
        for a in [AttemptState::Canceled, AttemptState::Stale, AttemptState::Expired] {
            let mut r = native(S::Approved);
            r.attempt = Some(a);
            assert_eq!(phase(&r), Phase::StartAgain, "{a:?}");
        }

        // Managed approval: Run now was chosen and the go-ahead is on its way.
        let mut r = req(S::Approved);
        r.next_action = Some(NextAction::Wait);
        assert_eq!(phase(&r), Phase::StartPending);
        let mut r = req(S::Approved);
        r.decision = Some(DecisionState::Reserved);
        assert_eq!(phase(&r), Phase::StartPending);
        let mut r = req(S::Approved);
        r.attempt = Some(AttemptState::Waiting);
        assert_eq!(phase(&r), Phase::StartPending);
        r.attempt = Some(AttemptState::Expired);
        assert_eq!(phase(&r), Phase::Ready);
        // A spent decision on an approved request: used, start not confirmed (both routes).
        for mut r in [req(S::Approved), native(S::Approved)] {
            r.decision = Some(DecisionState::Spent);
            assert_eq!(phase(&r), Phase::StartUnconfirmed);
        }

        // Ended with disposal still going.
        for d in [
            DisposalState::Pending,
            DisposalState::Retrying,
            DisposalState::Intervention,
        ] {
            let mut r = req(S::AccessClosed);
            r.disposal = Some(d);
            assert_eq!(phase(&r), Phase::EndedCleanup, "{d:?}");
        }
        let mut r = req(S::AccessClosed);
        r.disposal = Some(DisposalState::Complete);
        assert_eq!(phase(&r), Phase::Ended);

        // The approval ran out, apart from the request.
        let mut r = req(S::Expired);
        r.reason_code = Some(ReasonCode::ApprovalExpired);
        assert_eq!(phase(&r), Phase::ApprovalExpired);
        let mut r = req(S::Expired);
        r.decision = Some(DecisionState::Expired);
        assert_eq!(phase(&r), Phase::ApprovalExpired);
    }

    #[test]
    fn timers_name_what_ends() {
        let at = text::parse_time("2026-12-06T18:30:00Z").unwrap();
        let later = text::parse_time("2026-12-06T18:45:00Z").unwrap();
        assert_eq!(
            status_timer(&req(RequestState::AwaitingApproval)),
            Some((text::Timer::Request, at))
        );
        let mut r = native(RequestState::AwaitingApproval);
        r.reason_code = Some(ReasonCode::NativeWaitExpired);
        assert_eq!(status_timer(&r), Some((text::Timer::Request, at)));
        assert_eq!(
            status_timer(&req(RequestState::AwaitingConfirmation)),
            Some((text::Timer::Request, at))
        );
        // Approved: the approval's own time, else (contract 1) the request's.
        assert_eq!(
            status_timer(&req(RequestState::Authorized)),
            Some((text::Timer::Approval, at))
        );
        let mut r = native(RequestState::Approved);
        r.approval_expires_at = Some("2026-12-06T18:45:00Z".into());
        assert_eq!(status_timer(&r), Some((text::Timer::Approval, later)));
        r.next_action = Some(NextAction::RestartProgram);
        assert_eq!(status_timer(&r), Some((text::Timer::Approval, later)));
        // Running: the access deadline; none without one.
        let mut a = req(RequestState::Active);
        assert_eq!(status_timer(&a), None);
        a.deadline = Some("2026-12-06T18:45:00Z".into());
        assert_eq!(status_timer(&a), Some((text::Timer::Access, later)));
        // Finished: no timer.
        for s in [
            RequestState::Closed,
            RequestState::Denied,
            RequestState::Expired,
            RequestState::Failed,
        ] {
            assert_eq!(status_timer(&req(s)), None, "{s:?}");
        }
    }

    #[test]
    fn every_reason_code_says_what_happened() {
        use ReasonCode as C;
        let all = [
            C::PolicyDenied,
            C::MalwareDetected,
            C::StaleEvidence,
            C::ScanUnavailable,
            C::AuthenticationRequired,
            C::OutsideTechnicianScope,
            C::ChangedArtifact,
            C::ChangedSession,
            C::ExpiredGrant,
            C::AlreadyConsumed,
            C::EnforcementUnavailable,
            C::ConnectivityRequired,
            C::LaunchFailed,
            C::CleanupPending,
            C::RateLimited,
            C::Cooldown,
            C::UnsupportedArtifact,
            C::Halted,
            C::JournalUnavailable,
            C::BadRequest,
            C::StaleAttempt,
            C::UnsupportedRoute,
            C::ExecutionUnconfirmed,
            C::AccessClosureUnverified,
            C::DisposalPending,
            C::ScanPending,
            C::ApprovalExpired,
            C::UpdateRequired,
            C::ConsumerUnverified,
            C::ProgramUnidentified,
            C::EvidenceChanged,
            C::PromptClosed,
            C::NativeWaitExpired,
            C::CredentialUnused,
            C::SignInFailed,
            C::NativeMismatch,
            C::CredentialDropped,
            C::SignInUnobserved,
            C::ProgramUnexamined,
            C::DeviceClientChanged,
            C::Internal,
        ];
        for c in all {
            let t = reason_text(c);
            assert!(!t.is_empty() && t.ends_with('.') && t.len() <= 255, "{c:?}");
            // No reason text claims a check of the program.
            assert!(!t.contains("was checked"), "{c:?}");
        }
        assert!(reason_text(C::CredentialDropped).contains("nothing ran"));
        assert!(reason_text(C::CredentialDropped).contains("Start the program again"));
        assert!(reason_text(C::SignInUnobserved).contains("may have run"));
        assert!(reason_text(C::ProgramUnexamined).contains("Request administrator access"));
        assert!(reason_text(C::NativeWaitExpired).contains("stays with IT"));
        // Codes the UI cannot know read as internal (serde other).
        let unknown: ReasonCode = serde_json::from_value(serde_json::json!("from_a_newer_broker")).unwrap();
        assert_eq!(unknown, C::Internal);
    }

    #[test]
    fn native_file_checks_never_claim_the_program_was_checked() {
        let shown = "Not possible from the prompt. Windows showed the program's name and publisher, but the prompt \
                     cannot show which file Windows starts.";
        for ph in ALL_PHASES {
            // Native prompts are `displayed` at most; an older broker's `identified` reads the same.
            assert_eq!(evidence_text(Some(EvidenceClass::Identified), ph), shown);
            assert_eq!(evidence_text(Some(EvidenceClass::Displayed), ph), shown);
            for c in [
                Some(EvidenceClass::Identified),
                Some(EvidenceClass::Displayed),
                Some(EvidenceClass::Unidentified),
                None,
            ] {
                let t = evidence_text(c, ph);
                assert!(!t.contains("checked") && !t.contains("identified"), "{c:?} {ph:?}");
            }
            assert_eq!(
                evidence_text(None, ph),
                if ph == Phase::Checking {
                    "Not known yet."
                } else {
                    "Not done. Admin Access did not report a check of this file."
                }
            );
            assert!(evidence_text(Some(EvidenceClass::Unidentified), ph).starts_with("Not done. "));
        }
        for x in [
            ExchangeState::Prepared,
            ExchangeState::Released,
            ExchangeState::Authenticated,
            ExchangeState::Started,
            ExchangeState::Failed,
            ExchangeState::Unused,
            ExchangeState::Dropped,
            ExchangeState::Unconfirmed,
        ] {
            assert!(!exchange_text(x).is_empty());
        }
        // Which file Windows started is not known: the program is never named.
        assert_eq!(
            exchange_text(ExchangeState::Started),
            "a program started under the temporary account"
        );
    }

    #[test]
    fn native_status_shows_the_route_and_what_happens_next() {
        with_cx(|cx| {
            let mut r = native(RequestState::AwaitingApproval);
            r.reason_code = Some(ReasonCode::NativeWaitExpired);
            let v = status_view(&r, cx);
            assert_eq!(v.headline, "Still with IT: waiting for approval");
            assert!(v.details.contains("Asked from: the Windows prompt"));
            assert!(v.details.contains("File check: Not done."));
            r.evidence_class = Some(EvidenceClass::Displayed);
            assert!(status_view(&r, cx)
                .details
                .contains("File check: Not possible from the prompt."));
            r.evidence_class = None;
            // Names and paths are what the prompt showed, labeled so (contract 11.3).
            assert!(v.details.contains("Program (as shown by Windows): Contoso Setup"));
            let file = text::path(r"C:\Users\pat\Downloads\setup.exe", 1024);
            assert!(v.details.contains(&format!("File (as shown by Windows): {file}")));
            assert!(!status_view(&req(RequestState::AwaitingApproval), cx)
                .details
                .contains("as shown by Windows"));
            assert!(v.can_cancel && v.primary.is_none());
            assert!(matches!(v.timer, Some((text::Timer::Request, _))));

            r.evidence_class = Some(EvidenceClass::Identified);
            assert!(!status_view(&r, cx).details.contains("checked the file"));

            let mut a = native(RequestState::Approved);
            a.next_action = Some(NextAction::RestartProgram);
            let v = status_view(&a, cx);
            assert_eq!(v.headline, "Approved: start the program again");
            // Native approvals are used by the next Windows prompt, never by Run now.
            assert_eq!(v.primary, None);
            assert!(matches!(v.timer, Some((text::Timer::Approval, _))));

            let mut l = native(RequestState::Active);
            l.lease_id = Some("L1".into());
            l.lease_state = Some(LeaseState::Active);
            l.deadline = Some("2026-12-06T18:45:00Z".into());
            l.exchange = Some(ExchangeState::Started);
            let v = status_view(&l, cx);
            assert!(v
                .details
                .contains("Windows: a program started under the temporary account"));
            l.evidence_class = Some(EvidenceClass::Identified);
            let v = status_view(&l, cx);
            assert!(v
                .details
                .contains("Windows: a program started under the temporary account"));
            assert!(v.details.contains("Access: Program started by Windows"));
            assert_eq!(v.primary, Some(Primary::EndAccess));

            let mut c = native(RequestState::AccessClosed);
            c.disposal = Some(DisposalState::Retrying);
            let v = status_view(&c, cx);
            assert_eq!(v.headline, "Access ended; cleanup continues");
            assert!(v
                .details
                .contains("Cleanup: the temporary account and its files are still being deleted."));
            assert!(v.timer.is_none() && !v.can_cancel);

            let v = status_view(&req(RequestState::ClosureUnverified), cx);
            assert_eq!(v.headline, "Access could not be confirmed ended");

            // Managed: Run now is not offered while the server's go-ahead is on its way.
            let mut p = req(RequestState::Approved);
            p.next_action = Some(NextAction::Wait);
            assert_eq!(status_view(&p, cx).primary, None);
            let mut p = req(RequestState::Approved);
            p.next_action = Some(NextAction::RunNow);
            assert_eq!(status_view(&p, cx).primary, Some(Primary::RunNow));
        });
    }

    #[test]
    fn every_phase_has_a_status_view() {
        with_cx(|cx| {
            use RequestState as S;
            for s in [
                S::Captured,
                S::Evaluating,
                S::AwaitingApproval,
                S::AwaitingConfirmation,
                S::Authorized,
                S::Approved,
                S::Starting,
                S::Active,
                S::Closing,
                S::Closed,
                S::AccessClosed,
                S::CleanupPending,
                S::ClosureUnverified,
                S::Revoked,
                S::Denied,
                S::Canceled,
                S::Expired,
                S::Superseded,
                S::Failed,
            ] {
                let classes = [
                    None,
                    Some(EvidenceClass::Identified),
                    Some(EvidenceClass::Displayed),
                    Some(EvidenceClass::Unidentified),
                ];
                for class in classes {
                    for mut r in [req(s), native(s)] {
                        r.evidence_class = class;
                        let v = status_view(&r, cx);
                        assert_eq!(v.headline, phase(&r).headline(), "{s:?}");
                        assert!(v.details.contains(&format!("Status: {}", phase(&r).headline())));
                        // Nothing finished can be canceled or run.
                        if phase(&r).finished() {
                            assert!(!v.can_cancel && v.primary.is_none(), "{s:?}");
                        }
                        // A check is claimed exactly when a native request's file was identified, on any phase.
                        let claims = v.details.contains("checked the file") || v.note.contains("checked the file");
                        // Never: not even a native request an older broker called `identified`.
                        assert!(!claims, "{s:?} {class:?}");
                        // Approved with no Run now: the note never says to choose it.
                        if phase(&r) == Phase::Ready && v.primary.is_none() {
                            assert!(!v.note.contains("Run now"), "{s:?}");
                        }
                    }
                }
            }
        });
    }

    #[test]
    fn native_notices() {
        with_cx(|cx| {
            let mut a = native(RequestState::Approved);
            a.next_action = Some(NextAction::RestartProgram);
            let n = request_notice(Some(Phase::StillWithIt), &a, cx).unwrap();
            assert!(n.text.contains("Start the program again"));
            // Same phase again: nothing new.
            assert!(request_notice(Some(Phase::StartAgain), &a, cx).is_none());
            // The phase changes while the state stays: still news.
            let mut was = native(RequestState::Approved);
            was.attempt = Some(AttemptState::Ready);
            assert_eq!(phase(&was), Phase::ContinueInPrompt);
            assert!(request_notice(Some(phase(&was)), &a, cx).is_some());

            let n = request_notice(Some(Phase::Active), &req(RequestState::ClosureUnverified), cx).unwrap();
            assert!(n.warning && n.open);
            let n = request_notice(Some(Phase::Ready), &req(RequestState::Revoked), cx).unwrap();
            assert!(n.warning);
            let mut e = req(RequestState::Expired);
            e.reason_code = Some(ReasonCode::ApprovalExpired);
            assert!(request_notice(Some(Phase::Ready), &e, cx).is_some());

            // Ended and cleanup are one end, in either order: no second notice.
            let mut c = req(RequestState::AccessClosed);
            c.disposal = Some(DisposalState::Pending);
            assert!(request_notice(Some(Phase::Ended), &c, cx).is_none());
            assert!(request_notice(Some(Phase::Active), &c, cx).is_some());
            let mut done = req(RequestState::AccessClosed);
            done.disposal = Some(DisposalState::Complete);
            assert!(request_notice(Some(Phase::EndedCleanup), &done, cx).is_none());
            assert!(request_notice(Some(Phase::Closing), &done, cx).is_some());

            // A start that failed after Run now: not "approved" again.
            let mut f = req(RequestState::Approved);
            f.reason_code = Some(ReasonCode::LaunchFailed);
            let n = request_notice(Some(Phase::StartPending), &f, cx).unwrap();
            assert!(n.title.starts_with("Could not start") && n.warning);
            assert!(n.text.contains("could not be started") && n.text.contains("Run now again"));
            assert!(request_notice(Some(Phase::Waiting), &f, cx)
                .unwrap()
                .title
                .starts_with("Approved"));

            // Used, start not confirmed.
            let mut u = req(RequestState::Approved);
            u.decision = Some(DecisionState::Spent);
            u.reason_code = Some(ReasonCode::ExecutionUnconfirmed);
            let n = request_notice(Some(Phase::StartPending), &u, cx).unwrap();
            assert!(n.warning && n.text.contains("may have run"));
            let v = status_view(&u, cx);
            assert_eq!((v.primary, v.can_cancel), (None, false));
            assert!(v.note.contains("may have run"));
        });
    }

    #[test]
    fn about_explains_the_windows_prompt_route_when_on() {
        let contact = Contact::default();
        let facts = |native_uac| AboutFacts {
            contact: &contact,
            device: "PC-042",
            ui_version: "0.2.0",
            broker_version: None,
            user: None,
            available: true,
            online: None,
            hotkey: None,
            native_uac,
        };
        assert!(about_text(&facts(true)).contains("More choices, then Request access from IT"));
        assert!(!about_text(&facts(false)).contains("More choices"));
        // Gate review rerun ruling: the tile needs the asking program in front, and Yes moves two Tab presses on
        // after Show more details opens; the sign-in choices stay reachable by keyboard.
        let on = about_text(&facts(true));
        assert!(on.contains("appears only when the program asking for administrator rights is the active window"));
        assert!(on.contains("Yes is two Tab presses further on"));
        assert!(on.contains("can still be reached with the keyboard"));
        assert!(!about_text(&facts(false)).contains("Tab presses"));
    }

    #[test]
    fn catalog_items_name_their_route() {
        let mut item = CatalogItemView {
            item_id: "i".into(),
            kind: RequestKind::Task,
            title: "Flush DNS".into(),
            description: String::new(),
            ..serde_json::from_value(serde_json::json!({"item_id": "i", "kind": "task", "title": "t"})).unwrap()
        };
        item.route = Some(Route::FixedTask);
        assert!(catalog_description(&item).contains("one fixed change"));
        item.route = Some(Route::ManagedLaunch);
        assert!(catalog_description(&item).contains("temporary administrator account"));
    }

    const NATIVE_CODES: [ReasonCode; 13] = [
        ReasonCode::ConsumerUnverified,
        ReasonCode::ProgramUnidentified,
        ReasonCode::EvidenceChanged,
        ReasonCode::PromptClosed,
        ReasonCode::NativeWaitExpired,
        ReasonCode::CredentialUnused,
        ReasonCode::SignInFailed,
        ReasonCode::NativeMismatch,
        ReasonCode::CredentialDropped,
        ReasonCode::SignInUnobserved,
        ReasonCode::ProgramUnexamined,
        ReasonCode::StaleAttempt,
        ReasonCode::ExecutionUnconfirmed,
    ];

    #[test]
    fn native_reasons_reach_the_user_after_the_end() {
        with_cx(|cx| {
            for code in NATIVE_CODES {
                for state in [RequestState::AccessClosed, RequestState::Closed, RequestState::Closing] {
                    let mut r = native(state);
                    r.reason_code = Some(code);
                    let v = status_view(&r, cx);
                    let why = reason_text(code);
                    assert!(v.details.contains(why), "{code:?} {state:?}");
                    if state != RequestState::Closing {
                        // The end notice carries the reason and is a warning.
                        let n = request_notice(Some(Phase::Active), &r, cx).unwrap();
                        assert!(n.warning && n.text.contains(why), "{code:?} {state:?}");
                    }
                }
            }
            // Nothing ran: the note and notice say so, never "rights have been removed".
            for code in [
                ReasonCode::SignInFailed,
                ReasonCode::CredentialUnused,
                ReasonCode::CredentialDropped,
            ] {
                let mut r = native(RequestState::AccessClosed);
                r.reason_code = Some(code);
                let v = status_view(&r, cx);
                assert_eq!(v.note, "Nothing ran with administrator rights.", "{code:?}");
                let n = request_notice(Some(Phase::Starting), &r, cx).unwrap();
                assert!(n.title.starts_with("Did not start"), "{code:?}");
            }
            // The program that was closed: said plainly, as a warning that opens the window.
            let mut m = native(RequestState::AccessClosed);
            m.reason_code = Some(ReasonCode::NativeMismatch);
            let n = request_notice(Some(Phase::Active), &m, cx).unwrap();
            assert!(n.warning && n.open && n.text.contains("was closed"));
            // A plain end with disposal pending is not a warning.
            let mut d = native(RequestState::AccessClosed);
            d.reason_code = Some(ReasonCode::DisposalPending);
            d.disposal = Some(DisposalState::Pending);
            assert!(!request_notice(Some(Phase::Active), &d, cx).unwrap().warning);
            assert!(!status_view(&d, cx).details.contains("Reason:"));
        });
    }

    #[test]
    fn approvals_without_run_now_say_what_comes_next() {
        with_cx(|cx| {
            let mut r = req(RequestState::Approved);
            r.next_action = Some(NextAction::ContactIt);
            let v = status_view(&r, cx);
            assert_eq!(v.primary, None);
            assert!(v.note.starts_with("Contact Bayside IT"));
            r.next_action = Some(NextAction::EndAccess);
            let v = status_view(&r, cx);
            assert_eq!(v.primary, None);
            assert!(!v.note.contains("Run now"));
            // Native approvals never say "choose Yes" as a must: the prompt may continue by itself.
            let mut n = native(RequestState::Approved);
            n.attempt = Some(AttemptState::Ready);
            assert!(status_view(&n, cx).note.contains("choose Yes if it asks"));
            n.attempt = Some(AttemptState::Waiting);
            assert!(status_view(&n, cx).note.contains("getting it ready"));
            assert!(!NATIVE_HOWTO.contains("you choose Yes"));
        });
    }

    #[test]
    fn handoff_forms_work_without_an_attempt_id() {
        let ev = |seq, kind, attempt: Option<&str>| UiEvent {
            seq,
            kind,
            request: None,
            techmode: None,
            text: None,
            attempt_id: attempt.map(String::from),
        };
        let id = "0f3c2a10-5b1e-4d2a-9c3b-1a2b3c4d5e6f";
        let batch = |newest: Option<&str>| {
            vec![
                ev(4, EventKind::NativeHandoff, Some("0f3c2a10")),
                ev(5, EventKind::Notice, None),
                ev(6, EventKind::NativeHandoff, newest),
            ]
        };
        // No attempt ID: still a hand-off.
        assert_eq!(handoff_of(&batch(None), true), Some(Handoff { attempt: None }));
        // The newest event's ID, only if it looks like one.
        let want = Some(Handoff {
            attempt: Some(id.to_string()),
        });
        assert_eq!(handoff_of(&batch(Some(id)), true), want);
        assert_eq!(handoff_of(&batch(Some("../x")), true), Some(Handoff { attempt: None }));
        // Requests turned off, or no hand-off in the batch: nothing.
        assert_eq!(handoff_of(&batch(Some(id)), false), None);
        assert_eq!(handoff_of(&batch(Some(id))[1..2], true), None);
        let id = id.to_string();

        // A new form from a hand-off: empty, with the hand-off text, and it cannot be sent without a file.
        let f = next_form(None, "", Some(Handoff { attempt: None }));
        assert_eq!(f.path, "");
        assert_eq!(form_info(&f, "Tenant text"), HANDOFF_TEXT);
        assert!(form_missing(&f).is_some());
        // Choosing a file keeps the hand-off.
        let f = next_form(Some(&f), r"C:\x\setup.exe", None);
        assert_eq!(f.path, r"C:\x\setup.exe");
        assert!(f.handoff.is_some() && form_missing(&f).is_none());
        // A hand-off arriving at an open form never clears the chosen file.
        let open = next_form(None, r"C:\x\tool.exe", None);
        assert_eq!(form_info(&open, ""), form_info(&FormState::default(), ""));
        assert_eq!(form_info(&open, "Tenant text"), "Tenant text");
        let f = next_form(Some(&open), "", Some(Handoff { attempt: None }));
        assert_eq!(f.path, r"C:\x\tool.exe");
        assert_eq!(form_info(&f, ""), HANDOFF_TEXT);
        // A newer hand-off replaces the older attempt.
        let f = next_form(
            Some(&f),
            "",
            Some(Handoff {
                attempt: Some(id.clone()),
            }),
        );
        let f = next_form(Some(&f), "", Some(Handoff { attempt: None }));
        assert_eq!(f.handoff, Some(Handoff { attempt: None }));
    }

    #[test]
    fn the_product_is_named_admin_access() {
        let mut texts: Vec<String> = ALL_PHASES
            .iter()
            .flat_map(|p| [p.headline().to_string(), p.short().to_string()])
            .collect();
        texts.extend(NATIVE_CODES.iter().map(|c| reason_text(*c).to_string()));
        texts.extend([NATIVE_HOWTO, HANDOFF_TEXT, NATIVE_RETRY_TEXT, NATIVE_SOURCE].map(String::from));
        for t in texts {
            assert!(!t.contains("Admin access") && !t.contains("admin access"), "{t}");
        }
    }

    #[test]
    fn only_an_ended_workload_says_finished() {
        let all = [
            WorkloadState::NotStarted,
            WorkloadState::Running,
            WorkloadState::Ended,
            WorkloadState::NoProcess,
            WorkloadState::Terminated,
        ];
        with_cx(|cx| {
            for state in [RequestState::Active, RequestState::AccessClosed, RequestState::Closed] {
                for w in all.into_iter().map(Some).chain([None]) {
                    let mut r = native(state);
                    r.workload = w;
                    let v = status_view(&r, cx);
                    let says = v.details.contains("finished") && !v.details.contains("whether it finished")
                        || v.note.contains("finished");
                    assert_eq!(says, w == Some(WorkloadState::Ended), "{state:?} {w:?}");
                }
            }
            let mut r = native(RequestState::AccessClosed);
            r.workload = Some(WorkloadState::NoProcess);
            assert!(status_view(&r, cx)
                .details
                .contains("Program run: no program was seen running"));
            r.workload = Some(WorkloadState::Ended);
            assert!(status_view(&r, cx).note.starts_with("The program finished."));
        });
    }

    #[test]
    fn unknown_kinds_are_shown_neutrally() {
        with_cx(|cx| {
            let mut r: RequestView = serde_json::from_value(serde_json::json!({
                "request_id": "0f3c2a10-5b1e-4d2a-9c3b-1a2b3c4d5e6f", "kind": "hologram", "display_name": "Thing",
                "path": r"C:\x\thing.exe", "state": "awaiting_approval", "created_at": "2026-12-06T18:00:00Z",
                "correlation_id": "c"
            }))
            .unwrap();
            assert_eq!(r.kind, RequestKind::Other);
            let v = status_view(&r, cx);
            assert_eq!(v.headline, Phase::Waiting.headline());
            assert!(v.details.contains("Name: Thing") && v.details.contains("Access: Administrator access"));
            // A path is shown only for programs.
            assert!(!v.details.contains("thing.exe"));
            assert!(v.can_cancel);
            r.state = RequestState::Active;
            r.lease_id = Some("L1".into());
            assert_eq!(status_view(&r, cx).primary, Some(Primary::EndAccess));
            assert!(!list_line(&r, &clock).is_empty());
            assert!(confirm_question(Primary::EndAccess, r.kind, "Thing").contains("Thing"));
        });
    }

    #[test]
    fn program_unexamined_is_true_for_any_displayed_prompt() {
        let t = reason_text(ReasonCode::ProgramUnexamined);
        // N15: an examined file whose prompt is still only `displayed` is refused too, so it never says the file
        // could not be checked.
        assert!(!t.contains("could not check") && !t.contains("could not be checked"));
        assert!(t.contains("could not confirm which file") && t.contains("Request administrator access"));
    }

    #[test]
    fn paths_in_the_status_window_read_left_to_right() {
        with_cx(|cx| {
            // Two Persian folders in a row: the File line is the path laid out segment by segment.
            let mut r = req(RequestState::AwaitingApproval);
            r.path = r"C:\Users\x\Documents\پوشه\سند\setup.exe".into();
            let v = status_view(&r, cx);
            let want = format!("File: {}", text::path(&r.path, 1024));
            assert!(v.details.lines().any(|l| l == want), "{}", v.details);
            assert!(want.contains("پوشه\u{200E}\\\u{200E}سند"));
            // A name taken from the file is marked too, also through a notification's own cleaning.
            r.display_name = String::new();
            let file = "\u{200E}setup.exe\u{200E}";
            assert_eq!(display_name(&r), file);
            r.state = RequestState::Authorized;
            let n = request_notice(Some(Phase::Waiting), &r, cx).unwrap();
            assert_eq!(text::keep_paths(&n.title, 63, text::line), format!("Approved: {file}"));
            // An override in a file name is shown, in the window title, the details, and the notification.
            r.path = "C:\\x\\photo\u{202E}gpj.exe".into();
            let v = status_view(&r, cx);
            assert!(!v.details.contains('\u{202E}') && v.details.contains("photo[U+202E]gpj.exe"));
            assert!(display_name(&r).contains("photo[U+202E]gpj.exe"));
            let n = request_notice(Some(Phase::Waiting), &r, cx).unwrap();
            assert!(!n.title.contains('\u{202E}') && !n.text.contains('\u{202E}'));
        });
    }
}
