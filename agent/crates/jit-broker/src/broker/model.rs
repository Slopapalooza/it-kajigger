//! The broker's in-memory model: requests, live leases, Technician Mode, QR challenges, and the UI event queues.
//! The journal is the durable truth; this is what the running broker works with.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use serde_json::Value;
use zeroize::Zeroizing;

use kajigger_jit_common::logon::ChallengeState;
use kajigger_jit_common::states::{AttemptState, DecisionState, NextAction, Route};
use kajigger_jit_common::ui::{
    EventKind, ReasonCode, RequestKind, RequestState, RequestView, TechModeState, TechModeView, UiEvent,
};

use crate::clock::{Deadline, Now};
use crate::evidence::Collected;
use crate::grant::Checked;
use crate::journal::{AccountPlan, LeaseKind};
use crate::policy::AutoApproval;
use crate::wire::{Requester, Technician};

/// The wall clock in Unix seconds, for display fields only (decisions use the broker's own clock).
fn wall_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Events are kept this long per session (contract 3.1).
pub const EVENT_KEEP_S: i64 = 600;
/// At most this many events per session.
const EVENT_MAX: usize = 200;

/// The kind of a request as the server sees it (`request.kind` in the envelope).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReqKind {
    App,
    Task,
    Techmode,
    TechmodeLaunch,
}

impl ReqKind {
    pub fn wire(self) -> &'static str {
        match self {
            ReqKind::App => "app",
            ReqKind::Task => "task",
            ReqKind::Techmode => "techmode",
            ReqKind::TechmodeLaunch => "techmode_launch",
        }
    }

    pub fn ui(self) -> RequestKind {
        match self {
            ReqKind::App => RequestKind::App,
            ReqKind::Task => RequestKind::Task,
            ReqKind::Techmode | ReqKind::TechmodeLaunch => RequestKind::Techmode,
        }
    }
}

/// A grant waiting to be redeemed (or a local automatic approval standing in for one).
#[derive(Debug, Clone)]
pub enum Authorization {
    Server(Box<Checked>),
    Local(AutoApproval),
}

/// The server's decision on a request (D23): unsigned, so it authorizes nothing. It says the request is approved,
/// until when, and which slot an attempt names.
#[derive(Debug, Clone, PartialEq)]
pub struct DecisionInfo {
    pub decision_id: i64,
    pub state: DecisionState,
    pub slot_id: Option<String>,
    /// Wall clock (Unix seconds): the last moment Run now can start an attempt.
    pub redeem_until: Option<i64>,
    pub approver: Option<String>,
    pub execution_seconds: u64,
    pub child_policy: String,
    pub child_policy_enforced: bool,
}

impl DecisionInfo {
    /// Whether Run now may start an attempt against it at `now_wall`.
    pub fn redeemable(&self, now_wall: i64) -> bool {
        self.state == DecisionState::Redeemable
            && self.slot_id.is_some()
            && self.redeem_until.is_some_and(|u| now_wall < u)
    }
}

/// One try to act on a decision (D23): Run now, a launch intent, or (WS5a) a native prompt.
#[derive(Debug, Clone)]
pub struct AttemptInfo {
    pub attempt_id: String,
    pub state: AttemptState,
    pub decision_id: i64,
    pub slot_id: String,
    pub created: Now,
    /// A waiting attempt that got no grant by then ends `expired`.
    pub expires: Deadline,
    /// When the file was measured again for this attempt (wall clock).
    pub evidence_at: i64,
    /// The scan of the exact content this attempt holds open: its time and the SHA-256 it covered.
    pub scan: Option<(i64, String)>,
    pub grant_id: Option<String>,
    pub intent_id: Option<String>,
}

impl AttemptInfo {
    /// Sent and not ended: the approval is being used, so Run now waits for it.
    pub fn in_use(&self) -> bool {
        matches!(
            self.state,
            AttemptState::Observed | AttemptState::Waiting | AttemptState::Ready
        )
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub local_id: String,
    pub server_request_id: Option<i64>,
    pub kind: ReqKind,
    pub state: RequestState,
    pub requester: Requester,
    pub display_name: String,
    pub path: String,
    pub arguments: String,
    pub working_dir: Option<String>,
    pub reason: String,
    pub ticket: Option<String>,
    pub item_id: Option<String>,
    pub params: Option<Value>,
    pub collected: Option<Box<Collected>>,
    pub evidence_at: Option<Now>,
    pub manifest_digest: Option<String>,
    /// Reserved at request time: names the staging folder and the lease.
    pub lease_id: String,
    pub authorization: Option<Authorization>,
    /// Run without a further click when authorized (local automatic approval, technician-confirmed palette launch).
    pub auto_run: bool,
    pub user_message: Option<String>,
    pub reason_code: Option<ReasonCode>,
    pub attempts: u32,
    pub created: Now,
    pub expires: Deadline,
    pub correlation_id: String,
    /// The Technician Mode lease a palette launch belongs to.
    pub parent_lease: Option<String>,
    pub reported: bool,
    /// Unix seconds until which the same request is refused after a denial.
    pub cooldown_until: Option<i64>,
    /// Contract 2 (D23): the server's decision, once it approved.
    pub decision: Option<DecisionInfo>,
    /// Contract 2 (D23): the latest attempt on this request.
    pub attempt: Option<AttemptInfo>,
}

impl Request {
    pub fn view(&self) -> RequestView {
        RequestView {
            request_id: self.local_id.clone(),
            server_request_id: self.server_request_id,
            // A palette launch shows as what it is (an application or a task), so the UI does not treat it as the
            // Technician Mode request itself.
            kind: match self.kind {
                ReqKind::TechmodeLaunch if self.collected.is_some() || !self.path.is_empty() => RequestKind::App,
                ReqKind::TechmodeLaunch => RequestKind::Task,
                k => k.ui(),
            },
            display_name: self.display_name.clone(),
            path: self.path.clone(),
            state: self.state,
            user_message: self.user_message.clone(),
            reason_code: self.reason_code,
            attempts: self.attempts,
            created_at: self.created.wall_text(),
            expires_at: Some(self.expires.wall_text()),
            lease_id: matches!(
                self.state,
                RequestState::Starting
                    | RequestState::Active
                    | RequestState::Closing
                    | RequestState::AccessClosed
                    | RequestState::ClosureUnverified
            )
            .then(|| self.lease_id.clone()),
            deadline: None,
            correlation_id: self.correlation_id.clone(),
            cooldown_until: self.cooldown_until.map(crate::util::rfc3339_unix),
            // Contract 2 view fields (section 3.1).
            route: Some(self.route()),
            approval_expires_at: self
                .decision
                .as_ref()
                .and_then(|d| d.redeem_until)
                .map(crate::util::rfc3339_unix),
            next_action: Some(self.next_action(wall_now())),
            decision: self.decision.as_ref().map(|d| d.state),
            attempt: self.attempt.as_ref().map(|a| a.state),
            lease_state: None,
            disposal: None,
            exchange: None,
            evidence_class: None,
            workload: None,
        }
    }

    /// The fingerprint used to join equivalent pending requests (contract 7).
    pub fn fingerprint(&self) -> Option<String> {
        Some(format!(
            "{}|{}|{}|{}",
            self.requester.sid,
            self.requester.logon_id,
            self.kind.wire(),
            self.manifest_digest.as_ref()?
        ))
    }

    pub fn is_pending(&self) -> bool {
        matches!(
            self.state,
            RequestState::Captured
                | RequestState::Evaluating
                | RequestState::AwaitingApproval
                | RequestState::AwaitingConfirmation
                | RequestState::Approved
        )
    }

    /// The route the request runs by (D22): a file is a managed launch, a catalog task a fixed task.
    pub fn route(&self) -> Route {
        match self.kind {
            ReqKind::Task => Route::FixedTask,
            ReqKind::TechmodeLaunch if self.collected.is_none() && self.path.is_empty() => Route::FixedTask,
            _ => Route::ManagedLaunch,
        }
    }

    /// What the per-session UI offers next (section 3.1).
    pub fn next_action(&self, now_wall: i64) -> NextAction {
        let waiting = self.attempt.as_ref().is_some_and(AttemptInfo::in_use);
        match self.state {
            RequestState::Captured | RequestState::Evaluating | RequestState::AwaitingApproval => NextAction::Wait,
            RequestState::AwaitingConfirmation => NextAction::Confirm,
            RequestState::Approved if waiting => NextAction::Wait,
            RequestState::Approved
                if self.authorization.is_some() || self.decision.as_ref().is_some_and(|d| d.redeemable(now_wall)) =>
            {
                NextAction::RunNow
            }
            RequestState::Starting => NextAction::Wait,
            RequestState::Active => NextAction::EndAccess,
            RequestState::ClosureUnverified | RequestState::CleanupPending => NextAction::ContactIt,
            _ => NextAction::None,
        }
    }
}

/// A live lease's state (D25): access closure is a security fact; disposal is tracked apart in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    Starting,
    Active,
    Closing,
    /// Every access check passed.
    AccessClosed,
    /// An access check failed or could not be made: an access incident, retried.
    ClosureUnverified,
}

impl LeaseState {
    pub fn wire(self) -> &'static str {
        match self {
            LeaseState::Starting => "starting",
            LeaseState::Active => "active",
            LeaseState::Closing => "closing",
            LeaseState::AccessClosed => "access_closed",
            LeaseState::ClosureUnverified => "closure_unverified",
        }
    }

    /// The contract 2 name (D25).
    pub fn v2(self) -> kajigger_jit_common::states::LeaseState {
        use kajigger_jit_common::states::LeaseState as V;
        match self {
            LeaseState::Starting => V::Starting,
            LeaseState::Active => V::Active,
            LeaseState::Closing => V::Closing,
            LeaseState::AccessClosed => V::AccessClosed,
            LeaseState::ClosureUnverified => V::ClosureUnverified,
        }
    }
}

/// A lease the running broker manages.
pub struct Live {
    pub lease_id: String,
    pub kind: LeaseKind,
    pub local_id: Option<String>,
    pub grant_id: Option<String>,
    pub session_id: u32,
    pub requester_sid: Option<String>,
    /// `0x` hex logon ID of the requester.
    pub requester_logon: Option<String>,
    pub account: Option<AccountPlan>,
    pub account_sid: Option<String>,
    pub deadline: Deadline,
    pub grace_s: u64,
    pub opened: Now,
    /// Cumulative maximum for renewals, in seconds from `opened`.
    pub max_total_s: u64,
    pub state: LeaseState,
    #[cfg(windows)]
    pub job: Option<Arc<crate::sys::launch::Job>>,
    #[cfg(windows)]
    pub profile: Option<crate::sys::profile::LoadedProfile>,
    pub logon_sid: Option<String>,
    pub desktop_session: Option<u32>,
    /// QR login leases only: the credential, held in memory for the lease (design 12.1), never written anywhere.
    pub password: Option<Zeroizing<String>>,
    pub process: Option<(u32, u64, String)>,
    pub children: Vec<(u32, String)>,
    pub warned: BTreeSet<u64>,
    pub close_requested: Option<(String, bool)>,
    /// A close was asked for, urgent or not (a revoke, a sign-out, a halt): a renewal that arrives after it is
    /// refused (W3D-L1).
    pub close_asked: bool,
    pub closing: bool,
    /// The launch worker is creating the account and process: a close is recorded and carried out by that worker
    /// when it reaches a checkpoint (it alone holds what it created so far).
    pub launching: bool,
    pub parent: Option<String>,
    pub technician: Option<Technician>,
    /// QR login leases: the session and logon the account signed in to.
    pub logon: Option<(u32, String)>,
    pub staged: bool,
    pub outcome: Option<(bool, Vec<String>)>,
    /// The cleanup retry's result last written to the log (`lease::retry_cleanup`): a result is logged the first time
    /// and then only when it changes.
    pub retry_told: Option<(bool, Vec<String>)>,
    /// Contract 2: a native lease's exchange (D27, `sidlease`).
    pub native: Option<NativeLive>,
    /// The child policy the approval named (the grant's, or the automatic rule's). Observed and reported with every
    /// child process, never enforced (baseline profile).
    pub child_policy: Option<String>,
}

/// What the running broker holds for a native lease (D27, section 11.5).
#[allow(dead_code)] // Read by the native release path (WS5b) and the watcher.
#[derive(Debug, Clone)]
pub struct NativeLive {
    /// The grant held for the prepared account, consumed at the release.
    pub grant_id: String,
    pub attempt_id: String,
    pub auth_s: u64,
    pub quiet_s: u64,
    /// The lease's length, counted from the release.
    pub exec_s: u64,
    pub class: kajigger_jit_common::states::EvidenceClass,
    /// Program prompts whose file the broker held: that file's path and identity, compared with the first process's
    /// image read from the process handle (`procs::first_image`, W3V2-M1).
    pub expected_file: Option<super::sidlease::HeldFile>,
    /// The SHA-256 of that file, from the grant's `operation.sha256` (the handle held since approval stands for it):
    /// the hash a first process that matches reports (`workload.first_process.sha256`).
    pub expected_sha256: Option<String>,
    /// The policy revision the held grant was made under: the release needs this device to have it (section 11.4).
    pub policy_revision: i64,
    pub released: bool,
    /// When the release happened on the interrupt clock (`native_auth_s` is measured from it, W3-L4).
    pub released_ms: Option<u64>,
    /// A watcher thread runs for this lease (one at most, W3-L4).
    pub watching: bool,
    /// Since when (interrupt clock) the prepared lease has had no held grant (W3-L6).
    pub unheld_since_ms: Option<u64>,
    /// A mismatch at the first process is being or was handled (once per lease, section 11.5).
    pub mismatched: bool,
    /// The process watch's epoch at the release, `None` when it was not live (D6). A notice decides the first process
    /// only while the watch is still in that epoch.
    pub watch_epoch: Option<u64>,
    /// The watch gap that stops this lease's first-process check was logged (once per lease).
    pub watch_gap_logged: bool,
    /// When (interrupt clock) the live judgment wrote the first-process record now on record (decision 77): a later
    /// notice is ordered against it by the wall clock only while the clock was steady since a window before it.
    pub first_judged_ms: Option<u64>,
    /// Notices counted, not judged, because the wall clock's change left their order untold against an untold first
    /// process on record (nit 2 of the final verification of 6474a08): the first record is kept.
    pub ambiguous_repeats: u32,
    pub host_ended: bool,
    pub new_instance: bool,
    pub sign_in_failed: bool,
}

impl Live {
    pub fn new(
        lease_id: &str,
        kind: LeaseKind,
        session_id: u32,
        deadline: Deadline,
        grace_s: u64,
        opened: Now,
    ) -> Live {
        Live {
            lease_id: lease_id.to_string(),
            kind,
            local_id: None,
            grant_id: None,
            session_id,
            requester_sid: None,
            requester_logon: None,
            account: None,
            account_sid: None,
            deadline,
            grace_s,
            opened,
            max_total_s: 0,
            state: LeaseState::Starting,
            #[cfg(windows)]
            job: None,
            #[cfg(windows)]
            profile: None,
            logon_sid: None,
            desktop_session: None,
            password: None,
            process: None,
            children: Vec::new(),
            warned: BTreeSet::new(),
            close_requested: None,
            close_asked: false,
            closing: false,
            launching: false,
            parent: None,
            technician: None,
            logon: None,
            staged: false,
            outcome: None,
            retry_told: None,
            native: None,
            child_policy: None,
        }
    }

    /// Who the lease's UI events are for: the requester's logon, or (QR sign-in) the temporary account.
    pub fn owner(&self) -> Option<Owner> {
        match (&self.requester_sid, &self.account_sid) {
            (Some(sid), _) => Some(Owner::new(sid, self.requester_logon.as_deref())),
            (None, Some(sid)) => Some(Owner::new(sid, None)),
            _ => None,
        }
    }

    /// When the lease's time is really up: its deadline plus the closure grace. `check_deadlines` closes the lease
    /// then, and a native lease's watch ends its work then too, so "ends in 60 seconds" and "Save your work now" give
    /// what they say.
    pub fn hard_end(&self) -> crate::clock::Deadline {
        self.deadline.plus(self.grace_s)
    }

    pub fn is_live(&self) -> bool {
        matches!(
            self.state,
            LeaseState::Starting | LeaseState::Active | LeaseState::Closing
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PauseReason {
    Locked,
    Disconnected,
    Inactive,
}

/// Technician Mode in one session (D11, design 13).
#[derive(Debug, Clone)]
pub struct TechMode {
    pub session_id: u32,
    pub state: TechModeState,
    pub request_id: Option<String>,
    pub lease_id: Option<String>,
    pub technician: Option<Technician>,
    pub deadline: Option<Deadline>,
    pub items: Vec<String>,
    pub convenience: bool,
    pub pause_on_lock: bool,
    pub inactivity_s: u64,
    pub paused: Option<PauseReason>,
    /// Interrupt time (ms) when the mode last became active: started, renewed, or resumed. Inactivity is counted
    /// from here at the earliest.
    pub active_since_ms: u64,
    /// Idle readings in a row that came back unknown.
    pub idle_unknown: u32,
    /// The user and logon the lease was granted for; resuming requires the same.
    pub user_sid: Option<String>,
    pub logon_id: Option<String>,
}

impl TechMode {
    pub fn requested(session_id: u32, request_id: &str) -> TechMode {
        TechMode {
            session_id,
            state: TechModeState::Requested,
            request_id: Some(request_id.to_string()),
            lease_id: None,
            technician: None,
            deadline: None,
            items: Vec::new(),
            convenience: false,
            pause_on_lock: true,
            inactivity_s: 300,
            paused: None,
            active_since_ms: 0,
            idle_unknown: 0,
            user_sid: None,
            logon_id: None,
        }
    }

    pub fn view(&self, items: Vec<kajigger_jit_common::ui::CatalogItemView>) -> TechModeView {
        TechModeView {
            state: if self.paused.is_some() && self.state == TechModeState::Active {
                TechModeState::Paused
            } else {
                self.state
            },
            technician: self.technician.as_ref().map(|t| t.name.clone()),
            deadline: self.deadline.as_ref().map(|d| d.wall_text()),
            items,
            convenience: self.convenience,
            request_id: self.request_id.clone(),
            lease_id: self.lease_id.clone(),
        }
    }
}

/// A QR sign-in challenge (D10, design 12).
pub struct Challenge {
    pub local_id: String,
    /// The logon-pipe connection that called `begin`: the only one that may poll it or receive the credential.
    pub conn_id: u64,
    pub surface: kajigger_jit_common::logon::Surface,
    pub session_id: u32,
    pub state: ChallengeState,
    pub message: Option<String>,
    /// The server's reason when it ended the challenge (`login_challenge_state`).
    pub reason: Option<kajigger_jit_common::ui::ReasonCode>,
    pub server_id: Option<String>,
    pub qr_url: Option<String>,
    pub match_code: Option<String>,
    pub expires: Deadline,
    /// Wall time of `begin` (rate limit).
    pub created_wall: i64,
    pub lease_id: Option<String>,
    pub released: bool,
}

/// Per-session UI events (contract 3.1 `wait_events`).
#[derive(Default)]
pub struct EventHub {
    seq: u64,
    by_session: HashMap<u32, VecDeque<(i64, Option<Owner>, UiEvent)>>,
}

/// Who an event is for: a requester's SID and logon, or (QR sessions) a temporary account's SID. Events with no
/// owner are general notices for whoever is in the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub sid: String,
    pub logon: Option<String>,
}

impl Owner {
    pub fn new(sid: &str, logon: Option<&str>) -> Owner {
        Owner {
            sid: sid.to_string(),
            logon: logon.map(str::to_ascii_lowercase),
        }
    }

    fn matches(&self, sid: &str, logon: &str) -> bool {
        self.sid == sid && self.logon.as_deref().is_none_or(|l| l.eq_ignore_ascii_case(logon))
    }
}

impl EventHub {
    pub fn push(
        &mut self,
        session_id: u32,
        owner: Option<Owner>,
        kind: EventKind,
        now_wall: i64,
        f: impl FnOnce(&mut UiEvent),
    ) {
        self.seq += 1;
        let mut ev = UiEvent {
            seq: self.seq,
            kind,
            request: None,
            techmode: None,
            text: None,
            attempt_id: None,
        };
        f(&mut ev);
        let q = self.by_session.entry(session_id).or_default();
        q.push_back((now_wall, owner, ev));
        while q.len() > EVENT_MAX {
            q.pop_front();
        }
    }

    pub fn prune(&mut self, now_wall: i64) {
        for q in self.by_session.values_mut() {
            while q.front().is_some_and(|(at, _, _)| now_wall - at > EVENT_KEEP_S) {
                q.pop_front();
            }
        }
        self.by_session.retain(|_, q| !q.is_empty());
    }

    /// Events after `after_seq` that the caller (SID and logon ID, `0x` hex) in `session_id` may see: its own and
    /// the session's general notices.
    pub fn after(&self, session_id: u32, sid: &str, logon: &str, after_seq: u64) -> Vec<UiEvent> {
        self.by_session
            .get(&session_id)
            .map(|q| {
                q.iter()
                    .filter(|(_, owner, e)| e.seq > after_seq && owner.as_ref().is_none_or(|o| o.matches(sid, logon)))
                    .map(|(_, _, e)| e.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A session signed out: nothing of it is kept for whoever signs in next with that session number.
    pub fn clear_session(&mut self, session_id: u32) {
        self.by_session.remove(&session_id);
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_per_session_owner_and_expire() {
        let mut h = EventHub::default();
        let pat = Some(Owner::new("S-1-5-21-1", Some("0x0000000000000001")));
        h.push(2, pat.clone(), EventKind::Notice, 100, |e| e.text = Some("a".into()));
        h.push(3, None, EventKind::Notice, 100, |e| e.text = Some("b".into()));
        h.push(2, None, EventKind::Notice, 500, |e| e.text = Some("c".into()));
        assert_eq!(h.after(2, "S-1-5-21-1", "0x0000000000000001", 0).len(), 2);
        assert_eq!(h.after(2, "S-1-5-21-1", "0x0000000000000001", 1).len(), 1);
        // Another user, or the same user in another logon, in that session sees only the general notice.
        assert_eq!(h.after(2, "S-1-5-21-2", "0x0000000000000001", 0).len(), 1);
        assert_eq!(h.after(2, "S-1-5-21-1", "0x0000000000000009", 0).len(), 1);
        assert_eq!(h.after(3, "S-1-5-21-9", "0x1", 0).len(), 1);
        h.prune(100 + EVENT_KEEP_S + 1);
        assert_eq!(h.after(2, "S-1-5-21-1", "0x0000000000000001", 0).len(), 1);
        assert!(h.after(3, "S-1-5-21-9", "0x1", 0).is_empty());
        h.clear_session(2);
        assert!(h.after(2, "S-1-5-21-1", "0x0000000000000001", 0).is_empty());
    }
}
