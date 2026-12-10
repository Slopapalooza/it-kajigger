//! Native attempts (D23, D27, contract sections 3.4 and 11.6): one per provider instance. WS5a.
//!
//! A prompt the provider tile reports becomes a `native_attempt` (state `observed`, then `verified` once its host is
//! verified). It is matched to a request by requester and manifest digest; a fresh prompt for a redeemable decision
//! needs the same manifest digest and becomes a new attempt against the same slot. The attempt is keyed by the
//! provider's `instance`: a `hello` with a new instance from a host that already has a live attempt ends the older
//! one `stale` (`stale_attempt`), voids its held grant and closes its prepared account. A re-grant for the same
//! instance keeps its `attempt_id`. The tile's states and the attempt's states move together: `waiting` while the
//! server decides, `ready` when a `native_release` grant for this attempt verified (held, not consumed), `released`
//! after the release, and `stale`, `canceled` or `expired` otherwise. The host is watched by its process handle; a
//! session that disconnects or changes user ends the attempt `canceled` (`changed_session`). The wait budget
//! (`native_wait_s`, counted on a monotonic clock from the tile's request) only changes what the tile says; no safety
//! rule depends on it or on Windows' own prompt limit (H12, H13).
//!
//! The tile's status and the attempt's state move together: `verified` while the prompt is read and evaluated,
//! `waiting` once the request went out, `ready` when a `native_release` grant for this attempt verified (WS5b),
//! `released` after the release, and `canceled`, `stale` or `expired` at the end. The wait budget (U8) counts on a
//! monotonic clock from the Yes that sent the request; when it runs out the tile says the request is still with IT,
//! and the request stays open.
//!
//! Limits per session (L3): at most [`MAX_STARTS`] verified selections in [`START_WINDOW`] start an observer and a
//! `native_attempt`; beyond that the tile shows `unavailable` (`rate_limited`). Pure: the clock is passed in.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use kajigger_jit_common::elevate::{TilePhase, TileStatus};
use kajigger_jit_common::states::{AttemptState, DecisionState, EvidenceClass, NextAction, Route};
use kajigger_jit_common::ui::{ReasonCode, RequestKind, RequestState, RequestView};

use super::release;
use super::tile::{self, Show};
use crate::wire::v2::{Decision, HostFacts, Observation};
use crate::wire::Requester;

/// Verified selections per session that start an observer and a `native_attempt`, within [`START_WINDOW`].
pub const MAX_STARTS: usize = 10;
pub const START_WINDOW: Duration = Duration::from_secs(10 * 60);
/// How long an ended attempt stays known (a late `release` or `status` on it is answered from it).
pub const KEEP_ENDED: Duration = Duration::from_secs(10 * 60);
/// At most this many attempts are kept; the oldest ended ones go first.
pub const MAX_KEPT: usize = 64;
/// At most this many sent requests are kept ([`SentRequest`]). Beyond it, requests whose time passed go first, then
/// requests with no usable approval, the soonest to lapse first; usable approvals go last (W5LA-N2).
pub const MAX_REQUESTS: usize = 32;
/// How long past its time a kept request is still recognized, so the server's late frames for it are the native
/// route's and not an unknown request's: a decision's expiry comes after `redeem_until` (12 s after it in battery
/// S1.2). Nothing matches it or lists it then.
pub const LATE_FRAMES_S: i64 = 5 * 60;

/// The process that hosts a prompt: its ID and creation time (`FILETIME` ticks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostKey {
    pub pid: u32,
    pub created: u64,
}

/// What a verified `hello` brings.
#[derive(Debug, Clone)]
pub struct NewAttempt {
    pub instance: String,
    /// The pipe connection that carries the instance.
    pub conn: u64,
    pub host: HostKey,
    pub facts: HostFacts,
    pub requester: Requester,
    pub window: u64,
    pub provider_version: String,
}

/// The redeemable decision an attempt asked its grant for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeDecision {
    pub request_id: i64,
    pub decision_id: i64,
    pub slot_id: String,
}

/// A request this broker sent for a native prompt, kept apart from its attempt (contract 11.6). A prompt that closes
/// ends its attempt, but not its request: a decision that comes afterwards is kept here, the user is told to start the
/// program again (`native_retry`), and a fresh prompt from the same requester with the same manifest digest uses it
/// ([`Registry::redeem`]). Kept for the request's pending lifetime (`pending_lifetime_s` from the Yes, then the
/// request's own `expires_at`), then until the decision's `redeem_until`; forgotten when the request or the decision
/// ends, and never used again once a release used it. In memory only: after a broker restart the user asks again.
///
/// The server joins a second ask for the same prompt to the first request, and attaches one to an approval that can
/// still be used, so one server request and one decision can carry several local IDs (W5LA-L1). Whether a request is
/// in use, used, or was told about is therefore judged by its server request and its decision, never by its local ID
/// alone ([`Registry::in_use`]).
#[derive(Debug, Clone)]
pub struct SentRequest {
    pub local_id: String,
    /// The attempt whose Yes sent it.
    pub attempt_id: String,
    /// The server's request ID, from `request_state` or the `decision` (shared by joined local IDs).
    pub request_id: Option<i64>,
    pub requester: Requester,
    pub digest: String,
    pub evidence_class: EvidenceClass,
    /// The class reason and whether the publisher was verified: with the class, what the server joins on
    /// (`nativeJoinKey`), so a fresh prompt is held to the same as a joined request (W5LA-N3).
    pub class_reason: Option<kajigger_jit_common::states::ClassReason>,
    pub publisher_verified: bool,
    pub program_name: Option<String>,
    pub path: Option<String>,
    pub requested_at: Option<String>,
    /// Kept until this wall-clock second.
    pub until: i64,
    /// The server's approval while it is redeemable or reserved.
    pub decision: Option<KeptDecision>,
    /// A release used the request (or another request of its decision): it is never matched again.
    pub used: bool,
}

/// An approval kept for a sent request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptDecision {
    pub decision: NativeDecision,
    /// `redeemable` or `reserved` (an attempt holds the slot).
    pub state: DecisionState,
    /// The server's `redeem_until`, in wall-clock seconds.
    pub redeem_until: Option<i64>,
}

impl KeptDecision {
    /// The approval can be used now: `redeemable`, and before its `redeem_until`. One without a `redeem_until` (the
    /// server always sends one) is never used (W5LA-N1).
    pub fn usable(&self, now_wall: i64) -> bool {
        self.state == DecisionState::Redeemable && self.redeem_until.is_some_and(|u| u > now_wall)
    }

    /// The approval is not over (Fable's W5G-L1): `redeemable`, or `reserved` for a grant that may still be voided
    /// (the server sends `redeemable` again when it is), before its `redeem_until`. Its end comes from the server
    /// (`spent`, `expired`, `revoked`), from a release that used it, or from the clock.
    pub fn open(&self, now_wall: i64) -> bool {
        matches!(self.state, DecisionState::Redeemable | DecisionState::Reserved)
            && self.redeem_until.is_some_and(|u| u > now_wall)
    }
}

/// A kept approval last sent to its requester as one ([`Registry::ui_updates`]), so its lapse is shown whatever else
/// is still remembered about its request (Fable's W5F-N3).
#[derive(Debug, Clone)]
struct KeptShown {
    requester: Requester,
    decision_id: i64,
    /// The view sent ([`kept_view`]).
    view: RequestView,
    /// How it ended, when the server said so: its `decision` ended, or its request did (`request_state`).
    end: Option<KeptEnd>,
}

/// What a kept approval that lapsed shows ([`lapsed_view`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeptEnd {
    state: RequestState,
    reason_code: Option<ReasonCode>,
    decision: Option<DecisionState>,
}

impl KeptEnd {
    /// Its window passed (the decision's `redeem_until`, or the request's own lifetime), or the server said `expired`.
    const EXPIRED: KeptEnd = KeptEnd {
        state: RequestState::Expired,
        reason_code: Some(ReasonCode::ApprovalExpired),
        decision: Some(DecisionState::Expired),
    };
    /// Another prompt used it: a fresh prompt that sent its own request, which the server joined to this one.
    const SUPERSEDED: KeptEnd = KeptEnd {
        state: RequestState::Superseded,
        reason_code: None,
        decision: None,
    };
}

/// What a `decision` means for the native route ([`Registry::decision`]).
#[derive(Debug, Clone)]
pub enum DecisionRoute {
    /// No live attempt and no kept request has its local ID: not a native request this broker knows. The core's
    /// handler ignores it, as before.
    Unknown,
    /// An approval: the attempts waiting on it go on (`flow::on_approved`), then [`Registry::after_approval`].
    Approved,
    /// The decision ended: these live attempts end with it.
    Ended(Vec<String>),
}

/// A `native_retry` for one requester (contract 11.6), with the approved request's view.
#[derive(Debug, Clone)]
pub struct Retry {
    pub session_id: u32,
    pub sid: String,
    pub logon_id: String,
    pub view: RequestView,
}

/// A `request_updated` for one requester (WS6 B2): a native request's view as it is now ([`Registry::ui_updates`]).
#[derive(Debug, Clone)]
pub struct RequestUpdate {
    pub session_id: u32,
    pub sid: String,
    pub logon_id: String,
    pub view: RequestView,
}

/// What a usable approval leads to once the attempts on its own local ID went on ([`Registry::after_approval`]): a
/// prompt open at the Reason form that uses it now (its attempt ID), or else the `native_retry` to send.
#[derive(Debug, Default)]
pub struct AfterApproval {
    pub redeemed: Option<(String, Redeemed)>,
    pub retry: Option<Box<Retry>>,
}

/// The kept approval a fresh prompt's attempt now uses ([`Registry::redeem`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redeemed {
    pub local_id: String,
    pub decision: NativeDecision,
}

/// The `native_release` grant held for an attempt (journaled by `sidlease::prepare`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldGrant {
    pub grant_id: String,
    pub policy_revision: i64,
    /// The grant's `evidence.max_age_s`, counted at release from the read made at release (C3). `None` never
    /// releases.
    pub evidence_max_age_s: Option<u64>,
}

/// The broker's record of one native attempt.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub attempt_id: String,
    pub prompt_id: String,
    pub instance: String,
    pub conn: u64,
    pub host: HostKey,
    pub facts: HostFacts,
    pub requester: Requester,
    pub window: u64,
    #[allow(dead_code)] // Recorded for diagnostics; the version was checked at `hello` (F9).
    pub provider_version: String,
    pub state: AttemptState,
    pub reason_code: Option<ReasonCode>,
    /// What the tile shows, numbered `seq`.
    pub show: Show,
    pub seq: u64,
    /// The tile's first phase after `checking` (`native_attempt.preview`).
    pub preview: Option<TilePhase>,
    pub observation: Option<Observation>,
    pub evidence_class: EvidenceClass,
    pub class_reason: Option<kajigger_jit_common::states::ClassReason>,
    /// What the prompt showed at the first reading, exactly as read: the fields compared again at release (N8).
    pub prompt: Option<super::observe::Prompt>,
    /// The evidence of the file the prompt names, when the broker opened it (whatever the class, N2).
    pub evidence: Option<crate::wire::Evidence>,
    /// That file, held against writing and deleting until the first process is compared with it or the lease closes
    /// (section 11.5, N13); checked again at release (`still_same`).
    pub examined: Option<std::sync::Arc<crate::evidence::observed::Examined>>,
    /// The request this attempt sent or was matched to, and when it was sent (RFC 3339, for the UI's list).
    pub local_id: Option<String>,
    pub requested_at: Option<String>,
    /// The native lease prepared for this attempt's grant (WS3 `sidlease::prepare`), and its account's name and SID.
    pub lease_id: Option<String>,
    pub account_name: Option<String>,
    pub account_sid: Option<String>,
    /// The redeemable decision this attempt asked a grant for (`attempt`).
    pub decision: Option<NativeDecision>,
    /// The grant held for it, once the account is prepared (`ready`).
    pub held: Option<HeldGrant>,
    /// The provider's first `ack` after the release: `Some(true)` `returned`.
    pub acked: Option<bool>,
    /// What the lease already heard about this attempt (`flow`'s bits): each fact is told once.
    pub lease_told: u8,
    pub manifest_digest: Option<String>,
    /// The provider's last report: the tile is selected (it is at `hello`).
    pub selected: bool,
    /// The user's Yes sent this attempt's request (`submit`).
    pub sent_by_user: bool,
    /// The tile was left after that Yes; automatic continuation is withheld for the rest of the attempt (H27).
    pub left_after_yes: bool,
    /// The setting, the route and the held grant all allow automatic continuation (set when a grant is held, WS3).
    pub auto_allowed: bool,
    /// The last status sent to the provider offered automatic continuation (an `auto` release answers only that).
    pub last_sent_auto: bool,
    /// Monotonic start of the wait budget, and its length.
    pub waiting_since: Option<Instant>,
    pub wait_budget: Duration,
    /// A newer provider instance in the same prompt replaced this one.
    pub replaced_by: Option<String>,
    #[allow(dead_code)] // When the attempt began, for diagnostics.
    pub started: Instant,
    pub ended_at: Option<Instant>,
    /// Its released lease closed `closure_unverified`: the attempt is kept until a later pass verifies the closure,
    /// so that change is still sent (W5E-N3; [`Registry::lease_closed`]).
    pub lease_unverified: bool,
}

impl Attempt {
    /// What the tile shows now.
    pub fn status(&self) -> TileStatus {
        self.status_at(Instant::now())
    }

    /// What the tile shows at `now`, with `auto_continue` only where section 11.4 allows it.
    pub fn status_at(&self, now: Instant) -> TileStatus {
        TileStatus {
            auto_continue: release::offers_auto(&self.auto_facts(now)),
            ..tile::status(self.seq, &self.show)
        }
    }

    /// The conditions of automatic continuation for this attempt at `now`.
    pub fn auto_facts(&self, now: Instant) -> release::AutoFacts {
        release::AutoFacts {
            approved: self.is_live() && matches!(self.show, Show::Approved { .. }),
            setting_on: self.auto_allowed,
            route_auto: self.auto_allowed,
            grant_auto: self.auto_allowed,
            sent_by_user: self.sent_by_user,
            left_after_yes: self.left_after_yes,
            budget_left: release::budget_left(self.waiting_since, self.wait_budget, now),
        }
    }

    /// Still able to change: not ended and not replaced.
    pub fn is_live(&self) -> bool {
        self.ended_at.is_none()
    }

    /// The request went out and its answer is not in yet.
    #[cfg(test)]
    pub fn is_waiting(&self) -> bool {
        self.is_live() && matches!(self.show, Show::Sent | Show::StillWaiting | Show::Allowed)
    }
}

/// Why a `hello` could not start an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeginError {
    /// The instance was already used (one connection, one instance, one attempt).
    InstanceUsed,
}

/// What [`Registry::begin`] did.
#[derive(Debug, Clone)]
pub struct Begun {
    pub attempt_id: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub prompt_id: String,
    /// Attempts of the same prompt that this one replaced, as they were before (WS5b voids what they hold).
    pub superseded: Vec<Attempt>,
}

/// Every attempt the broker knows, and the per-session start counts.
#[derive(Debug, Default)]
pub struct Registry {
    attempts: HashMap<String, Attempt>,
    /// The prompt ID of each host process that had an attempt.
    prompts: HashMap<HostKey, String>,
    /// Instances ever used, with the attempt they started.
    instances: HashMap<String, String>,
    starts: HashMap<u32, VecDeque<Instant>>,
    /// Sent requests by local ID ([`SentRequest`]).
    requests: HashMap<String, SentRequest>,
    /// Decisions the requester was told about with `native_retry` (once per decision, and again after a prompt that
    /// carried it closed without a release, W5LA-N4).
    told: HashSet<i64>,
    /// Decisions whose notice waits for the gate to open ([`Registry::held_back_retries`], W5LA2-N1).
    held_back: HashSet<i64>,
    /// The view last sent to each request's requester as `request_updated`, as JSON, by local ID
    /// ([`Registry::ui_updates`], WS6 B2).
    ui_sent: HashMap<String, String>,
    /// The kept approvals sent as such, by local ID, until their lapse was shown (W5F-N3).
    kept_shown: HashMap<String, KeptShown>,
}

impl Registry {
    /// Starts an attempt for a verified `hello`. `new_id` mints IDs (UUIDs). The tile shows `checking`, `seq` 1.
    pub fn begin(
        &mut self,
        n: NewAttempt,
        now: Instant,
        mut new_id: impl FnMut() -> String,
    ) -> Result<Begun, BeginError> {
        if self.instances.contains_key(&n.instance) {
            return Err(BeginError::InstanceUsed);
        }
        let attempt_id = new_id();
        let prompt_id = self.prompts.entry(n.host).or_insert_with(&mut new_id).clone();
        let mut superseded = Vec::new();
        for a in self.attempts.values_mut() {
            if a.host == n.host && a.replaced_by.is_none() && a.instance != n.instance {
                superseded.push(a.clone());
                a.replaced_by = Some(attempt_id.clone());
                if a.is_live() && a.state != AttemptState::Released {
                    end(a, AttemptState::Stale, ReasonCode::StaleAttempt, now);
                }
            }
        }
        self.instances.insert(n.instance.clone(), attempt_id.clone());
        self.attempts.insert(
            attempt_id.clone(),
            Attempt {
                attempt_id: attempt_id.clone(),
                prompt_id: prompt_id.clone(),
                instance: n.instance,
                conn: n.conn,
                host: n.host,
                facts: n.facts,
                requester: n.requester,
                window: n.window,
                provider_version: n.provider_version,
                state: AttemptState::Verified,
                reason_code: None,
                show: Show::Checking,
                seq: 1,
                preview: None,
                observation: None,
                evidence_class: EvidenceClass::Unidentified,
                class_reason: None,
                auto_allowed: false,
                last_sent_auto: false,
                prompt: None,
                evidence: None,
                examined: None,
                local_id: None,
                requested_at: None,
                lease_id: None,
                account_name: None,
                account_sid: None,
                decision: None,
                held: None,
                acked: None,
                lease_told: 0,
                manifest_digest: None,
                selected: true,
                sent_by_user: false,
                left_after_yes: false,
                waiting_since: None,
                wait_budget: Duration::ZERO,
                replaced_by: None,
                started: now,
                ended_at: None,
                lease_unverified: false,
            },
        );
        self.prune(now);
        Ok(Begun {
            attempt_id,
            prompt_id,
            superseded,
        })
    }

    /// Counts a verified selection in `session` that would start an observer and a `native_attempt` (L3). False
    /// when the session already had [`MAX_STARTS`] in [`START_WINDOW`]; nothing is counted then.
    pub fn admit_start(&mut self, session: u32, now: Instant) -> bool {
        let starts = self.starts.entry(session).or_default();
        while starts
            .front()
            .is_some_and(|&t| now.saturating_duration_since(t) >= START_WINDOW)
        {
            starts.pop_front();
        }
        if starts.len() >= MAX_STARTS {
            return false;
        }
        starts.push_back(now);
        true
    }

    pub fn get(&self, attempt_id: &str) -> Option<&Attempt> {
        self.attempts.get(attempt_id)
    }

    pub fn get_mut(&mut self, attempt_id: &str) -> Option<&mut Attempt> {
        self.attempts.get_mut(attempt_id)
    }

    /// The live attempts whose request is `local_id`.
    pub fn by_local_id(&self, local_id: &str) -> Vec<&Attempt> {
        self.attempts
            .values()
            .filter(|a| a.is_live() && a.local_id.as_deref() == Some(local_id))
            .collect()
    }

    /// Shows `show` on the attempt's tile. Returns whether the status changed (`seq` rises with every change). An
    /// ended attempt's tile no longer changes.
    pub fn set_show(&mut self, attempt_id: &str, show: Show) -> bool {
        let Some(a) = self.attempts.get_mut(attempt_id) else {
            return false;
        };
        set_show(a, show)
    }

    /// Ends a live attempt: its state, its reason, and a final tile. Returns whether it was live.
    pub fn end(&mut self, attempt_id: &str, state: AttemptState, reason: ReasonCode, now: Instant) -> bool {
        self.finish(attempt_id, state, reason, final_show(state, reason), now)
    }

    /// [`Registry::end`] with the tile's last status given (a local denial shows `denied`).
    pub fn finish(
        &mut self,
        attempt_id: &str,
        state: AttemptState,
        reason: ReasonCode,
        show: Show,
        now: Instant,
    ) -> bool {
        match self.attempts.get_mut(attempt_id) {
            Some(a) if a.is_live() => {
                // A prompt that carried a decision closed without a release: the server frees the slot and sends the
                // decision again, and the requester is told again (W5LA-N4).
                let unreleased = (state != AttemptState::Released)
                    .then(|| a.decision.as_ref().map(|d| d.decision_id))
                    .flatten();
                finish(a, state, reason, show, now);
                if let Some(d) = unreleased {
                    self.told.remove(&d);
                }
                true
            }
            _ => false,
        }
    }

    /// The provider's `selection` report. Leaving the tile after the Yes that sent the request withholds automatic
    /// continuation for the rest of the attempt (H27), whatever happens next.
    pub fn selection(&mut self, attempt_id: &str, selected: bool) {
        if let Some(a) = self.attempts.get_mut(attempt_id) {
            a.selected = selected;
            if !selected && a.sent_by_user && !a.left_after_yes {
                let offered = a.status().auto_continue;
                a.left_after_yes = true;
                // The status changed (no more `auto_continue`): it gets a new number, so a waiting poll hears it.
                if offered {
                    a.seq += 1;
                }
            }
        }
    }

    /// The status to send now, recording whether it offered automatic continuation.
    pub fn sent_status(&mut self, attempt_id: &str, now: Instant) -> Option<TileStatus> {
        let a = self.attempts.get_mut(attempt_id)?;
        let status = a.status_at(now);
        a.last_sent_auto = status.auto_continue;
        Some(status)
    }

    /// The request went out: by the user's Yes (`sent_by_user`, tile `sent`) or under `allowed` without one. The
    /// wait budget starts now.
    pub fn sent(
        &mut self,
        attempt_id: &str,
        local_id: &str,
        digest: &str,
        by_user: bool,
        budget: Duration,
        now: Instant,
    ) {
        if let Some(a) = self.attempts.get_mut(attempt_id) {
            if !a.is_live() {
                return;
            }
            a.local_id = Some(local_id.to_string());
            a.manifest_digest = Some(digest.to_string());
            a.sent_by_user = by_user;
            a.state = AttemptState::Waiting;
            a.waiting_since = Some(now);
            a.wait_budget = budget;
            if by_user {
                set_show(a, Show::Sent);
            }
        }
    }

    /// Moves every request whose wait budget ran out to "still with IT" (`native_wait_expired`); the request stays
    /// open. Returns the attempts that changed.
    pub fn tick(&mut self, now: Instant) -> Vec<String> {
        let mut changed = Vec::new();
        for a in self.attempts.values_mut() {
            let due = a
                .waiting_since
                .is_some_and(|t| now.saturating_duration_since(t) >= a.wait_budget);
            if a.is_live() && due && matches!(a.show, Show::Sent | Show::Allowed) {
                a.reason_code = Some(ReasonCode::NativeWaitExpired);
                if set_show(a, Show::StillWaiting) {
                    changed.push(a.attempt_id.clone());
                }
            }
        }
        changed
    }

    /// Forgets attempts that ended more than [`KEEP_ENDED`] ago, unless their lease's closure still waits to be
    /// verified, and the oldest ended ones beyond [`MAX_KEPT`]. Live attempts are never dropped.
    pub fn prune(&mut self, now: Instant) {
        self.attempts.retain(|_, a| {
            a.lease_unverified || a.ended_at.is_none_or(|t| now.saturating_duration_since(t) < KEEP_ENDED)
        });
        if self.attempts.len() > MAX_KEPT {
            let mut ended: Vec<(Instant, String)> = self
                .attempts
                .values()
                .filter_map(|a| a.ended_at.map(|t| (t, a.attempt_id.clone())))
                .collect();
            ended.sort();
            for (_, id) in ended.into_iter().take(self.attempts.len() - MAX_KEPT) {
                self.attempts.remove(&id);
            }
        }
        let live_hosts: Vec<HostKey> = self.attempts.values().map(|a| a.host).collect();
        self.prompts.retain(|h, _| live_hosts.contains(h));
        let known: Vec<String> = self.attempts.keys().cloned().collect();
        self.instances.retain(|_, id| known.contains(id));
        self.starts.retain(|_, s| {
            s.back()
                .is_some_and(|&t| now.saturating_duration_since(t) < START_WINDOW)
        });
    }

    /// Keeps the request attempt `attempt_id` just sent ([`Registry::sent`]) until `until` (wall clock), unless the
    /// request ends sooner (contract 11.6).
    pub fn keep_request(&mut self, attempt_id: &str, until: i64, now_wall: i64) {
        let Some(a) = self.attempts.get(attempt_id) else {
            return;
        };
        let (Some(local_id), Some(digest)) = (a.local_id.clone(), a.manifest_digest.clone()) else {
            return;
        };
        let observation = a.observation.as_ref();
        let kept = SentRequest {
            local_id: local_id.clone(),
            attempt_id: a.attempt_id.clone(),
            request_id: None,
            requester: a.requester.clone(),
            digest,
            evidence_class: a.evidence_class,
            class_reason: a.class_reason,
            publisher_verified: publisher_verified(a),
            program_name: observation.and_then(|o| o.program_name.clone()),
            path: observation.and_then(|o| o.path.clone()),
            requested_at: a.requested_at.clone(),
            until,
            decision: None,
            used: false,
        };
        self.requests.insert(local_id, kept);
        self.prune_requests(now_wall);
    }

    /// The kept request `local_id`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn kept(&self, local_id: &str) -> Option<&SentRequest> {
        self.requests.get(local_id)
    }

    /// Forgets kept requests whose time passed [`LATE_FRAMES_S`] ago. Beyond [`MAX_REQUESTS`], requests whose time
    /// passed go first, then those with no usable approval, the soonest to lapse first; usable approvals go last
    /// (W5LA-N2: an approval lapses in minutes, a pending request in up to a day).
    fn prune_requests(&mut self, now_wall: i64) {
        self.requests.retain(|_, k| k.until + LATE_FRAMES_S > now_wall);
        if self.requests.len() > MAX_REQUESTS {
            let rank = |k: &SentRequest| {
                if k.until <= now_wall {
                    0
                } else if k.decision.as_ref().is_some_and(|d| d.usable(now_wall)) && !k.used {
                    2
                } else {
                    1
                }
            };
            let mut order: Vec<(u8, i64, String)> = self
                .requests
                .values()
                .map(|k| (rank(k), k.until, k.local_id.clone()))
                .collect();
            order.sort();
            let extra = self.requests.len() - MAX_REQUESTS;
            for (_, _, id) in order.into_iter().take(extra) {
                self.requests.remove(&id);
            }
        }
    }

    /// An attempt carries request `local_id` itself: a live one waits on it or holds its grant, or one released it
    /// (until it is forgotten, [`KEEP_ENDED`] after its lease closed, [`Registry::lease_closed`]).
    fn carried(&self, local_id: &str) -> bool {
        self.attempts
            .values()
            .any(|a| (a.is_live() || a.state == AttemptState::Released) && a.local_id.as_deref() == Some(local_id))
    }

    /// A live attempt carries kept request `k`, or another local ID of the same server request or decision (W5LA-L1):
    /// it waits on it, holds its grant, or released it.
    fn in_use(&self, k: &SentRequest) -> bool {
        self.attempts.values().any(|a| a.is_live() && self.same_request(a, k))
    }

    /// Whether attempt `a` is on kept request `k`'s server request: the same local ID, the same decision, or the same
    /// server request (as `a`'s decision or its own kept request names it).
    fn same_request(&self, a: &Attempt, k: &SentRequest) -> bool {
        let Some(local) = a.local_id.as_deref() else {
            return false;
        };
        if local == k.local_id {
            return true;
        }
        let own = self.requests.get(local);
        let decision_of = |d: Option<&KeptDecision>| d.map(|d| d.decision.decision_id);
        let a_decision = a
            .decision
            .as_ref()
            .map(|d| d.decision_id)
            .or_else(|| decision_of(own.and_then(|o| o.decision.as_ref())));
        let k_decision = decision_of(k.decision.as_ref());
        if a_decision.is_some() && a_decision == k_decision {
            return true;
        }
        let a_request = a
            .decision
            .as_ref()
            .map(|d| d.request_id)
            .or_else(|| own.and_then(|o| o.request_id));
        a_request.is_some() && a_request == k.request_id
    }

    /// The server named the request of local ID `local_id` (`request_state`'s `request_id`): joined local IDs share it.
    pub fn request_seen(&mut self, local_id: &str, request_id: Option<i64>) {
        if let (Some(k), Some(id)) = (self.requests.get_mut(local_id), request_id) {
            k.request_id = Some(id);
        }
    }

    /// The server moved request `local_id` (`request_state`). Returns whether the native route knows it: a live
    /// attempt or a kept request has its local ID. A kept request that ended (`denied`, `expired`, `canceled`,
    /// `superseded`, `failed`) is forgotten; a pending one takes the request's own `expires_at` as its lifetime.
    pub fn request_state(&mut self, local_id: &str, state: &str, expires_at: Option<i64>, now_wall: i64) -> bool {
        self.prune_requests(now_wall);
        let live = self.carried(local_id);
        let Some(k) = self.requests.get_mut(local_id) else {
            return live;
        };
        match state {
            "denied" | "expired" | "canceled" | "superseded" | "failed" => {
                self.requests.remove(local_id);
                if let Some(k) = self.kept_shown.get_mut(local_id).filter(|k| k.end.is_none()) {
                    k.end = Some(match state {
                        "expired" => KeptEnd::EXPIRED,
                        other => KeptEnd {
                            state: match other {
                                "denied" => RequestState::Denied,
                                "canceled" => RequestState::Canceled,
                                "superseded" => RequestState::Superseded,
                                _ => RequestState::Failed,
                            },
                            reason_code: None,
                            decision: None,
                        },
                    });
                }
            }
            _ => {
                if let Some(t) = expires_at.filter(|_| k.decision.is_none()) {
                    k.until = t;
                }
            }
        }
        true
    }

    /// The server's `decision` for a native request (contract 11.6). An approval is kept on the request's entry, so it
    /// outlives the prompt that asked for it ([`Registry::after_approval`] then decides who uses it or who is told).
    /// An ended decision forgets the request. A decision for a local ID that neither a live attempt nor a kept request
    /// has is [`DecisionRoute::Unknown`].
    pub fn decision(&mut self, d: &Decision, now_wall: i64) -> DecisionRoute {
        self.prune_requests(now_wall);
        let live: Vec<String> = self
            .by_local_id(&d.local_id)
            .iter()
            .map(|a| a.attempt_id.clone())
            .collect();
        if live.is_empty() && !self.requests.contains_key(&d.local_id) {
            return DecisionRoute::Unknown;
        }
        match d.state {
            DecisionState::Expired | DecisionState::Revoked | DecisionState::Spent => {
                self.requests.remove(&d.local_id);
                let end = match d.state {
                    DecisionState::Expired => KeptEnd {
                        reason_code: Some(super::ended_reason(d.reason_code)),
                        ..KeptEnd::EXPIRED
                    },
                    DecisionState::Revoked => KeptEnd {
                        state: RequestState::Revoked,
                        reason_code: d.reason_code.filter(|c| *c != ReasonCode::Internal),
                        decision: Some(DecisionState::Revoked),
                    },
                    _ => KeptEnd {
                        decision: Some(DecisionState::Spent),
                        ..KeptEnd::SUPERSEDED
                    },
                };
                for k in self.kept_shown.values_mut() {
                    if k.decision_id == d.decision_id && k.end.is_none() {
                        k.end = Some(end);
                    }
                }
                self.told.remove(&d.decision_id);
                self.held_back.remove(&d.decision_id);
                DecisionRoute::Ended(live)
            }
            DecisionState::Redeemable | DecisionState::Reserved => {
                let slot_id = d.slot_id.clone().filter(|s| crate::util::is_uuid(s));
                let Some(k) = self.requests.get_mut(&d.local_id) else {
                    return DecisionRoute::Approved;
                };
                k.request_id = Some(d.request_id);
                // `flow::on_approved` refuses these (and says so); nothing is kept for them either.
                let (Some(slot_id), Route::NativeUac) = (slot_id, d.route) else {
                    return DecisionRoute::Approved;
                };
                let redeem_until = d.redeem_until.as_deref().and_then(crate::util::parse_unix);
                k.decision = Some(KeptDecision {
                    decision: NativeDecision {
                        request_id: d.request_id,
                        decision_id: d.decision_id,
                        slot_id,
                    },
                    state: d.state,
                    redeem_until,
                });
                if let Some(u) = redeem_until {
                    k.until = u;
                }
                self.prune_requests(now_wall);
                DecisionRoute::Approved
            }
        }
    }

    /// After a usable approval (`d`, `redeemable`) moved the attempts on its own local ID on (`flow::on_approved`): a
    /// prompt already open at the Reason form for the same requester, class and digest (`digest_of`) uses it now, as
    /// it would have at its reading; only while `gate_open` (not halted, online: what `submit` reads again before it
    /// sends, W5LA-N5). Otherwise, when nothing live is on the request's decision, the requester is told to start the
    /// program again (`native_retry`), once per decision until a prompt that carried it closes without a release
    /// (W5LA-L1, N4). The told mark is set here, only for a notice that is sent. With the gate closed no one is told
    /// (a prompt started on that advice would be refused): the notice waits, its mark unset, and
    /// [`Registry::held_back_retries`] sends it once the gate opens (W5LA2-N1).
    pub fn after_approval(
        &mut self,
        d: &Decision,
        gate_open: bool,
        budget: Duration,
        now: Instant,
        now_wall: i64,
        digest_of: impl Fn(&Attempt) -> String,
    ) -> AfterApproval {
        if d.state != DecisionState::Redeemable {
            return AfterApproval::default();
        }
        if gate_open {
            let mut open: Vec<(String, String)> = self
                .attempts
                .values()
                .filter(|a| a.is_live() && a.local_id.is_none() && matches!(a.show, Show::AskReason { .. }))
                .map(|a| (a.attempt_id.clone(), digest_of(a)))
                .collect();
            open.sort();
            let redeemed = open
                .into_iter()
                .find_map(|(id, digest)| self.redeem(&id, &digest, budget, now, now_wall).map(|r| (id, r)));
            if redeemed.is_some() {
                return AfterApproval { redeemed, retry: None };
            }
        }
        let Some(k) = self.requests.get(&d.local_id) else {
            return AfterApproval::default();
        };
        if !self.tellable(k, d.decision_id, now_wall) {
            return AfterApproval::default();
        }
        if !gate_open {
            self.held_back.insert(d.decision_id);
            return AfterApproval::default();
        }
        let retry = self.tell(k.local_id.clone(), d.decision_id);
        AfterApproval { redeemed: None, retry }
    }

    /// Whether the requester of kept request `k` is to be told about decision `decision_id` now, the gate aside: the
    /// request's approval is that decision and usable, it was never used, its time has not passed, nothing live is on
    /// it, and no one was told yet.
    fn tellable(&self, k: &SentRequest, decision_id: i64, now_wall: i64) -> bool {
        k.decision
            .as_ref()
            .is_some_and(|x| x.usable(now_wall) && x.decision.decision_id == decision_id)
            && !k.used
            && k.until > now_wall
            && !self.in_use(k)
            && !self.told.contains(&decision_id)
    }

    /// The `native_retry` for kept request `local_id`, with decision `decision_id` marked told.
    fn tell(&mut self, local_id: String, decision_id: i64) -> Option<Box<Retry>> {
        let k = self.requests.get(&local_id)?;
        let retry = Box::new(Retry {
            session_id: k.requester.session_id,
            sid: k.requester.sid.clone(),
            logon_id: k.requester.logon_id.clone(),
            view: kept_view(k),
        });
        self.told.insert(decision_id);
        Some(retry)
    }

    /// Whether a notice waits for the gate ([`Registry::held_back_retries`]).
    pub fn has_held_back(&self) -> bool {
        !self.held_back.is_empty()
    }

    /// The gate opened (not halted, online): the notices [`Registry::after_approval`] held back go out, each for the
    /// lowest local ID of its decision, if it is still to be told ([`Registry::tellable`]); one that no longer is (used,
    /// taken by a prompt, lapsed, ended) is dropped (W5LA2-N1).
    pub fn held_back_retries(&mut self, now_wall: i64) -> Vec<Retry> {
        let mut ids: Vec<i64> = self.held_back.drain().collect();
        ids.sort_unstable();
        let mut out = Vec::new();
        for decision_id in ids {
            let first = self
                .requests
                .values()
                .filter(|k| self.tellable(k, decision_id, now_wall))
                .map(|k| k.local_id.clone())
                .min();
            if let Some(retry) = first.and_then(|l| self.tell(l, decision_id)) {
                out.push(*retry);
            }
        }
        out
    }

    /// A fresh prompt's attempt uses a kept approval (contract 11.6) when every fresh check passes: the same requester
    /// (SID, logon ID and session), the same evidence class and manifest digest (`digest`, from this prompt's
    /// reading), a `redeemable` decision whose `redeem_until` has not passed, no live attempt on the request, and no
    /// release that used it. Only an attempt that sent nothing yet and is not replaced can use one. The attempt takes
    /// the request's local ID, digest and decision and waits for its grant; its tile says "Checking with IT..." until
    /// the grant is held ("Approved by <name>"). The server checks the attempt again in full. Returns what the
    /// attempt's `attempt` names; `None` leaves the attempt as it was.
    pub fn redeem(
        &mut self,
        attempt_id: &str,
        digest: &str,
        budget: Duration,
        now: Instant,
        now_wall: i64,
    ) -> Option<Redeemed> {
        self.prune_requests(now_wall);
        let a = self.attempts.get(attempt_id).filter(|a| {
            a.is_live()
                && a.local_id.is_none()
                && a.replaced_by.is_none()
                && matches!(a.show, Show::Checking | Show::AskReason { .. })
        })?;
        let (local_id, decision, requested_at) = self
            .requests
            .values()
            .filter(|k| redeemable_by(k, a, digest, now_wall) && !self.in_use(k))
            .min_by(|x, y| (x.until, &x.local_id).cmp(&(y.until, &y.local_id)))
            .and_then(|k| {
                let d = k.decision.as_ref()?;
                Some((k.local_id.clone(), d.decision.clone(), k.requested_at.clone()))
            })?;
        let a = self.attempts.get_mut(attempt_id)?;
        a.local_id = Some(local_id.clone());
        a.manifest_digest = Some(digest.to_string());
        a.decision = Some(decision.clone());
        a.requested_at = requested_at;
        a.state = AttemptState::Waiting;
        a.waiting_since = Some(now);
        a.wait_budget = budget;
        set_show(a, Show::Checking);
        Some(Redeemed { local_id, decision })
    }

    /// Attempt `attempt_id` released: its request, and every other local ID of its server request or decision, is
    /// never matched again (W5LA-L1).
    pub fn request_used(&mut self, attempt_id: &str) {
        let Some(a) = self.attempts.get(attempt_id) else {
            return;
        };
        let used: Vec<String> = self
            .requests
            .values()
            .filter(|k| self.same_request(a, k))
            .map(|k| k.local_id.clone())
            .collect();
        for id in used {
            if let Some(k) = self.requests.get_mut(&id) {
                k.used = true;
            }
        }
    }

    /// The live attempts of `user_sid` in logon session `logon_id` that sent a request, and the released ones until they
    /// are forgotten (their lease closed, [`Registry::lease_closed`]), as the UI lists requests: kind `app` on route
    /// `native_uac`, with the lease prepared for them (the UI adds the lease fields). An approval kept
    /// for a request whose prompt closed is listed too until `redeem_until` (contract 11.6: `next_action`
    /// `restart_program`), unless a live attempt carries the request (a fresh prompt is using it).
    pub fn views(&self, user_sid: &str, logon_id: u64, now_wall: i64) -> Vec<RequestView> {
        let logon = format!("0x{logon_id:016x}");
        let mine = |r: &Requester| r.sid.eq_ignore_ascii_case(user_sid) && r.logon_id.eq_ignore_ascii_case(&logon);
        self.current(now_wall)
            .into_values()
            .filter(|c| c.listed() && mine(c.requester()))
            .filter_map(|c| c.view())
            .collect()
    }

    /// What each request shows now, by local ID (W5E-L1): the one source of the list ([`Registry::views`]), of
    /// `request_updated` ([`Registry::ui_updates`]) and of the lease events ([`Registry::view_for_lease`]), so no event
    /// says something the list does not. In order:
    /// - a live attempt, or a released one until it is forgotten (a fresh prompt that uses a kept approval shares the
    ///   local ID of the prompt that asked);
    /// - else the approval kept for it while it is listed: usable, unused, no live attempt on it, one per decision and
    ///   requester (W5LA-L1: joined local IDs share one, the lowest local ID's);
    /// - else, for an approval that was sent as kept and can no longer be used, its lapse ([`lapsed_view`], W5F-N3):
    ///   the end the server gave it, or `superseded` when another prompt used it, or `expired`. It is shown in place of
    ///   an earlier prompt's end, and whether or not that prompt is still remembered;
    /// - else the attempt that ended last, unreleased: its end, without the lease prepared for it.
    fn current(&self, now_wall: i64) -> BTreeMap<&str, Current<'_>> {
        fn rank(a: &Attempt) -> (bool, bool, Option<Instant>, &str) {
            (
                a.is_live(),
                a.state == AttemptState::Released,
                a.ended_at,
                a.attempt_id.as_str(),
            )
        }
        let mut best: BTreeMap<&str, &Attempt> = BTreeMap::new();
        for a in self.attempts.values() {
            let Some(id) = a.local_id.as_deref() else { continue };
            if best.get(id).is_none_or(|b| rank(a) > rank(b)) {
                best.insert(id, a);
            }
        }
        let mut kept: BTreeMap<(i64, String, String), &SentRequest> = BTreeMap::new();
        for k in self.requests.values() {
            let Some(d) = k.decision.as_ref() else { continue };
            // A reserved approval stays the request's (W5G-L1): a fresh prompt that took it and ended before its grant
            // leaves it reserved for that grant until the broker voids it, and then it is redeemable again.
            if k.until <= now_wall || k.used || !d.open(now_wall) || self.in_use(k) {
                continue;
            }
            let key = (
                d.decision.decision_id,
                k.requester.sid.to_ascii_lowercase(),
                k.requester.logon_id.to_ascii_lowercase(),
            );
            let entry = kept.entry(key).or_insert(k);
            if k.local_id < entry.local_id {
                *entry = k;
            }
        }
        let mut out: BTreeMap<&str, Current<'_>> = best
            .into_iter()
            .map(|(id, a)| {
                let c = if a.is_live() || a.state == AttemptState::Released {
                    Current::Attempt(a)
                } else {
                    Current::Ended(a)
                };
                (id, c)
            })
            .collect();
        for k in kept.into_values() {
            if !matches!(out.get(k.local_id.as_str()), Some(Current::Attempt(_))) {
                out.insert(k.local_id.as_str(), Current::Kept(k));
            }
        }
        for (id, k) in &self.kept_shown {
            if matches!(out.get(id.as_str()), Some(Current::Attempt(_) | Current::Kept(_))) {
                continue;
            }
            if let Some(end) = self.kept_lapse(id, k, now_wall) {
                out.insert(id.as_str(), Current::Lapsed(k, end));
            }
        }
        out
    }

    /// How kept approval `k`, sent for local ID `id`, ended; `None` while it is not over ([`KeptDecision::open`]: a live
    /// prompt of a joined request is on it, [`Registry::in_use`], or holds its slot): it shows nothing new until that
    /// prompt uses it or lets it go.
    fn kept_lapse(&self, id: &str, k: &KeptShown, now_wall: i64) -> Option<KeptEnd> {
        if let Some(end) = k.end {
            return Some(end);
        }
        match self.requests.get(id) {
            Some(r) if r.used => Some(KeptEnd::SUPERSEDED),
            Some(r) if r.until > now_wall && r.decision.as_ref().is_some_and(|d| d.open(now_wall)) => None,
            _ => Some(KeptEnd::EXPIRED),
        }
    }

    /// Lease `lease_id` of a released attempt closed (WS6 B3, Fable's W6L-L1): the attempt ends as it is
    /// (`released`, its tile and reason unchanged). It stays listed, closed, until it is forgotten [`KEEP_ENDED`] later,
    /// long before the journal forgets the lease (a week), so its view never reads `active` again. A closure that is not
    /// `verified` keeps the attempt until a later pass verifies it; that pass ends it again, so the change is sent and
    /// it is forgotten [`KEEP_ENDED`] after it (W5E-N3). Returns whether anything changed.
    pub fn lease_closed(&mut self, lease_id: &str, verified: bool, now: Instant) -> bool {
        let Some(a) = self.attempts.values_mut().find(|a| {
            a.state == AttemptState::Released
                && a.lease_id.as_deref() == Some(lease_id)
                && (a.is_live() || a.lease_unverified)
        }) else {
            return false;
        };
        if !a.is_live() && !verified {
            return false;
        }
        a.ended_at = Some(now);
        a.examined = None;
        a.lease_unverified = !verified;
        true
    }

    /// The view of the request whose lease is `lease_id` (WS6 B1), as [`Registry::current`] shows that request, before
    /// the lease fields (`Core::native_fields` adds them). A lease prepared for a prompt that ended unreleased does not
    /// carry the request: its events show the request as it is now (a kept approval, W5E-L1).
    pub fn view_for_lease(&self, lease_id: &str, now_wall: i64) -> Option<RequestView> {
        let local = self
            .attempts
            .values()
            .find(|a| a.lease_id.as_deref() == Some(lease_id))?
            .local_id
            .as_deref()?;
        self.current(now_wall).get(local)?.view()
    }

    /// The native requests whose view changed since it was last sent (WS6 B2), each for its requester's
    /// `request_updated`: from its sending on, through its approval, release, closing and closure, to an end without a
    /// release. One view per local ID, as [`Registry::current`] shows it. `fill` adds the lease fields and returns false
    /// for a view that is no longer shown (`Core::native_fields`). A view not shown yet (the prompt is still being
    /// checked or asks for the reason) sends nothing. A request the registry forgot is forgotten here too.
    pub fn ui_updates(&mut self, now_wall: i64, mut fill: impl FnMut(&mut RequestView) -> bool) -> Vec<RequestUpdate> {
        let current = self.current(now_wall);
        let mut out = Vec::new();
        let mut sent = Vec::new();
        let mut kept_now = Vec::new();
        let mut gone = Vec::new();
        for (id, c) in &current {
            match c {
                Current::Kept(k) => kept_now.push(KeptShown {
                    requester: k.requester.clone(),
                    decision_id: k.decision.as_ref().map_or(0, |d| d.decision.decision_id),
                    view: kept_view(k),
                    end: None,
                }),
                // A prompt carries the request again: its view is what is shown.
                Current::Attempt(_) => gone.push(id.to_string()),
                // The lapse is shown from now on; once no attempt remembers the request, it was the last word.
                Current::Lapsed(..) if !self.attempts.values().any(|a| a.local_id.as_deref() == Some(*id)) => {
                    gone.push(id.to_string())
                }
                _ => {}
            }
            let Some(mut view) = c.view() else { continue };
            if !fill(&mut view) {
                continue;
            }
            let Ok(text) = serde_json::to_string(&view) else {
                continue;
            };
            if self.ui_sent.get(*id) == Some(&text) {
                continue;
            }
            sent.push((id.to_string(), text));
            let r = c.requester();
            out.push(RequestUpdate {
                session_id: r.session_id,
                sid: r.sid.clone(),
                logon_id: r.logon_id.clone(),
                view,
            });
        }
        let shown: HashSet<String> = current.into_keys().map(String::from).collect();
        self.ui_sent.extend(sent);
        self.ui_sent.retain(|id, _| shown.contains(id));
        for id in gone {
            self.kept_shown.remove(&id);
        }
        for k in kept_now {
            self.kept_shown.insert(k.view.request_id.clone(), k);
        }
        out
    }

    pub fn live_ids(&self) -> Vec<String> {
        self.attempts
            .values()
            .filter(|a| a.is_live())
            .map(|a| a.attempt_id.clone())
            .collect()
    }
}

/// What one request shows now ([`Registry::current`]).
enum Current<'a> {
    /// A live attempt, or a released one until it is forgotten: its view, with its lease's fields.
    Attempt(&'a Attempt),
    /// The approval kept for a request whose prompt closed (contract 11.6): "start the program again".
    Kept(&'a SentRequest),
    /// A kept approval that lapsed, as it ended (W5F-N3).
    Lapsed(&'a KeptShown, KeptEnd),
    /// The attempt that ended last, unreleased: its end, without the lease prepared for it. That lease never carried
    /// the request, so its closure and disposal do not send the end again (W5E-L1).
    Ended(&'a Attempt),
}

impl Current<'_> {
    fn requester(&self) -> &Requester {
        match self {
            Current::Attempt(a) | Current::Ended(a) => &a.requester,
            Current::Kept(k) => &k.requester,
            Current::Lapsed(k, _) => &k.requester,
        }
    }

    /// Listed by `list_requests`: an ended, unreleased prompt is not, nor a lapsed approval (each end was sent as
    /// `request_updated`).
    fn listed(&self) -> bool {
        !matches!(self, Current::Ended(_) | Current::Lapsed(..))
    }

    fn view(&self) -> Option<RequestView> {
        match self {
            Current::Attempt(a) => view_of(a),
            Current::Kept(k) => Some(kept_view(k)),
            Current::Lapsed(k, end) => Some(lapsed_view(k, *end)),
            Current::Ended(a) => view_of(a).map(|v| RequestView { lease_id: None, ..v }),
        }
    }
}

/// Whether kept request `k` may be used by attempt `a`, whose prompt's digest is `digest` (see [`Registry::redeem`];
/// the caller checks that no live attempt is on the request).
fn redeemable_by(k: &SentRequest, a: &Attempt, digest: &str, now_wall: i64) -> bool {
    k.decision.as_ref().is_some_and(|d| d.usable(now_wall))
        && !k.used
        && k.until > now_wall
        && k.requester.sid.eq_ignore_ascii_case(&a.requester.sid)
        && k.requester.logon_id.eq_ignore_ascii_case(&a.requester.logon_id)
        && k.requester.session_id == a.requester.session_id
        && a.facts.session_id == a.requester.session_id
        && k.evidence_class == a.evidence_class
        && k.class_reason == a.class_reason
        && k.publisher_verified == publisher_verified(a)
        && k.digest == digest
}

/// Whether an attempt's prompt showed a verified publisher (`observation.publisher_verified`, as the server's
/// `nativeJoinKey` reads it: anything but `true` is false).
fn publisher_verified(a: &Attempt) -> bool {
    a.observation.as_ref().and_then(|o| o.publisher_verified) == Some(true)
}

/// The view of a kept approval whose prompt closed: approved, until `redeem_until`, by starting the program again.
fn kept_view(k: &SentRequest) -> RequestView {
    let d = k.decision.as_ref();
    RequestView {
        request_id: k.local_id.clone(),
        server_request_id: d.map(|d| d.decision.request_id),
        kind: RequestKind::App,
        display_name: k.program_name.clone().unwrap_or_default(),
        path: k.path.clone().unwrap_or_default(),
        state: RequestState::Approved,
        user_message: None,
        reason_code: None,
        attempts: 1,
        created_at: k.requested_at.clone().unwrap_or_default(),
        expires_at: None,
        lease_id: None,
        deadline: None,
        correlation_id: k.attempt_id.clone(),
        cooldown_until: None,
        route: Some(Route::NativeUac),
        approval_expires_at: d.and_then(|d| d.redeem_until).map(crate::util::rfc3339_unix),
        next_action: Some(NextAction::RestartProgram),
        decision: d.map(|d| d.state),
        attempt: None,
        lease_state: None,
        disposal: None,
        exchange: None,
        evidence_class: Some(k.evidence_class),
        workload: None,
    }
}

/// A kept approval's view once it lapsed (W5F-N3): the view sent, with its end, and nothing left to do.
fn lapsed_view(k: &KeptShown, end: KeptEnd) -> RequestView {
    RequestView {
        state: end.state,
        reason_code: end.reason_code,
        decision: end.decision.or(k.view.decision),
        next_action: None,
        ..k.view.clone()
    }
}

/// The view of one attempt's request; `None` before it sent one.
fn view_of(a: &Attempt) -> Option<RequestView> {
    let local_id = a.local_id.clone()?;
    let state = match a.show {
        Show::Checking | Show::AskReason { .. } => return None,
        Show::Sent | Show::StillWaiting | Show::Allowed => RequestState::AwaitingApproval,
        Show::Approved { .. } => RequestState::Approved,
        Show::Released => RequestState::Active,
        Show::Denied(_) | Show::NotApproved => RequestState::Denied,
        Show::Unavailable(_) | Show::Ended(_) => RequestState::Canceled,
    };
    let observation = a.observation.as_ref();
    Some(RequestView {
        request_id: local_id,
        server_request_id: None,
        kind: RequestKind::App,
        display_name: observation.and_then(|o| o.program_name.clone()).unwrap_or_default(),
        path: observation.and_then(|o| o.path.clone()).unwrap_or_default(),
        state,
        user_message: None,
        reason_code: a.reason_code,
        attempts: 1,
        created_at: a.requested_at.clone().unwrap_or_default(),
        expires_at: None,
        lease_id: a.lease_id.clone(),
        deadline: None,
        correlation_id: a.attempt_id.clone(),
        cooldown_until: None,
        route: Some(kajigger_jit_common::states::Route::NativeUac),
        approval_expires_at: None,
        next_action: None,
        decision: None,
        attempt: Some(a.state),
        lease_state: None,
        disposal: None,
        exchange: None,
        evidence_class: Some(a.evidence_class),
        workload: None,
    })
}

/// A released request is shown as its lease is (WS6 B3): `active` with the running lease's deadline, then `closing`,
/// then `access_closed` or `closure_unverified` (the lease fields carry its disposal), never `active` again. Other
/// requests are left as they are. Returns false for a released request whose lease the broker no longer knows: it is no
/// longer shown. That cannot happen while the registry keeps the attempt ([`Registry::lease_closed`] ends it at the
/// closure, and it is forgotten [`KEEP_ENDED`] later; the journal keeps a closed lease a week), but the view never
/// reads `active` without a lease.
pub fn released_as_lease(v: &mut RequestView, live_deadline: Option<String>) -> bool {
    use kajigger_jit_common::states::LeaseState as L;
    if v.state != RequestState::Active {
        return true;
    }
    v.state = match v.lease_state {
        None => return false,
        Some(L::Closing) => RequestState::Closing,
        Some(L::AccessClosed) => RequestState::AccessClosed,
        Some(L::ClosureUnverified) => RequestState::ClosureUnverified,
        Some(L::Starting | L::Active) => RequestState::Active,
    };
    v.deadline = live_deadline;
    true
}

fn set_show(a: &mut Attempt, show: Show) -> bool {
    if !a.is_live() || a.show == show {
        return false;
    }
    if a.preview.is_none() && !matches!(show, Show::Checking) {
        a.preview = Some(show.phase());
    }
    a.show = show;
    a.seq += 1;
    true
}

/// The tile's last status when an attempt ends for `reason`: `unavailable` when the tile could not help with the
/// prompt at all, `ended` otherwise. A move to another client ends it as admin access turned off does (W8C-N1).
pub fn final_show(state: AttemptState, reason: ReasonCode) -> Show {
    match (state, reason) {
        (AttemptState::Released, _) => Show::Released,
        (
            _,
            ReasonCode::UnsupportedRoute
            | ReasonCode::RateLimited
            | ReasonCode::ConnectivityRequired
            | ReasonCode::Halted
            | ReasonCode::JournalUnavailable
            | ReasonCode::EnforcementUnavailable
            | ReasonCode::PolicyDenied
            | ReasonCode::DeviceClientChanged,
        ) => Show::Unavailable(reason),
        _ => Show::Ended(reason),
    }
}

fn end(a: &mut Attempt, state: AttemptState, reason: ReasonCode, now: Instant) {
    finish(a, state, reason, final_show(state, reason), now);
}

fn finish(a: &mut Attempt, state: AttemptState, reason: ReasonCode, show: Show, now: Instant) {
    set_show(a, show);
    a.state = state;
    a.reason_code = Some(reason);
    a.ended_at = Some(now);
    // An ended attempt holds no file; a prepared lease's holder keeps its own reference (`flow::hold_file`).
    a.examined = None;
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn facts(pid: u32) -> HostFacts {
        HostFacts {
            image: r"C:\Windows\System32\consent.exe".into(),
            pid,
            created_at: "2026-12-07T18:00:00Z".into(),
            session_id: 2,
            user_sid: "S-1-5-18".into(),
            integrity: "system".into(),
            signer: Some("Microsoft Windows".into()),
            parent_image: Some(r"C:\Windows\System32\svchost.exe".into()),
            parent_service: Some("Appinfo".into()),
            verified: true,
        }
    }

    fn requester() -> Requester {
        Requester {
            sid: "S-1-5-21-1-2-3-1001".into(),
            name: r"PC01\pat".into(),
            logon_id: "0x0000000000a1b2c3".into(),
            session_id: 2,
        }
    }

    pub(in crate::broker::native) fn hello(instance: &str, pid: u32, conn: u64) -> NewAttempt {
        NewAttempt {
            instance: instance.into(),
            conn,
            host: HostKey { pid, created: 7 },
            facts: facts(pid),
            requester: requester(),
            window: 0x1234,
            provider_version: "0.1.26".into(),
        }
    }

    pub(in crate::broker::native) fn ids() -> impl FnMut() -> String {
        let mut n = 0;
        move || {
            n += 1;
            format!("id-{n}")
        }
    }

    /// WS3 seam 8: the UI lists an attempt once it sent a request, only to its own user and logon session.
    #[test]
    fn the_ui_lists_sent_requests_of_its_own_logon_session() {
        let mut r = Registry::default();
        let now = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), now, ids()).unwrap().attempt_id;
        let user = "S-1-5-21-1-2-3-1001";
        assert!(r.views(user, 0xa1b2c3, 0).is_empty(), "nothing sent yet");
        r.set_show(&a, Show::AskReason { auto: false });
        r.sent(&a, "L1", "d", true, Duration::from_secs(100), now);
        r.get_mut(&a).unwrap().requested_at = Some("2026-12-08T10:00:00Z".into());
        let v = r.views(user, 0xa1b2c3, 0);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].request_id, "L1");
        assert_eq!(v[0].state, RequestState::AwaitingApproval);
        assert_eq!(v[0].route, Some(kajigger_jit_common::states::Route::NativeUac));
        assert_eq!(v[0].attempt, Some(AttemptState::Waiting));
        assert_eq!(v[0].created_at, "2026-12-08T10:00:00Z");
        assert!(r.views(user, 0xa1b2c4, 0).is_empty(), "another logon session");
        assert!(r.views("S-1-5-21-1-2-3-1002", 0xa1b2c3, 0).is_empty(), "another user");
        r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, now);
        assert!(r.views(user, 0xa1b2c3, 0).is_empty(), "ended");
    }

    /// W8C-N1: a prompt open while its device moves to another client ends `unavailable`, as when admin access is
    /// turned off (`policy_denied`): nothing on the tile can help with it. A released attempt stays released.
    #[test]
    fn a_client_move_ends_the_tile_as_admin_access_off_does() {
        for state in [AttemptState::Canceled, AttemptState::Stale, AttemptState::Expired] {
            for code in [ReasonCode::PolicyDenied, ReasonCode::DeviceClientChanged] {
                assert_eq!(final_show(state, code), Show::Unavailable(code), "{state:?} {code:?}");
            }
        }
        assert_eq!(
            final_show(AttemptState::Released, ReasonCode::DeviceClientChanged),
            Show::Released
        );
        assert_eq!(
            final_show(AttemptState::Stale, ReasonCode::StaleAttempt),
            Show::Ended(ReasonCode::StaleAttempt)
        );
    }

    #[test]
    fn a_hello_starts_an_attempt_at_checking() {
        let mut r = Registry::default();
        let now = Instant::now();
        let b = r.begin(hello("i1", 4242, 1), now, ids()).unwrap();
        let a = r.get(&b.attempt_id).unwrap();
        assert_eq!(a.state, AttemptState::Verified);
        assert_eq!(a.status().seq, 1);
        assert_eq!(a.status().phase, TilePhase::Checking);
        assert!(a.selected && a.is_live() && b.superseded.is_empty());
        assert_ne!(b.attempt_id, b.prompt_id);
    }

    /// Prototype P2: the old instance after Windows re-creates the provider in the same prompt is superseded; the
    /// new one is a new attempt on the same prompt, and the old one's tile has ended.
    #[test]
    fn a_new_instance_in_the_same_prompt_supersedes_the_old_attempt() {
        let mut r = Registry::default();
        let now = Instant::now();
        let mut id = ids();
        let old = r.begin(hello("i1", 4242, 1), now, &mut id).unwrap();
        r.sent(&old.attempt_id, "L1", "d", true, Duration::from_secs(100), now);
        let other_prompt = r.begin(hello("i9", 5000, 3), now, &mut id).unwrap();
        let new = r.begin(hello("i2", 4242, 2), now, &mut id).unwrap();
        assert_eq!(new.prompt_id, old.prompt_id);
        assert_ne!(new.attempt_id, old.attempt_id);
        assert_eq!(new.superseded.len(), 1);
        assert_eq!(new.superseded[0].attempt_id, old.attempt_id);
        assert_eq!(new.superseded[0].state, AttemptState::Waiting);
        let o = r.get(&old.attempt_id).unwrap();
        assert_eq!(o.state, AttemptState::Stale);
        assert_eq!(o.reason_code, Some(ReasonCode::StaleAttempt));
        assert_eq!(o.status().phase, TilePhase::Ended);
        assert!(!o.is_live());
        assert_eq!(o.replaced_by.as_deref(), Some(new.attempt_id.as_str()));
        // Another prompt is not touched, and the old attempt's tile no longer changes.
        assert!(r.get(&other_prompt.attempt_id).unwrap().is_live());
        let seq = r.get(&old.attempt_id).unwrap().seq;
        assert!(!r.set_show(&old.attempt_id, Show::Sent));
        assert_eq!(r.get(&old.attempt_id).unwrap().seq, seq);
        // The same host after a restart of the process (another creation time) is another prompt.
        let mut h = hello("i3", 4242, 4);
        h.host.created = 8;
        let fresh = r.begin(h, now, &mut id).unwrap();
        assert_ne!(fresh.prompt_id, old.prompt_id);
        assert!(fresh.superseded.is_empty());
    }

    #[test]
    fn a_released_attempt_is_marked_replaced_and_keeps_its_state() {
        let mut r = Registry::default();
        let now = Instant::now();
        let mut id = ids();
        let old = r.begin(hello("i1", 4242, 1), now, &mut id).unwrap();
        r.get_mut(&old.attempt_id).unwrap().state = AttemptState::Released;
        let new = r.begin(hello("i2", 4242, 2), now, &mut id).unwrap();
        assert_eq!(new.superseded[0].state, AttemptState::Released);
        let o = r.get(&old.attempt_id).unwrap();
        assert_eq!(
            o.state,
            AttemptState::Released,
            "WS5b decides what the new instance means (section 11.5)"
        );
        assert_eq!(o.replaced_by.as_deref(), Some(new.attempt_id.as_str()));
        // A third instance supersedes only the second.
        let third = r.begin(hello("i3", 4242, 3), now, &mut id).unwrap();
        assert_eq!(third.superseded.len(), 1);
        assert_eq!(third.superseded[0].attempt_id, new.attempt_id);
    }

    #[test]
    fn an_instance_is_used_once() {
        let mut r = Registry::default();
        let now = Instant::now();
        let mut id = ids();
        r.begin(hello("i1", 4242, 1), now, &mut id).unwrap();
        assert_eq!(
            r.begin(hello("i1", 4242, 2), now, &mut id).unwrap_err(),
            BeginError::InstanceUsed
        );
        assert_eq!(
            r.begin(hello("i1", 5000, 3), now, &mut id).unwrap_err(),
            BeginError::InstanceUsed
        );
    }

    #[test]
    fn ten_starts_per_session_in_ten_minutes() {
        let mut r = Registry::default();
        let t0 = Instant::now();
        for i in 0..MAX_STARTS {
            assert!(r.admit_start(2, t0 + Duration::from_secs(i as u64)), "{i}");
        }
        assert!(!r.admit_start(2, t0 + Duration::from_secs(30)));
        assert!(
            r.admit_start(3, t0 + Duration::from_secs(30)),
            "another session has its own count"
        );
        assert!(!r.admit_start(2, t0 + START_WINDOW - Duration::from_secs(1)));
        assert!(r.admit_start(2, t0 + START_WINDOW), "the first start left the window");
        assert!(!r.admit_start(2, t0 + START_WINDOW));
    }

    #[test]
    fn the_wait_budget_runs_from_the_yes_and_the_request_stays_open() {
        let mut r = Registry::default();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, ids()).unwrap().attempt_id;
        r.set_show(&a, Show::AskReason { auto: false });
        let yes = t0 + Duration::from_secs(40);
        r.sent(&a, "L1", "digest", true, Duration::from_secs(100), yes);
        let x = r.get(&a).unwrap();
        assert_eq!(x.state, AttemptState::Waiting);
        assert_eq!(x.status().phase, TilePhase::Sent);
        assert_eq!(x.preview, Some(TilePhase::AskReason));
        assert!(x.sent_by_user && x.is_waiting());
        assert!(r.tick(yes + Duration::from_secs(99)).is_empty());
        assert_eq!(r.tick(yes + Duration::from_secs(100)), vec![a.clone()]);
        let x = r.get(&a).unwrap();
        assert_eq!(x.status().phase, TilePhase::StillWaiting);
        assert_eq!(x.reason_code, Some(ReasonCode::NativeWaitExpired));
        assert_eq!(x.state, AttemptState::Waiting, "the request stays open");
        assert!(x.is_waiting());
        assert!(r.tick(yes + Duration::from_secs(200)).is_empty(), "said once");
        assert_eq!(r.by_local_id("L1").len(), 1);
    }

    #[test]
    fn leaving_the_tile_after_the_yes_is_remembered() {
        let mut r = Registry::default();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, ids()).unwrap().attempt_id;
        r.selection(&a, false);
        r.selection(&a, true);
        assert!(!r.get(&a).unwrap().left_after_yes, "before the Yes it does not count");
        r.sent(&a, "L1", "d", true, Duration::from_secs(100), t0);
        r.selection(&a, false);
        r.selection(&a, true);
        let x = r.get(&a).unwrap();
        assert!(x.selected && x.left_after_yes, "for the rest of the attempt (H27)");
    }

    /// Section 11.4 and H27: the status offers automatic continuation only while every condition holds; the offer
    /// sent is recorded; leaving the tile withdraws it under a new number, and coming back does not restore it.
    #[test]
    fn the_offer_of_automatic_continuation_is_recorded_and_withdrawn_for_good() {
        let mut r = Registry::default();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, ids()).unwrap().attempt_id;
        r.sent(&a, "L1", "d", true, Duration::from_secs(100), t0);
        let approved = Show::Approved {
            approver: "Sam".into(),
            minutes: 30,
            auto: true,
        };
        r.set_show(&a, approved);
        let now = t0 + Duration::from_secs(5);
        // Without the setting, route and grant all agreeing, nothing is offered.
        assert!(!r.sent_status(&a, now).unwrap().auto_continue);
        assert!(!r.get(&a).unwrap().last_sent_auto);
        r.get_mut(&a).unwrap().auto_allowed = true;
        let offered = r.sent_status(&a, now).unwrap();
        assert!(offered.auto_continue && r.get(&a).unwrap().last_sent_auto);
        // The budget ran out: no offer.
        assert!(
            !r.get(&a)
                .unwrap()
                .status_at(t0 + Duration::from_secs(100))
                .auto_continue
        );
        // The user leaves the tile: a new number without the offer, and it never comes back.
        r.selection(&a, false);
        let left = r.sent_status(&a, now).unwrap();
        assert_eq!(left.seq, offered.seq + 1);
        assert!(!left.auto_continue && !r.get(&a).unwrap().last_sent_auto);
        r.selection(&a, true);
        assert!(!r.sent_status(&a, now).unwrap().auto_continue);
        // A request sent without the user's Yes never continues automatically.
        let b = r.begin(hello("i2", 5000, 2), t0, ids()).unwrap().attempt_id;
        r.sent(&b, "L2", "d", false, Duration::from_secs(100), t0);
        r.set_show(
            &b,
            Show::Approved {
                approver: "Sam".into(),
                minutes: 30,
                auto: false,
            },
        );
        r.get_mut(&b).unwrap().auto_allowed = true;
        assert!(!r.sent_status(&b, now).unwrap().auto_continue);
    }

    #[test]
    fn ending_an_attempt_and_forgetting_it_later() {
        let mut r = Registry::default();
        let t0 = Instant::now();
        let mut id = ids();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        assert!(r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0));
        assert!(!r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0), "once");
        let x = r.get(&a).unwrap();
        assert_eq!(
            (x.state, x.reason_code),
            (AttemptState::Canceled, Some(ReasonCode::PromptClosed))
        );
        assert_eq!(x.status().phase, TilePhase::Ended);
        let b = r.begin(hello("i2", 5000, 2), t0, &mut id).unwrap().attempt_id;
        r.end(&b, AttemptState::Canceled, ReasonCode::UnsupportedRoute, t0);
        assert_eq!(r.get(&b).unwrap().status().phase, TilePhase::Unavailable);
        r.prune(t0 + KEEP_ENDED);
        assert!(r.get(&a).is_none() && r.get(&b).is_none());
        // The instances of forgotten attempts may not come back: they are random and never reused by a provider,
        // and a new prompt process gets a new prompt ID.
        assert!(r.live_ids().is_empty());
    }

    #[test]
    fn memory_is_bounded_and_live_attempts_stay() {
        let mut r = Registry::default();
        let t0 = Instant::now();
        let mut id = ids();
        let live = r.begin(hello("live", 1, 0), t0, &mut id).unwrap().attempt_id;
        for i in 0..(MAX_KEPT as u32 + 10) {
            let a = r
                .begin(hello(&format!("i{i}"), 100 + i, u64::from(i)), t0, &mut id)
                .unwrap()
                .attempt_id;
            r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        }
        r.prune(t0);
        assert!(r.attempts.len() <= MAX_KEPT);
        assert!(r.get(&live).is_some_and(|a| a.is_live()));
    }

    // ---------------------------------------------------------------- contract 11.6: kept requests, late approvals

    const LOCAL: &str = "7c6c1cc6-0d1e-4f2a-9b3c-5d6e7f8a9b0c";
    const SLOT: &str = "0f3c2a10-5b6d-4e7f-8a9b-1c2d3e4f5a6b";
    /// The lab's manifest digest for request 4 (battery S1.2).
    const LAB_DIGEST: &str = "bae46ddc57a04a3bf856b07b576925eae403a2e0844c896506a927ea00047102";
    const USER: &str = "S-1-5-21-1-2-3-1001";
    const LOGON: u64 = 0xa1b2c3;

    fn at(t: &str) -> i64 {
        crate::util::parse_unix(t).unwrap()
    }

    /// What the lab's prompt showed: cmd.exe, displayed, no path or command line, kind unknown.
    fn cmd_observation() -> Observation {
        let mut o = super::super::request::unread_observation("2026-12-09T01:16:10Z".into());
        o.program_name = Some("Windows Command Processor".into());
        o.publisher = Some("Microsoft Windows".into());
        o.publisher_verified = Some(true);
        o
    }

    fn lab_digest(o: &Observation, class: EvidenceClass) -> String {
        super::super::request::manifest(o, class, None).digest()
    }

    /// A prompt read and classed as the lab's was, at the Reason form.
    fn read_prompt(r: &mut Registry, id: &str) {
        let a = r.get_mut(id).unwrap();
        a.observation = Some(cmd_observation());
        a.evidence_class = EvidenceClass::Displayed;
    }

    /// The user's Yes sent request `local` from attempt `id` at wall `t`, kept for `pending_lifetime_s` 1800.
    fn send(r: &mut Registry, id: &str, local: &str, t: i64, now: Instant) {
        read_prompt(r, id);
        r.set_show(id, Show::AskReason { auto: false });
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        r.sent(id, local, &digest, true, Duration::from_secs(105), now);
        r.get_mut(id).unwrap().requested_at = Some(crate::util::rfc3339_unix(t));
        r.keep_request(id, t + 1800, t);
    }

    fn decision(local: &str, state: DecisionState, redeem_until: Option<&str>) -> Decision {
        Decision {
            local_id: local.into(),
            request_id: 4,
            decision_id: 3,
            state,
            route: Route::NativeUac,
            approved_at: Some("2026-12-09T01:19:37Z".into()),
            redeem_until: redeem_until.map(String::from),
            slot_id: Some(SLOT.into()),
            actor: "technician".into(),
            approver: Some(crate::wire::Technician {
                id: 7,
                name: "Morgan".into(),
            }),
            limits: crate::wire::v2::DecisionLimits {
                execution_seconds: 900,
                child_policy: "allow".into(),
                child_policy_enforced: false,
                max_launches: 1,
            },
            reason_code: None,
            user_message: None,
        }
    }

    /// A decision frame, then what follows a usable approval ([`Registry::after_approval`], the gate open): the
    /// `native_retry` to send, if any.
    fn approve(r: &mut Registry, d: &Decision, t: i64) -> Option<Box<Retry>> {
        assert!(matches!(r.decision(d, t), DecisionRoute::Approved));
        r.after_approval(
            d,
            true,
            Duration::from_secs(105),
            Instant::now(),
            t,
            super::super::prompt_digest,
        )
        .retry
    }

    /// Battery S1.2, the exact sequence: the request is sent at 01:16:12, the prompt closes at 01:18:14, the approval
    /// comes at 01:19:37 (the broker used to ignore it as "a decision for an unknown request"), the user starts the
    /// program again at 01:21:45 and the fresh prompt uses the approval without a new reason, and the decision's second
    /// frame at 01:24:49 (its expiry) ends it.
    #[test]
    fn the_lab_sequence_a_late_approval_is_kept_told_and_used_by_a_fresh_prompt() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        // 01:16:12: attempt 28d8b901 sends request 7c6c1cc6.
        let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &first, LOCAL, at("2026-12-09T01:16:12Z"), t0);
        assert_eq!(r.get(&first).unwrap().manifest_digest.as_deref(), Some(LAB_DIGEST));
        // 01:18:14: the prompt closes.
        let t1 = t0 + Duration::from_secs(122);
        assert!(r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t1));
        assert!(r.by_local_id(LOCAL).is_empty(), "no live attempt carries the request");
        assert!(r.kept(LOCAL).is_some(), "the request is still known");
        // 01:19:37: the approval, usable until 01:24:37. Kept, and the user is told.
        let approved = decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z"));
        let Some(retry) = approve(&mut r, &approved, at("2026-12-09T01:19:37Z")) else {
            panic!("a late approval is kept and the user told");
        };
        assert_eq!((retry.session_id, retry.sid.as_str()), (2, USER));
        assert_eq!(retry.logon_id, "0x0000000000a1b2c3");
        assert_eq!(retry.view.request_id, LOCAL);
        assert_eq!(retry.view.state, RequestState::Approved);
        assert_eq!(retry.view.next_action, Some(NextAction::RestartProgram));
        assert_eq!(retry.view.approval_expires_at.as_deref(), Some("2026-12-09T01:24:37Z"));
        assert_eq!(retry.view.display_name, "Windows Command Processor");
        assert_eq!(retry.view.created_at, "2026-12-09T01:16:12Z");
        // The same decision again tells no one twice.
        assert!(approve(&mut r, &approved, at("2026-12-09T01:19:40Z")).is_none());
        let v = r.views(USER, LOGON, at("2026-12-09T01:20:00Z"));
        assert_eq!(v.len(), 1, "the tray app lists the approval");
        assert_eq!(v[0].next_action, Some(NextAction::RestartProgram));
        // 01:21:45: the user starts cmd again and chooses the tile. Read the same way, the prompt has the same digest,
        // and it uses the approval: no Reason form, no new request.
        let t2 = t0 + Duration::from_secs(333);
        let fresh = r.begin(hello("i2", 5151, 2), t2, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &fresh);
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        assert_eq!(digest, LAB_DIGEST);
        let used = r
            .redeem(
                &fresh,
                &digest,
                Duration::from_secs(105),
                t2,
                at("2026-12-09T01:21:45Z"),
            )
            .expect("the fresh prompt uses the kept approval");
        assert_eq!(used.local_id, LOCAL);
        assert_eq!(
            used.decision,
            NativeDecision {
                request_id: 4,
                decision_id: 3,
                slot_id: SLOT.into(),
            }
        );
        let a = r.get(&fresh).unwrap();
        assert_eq!(a.local_id.as_deref(), Some(LOCAL));
        assert_eq!(a.manifest_digest.as_deref(), Some(LAB_DIGEST));
        assert_eq!(a.state, AttemptState::Waiting);
        assert!(!a.sent_by_user, "no new Yes sent anything");
        assert_eq!(
            a.status().phase,
            TilePhase::Checking,
            "\"Checking with IT...\" until the grant is held"
        );
        assert!(
            r.views(USER, LOGON, at("2026-12-09T01:21:46Z")).is_empty(),
            "no \"start again\" while a prompt uses it"
        );
        // A second fresh prompt meanwhile does not get it.
        let other = r.begin(hello("i3", 6262, 3), t2, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &other);
        assert!(r
            .redeem(
                &other,
                &digest,
                Duration::from_secs(105),
                t2,
                at("2026-12-09T01:21:50Z")
            )
            .is_none());
        // 01:24:49: the decision's expiry ends the attempt still waiting on it and forgets the request.
        let expired = decision(LOCAL, DecisionState::Expired, Some("2026-12-09T01:24:37Z"));
        let DecisionRoute::Ended(ended) = r.decision(&expired, at("2026-12-09T01:24:49Z")) else {
            panic!("the expiry ends what used the approval");
        };
        assert_eq!(ended, vec![fresh.clone()]);
        assert!(r.kept(LOCAL).is_none());
        r.end(&fresh, AttemptState::Canceled, ReasonCode::ApprovalExpired, t2);
        // Any later frame for it is a decision for an unknown request again, which the core ignores.
        assert!(matches!(
            r.decision(&expired, at("2026-12-09T01:25:00Z")),
            DecisionRoute::Unknown
        ));
    }

    /// What the tray app lists after a release: the released request itself (until it is forgotten), and no kept
    /// approval to "start again".
    fn only_the_release_listed(r: &Registry, t: i64) -> bool {
        let listed = r.views(USER, LOGON, t);
        listed.len() == 1 && listed[0].attempt == Some(AttemptState::Released) && listed[0].next_action.is_none()
    }

    /// A stand-in for `Core::native_fields` (WS6 B1, B3): the lease in state `l`, with its deadline while it runs.
    /// The views' wall clock in tests that keep no approval past it.
    fn wall() -> i64 {
        at("2026-12-09T12:44:00Z")
    }

    fn as_lease(l: Option<kajigger_jit_common::states::LeaseState>) -> impl FnMut(&mut RequestView) -> bool {
        use kajigger_jit_common::states::LeaseState as L;
        move |v| {
            if v.lease_id.is_some() {
                v.lease_state = l;
            }
            let live = matches!(l, Some(L::Starting | L::Active | L::Closing));
            released_as_lease(v, live.then(|| "2026-12-09T13:02:39Z".to_string()))
        }
    }

    /// WS6 B1: a lease's view is the view of the attempt it was prepared for, so a countdown warning names its request.
    #[test]
    fn a_native_lease_s_view_is_its_attempt_s() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, at("2026-12-09T12:40:00Z"), t0);
        assert!(r.view_for_lease("lease-1", wall()).is_none(), "no lease prepared yet");
        r.get_mut(&a).unwrap().lease_id = Some("lease-1".into());
        r.set_show(&a, Show::Released);
        let v = r.view_for_lease("lease-1", wall()).unwrap();
        assert_eq!(v.request_id, LOCAL);
        assert_eq!(v.lease_id.as_deref(), Some("lease-1"));
        assert_eq!(v.state, RequestState::Active);
        assert_eq!(v.display_name, "Windows Command Processor");
        assert!(r.view_for_lease("lease-2", wall()).is_none());
    }

    /// WS6 B3 (lab 0.1.29, lease dc3fdc3e): a released request is shown as its lease is, with the running lease's
    /// deadline, and never `active` once the lease closed; other requests are left alone.
    #[test]
    fn a_released_request_is_shown_as_its_lease_is() {
        use kajigger_jit_common::states::LeaseState as L;
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, at("2026-12-09T12:40:00Z"), t0);
        r.get_mut(&a).unwrap().lease_id = Some("lease-1".into());
        let shown = |r: &Registry, l: Option<L>| {
            let mut v = r.view_for_lease("lease-1", wall()).unwrap();
            as_lease(l)(&mut v).then_some((v.state, v.deadline, v.lease_state))
        };
        // Before the release: as the tile is, without a deadline.
        assert_eq!(
            shown(&r, Some(L::Starting)),
            Some((RequestState::AwaitingApproval, None, Some(L::Starting)))
        );
        r.set_show(&a, Show::Released);
        let deadline = Some("2026-12-09T13:02:39Z".to_string());
        assert_eq!(
            shown(&r, Some(L::Active)),
            Some((RequestState::Active, deadline.clone(), Some(L::Active)))
        );
        assert_eq!(
            shown(&r, Some(L::Closing)),
            Some((RequestState::Closing, deadline, Some(L::Closing)))
        );
        assert_eq!(
            shown(&r, Some(L::AccessClosed)),
            Some((RequestState::AccessClosed, None, Some(L::AccessClosed)))
        );
        assert_eq!(
            shown(&r, Some(L::ClosureUnverified)),
            Some((RequestState::ClosureUnverified, None, Some(L::ClosureUnverified)))
        );
        assert_eq!(shown(&r, None), None, "a lease the broker forgot is no longer shown");
    }

    /// WS6 B2 (lab 0.1.29): each change of a native request's view goes once to its requester, from its sending to
    /// its lease's closure, and an unchanged view is not sent again.
    #[test]
    fn each_change_of_a_native_request_goes_once_to_its_requester() {
        use kajigger_jit_common::states::LeaseState as L;
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        assert!(r.ui_updates(wall(), as_lease(None)).is_empty(), "nothing sent yet");
        r.set_show(&a, Show::AskReason { auto: false });
        assert!(
            r.ui_updates(wall(), as_lease(None)).is_empty(),
            "the Reason form is the tile's"
        );
        send(&mut r, &a, LOCAL, at("2026-12-09T12:40:00Z"), t0);
        let sent = r.ui_updates(wall(), as_lease(None));
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].session_id, sent[0].sid.as_str()), (2, USER));
        assert_eq!(sent[0].logon_id, "0x0000000000a1b2c3");
        assert_eq!(sent[0].view.request_id, LOCAL);
        assert_eq!(sent[0].view.state, RequestState::AwaitingApproval);
        assert!(r.ui_updates(wall(), as_lease(None)).is_empty(), "unchanged");
        let states = |u: Vec<RequestUpdate>| u.into_iter().map(|u| u.view.state).collect::<Vec<_>>();
        r.set_show(
            &a,
            Show::Approved {
                approver: "Morgan".into(),
                minutes: 15,
                auto: false,
            },
        );
        r.get_mut(&a).unwrap().lease_id = Some("lease-1".into());
        assert_eq!(
            states(r.ui_updates(wall(), as_lease(Some(L::Starting)))),
            [RequestState::Approved]
        );
        r.get_mut(&a).unwrap().state = AttemptState::Released;
        r.set_show(&a, Show::Released);
        let active = r.ui_updates(wall(), as_lease(Some(L::Active)));
        assert_eq!(states(active.clone()), [RequestState::Active]);
        assert_eq!(active[0].view.deadline.as_deref(), Some("2026-12-09T13:02:39Z"));
        assert!(r.ui_updates(wall(), as_lease(Some(L::Active))).is_empty(), "unchanged");
        assert_eq!(
            states(r.ui_updates(wall(), as_lease(Some(L::Closing)))),
            [RequestState::Closing]
        );
        assert_eq!(
            states(r.ui_updates(wall(), as_lease(Some(L::AccessClosed)))),
            [RequestState::AccessClosed]
        );
        assert!(r.ui_updates(wall(), as_lease(Some(L::AccessClosed))).is_empty(), "once");
        assert!(
            r.ui_updates(wall(), as_lease(None)).is_empty(),
            "a forgotten lease sends nothing"
        );
    }

    /// WS6 B3 (Fable's W6L-L1): a released attempt ends when its lease closes, as it was (released, its tile and
    /// reason unchanged). It is still listed, closed, and still carries its request until it is forgotten
    /// `KEEP_ENDED` later; then nothing about it is listed or sent, so its view never reads `active` again. An
    /// unreleased attempt is not ended this way.
    #[test]
    fn a_released_attempt_ends_with_its_lease_and_is_then_forgotten() {
        use kajigger_jit_common::states::LeaseState as L;
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, at("2026-12-09T12:40:00Z"), t0);
        r.get_mut(&a).unwrap().lease_id = Some("lease-1".into());
        assert!(
            !r.lease_closed("lease-1", true, t0),
            "not released: the release path ends it"
        );
        assert!(r.get(&a).unwrap().is_live());
        r.get_mut(&a).unwrap().state = AttemptState::Released;
        r.set_show(&a, Show::Released);
        assert!(!r.lease_closed("lease-2", true, t0), "another lease");
        assert_eq!(
            r.ui_updates(wall(), as_lease(Some(L::Active)))[0].view.state,
            RequestState::Active
        );
        assert!(r.lease_closed("lease-1", true, t0));
        assert!(!r.lease_closed("lease-1", true, t0), "once");
        let x = r.get(&a).unwrap();
        assert!(!x.is_live());
        assert_eq!(
            (x.state, x.reason_code, &x.show),
            (AttemptState::Released, None, &Show::Released)
        );
        // Listed and carried, closed, until it is forgotten.
        let mut listed = r.views(USER, LOGON, at("2026-12-09T12:50:00Z"));
        assert_eq!(listed.len(), 1);
        assert!(as_lease(Some(L::AccessClosed))(&mut listed[0]));
        assert_eq!(listed[0].state, RequestState::AccessClosed);
        assert!(r.request_state(LOCAL, "approved", None, at("2026-12-09T12:50:00Z")));
        assert_eq!(
            r.ui_updates(wall(), as_lease(Some(L::AccessClosed)))[0].view.state,
            RequestState::AccessClosed
        );
        r.prune(t0 + KEEP_ENDED + Duration::from_secs(1));
        assert!(r.get(&a).is_none());
        assert!(r.views(USER, LOGON, at("2026-12-09T12:51:00Z")).is_empty());
        assert!(r.view_for_lease("lease-1", wall()).is_none());
        assert!(r.ui_updates(wall(), as_lease(Some(L::Active))).is_empty());
        assert!(r.ui_sent.is_empty());
    }

    /// WS6 B2: a prompt that closed before its release sends its end once; a fresh prompt that uses the request's kept
    /// approval is then the request's view (contract 11.6), from the moment its tile shows the approval; a request the
    /// registry forgot is forgotten.
    #[test]
    fn a_fresh_prompt_is_its_request_s_view_after_the_one_that_closed() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &first, LOCAL, at("2026-12-09T12:26:00Z"), t0);
        assert_eq!(r.ui_updates(wall(), as_lease(None)).len(), 1);
        r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        let ended = r.ui_updates(wall(), as_lease(None));
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].view.state, RequestState::Canceled);
        assert_eq!(ended[0].view.attempt, Some(AttemptState::Canceled));
        assert!(r.ui_updates(wall(), as_lease(None)).is_empty(), "once");
        let approved = decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T12:48:00Z"));
        assert!(approve(&mut r, &approved, at("2026-12-09T12:43:48Z")).is_some());
        let fresh = r.begin(hello("i2", 5151, 2), t0, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &fresh);
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        assert!(r
            .redeem(
                &fresh,
                &digest,
                Duration::from_secs(105),
                t0,
                at("2026-12-09T12:43:50Z")
            )
            .is_some());
        assert!(
            r.ui_updates(wall(), as_lease(None)).is_empty(),
            "\"Checking with IT...\" is the tile's; the ended view stays the last sent"
        );
        r.set_show(
            &fresh,
            Show::Approved {
                approver: "Morgan".into(),
                minutes: 15,
                auto: false,
            },
        );
        let now = r.ui_updates(wall(), as_lease(None));
        assert_eq!(now.len(), 1);
        assert_eq!(now[0].view.state, RequestState::Approved);
        assert_eq!(now[0].view.correlation_id, fresh, "the live attempt's view");
        // The fresh prompt closes too: the approval it did not use is the request's view again (W5E-L1).
        r.end(&fresh, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        let kept = r.ui_updates(wall(), as_lease(None));
        assert_eq!(kept.len(), 1);
        assert_eq!(
            (kept[0].view.state, kept[0].view.next_action),
            (RequestState::Approved, Some(NextAction::RestartProgram))
        );
        // Both attempts are forgotten and the approval lapses: its lapse is sent once (W5F-N3), and then nothing is
        // remembered of what was sent.
        r.prune(t0 + KEEP_ENDED + Duration::from_secs(1));
        let lapsed = at("2026-12-09T12:49:00Z");
        let end = r.ui_updates(lapsed, as_lease(None));
        assert_eq!(end.len(), 1);
        assert_eq!(
            (end[0].view.state, end[0].view.reason_code, end[0].view.next_action),
            (RequestState::Expired, Some(ReasonCode::ApprovalExpired), None)
        );
        assert!(r.ui_updates(lapsed, as_lease(None)).is_empty());
        assert!(r.ui_sent.is_empty() && r.kept_shown.is_empty());
    }

    /// Fable's W5E-L1: an approved prompt closes and its prepared lease is abandoned; the server sends the decision
    /// again (`native_retry`). The abandoned lease's closure and disposal never send the end again, and from the
    /// approval on, the list, `request_updated` and the lease's events all show the kept approval ("start the program
    /// again") while it is usable.
    #[test]
    fn an_abandoned_lease_never_shows_canceled_over_a_usable_approval() {
        use kajigger_jit_common::states::LeaseState as L;
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, at("2026-12-09T12:40:00Z"), t0);
        r.get_mut(&a).unwrap().lease_id = Some("lease-1".into());
        r.set_show(
            &a,
            Show::Approved {
                approver: "Morgan".into(),
                minutes: 15,
                auto: false,
            },
        );
        let t = at("2026-12-09T12:41:00Z");
        assert_eq!(
            r.ui_updates(t, as_lease(Some(L::Starting)))[0].view.state,
            RequestState::Approved
        );
        // The prompt closes: its end is sent once, without the lease prepared for it.
        r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        let ended = r.ui_updates(t, as_lease(Some(L::Closing)));
        assert_eq!(ended.len(), 1);
        assert_eq!(
            (ended[0].view.state, ended[0].view.lease_id.as_deref()),
            (RequestState::Canceled, None)
        );
        assert!(
            r.ui_updates(t, as_lease(Some(L::AccessClosed))).is_empty(),
            "the lease's closure sends nothing"
        );
        assert!(r.views(USER, LOGON, t).is_empty(), "an ended prompt is not listed");
        // The decision comes again: the kept approval is the request's view, everywhere, while it is usable.
        let approved = decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T12:55:00Z"));
        assert!(
            approve(&mut r, &approved, at("2026-12-09T12:42:00Z")).is_some(),
            "native_retry"
        );
        let t = at("2026-12-09T12:43:00Z");
        let kept = r.ui_updates(t, as_lease(Some(L::AccessClosed)));
        assert_eq!(kept.len(), 1);
        let shown = (RequestState::Approved, Some(NextAction::RestartProgram));
        assert_eq!((kept[0].view.state, kept[0].view.next_action), shown);
        assert_eq!((kept[0].session_id, kept[0].sid.as_str()), (2, USER));
        for l in [L::Closing, L::AccessClosed, L::ClosureUnverified] {
            assert!(
                r.ui_updates(t, as_lease(Some(l))).is_empty(),
                "{l:?}: never canceled again"
            );
        }
        let lease = r.view_for_lease("lease-1", t).unwrap();
        assert_eq!(
            (lease.state, lease.next_action, lease.lease_id),
            (shown.0, shown.1, None)
        );
        let listed = r.views(USER, LOGON, t);
        assert_eq!(listed.len(), 1);
        assert_eq!(
            serde_json::to_value(&listed[0]).unwrap(),
            serde_json::to_value(&kept[0].view).unwrap()
        );
        // Once it lapses, its lapse is what the request shows (W5F-N3), not the prompt's "canceled", still without the
        // lease: in the events, the lease's events, and once only.
        let lapsed = at("2026-12-09T12:56:00Z");
        let after = r.ui_updates(lapsed, as_lease(Some(L::AccessClosed)));
        let expired = (
            RequestState::Expired,
            Some(ReasonCode::ApprovalExpired),
            Some(DecisionState::Expired),
            None,
            None,
        );
        let shown = |v: &RequestView| (v.state, v.reason_code, v.decision, v.next_action, v.lease_id.clone());
        assert_eq!(after.len(), 1);
        assert_eq!(shown(&after[0].view), expired);
        assert_eq!(shown(&r.view_for_lease("lease-1", lapsed).unwrap()), expired);
        assert!(r.ui_updates(lapsed, as_lease(Some(L::AccessClosed))).is_empty());
        assert!(r.views(USER, LOGON, lapsed).is_empty());
        // The prompt is forgotten: nothing more is sent, and nothing is shown.
        let later = at("2026-12-09T13:30:00Z");
        r.prune(t0 + Duration::from_secs(3600));
        assert!(r.ui_updates(later, as_lease(Some(L::AccessClosed))).is_empty());
        assert!(r.kept_shown.is_empty());
    }

    /// Fable's W5G-L1: a fresh prompt takes a kept approval and ends before its grant arrives; the server's `reserved`
    /// frame for that grant comes after. The approval is still the request's: no lapse and no prompt's end is shown,
    /// only its decision moves, and it is `redeemable` again once the late grant is voided.
    #[test]
    fn a_reserved_approval_is_not_a_lapse() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, at("2026-12-09T12:40:00Z"), t0);
        r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        let until = Some("2026-12-09T12:55:00Z");
        let _ = r.decision(&decision(LOCAL, DecisionState::Redeemable, until), wall());
        let shown = |u: Vec<RequestUpdate>| {
            u.into_iter()
                .map(|u| (u.view.state, u.view.reason_code, u.view.decision, u.view.next_action))
                .collect::<Vec<_>>()
        };
        let kept = |d| (RequestState::Approved, None, Some(d), Some(NextAction::RestartProgram));
        assert_eq!(shown(r.ui_updates(wall(), |_| true)), [kept(DecisionState::Redeemable)]);
        // The user starts the program again: the fresh prompt takes the approval, then ends before its grant.
        let fresh = r.begin(hello("i2", 5151, 2), t0, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &fresh);
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        assert!(r
            .redeem(&fresh, &digest, Duration::from_secs(105), t0, wall())
            .is_some());
        r.end(&fresh, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        assert!(
            r.ui_updates(wall(), |_| true).is_empty(),
            "the kept approval is the view again"
        );
        // The server reserved the slot for the grant it issued meanwhile: no `expired`, no `canceled`.
        let _ = r.decision(&decision(LOCAL, DecisionState::Reserved, until), wall());
        assert_eq!(shown(r.ui_updates(wall(), |_| true)), [kept(DecisionState::Reserved)]);
        assert_eq!(r.views(USER, LOGON, wall()).len(), 1, "still listed");
        // The broker voids the late grant; the server sends `redeemable` again.
        let _ = r.decision(&decision(LOCAL, DecisionState::Redeemable, until), wall());
        assert_eq!(shown(r.ui_updates(wall(), |_| true)), [kept(DecisionState::Redeemable)]);
        // A reservation past `redeem_until` is over: the approval expired.
        let _ = r.decision(&decision(LOCAL, DecisionState::Reserved, until), wall());
        let late = at("2026-12-09T12:56:00Z");
        assert_eq!(
            shown(r.ui_updates(late, |_| true)),
            [(
                RequestState::Expired,
                Some(ReasonCode::ApprovalExpired),
                Some(DecisionState::Expired),
                None
            )]
        );
    }

    /// Fable's W5F-N3: a kept approval that lapses sends its lapse whether or not the prompt that asked is still
    /// remembered, as the server ended it: expired, revoked, or used by another prompt.
    #[test]
    fn a_lapsed_approval_is_sent_without_the_prompt_that_asked() {
        for (frame, end) in [
            (None, (RequestState::Expired, Some(ReasonCode::ApprovalExpired))),
            (
                Some(DecisionState::Expired),
                (RequestState::Expired, Some(ReasonCode::ApprovalExpired)),
            ),
            (Some(DecisionState::Revoked), (RequestState::Revoked, None)),
            (Some(DecisionState::Spent), (RequestState::Superseded, None)),
        ] {
            let mut r = Registry::default();
            let mut id = ids();
            let t0 = Instant::now();
            let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
            send(&mut r, &a, LOCAL, at("2026-12-09T12:40:00Z"), t0);
            r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
            let _ = r.decision(
                &decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T12:55:00Z")),
                wall(),
            );
            let kept = r.ui_updates(wall(), |_| true);
            assert_eq!(kept.len(), 1);
            assert_eq!(kept[0].view.next_action, Some(NextAction::RestartProgram));
            // The prompt that asked is forgotten before the approval lapses.
            r.prune(t0 + Duration::from_secs(3600));
            assert!(r.attempts.is_empty());
            assert!(r.ui_updates(wall(), |_| true).is_empty());
            let now = match frame {
                None => at("2026-12-09T12:56:00Z"),
                Some(state) => {
                    let _ = r.decision(&decision(LOCAL, state, Some("2026-12-09T12:55:00Z")), wall());
                    wall()
                }
            };
            let after = r.ui_updates(now, |_| true);
            assert_eq!(after.len(), 1, "{frame:?}");
            let v = &after[0].view;
            assert_eq!((v.state, v.reason_code), end, "{frame:?}");
            assert_eq!((v.next_action, v.request_id.as_str()), (None, LOCAL));
            assert!(r.ui_updates(now, |_| true).is_empty(), "sent once");
            assert!(r.views(USER, LOGON, now).is_empty());
            assert!(r.kept_shown.is_empty());
        }
    }

    /// Fable's W5E-N3: a released attempt whose lease closed unverified is kept past `KEEP_ENDED` until a later pass
    /// verifies the closure; that change is sent, and the attempt is forgotten `KEEP_ENDED` after it.
    #[test]
    fn a_closure_verified_late_is_still_sent() {
        use kajigger_jit_common::states::LeaseState as L;
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, at("2026-12-09T12:40:00Z"), t0);
        r.get_mut(&a).unwrap().lease_id = Some("lease-1".into());
        r.get_mut(&a).unwrap().state = AttemptState::Released;
        r.set_show(&a, Show::Released);
        assert!(r.lease_closed("lease-1", false, t0));
        assert!(!r.get(&a).unwrap().is_live());
        assert_eq!(
            r.ui_updates(wall(), as_lease(Some(L::ClosureUnverified)))[0].view.state,
            RequestState::ClosureUnverified
        );
        assert!(
            !r.lease_closed("lease-1", false, t0 + Duration::from_secs(60)),
            "still unverified"
        );
        let late = t0 + KEEP_ENDED + Duration::from_secs(60);
        r.prune(late);
        assert!(r.get(&a).is_some(), "kept while its closure waits");
        assert!(r.lease_closed("lease-1", true, late));
        assert!(!r.lease_closed("lease-1", true, late), "once");
        assert_eq!(
            r.ui_updates(wall(), as_lease(Some(L::AccessClosed)))[0].view.state,
            RequestState::AccessClosed
        );
        r.prune(late + KEEP_ENDED - Duration::from_secs(1));
        assert!(r.get(&a).is_some());
        r.prune(late + KEEP_ENDED + Duration::from_secs(1));
        assert!(r.get(&a).is_none());
    }

    /// Request 1f127724 (2026-12-08 21:29): an approval whose prompt closed and that nobody used ends with its expiry;
    /// the expiry is the native route's, not an unknown request's.
    #[test]
    fn an_unused_kept_approval_ends_with_its_expiry() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, at("2026-12-08T21:20:00Z"), t0);
        r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        let approved = decision(LOCAL, DecisionState::Redeemable, Some("2026-12-08T21:29:00Z"));
        assert!(approve(&mut r, &approved, at("2026-12-08T21:24:00Z")).is_some());
        let expired = decision(LOCAL, DecisionState::Expired, Some("2026-12-08T21:29:00Z"));
        assert!(matches!(
            r.decision(&expired, at("2026-12-08T21:29:19Z")),
            DecisionRoute::Ended(ref ids) if ids.is_empty()
        ));
        assert!(r.kept(LOCAL).is_none());
        assert!(r.views(USER, LOGON, at("2026-12-08T21:29:20Z")).is_empty());
    }

    /// A decision for a local ID that no live attempt and no kept request has stays the core's, which ignores it.
    #[test]
    fn a_decision_for_an_unknown_request_is_still_left_to_the_core() {
        let mut r = Registry::default();
        let t = at("2026-12-09T01:19:37Z");
        for state in [
            DecisionState::Redeemable,
            DecisionState::Reserved,
            DecisionState::Expired,
        ] {
            assert!(matches!(
                r.decision(&decision(LOCAL, state, None), t),
                DecisionRoute::Unknown
            ));
        }
        // An attempt that never sent a request keeps nothing either.
        let mut id = ids();
        let a = r
            .begin(hello("i1", 4242, 1), Instant::now(), &mut id)
            .unwrap()
            .attempt_id;
        read_prompt(&mut r, &a);
        r.keep_request(&a, t + 1800, t);
        assert!(r.kept(LOCAL).is_none() && r.requests.is_empty());
        assert!(!r.request_state(LOCAL, "approved", None, t));
    }

    /// Contract 11.6's fresh checks: the same requester (SID, logon ID, session), the same class and digest, a
    /// redeemable decision before `redeem_until`, no live attempt on the request, never released; and only for an
    /// attempt that sent nothing and was not replaced.
    #[test]
    fn a_kept_approval_is_used_only_by_the_same_requester_class_and_digest() {
        let t_sent = at("2026-12-09T01:16:12Z");
        let t = at("2026-12-09T01:21:45Z");
        let budget = Duration::from_secs(105);
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        // A registry with the lab's kept approval and one fresh prompt, changed by `change`.
        let setup = |change: &dyn Fn(&mut Registry, &str)| {
            let mut r = Registry::default();
            let mut id = ids();
            let t0 = Instant::now();
            let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
            send(&mut r, &first, LOCAL, t_sent, t0);
            r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
            r.decision(
                &decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z")),
                at("2026-12-09T01:19:37Z"),
            );
            let fresh = r.begin(hello("i2", 5151, 2), t0, &mut id).unwrap().attempt_id;
            read_prompt(&mut r, &fresh);
            change(&mut r, &fresh);
            (r, fresh)
        };
        let uses = |change: &dyn Fn(&mut Registry, &str), digest: &str, t: i64| {
            let (mut r, fresh) = setup(change);
            r.redeem(&fresh, digest, budget, Instant::now(), t).is_some()
        };
        let nothing = |_: &mut Registry, _: &str| {};
        assert!(uses(&nothing, &digest, t), "the same requester, class and digest");
        assert!(
            uses(
                &|r, a| {
                    r.set_show(a, Show::AskReason { auto: false });
                },
                &digest,
                t
            ),
            "a prompt already at the Reason form"
        );
        assert!(
            uses(
                &|r, a| r.get_mut(a).unwrap().requester.sid = USER.to_lowercase(),
                &digest,
                t
            ),
            "SIDs compare without case"
        );
        assert!(!uses(
            &|r, a| r.get_mut(a).unwrap().requester.logon_id = "0x0000000000a1b2c4".into(),
            &digest,
            t
        ));
        assert!(!uses(
            &|r, a| r.get_mut(a).unwrap().requester.sid = "S-1-5-21-1-2-3-1002".into(),
            &digest,
            t
        ));
        assert!(!uses(
            &|r, a| {
                let x = r.get_mut(a).unwrap();
                x.requester.session_id = 3;
                x.facts.session_id = 3;
            },
            &digest,
            t
        ));
        assert!(!uses(
            &|r, a| r.get_mut(a).unwrap().evidence_class = EvidenceClass::Unidentified,
            &digest,
            t
        ));
        // W5LA-N3: the server's join key, the class reason and the publisher marker, must match too.
        assert!(!uses(
            &|r, a| r.get_mut(a).unwrap().class_reason = Some(kajigger_jit_common::states::ClassReason::PathNotShown),
            &digest,
            t
        ));
        assert!(!uses(
            &|r, a| {
                if let Some(o) = r.get_mut(a).unwrap().observation.as_mut() {
                    o.publisher_verified = None;
                }
            },
            &digest,
            t
        ));
        let mut path_shown = cmd_observation();
        path_shown.path = Some(r"C:\Windows\System32\cmd.exe".into());
        assert!(!uses(&nothing, &lab_digest(&path_shown, EvidenceClass::Displayed), t));
        assert!(
            !uses(&nothing, &digest, at("2026-12-09T01:24:37Z")),
            "redeem_until passed"
        );
        assert!(!uses(
            &|r, _| {
                r.decision(
                    &decision(LOCAL, DecisionState::Reserved, Some("2026-12-09T01:24:37Z")),
                    at("2026-12-09T01:20:00Z"),
                );
            },
            &digest,
            t
        ));
        assert!(!uses(
            &|r, a| r.get_mut(a).unwrap().local_id = Some("another".into()),
            &digest,
            t
        ));
        assert!(!uses(
            &|r, a| r.get_mut(a).unwrap().replaced_by = Some("id-9".into()),
            &digest,
            t
        ));
        assert!(!uses(
            &|r, a| {
                r.end(a, AttemptState::Canceled, ReasonCode::PromptClosed, Instant::now());
            },
            &digest,
            t
        ));
        assert!(!uses(
            &|r, a| {
                r.set_show(a, Show::Denied(ReasonCode::PolicyDenied));
            },
            &digest,
            t
        ));
        assert!(!uses(
            &|r, _| r.requests.get_mut(LOCAL).unwrap().used = true,
            &digest,
            t
        ));
    }

    /// A release uses the approval: neither offered ("start again") nor matched again, even after the released attempt
    /// ends. Only the released request itself is listed, until it is forgotten (WS6 B3).
    #[test]
    fn a_released_request_is_never_matched_again() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &first, LOCAL, at("2026-12-09T01:16:12Z"), t0);
        r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        r.decision(
            &decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z")),
            at("2026-12-09T01:19:37Z"),
        );
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        let fresh = r.begin(hello("i2", 5151, 2), t0, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &fresh);
        let t = at("2026-12-09T01:21:45Z");
        assert!(r.redeem(&fresh, &digest, Duration::from_secs(105), t0, t).is_some());
        r.get_mut(&fresh).unwrap().state = AttemptState::Released;
        r.request_used(&fresh);
        r.end(&fresh, AttemptState::Released, ReasonCode::PromptClosed, t0);
        let again = r.begin(hello("i3", 6262, 3), t0, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &again);
        assert!(r.redeem(&again, &digest, Duration::from_secs(105), t0, t + 5).is_none());
        assert!(only_the_release_listed(&r, t + 5));
        // A resend of the decision tells no one: the request was used.
        assert!(approve(
            &mut r,
            &decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z")),
            t + 6
        )
        .is_none());
    }

    /// An approval that comes while the prompt waits goes to that attempt (no `native_retry`); once that prompt closes
    /// unreleased and the server frees the slot (it sends the decision again, redeemable), the user is told and a fresh
    /// prompt may use it.
    #[test]
    fn an_approval_while_the_prompt_waits_is_kept_for_a_fresh_prompt_after_it_closes() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &first, LOCAL, at("2026-12-09T01:16:12Z"), t0);
        let approved = decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:21:12Z"));
        assert!(approve(&mut r, &approved, at("2026-12-09T01:16:40Z")).is_none());
        assert!(r
            .views(USER, LOGON, at("2026-12-09T01:16:41Z"))
            .iter()
            .all(|v| v.next_action.is_none()));
        r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        assert!(approve(&mut r, &approved, at("2026-12-09T01:17:00Z")).is_some());
        let fresh = r.begin(hello("i2", 5151, 2), t0, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &fresh);
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        assert!(r
            .redeem(
                &fresh,
                &digest,
                Duration::from_secs(105),
                t0,
                at("2026-12-09T01:17:30Z")
            )
            .is_some());
    }

    /// A kept request lives for its pending lifetime (the server's `expires_at` once it says), then until
    /// `redeem_until`; a request that ends is forgotten; at most [`MAX_REQUESTS`] are kept.
    #[test]
    fn a_kept_request_lives_for_its_pending_lifetime_then_its_approval_window() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let t = at("2026-12-09T01:16:12Z");
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, t, t0);
        r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        assert_eq!(
            r.kept(LOCAL).unwrap().until,
            t + 1800,
            "pending_lifetime_s from the Yes"
        );
        assert!(r.request_state(LOCAL, "awaiting_approval", Some(t + 600), t + 1));
        assert_eq!(r.kept(LOCAL).unwrap().until, t + 600, "the server's expires_at");
        // The approval window replaces it, and a later expires_at does not move it.
        r.decision(
            &decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z")),
            t + 2,
        );
        assert_eq!(r.kept(LOCAL).unwrap().until, at("2026-12-09T01:24:37Z"));
        assert!(r.request_state(LOCAL, "approved", Some(t + 3600), t + 3));
        assert_eq!(r.kept(LOCAL).unwrap().until, at("2026-12-09T01:24:37Z"));
        // Past it nothing lists or matches it; the server's late frames are still the native route's for a while.
        let lapsed = at("2026-12-09T01:24:37Z");
        assert!(r.views(USER, LOGON, lapsed).is_empty());
        assert!(r.request_state(LOCAL, "approved", None, lapsed + LATE_FRAMES_S - 1));
        assert!(!r.request_state(LOCAL, "approved", None, lapsed + LATE_FRAMES_S));
        assert!(r.kept(LOCAL).is_none());
        // A request the server ended is forgotten at once.
        let b = r.begin(hello("i2", 5151, 2), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &b, "L2", t, t0);
        r.end(&b, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        assert!(r.request_state("L2", "denied", None, t + 5), "the native route's frame");
        assert!(r.kept("L2").is_none());
        // Bounded: the soonest to lapse goes first.
        for i in 0..(MAX_REQUESTS as i64 + 3) {
            let x = r
                .begin(hello(&format!("c{i}"), 7000 + i as u32, 10 + i as u64), t0, &mut id)
                .unwrap()
                .attempt_id;
            send(&mut r, &x, &format!("L-{i}"), t + i, t0);
        }
        assert_eq!(r.requests.len(), MAX_REQUESTS);
        assert!(r.kept("L-0").is_none() && r.kept("L-2").is_none());
        assert!(r.kept(&format!("L-{}", MAX_REQUESTS as i64 + 2)).is_some());
    }

    /// The tray app lists a kept approval only to its own user and logon session, until `redeem_until`.
    #[test]
    fn a_kept_approval_is_listed_only_to_its_requester_until_it_lapses() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let a = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, at("2026-12-09T01:16:12Z"), t0);
        r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        let t = at("2026-12-09T01:20:00Z");
        assert!(r.views(USER, LOGON, t).is_empty(), "nothing to use before an approval");
        r.decision(
            &decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z")),
            at("2026-12-09T01:19:37Z"),
        );
        let v = r.views(USER, LOGON, t);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].decision, Some(DecisionState::Redeemable));
        assert_eq!(v[0].server_request_id, Some(4));
        assert_eq!(v[0].evidence_class, Some(EvidenceClass::Displayed));
        assert_eq!(v[0].route, Some(Route::NativeUac));
        assert!(r.views(USER, LOGON + 1, t).is_empty(), "another logon session");
        assert!(r.views("S-1-5-21-1-2-3-1002", LOGON, t).is_empty(), "another user");
        assert!(r.views(USER, LOGON, at("2026-12-09T01:24:37Z")).is_empty(), "lapsed");
    }

    // ---------------------------------------------------------------- Fable's review of bbab7b5 (W5LA)

    /// The server joined `local`'s ask to request 4 (`request_state` names it for every local ID).
    fn joined(r: &mut Registry, local: &str, t: i64) {
        r.request_seen(local, Some(4));
        assert!(r.request_state(local, "awaiting_approval", None, t));
    }

    /// W5LA-L1, Fable's probe: prompt 1 sent L1 and closed; prompt 2 sent L2, which the server joined to the same
    /// request, and waits; the approval comes for both local IDs. Nobody is told to start again while prompt 2 is
    /// being approved, the tray lists no second entry, a third prompt does not take L1 while prompt 2 is live, and
    /// once prompt 2 released, no prompt takes L1.
    #[test]
    fn two_local_ids_on_one_decision_are_one_request() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let t = at("2026-12-09T01:16:12Z");
        let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &first, "L1", t, t0);
        joined(&mut r, "L1", t);
        r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        let second = r.begin(hello("i2", 5151, 2), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &second, "L2", t + 120, t0);
        joined(&mut r, "L2", t + 120);
        // The approval, sent for L1 first: prompt 2 is on the same request, so no one is told to start again.
        let t1 = at("2026-12-09T01:19:37Z");
        let for_l1 = decision("L1", DecisionState::Redeemable, Some("2026-12-09T01:24:37Z"));
        assert!(
            approve(&mut r, &for_l1, t1).is_none(),
            "no native_retry while prompt 2 is approved"
        );
        let v = r.views(USER, LOGON, t1);
        assert!(
            v.iter().all(|v| v.next_action.is_none()),
            "no second, \"start again\" entry: {v:?}"
        );
        // Then for L2, which `flow::on_approved` hands to prompt 2.
        let for_l2 = decision("L2", DecisionState::Redeemable, Some("2026-12-09T01:24:37Z"));
        assert!(approve(&mut r, &for_l2, t1).is_none());
        r.get_mut(&second).unwrap().decision = Some(NativeDecision {
            request_id: 4,
            decision_id: 3,
            slot_id: SLOT.into(),
        });
        // A third prompt does not take L1 while prompt 2 is live on the decision.
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        let third = r.begin(hello("i3", 6262, 3), t0, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &third);
        assert!(r
            .redeem(&third, &digest, Duration::from_secs(105), t0, t1 + 10)
            .is_none());
        // Prompt 2 releases: every local ID of the decision is used.
        r.get_mut(&second).unwrap().state = AttemptState::Released;
        r.request_used(&second);
        assert!(r.kept("L1").unwrap().used && r.kept("L2").unwrap().used);
        r.end(&second, AttemptState::Released, ReasonCode::PromptClosed, t0);
        let fourth = r.begin(hello("i4", 7272, 4), t0, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &fourth);
        assert!(r
            .redeem(&fourth, &digest, Duration::from_secs(105), t0, t1 + 20)
            .is_none());
        assert!(only_the_release_listed(&r, t1 + 20));
        assert!(approve(&mut r, &for_l1, t1 + 21).is_none(), "a resend tells no one");
    }

    /// W5LA-L1: two local IDs of one decision whose prompts both closed are told once and listed once.
    #[test]
    fn two_closed_local_ids_of_one_decision_are_told_and_listed_once() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let t = at("2026-12-09T01:16:12Z");
        for (i, local) in ["L1", "L2"].into_iter().enumerate() {
            let a = r
                .begin(hello(&format!("i{i}"), 4242 + i as u32, i as u64), t0, &mut id)
                .unwrap()
                .attempt_id;
            send(&mut r, &a, local, t + i as i64, t0);
            joined(&mut r, local, t);
            r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        }
        let t1 = at("2026-12-09T01:19:37Z");
        let until = Some("2026-12-09T01:24:37Z");
        assert!(approve(&mut r, &decision("L1", DecisionState::Redeemable, until), t1).is_some());
        assert!(approve(&mut r, &decision("L2", DecisionState::Redeemable, until), t1).is_none());
        let v = r.views(USER, LOGON, t1);
        assert_eq!(v.len(), 1, "one entry per decision");
        assert_eq!(v[0].request_id, "L1");
    }

    /// W5LA-N4: a fresh prompt that used the approval and closed without a release: the server frees the slot and
    /// sends the decision again, and the requester is told again, once per closing.
    #[test]
    fn a_fresh_prompt_that_closed_unreleased_tells_the_requester_again() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &first, LOCAL, at("2026-12-09T01:16:12Z"), t0);
        r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        let approved = decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z"));
        let t1 = at("2026-12-09T01:19:37Z");
        assert!(approve(&mut r, &approved, t1).is_some());
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        let fresh = r.begin(hello("i2", 5151, 2), t0, &mut id).unwrap().attempt_id;
        read_prompt(&mut r, &fresh);
        assert!(r
            .redeem(&fresh, &digest, Duration::from_secs(105), t0, t1 + 60)
            .is_some());
        // The slot is held, then the prompt closes without a release.
        assert!(matches!(
            r.decision(
                &decision(LOCAL, DecisionState::Reserved, Some("2026-12-09T01:24:37Z")),
                t1 + 61
            ),
            DecisionRoute::Approved
        ));
        r.end(&fresh, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        assert!(approve(&mut r, &approved, t1 + 62).is_some(), "told again");
        assert!(approve(&mut r, &approved, t1 + 63).is_none(), "once per closing");
    }

    /// W5LA2-N1: a notice held back while the gate was closed is dropped if it is no longer due when the gate opens:
    /// a prompt took the approval, or it lapsed; and the decision's end forgets it.
    #[test]
    fn a_held_back_notice_goes_only_if_still_due() {
        let t1 = at("2026-12-09T01:19:37Z");
        let approved = decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z"));
        let held_back = || {
            let mut r = Registry::default();
            let mut id = ids();
            let t0 = Instant::now();
            let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
            send(&mut r, &first, LOCAL, at("2026-12-09T01:16:12Z"), t0);
            r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
            assert!(matches!(r.decision(&approved, t1), DecisionRoute::Approved));
            let next = r.after_approval(
                &approved,
                false,
                Duration::from_secs(105),
                t0,
                t1,
                super::super::prompt_digest,
            );
            assert!(next.retry.is_none() && r.has_held_back());
            (r, id)
        };
        // Lapsed.
        let (mut r, _) = held_back();
        assert!(r.held_back_retries(at("2026-12-09T01:24:37Z")).is_empty());
        // Taken by a fresh prompt.
        let (mut r, mut id) = held_back();
        let fresh = r
            .begin(hello("i2", 5151, 2), Instant::now(), &mut id)
            .unwrap()
            .attempt_id;
        read_prompt(&mut r, &fresh);
        let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
        assert!(r
            .redeem(&fresh, &digest, Duration::from_secs(105), Instant::now(), t1 + 5)
            .is_some());
        assert!(r.held_back_retries(t1 + 6).is_empty());
        // Ended.
        let (mut r, _) = held_back();
        let expired = decision(LOCAL, DecisionState::Expired, Some("2026-12-09T01:24:37Z"));
        assert!(matches!(r.decision(&expired, t1 + 7), DecisionRoute::Ended(_)));
        assert!(!r.has_held_back());
    }

    /// W5LA-N1: an approval with no `redeem_until` (the server always sends one) is never used, listed or told.
    #[test]
    fn an_approval_without_redeem_until_is_never_used() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &first, LOCAL, at("2026-12-09T01:16:12Z"), t0);
        r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        let t1 = at("2026-12-09T01:19:37Z");
        for (i, until) in [None, Some("not a time")].into_iter().enumerate() {
            assert!(approve(&mut r, &decision(LOCAL, DecisionState::Redeemable, until), t1).is_none());
            assert!(r.views(USER, LOGON, t1).is_empty());
            let fresh = r
                .begin(hello(&format!("f{i}"), 5151 + i as u32, 2 + i as u64), t0, &mut id)
                .unwrap()
                .attempt_id;
            read_prompt(&mut r, &fresh);
            let digest = lab_digest(&cmd_observation(), EvidenceClass::Displayed);
            assert!(r
                .redeem(&fresh, &digest, Duration::from_secs(105), t0, t1 + 1)
                .is_none());
            r.end(&fresh, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        }
    }

    /// W5LA-N2: beyond the cap, requests whose time passed go first, then pending ones; usable approvals are kept.
    #[test]
    fn the_cap_keeps_usable_approvals() {
        let mut r = Registry::default();
        let mut id = ids();
        let t0 = Instant::now();
        let t = at("2026-12-09T01:16:12Z");
        let a = r.begin(hello("a", 4242, 1), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &a, LOCAL, t, t0);
        r.end(&a, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
        approve(
            &mut r,
            &decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z")),
            t + 1,
        );
        // A request whose own time just passed (still in the late window).
        let b = r.begin(hello("b", 4343, 2), t0, &mut id).unwrap().attempt_id;
        send(&mut r, &b, "lapsed", t, t0);
        r.requests.get_mut("lapsed").unwrap().until = t + 2;
        for i in 0..MAX_REQUESTS as i64 {
            let x = r
                .begin(hello(&format!("c{i}"), 7000 + i as u32, 10 + i as u64), t0, &mut id)
                .unwrap()
                .attempt_id;
            send(&mut r, &x, &format!("L-{i}"), t + 3 + i, t0);
        }
        assert_eq!(r.requests.len(), MAX_REQUESTS);
        assert!(r.kept(LOCAL).is_some(), "the approval stays, though it lapses soonest");
        assert!(r.kept("lapsed").is_none(), "a request whose time passed goes first");
        assert!(r.kept("L-0").is_none(), "then the pending one that lapses soonest");
        assert!(r.kept(&format!("L-{}", MAX_REQUESTS as i64 - 1)).is_some());
    }

    /// W5LA-N5 and the seam: a prompt open at the Reason form uses a usable approval only while the gate is open (not
    /// halted, online); then no one is told, and the told mark stays free for a later notice.
    #[test]
    fn an_open_prompt_uses_an_approval_only_with_the_gate_open() {
        let setup = || {
            let mut r = Registry::default();
            let mut id = ids();
            let t0 = Instant::now();
            let first = r.begin(hello("i1", 4242, 1), t0, &mut id).unwrap().attempt_id;
            send(&mut r, &first, LOCAL, at("2026-12-09T01:16:12Z"), t0);
            r.end(&first, AttemptState::Canceled, ReasonCode::PromptClosed, t0);
            let open = r.begin(hello("i2", 5151, 2), t0, &mut id).unwrap().attempt_id;
            read_prompt(&mut r, &open);
            r.set_show(&open, Show::AskReason { auto: false });
            (r, open)
        };
        let approved = decision(LOCAL, DecisionState::Redeemable, Some("2026-12-09T01:24:37Z"));
        let t1 = at("2026-12-09T01:19:37Z");
        let budget = Duration::from_secs(105);
        // The gate is open: the open prompt uses it, and no one is told.
        let (mut r, open) = setup();
        assert!(matches!(r.decision(&approved, t1), DecisionRoute::Approved));
        let next = r.after_approval(&approved, true, budget, Instant::now(), t1, super::super::prompt_digest);
        let (used_by, used) = next.redeemed.expect("the open prompt uses it");
        assert_eq!((used_by.as_str(), used.local_id.as_str()), (open.as_str(), LOCAL));
        assert!(next.retry.is_none());
        assert_eq!(r.get(&open).unwrap().status().phase, TilePhase::Checking);
        // The prompt then closes unreleased: the next frame tells the requester.
        r.end(&open, AttemptState::Canceled, ReasonCode::PromptClosed, Instant::now());
        assert!(approve(&mut r, &approved, t1 + 30).is_some());
        // Halted or offline: the open prompt is not bound; it stays at the Reason form.
        let (mut r, open) = setup();
        assert!(matches!(r.decision(&approved, t1), DecisionRoute::Approved));
        let next = r.after_approval(
            &approved,
            false,
            budget,
            Instant::now(),
            t1,
            super::super::prompt_digest,
        );
        assert!(next.redeemed.is_none());
        assert!(r.get(&open).unwrap().local_id.is_none());
        // W5LA2-N1: with the gate closed no one is told yet either (the prompt would be refused as halted); the
        // notice waits, unmarked, and goes out once the gate opens, once.
        assert!(next.retry.is_none());
        assert!(r.has_held_back() && r.told.is_empty());
        r.end(&open, AttemptState::Canceled, ReasonCode::PromptClosed, Instant::now());
        let sent = r.held_back_retries(t1 + 10);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].view.request_id, LOCAL);
        assert!(!r.has_held_back() && r.held_back_retries(t1 + 11).is_empty());
        assert!(approve(&mut r, &approved, t1 + 12).is_none(), "told once");
        // Not usable (reserved): nothing at all.
        let (mut r, _) = setup();
        let reserved = decision(LOCAL, DecisionState::Reserved, Some("2026-12-09T01:24:37Z"));
        assert!(matches!(r.decision(&reserved, t1), DecisionRoute::Approved));
        let next = r.after_approval(&reserved, true, budget, Instant::now(), t1, super::super::prompt_digest);
        assert!(next.redeemed.is_none() && next.retry.is_none());
    }
}
