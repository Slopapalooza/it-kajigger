//! The broker service (`itkj-jit-broker.exe service broker`).
//!
//! Threads: one per pipe (UI, logon, agent) accepting connections, one per connection, a ticker (deadlines,
//! countdowns, outbox resend, state reports, clock checks), workers for evidence collection, launches, tasks, and
//! closures, one monitor per running job. All share [`Shared`]; the mutable model is `Shared::core` behind one
//! mutex, held only for short work (never across hashing, scanning, account creation, or process start).

pub mod model;

mod agent;
pub(crate) mod caps;
#[cfg(test)]
mod cross;
mod lease;
mod login;
mod native;
mod pipes;
mod runnow;
mod server;
mod sidlease;
mod techmode;
mod ui;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::Context;
use serde_json::{json, Value};

use kajigger_jit_common::consts;
use kajigger_jit_common::ui::{EventKind, ReasonCode, RequestState};

use crate::clock::{self, Now};
use crate::journal::{self, Journal, Rec};
use crate::keys::{self, BrokerFile, BrokerKey, KeyOrigin, Pins};
use crate::outbox::Outbox;
use crate::paths::Paths;
use crate::policy::{self, ActivePolicy};
use crate::store::{Store, SystemStore};
use crate::sys;
use crate::sys::service::{ServiceEvent, SessionReason};
use crate::wire::{up, KeyStatus};

use model::{Challenge, EventHub, Live, Request, TechMode};

/// Envelopes in flight beyond the first unacknowledged one.
pub const SEND_WINDOW: u64 = 64;

/// Facts about this machine, read once at start.
#[derive(Debug, Clone)]
pub struct Platform {
    pub os: sys::platform::OsInfo,
    pub is_vm: bool,
    pub computer_name: String,
    pub system32: std::path::PathBuf,
    pub program_files: std::path::PathBuf,
}

impl Platform {
    /// D18: temporary-account modes are refused on domain controllers.
    pub fn refuses_temp_accounts(&self) -> bool {
        self.os.product_type == sys::platform::ProductType::DomainController
    }
}

pub struct Core {
    pub journal: Journal,
    pub outbox: Outbox,
    pub pins: Option<Pins>,
    pub file: BrokerFile,
    pub policy: Option<ActivePolicy>,
    pub policy_status: String,
    pub online: bool,
    pub agent_connected: bool,
    pub rollback: bool,
    pub draining: bool,
    pub requests: BTreeMap<String, Request>,
    pub leases: BTreeMap<String, Live>,
    pub techmode: BTreeMap<u32, TechMode>,
    pub challenges: BTreeMap<String, Challenge>,
    pub events: EventHub,
    /// Request times per requester SID (rate limit).
    pub rate: HashMap<String, VecDeque<i64>>,
    /// Denied fingerprints and the wall time until which they are refused.
    pub cooldowns: HashMap<String, i64>,
    pub last_state_ms: u64,
    pub state_dirty: bool,
    pub next_conn_id: u64,
    /// What `state` says about the supervisor ([`supervisor_report`]), as of the last tick.
    pub supervisor: &'static str,
    /// Interrupt time since which this process has seen the supervisor not running (`None` while it runs).
    pub supervisor_down_since: Option<u64>,
    /// The next `seq` to send (envelopes below it in the window were handed to the agent).
    pub next_send: u64,
    /// Interrupt time of the last acknowledgement (or resend).
    pub last_ack_ms: u64,
    /// The control-file action already acted on.
    pub control_seen: Option<String>,
    /// Journal notes (from the supervisor and sweep) already reported.
    pub notes_reported: std::collections::HashSet<String>,
    /// Contract 2 (D23): the file handle each open attempt holds, denying writing and deleting, until its grant is
    /// consumed (the launch uses it) or the attempt ends.
    pub held: HashMap<String, crate::evidence::HeldArtifact>,
    /// The device's adapter names offered where policy lists `"*"` (read outside this lock, see
    /// `ui::refresh_device_adapters`), and the interrupt time of the last read.
    pub device_adapters: Vec<String>,
    pub device_adapters_ms: Option<u64>,
    /// Lease IDs waiting for a `no_record` answer (`lease::answer_no_record`), at most
    /// `lease::NO_RECORD_QUEUE`, and whether the one worker that answers them runs.
    pub no_record_queue: Vec<String>,
    pub no_record_worker: bool,
    /// Sessions whose UI was replaced after a `hello` with another version (`ui::replace_ui`), once each.
    pub ui_replaced: std::collections::HashSet<u32>,
    /// Interrupt time of the last hourly try at profile folders waiting for a restart
    /// (`lease::delete_profiles_at_restart`; the first try runs after the start).
    pub profiles_retry_ms: u64,
    /// Interrupt time of the last disposal pass (`lease::retry_disposal`, every 10 minutes).
    pub disposal_retry_ms: u64,
    /// Interrupt time since which the broker has had no connection to the server (`None` while online): a
    /// technician's lease begins closure after `presence_loss_close_s` of it (D30, J5).
    pub offline_since_ms: Option<u64>,
    /// The `retire` this process sent when `uninstall` asked (control action `retire`): at most one per uninstall,
    /// forgotten when its control file is gone (an uninstall that stopped before removing the broker).
    pub retire: Option<Retire>,
    /// Whether `register` went again on this server connection after a `key_status` `retired` this process did not
    /// ask for (contract 4.4). Reset when the link comes online.
    pub reregistered: bool,
    /// Whether `register` went again on this server connection after a changed key was accepted (CN1, W3T3-N1).
    /// Reset when the link comes online.
    pub approval_registered: bool,
    /// The capability report of the last `register` (`server::report_changes` sends another once it differs). `None`
    /// until one was stored for sending.
    pub reported: Option<Value>,
    /// Request revokes that came while their request was starting: local request ID to the revoke's reason
    /// (`lease::RequestRevoke`). The start refuses the request under the lock that would open its lease, or ends it
    /// as revoked. No time limit: an entry stands while its request starts (`lease::remember_revoked_start`).
    pub revoked_starts: HashMap<String, String>,
}

/// The `retire` envelope this process sent (contract 4.1, 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retire {
    pub seq: u64,
    /// The server answered `key_status` `retired` after it was sent (it does so before the `ack`).
    pub retired: bool,
    /// `retired.json` was written for it.
    pub answered: bool,
}

impl Retire {
    /// Whether an `ack` of `acked` answers this `retire` now (pure): it covers the envelope, names nothing past
    /// the newest envelope (`last_seq`, as the outbox ignores such an ack), and no answer was written yet.
    pub fn answered_by(&self, acked: u64, last_seq: u64) -> bool {
        !self.answered && acked >= self.seq && acked <= last_seq
    }
}

/// Why the broker key may not be retired now (pure), or `None` when it may: the journal must hold no open lease,
/// no profile folder waiting for a restart, and no closure the server was not told about (contract 4.1, 4.3).
pub fn retire_refusal(open_leases: usize, profiles_waiting: usize, unreported_closures: usize) -> Option<String> {
    let mut why = Vec::new();
    if open_leases > 0 {
        why.push(format!("{open_leases} lease(s) are still open"));
    }
    if profiles_waiting > 0 {
        why.push(format!("{profiles_waiting} profile folder(s) wait for a restart"));
    }
    if unreported_closures > 0 {
        why.push(format!(
            "{unreported_closures} closure(s) were not reported to the server"
        ));
    }
    (!why.is_empty()).then(|| why.join(", "))
}

/// Whether a `key_status` of `state` makes the broker send `register` again (pure, contract 4.4): only `retired`,
/// only when this process did not send `retire` itself (an uninstall kept the data folder and the module was
/// installed again), and once per server connection, so a server that keeps answering `retired` is not asked in a
/// loop.
pub fn reregister_after(state: KeyStatus, retire_sent: bool, reregistered: bool) -> bool {
    state == KeyStatus::Retired && !retire_sent && !reregistered
}

/// Whether a change of the key status from `before` to `now` makes the broker send `register` again (pure, CN1):
/// only when a changed key the server held (`changed_pending`) is accepted. The server keeps only the contract
/// version from a held key's `register`, so without this its record describes the old installation (capability
/// report, version, OS, pins) until the broker's next start. Once per acceptance: the status is stored, and an
/// `approved` that changes nothing changes nothing here. And once per server connection (`registered`, W3T3-N1), the
/// same bound as `retired`: `key_status` is not signed, so frames alternating `changed_pending` and `approved` get one
/// `register` per connection, not one per pair.
pub fn register_on_approval(before: KeyStatus, now: KeyStatus, registered: bool) -> bool {
    before == KeyStatus::ChangedPending && now == KeyStatus::Approved && !registered
}

/// Whether the broker sends `register` again because its capability report is `now` and the last one sent was `sent`
/// (pure, D26). Only while `online`: a change seen offline is still a change at the first look after the link is back,
/// so the outbox does not collect reports nobody needs. Never for a key the server retired or revoked, or once this
/// process sent `retire`: a `register` returns a retired record to `approved` (contract 4.3).
pub fn register_on_report(
    sent: Option<&Value>,
    now: &Value,
    status: KeyStatus,
    retire_sent: bool,
    online: bool,
) -> bool {
    online && !retire_sent && !matches!(status, KeyStatus::Retired | KeyStatus::Revoked) && sent != Some(now)
}

/// The contents of `retired.json` (contract 4.1).
pub fn retired_json(seq: u64, accepted: bool) -> Vec<u8> {
    json!({"seq": seq, "accepted": accepted}).to_string().into_bytes()
}

impl Core {
    pub fn key_approved(&self) -> bool {
        self.file.key_status == KeyStatus::Approved
    }

    pub fn halted(&self) -> bool {
        self.journal.state().control_halt || self.policy.as_ref().is_some_and(|p| p.policy.halt)
    }

    /// Why no new privileged work may start right now, if anything stops it (design 16.3).
    pub fn work_blocked(&self) -> Option<(ReasonCode, &'static str)> {
        self.blocked(false)
    }

    /// Like `work_blocked`, for unlocking a technician's own live session: an update drain does not stop it. The
    /// drain waits for that same lease to end, so refusing the unlock would lock the technician out of the session
    /// the update is waiting on. Nothing new starts: the account, session, and deadline stay as they are.
    pub fn unlock_blocked(&self) -> Option<(ReasonCode, &'static str)> {
        self.blocked(true)
    }

    fn blocked(&self, unlock: bool) -> Option<(ReasonCode, &'static str)> {
        if !self.journal.healthy() {
            return Some((
                ReasonCode::JournalUnavailable,
                "Administrator access is unavailable: the broker cannot record its work.",
            ));
        }
        if self.journal.state().rebuilt_this_boot() {
            return Some((
                ReasonCode::JournalUnavailable,
                "Administrator access is unavailable until this device restarts: the broker's records were damaged.",
            ));
        }
        if self.outbox.is_full() {
            return Some((
                ReasonCode::JournalUnavailable,
                "Administrator access is unavailable until this device reconnects.",
            ));
        }
        if self.draining && !unlock {
            return Some((
                ReasonCode::EnforcementUnavailable,
                "Administrator access is being updated. Try again in a few minutes.",
            ));
        }
        if self.halted() {
            return Some((
                ReasonCode::Halted,
                "Administrator access is paused on this device by your IT provider.",
            ));
        }
        if self.file.key_status == KeyStatus::Revoked {
            return Some((
                ReasonCode::PolicyDenied,
                "This device is not trusted for administrator access.",
            ));
        }
        None
    }

    /// A request's view with the deadline of its running lease, if any (so a listing never blanks a countdown).
    pub fn request_view(&self, r: &Request) -> kajigger_jit_common::ui::RequestView {
        let mut v = r.view();
        if let Some(l) = self.leases.get(&r.lease_id).filter(|l| l.is_live()) {
            v.deadline = Some(l.deadline.wall_text());
            v.lease_id = Some(l.lease_id.clone());
        }
        if !r.lease_id.is_empty() {
            self.lease_fields(&r.lease_id, &mut v);
        }
        v
    }

    /// The contract 2 lease fields of a view (section 3.1): the lease state (live, or as the journal closed it), its
    /// disposal once access is closed, and for a native lease the credential exchange and the workload. Only the
    /// workload `ended` lets the UI say the program finished; `no_process` means completion is unknown.
    pub(crate) fn lease_fields(&self, lease_id: &str, v: &mut kajigger_jit_common::ui::RequestView) {
        use kajigger_jit_common::states::LeaseState as V;
        let journaled = self.journal.state().leases.get(lease_id);
        v.lease_state = match (self.leases.get(lease_id), journaled.and_then(|j| j.closed)) {
            (Some(l), _) => Some(l.state.v2()),
            (None, Some(true)) => Some(V::AccessClosed),
            (None, Some(false)) => Some(V::ClosureUnverified),
            (None, None) => v.lease_state,
        };
        let Some(j) = journaled else { return };
        if j.closed.is_some() {
            v.disposal = Some(j.disposal_state(sys::time::now().wall));
        }
        if let Some(x) = &j.exchange {
            v.exchange = Some(x.state);
            v.workload = Some(x.workload);
        }
    }

    /// A native request's view as its UI is shown it (WS6 B1, B3): the lease fields, and for a released request its
    /// lease's state and running deadline ([`native::attempts::released_as_lease`]). False for a view no longer shown.
    pub(crate) fn native_fields(&self, v: &mut kajigger_jit_common::ui::RequestView) -> bool {
        let Some(lease_id) = v.lease_id.clone() else {
            return true;
        };
        self.lease_fields(&lease_id, v);
        let deadline = self
            .leases
            .get(&lease_id)
            .filter(|l| l.is_live())
            .map(|l| l.deadline.wall_text());
        native::attempts::released_as_lease(v, deadline)
    }

    /// The view of a lease for its UI: its request's view (for a native lease, from the native registry, WS6 B1), or,
    /// for a QR sign-in lease, a request of kind `login` shown in the temporary account's own session. The native
    /// registry's lock is taken after the core's, as the lock order allows.
    pub fn lease_view(&self, lease_id: &str) -> Option<kajigger_jit_common::ui::RequestView> {
        let l = self.leases.get(lease_id)?;
        if l.kind == crate::journal::LeaseKind::Native {
            let mut v = native::view_for_lease(lease_id)?;
            return self.native_fields(&mut v).then_some(v);
        }
        if l.kind != crate::journal::LeaseKind::Login {
            let r = l.local_id.as_ref().and_then(|id| self.requests.get(id))?;
            let mut v = self.request_view(r);
            v.deadline = Some(l.deadline.wall_text());
            self.lease_fields(lease_id, &mut v);
            return Some(v);
        }
        use kajigger_jit_common::ui::{RequestKind, RequestState, RequestView};
        let state = match l.state {
            model::LeaseState::Starting => RequestState::Starting,
            model::LeaseState::Active => RequestState::Active,
            model::LeaseState::Closing => RequestState::Closing,
            model::LeaseState::AccessClosed => RequestState::AccessClosed,
            model::LeaseState::ClosureUnverified => RequestState::ClosureUnverified,
        };
        let mut v = RequestView {
            request_id: l.lease_id.clone(),
            server_request_id: None,
            kind: RequestKind::Login,
            display_name: "Temporary technician access".into(),
            path: String::new(),
            state,
            user_message: l
                .technician
                .as_ref()
                .map(|t| format!("Signed in by {}", crate::util::clean_text_max(&t.name, 100))),
            reason_code: None,
            attempts: 1,
            created_at: l.opened.wall_text(),
            expires_at: None,
            lease_id: Some(l.lease_id.clone()),
            deadline: l.is_live().then(|| l.deadline.wall_text()),
            correlation_id: l.lease_id.clone(),
            cooldown_until: None,
            route: Some(kajigger_jit_common::states::Route::TechnicianLogin),
            approval_expires_at: None,
            next_action: None,
            decision: None,
            attempt: None,
            lease_state: None,
            disposal: None,
            exchange: None,
            evidence_class: None,
            workload: None,
        };
        self.lease_fields(lease_id, &mut v);
        Some(v)
    }

    /// SIDs of the module's own temporary accounts that may still exist.
    pub fn temp_account_sids(&self) -> Vec<String> {
        let mut sids: Vec<String> = self.leases.values().filter_map(|l| l.account_sid.clone()).collect();
        sids.extend(self.journal.state().open_leases().filter_map(|l| l.account_sid.clone()));
        sids
    }
}

pub struct Shared {
    pub core: Mutex<Core>,
    /// Signaled whenever UI events, challenges, or requests change.
    pub changed: Condvar,
    pub paths: Paths,
    pub store: SystemStore,
    pub key: BrokerKey,
    pub platform: Platform,
    pub stop: AtomicBool,
    /// The process-creation watch of the native route: live until the deadline its thread last renewed, and the epoch
    /// of that life (W3V2-M2, WS5 delta review D1 and D6). Not live at start: until WS5b's watch renews it, `prepare`
    /// and `release` refuse every native lease.
    pub process_watch: Mutex<sidlease::WatchLiveness>,
    /// The wall clock watched against the interrupt clock (decision 77): a change makes wall-clock comparisons of a
    /// native lease's processes untold for [`sidlease::CLOCK_WINDOW`].
    pub clock_watch: Mutex<crate::clock::ClockWatch>,
    /// Frames for the agent connection's writer, when one is connected.
    pub agent_tx: Mutex<Option<std::sync::mpsc::SyncSender<Value>>>,
    pub pipe_stoppers: Mutex<Vec<sys::pipe::PipeStopper>>,
}

impl Shared {
    pub fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn now(&self) -> Now {
        sys::time::now()
    }

    /// The state of a route on this device (D26), as the capability report says (WS4's `caps`, the bundle's
    /// `route_overrides` included); the native route from fresh facts, since it is asked for each attempt. Routes that
    /// need a temporary account are `unsupported` where this platform refuses temporary accounts (D18), whatever the
    /// report says.
    pub fn route_state(&self, route: kajigger_jit_common::states::Route) -> kajigger_jit_common::states::RouteState {
        use kajigger_jit_common::states::{Route, RouteState};
        if route != Route::FixedTask && self.platform.refuses_temp_accounts() {
            return RouteState::Unsupported;
        }
        let routes = || caps::capabilities().routes;
        match route {
            Route::NativeUac => caps::native_uac_state(),
            Route::FixedTask => routes().fixed_task.state,
            Route::ManagedLaunch => routes().managed_launch.state,
            Route::TechnicianLogin => routes().technician_login.state,
        }
    }

    /// The build text the capability report compares `route_overrides` with: `10.0.26200` when the update revision
    /// cannot be read (security review F13), never `10.0.26200.0`. The grant gate and [`Shared::route_off`] compare
    /// the same text, so one compare on one input gives one answer (verification nit 1 of d35b0ba).
    pub fn report_build(&self) -> String {
        caps::capabilities().os.build
    }

    /// Whether `route` is off on this device (D26, W3D-M1): not certified, or turned off by a `route_overrides` entry
    /// of the policy in force for this build. Every approval checks it, the broker's own automatic ones included.
    pub fn route_off(
        &self,
        policy: Option<&crate::policy::ActivePolicy>,
        route: kajigger_jit_common::states::Route,
    ) -> bool {
        self.route_state(route) != kajigger_jit_common::states::RouteState::Certified
            || self.policy_turns_off(policy, route)
    }

    /// Whether a `route_overrides` entry of the policy in force turns `route` off for this build (D26): the policy half
    /// of [`Shared::route_off`].
    pub fn policy_turns_off(
        &self,
        policy: Option<&crate::policy::ActivePolicy>,
        route: kajigger_jit_common::states::Route,
    ) -> bool {
        policy.is_some_and(|p| {
            crate::grant::route_overridden(
                crate::policy::overrides_in_force(&p.policy),
                route,
                &self.report_build(),
            )
        })
    }

    /// Stores and signs an envelope, then sends whatever the window allows. A failure to store it is logged; the
    /// caller's privileged work has already been journaled. Returns whether the envelope was stored as `kind` (not
    /// when storing failed, or when it was too large and an `event` saying so went instead).
    pub fn emit(&self, core: &mut Core, kind: &str, body: Value) -> bool {
        let now = self.now();
        let stored = match core.outbox.push(&self.key, &self.store, kind, body, &now) {
            Ok(_) => core.outbox.last_kind() == Some(kind),
            Err(e) => {
                log::error!("an envelope ({kind}) could not be stored: {e:#}");
                false
            }
        };
        self.pump(core);
        stored
    }

    /// Sends stored envelopes strictly in `seq` order while the link is up: from the next unsent one, at most
    /// [`SEND_WINDOW`] beyond the first unacknowledged. A full or failed send stops here; the next call continues from
    /// the first unsent envelope. Nothing goes out while the agent is offline.
    pub fn pump(&self, core: &mut Core) {
        if !(core.agent_connected && core.online) {
            return;
        }
        let Some(first) = core.outbox.first_pending() else {
            return;
        };
        let start = core.next_send.max(first);
        for (seq, env) in core.outbox.pending_range(start, first.saturating_add(SEND_WINDOW)) {
            if !self.send_to_agent(json!({"t": "up", "payload": env})) {
                break;
            }
            core.next_send = seq + 1;
        }
    }

    /// Starts sending again from the first unacknowledged envelope (reconnect, or no acknowledgement for a while).
    pub fn resend_all(&self, core: &mut Core) {
        core.next_send = 0;
        core.last_ack_ms = self.now().interrupt_ms;
        self.pump(core);
    }

    /// `false` when no agent is connected or its queue is full.
    pub fn send_to_agent(&self, frame: Value) -> bool {
        let tx = self.agent_tx.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match tx {
            Some(tx) => tx.try_send(frame).is_ok(),
            None => false,
        }
    }

    /// Reports an event to the server (`event` envelope).
    pub fn report_event(&self, core: &mut Core, category: &str, severity: &str, message: &str, data: Value) {
        self.report_event_stored(core, category, severity, message, data);
    }

    /// [`Shared::report_event`], returning whether the envelope was stored as such (see [`Shared::emit`]).
    pub fn report_event_stored(
        &self,
        core: &mut Core,
        category: &str,
        severity: &str,
        message: &str,
        data: Value,
    ) -> bool {
        log::info!("event {category} ({severity}): {message}");
        self.emit(
            core,
            up::EVENT,
            json!({"category": category, "severity": severity, "message": crate::util::clean_text(message), "data": data}),
        )
    }

    /// A UI event for one session, and wakes `wait_events`.
    pub fn ui_event(
        &self,
        core: &mut Core,
        session_id: u32,
        kind: EventKind,
        f: impl FnOnce(&mut kajigger_jit_common::ui::UiEvent),
    ) {
        self.ui_event_for(core, session_id, None, kind, f);
    }

    /// A UI event for one requester (SID and logon) in a session; others in that session never see it.
    pub fn ui_event_for(
        &self,
        core: &mut Core,
        session_id: u32,
        owner: Option<model::Owner>,
        kind: EventKind,
        f: impl FnOnce(&mut kajigger_jit_common::ui::UiEvent),
    ) {
        let wall = self.now().wall;
        core.events.push(session_id, owner, kind, wall, f);
        self.changed.notify_all();
    }

    /// Records a request's new state: UI event, server update.
    pub fn request_changed(&self, core: &mut Core, local_id: &str, report: bool) {
        let Some(r) = core.requests.get(local_id) else { return };
        let view = self_view(core, local_id);
        let session = r.requester.session_id;
        let body = json!({
            "local_id": r.local_id,
            "state": serde_json::to_value(r.state).unwrap_or(Value::Null),
            "reason_code": r.reason_code.map(|c| serde_json::to_value(c).unwrap_or(Value::Null)),
            "message": r.user_message,
            "attempts": r.attempts,
        });
        let reported = r.reported;
        let owner = Some(model::Owner::new(&r.requester.sid, Some(&r.requester.logon_id)));
        self.ui_event_for(core, session, owner, EventKind::RequestUpdated, |e| {
            e.request = Some(view)
        });
        if core
            .requests
            .get(local_id)
            .is_some_and(|r| r.kind == model::ReqKind::Techmode && r.state.is_terminal())
        {
            techmode::request_ended(self, core, local_id);
        }
        if report && reported {
            self.emit(core, up::REQUEST_UPDATE, body);
        }
    }

    /// Ends a request in a terminal state with a reason.
    pub fn finish_request(
        &self,
        core: &mut Core,
        local_id: &str,
        state: RequestState,
        code: Option<ReasonCode>,
        message: &str,
    ) {
        let mut staging = None;
        if let Some(r) = core.requests.get_mut(local_id) {
            r.state = state;
            r.reason_code = code;
            r.user_message = Some(message.to_string());
            r.authorization = None;
            staging = Some(r.lease_id.clone());
        }
        // Every terminal transition removes the request's staging copy, unless a live lease still runs from it (its
        // closure removes it).
        if let Some(lease_id) =
            staging.filter(|id| state.is_terminal() && !core.leases.get(id).is_some_and(|l| l.is_live()))
        {
            ui::remove_staging_later(self, &lease_id);
        }
        self.request_changed(core, local_id, true);
    }

    /// Whether the process-creation watch of the native route is live now (W3V2-M2, D1): its last renewed deadline lies
    /// ahead. Only its notice records a native lease's first process (`sidlease::on_first_process`), so without it the
    /// route refuses (`unsupported_route`) and the prompt falls back to the hand-off.
    pub fn process_watch_live(&self) -> bool {
        self.process_watch_epoch().is_some()
    }

    /// The epoch of the watch's current life, `None` when it is not live (D6): a lease released in one epoch takes a
    /// notice as its first process only while the epoch is the same ([`sidlease::watch_unbroken`]).
    pub fn process_watch_epoch(&self) -> Option<u64> {
        let mut w = self.process_watch.lock().unwrap_or_else(|e| e.into_inner());
        w.live_epoch(std::time::Instant::now())
    }

    /// WS5b's watch: live until `until` (D1). Called each time the watch proves it reads notices (a notice read, a
    /// canary back), with a deadline a little past the next proof due. A thread that dies or hangs stops renewing, and
    /// the watch lapses by itself; a lapse starts a new epoch.
    #[allow(dead_code)] // For WS5b's process-creation watch.
    pub fn renew_process_watch(&self, until: std::time::Instant) {
        let mut w = self.process_watch.lock().unwrap_or_else(|e| e.into_inner());
        w.renew(until, std::time::Instant::now());
    }

    /// Reads both clocks into the clock watch (decision 77) and returns the interrupt clock then (milliseconds) with
    /// what the watch knows. Called at each native lease's watcher round and at each creation notice.
    pub fn clock_reading(&self) -> (u64, crate::clock::ClockWatch) {
        let r = sys::time::precise_reading();
        let interrupt_ms = r.interrupt_ms();
        let mut w = self.clock_watch.lock().unwrap_or_else(|e| e.into_inner());
        if w.read(r) {
            log::warn!("the wall clock changed against the interrupt clock; process times near it are untold");
        }
        (interrupt_ms, w.clone())
    }

    /// For WS5b's canary (decision 77): whether the wall clock changed within [`sidlease::CLOCK_WINDOW`] before now,
    /// after a fresh reading. A canary whose notice cannot be tied to it by time while this holds may be telling a
    /// clock change, not a lost notice.
    #[allow(dead_code)] // For WS5b's process-creation watch.
    pub fn clock_changed_lately(&self) -> bool {
        let (now_ms, w) = self.clock_reading();
        w.changed_since(now_ms.saturating_sub(sidlease::clock_window_ms()))
    }

    /// WS5b's watch: not live from now (a read error, a stop), which starts a new epoch.
    #[allow(dead_code)] // For WS5b's process-creation watch.
    pub fn clear_process_watch(&self) {
        let mut w = self.process_watch.lock().unwrap_or_else(|e| e.into_inner());
        w.clear(std::time::Instant::now());
    }

    /// Whether the supervisor service runs and its heartbeat is fresh.
    pub fn supervisor_alive(&self) -> bool {
        let (state, _) = sys::service::query(consts::SUPERVISOR_SERVICE);
        if state != sys::service::SvcState::Running {
            return false;
        }
        heartbeat_fresh(&self.paths, &self.now())
    }
}

fn self_view(core: &Core, local_id: &str) -> kajigger_jit_common::ui::RequestView {
    core.request_view(&core.requests[local_id])
}

/// The supervisor writes `{boot_id, interrupt_ms}` every few seconds.
pub fn heartbeat_fresh(paths: &Paths, now: &Now) -> bool {
    let Ok(bytes) = std::fs::read(paths.supervisor_heartbeat()) else {
        return false;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    let same_boot = v.get("boot_id").and_then(Value::as_str) == Some(now.boot_id.as_str());
    let at = v.get("interrupt_ms").and_then(Value::as_u64).unwrap_or(0);
    same_boot && now.interrupt_ms.saturating_sub(at) < 30_000
}

/// The broker service body.
pub fn run(events: Receiver<ServiceEvent>) -> anyhow::Result<()> {
    let shared = Arc::new(start().context("starting the broker")?);
    log::info!("broker {} started", consts::BROKER_EXE);
    // Staging folders that exist now belong to an earlier broker; ones made after this point are this broker's.
    let earlier_staging: Vec<String> = std::fs::read_dir(&shared.paths.staging)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    runnow::reconcile_after_start(&shared);
    lease::reconcile_after_start(&shared, earlier_staging);
    for kind in [
        sys::pipe::PipeKind::Ui,
        sys::pipe::PipeKind::Logon,
        sys::pipe::PipeKind::Agent,
    ] {
        pipes::serve(&shared, kind)?;
    }
    // WS5 seam 6: the native route serves the elevation pipe only while it is certified (a watcher looks again every
    // minute). A failure to start it leaves the other routes running.
    if let Err(e) = native::start(&shared) {
        log::error!("the native route did not start: {e:#}");
    }
    {
        let s = shared.clone();
        std::thread::Builder::new()
            .name("ticker".into())
            .spawn(move || ticker(s))?;
        let s = shared.clone();
        std::thread::Builder::new()
            .name("idle-watch".into())
            .spawn(move || techmode::idle_watch(s))?;
    }
    // UI copies an update renamed aside are ended first: they hold the UI's single-instance lock.
    ui::end_old_uis(&shared);
    ui::start_ui_everywhere(&shared);
    for event in events {
        match event {
            ServiceEvent::Stop => break,
            ServiceEvent::Session { reason, session_id } => on_session(&shared, reason, session_id),
            ServiceEvent::Resume => {
                log::info!("resumed from sleep: checking deadlines");
                tick(&shared);
                techmode::resume_all(&shared);
            }
            ServiceEvent::Suspend => techmode::pause_all(&shared, "the device is going to sleep"),
            // Custom service controls do nothing: drain and end-all come only through the control file in the
            // private data folder (any interactive user could send a control if a service DACL were loosened).
            ServiceEvent::Custom(code) => log::warn!("a custom service control ({code}) was ignored"),
        }
    }
    // Stopping: the SCM sees STOP_PENDING with progress until every lease is closed.
    sys::service::report_stopping(1);
    let closing_done = Arc::new(AtomicBool::new(false));
    {
        let done = closing_done.clone();
        let _ = std::thread::Builder::new().name("stop-progress".into()).spawn(move || {
            let mut checkpoint = 2;
            while !done.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(2));
                if !done.load(Ordering::SeqCst) {
                    sys::service::report_stopping(checkpoint);
                    checkpoint += 1;
                }
            }
        });
    }
    shared.stop.store(true, Ordering::SeqCst);
    for s in shared.pipe_stoppers.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        s.stop();
    }
    // Leases end with the broker: their jobs are killed when the process exits (kill on close), and the supervisor
    // and the next broker start clean up the accounts. Close them properly while we still can.
    lease::close_all(&shared, "the broker is stopping", true);
    closing_done.store(true, Ordering::SeqCst);
    Ok(())
}

fn start() -> anyhow::Result<Shared> {
    let paths = Paths::system();
    for dir in paths.all_private_dirs() {
        sys::fs::ensure_private_dir(dir, sys::fs::SDDL_PRIVATE_DIR)
            .with_context(|| format!("preparing {}", dir.display()))?;
    }
    crate::logging::init(&paths.logs, "broker");
    // Nothing is read from a data folder a user could have written to (review finding 9).
    crate::trust::check_data(&paths).map_err(|e| anyhow::anyhow!("the data folder is not trusted: {e}"))?;
    for p in [
        "SeTcbPrivilege",
        "SeAssignPrimaryTokenPrivilege",
        "SeIncreaseQuotaPrivilege",
    ] {
        if let Err(e) = sys::token::enable_privilege(p) {
            log::warn!("{p} could not be enabled: {e}");
        }
    }
    // One broker at a time writes the journal.
    let writer_lock = sys::fs::lock_file(&paths.writer_lock(), true, false).context("another broker is running")?;
    std::mem::forget(writer_lock);
    // A control file left from an earlier update or uninstall does not apply to this start, nor does the answer to
    // an earlier broker's `retire`.
    let _ = std::fs::remove_file(paths.control_file());
    let _ = std::fs::remove_file(paths.retired_file());
    let now = sys::time::now();
    let store = SystemStore;
    let prior = journal::read_state(&paths.journal, true).ok();
    // Whether the last broker start on record was in another boot (grants of that boot are void). A read that lost
    // records proves a change only by naming another boot: one naming none may have lost this boot's (D3-01).
    let boot_changed = prior.as_ref().is_some_and(|r| {
        let last = r.state.last_boot.as_ref();
        if r.damaged > 0 || r.snapshot_lost {
            last.is_some_and(|b| *b != now.boot_id)
        } else {
            last.is_none_or(|b| *b != now.boot_id)
        }
    });
    let (mut journal, damaged) = {
        let _cleanup = sys::fs::lock_file(&paths.cleanup_lock(), true, true).context("the cleanup lock")?;
        Journal::open(&paths.journal, boot_changed, &now.boot_id).context("opening the journal")?
    };
    // Each lease step is dated to its own second (a fresh clock mark ahead of it when needed).
    journal.set_clock(sys::time::now);
    let rollback = journal
        .state()
        .clock
        .as_ref()
        .is_some_and(|m| clock::rolled_back(m, &now));
    journal
        .append(Rec::Boot {
            boot_id: now.boot_id.clone(),
            wall: now.wall,
            interrupt_ms: now.interrupt_ms,
            version: consts::BROKER_EXE.into(),
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if rollback {
        log::warn!("the wall clock moved backward since the last record; high-risk work waits for a new policy");
    }
    let (key, origin) = keys::load_or_create(&paths.key_file(), &store)?;
    let mut file = keys::load_state(&paths.state_file(), &store, &key.key_id);
    if origin != KeyOrigin::Loaded {
        file = BrokerFile::fresh(&key.key_id);
    }
    let pins = keys::load_pins(&paths.pins_file(), &store, &key.key_id);
    let outbox = Outbox::open(&paths.outbox, &key.key_id, &store)?;
    let platform = Platform {
        os: sys::platform::os_info(),
        is_vm: sys::platform::is_vm(),
        computer_name: sys::platform::computer_name(),
        system32: sys::fs::system_dir(),
        program_files: sys::fs::program_files_dir(),
    };
    // The stored policy is checked again: the pins and the journal's revision floor still apply.
    let mut policy = load_policy(&paths, &store, pins.as_ref(), &key.key_id, &file, &journal, &now);
    route_overrides_in_force(policy.as_ref());
    let policy_status = start_policy_status(policy.as_mut(), journal.state().policy_refused.as_ref());
    let (supervisor_up, supervisor_starting) = supervisor_probe(&paths, &now);
    let core = Core {
        journal,
        outbox,
        pins,
        file,
        policy,
        policy_status,
        online: false,
        agent_connected: false,
        rollback,
        draining: false,
        requests: BTreeMap::new(),
        leases: BTreeMap::new(),
        techmode: BTreeMap::new(),
        challenges: BTreeMap::new(),
        events: EventHub::default(),
        rate: HashMap::new(),
        cooldowns: HashMap::new(),
        last_state_ms: 0,
        state_dirty: true,
        next_conn_id: 1,
        supervisor: supervisor_report(supervisor_up, supervisor_starting, 0),
        supervisor_down_since: (!supervisor_up).then_some(now.interrupt_ms),
        next_send: 0,
        last_ack_ms: 0,
        control_seen: None,
        notes_reported: std::collections::HashSet::new(),
        held: HashMap::new(),
        device_adapters: Vec::new(),
        device_adapters_ms: None,
        profiles_retry_ms: 0,
        disposal_retry_ms: 0,
        offline_since_ms: Some(now.interrupt_ms),
        ui_replaced: std::collections::HashSet::new(),
        no_record_queue: Vec::new(),
        no_record_worker: false,
        retire: None,
        reregistered: false,
        approval_registered: false,
        reported: None,
        revoked_starts: HashMap::new(),
    };
    let shared = Shared {
        core: Mutex::new(core),
        changed: Condvar::new(),
        paths,
        store,
        key,
        platform,
        stop: AtomicBool::new(false),
        process_watch: Mutex::new(sidlease::WatchLiveness::at_start()),
        clock_watch: Mutex::new(crate::clock::ClockWatch::default()),
        agent_tx: Mutex::new(None),
        pipe_stoppers: Mutex::new(Vec::new()),
    };
    {
        let mut core = shared.lock();
        server::register(&shared, &mut core);
        if origin == KeyOrigin::Replaced {
            shared.report_event(
                &mut core,
                "broker_key_replaced",
                "warning",
                "The stored broker key could not be read and a new key was created.",
                json!({}),
            );
        }
        if damaged > 0 {
            // D3-01: the broker starts and closes leases whatever the damage; new privileged work waits for a restart
            // when records of this boot may be lost.
            let this_boot = core.journal.state().rebuilt_this_boot();
            log::error!(
                "the journal was damaged ({damaged} damaged lines) and was rebuilt{}",
                if this_boot { "; administrator access is refused until the device restarts" } else { "" }
            );
            let (severity, message) = if this_boot {
                (
                    "critical",
                    "The journal was damaged and was rebuilt from what could be read. Leases are still closed; new administrator access is refused until the device restarts.",
                )
            } else {
                ("error", "The journal was damaged and was rebuilt after a restart.")
            };
            shared.report_event(
                &mut core,
                "journal_repaired",
                severity,
                message,
                json!({"damaged_lines": damaged, "refused_until_restart": this_boot}),
            );
        }
        if rollback {
            shared.report_event(
                &mut core,
                "clock_rollback",
                "warning",
                "The device clock moved backward.",
                json!({}),
            );
        }
    }
    Ok(shared)
}

/// Tells the capability report which bundle `route_overrides` are in force (D26; WS4 item 2), and whether the bundle
/// allows other products' sign-in add-ons (`native_other_providers`). Called whenever a bundle is applied or dropped: at
/// startup (an empty list and `false` when no bundle is in force) and when a new bundle is accepted.
pub(crate) fn route_overrides_in_force(policy: Option<&ActivePolicy>) {
    caps::set_route_overrides(policy.map_or(&[][..], |p| crate::policy::overrides_in_force(&p.policy)));
    caps::set_other_providers_allowed(policy.is_some_and(|p| p.policy.settings.native_other_providers));
}

/// The policy status at start, and the refused newer bundle carried onto the stored one (decision 84): a refusal the
/// journal still holds keeps the broker from approving on its own across a restart, and `state` keeps reporting it.
fn start_policy_status(policy: Option<&mut ActivePolicy>, refused: Option<&policy::RefusedBundle>) -> String {
    let refused = refused.cloned();
    match policy {
        Some(p) => {
            p.newer_refused = refused.filter(|r| r.revision > p.revision());
            p.newer_refused.as_ref().map_or("ok".into(), |r| r.status.clone())
        }
        None => refused.map_or("none".into(), |r| r.status),
    }
}

fn load_policy(
    paths: &Paths,
    store: &dyn Store,
    pins: Option<&Pins>,
    key_id: &str,
    file: &BrokerFile,
    journal: &Journal,
    now: &Now,
) -> Option<ActivePolicy> {
    let bytes = store.read(&paths.policy_file(), 4 * 1024 * 1024).ok().flatten()?;
    let signed: kajigger_jit_common::signed::Signed = serde_json::from_slice(&bytes).ok()?;
    let state = journal.state();
    match policy::verify(
        &signed,
        pins,
        key_id,
        file.device_id,
        None,
        (state.policy_floor, None),
        now,
    ) {
        Ok(policy::Verified::New(p)) if p.revision() >= state.policy_floor => {
            if state
                .policy_digest
                .as_deref()
                .is_some_and(|d| p.revision() == state.policy_floor && d != p.digest)
            {
                log::warn!("the stored policy differs from the one the journal recorded; ignoring it");
                return None;
            }
            // Its age counts from when it was issued, not from this start.
            let mut p = *p;
            p.received = Now {
                wall: now.wall,
                interrupt_ms: now.interrupt_ms,
                boot_id: now.boot_id.clone(),
            };
            Some(p)
        }
        Ok(_) => None,
        Err(e) => {
            log::warn!("the stored policy is not used: {}", e.status());
            None
        }
    }
}

/// Every second: deadlines, closures, countdowns, techmode pauses, challenge expiry; less often: outbox resend,
/// state reports, clock marks, journal maintenance.
fn ticker(shared: Arc<Shared>) {
    let mut n: u64 = 0;
    while !shared.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(1));
        n += 1;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tick(&shared);
            if n.is_multiple_of(10) {
                slow_tick(&shared);
            }
        }));
        if r.is_err() {
            log::error!("the ticker recovered from a panic");
        }
    }
}

fn tick(shared: &Arc<Shared>) {
    control_file(shared);
    lease::check_deadlines(shared);
    lease::check_presence(shared);
    runnow::check_attempts(shared);
    sidlease::expire_held(shared);
    native::tell_held_back(shared);
    native::ui_tick(shared);
    login::tick(shared);
    ui::expire_requests(shared);
}

/// A control file counts this long at most: the installer's longest wait plus a margin.
const CONTROL_MAX_AGE_S: i64 = crate::install::UPDATE_WAIT.as_secs() as i64 + 600;

/// The action a control file asks for (pure): `drain`, `end_all`, or `retire`, or `None` when it is malformed, names
/// no installer process or one that is gone, or is more than [`CONTROL_MAX_AGE_S`] away from now.
pub fn control_action(bytes: &[u8], now_wall: i64, alive: impl Fn(u32) -> bool) -> Option<String> {
    let v = serde_json::from_slice::<Value>(bytes).ok()?;
    let action = v
        .get("action")?
        .as_str()
        .filter(|a| matches!(*a, "drain" | "end_all" | "retire"))?;
    let pid = u32::try_from(v.get("pid")?.as_u64()?).ok()?;
    let at = v.get("at")?.as_i64()?;
    if (now_wall - at).abs() > CONTROL_MAX_AGE_S || !alive(pid) {
        return None;
    }
    Some(action.to_string())
}

/// The control file (see `Paths::control_file`): `{"action": "drain" | "end_all" | "retire", "pid": n, "at": unix}`.
/// Every action drains, and `retire` ends every lease as `end_all` does, so the switch from `end_all` to `retire` that
/// `uninstall` makes never takes work up again. A file that no longer counts (see [`control_action`]) is removed and
/// treated as gone.
fn control_file(shared: &Arc<Shared>) {
    let path = shared.paths.control_file();
    let action = match std::fs::read(&path) {
        Ok(bytes) => {
            let a = control_action(&bytes, shared.now().wall, sys::procs::is_running);
            if a.is_none() {
                log::warn!("the control file is stale or malformed and was removed");
                let _ = std::fs::remove_file(&path);
            }
            a
        }
        Err(_) => None,
    };
    let Some(action) = action else {
        // The control file is gone (the installer finished, gave up, or died): a drain or end-all ends.
        let mut core = shared.lock();
        if core.control_seen.is_some() {
            core.control_seen = None;
            core.draining = false;
            core.state_dirty = true;
            log::info!("control file gone: taking new work again");
            // An uninstall that stopped after `retire` leaves this broker running with a retired key: forgetting the
            // `retire` lets the next `key_status` `retired` (the answer to the state report this sends) register the
            // key again, and a later uninstall retire it anew instead of reading this answer.
            if core.retire.take().is_some() {
                let _ = std::fs::remove_file(shared.paths.retired_file());
                log::warn!("the uninstall that retired the broker key did not finish; the key is registered again when the server says it is retired");
            }
        }
        return;
    };
    {
        let mut core = shared.lock();
        if core.control_seen.as_deref() == Some(action.as_str()) {
            return;
        }
        core.control_seen = Some(action.clone());
        core.draining = true;
        core.state_dirty = true;
    }
    log::info!("control file: {action}");
    match action.as_str() {
        "end_all" => {
            let s = shared.clone();
            let _ = std::thread::Builder::new()
                .name("end-all".into())
                .spawn(move || lease::close_all(&s, "the module is being removed", true));
        }
        "retire" => {
            // `uninstall` writes `retire` right after `end_all` when nothing was open, so this broker may never have
            // seen the `end_all`: whatever runs or waits ends here too (nothing, when it did).
            lease::close_all(shared, "the module is being removed", false);
            retire(shared);
        }
        _ => {}
    }
}

/// The control action `retire` (contract 4.1): `uninstall` asks the broker to release its key before the data
/// folder, and the key with it, is removed. One `retire` envelope per uninstall, and only when nothing is left that
/// the server still has to hear about; otherwise nothing is sent and the uninstall goes on without it.
fn retire(shared: &Arc<Shared>) {
    let mut core = shared.lock();
    if let Some(r) = core.retire {
        log::info!("the broker key's retirement was already sent (seq {})", r.seq);
        return;
    }
    // Closures the supervisor or the sweep recorded since the last look count too.
    core.journal.refresh_cleanup();
    let refusal = {
        let st = core.journal.state();
        let live = core.leases.values().filter(|l| l.is_live()).count();
        retire_refusal(
            st.open_leases().count().max(live),
            st.profiles_at_restart().count(),
            st.unreported_closures().count(),
        )
    };
    if let Some(why) = refusal {
        log::warn!("the broker key is not retired: {why}");
        return;
    }
    if shared.emit(&mut core, up::RETIRE, json!({"reason": "uninstall"})) {
        let seq = core.outbox.last_seq();
        core.retire = Some(Retire {
            seq,
            retired: false,
            answered: false,
        });
        log::info!("asked the server to retire the broker key (seq {seq})");
    }
}

/// How long a supervisor that is starting may go without a fresh heartbeat before it counts as stopped: its first
/// heartbeat can come after the broker's first `state` (an install, an update, a restart, or a boot).
pub const SUPERVISOR_GRACE_MS: u64 = 120_000;

/// How long any supervisor must be seen down in a row before it counts as stopped: a broker start or a resume from
/// sleep can find its heartbeat a moment stale.
pub const SUPERVISOR_DEBOUNCE_MS: u64 = 15_000;

/// How long after boot a supervisor service that has not started yet counts as starting: a boot starts both services
/// in no fixed order.
pub const SUPERVISOR_BOOT_GRACE_MS: u64 = 300_000;

/// What `state` says about the supervisor (pure, contract 4.4): `running` while its heartbeat is fresh; `starting`
/// while this process has seen it down for less than [`SUPERVISOR_DEBOUNCE_MS`], or for less than
/// [`SUPERVISOR_GRACE_MS`] while it is starting ([`supervisor_starting`]); `stopped` otherwise. The server alerts on
/// `stopped`, and on `starting` that lasts longer than it should (a broker that keeps restarting).
pub fn supervisor_report(alive: bool, starting: bool, down_for_ms: u64) -> &'static str {
    if alive {
        "running"
    } else if down_for_ms < SUPERVISOR_DEBOUNCE_MS || (starting && down_for_ms < SUPERVISOR_GRACE_MS) {
        "starting"
    } else {
        "stopped"
    }
}

/// Whether the supervisor is starting (pure): its service runs or starts in a process younger than
/// [`SUPERVISOR_GRACE_MS`], or it has no process yet within [`SUPERVISOR_BOOT_GRACE_MS`] of boot.
pub fn supervisor_starting(state: sys::service::SvcState, process_age_ms: Option<u64>, uptime_ms: u64) -> bool {
    use sys::service::SvcState;
    match (state, process_age_ms) {
        (SvcState::Running | SvcState::StartPending, Some(age)) => age < SUPERVISOR_GRACE_MS,
        (SvcState::Stopped | SvcState::StartPending, None) => uptime_ms < SUPERVISOR_BOOT_GRACE_MS,
        _ => false,
    }
}

/// The supervisor now: whether its service runs with a fresh heartbeat, and whether it is starting.
fn supervisor_probe(paths: &Paths, now: &Now) -> (bool, bool) {
    let (state, pid) = sys::service::query(consts::SUPERVISOR_SERVICE);
    let alive = state == sys::service::SvcState::Running && heartbeat_fresh(paths, now);
    let age = match state {
        sys::service::SvcState::Running | sys::service::SvcState::StartPending => {
            pid.and_then(sys::launch::process_age_ms)
        }
        _ => None,
    };
    (alive, supervisor_starting(state, age, now.interrupt_ms))
}

fn slow_tick(shared: &Arc<Shared>) {
    ui::refresh_device_adapters(shared);
    let now = shared.now();
    let (alive, starting) = supervisor_probe(&shared.paths, &now);
    let mut core = shared.lock();
    core.supervisor_down_since = if alive {
        None
    } else {
        Some(core.supervisor_down_since.unwrap_or(now.interrupt_ms))
    };
    let down_for = core
        .supervisor_down_since
        .map_or(0, |since| now.interrupt_ms.saturating_sub(since));
    let report = supervisor_report(alive, starting, down_for);
    if core.supervisor != report {
        core.supervisor = report;
        core.state_dirty = true;
    }
    // The journal: a clock mark each minute, folding cleanup records, compaction, recovery.
    core.journal.refresh_cleanup();
    drop(core);
    lease::adopt_closures(shared);
    let mut core = shared.lock();
    lease::report_unreported_closures(shared, &mut core);
    runnow::report_unreported_fates(shared, &mut core);
    if let Some((failed, used)) = sys::desktop::take_helper_fallback() {
        shared.report_event(
            &mut core,
            "helper_token_fallback",
            "warning",
            "The session helpers could not start with the strongest token and run with a weaker one.",
            json!({"failed": failed, "used": used}),
        );
    }
    if now.interrupt_ms.saturating_sub(core.profiles_retry_ms) >= 3_600_000
        && core.journal.state().profiles_at_restart().next().is_some()
    {
        core.profiles_retry_ms = now.interrupt_ms;
        let s = shared.clone();
        let _ = std::thread::Builder::new()
            .name("profiles-at-restart".into())
            .spawn(move || lease::delete_profiles_at_restart(&s));
    }
    // Disposal (D25): accounts, profiles, staging folders, and tasks left after access closed, every 10 minutes.
    let disposal_due =
        now.interrupt_ms.saturating_sub(core.disposal_retry_ms) >= 600_000 || core.disposal_retry_ms == 0;
    if disposal_due && core.journal.state().leases.values().any(|v| v.disposal_open(now.wall)) {
        core.disposal_retry_ms = now.interrupt_ms.max(1);
        let s = shared.clone();
        let _ = std::thread::Builder::new()
            .name("disposal".into())
            .spawn(move || lease::retry_disposal(&s));
    }
    // Recovery compacts, which replaces cleanup.jnl: only with the cleanup lock (not waiting; next tick otherwise).
    if !core.journal.healthy() {
        if let Ok(lock) = sys::fs::lock_file(&shared.paths.cleanup_lock(), true, false) {
            if core.journal.try_recover(&now) {
                log::info!("the journal is writable again");
                core.state_dirty = true;
            }
            drop(lock);
        }
    }
    if now.wall % 60 < 10 {
        if let Some(mark) = core.journal.state().clock.clone() {
            if clock::rolled_back(&mark, &now) && !core.rollback {
                core.rollback = true;
                core.state_dirty = true;
                shared.report_event(
                    &mut core,
                    "clock_rollback",
                    "warning",
                    "The device clock moved backward.",
                    json!({}),
                );
            }
        }
        let _ = core.journal.append(Rec::Clock { mark: (&now).into() });
    }
    let lock_path = shared.paths.cleanup_lock();
    core.journal.maybe_compact(&now, || {
        sys::fs::lock_file(&lock_path, true, false).map(|l| Box::new(l) as Box<dyn std::any::Any>)
    });
    core.events.prune(now.wall);
    // Notes the supervisor and the sweep left in the journal (they cannot reach the server themselves): each is
    // relayed once, and `NoteReported` is journaled once its event is stored, so no later broker relays it again.
    let notes: Vec<(String, String)> = core.journal.state().notes.clone();
    for (category, message) in notes {
        let key = format!("{category}|{message}");
        if core.notes_reported.contains(&key) {
            // Relayed in this run, but the journal could not record it: not again until the next run.
            continue;
        }
        // Module 0.1.29 noted held profile folders here; that warning now goes with the closure's report, once.
        let stored = category == "profile_at_restart" || {
            let severity = if category == "closure_mismatch" {
                "critical"
            } else {
                "warning"
            };
            shared.report_event_stored(&mut core, &category, severity, &message, json!({}))
        };
        if stored {
            core.notes_reported.insert(key);
            let _ = core.journal.append(Rec::NoteReported { category, message });
        }
    }
    // Notes dropped because too many waited: one summary for each increase.
    let (dropped, reported) = {
        let st = core.journal.state();
        (st.notes_dropped, st.notes_dropped_reported)
    };
    if dropped > reported
        && !core.notes_reported.contains(&format!("notes_dropped|{dropped}"))
        && shared.report_event_stored(
            &mut core,
            "notes_dropped",
            "warning",
            &format!(
                "{} journal notes were not kept because {} were already waiting to be reported.",
                dropped - reported,
                journal::MAX_PENDING_NOTES
            ),
            json!({"dropped": dropped - reported}),
        )
    {
        core.notes_reported.insert(format!("notes_dropped|{dropped}"));
        let _ = core.journal.append(Rec::NotesDroppedReported { total: dropped });
    }
    if core.notes_reported.len() > 500 {
        core.notes_reported.clear();
    }
    core.cooldowns.retain(|_, until| *until > now.wall);
    // State: on change, every 5 minutes, every 30 seconds while a technician lease is active.
    let techmode_active = core
        .leases
        .values()
        .any(|l| l.is_live() && l.kind != journal::LeaseKind::App);
    let every_ms = if techmode_active { 30_000 } else { 300_000 };
    if core.state_dirty || now.interrupt_ms.saturating_sub(core.last_state_ms) >= every_ms {
        server::send_state(shared, &mut core);
    }
    // Without an acknowledgement for a minute, everything unacknowledged goes again, in order.
    if core.outbox.len() > 0 && now.interrupt_ms.saturating_sub(core.last_ack_ms) >= 60_000 {
        shared.resend_all(&mut core);
    } else {
        shared.pump(&mut core);
    }
}

fn on_session(shared: &Arc<Shared>, reason: SessionReason, session_id: u32) {
    log::info!("session {session_id}: {reason:?}");
    // WS5 (H12): a native attempt whose session is no longer active with the same user ends `changed_session`.
    native::session_changed(shared, session_id);
    match reason {
        SessionReason::Logon => {
            ui::start_ui(shared, session_id);
            login::on_logon(shared, session_id);
        }
        SessionReason::Logoff => {
            {
                let mut core = shared.lock();
                core.events.clear_session(session_id);
                core.ui_replaced.remove(&session_id);
            }
            techmode::end_for_session(shared, session_id, "the user signed out");
            lease::session_ended(shared, session_id);
        }
        SessionReason::Lock => techmode::pause(shared, session_id, model::PauseReason::Locked),
        SessionReason::Unlock => techmode::try_resume(shared, session_id),
        SessionReason::ConsoleDisconnect | SessionReason::RemoteDisconnect => {
            techmode::pause(shared, session_id, model::PauseReason::Disconnected)
        }
        SessionReason::ConsoleConnect | SessionReason::RemoteConnect => {
            // Resumes only when the same user and logon are back and the session is unlocked (a user switch is
            // another logon and stays paused until the technician renews).
            ui::start_ui(shared, session_id);
            techmode::try_resume(shared, session_id);
        }
        SessionReason::Other => {}
    }
}

/// The JSON `requester` of a request.
pub fn requester_json(r: &crate::wire::Requester) -> Value {
    json!({"sid": r.sid, "name": r.name, "logon_id": r.logon_id, "session_id": r.session_id})
}

#[cfg(test)]
mod tests {
    use super::{
        control_action, register_on_approval, register_on_report, reregister_after, retire_refusal, retired_json,
        supervisor_report, supervisor_starting, Retire, CONTROL_MAX_AGE_S, SUPERVISOR_BOOT_GRACE_MS,
        SUPERVISOR_DEBOUNCE_MS, SUPERVISOR_GRACE_MS,
    };
    use crate::wire::KeyStatus;

    #[test]
    fn the_control_file_can_ask_for_a_retirement() {
        let file = serde_json::json!({"action": "retire", "pid": 42, "at": 1000})
            .to_string()
            .into_bytes();
        assert_eq!(control_action(&file, 1000, |pid| pid == 42).as_deref(), Some("retire"));
        // Like every action, only while the installer that wrote it runs.
        assert_eq!(control_action(&file, 1000, |_| false), None);
    }

    #[test]
    fn the_key_is_retired_only_when_nothing_is_left_to_report() {
        assert_eq!(retire_refusal(0, 0, 0), None);
        assert_eq!(retire_refusal(1, 0, 0).as_deref(), Some("1 lease(s) are still open"));
        assert_eq!(
            retire_refusal(0, 2, 0).as_deref(),
            Some("2 profile folder(s) wait for a restart")
        );
        assert_eq!(
            retire_refusal(0, 0, 3).as_deref(),
            Some("3 closure(s) were not reported to the server")
        );
        assert_eq!(
            retire_refusal(1, 1, 1).as_deref(),
            Some("1 lease(s) are still open, 1 profile folder(s) wait for a restart, 1 closure(s) were not reported to the server")
        );
    }

    #[test]
    fn a_retired_key_it_did_not_retire_makes_the_broker_register_once_per_connection() {
        // Installed again over a kept data folder: register again, once.
        assert!(reregister_after(KeyStatus::Retired, false, false));
        assert!(!reregister_after(KeyStatus::Retired, false, true));
        // The answer to its own `retire`: nothing more to say.
        assert!(!reregister_after(KeyStatus::Retired, true, false));
        // That uninstall stopped (its control file is gone, so the `retire` is forgotten): the broker still runs with
        // a retired key and registers again on the next `retired`, even on the connection that carried the answer.
        assert!(reregister_after(KeyStatus::Retired, false, false));
        // Any other state never does.
        for state in [
            KeyStatus::Approved,
            KeyStatus::ChangedPending,
            KeyStatus::Revoked,
            KeyStatus::Unknown,
        ] {
            assert!(!reregister_after(state, false, false));
        }
    }

    /// CN1: the broker registers again when the server accepts its changed key, and on no other change.
    #[test]
    fn an_accepted_changed_key_makes_the_broker_register_again() {
        use KeyStatus::*;
        let all = [Approved, ChangedPending, Revoked, Retired, Unknown];
        for before in all {
            for now in all {
                let want = before == ChangedPending && now == Approved;
                assert_eq!(register_on_approval(before, now, false), want, "{before:?} to {now:?}");
                // Never a second time on the same connection.
                assert!(!register_on_approval(before, now, true), "{before:?} to {now:?}");
            }
        }
    }

    /// W3T3-N1: `key_status` frames alternating `changed_pending` and `approved` (forged or replayed: the frame is not
    /// signed) get one `register` per server connection, as `on_key_status` and `set_online` keep the flag.
    #[test]
    fn an_accepted_changed_key_registers_once_per_connection() {
        use KeyStatus::*;
        // `Core::approval_registered`, reset when the link comes online.
        let mut registered = false;
        let mut stored = ChangedPending;
        // Whether the frame sent `register`.
        let mut frame = |state: KeyStatus, registered: &mut bool| {
            // `on_key_status`: a status already stored changes nothing.
            if stored == state {
                return false;
            }
            let before = std::mem::replace(&mut stored, state);
            let send = register_on_approval(before, state, *registered);
            if send {
                *registered = true;
            }
            send
        };
        let alternating = [Approved, ChangedPending, Approved, ChangedPending, Approved];
        let sent: Vec<bool> = alternating.iter().map(|s| frame(*s, &mut registered)).collect();
        assert_eq!(sent, [true, false, false, false, false]);
        // A new connection (`set_online`) allows one more.
        registered = false;
        let sent: Vec<bool> = [ChangedPending, Approved, ChangedPending, Approved]
            .iter()
            .map(|s| frame(*s, &mut registered))
            .collect();
        assert_eq!(sent, [false, true, false, false]);
    }

    /// D26: a report that differs from the last one sent goes out, and never one that would bring back a key the
    /// server let go or one this process retired.
    #[test]
    fn a_changed_report_makes_the_broker_register_again() {
        use KeyStatus::*;
        let (old, new) = (
            serde_json::json!({"state": "unsupported"}),
            serde_json::json!({"state": "certified"}),
        );
        for status in [Approved, ChangedPending, Unknown] {
            assert!(register_on_report(Some(&old), &new, status, false, true), "{status:?}");
            assert!(register_on_report(None, &new, status, false, true), "none was stored");
            assert!(!register_on_report(Some(&new), &new, status, false, true), "unchanged");
            assert!(!register_on_report(Some(&old), &new, status, true, true), "retiring");
            // Offline: the next look after the link is back still sees the change.
            assert!(!register_on_report(Some(&old), &new, status, false, false));
        }
        for status in [Retired, Revoked] {
            assert!(!register_on_report(Some(&old), &new, status, false, true), "{status:?}");
        }
    }

    #[test]
    fn the_answer_to_a_retirement_is_written_once_the_ack_covers_it() {
        let r = Retire {
            seq: 10,
            retired: true,
            answered: false,
        };
        assert!(!r.answered_by(9, 10));
        assert!(r.answered_by(10, 10));
        assert!(r.answered_by(12, 12));
        // An ack past the newest envelope is ignored, as the outbox ignores it.
        assert!(!r.answered_by(11, 10));
        // Written once.
        assert!(!Retire { answered: true, ..r }.answered_by(10, 10));
        let v: serde_json::Value = serde_json::from_slice(&retired_json(10, true)).unwrap();
        assert_eq!(v, serde_json::json!({"seq": 10, "accepted": true}));
        let v: serde_json::Value = serde_json::from_slice(&retired_json(7, false)).unwrap();
        assert_eq!(v, serde_json::json!({"seq": 7, "accepted": false}));
    }

    #[test]
    fn a_control_file_counts_only_while_its_installer_runs_and_not_for_ever() {
        let alive = |pid: u32| pid == 42;
        let file = |action: &str, pid: u32, at: i64| {
            serde_json::json!({"action": action, "pid": pid, "at": at})
                .to_string()
                .into_bytes()
        };
        assert_eq!(
            control_action(&file("drain", 42, 1000), 1100, alive).as_deref(),
            Some("drain")
        );
        assert_eq!(
            control_action(&file("end_all", 42, 1000), 1000, alive).as_deref(),
            Some("end_all")
        );
        // The installer died: the drain ends.
        assert_eq!(control_action(&file("drain", 7, 1000), 1100, alive), None);
        // Too old, or from far in the future (a clock change): ignored.
        assert_eq!(
            control_action(&file("drain", 42, 1000), 1001 + CONTROL_MAX_AGE_S, alive),
            None
        );
        assert_eq!(
            control_action(&file("drain", 42, 1001 + CONTROL_MAX_AGE_S), 1000, alive),
            None
        );
        // Malformed, unknown actions, or the old format without a PID and time.
        assert_eq!(control_action(b"{}", 1000, alive), None);
        assert_eq!(control_action(b"not json", 1000, alive), None);
        assert_eq!(control_action(&file("stop", 42, 1000), 1000, alive), None);
        assert_eq!(control_action(br#"{"action":"drain"}"#, 1000, alive), None);
    }

    #[test]
    fn a_supervisor_is_stopped_only_after_its_grace() {
        const G: u64 = SUPERVISOR_GRACE_MS;
        const D: u64 = SUPERVISOR_DEBOUNCE_MS;
        assert_eq!(supervisor_report(true, false, 0), "running");
        // A broker start or a resume from sleep: a heartbeat a moment stale is not yet stopped, whatever it is.
        assert_eq!(supervisor_report(false, false, 0), "starting");
        assert_eq!(supervisor_report(false, false, D - 1), "starting");
        assert_eq!(supervisor_report(false, false, D), "stopped");
        // A supervisor that is starting gets two minutes, then is stopped even if it keeps restarting.
        assert_eq!(supervisor_report(false, true, G - 1), "starting");
        assert_eq!(supervisor_report(false, true, G), "stopped");
    }

    #[test]
    fn a_supervisor_is_starting_when_young_or_not_started_yet_after_boot() {
        use crate::sys::service::SvcState;
        const G: u64 = SUPERVISOR_GRACE_MS;
        const B: u64 = SUPERVISOR_BOOT_GRACE_MS;
        // An install or update: its process is young.
        assert!(supervisor_starting(SvcState::Running, Some(3_000), 10 * B));
        assert!(supervisor_starting(SvcState::StartPending, Some(G - 1), 10 * B));
        // Running long (hung), or its process could not be read: not starting.
        assert!(!supervisor_starting(SvcState::Running, Some(G), 10 * B));
        assert!(!supervisor_starting(SvcState::Running, None, 0));
        // A boot that starts the broker first: not started yet, shortly after boot only.
        assert!(supervisor_starting(SvcState::Stopped, None, B - 1));
        assert!(!supervisor_starting(SvcState::Stopped, None, B));
        // Gone, or stopping: never.
        assert!(!supervisor_starting(SvcState::Missing, None, 0));
        assert!(!supervisor_starting(SvcState::StopPending, None, 0));
    }

    /// Decision 84: a refusal the journal holds is carried onto the stored bundle at start, so the broker still
    /// approves nothing on its own and `state` still reports it; one at or below the stored revision is not.
    #[test]
    fn a_journaled_refusal_outlives_a_restart() {
        use crate::policy::tests::{active, evidence, input, now, with_rule};
        use crate::policy::{evaluate, Decision, RefusedBundle};
        let refused = |revision| RefusedBundle {
            revision,
            status: "malformed".into(),
        };
        let mut p = with_rule(false);
        assert_eq!(
            super::start_policy_status(Some(&mut p), Some(&refused(11))),
            "malformed"
        );
        assert_eq!(p.newer_refused, Some(refused(11)));
        let (ev, n) = (evidence("aa"), now());
        assert_eq!(evaluate(&input(&p, &ev, "/S", &n)), Decision::Forward);
        let mut p = with_rule(false);
        assert_eq!(super::start_policy_status(Some(&mut p), Some(&refused(10))), "ok");
        assert_eq!(p.newer_refused, None);
        assert!(matches!(evaluate(&input(&p, &ev, "/S", &n)), Decision::Auto(_)));
        let mut p = active(crate::policy::tests::policy_json(10));
        assert_eq!(super::start_policy_status(Some(&mut p), None), "ok");
        assert_eq!(super::start_policy_status(None, Some(&refused(11))), "malformed");
        assert_eq!(super::start_policy_status(None, None), "none");
    }

    /// Decision 79: a `policy.json` a contract 1 broker left on disk (`v` 1) does not stop the broker starting. It is
    /// refused and logged once, so no policy is in force (nothing can be granted) until the server's next bundle. The
    /// revision floor the old bundle left in the journal does not block that bundle: the server gives a broker that
    /// reports contract 2 a new revision, since the bundle's content changed with its version.
    #[test]
    fn a_version_1_policy_file_is_refused_at_start_and_does_not_block_the_next_bundle() {
        use crate::policy::tests::{now, policy_json, sign_policy};
        let dir = crate::store::test_dir("v1-policy");
        let paths = crate::paths::Paths::new(dir.clone(), dir.clone());
        std::fs::create_dir_all(&paths.journal).unwrap();
        let (pk, gk) = (crate::keys::tests::keypair(), crate::keys::tests::keypair());
        let pins = crate::keys::tests::pins_for(&pk, &gk, "broker");
        let mut file = crate::keys::BrokerFile::fresh("broker");
        file.device_id = Some(42);
        let n = now();
        // The contract 1 broker accepted revision 50, journaled it, and left it on disk.
        let mut old = policy_json(50);
        old["v"] = serde_json::json!(1);
        let old = sign_policy(&pk, &old);
        std::fs::write(paths.policy_file(), serde_json::to_vec(&old).unwrap()).unwrap();
        let (mut journal, _) = crate::journal::Journal::open(&paths.journal, false, "boot-a").unwrap();
        journal
            .append(crate::journal::Rec::Policy {
                revision: 50,
                digest: crate::util::hex(&<sha2::Sha256 as sha2::Digest>::digest(
                    kajigger_jit_common::signed::b64_decode(&old.statement).unwrap(),
                )),
                issued_at: n.wall - 60,
            })
            .unwrap();
        let store = crate::store::TestStore;
        assert!(super::load_policy(&paths, &store, Some(&pins), "broker", &file, &journal, &n).is_none());
        // The server's next bundle, at a new revision, is taken over the old floor.
        let state = journal.state();
        let next = sign_policy(&pk, &policy_json(51));
        let floor = (state.policy_floor, state.policy_digest.as_deref());
        assert_eq!(floor.0, 50);
        assert!(matches!(
            crate::policy::verify(&next, Some(&pins), "broker", Some(42), None, floor, &n),
            Ok(crate::policy::Verified::New(_))
        ));
        // Saved, it is read at the next start.
        std::fs::write(paths.policy_file(), serde_json::to_vec(&next).unwrap()).unwrap();
        let loaded = super::load_policy(&paths, &store, Some(&pins), "broker", &file, &journal, &n);
        assert_eq!(loaded.map(|p| p.revision()), Some(51));
        drop(journal);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
