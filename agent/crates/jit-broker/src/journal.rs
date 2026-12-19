//! The journal (contract section 2, design 7.1, 14.4, 16.3): the broker's source of truth across crashes.
//!
//! Every mutation of the machine is preceded by a record naming it (an account is listed before it is created, a
//! process start is recorded before it happens), each record is flushed to disk (`FlushFileBuffers` through
//! `sync_all`) before the mutation, and grant consumption is recorded before anything is changed. After a crash the
//! records tell what may exist and must be cleaned up.
//!
//! Files in `journal\`:
//! - `broker.jnl`: written only by the broker (it holds `broker.lock` for its life).
//! - `cleanup.jnl`: written by whoever closes accounts (broker, supervisor, sweep), each holding `cleanup.lock`
//!   while it appends.
//! - `broker.snap`: the folded state up to a record number, written by the broker when it compacts.
//!
//! Each log starts with a header line `{"gen": G}`; the snapshot carries the same generation. Compaction writes a
//! new snapshot (generation G+1), then replaces both logs with empty ones of generation G+1 (each step written to a
//! temporary file, flushed, and moved into place). A reader that sees a log whose generation differs from the
//! snapshot's read in the middle of a compaction and reads again. A torn last line (a crash during the write) is
//! ignored: the mutation it announced never started, because mutations wait for the flush. A damaged line anywhere
//! else makes the journal unreadable for new privileged work (fail closed); cleanup can still use a lenient read.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::clock::{ClockMark, Deadline, Now};
use crate::wire::v2::{AccessCheck, DisposalStep};
use kajigger_jit_common::states::{AttemptState, ClassReason, EvidenceClass, ExchangeState, PromptKind, WorkloadState};
use kajigger_jit_common::ui::ReasonCode;

pub const BROKER_LOG: &str = "broker.jnl";
pub const CLEANUP_LOG: &str = "cleanup.jnl";
pub const SNAPSHOT: &str = "broker.snap";

/// Compact after this many records or this many bytes in `broker.jnl`.
const COMPACT_RECORDS: u64 = 2000;
const COMPACT_BYTES: u64 = 4 * 1024 * 1024;
/// A single record is never longer than this.
const MAX_LINE: usize = 256 * 1024;
/// Closed leases are kept this long in the snapshot, for status and audit.
const KEEP_CLOSED_S: i64 = 7 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseKind {
    App,
    Login,
    Techmode,
    /// Contract 2 (D27): a native lease, tracked by the account's SID; no job object.
    Native,
}

/// A temporary account, listed in the journal before it is created (contract section 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPlan {
    pub name: String,
    pub comment: String,
}

/// Opening a lease: everything needed to find and remove what it creates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseOpen {
    pub lease_id: String,
    pub kind: LeaseKind,
    #[serde(default)]
    pub local_id: Option<String>,
    #[serde(default)]
    pub grant_id: Option<String>,
    #[serde(default)]
    pub requester_sid: Option<String>,
    #[serde(default)]
    pub session_id: Option<u32>,
    #[serde(default)]
    pub account: Option<AccountPlan>,
    /// The end of the authorized time (before closure grace).
    pub deadline: Deadline,
    pub grace_s: u64,
    #[serde(default)]
    pub technician: Option<String>,
    #[serde(default)]
    pub parent_lease: Option<String>,
    pub opened_wall: i64,
    /// The route (D22). Absent in an older record: [`crate::broker::lease::lease_route`] then derives it from
    /// `kind`, so an older journal still reads.
    #[serde(default)]
    pub route: Option<kajigger_jit_common::states::Route>,
    /// Contract 2 (D23): the attempt whose grant opened the lease.
    #[serde(default)]
    pub attempt_id: Option<String>,
}

/// What happened to a lease, in order. Facts only: applying a step twice changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "s", rename_all = "snake_case")]
pub enum Step {
    AccountCreated {
        sid: String,
    },
    ProfileLoaded,
    DesktopGranted {
        logon_sid: String,
        session_id: u32,
    },
    ProcessStarting,
    ProcessStarted {
        pid: u32,
        created_at: u64,
        image: String,
    },
    CredentialReleased,
    LogonBound {
        session_id: u32,
        logon_id: String,
    },
    Paused {
        reason: String,
    },
    Resumed,
    Closing {
        reason: String,
    },
    JobEnded,
    LoggedOff {
        session_id: u32,
    },
    ProcessesEnded,
    AccountDisabled,
    RightsRemoved,
    DesktopRevoked,
    AccountDeleted,
    ProfileDeleted,
    /// The account is deleted, but Windows held its registry hive, so its profile folder is deleted after the next
    /// restart (`sys::profile::Deletion::AtRestart`); a later `ProfileDeleted` ends that.
    ProfileAtRestart,
    StagingRemoved,
    TaskRemoved,
    StartFailed {
        details: String,
    },
    /// `closure_unverified` (D25), with the access checks of the pass. A record without checks reads as not closed.
    CleanupPending {
        details: Vec<String>,
        #[serde(default)]
        checks: Vec<AccessCheck>,
    },
    /// `access_closed` (D25) when `verified`, with the access checks of the pass.
    Closed {
        verified: bool,
        details: Vec<String>,
        #[serde(default)]
        checks: Vec<AccessCheck>,
    },
    /// The disposal steps of one closure or disposal pass (D25): maintenance, never reopening access.
    Disposal {
        steps: Vec<DisposalStep>,
    },
    /// Native lease (section 11.5): the account exists, disabled, its ownership journaled, the supervisor and the
    /// lease task armed; the grant `grant_id` is held for it (`Rec::GrantHeld`). `prompt_kind`: what the prompt asked
    /// for; `file_held`: a program prompt whose file the broker held, so its first process is compared (absent in
    /// records written before these were kept: no warning is raised for those). `evidence_class` and `class_reason`:
    /// the prompt's class and its reason as the request carried them, so the device alone says how the program was
    /// identified (Fable's ND-N1; absent in older records).
    ExchangePrepared {
        grant_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt_kind: Option<PromptKind>,
        #[serde(default)]
        file_held: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence_class: Option<EvidenceClass>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        class_reason: Option<ClassReason>,
    },
    /// Native lease: the warning `native_first_process_unseen` was raised for this lease (once per lease).
    FirstProcessUnseen,
    /// Native lease: a watch gap closed the lease with no sign-in on record, in a round that could not read the
    /// account's sessions and processes or that saw one of them, so the sign-in was not ruled out (W3V5-L2, W3V6-L1).
    /// The close warns as for a sign-in.
    SignInUntold,
    /// Native lease: the critical alert `native_mismatch` was raised for this lease (once per lease, W3V2-L2).
    MismatchAlerted,
    /// Native lease: what the provider answered to the release (`returned` or `dropped`).
    ProviderAck {
        returned: bool,
    },
    /// Native lease: an LSA logon session of the account appeared (`authenticated`).
    Authenticated {
        session_id: u32,
        logon_id: String,
    },
    /// Native lease: the released credential was made unusable (account disabled, new random password), confirmed.
    CredentialClosed,
    /// Native lease: the account's first process (`started`). `matches`: for a program prompt whose file the broker
    /// held, whether its image is that file, by path and file identity. `sha256`: the hash of the image that ran,
    /// whenever it was compared (on a mismatch, when the file could be read; a later record for the same process adds
    /// it). A report for a process created before the recorded one replaces it, and a mismatch replaces any record
    /// but a mismatch; a mismatch is never replaced. `created_at` is the process's own creation time (FILETIME) when it
    /// was read from a handle to it, else the creation notice's `TIME_CREATED` (verification nit 5 of 69ed508; before
    /// that, always the notice's). `noticed_at` is the notice's `TIME_CREATED`, 0 when the record has none (older
    /// records, and a process found other than by a notice). Records are ordered by the notice's time
    /// ([`ExchangeView::first_process_order`]), so notices compare with notices. `clock_changed`: judged with the wall
    /// clock changed near it, so its times could not be compared and it was not checked (`matches` null, decision 77);
    /// such a record replaces any record but a mismatch, whatever the times.
    FirstProcess {
        pid: u32,
        created_at: u64,
        #[serde(default, skip_serializing_if = "is_zero")]
        noticed_at: u64,
        image: String,
        #[serde(default)]
        matches: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        clock_changed: bool,
    },
    /// Native lease: the exchange ended without a sign-in (`failed`, `unused`, `dropped`, `unconfirmed`).
    ExchangeEnded {
        state: ExchangeState,
        #[serde(default)]
        reason: Option<ReasonCode>,
    },
    /// Native lease: what the work is doing apart from access closure. `reason`: why the broker ended it, set for a
    /// mismatch (`native_mismatch`), which no later workload record changes.
    Workload {
        state: WorkloadState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<ReasonCode>,
    },
    /// The broker put the lease's final state (`verified` or cleanup pending) into the outbox for the server. A
    /// closure the supervisor or the sweep recorded has no such step until a broker reports it.
    Reported {
        verified: bool,
    },
}

/// A consumed grant (section 5: `grant_id` and `nonce` are never redeemed twice).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Consumed {
    pub grant_id: String,
    pub nonce: String,
    pub grant_type: String,
    #[serde(default)]
    pub local_id: Option<String>,
    #[serde(default)]
    pub lease_id: Option<String>,
    pub boot_id: String,
    pub at_wall: i64,
    /// Contract 2 (D23): the attempt the grant answered. Consuming the grant ends it (`ready`, or `released` for a
    /// native release) in the same record.
    #[serde(default)]
    pub attempt_id: Option<String>,
    /// Contract 2 (D23): the decision's slot the grant named (for a native release, the held grant's). `grant_state`
    /// `consumed` reports it, and the server compares it with the grant's. A record from before it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "r", rename_all = "snake_case")]
pub enum Rec {
    /// The broker started in this boot.
    Boot {
        boot_id: String,
        wall: i64,
        interrupt_ms: u64,
        version: String,
    },
    /// A clock reading, to detect a wall clock set back (D15).
    Clock {
        mark: ClockMark,
    },
    /// The mark starts over from this reading (a new policy from the server ended a rollback block): later
    /// rollbacks are measured from here, not from the old high-water mark.
    ClockReset {
        mark: ClockMark,
    },
    /// A policy was accepted; later policies must not have a lower revision.
    Policy {
        revision: i64,
        digest: String,
        issued_at: i64,
    },
    /// An authentic bundle newer than the one in force was refused (decision 84): the broker approves nothing on its
    /// own until a policy of at least this revision is accepted, across restarts.
    PolicyRefused {
        revision: i64,
        status: String,
    },
    /// The server's halt control frame (it can only turn halt on; a newer signed policy turns it off).
    Halt {
        on: bool,
        source: String,
    },
    RevokeGrant {
        grant_id: String,
        boot_id: String,
    },
    /// A revoke named a lease this device has no record of: a grant naming that lease ID is refused (this boot; every
    /// grant is bound to its boot).
    RevokeLease {
        lease_id: String,
        boot_id: String,
    },
    Consume(Consumed),
    /// Contract 2 (D23, section 11.4): a verified `native_release` grant held for a prepared native lease. Not
    /// consumed: it is consumed by `NativeRelease`, or journaled void.
    GrantHeld(Held),
    /// Contract 2 (D23): a grant journaled void: it will never be consumed (or, for a `dropped` credential, its
    /// consumption is reported void). Written before the `grant_state` that says so.
    GrantVoid(Voided),
    /// The `grant_state` for this grant was stored in the outbox (sent until acknowledged): it is not sent again.
    GrantStateReported {
        grant_id: String,
    },
    /// Contract 2 (section 11.4): in one record, the native grant is consumed and the exchange becomes `released`.
    /// Written and synced before the credential leaves the broker.
    NativeRelease {
        lease_id: String,
        consumed: Consumed,
        /// The lease's sign-in window (`native_auth_s`): with no close journaled, the latest its release's own logon
        /// can have started is the release plus this (`cleanup::held_until`, W5HL-L1). Absent in older journals.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_s: Option<u64>,
    },
    /// Contract 2 (D23): an attempt the broker sent (Run now, a launch intent, a native prompt).
    AttemptOpen(AttemptRec),
    /// The attempt ended (`canceled`, `stale`, `expired`) or was used.
    AttemptEnd {
        attempt_id: String,
        state: AttemptState,
        #[serde(default)]
        reason: Option<ReasonCode>,
    },
    LeaseOpen(LeaseOpen),
    LeaseStep {
        lease_id: String,
        step: Step,
        #[serde(default)]
        actor: Option<String>,
    },
    LeaseDeadline {
        lease_id: String,
        deadline: Deadline,
    },
    /// A restricted task (D9): intent before it runs, receipt after.
    Task {
        local_id: String,
        adapter: String,
        phase: String,
        #[serde(default)]
        receipt: Option<serde_json::Value>,
    },
    /// Something worth reporting (an unknown account resembling ours, a journal repair).
    Note {
        category: String,
        message: String,
    },
    /// The broker stored the event envelope carrying this note for the server: it is never relayed again.
    NoteReported {
        category: String,
        message: String,
    },
    /// The broker reported that `total` notes (counted since the journal began) were dropped because too many waited.
    NotesDroppedReported {
        total: u64,
    },
    /// Contract 2 (D30): a launch an automatic rule approved offline, written before its consumption. Counted per rule
    /// and policy revision, across restarts.
    OfflineLaunch {
        rule_id: String,
        policy_revision: i64,
    },
}

/// A native grant held for a prepared lease (section 11.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub grant_id: String,
    pub nonce: String,
    pub lease_id: String,
    pub attempt_id: Option<String>,
    pub slot_id: Option<String>,
    /// The grant's `redeem_by`, wall clock (Unix seconds).
    pub redeem_by_wall: i64,
    pub boot_id: String,
    /// The grant's redemption deadline on both clocks (section 11.4 check 3), as verified. Absent in records written
    /// before it existed: then the wall clock alone decides.
    #[serde(default)]
    pub redeem: Option<Deadline>,
}

impl Held {
    /// Whether the grant can no longer be redeemed: its `redeem_by` passed on the wall clock, or its verified deadline
    /// passed on either clock (gate review W3-L2: a wall clock set back never keeps a grant alive).
    pub fn expired(&self, now: &Now) -> bool {
        self.redeem_by_wall <= now.wall || self.redeem.as_ref().is_some_and(|d| d.passed(now))
    }
}

/// A grant journaled void (D23).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Voided {
    pub grant_id: String,
    #[serde(default)]
    pub attempt_id: Option<String>,
    #[serde(default)]
    pub slot_id: Option<String>,
    #[serde(default)]
    pub reason: Option<ReasonCode>,
    pub boot_id: String,
    pub at_wall: i64,
}

/// An attempt as journaled (D23).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRec {
    pub attempt_id: String,
    pub local_id: String,
    #[serde(default)]
    pub decision_id: Option<i64>,
    #[serde(default)]
    pub slot_id: Option<String>,
    pub route: kajigger_jit_common::states::Route,
    pub manifest_digest: String,
    pub boot_id: String,
    pub at_wall: i64,
    /// Set by `AttemptEnd`.
    #[serde(default)]
    pub ended: Option<AttemptState>,
}

/// What became of a grant, as the broker answers `grant_query` (D23): the first fate journaled is final, except
/// that a `dropped` native credential's consumption is reported void (section 11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    Consumed,
    Void,
    /// A native grant held for a prepared account: not answered until its fate is known.
    Held,
}

/// The credential exchange of a native lease (D27, section 11.5), folded from its records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeView {
    pub state: ExchangeState,
    pub grant_id: String,
    pub prepared_wall: i64,
    #[serde(default)]
    pub released_wall: Option<i64>,
    #[serde(default)]
    pub authenticated_wall: Option<i64>,
    #[serde(default)]
    pub started_wall: Option<i64>,
    #[serde(default)]
    pub credential_closed_wall: Option<i64>,
    /// The sign-in window journaled with the release (`native_auth_s`; `None` in older journals).
    #[serde(default)]
    pub auth_s: Option<u64>,
    /// The first sign-in was journaled after the credential's close: by the journal's order, not by the two times,
    /// which can share a second (`native_sign_in_after_failure`, section 11.5).
    #[serde(default)]
    pub signed_in_after_close: bool,
    #[serde(default)]
    pub reason: Option<ReasonCode>,
    /// The account may be enabled: from the release until the credential is closed.
    #[serde(default)]
    pub enabled: bool,
    /// `Some(true)` `returned`, `Some(false)` `dropped`.
    #[serde(default)]
    pub provider_returned: Option<bool>,
    pub workload: WorkloadState,
    /// PID, creation time (as `Step::FirstProcess` records it), image, matches.
    #[serde(default)]
    pub first_process: Option<(u32, u64, String, Option<bool>)>,
    /// The recorded first process's place in notice order: its notice's `TIME_CREATED`, or its `created_at` when the
    /// record has no notice time (older records, whose `created_at` was the notice's). What `sidlease::notice_decides`
    /// and [`ExchangeView::first_process_replaced`] compare a new notice's time with.
    #[serde(default)]
    pub first_process_order: u64,
    /// The hash of the first process's image, whenever it was compared (`workload.first_process.sha256`).
    #[serde(default)]
    pub first_process_sha256: Option<String>,
    /// The recorded first process was judged with the wall clock changed near it and not checked (decision 77).
    #[serde(default)]
    pub first_process_clock: bool,
    #[serde(default)]
    pub workload_ended_wall: Option<i64>,
    /// Why the broker ended the work: `native_mismatch` (final).
    #[serde(default)]
    pub workload_reason: Option<ReasonCode>,
    /// What the prompt asked for, as prepared.
    #[serde(default)]
    pub prompt_kind: Option<PromptKind>,
    /// A program prompt whose file the broker held: its first process is compared.
    #[serde(default)]
    pub file_held: bool,
    /// The prompt's evidence class and its reason, as prepared (ND-N1; `None` in older journals).
    #[serde(default)]
    pub evidence_class: Option<EvidenceClass>,
    #[serde(default)]
    pub class_reason: Option<ClassReason>,
    /// `native_first_process_unseen` was raised for this lease.
    #[serde(default)]
    pub first_process_unseen: bool,
    /// The sign-in was not ruled out when a watch gap closed the lease (`Step::SignInUntold`, W3V5-L2, W3V6-L1).
    #[serde(default)]
    pub sign_in_untold: bool,
    /// `native_mismatch` was raised for this lease.
    #[serde(default)]
    pub mismatch_alerted: bool,
}

impl ExchangeView {
    pub(crate) fn new(grant_id: &str, wall: i64) -> ExchangeView {
        ExchangeView {
            state: ExchangeState::Prepared,
            grant_id: grant_id.to_string(),
            prepared_wall: wall,
            released_wall: None,
            authenticated_wall: None,
            started_wall: None,
            credential_closed_wall: None,
            auth_s: None,
            signed_in_after_close: false,
            reason: None,
            enabled: false,
            provider_returned: None,
            workload: WorkloadState::NotStarted,
            first_process: None,
            first_process_order: 0,
            first_process_sha256: None,
            first_process_clock: false,
            workload_ended_wall: None,
            workload_reason: None,
            prompt_kind: None,
            file_held: false,
            evidence_class: None,
            class_reason: None,
            first_process_unseen: false,
            sign_in_untold: false,
            mismatch_alerted: false,
        }
    }

    /// Whether a mismatch is on record whose critical alert was never raised (W3V2-L2): the mismatch is journaled
    /// before its processes are ended, so a broker that stopped in between raises the alert at the lease's close.
    pub fn mismatch_alert_due(&self) -> bool {
        self.workload_reason == Some(ReasonCode::NativeMismatch) && !self.mismatch_alerted
    }

    /// Whether a report of the first process replaces the one on record (W3V2-M2): one for a process created before
    /// it (both times known), or a mismatch, unless a mismatch is on record. Pure.
    pub fn first_process_replaced(recorded: (u64, Option<bool>), created_at: u64, matches: Option<bool>) -> bool {
        match recorded {
            (_, Some(false)) => false,
            _ if matches == Some(false) => true,
            (recorded_at, _) => created_at != 0 && recorded_at != 0 && created_at < recorded_at,
        }
    }

    /// Whether the lease owes `native_first_process_unseen` (N11, never silence; decided by the coordinating session),
    /// raised at once by the live judgment and otherwise at the close or the next start: a program prompt whose file
    /// the broker held, the warning not yet marked raised, and either
    ///
    /// - no first process on record while the account signed in or its sign-in could not be ruled out
    ///   (`sign_in_untold`, W3V5-L2, W3V6-L1; item 80 as amended), so the comparison never ran; or
    /// - a first process on record that was never checked (`matches` null with a file held: it ended before the
    ///   broker could look), whose warning a broker that stopped after the record never raised (verification nit 2
    ///   of a933684).
    ///
    /// Not for an installer package or a COM class, where Windows normally runs nothing as the account; not where no
    /// file was held, since nothing was compared; once per lease. The workload stays as it is, and nothing is held.
    pub fn unseen_at_close(&self) -> bool {
        self.prompt_kind == Some(PromptKind::Program)
            && self.file_held
            && !self.first_process_unseen
            && match &self.first_process {
                None => self.authenticated_wall.is_some() || self.sign_in_untold,
                Some(first) => first.3.is_none(),
            }
    }

    /// Whether the grant's `consumed` may be reported (H1, section 11.4): the provider answered `returned`, the
    /// account signed in, or the exchange ended other than `dropped`. A credential the provider dropped is reported
    /// void instead once it is closed (unless the account signed in after all), so its consumption is never reported.
    pub fn outcome_known(&self) -> bool {
        match self.state {
            ExchangeState::Dropped => false,
            ExchangeState::Released => self.provider_returned == Some(true),
            _ => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Line {
    n: u64,
    rec: Rec,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
struct Header {
    gen: u64,
}

/// A lease as the journal knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseView {
    pub open: LeaseOpen,
    pub deadline: Deadline,
    #[serde(default)]
    pub account_sid: Option<String>,
    #[serde(default)]
    pub logon: Option<(u32, String)>,
    #[serde(default)]
    pub process: Option<(u32, u64)>,
    #[serde(default)]
    pub desktop: Option<(String, u32)>,
    #[serde(default)]
    pub closing: Option<String>,
    #[serde(default)]
    pub done: BTreeSet<String>,
    /// `Some(true)`: closed and verified. `Some(false)`: closed but not verified (cleanup pending).
    #[serde(default)]
    pub closed: Option<bool>,
    #[serde(default)]
    pub details: Vec<String>,
    #[serde(default)]
    pub closed_wall: Option<i64>,
    /// The final state a broker reported to the server (`Step::Reported`).
    #[serde(default)]
    pub reported: Option<bool>,
    /// The profile folder waits for the next restart (`Step::ProfileAtRestart`, until `Step::ProfileDeleted`).
    #[serde(default)]
    pub profile_at_restart: bool,
    /// The access checks of the closure pass that decided `closed` (D25).
    #[serde(default)]
    pub checks: Vec<AccessCheck>,
    /// The disposal steps so far, folded over every pass (`Step::Disposal`).
    #[serde(default)]
    pub disposal: Vec<DisposalStep>,
    /// The image of the started process (`Step::ProcessStarted`).
    #[serde(default)]
    pub process_image: Option<String>,
    /// Native lease: the credential exchange (section 11.5).
    #[serde(default)]
    pub exchange: Option<ExchangeView>,
}

impl LeaseView {
    fn new(open: LeaseOpen) -> LeaseView {
        LeaseView {
            deadline: open.deadline.clone(),
            open,
            account_sid: None,
            logon: None,
            process: None,
            desktop: None,
            closing: None,
            done: BTreeSet::new(),
            closed: None,
            details: Vec::new(),
            closed_wall: None,
            reported: None,
            profile_at_restart: false,
            checks: Vec::new(),
            disposal: Vec::new(),
            process_image: None,
            exchange: None,
        }
    }

    /// The earliest a new step of this lease may be dated: its opening, and every date its exchange already shows
    /// (the release, the sign-in, the first process, the credential's close, the end of the work). A clock set back,
    /// or a `ClockReset` that lowers the mark, then never dates a step before one journaled ahead of it, or before the
    /// release, whose time is the release's own reading (W5SD-N2; display only).
    fn step_floor(&self) -> i64 {
        let x = self.exchange.as_ref();
        [
            x.and_then(|x| x.released_wall),
            x.and_then(|x| x.authenticated_wall),
            x.and_then(|x| x.started_wall),
            x.and_then(|x| x.credential_closed_wall),
            x.and_then(|x| x.workload_ended_wall),
        ]
        .into_iter()
        .flatten()
        .fold(self.open.opened_wall, i64::max)
    }

    fn apply(&mut self, step: &Step, wall: i64) {
        match step {
            Step::AccountCreated { sid } => self.account_sid = Some(sid.clone()),
            Step::DesktopGranted { logon_sid, session_id } => self.desktop = Some((logon_sid.clone(), *session_id)),
            Step::ProcessStarted { pid, created_at, image } => {
                self.process = Some((*pid, *created_at));
                self.process_image = Some(image.clone());
            }
            Step::ExchangePrepared {
                grant_id,
                prompt_kind,
                file_held,
                evidence_class,
                class_reason,
            } => {
                self.exchange.get_or_insert_with(|| ExchangeView {
                    prompt_kind: *prompt_kind,
                    file_held: *file_held,
                    evidence_class: *evidence_class,
                    class_reason: *class_reason,
                    ..ExchangeView::new(grant_id, wall)
                });
            }
            Step::FirstProcessUnseen => {
                if let Some(x) = self.exchange.as_mut() {
                    x.first_process_unseen = true;
                }
            }
            Step::SignInUntold => {
                if let Some(x) = self.exchange.as_mut() {
                    x.sign_in_untold = true;
                }
            }
            Step::MismatchAlerted => {
                if let Some(x) = self.exchange.as_mut() {
                    x.mismatch_alerted = true;
                }
            }
            Step::ProviderAck { returned } => {
                if let Some(x) = self.exchange.as_mut() {
                    x.provider_returned.get_or_insert(*returned);
                }
            }
            Step::Authenticated { session_id, logon_id } => {
                self.logon = Some((*session_id, logon_id.clone()));
                if let Some(x) = self.exchange.as_mut() {
                    if x.authenticated_wall.is_none() {
                        x.authenticated_wall = Some(wall);
                        x.signed_in_after_close = x.credential_closed_wall.is_some();
                    }
                    // N4: a logon session seen after `failed` wins.
                    if matches!(x.state, ExchangeState::Released | ExchangeState::Failed) {
                        x.state = ExchangeState::Authenticated;
                        x.reason = None;
                    }
                }
            }
            Step::CredentialClosed => {
                if let Some(x) = self.exchange.as_mut() {
                    x.credential_closed_wall.get_or_insert(wall);
                    x.enabled = false;
                }
            }
            Step::FirstProcess {
                pid,
                created_at,
                noticed_at,
                image,
                matches,
                sha256,
                clock_changed,
            } => {
                self.process = Some((*pid, *created_at));
                self.process_image = Some(image.clone());
                if let Some(x) = self.exchange.as_mut() {
                    let order = if *noticed_at != 0 { *noticed_at } else { *created_at };
                    // Decision 77: a record judged across a clock change replaces any but a mismatch.
                    let replaced = x.first_process.as_ref().is_none_or(|f| {
                        (*clock_changed && f.3 != Some(false))
                            || ExchangeView::first_process_replaced((x.first_process_order, f.3), order, *matches)
                    });
                    if replaced {
                        x.first_process = Some((*pid, *created_at, image.clone(), *matches));
                        x.first_process_order = order;
                        x.first_process_sha256 = sha256.clone();
                        x.first_process_clock = *clock_changed;
                        x.started_wall.get_or_insert(wall);
                    } else if let Some(first) = x.first_process.as_mut() {
                        // The recorded mismatch reported again for the same process, with the hash read since: the
                        // hash is added (W3V2-L2 journals the mismatch before the hash is read).
                        if first.0 == *pid && first.3 == Some(false) && *matches == Some(false) && sha256.is_some() {
                            x.first_process_sha256 = sha256.clone();
                        }
                    }
                    // N4: a process seen after `failed` wins, like a sign-in.
                    if matches!(
                        x.state,
                        ExchangeState::Released | ExchangeState::Authenticated | ExchangeState::Failed
                    ) {
                        x.state = ExchangeState::Started;
                        x.reason = None;
                    }
                    if x.workload == WorkloadState::NotStarted {
                        x.workload = WorkloadState::Running;
                    }
                }
            }
            Step::ExchangeEnded { state, reason } => {
                if let Some(x) = self.exchange.as_mut() {
                    // Only an exchange whose outcome is not known yet ends this way; a sign-in already seen wins.
                    if matches!(x.state, ExchangeState::Prepared | ExchangeState::Released) {
                        x.state = *state;
                        x.reason = *reason;
                    }
                }
            }
            Step::Workload { state, reason } => {
                // A mismatch ends the work for good: no later record makes the lease read as a clean close.
                if let Some(x) = self
                    .exchange
                    .as_mut()
                    .filter(|x| x.workload_reason != Some(ReasonCode::NativeMismatch))
                {
                    x.workload = *state;
                    x.workload_reason = *reason;
                    if matches!(
                        state,
                        WorkloadState::Ended | WorkloadState::NoProcess | WorkloadState::Terminated
                    ) {
                        x.workload_ended_wall.get_or_insert(wall);
                    }
                }
            }
            Step::LogonBound { session_id, logon_id } => self.logon = Some((*session_id, logon_id.clone())),
            Step::Closing { reason } => {
                if self.closing.is_none() {
                    self.closing = Some(reason.clone());
                }
            }
            Step::Closed {
                verified,
                details,
                checks,
            } => {
                // An access closure is final; an unverified one may later become closed (D25).
                if self.closed != Some(true) {
                    self.closed = Some(*verified);
                    self.details = details.clone();
                    self.checks = checks.clone();
                    self.closed_wall = Some(wall);
                }
            }
            Step::CleanupPending { details, checks } => {
                if self.closed != Some(true) {
                    self.closed = Some(false);
                    self.details = details.clone();
                    self.checks = checks.clone();
                    self.closed_wall.get_or_insert(wall);
                }
            }
            Step::Disposal { steps } => crate::cleanup::fold_disposal(&mut self.disposal, steps),
            Step::StartFailed { details } => self.details.push(details.clone()),
            // A verified report is final.
            Step::Reported { verified } if self.reported != Some(true) => self.reported = Some(*verified),
            Step::ProfileAtRestart if !self.done.contains("profile_deleted") => self.profile_at_restart = true,
            Step::ProfileDeleted => self.profile_at_restart = false,
            _ => {}
        }
        self.done.insert(step_name(step).to_string());
    }

    /// Access not closed yet (D25): something may still be able to act.
    pub fn is_open(&self) -> bool {
        self.closed != Some(true)
    }

    /// The disposal steps as recorded, or, before the first `Disposal` record of a lease with an account, as its
    /// steps show them: pending until the account and its profile are deleted, never done.
    pub fn disposal_steps(&self) -> Vec<DisposalStep> {
        if !self.disposal.is_empty() || self.open.account.is_none() {
            return self.disposal.clone();
        }
        let legacy = |step: &str, done: bool| DisposalStep {
            step: step.into(),
            result: if done { "done" } else { "pending" }.into(),
            attempts: u32::from(done),
            detail: None,
        };
        vec![
            legacy("account_deleted", self.has("account_deleted")),
            legacy("profile_deleted", self.has("profile_deleted")),
        ]
    }

    /// The disposal state (D25) at `now_wall`.
    pub fn disposal_state(&self, now_wall: i64) -> kajigger_jit_common::states::DisposalState {
        crate::cleanup::disposal_state(&self.disposal_steps(), self.closed_wall, now_wall)
    }

    /// Access is closed and disposal is neither complete nor given up: a disposal pass is due.
    pub fn disposal_open(&self, now_wall: i64) -> bool {
        use kajigger_jit_common::states::DisposalState as D;
        self.closed == Some(true) && matches!(self.disposal_state(now_wall), D::Pending | D::Retrying)
    }

    pub fn has(&self, step: &str) -> bool {
        self.done.contains(step)
    }

    /// A closure of the lease began: its `closing` step or a verdict (`closed` or `cleanup_pending`) is on record. Read
    /// before a closure pass writes anything, it tells a lease's first pass from a retry or a closure an earlier broker
    /// began (`cleanup::workload_end_step`).
    pub fn closure_begun(&self) -> bool {
        self.closing.is_some() || self.closed.is_some()
    }

    /// The grant a native lease's exchange used once it was released, else the lease's current grant: the last one
    /// held for it (`open.grant_id` follows each `GrantHeld`, so a fresh grant held after the first expired is the
    /// one named, `sidlease::hold_again`).
    pub fn exchange_grant(&self) -> Option<&str> {
        self.exchange
            .as_ref()
            .filter(|x| x.released_wall.is_some())
            .map(|x| x.grant_id.as_str())
            .or(self.open.grant_id.as_deref())
    }

    /// The hard end: deadline plus closure grace.
    pub fn hard_deadline(&self) -> Deadline {
        self.deadline.plus(self.open.grace_s)
    }
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// The step's name as stored in `LeaseView::done`.
pub fn step_name(step: &Step) -> &'static str {
    match step {
        Step::AccountCreated { .. } => "account_created",
        Step::ProfileLoaded => "profile_loaded",
        Step::DesktopGranted { .. } => "desktop_granted",
        Step::ProcessStarting => "process_starting",
        Step::ProcessStarted { .. } => "process_started",
        Step::CredentialReleased => "credential_released",
        Step::LogonBound { .. } => "logon_bound",
        Step::Paused { .. } => "paused",
        Step::Resumed => "resumed",
        Step::Closing { .. } => "closing",
        Step::JobEnded => "job_ended",
        Step::LoggedOff { .. } => "logged_off",
        Step::ProcessesEnded => "processes_ended",
        Step::AccountDisabled => "account_disabled",
        Step::RightsRemoved => "rights_removed",
        Step::DesktopRevoked => "desktop_revoked",
        Step::AccountDeleted => "account_deleted",
        Step::ProfileDeleted => "profile_deleted",
        Step::ProfileAtRestart => "profile_at_restart",
        Step::StagingRemoved => "staging_removed",
        Step::TaskRemoved => "task_removed",
        Step::StartFailed { .. } => "start_failed",
        Step::CleanupPending { .. } => "cleanup_pending",
        Step::Closed { .. } => "closed",
        Step::Disposal { .. } => "disposal",
        Step::ExchangePrepared { .. } => "exchange_prepared",
        Step::FirstProcessUnseen => "first_process_unseen",
        Step::SignInUntold => "sign_in_untold",
        Step::MismatchAlerted => "mismatch_alerted",
        Step::ProviderAck { .. } => "provider_ack",
        Step::Authenticated { .. } => "authenticated",
        Step::CredentialClosed => "credential_closed",
        Step::FirstProcess { .. } => "first_process",
        Step::ExchangeEnded { .. } => "exchange_ended",
        Step::Workload { .. } => "workload",
        Step::Reported { .. } => "reported",
    }
}

/// A lease the snapshot may drop (pure): closed with verification, that closure reported to the server by a broker,
/// no profile folder waiting for a restart, and closed more than a week ago. An unreported closure is kept until a
/// broker reports it.
fn prunable(l: &LeaseView, now_wall: i64) -> bool {
    use kajigger_jit_common::states::DisposalState as D;
    // Disposal that is still being retried keeps the record; one that needs someone is kept for a month.
    let disposal_settled = match l.disposal_state(now_wall) {
        D::Complete | D::NotRequired => true,
        D::Intervention => l.closed_wall.is_some_and(|w| now_wall - w > KEEP_INTERVENTION_S),
        D::Pending | D::Retrying => false,
    };
    l.closed == Some(true)
        && l.reported == Some(true)
        && !l.profile_at_restart
        && disposal_settled
        && l.closed_wall.is_some_and(|w| now_wall - w > KEEP_CLOSED_S)
}

/// A lease whose disposal needs someone (`intervention`) is kept this long.
const KEEP_INTERVENTION_S: i64 = 30 * 86_400;

/// Everything the journal says, folded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalState {
    pub consumed: BTreeMap<String, Consumed>,
    pub revoked: BTreeMap<String, String>,
    /// Lease IDs revoked without a record here (`Rec::RevokeLease`), with their boot.
    #[serde(default)]
    pub revoked_leases: BTreeMap<String, String>,
    pub leases: BTreeMap<String, LeaseView>,
    pub policy_floor: i64,
    #[serde(default)]
    pub policy_digest: Option<String>,
    pub control_halt: bool,
    #[serde(default)]
    pub clock: Option<ClockMark>,
    #[serde(default)]
    pub last_boot: Option<String>,
    /// Notes no broker has reported yet, oldest first, each once. Never pruned: a note leaves only when reported.
    #[serde(default)]
    pub notes: Vec<(String, String)>,
    /// Notes already reported (the latest [`REPORTED_NOTES_KEPT`]): the same note written again (the sweep finds the
    /// same unknown account every pass) is not relayed again.
    #[serde(default)]
    pub reported_notes: Vec<(String, String)>,
    /// Notes not kept because [`MAX_PENDING_NOTES`] were already waiting (a count since the journal began), and the
    /// count the broker has reported (one summary event covers each increase).
    #[serde(default)]
    pub notes_dropped: u64,
    #[serde(default)]
    pub notes_dropped_reported: u64,
    /// Contract 2: native grants held for prepared leases (section 11.4), by grant ID.
    #[serde(default)]
    pub held: BTreeMap<String, Held>,
    /// Contract 2: grants journaled void (D23), by grant ID.
    #[serde(default)]
    pub voided: BTreeMap<String, Voided>,
    /// Contract 2: grants whose `grant_state` is in the outbox.
    #[serde(default)]
    pub fate_reported: BTreeSet<String>,
    /// Contract 2: attempts of this boot (D23), by attempt ID.
    #[serde(default)]
    pub attempts: BTreeMap<String, AttemptRec>,
    /// Contract 2 (D30): offline launches by `policy::launch_key` (policy revision and rule). Older revisions are
    /// dropped when a newer policy is accepted.
    #[serde(default)]
    pub offline_launches: BTreeMap<String, u32>,
    /// Decision 84: the newest authentic bundle refused above the policy floor, until a policy of at least its
    /// revision is accepted.
    #[serde(default)]
    pub policy_refused: Option<crate::policy::RefusedBundle>,
    /// D3-01: the boot in which the journal was rebuilt from a lenient read ([`Journal::open`]). Records of that boot
    /// may be lost (a grant consumed before the damage could look unused), so no new privileged work starts until the
    /// device restarts; closures go on. Kept in the snapshot only (no record), dropped in another boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub damaged_boot: Option<String>,
}

/// Most notes waiting to be reported; more are counted, not kept.
pub const MAX_PENDING_NOTES: usize = 300;

/// How many reported notes the journal remembers, to ignore the same note written again.
pub const REPORTED_NOTES_KEPT: usize = 500;

impl JournalState {
    pub fn apply(&mut self, rec: &Rec) {
        match rec {
            Rec::Boot {
                boot_id,
                wall,
                interrupt_ms,
                ..
            } => {
                self.last_boot = Some(boot_id.clone());
                let mark = ClockMark {
                    wall: *wall,
                    interrupt_ms: *interrupt_ms,
                    boot_id: boot_id.clone(),
                };
                self.observe_clock(&mark);
            }
            Rec::Clock { mark } => self.observe_clock(mark),
            Rec::ClockReset { mark } => self.clock = Some(mark.clone()),
            Rec::Policy { revision, digest, .. } => {
                if self.policy_refused.as_ref().is_some_and(|r| *revision >= r.revision) {
                    self.policy_refused = None;
                }
                if *revision >= self.policy_floor {
                    self.policy_floor = *revision;
                    self.policy_digest = Some(digest.clone());
                    // A count belongs to one policy revision (D30): a newer bundle starts its rules at zero.
                    let floor = self.policy_floor;
                    self.offline_launches.retain(|k, _| {
                        k.split_once(':')
                            .and_then(|(r, _)| r.parse::<i64>().ok())
                            .is_some_and(|r| r >= floor)
                    });
                }
            }
            Rec::OfflineLaunch {
                rule_id,
                policy_revision,
            } => {
                let n = self
                    .offline_launches
                    .entry(crate::policy::launch_key(rule_id, *policy_revision))
                    .or_insert(0);
                *n = n.saturating_add(1);
            }
            Rec::PolicyRefused { revision, status } => {
                if self.policy_refused.as_ref().is_none_or(|r| *revision >= r.revision) {
                    self.policy_refused = Some(crate::policy::RefusedBundle {
                        revision: *revision,
                        status: status.clone(),
                    });
                }
            }
            Rec::Halt { on, .. } => self.control_halt = *on,
            Rec::RevokeGrant { grant_id, boot_id } => {
                self.revoked.insert(grant_id.clone(), boot_id.clone());
            }
            Rec::RevokeLease { lease_id, boot_id } => {
                self.revoked_leases.insert(lease_id.clone(), boot_id.clone());
            }
            Rec::Consume(c) => {
                self.consumed.insert(c.grant_id.clone(), c.clone());
                self.held.remove(&c.grant_id);
                self.attempt_used(c, AttemptState::Ready);
            }
            Rec::GrantHeld(h) => {
                // A grant already consumed or void is never held again.
                if !self.consumed.contains_key(&h.grant_id) && !self.voided.contains_key(&h.grant_id) {
                    self.held.insert(h.grant_id.clone(), h.clone());
                    // The lease's current grant: a fresh grant held after the first expired (`hold_again`) is the one
                    // its reports and its closure after a restart name, not the first, which is void.
                    if let Some(v) = self.leases.get_mut(&h.lease_id) {
                        v.open.grant_id = Some(h.grant_id.clone());
                    }
                }
            }
            Rec::GrantVoid(v) => {
                // The first fate is final (D23): a consumed grant is never voided, except a native credential the
                // provider dropped, once it was closed (section 11.4), only while its consumption was never reported,
                // and only when its exchange ended `dropped` (W3-L3: a late sign-in keeps it consumed).
                let consumed = self.consumed.get(&v.grant_id);
                let exchange_dropped = consumed
                    .and_then(|c| c.lease_id.as_ref())
                    .and_then(|l| self.leases.get(l))
                    .and_then(|l| l.exchange.as_ref())
                    .is_some_and(|x| x.state == ExchangeState::Dropped);
                let dropped = v.reason == Some(ReasonCode::CredentialDropped)
                    && !self.fate_reported.contains(&v.grant_id)
                    && exchange_dropped;
                let consumed = consumed.is_some();
                if !consumed || dropped {
                    self.held.remove(&v.grant_id);
                    self.voided.entry(v.grant_id.clone()).or_insert_with(|| v.clone());
                }
            }
            Rec::GrantStateReported { grant_id } => {
                self.fate_reported.insert(grant_id.clone());
            }
            Rec::NativeRelease {
                lease_id,
                consumed,
                auth_s,
            } => {
                // One record: the grant consumed and the exchange released, together (section 11.4). Only a grant
                // still held for this lease is released (W3-M2): one already void or consumed keeps its first fate.
                if !self
                    .held
                    .get(&consumed.grant_id)
                    .is_some_and(|h| h.lease_id == *lease_id)
                {
                    return;
                }
                self.held.remove(&consumed.grant_id);
                self.consumed.insert(consumed.grant_id.clone(), consumed.clone());
                self.attempt_used(consumed, AttemptState::Released);
                let clock = self.clock.as_ref().map(|c| c.wall);
                if let Some(v) = self.leases.get_mut(lease_id) {
                    let wall = clock.unwrap_or(consumed.at_wall).max(consumed.at_wall);
                    let x = v
                        .exchange
                        .get_or_insert_with(|| ExchangeView::new(&consumed.grant_id, wall));
                    if x.released_wall.is_none() {
                        // The grant the exchange used: `exchange_prepared` named the first one held, and a fresh one
                        // may have been held since (`hold_again`).
                        x.grant_id = consumed.grant_id.clone();
                        x.released_wall = Some(consumed.at_wall);
                        x.auth_s = *auth_s;
                        x.enabled = true;
                        if x.state == ExchangeState::Prepared {
                            x.state = ExchangeState::Released;
                        }
                    }
                    v.done.insert("released".into());
                }
            }
            Rec::AttemptOpen(a) => {
                self.attempts.entry(a.attempt_id.clone()).or_insert_with(|| a.clone());
            }
            Rec::AttemptEnd { attempt_id, state, .. } => {
                if let Some(a) = self.attempts.get_mut(attempt_id) {
                    a.ended.get_or_insert(*state);
                }
            }
            Rec::LeaseOpen(o) => {
                self.leases
                    .entry(o.lease_id.clone())
                    .or_insert_with(|| LeaseView::new(o.clone()));
            }
            Rec::LeaseStep { lease_id, step, .. } => {
                let clock = self.clock.as_ref().map(|c| c.wall);
                if let Some(v) = self.leases.get_mut(lease_id) {
                    let floor = v.step_floor();
                    let wall = clock.unwrap_or(floor).max(floor);
                    v.apply(step, wall);
                }
            }
            Rec::LeaseDeadline { lease_id, deadline } => {
                if let Some(v) = self.leases.get_mut(lease_id) {
                    v.deadline = deadline.clone();
                }
            }
            Rec::Task { .. } => {}
            Rec::Note { category, message } => {
                let note = (category.clone(), message.clone());
                if !self.notes.contains(&note) && !self.reported_notes.contains(&note) {
                    if self.notes.len() < MAX_PENDING_NOTES {
                        self.notes.push(note);
                    } else {
                        self.notes_dropped += 1;
                    }
                }
            }
            Rec::NotesDroppedReported { total } => {
                self.notes_dropped_reported = self.notes_dropped_reported.max(*total);
            }
            Rec::NoteReported { category, message } => {
                let note = (category.clone(), message.clone());
                self.notes.retain(|n| *n != note);
                if !self.reported_notes.contains(&note) {
                    self.reported_notes.push(note);
                    if self.reported_notes.len() > REPORTED_NOTES_KEPT {
                        self.reported_notes.remove(0);
                    }
                }
            }
        }
    }

    /// A consumed grant's attempt ends with it (`state`), unless it already ended.
    fn attempt_used(&mut self, c: &Consumed, state: AttemptState) {
        if let Some(a) = c.attempt_id.as_ref().and_then(|id| self.attempts.get_mut(id)) {
            a.ended.get_or_insert(state);
        }
    }

    /// Attempts sent and never ended or used: after a restart they are stale (their artifacts are gone).
    pub fn open_attempts(&self) -> impl Iterator<Item = &AttemptRec> {
        self.attempts.values().filter(|a| a.ended.is_none())
    }

    fn observe_clock(&mut self, mark: &ClockMark) {
        self.clock = Some(match &self.clock {
            Some(old) => crate::clock::later_mark(old, mark),
            None => mark.clone(),
        });
    }

    /// Whether a grant ID or nonce was already consumed, or the grant was journaled void or is held for a prepared
    /// lease: none of these is ever redeemed again.
    pub fn is_consumed(&self, grant_id: &str, nonce: &str) -> bool {
        self.consumed.contains_key(grant_id)
            || self.voided.contains_key(grant_id)
            || self.held.contains_key(grant_id)
            || self.consumed.values().any(|c| c.nonce == nonce)
            || self.held.values().any(|h| h.nonce == nonce)
    }

    /// A grant's fate as journaled (D23). `None`: the journal never heard of it.
    pub fn fate(&self, grant_id: &str) -> Option<Fate> {
        if self.voided.contains_key(grant_id) {
            Some(Fate::Void)
        } else if self.consumed.contains_key(grant_id) {
            Some(Fate::Consumed)
        } else if self.held.contains_key(grant_id) {
            Some(Fate::Held)
        } else {
            None
        }
    }

    /// Grants whose fate (consumed or void) is journaled and whose `grant_state` was not stored yet. A consumed grant
    /// of a native lease waits until its exchange's outcome is known (section 11.4).
    pub fn unreported_fates(&self) -> Vec<(String, Fate)> {
        let mut out = Vec::new();
        for id in self.voided.keys() {
            if !self.fate_reported.contains(id) {
                out.push((id.clone(), Fate::Void));
            }
        }
        for (id, c) in &self.consumed {
            if self.fate_reported.contains(id) || self.voided.contains_key(id) || c.grant_type == "local" {
                continue;
            }
            let native_pending = c.lease_id.as_ref().is_some_and(|l| {
                self.leases
                    .get(l)
                    .and_then(|v| v.exchange.as_ref())
                    .is_some_and(|x| !x.outcome_known())
            });
            if !native_pending {
                out.push((id.clone(), Fate::Consumed));
            }
        }
        out
    }

    /// Whether the journal was rebuilt from a damaged read in the boot of the last `Boot` record (the current one,
    /// once the broker started): new privileged work is refused until the device restarts (D3-01, design 16.3).
    pub fn rebuilt_this_boot(&self) -> bool {
        self.damaged_boot.is_some() && self.damaged_boot == self.last_boot
    }

    /// Whether a grant ID was revoked, or a lease ID revoked without a record (`Rec::RevokeLease`): grant checks ask
    /// both for the grant's ID and for the lease ID it names.
    pub fn is_revoked(&self, id: &str) -> bool {
        self.revoked.contains_key(id) || self.revoked_leases.contains_key(id)
    }

    /// Leases that may still hold something on the machine.
    pub fn open_leases(&self) -> impl Iterator<Item = &LeaseView> {
        self.leases.values().filter(|l| l.is_open())
    }

    /// Leases closed with verification whose closure no broker reported to the server (`Step::Reported`).
    pub fn unreported_closures(&self) -> impl Iterator<Item = &LeaseView> {
        self.leases
            .values()
            .filter(|l| l.closed == Some(true) && l.reported != Some(true))
    }

    /// Closed leases whose profile folder waits for a restart (`Step::ProfileAtRestart`) and whose SID is known.
    pub fn profiles_at_restart(&self) -> impl Iterator<Item = &LeaseView> {
        self.leases
            .values()
            .filter(|l| l.profile_at_restart && l.account_sid.is_some() && l.open.account.is_some())
    }

    /// Drops what can no longer matter: consumption and revocation records of other boots (grants are bound to the
    /// boot, so they can never be redeemed again) and leases closed with verification more than a week ago.
    fn prune(&mut self, now: &Now) {
        self.consumed.retain(|_, c| c.boot_id == now.boot_id);
        self.revoked.retain(|_, boot| *boot == now.boot_id);
        self.revoked_leases.retain(|_, boot| *boot == now.boot_id);
        // A fate is kept until its `grant_state` is stored; grants of another boot can never be redeemed again.
        let reported = self.fate_reported.clone();
        self.voided
            .retain(|id, v| v.boot_id == now.boot_id || !reported.contains(id));
        self.held.retain(|_, h| h.boot_id == now.boot_id);
        let known: BTreeSet<String> = self.voided.keys().chain(self.consumed.keys()).cloned().collect();
        self.fate_reported.retain(|id| known.contains(id));
        self.attempts
            .retain(|_, a| a.boot_id == now.boot_id && a.ended.is_none());
        self.leases.retain(|_, l| !prunable(l, now.wall));
        if self.damaged_boot.as_deref() != Some(now.boot_id.as_str()) {
            self.damaged_boot = None;
        }
    }
}

#[derive(Debug)]
pub enum JournalError {
    /// The journal cannot be written (or was found damaged): no new privileged work (design 16.3).
    Unavailable(String),
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JournalError::Unavailable(m) => write!(f, "the journal cannot be written: {m}"),
        }
    }
}

impl std::error::Error for JournalError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Snapshot {
    gen: u64,
    upto_n: u64,
    state: JournalState,
}

/// What a read found.
#[derive(Debug, Clone)]
pub struct ReadResult {
    pub state: JournalState,
    pub gen: u64,
    pub last_n: u64,
    /// Damaged lines skipped (only in a lenient read; a strict read fails instead).
    pub damaged: usize,
    /// The snapshot was damaged, missing, or older than its logs (only in a lenient read): the state holds only what
    /// the logs hold, so records folded into the lost snapshot (leases opened before the last compaction among them)
    /// are missing. Accounts of such leases are found by their registry markers ([`crate::supervisor::orphans`]).
    pub snapshot_lost: bool,
}

fn open_shared_read(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Readers allow everything, so the writer can append and replace the file while they read.
        o.share_mode(0x1 | 0x2 | 0x4);
    }
    o.open(path)
}

fn open_append(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.append(true).create(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Readers may read; the file may be replaced (renamed over) only by this writer after it closed it.
        o.share_mode(0x1 | 0x4);
    }
    o.open(path)
}

/// Writes `data` to a temporary file next to `path`, flushes it, and moves it over `path`.
fn replace_with(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    // The service moves with write-through; tests use the plain rename (same atomicity, no Windows-only code).
    #[cfg(all(windows, not(test)))]
    {
        crate::sys::fs::replace_file(&tmp, path)
    }
    #[cfg(any(not(windows), test))]
    {
        std::fs::rename(&tmp, path)
    }
}

/// One log as read: its header generation (`None` when the header is damaged, only in a lenient read) and its records.
type LogRead = (Option<u64>, Vec<Line>);

/// Reads one log: its header generation and the records after it. A torn last line is ignored; a damaged line
/// elsewhere (or a damaged header, or a line over [`MAX_LINE`]) is an error unless `lenient`.
fn read_log(path: &Path, lenient: bool, damaged: &mut usize) -> io::Result<Option<LogRead>> {
    let file = match open_shared_read(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut reader = BufReader::new(file);
    let mut raw = Vec::new();
    let mut lines: Vec<(Vec<u8>, bool)> = Vec::new();
    loop {
        raw.clear();
        let n = io::Read::take(&mut reader, MAX_LINE as u64 + 1).read_until(b'\n', &mut raw)?;
        if n == 0 {
            break;
        }
        let complete = raw.last() == Some(&b'\n');
        if !complete && raw.len() > MAX_LINE {
            if !lenient {
                return Err(io::Error::other("a journal line is too long"));
            }
            // Skip the rest of the line; it stays in the list as an unreadable line, counted damaged below.
            loop {
                raw.clear();
                let n = io::Read::take(&mut reader, MAX_LINE as u64).read_until(b'\n', &mut raw)?;
                if n == 0 || raw.last() == Some(&b'\n') {
                    break;
                }
            }
            lines.push((b"\0".to_vec(), true));
            continue;
        }
        lines.push((raw.clone(), complete));
    }
    let Some((first, first_complete)) = lines.first() else {
        return Ok(Some((Some(0), Vec::new())));
    };
    let gen = match serde_json::from_slice::<Header>(first.trim_ascii_end()) {
        Ok(h) => Some(h.gen),
        Err(_) if lines.len() == 1 && !first_complete => return Ok(Some((Some(0), Vec::new()))),
        Err(_) if lenient => {
            *damaged += 1;
            None
        }
        Err(_) => return Err(io::Error::other("the journal header is damaged")),
    };
    let mut out = Vec::new();
    let count = lines.len();
    for (i, (bytes, complete)) in lines.into_iter().enumerate().skip(1) {
        let last = i + 1 == count;
        match serde_json::from_slice::<Line>(bytes.trim_ascii_end()) {
            Ok(line) if complete || !last => out.push(line),
            // A torn last line: the write never finished, so its mutation never started.
            _ if last && !complete => {}
            Ok(_) => {}
            Err(_) if lenient => *damaged += 1,
            Err(_) => return Err(io::Error::other(format!("journal line {} is damaged", i + 1))),
        }
    }
    Ok(Some((gen, out)))
}

fn read_snapshot(dir: &Path) -> io::Result<Option<Snapshot>> {
    match std::fs::read(dir.join(SNAPSHOT)) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| io::Error::other("the journal snapshot is damaged")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// How many times [`read_state`] reads again while the files are from different generations (a compaction).
const READ_TRIES: u32 = 10;

/// Reads the whole journal (snapshot, broker log, cleanup log). Retries while a compaction is in progress.
///
/// A lenient read never stays stuck on a damaged, missing, or outdated snapshot (D3-01): when the files still do not
/// match after every retry, it reads once more as a salvage. Every record of both logs that the snapshot does not
/// cover is applied whatever its generation (records are facts; applying one twice changes nothing that matters for
/// closing), and the result says `snapshot_lost`. A compaction never leaves the snapshot missing or older than the
/// logs (it writes the snapshot first, then the logs), so files that stay that way were damaged or deleted. A strict
/// read fails instead, as before.
pub fn read_state(dir: &Path, lenient: bool) -> io::Result<ReadResult> {
    let mut last_err = None;
    for attempt in 0..READ_TRIES {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        match read_once(dir, lenient, false) {
            Ok(Some(r)) => return Ok(r),
            Ok(None) => continue,
            Err(e) => last_err = Some(e),
        }
    }
    if lenient {
        match read_once(dir, true, true) {
            Ok(Some(r)) => return Ok(r),
            Ok(None) => {}
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::other("the journal snapshot is missing or does not match its logs (or kept changing while read)")
    }))
}

/// `Ok(None)` when the files are from different generations (a compaction was in progress) or, in a lenient read,
/// the snapshot could not be read (it may have been replaced while read). With `salvage` (lenient only), neither
/// stops the read: see [`read_state`].
fn read_once(dir: &Path, lenient: bool, salvage: bool) -> io::Result<Option<ReadResult>> {
    let mut damaged = 0;
    let mut lost = false;
    let snap = match read_snapshot(dir) {
        Ok(s) => s,
        Err(e) if !lenient => return Err(e),
        Err(_) if !salvage => return Ok(None),
        Err(_) => {
            damaged += 1;
            lost = true;
            None
        }
    };
    let (gen, upto, mut state) = match snap {
        Some(s) => (s.gen, s.upto_n, s.state),
        None => (0, 0, JournalState::default()),
    };
    let broker = read_log(&dir.join(BROKER_LOG), lenient, &mut damaged)?;
    let cleanup = read_log(&dir.join(CLEANUP_LOG), lenient, &mut damaged)?;
    // The highest generation any log names: after a salvage, the next compaction goes above it.
    let mut log_top = 0;
    let mut last_n = upto;
    if let Some((log_gen, lines)) = broker {
        // A log newer than the snapshot: read in the middle of a compaction. An older one (a crash between writing
        // the snapshot and replacing the log) holds only records the snapshot already has. Records are numbered
        // across generations, so in a salvage the ones the snapshot covers are still recognized.
        let matches = match log_gen {
            Some(g) => g == gen || (g < gen && lines.iter().all(|l| l.n <= upto)),
            None => false,
        };
        if !matches {
            if !salvage {
                return Ok(None);
            }
            lost = true;
        }
        log_top = log_top.max(log_gen.unwrap_or(0));
        for line in lines {
            if line.n > upto {
                state.apply(&line.rec);
                last_n = last_n.max(line.n);
            }
        }
    }
    if let Some((log_gen, lines)) = cleanup {
        log_top = log_top.max(log_gen.unwrap_or(0));
        match log_gen {
            Some(g) if g == gen => lines.iter().for_each(|l| state.apply(&l.rec)),
            // Empty, or already folded into the newer snapshot.
            Some(g) if g < gen || lines.is_empty() => {}
            _ if !salvage => return Ok(None),
            _ => {
                lost = true;
                lines.iter().for_each(|l| state.apply(&l.rec));
            }
        }
    }
    Ok(Some(ReadResult {
        state,
        gen: if lost { gen.max(log_top) } else { gen },
        last_n,
        damaged,
        snapshot_lost: lost,
    }))
}

/// The broker's journal: the only writer of `broker.jnl`. The caller holds `broker.lock` for the writer's life.
pub struct Journal {
    dir: PathBuf,
    file: Option<File>,
    gen: u64,
    next_n: u64,
    records_since_compact: u64,
    bytes_since_compact: u64,
    cleanup_len: u64,
    state: JournalState,
    healthy: bool,
    problem: Option<String>,
    /// The size of the snapshot this journal last wrote: a snapshot found missing or of another size (deleted,
    /// quarantined, or damaged by something else) is written again at the next [`Journal::maybe_compact`] (D3-01).
    snap_len: u64,
    /// The clock that dates lease steps ([`Journal::set_clock`]).
    clock: Option<Box<dyn Fn() -> Now + Send>>,
}

impl Journal {
    /// Opens the journal for writing. The caller holds `broker.lock` and, during this call, the cleanup lock (the
    /// open compacts, which replaces `cleanup.jnl`).
    ///
    /// A journal that only a lenient read can read (damaged lines, or a damaged, missing, or outdated snapshot) is
    /// rebuilt from that read: the lenient read is compacted into a fresh generation, and the count of damaged lines
    /// (at least 1) is returned for the broker's `journal_repaired` event. A broker that could not open its journal
    /// would close nothing (D3-01), so damage never stops the open. It still keeps new privileged work fail-closed
    /// (design 16.3): unless `boot_changed` (every grant of an earlier boot is void, so losing consumption records
    /// cannot let one be redeemed twice), the rebuilt state refuses new privileged work for the rest of boot `boot_id`
    /// ([`JournalState::rebuilt_this_boot`]). Only an unreadable folder (an I/O error) fails the open.
    pub fn open(dir: &Path, boot_changed: bool, boot_id: &str) -> io::Result<(Journal, usize)> {
        let (mut read, damaged) = match read_state(dir, false) {
            Ok(r) => (r, 0),
            Err(e) => {
                let r = read_state(dir, true).map_err(|_| e)?;
                let d = r.damaged.max(1);
                (r, d)
            }
        };
        if damaged > 0 && !boot_changed {
            read.state.damaged_boot = Some(boot_id.to_string());
        }
        let mut j = Journal {
            dir: dir.to_path_buf(),
            file: None,
            gen: read.gen,
            next_n: read.last_n + 1,
            records_since_compact: 0,
            bytes_since_compact: 0,
            cleanup_len: 0,
            state: read.state,
            healthy: true,
            problem: None,
            snap_len: 0,
            clock: None,
        };
        // Always start from a clean generation: it folds the cleanup log, drops a torn tail, and proves the
        // folder is writable before anything else happens.
        j.compact_inner(None)?;
        Ok((j, damaged))
    }

    pub fn state(&self) -> &JournalState {
        &self.state
    }

    pub fn healthy(&self) -> bool {
        self.healthy
    }

    /// Gives the journal the clock that dates lease steps. The fold dates a `LeaseStep` by the last clock mark, and
    /// the broker's own marks come only in the first seconds of each minute, so every step of a minute took that
    /// minute's mark (S1.1: `workload.ended_at` before the release). With a clock, [`Journal::append`] writes a fresh
    /// `Clock` mark ahead of a step whenever the last mark is older than the current second: each step is dated to its
    /// own second, never before an earlier step (the fold keeps the later mark, also across a clock set back, whose
    /// detection is unchanged). The record format does not change.
    pub fn set_clock(&mut self, clock: impl Fn() -> Now + Send + 'static) {
        self.clock = Some(Box::new(clock));
    }

    /// Writes one record and flushes it to disk, then applies it. Fails (and marks the journal unhealthy) when the
    /// write or flush fails; the caller must then not perform the mutation the record announced. A lease step gets a
    /// fresh clock mark first when it needs one ([`Journal::set_clock`]).
    pub fn append(&mut self, rec: Rec) -> Result<(), JournalError> {
        if matches!(rec, Rec::LeaseStep { .. }) {
            if let Some(now) = self.clock.as_ref().map(|c| c()) {
                if step_needs_mark(self.state.clock.as_ref(), &now) {
                    self.write(Rec::Clock { mark: (&now).into() })?;
                }
            }
        }
        self.write(rec)
    }

    fn write(&mut self, rec: Rec) -> Result<(), JournalError> {
        if !self.healthy {
            return Err(JournalError::Unavailable(self.problem.clone().unwrap_or_default()));
        }
        let line = Line { n: self.next_n, rec };
        let mut text = serde_json::to_vec(&line).map_err(|e| self.fail(e.to_string()))?;
        text.push(b'\n');
        if text.len() > MAX_LINE {
            return Err(JournalError::Unavailable("a record is too large".into()));
        }
        let file = match self.file.as_mut() {
            Some(f) => f,
            None => return Err(self.fail("the journal is not open".into())),
        };
        if let Err(e) = file.write_all(&text).and_then(|_| file.sync_all()) {
            return Err(self.fail(e.to_string()));
        }
        self.state.apply(&line.rec);
        self.next_n += 1;
        self.records_since_compact += 1;
        self.bytes_since_compact += text.len() as u64;
        Ok(())
    }

    /// Journals a revoke (`RevokeGrant` or `RevokeLease`; any other record is [`Journal::append`]ed as it is). A
    /// revoke already in the state for this boot is not written again: the server sends every unexpired revoke again
    /// after each `register`, and accepting one twice changes nothing. Unlike other records, a revoke the journal
    /// cannot write is applied to the in-memory state anyway (W3V2-L7): the grant checks read
    /// [`JournalState::is_revoked`] there, so it keeps refusing, and the snapshot that makes the journal writable again
    /// ([`Journal::try_recover`]) writes it before the journal counts as healthy. Applying a revoke unwritten only
    /// ever refuses more. A broker that stops before the recovery loses it; the server's resend after `register`
    /// brings it back. Returns the write's error, which the caller logs.
    pub fn append_revoke(&mut self, rec: Rec) -> Result<(), JournalError> {
        let known = match &rec {
            Rec::RevokeGrant { grant_id, boot_id } => self.state.revoked.get(grant_id) == Some(boot_id),
            Rec::RevokeLease { lease_id, boot_id } => self.state.revoked_leases.get(lease_id) == Some(boot_id),
            _ => return self.append(rec),
        };
        if known {
            return Ok(());
        }
        let kept = rec.clone();
        let written = self.append(rec);
        if written.is_err() {
            self.state.apply(&kept);
        }
        written
    }

    fn fail(&mut self, msg: String) -> JournalError {
        self.healthy = false;
        self.problem = Some(msg.clone());
        self.file = None;
        JournalError::Unavailable(msg)
    }

    /// Compacts when the log grew enough (and prunes what no longer matters).
    pub fn maybe_compact(&mut self, now: &Now, cleanup_lock: impl FnOnce() -> io::Result<Box<dyn std::any::Any>>) {
        let cleanup_big = std::fs::metadata(self.dir.join(CLEANUP_LOG)).is_ok_and(|m| m.len() > COMPACT_BYTES / 4);
        // A snapshot deleted or changed behind the broker's back is written again from memory (D3-01): until then
        // the supervisor and the sweep could read only the logs.
        let snap_changed = std::fs::metadata(self.dir.join(SNAPSHOT)).map_or(true, |m| m.len() != self.snap_len);
        if !self.healthy
            || (self.records_since_compact < COMPACT_RECORDS
                && self.bytes_since_compact < COMPACT_BYTES
                && !cleanup_big
                && !snap_changed)
        {
            return;
        }
        match cleanup_lock() {
            Ok(guard) => {
                if let Err(e) = self.compact_inner(Some(now)) {
                    self.healthy = false;
                    self.problem = Some(e.to_string());
                }
                drop(guard);
            }
            Err(e) => log::warn!("journal compaction postponed: {e}"),
        }
    }

    /// Tries to make an unhealthy journal writable again by compacting into a fresh generation. The in-memory state
    /// never included a record that failed, except a revoke ([`Journal::append_revoke`]), which the new snapshot
    /// therefore writes before the journal counts as healthy (W3V2-L7).
    pub fn try_recover(&mut self, now: &Now) -> bool {
        if self.healthy {
            return true;
        }
        match self.compact_inner(Some(now)) {
            Ok(()) => {
                self.healthy = true;
                self.problem = None;
                true
            }
            Err(e) => {
                self.problem = Some(e.to_string());
                false
            }
        }
    }

    /// Folds records other processes appended to `cleanup.jnl` since the last look.
    pub fn refresh_cleanup(&mut self) {
        let path = self.dir.join(CLEANUP_LOG);
        let Ok(meta) = std::fs::metadata(&path) else { return };
        if meta.len() == self.cleanup_len {
            return;
        }
        let mut damaged = 0;
        if let Ok(Some((gen, lines))) = read_log(&path, true, &mut damaged) {
            if gen == Some(self.gen) {
                // Re-applying earlier lines is harmless: every record is a fact.
                for line in lines {
                    self.state.apply(&line.rec);
                }
                self.cleanup_len = meta.len();
            }
        }
    }

    /// Snapshot of the current state as generation `gen + 1`, then empty logs of that generation. The caller holds
    /// the cleanup lock (or is opening the journal, before any other writer can run).
    fn compact_inner(&mut self, now: Option<&Now>) -> io::Result<()> {
        self.file = None;
        // Fold whatever the cleanup log holds now; nobody appends while the cleanup lock is held.
        let cleanup = self.dir.join(CLEANUP_LOG);
        let mut damaged = 0;
        if let Ok(Some((gen, lines))) = read_log(&cleanup, true, &mut damaged) {
            if gen == Some(self.gen) {
                for line in lines {
                    self.state.apply(&line.rec);
                }
            }
        }
        if let Some(now) = now {
            self.state.prune(now);
        }
        let gen = self.gen + 1;
        let snap = Snapshot {
            gen,
            upto_n: self.next_n - 1,
            state: self.state.clone(),
        };
        let bytes = serde_json::to_vec(&snap).map_err(io::Error::other)?;
        replace_with(&self.dir.join(SNAPSHOT), &bytes)?;
        self.snap_len = bytes.len() as u64;
        let mut header = serde_json::to_vec(&Header { gen }).map_err(io::Error::other)?;
        header.push(b'\n');
        replace_with(&self.dir.join(BROKER_LOG), &header)?;
        replace_with(&cleanup, &header)?;
        self.gen = gen;
        self.cleanup_len = header.len() as u64;
        self.records_since_compact = 0;
        self.bytes_since_compact = 0;
        self.file = Some(open_append(&self.dir.join(BROKER_LOG))?);
        Ok(())
    }
}

/// Whether a lease step written at `now` needs a clock mark ahead of it: the last mark is older than the current second
/// (or there is none). A mark later than `now` (a clock set back) is left as the high-water mark that dates the step.
fn step_needs_mark(last: Option<&ClockMark>, now: &Now) -> bool {
    last.is_none_or(|m| m.wall < now.wall)
}

/// Appends records to `cleanup.jnl` (supervisor and sweep). The caller holds the cleanup lock. A batch that holds a lease
/// step gets a clock mark of the current reading ahead of it, so its steps are dated to now (see
/// [`Journal::set_clock`]).
pub fn append_cleanup(dir: &Path, recs: &[Rec]) -> io::Result<()> {
    append_cleanup_at(dir, recs, &crate::sys::time::now())
}

fn append_cleanup_at(dir: &Path, recs: &[Rec], now: &Now) -> io::Result<()> {
    let marked: Vec<Rec>;
    let recs = if recs.iter().any(|r| matches!(r, Rec::LeaseStep { .. })) {
        marked = std::iter::once(Rec::Clock { mark: now.into() })
            .chain(recs.iter().cloned())
            .collect();
        &marked[..]
    } else {
        recs
    };
    let path = dir.join(CLEANUP_LOG);
    let mut damaged = 0;
    // The header must exist, with the snapshot's generation.
    let snap_gen = read_snapshot(dir).ok().flatten().map(|s| s.gen);
    let fresh_header = |gen: u64| -> io::Result<()> {
        let mut header = serde_json::to_vec(&Header { gen }).map_err(io::Error::other)?;
        header.push(b'\n');
        replace_with(&path, &header)
    };
    match (read_log(&path, true, &mut damaged)?, snap_gen) {
        (Some((Some(g), _)), Some(gen)) if g == gen => {}
        // Older than the snapshot: a compaction folded its lines into the snapshot and stopped before replacing it
        // (the caller holds the cleanup lock, so nothing was appended since). A fresh log of the snapshot's
        // generation loses nothing.
        (Some((Some(g), _)), Some(gen)) if g < gen => fresh_header(gen)?,
        (Some((_, lines)), Some(gen)) if lines.is_empty() => fresh_header(gen)?,
        // Newer than the snapshot, or no readable snapshot at all (D3-01): appended as it is, where the lenient read
        // (which applies such a log whatever its generation) and the broker (which folds the log of its own
        // generation) still find the records. Refusing would leave every closure unrecorded.
        (Some(_), _) => {}
        (None, Some(gen)) => fresh_header(gen)?,
        (None, None) => {
            let mut d = 0;
            let gen = read_log(&dir.join(BROKER_LOG), true, &mut d)
                .ok()
                .flatten()
                .and_then(|(g, _)| g)
                .unwrap_or(0);
            fresh_header(gen)?
        }
    }
    let mut file = open_append(&path)?;
    let mut text = Vec::new();
    for rec in recs {
        // Cleanup records are not numbered against the broker log; they are facts applied after it.
        serde_json::to_writer(&mut text, &Line { n: 0, rec: rec.clone() }).map_err(io::Error::other)?;
        text.push(b'\n');
    }
    file.write_all(&text)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::test_dir;

    fn now() -> Now {
        Now {
            wall: 1_000_000,
            interrupt_ms: 50_000,
            boot_id: "boot-a".into(),
        }
    }

    fn open(dir: &Path) -> Journal {
        Journal::open(dir, false, "boot-a").unwrap().0
    }

    fn lease(id: &str) -> LeaseOpen {
        LeaseOpen {
            lease_id: id.into(),
            kind: LeaseKind::App,
            local_id: Some("l1".into()),
            grant_id: Some("g1".into()),
            requester_sid: Some("S-1-5-21-1-2-3-1001".into()),
            session_id: Some(2),
            account: Some(AccountPlan {
                name: "itkjjit_0a1b2c3d".into(),
                comment: format!("ITKJ JIT temporary account {id}"),
            }),
            deadline: Deadline::after(&now(), 600),
            grace_s: 60,
            technician: None,
            parent_lease: None,
            opened_wall: now().wall,
            route: None,
            attempt_id: None,
        }
    }

    fn consume(id: &str, nonce: &str) -> Rec {
        Rec::Consume(Consumed {
            grant_id: id.into(),
            nonce: nonce.into(),
            grant_type: "launch".into(),
            local_id: None,
            lease_id: None,
            boot_id: "boot-a".into(),
            at_wall: 1,
            attempt_id: None,
            slot_id: None,
        })
    }

    #[test]
    fn records_survive_a_restart() {
        let dir = test_dir("journal-restart");
        {
            let mut j = open(&dir);
            j.append(consume("g1", "n1")).unwrap();
            j.append(Rec::LeaseOpen(lease("L1"))).unwrap();
            j.append(Rec::LeaseStep {
                lease_id: "L1".into(),
                step: Step::AccountCreated {
                    sid: "S-1-5-21-9".into(),
                },
                actor: None,
            })
            .unwrap();
        }
        let j = open(&dir);
        assert!(j.state().is_consumed("g1", "other"));
        assert!(j.state().is_consumed("other", "n1"));
        let l = &j.state().leases["L1"];
        assert_eq!(l.account_sid.as_deref(), Some("S-1-5-21-9"));
        assert!(l.is_open());
        std::fs::remove_dir_all(dir).ok();
    }

    fn held(id: &str, nonce: &str, lease: &str) -> Rec {
        Rec::GrantHeld(Held {
            grant_id: id.into(),
            nonce: nonce.into(),
            lease_id: lease.into(),
            attempt_id: Some("a1".into()),
            slot_id: Some("s1".into()),
            redeem_by_wall: 2_000_000,
            boot_id: "boot-a".into(),
            redeem: None,
        })
    }

    fn void(id: &str, reason: ReasonCode) -> Rec {
        Rec::GrantVoid(Voided {
            grant_id: id.into(),
            attempt_id: Some("a1".into()),
            slot_id: Some("s1".into()),
            reason: Some(reason),
            boot_id: "boot-a".into(),
            at_wall: 5,
        })
    }

    fn fold(recs: &[Rec]) -> JournalState {
        let mut st = JournalState::default();
        for r in recs {
            st.apply(r);
        }
        st
    }

    /// A native lease as the journal folds it: prepared for `kind` (with or without a held file), the account signed
    /// in when `signed_in`, then `extra` steps, then the workload `no_process`.
    fn native_view(kind: Option<PromptKind>, file_held: bool, signed_in: bool, extra: Vec<Step>) -> ExchangeView {
        let mut native = lease("L1");
        native.kind = LeaseKind::Native;
        let step = |s: Step| Rec::LeaseStep {
            lease_id: "L1".into(),
            step: s,
            actor: None,
        };
        let mut recs = vec![
            Rec::LeaseOpen(native),
            step(Step::ExchangePrepared {
                grant_id: "g1".into(),
                prompt_kind: kind,
                file_held,
                evidence_class: None,
                class_reason: None,
            }),
        ];
        if signed_in {
            recs.push(step(Step::Authenticated {
                session_id: 3,
                logon_id: "0x1234".into(),
            }));
        }
        recs.extend(extra.into_iter().map(step));
        recs.push(step(Step::Workload {
            state: WorkloadState::NoProcess,
            reason: None,
        }));
        fold(&recs).leases["L1"].exchange.clone().unwrap()
    }

    /// N11 (never silence), decided by the coordinating session: a program prompt whose file the broker held, whose
    /// account signed in and whose first process was never seen raises `native_first_process_unseen` at close, once;
    /// the workload stays `no_process`.
    #[test]
    fn a_program_prompt_that_signed_in_and_ran_nothing_seen_raises_unseen_at_close() {
        let x = native_view(Some(PromptKind::Program), true, true, vec![]);
        assert!(x.unseen_at_close());
        assert_eq!(x.workload, WorkloadState::NoProcess);
        // Once per lease: after the warning is journaled it is not raised again.
        let x = native_view(Some(PromptKind::Program), true, true, vec![Step::FirstProcessUnseen]);
        assert!(x.first_process_unseen);
        assert!(!x.unseen_at_close());
        assert_eq!(x.workload, WorkloadState::NoProcess);
    }

    /// The other side: an installer package or a COM class (Windows normally runs nothing as the account), a lease
    /// with no held file (nothing compared), an account that never signed in, a first process that was seen (it was
    /// compared or already reported missed), and a record from before the kind was kept raise nothing.
    #[test]
    fn unseen_at_close_is_not_raised_for_other_kinds_or_without_a_held_file() {
        for kind in [Some(PromptKind::InstallerPackage), Some(PromptKind::ComClass), None] {
            assert!(!native_view(kind, true, true, vec![]).unseen_at_close(), "{kind:?}");
        }
        assert!(!native_view(Some(PromptKind::Program), false, true, vec![]).unseen_at_close());
        assert!(!native_view(Some(PromptKind::Program), true, false, vec![]).unseen_at_close());
        let seen = |matches: Option<bool>| Step::FirstProcess {
            clock_changed: false,
            pid: 42,
            created_at: 133_000_000_000_000_000,
            noticed_at: 0,
            image: r"\Device\HarddiskVolume3\app.exe".into(),
            matches,
            sha256: None,
        };
        for matches in [Some(true), Some(false)] {
            assert!(!native_view(Some(PromptKind::Program), true, true, vec![seen(matches)]).unseen_at_close());
        }
        // Missed and already reported: its warning marked raised.
        let reported = vec![seen(None), Step::FirstProcessUnseen];
        assert!(!native_view(Some(PromptKind::Program), true, true, reported).unseen_at_close());
        // With no file held a recorded process was never compared, so nothing was missed.
        assert!(!native_view(Some(PromptKind::Program), false, true, vec![seen(None)]).unseen_at_close());
        // ND-N1: the class and its reason are kept with the exchange.
        let new = Step::ExchangePrepared {
            grant_id: "g1".into(),
            prompt_kind: Some(PromptKind::Unknown),
            file_held: false,
            evidence_class: Some(EvidenceClass::Unidentified),
            class_reason: Some(ClassReason::LayoutUnknown),
        };
        let text = serde_json::to_string(&new).unwrap();
        assert!(
            text.contains(r#""evidence_class":"unidentified","class_reason":"layout_unknown""#),
            "{text}"
        );
        assert_eq!(serde_json::from_str::<Step>(&text).unwrap(), new);
        // A record written before the kind was kept reads as no kind and no held file.
        let old: Step = serde_json::from_str(r#"{"s":"exchange_prepared","grant_id":"g1"}"#).unwrap();
        assert_eq!(
            old,
            Step::ExchangePrepared {
                grant_id: "g1".into(),
                prompt_kind: None,
                file_held: false,
                evidence_class: None,
                class_reason: None,
            }
        );
    }

    /// Verification nit 2 of a933684: a first process that ended before it was checked is journaled before its
    /// warning is raised. A broker that stops in between, before the warning's mark, still owes the warning: the
    /// lease's close raises it, and a lease closed without it raises it at the next start; once marked, never again.
    #[test]
    fn a_missed_first_process_whose_warning_was_never_marked_still_owes_it() {
        let missed = Step::FirstProcess {
            clock_changed: false,
            pid: 42,
            created_at: 133_000_000_000_000_000,
            noticed_at: 133_000_000_000_100_000,
            image: r"\Device\HarddiskVolume3\app.exe".into(),
            matches: None,
            sha256: None,
        };
        // Stopped after the record: owed, whether or not the account's sign-in was journaled.
        for signed_in in [true, false] {
            assert!(native_view(Some(PromptKind::Program), true, signed_in, vec![missed.clone()]).unseen_at_close());
        }
        // The broker stops after the record and starts again: the journal it reads owes the warning.
        let dir = test_dir("journal-missed-unmarked");
        let mut native = lease("L1");
        native.kind = LeaseKind::Native;
        let step = |s: Step| Rec::LeaseStep {
            lease_id: "L1".into(),
            step: s,
            actor: None,
        };
        let recs = vec![
            Rec::LeaseOpen(native),
            step(Step::ExchangePrepared {
                grant_id: "g1".into(),
                prompt_kind: Some(PromptKind::Program),
                file_held: true,
                evidence_class: None,
                class_reason: None,
            }),
            step(missed),
        ];
        {
            let mut j = open(&dir);
            for r in recs {
                j.append(r).unwrap();
            }
        }
        let owed = |j: &Journal| j.state().leases["L1"].exchange.as_ref().unwrap().unseen_at_close();
        {
            let mut j = open(&dir);
            assert!(owed(&j), "owed after a restart");
            j.append(step(Step::FirstProcessUnseen)).unwrap();
        }
        assert!(!owed(&open(&dir)), "raised and marked: never again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn first(pid: u32, created_at: u64, matches: Option<bool>, sha256: Option<&str>) -> Step {
        Step::FirstProcess {
            pid,
            clock_changed: false,
            created_at,
            noticed_at: 0,
            image: format!(r"\Device\HarddiskVolume3\p{pid}.exe"),
            matches,
            sha256: sha256.map(str::to_string),
        }
    }

    /// W3V2-M2: the first process on record is the one created first among the notices; a mismatch replaces any
    /// record and is never replaced, though a later record for the same process adds its hash (W3V2-L2).
    #[test]
    fn an_earlier_process_or_a_mismatch_replaces_the_first_process_on_record() {
        let on_record = |extra: Vec<Step>| {
            let x = native_view(Some(PromptKind::Program), true, true, extra);
            let f = x.first_process.clone().unwrap();
            (f.0, f.3, x.first_process_sha256)
        };
        // A later process does not replace; an earlier one does.
        assert_eq!(
            on_record(vec![
                first(2, 200, Some(true), Some("bb")),
                first(3, 300, Some(true), None)
            ]),
            (2, Some(true), Some("bb".into()))
        );
        assert_eq!(
            on_record(vec![
                first(2, 200, Some(true), Some("bb")),
                first(1, 100, Some(true), Some("aa"))
            ]),
            (1, Some(true), Some("aa".into()))
        );
        // Unknown creation times replace nothing.
        assert_eq!(on_record(vec![first(2, 0, None, None), first(1, 100, None, None)]).0, 2);
        // A mismatch replaces a match, whatever the process; its hash is added by a later record for it.
        assert_eq!(
            on_record(vec![
                first(1, 100, Some(true), Some("aa")),
                first(4, 400, Some(false), None),
                first(4, 400, Some(false), Some("dd")),
            ]),
            (4, Some(false), Some("dd".into()))
        );
        // A mismatch on record is final: nothing earlier, nothing matching, no other mismatch replaces it.
        assert_eq!(
            on_record(vec![
                first(4, 400, Some(false), Some("dd")),
                first(1, 100, Some(true), Some("aa")),
                first(5, 50, Some(false), Some("ee")),
                first(6, 600, Some(false), Some("ff")),
            ]),
            (4, Some(false), Some("dd".into()))
        );
        assert!(ExchangeView::first_process_replaced((200, None), 100, None));
        assert!(!ExchangeView::first_process_replaced(
            (200, Some(false)),
            100,
            Some(false)
        ));
    }

    /// Verification nit 5 of 69ed508: a record's `created_at` is the process's own creation time where it was read,
    /// so records are ordered by the notice's time (`noticed_at`): notices compare with notices. A record without a
    /// notice time (older records, whose `created_at` was the notice's) is ordered by its `created_at`. A notice time
    /// of 0 is left out of the record, and a record without one reads as 0.
    #[test]
    fn first_process_records_are_ordered_by_the_notice_time() {
        let at = |pid: u32, created_at: u64, noticed_at: u64| Step::FirstProcess {
            pid,
            clock_changed: false,
            created_at,
            noticed_at,
            image: format!(r"\Device\HarddiskVolume3\p{pid}.exe"),
            matches: Some(true),
            sha256: None,
        };
        let view = |extra: Vec<Step>| native_view(Some(PromptKind::Program), true, true, extra);
        // Created at 90, noticed at 100: the record keeps its own time and is ordered by the notice's.
        let x = view(vec![at(2, 90, 100)]);
        assert_eq!(x.first_process.as_ref().map(|f| (f.0, f.1)), Some((2, 90)));
        assert_eq!(x.first_process_order, 100);
        // A notice at 99 comes before it, though its process's own time (95) is after 90; one at 110 does not, though
        // its process's own time (80) is before 90.
        let x = view(vec![at(2, 90, 100), at(1, 95, 99)]);
        assert_eq!((x.first_process.as_ref().unwrap().0, x.first_process_order), (1, 99));
        let x = view(vec![at(2, 90, 100), at(3, 80, 110)]);
        assert_eq!((x.first_process.as_ref().unwrap().0, x.first_process_order), (2, 100));
        // A record without a notice time is ordered by its `created_at`.
        let x = view(vec![at(4, 100, 0)]);
        assert_eq!(x.first_process_order, 100);
        assert!(ExchangeView::first_process_replaced(
            (x.first_process_order, Some(true)),
            99,
            None
        ));
        // The notice time on record: written when known, left out when 0, and 0 when an older record lacks it.
        let json = serde_json::to_value(at(2, 90, 100)).unwrap();
        assert_eq!(
            (json["created_at"].as_u64(), json["noticed_at"].as_u64()),
            (Some(90), Some(100))
        );
        assert!(serde_json::to_value(at(2, 90, 0)).unwrap().get("noticed_at").is_none());
        let old: Step =
            serde_json::from_str(r#"{"s":"first_process","pid":5,"created_at":100,"image":"x","matches":true}"#)
                .unwrap();
        assert!(matches!(
            old,
            Step::FirstProcess {
                clock_changed: false,
                created_at: 100,
                noticed_at: 0,
                ..
            }
        ));
    }

    /// Decision 77: a record judged with the wall clock changed near it (`clock_changed`, `matches` null) replaces any
    /// record but a mismatch, whatever the times: after a clock step the times no longer order the two. A record ordered
    /// before it on a steady clock replaces it in turn and clears the mark; a mismatch stays final. The mark is left
    /// out of the record when false.
    #[test]
    fn a_record_judged_across_a_clock_change_replaces_any_but_a_mismatch() {
        let at = |pid: u32, noticed_at: u64, matches: Option<bool>, clock_changed: bool| Step::FirstProcess {
            pid,
            clock_changed,
            created_at: noticed_at,
            noticed_at,
            image: format!(r"\Device\HarddiskVolume3\p{pid}.exe"),
            matches,
            sha256: None,
        };
        let view = |extra: Vec<Step>| native_view(Some(PromptKind::Program), true, true, extra);
        // A child noticed after the match, stamped later: not replacing on its time, but replacing untold.
        let x = view(vec![at(1, 100, Some(true), false), at(2, 150, None, true)]);
        assert_eq!(x.first_process.as_ref().map(|f| (f.0, f.3)), Some((2, None)));
        assert!(x.first_process_clock);
        assert!(x.unseen_at_close(), "its warning is owed until marked");
        // Without the mark the same record leaves the match as it is.
        let x = view(vec![at(1, 100, Some(true), false), at(2, 150, None, false)]);
        assert_eq!(x.first_process.as_ref().map(|f| (f.0, f.3)), Some((1, Some(true))));
        assert!(!x.first_process_clock);
        // Never over a mismatch.
        let x = view(vec![at(1, 100, Some(false), false), at(2, 50, None, true)]);
        assert_eq!(x.first_process.as_ref().map(|f| (f.0, f.3)), Some((1, Some(false))));
        assert!(!x.first_process_clock);
        // A mismatch replaces it; so does a record ordered before it, which clears the mark.
        let x = view(vec![at(2, 150, None, true), at(3, 200, Some(false), false)]);
        assert_eq!(x.first_process.as_ref().map(|f| (f.0, f.3)), Some((3, Some(false))));
        assert!(!x.first_process_clock);
        let x = view(vec![at(2, 150, None, true), at(4, 120, Some(true), false)]);
        assert_eq!(x.first_process.as_ref().map(|f| (f.0, f.3)), Some((4, Some(true))));
        assert!(!x.first_process_clock);
        // Marked once raised: nothing more is owed.
        let x = view(vec![
            at(1, 100, Some(true), false),
            at(2, 150, None, true),
            Step::FirstProcessUnseen,
        ]);
        assert!(x.first_process_clock && !x.unseen_at_close());
        assert_eq!(
            serde_json::to_value(at(2, 150, None, true)).unwrap()["clock_changed"],
            true
        );
        assert!(serde_json::to_value(at(2, 150, None, false))
            .unwrap()
            .get("clock_changed")
            .is_none());
    }

    /// W3V2-L2: a mismatch is journaled before its processes are ended and its hash is read; until its alert is
    /// journaled as raised, the lease's close (also after a restart) raises it.
    #[test]
    fn a_mismatch_on_record_is_due_its_alert_until_the_alert_is_journaled() {
        let mismatch = || {
            vec![
                first(4, 400, Some(false), None),
                Step::Workload {
                    state: WorkloadState::Terminated,
                    reason: Some(ReasonCode::NativeMismatch),
                },
            ]
        };
        let x = native_view(Some(PromptKind::Program), true, true, mismatch());
        assert!(x.mismatch_alert_due());
        // A mismatch never reads as a clean close, and is not also a missed first process.
        assert_eq!(x.workload, WorkloadState::Terminated);
        assert!(!x.unseen_at_close());
        let mut alerted = mismatch();
        alerted.push(Step::MismatchAlerted);
        assert!(!native_view(Some(PromptKind::Program), true, true, alerted).mismatch_alert_due());
        // No mismatch, nothing due; a record from before the field reads as not alerted.
        assert!(!native_view(Some(PromptKind::Program), true, true, vec![]).mismatch_alert_due());
        let old: ExchangeView = serde_json::from_value(serde_json::json!({
            "state": "started", "grant_id": "g1", "prepared_wall": 1, "workload": "terminated",
            "workload_reason": "native_mismatch",
        }))
        .unwrap();
        assert!(old.mismatch_alert_due());
    }

    #[test]
    fn a_grant_has_one_fate_and_the_first_is_final() {
        // Consumed, then a void: still consumed.
        let st = fold(&[consume("g1", "n1"), void("g1", ReasonCode::StaleAttempt)]);
        assert_eq!(st.fate("g1"), Some(Fate::Consumed));
        assert_eq!(st.unreported_fates(), vec![("g1".to_string(), Fate::Consumed)]);
        // Void first: never held, never redeemed.
        let st = fold(&[void("g2", ReasonCode::StaleAttempt), held("g2", "n2", "L1")]);
        assert_eq!(st.fate("g2"), Some(Fate::Void));
        assert!(st.held.is_empty());
        assert!(st.is_consumed("g2", "other"));
        // A second void keeps the first reason.
        let st = fold(&[
            void("g3", ReasonCode::StaleAttempt),
            void("g3", ReasonCode::CredentialDropped),
        ]);
        assert_eq!(st.voided["g3"].reason, Some(ReasonCode::StaleAttempt));
        // Held: no fate to report, and neither its ID nor its nonce is redeemed again.
        let st = fold(&[held("g4", "n4", "L1")]);
        assert_eq!(st.fate("g4"), Some(Fate::Held));
        assert!(st.unreported_fates().is_empty());
        assert!(st.is_consumed("g4", "x") && st.is_consumed("x", "n4"));
        // Held, then void: void, and no longer held.
        let st = fold(&[held("g5", "n5", "L1"), void("g5", ReasonCode::StaleAttempt)]);
        assert_eq!(st.fate("g5"), Some(Fate::Void));
        assert!(st.held.is_empty());
        assert_eq!(st.unreported_fates(), vec![("g5".to_string(), Fate::Void)]);
        // A consumed native grant becomes void only when its exchange was journaled `dropped` (W3-L3; the native
        // path is in `sidlease`'s tests), and only before a consumption was reported. A plain consumption stays.
        let st = fold(&[consume("g6", "n6"), void("g6", ReasonCode::CredentialDropped)]);
        assert_eq!(st.fate("g6"), Some(Fate::Consumed));
        let st = fold(&[
            consume("g7", "n7"),
            Rec::GrantStateReported { grant_id: "g7".into() },
            void("g7", ReasonCode::CredentialDropped),
        ]);
        assert_eq!(st.fate("g7"), Some(Fate::Consumed));
        // Reported once: never again.
        let st = fold(&[consume("g8", "n8"), Rec::GrantStateReported { grant_id: "g8".into() }]);
        assert!(st.unreported_fates().is_empty());
        // A local grant (a local automatic approval) has no `grant_state`.
        let mut local = consume("g9", "n9");
        if let Rec::Consume(c) = &mut local {
            c.grant_type = "local".into();
        }
        assert!(fold(&[local]).unreported_fates().is_empty());
    }

    #[test]
    fn a_crash_between_attempt_and_launch_leaves_one_consistent_story() {
        let attempt = Rec::AttemptOpen(AttemptRec {
            attempt_id: "a1".into(),
            local_id: "l1".into(),
            decision_id: Some(7),
            slot_id: Some("s1".into()),
            route: kajigger_jit_common::states::Route::ManagedLaunch,
            manifest_digest: "0".repeat(64),
            boot_id: "boot-a".into(),
            at_wall: now().wall,
            ended: None,
        });
        let mut consumed = consume("g1", "n1");
        if let Rec::Consume(c) = &mut consumed {
            c.lease_id = Some("L1".into());
            c.attempt_id = Some("a1".into());
        }
        let mut open = lease("L1");
        open.attempt_id = Some("a1".into());
        let step = |s: Step| Rec::LeaseStep {
            lease_id: "L1".into(),
            step: s,
            actor: None,
        };
        let path = [
            attempt.clone(),
            consumed,
            Rec::LeaseOpen(open),
            step(Step::AccountCreated {
                sid: "S-1-5-21-9".into(),
            }),
            step(Step::ProcessStarting),
            step(Step::ProcessStarted {
                pid: 4242,
                created_at: 1,
                image: "setup.exe".into(),
            }),
            Rec::GrantStateReported { grant_id: "g1".into() },
        ];
        for k in 1..=path.len() {
            let st = fold(&path[..k]);
            let at = format!("crash after record {k}");
            let stale: Vec<&str> = st.open_attempts().map(|a| a.attempt_id.as_str()).collect();
            let fates = st.unreported_fates();
            // Before consumption the attempt is ended stale at startup and there is no fate; from consumption on, the
            // attempt is used (`ready`) and the grant is reported consumed, once.
            if k == 1 {
                assert_eq!(stale, ["a1"], "{at}");
                assert_eq!(st.fate("g1"), None, "{at}");
            } else {
                assert!(
                    stale.is_empty(),
                    "{at}: a consumed grant's attempt is never reported stale"
                );
                assert_eq!(st.attempts["a1"].ended, Some(AttemptState::Ready), "{at}");
                assert_eq!(st.fate("g1"), Some(Fate::Consumed), "{at}");
                assert_eq!(st.consumed["g1"].attempt_id.as_deref(), Some("a1"), "{at}");
            }
            assert_eq!(
                fates,
                if (2..path.len()).contains(&k) {
                    vec![("g1".to_string(), Fate::Consumed)]
                } else {
                    vec![]
                },
                "{at}"
            );
            // From its open record on, the lease is closed at startup (its account first).
            assert_eq!(st.open_leases().any(|l| l.open.lease_id == "L1"), k >= 3, "{at}");
        }
        // A grant refused before consumption: void, and its attempt ends stale.
        let st = fold(&[attempt, void("g1", ReasonCode::StaleAttempt)]);
        assert_eq!(st.open_attempts().count(), 1);
        assert_eq!(st.unreported_fates(), vec![("g1".to_string(), Fate::Void)]);
    }

    #[test]
    fn a_native_release_consumes_and_releases_in_one_record() {
        let dir = test_dir("journal-native");
        let mut native = lease("L1");
        native.kind = LeaseKind::Native;
        let step = |s: Step| Rec::LeaseStep {
            lease_id: "L1".into(),
            step: s,
            actor: None,
        };
        let release = Rec::NativeRelease {
            lease_id: "L1".into(),
            auth_s: Some(30),
            consumed: Consumed {
                grant_id: "g1".into(),
                nonce: "n1".into(),
                grant_type: "native_release".into(),
                local_id: Some("l1".into()),
                lease_id: Some("L1".into()),
                boot_id: "boot-a".into(),
                at_wall: now().wall + 5,
                attempt_id: None,
                slot_id: None,
            },
        };
        let recs = vec![
            Rec::LeaseOpen(native),
            held("g1", "n1", "L1"),
            step(Step::AccountCreated {
                sid: "S-1-5-21-9".into(),
            }),
            step(Step::ExchangePrepared {
                grant_id: "g1".into(),
                prompt_kind: Some(PromptKind::Program),
                file_held: true,
                evidence_class: None,
                class_reason: None,
            }),
            release,
        ];
        {
            let mut j = open(&dir);
            for r in &recs {
                j.append(r.clone()).unwrap();
            }
        }
        let j = open(&dir);
        let st = j.state();
        // Read back from disk, the journal folds to the same state as in memory.
        assert_eq!(st.leases, fold(&recs).leases);
        assert_eq!(st.fate("g1"), Some(Fate::Consumed));
        assert!(st.held.is_empty());
        let x = st.leases["L1"].exchange.as_ref().unwrap();
        assert_eq!(x.state, ExchangeState::Released);
        assert_eq!(x.released_wall, Some(now().wall + 5));
        assert!(x.enabled);
        // H1: released with no outcome yet, its consumption is not reported.
        assert!(!x.outcome_known());
        assert!(st.unreported_fates().is_empty());
        // `returned` makes it known.
        let mut st = st.clone();
        st.apply(&step(Step::ProviderAck { returned: true }));
        assert_eq!(st.unreported_fates(), vec![("g1".to_string(), Fate::Consumed)]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn offline_launches_are_counted_per_rule_and_policy_revision() {
        let dir = test_dir("journal-offline");
        let launch = |rule: &str, rev: i64| Rec::OfflineLaunch {
            rule_id: rule.into(),
            policy_revision: rev,
        };
        let policy = |rev: i64| Rec::Policy {
            revision: rev,
            digest: format!("d{rev}"),
            issued_at: 1,
        };
        {
            let mut j = open(&dir);
            j.append(policy(10)).unwrap();
            j.append(launch("r-1", 10)).unwrap();
            j.append(launch("r-1", 10)).unwrap();
            j.append(launch("r-2", 10)).unwrap();
        }
        // The count survives a restart (and a compaction).
        let mut j = open(&dir);
        let key = crate::policy::launch_key;
        assert_eq!(j.state().offline_launches.get(&key("r-1", 10)), Some(&2));
        assert_eq!(j.state().offline_launches.get(&key("r-2", 10)), Some(&1));
        j.records_since_compact = COMPACT_RECORDS;
        j.maybe_compact(
            &Now {
                boot_id: "boot-b".into(),
                ..now()
            },
            || Ok(Box::new(())),
        );
        assert!(j.healthy());
        drop(j);
        let mut j = open(&dir);
        assert_eq!(
            j.state().offline_launches.get(&key("r-1", 10)),
            Some(&2),
            "kept across boots"
        );
        // A newer policy revision starts every rule at zero; the same revision again keeps the count.
        j.append(policy(10)).unwrap();
        assert_eq!(j.state().offline_launches.len(), 2);
        j.append(policy(11)).unwrap();
        assert!(j.state().offline_launches.is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn closures_remember_whether_a_broker_reported_them() {
        let mut st = JournalState::default();
        st.apply(&Rec::LeaseOpen(lease("L1")));
        let step = |s: Step| Rec::LeaseStep {
            lease_id: "L1".into(),
            step: s,
            actor: Some("supervisor".into()),
        };
        st.apply(&step(Step::AccountDeleted));
        st.apply(&step(Step::ProfileDeleted));
        st.apply(&step(Step::Closed {
            checks: vec![],
            verified: true,
            details: vec![],
        }));
        assert_eq!(st.leases["L1"].reported, None);
        assert_eq!(st.unreported_closures().count(), 1);
        st.apply(&step(Step::Reported { verified: false }));
        assert_eq!(st.unreported_closures().count(), 1);
        assert_eq!(st.leases["L1"].reported, Some(false));
        st.apply(&step(Step::Reported { verified: true }));
        st.apply(&step(Step::Reported { verified: false }));
        // A verified report is final, like a verified closure.
        assert_eq!(st.leases["L1"].reported, Some(true));
        assert_eq!(st.unreported_closures().count(), 0);
        // An unreported closure is never pruned; a reported one after a week.
        let mut v = st.leases["L1"].clone();
        v.closed_wall = Some(0);
        assert!(prunable(&v, KEEP_CLOSED_S + 1));
        assert!(!prunable(&v, KEEP_CLOSED_S));
        v.reported = None;
        assert!(!prunable(&v, KEEP_CLOSED_S * 10));
        v.reported = Some(false);
        assert!(!prunable(&v, KEEP_CLOSED_S * 10));
        // Records written before this step existed read as "not reported".
        let old: LeaseView = serde_json::from_value(serde_json::json!({
            "open": serde_json::to_value(lease("L2")).unwrap(),
            "deadline": serde_json::to_value(lease("L2").deadline).unwrap(),
        }))
        .unwrap();
        assert_eq!(old.reported, None);
        assert!(!old.profile_at_restart);
    }

    #[test]
    fn disposal_is_retried_apart_and_keeps_the_record() {
        use crate::wire::v2::DisposalStep;
        use kajigger_jit_common::states::DisposalState as D;
        let mut st = JournalState::default();
        st.apply(&Rec::LeaseOpen(lease("L1")));
        let step = |s: Step| Rec::LeaseStep {
            lease_id: "L1".into(),
            step: s,
            actor: Some("broker".into()),
        };
        let disposal = |profile: &str| Step::Disposal {
            steps: vec![
                DisposalStep {
                    step: "account_deleted".into(),
                    result: "done".into(),
                    attempts: 1,
                    detail: None,
                },
                DisposalStep {
                    step: "profile_deleted".into(),
                    result: profile.into(),
                    attempts: 1,
                    detail: None,
                },
            ],
        };
        st.apply(&step(disposal("failed")));
        st.apply(&step(Step::Closed {
            verified: true,
            details: vec![],
            checks: vec![crate::cleanup::access_check(
                crate::cleanup::ACCOUNT_DISABLED,
                crate::cleanup::CheckResult::Pass,
                None,
            )],
        }));
        st.apply(&step(Step::Reported { verified: true }));
        let v = &st.leases["L1"];
        let closed = v.closed_wall.unwrap();
        // Access is closed (final); disposal is a separate, open matter.
        assert!(!v.is_open());
        assert_eq!(v.disposal_state(closed), D::Pending);
        assert!(v.disposal_open(closed));
        // A second pass that fails again: retrying; the account stays done, the attempts add up.
        st.apply(&step(disposal("failed")));
        let v = &st.leases["L1"];
        assert_eq!(v.disposal_state(closed), D::Retrying);
        assert_eq!(v.disposal[0].attempts, 1, "a done step is not tried again");
        assert_eq!(v.disposal[1].attempts, 2);
        // A later unverified pass never reopens access.
        st.apply(&step(Step::CleanupPending {
            details: vec!["x".into()],
            checks: vec![],
        }));
        assert_eq!(st.leases["L1"].closed, Some(true));
        // Kept while disposal is retried, even when reported and old; after a week it needs someone, kept a month.
        let v = st.leases["L1"].clone();
        assert!(!prunable(&v, closed + KEEP_CLOSED_S - 1));
        assert_eq!(v.disposal_state(closed + KEEP_CLOSED_S + 1), D::Intervention);
        assert!(!v.disposal_open(closed + KEEP_CLOSED_S + 1));
        assert!(!prunable(&v, closed + KEEP_CLOSED_S + 1));
        assert!(prunable(&v, closed + KEEP_INTERVENTION_S + 1));
        // Done: complete, and prunable after a week like any reported closure.
        st.apply(&step(disposal("done")));
        let v = &st.leases["L1"];
        assert_eq!(v.disposal_state(closed), D::Complete);
        assert!(!v.disposal_open(closed));
        assert!(prunable(v, closed + KEEP_CLOSED_S + 1));
    }

    #[test]
    fn a_closure_without_disposal_records_reads_as_disposal_pending() {
        // A verified closure without a disposal record or the deletion steps reads as disposal pending, never as
        // done.
        let mut st = JournalState::default();
        st.apply(&Rec::LeaseOpen(lease("L1")));
        let old: Rec = serde_json::from_value(serde_json::json!({
            "r": "lease_step", "lease_id": "L1", "step": {"s": "closed", "verified": true, "details": []}
        }))
        .unwrap();
        st.apply(&old);
        let v = &st.leases["L1"];
        assert_eq!(v.closed, Some(true));
        assert!(v.checks.is_empty());
        assert_eq!(v.disposal_steps().len(), 2);
        assert!(v.disposal_open(v.closed_wall.unwrap()));
        let old_pending: Step =
            serde_json::from_value(serde_json::json!({"s": "cleanup_pending", "details": ["x"]})).unwrap();
        assert_eq!(
            old_pending,
            Step::CleanupPending {
                details: vec!["x".into()],
                checks: vec![]
            }
        );
    }

    #[test]
    fn a_lease_revoked_without_a_record_refuses_grants_this_boot() {
        let mut st = JournalState::default();
        st.apply(&Rec::RevokeLease {
            lease_id: "L9".into(),
            boot_id: now().boot_id,
        });
        assert!(st.is_revoked("L9"));
        assert!(!st.is_revoked("L8"));
        let mut later = now();
        later.boot_id = "another boot".into();
        st.prune(&later);
        assert!(!st.is_revoked("L9"), "grants of another boot are refused anyway");
    }

    #[test]
    fn too_many_waiting_notes_are_counted_and_reported_once() {
        let mut st = JournalState::default();
        for i in 0..(MAX_PENDING_NOTES + 25) {
            st.apply(&Rec::Note {
                category: "unknown_account".into(),
                message: format!("account {i}"),
            });
        }
        assert_eq!(st.notes.len(), MAX_PENDING_NOTES);
        assert_eq!(st.notes_dropped, 25);
        // The same note again is neither kept twice nor counted.
        st.apply(&Rec::Note {
            category: "unknown_account".into(),
            message: "account 0".into(),
        });
        assert_eq!(st.notes_dropped, 25);
        // A report covers the count so far; replayed in any order it never goes back.
        st.apply(&Rec::NotesDroppedReported { total: 25 });
        st.apply(&Rec::NotesDroppedReported { total: 10 });
        assert_eq!(st.notes_dropped_reported, 25);
    }

    #[test]
    fn notes_are_relayed_once_and_kept_until_then() {
        let note = |c: &str, m: &str| Rec::Note {
            category: c.into(),
            message: m.into(),
        };
        let reported = |c: &str, m: &str| Rec::NoteReported {
            category: c.into(),
            message: m.into(),
        };
        let mut st = JournalState::default();
        // Waiting notes are not pruned (up to the cap), and the same note written again (every sweep pass) is kept once.
        for i in 0..120 {
            st.apply(&note("unknown_account", &format!("account {i}")));
            st.apply(&note("unknown_account", &format!("account {i}")));
        }
        assert_eq!(st.notes.len(), 120);
        assert_eq!(st.notes[0].1, "account 0");
        // Reported: gone from the pending list, and written again later it is not relayed again.
        st.apply(&reported("unknown_account", "account 0"));
        assert_eq!(st.notes.len(), 119);
        st.apply(&note("unknown_account", "account 0"));
        assert_eq!(st.notes.len(), 119);
        assert!(!st.notes.iter().any(|n| n.1 == "account 0"));
        // A report folded before its note (two journal files) still wins.
        st.apply(&reported("closure_mismatch", "lease X"));
        st.apply(&note("closure_mismatch", "lease X"));
        assert!(!st.notes.iter().any(|n| n.1 == "lease X"));
        // The memory of reported notes is bounded.
        for i in 0..(REPORTED_NOTES_KEPT + 10) {
            st.apply(&reported("x", &format!("{i}")));
        }
        assert_eq!(st.reported_notes.len(), REPORTED_NOTES_KEPT);
        // Snapshots written before these fields existed still read.
        let old: JournalState = serde_json::from_value(serde_json::json!({
            "consumed": {}, "revoked": {}, "leases": {}, "policy_floor": 0, "control_halt": false,
            "notes": [["unknown_account", "a"]],
        }))
        .unwrap();
        assert_eq!(old.notes.len(), 1);
        assert!(old.reported_notes.is_empty());
    }

    #[test]
    fn a_reported_note_stays_reported_after_a_restart() {
        let dir = test_dir("journal-notes");
        {
            let mut j = open(&dir);
            j.append(Rec::Note {
                category: "unknown_account".into(),
                message: "itkjjit_0a1b2c3d".into(),
            })
            .unwrap();
            j.append(Rec::Note {
                category: "closure_mismatch".into(),
                message: "lease L1".into(),
            })
            .unwrap();
            j.append(Rec::NoteReported {
                category: "unknown_account".into(),
                message: "itkjjit_0a1b2c3d".into(),
            })
            .unwrap();
        }
        let j = open(&dir);
        assert_eq!(
            j.state().notes,
            vec![("closure_mismatch".to_string(), "lease L1".to_string())]
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_profile_waiting_for_a_restart_is_kept_until_deleted() {
        let mut st = JournalState::default();
        st.apply(&Rec::LeaseOpen(lease("L1")));
        let step = |s: Step| Rec::LeaseStep {
            lease_id: "L1".into(),
            step: s,
            actor: Some("broker".into()),
        };
        st.apply(&step(Step::AccountCreated {
            sid: "S-1-5-21-1-2-3-1005".into(),
        }));
        st.apply(&step(Step::AccountDeleted));
        st.apply(&step(Step::ProfileAtRestart));
        st.apply(&step(Step::Closed {
            checks: vec![],
            verified: true,
            details: vec!["removed at the next restart".into()],
        }));
        st.apply(&step(Step::Reported { verified: true }));
        let v = &st.leases["L1"];
        assert!(!v.is_open() && v.profile_at_restart);
        assert_eq!(st.profiles_at_restart().count(), 1);
        let mut old = v.clone();
        old.closed_wall = Some(0);
        assert!(!prunable(&old, KEEP_CLOSED_S * 10), "kept while the folder waits");
        // Deleted after the restart: done, and prunable again after a week.
        st.apply(&step(Step::ProfileDeleted));
        assert_eq!(st.profiles_at_restart().count(), 0);
        // A late duplicate of the earlier step never brings it back.
        st.apply(&step(Step::ProfileAtRestart));
        assert_eq!(st.profiles_at_restart().count(), 0);
        let mut old = st.leases["L1"].clone();
        old.closed_wall = Some(0);
        assert!(prunable(&old, KEEP_CLOSED_S * 10));
    }

    #[test]
    fn a_torn_last_line_is_ignored_but_damage_in_the_middle_is_not() {
        let dir = test_dir("journal-torn");
        {
            let mut j = open(&dir);
            j.append(consume("g1", "n1")).unwrap();
        }
        // A crash in the middle of writing the next record.
        let mut f = OpenOptions::new().append(true).open(dir.join(BROKER_LOG)).unwrap();
        f.write_all(br#"{"n":2,"rec":{"r":"consume","grant_id":"g2""#).unwrap();
        drop(f);
        let r = read_state(&dir, false).unwrap();
        assert!(r.state.is_consumed("g1", ""));
        assert!(!r.state.is_consumed("g2", ""));
        // Now damage that is followed by a valid line: the strict read refuses, the lenient one skips it.
        let mut f = OpenOptions::new().append(true).open(dir.join(BROKER_LOG)).unwrap();
        f.write_all(b"\n").unwrap();
        f.write_all(
            &serde_json::to_vec(&Line {
                n: 3,
                rec: consume("g3", "n3"),
            })
            .unwrap(),
        )
        .unwrap();
        f.write_all(b"\n").unwrap();
        drop(f);
        assert!(read_state(&dir, false).is_err());
        let lenient = read_state(&dir, true).unwrap();
        assert_eq!(lenient.damaged, 1);
        assert!(lenient.state.is_consumed("g3", ""));
        // Repair (after a reboot) compacts what could be read; new work may go on.
        let (j, damaged) = Journal::open(&dir, true, "boot-b").unwrap();
        assert_eq!(damaged, 1);
        assert!(j.state().is_consumed("g3", ""));
        assert!(j.state().damaged_boot.is_none());
        drop(j);
        assert!(read_state(&dir, false).is_ok());
        std::fs::remove_dir_all(dir).ok();
    }

    /// D3-01: damage in the same boot no longer stops the open (the broker would close nothing); the rebuilt
    /// journal refuses new privileged work until the device restarts, across a broker restart too.
    #[test]
    fn damage_in_the_same_boot_opens_but_refuses_new_work_until_a_restart() {
        let dir = test_dir("journal-damage-same-boot");
        {
            let mut j = open(&dir);
            j.append(boot_rec("boot-a")).unwrap();
            j.append(consume("g1", "n1")).unwrap();
        }
        let mut f = OpenOptions::new().append(true).open(dir.join(BROKER_LOG)).unwrap();
        f.write_all(b"garbage\n").unwrap();
        f.write_all(&serde_json::to_vec(&Line { n: 9, rec: consume("g3", "n3") }).unwrap()).unwrap();
        f.write_all(b"\n").unwrap();
        drop(f);
        let (mut j, damaged) = Journal::open(&dir, false, "boot-a").unwrap();
        assert_eq!(damaged, 1);
        j.append(boot_rec("boot-a")).unwrap();
        assert!(j.state().rebuilt_this_boot());
        drop(j);
        // A broker restart in the same boot reads cleanly and still refuses.
        let (mut j, damaged) = Journal::open(&dir, false, "boot-a").unwrap();
        assert_eq!(damaged, 0);
        j.append(boot_rec("boot-a")).unwrap();
        assert!(j.state().rebuilt_this_boot());
        // After a restart of the device it is over.
        j.append(boot_rec("boot-b")).unwrap();
        assert!(!j.state().rebuilt_this_boot());
        let mut later = now();
        later.boot_id = "boot-b".into();
        j.records_since_compact = COMPACT_RECORDS;
        j.maybe_compact(&later, || Ok(Box::new(())));
        assert!(j.state().damaged_boot.is_none());
        drop(j);
        std::fs::remove_dir_all(dir).ok();
    }

    fn boot_rec(boot: &str) -> Rec {
        Rec::Boot {
            boot_id: boot.into(),
            wall: now().wall,
            interrupt_ms: now().interrupt_ms,
            version: "t".into(),
        }
    }

    /// A journal after a compaction (as every broker start makes): `L-old` was opened before it (only in the
    /// snapshot), `L-new` after it (in `broker.jnl`), and the supervisor appended a step for `L-new`.
    fn compacted_with_leases(dir: &Path) {
        let mut j = open(dir);
        j.append(Rec::LeaseOpen(lease("L-old"))).unwrap();
        j.records_since_compact = COMPACT_RECORDS;
        j.maybe_compact(&now(), || Ok(Box::new(())));
        j.append(boot_rec("boot-a")).unwrap();
        let mut l = lease("L-new");
        l.deadline = Deadline::after(&now(), 10);
        j.append(Rec::LeaseOpen(l)).unwrap();
        drop(j);
        append_cleanup_at(
            dir,
            &[Rec::LeaseStep {
                lease_id: "L-new".into(),
                step: Step::AccountDisabled,
                actor: Some("supervisor".into()),
            }],
            &now(),
        )
        .unwrap();
    }

    /// D3-01: a snapshot deleted or damaged after a compaction no longer stops every lenient read. The leases the logs
    /// name are still read (and closed when due), the read says `snapshot_lost`, the supervisor can still journal,
    /// and the broker rebuilds the journal and refuses new work for the rest of the boot.
    #[test]
    fn a_lost_or_damaged_snapshot_still_reads_the_logs_and_closes_due_leases() {
        for damage in ["delete", "corrupt"] {
            let dir = test_dir(&format!("journal-snap-{damage}"));
            compacted_with_leases(&dir);
            match damage {
                "delete" => std::fs::remove_file(dir.join(SNAPSHOT)).unwrap(),
                _ => std::fs::write(dir.join(SNAPSHOT), b"{\"gen\": 2, \"upto_n\"").unwrap(),
            }
            assert!(read_state(&dir, false).is_err(), "{damage}: a strict read refuses");
            let r = read_state(&dir, true).unwrap();
            assert!(r.snapshot_lost, "{damage}");
            let new = &r.state.leases["L-new"];
            assert!(new.is_open() && new.has("account_disabled"), "{damage}");
            assert!(!r.state.leases.contains_key("L-old"), "{damage}: only in the lost snapshot");
            // The lease is due once past its deadline, whatever the snapshot.
            let mut later = now();
            later.wall += 3600;
            later.interrupt_ms += 3_600_000;
            assert!(crate::supervisor::due(new, &later, None), "{damage}");
            // The supervisor's closure records are still written and read back.
            append_cleanup_at(
                &dir,
                &[Rec::LeaseStep {
                    lease_id: "L-new".into(),
                    step: Step::AccountDeleted,
                    actor: Some("supervisor".into()),
                }],
                &now(),
            )
            .unwrap();
            let r = read_state(&dir, true).unwrap();
            assert!(r.state.leases["L-new"].has("account_deleted"), "{damage}");
            // The broker opens it in the same boot: rebuilt, refusing new work, and readable strictly again.
            let (mut j, damaged) = Journal::open(&dir, false, "boot-a").unwrap();
            assert!(damaged >= 1, "{damage}");
            j.append(boot_rec("boot-a")).unwrap();
            assert!(j.state().rebuilt_this_boot(), "{damage}");
            assert!(j.state().leases["L-new"].has("account_deleted"), "{damage}");
            drop(j);
            let r = read_state(&dir, false).unwrap();
            assert!(!r.snapshot_lost && r.state.leases.contains_key("L-new"), "{damage}");
            std::fs::remove_dir_all(dir).ok();
        }
    }

    /// D3-01: a damaged log header or an overlong line no longer stops a lenient read.
    #[test]
    fn a_damaged_header_or_an_overlong_line_is_skipped_in_a_lenient_read() {
        let dir = test_dir("journal-bad-header");
        compacted_with_leases(&dir);
        let log = dir.join(BROKER_LOG);
        let text = std::fs::read(&log).unwrap();
        let nl = text.iter().position(|b| *b == b'\n').unwrap();
        let mut bad = b"{\"gen\": oops}".to_vec();
        bad.extend_from_slice(&text[nl..]);
        bad.extend(std::iter::repeat_n(b'x', MAX_LINE + 10));
        bad.push(b'\n');
        bad.extend(serde_json::to_vec(&Line { n: 50, rec: consume("g9", "n9") }).unwrap());
        bad.push(b'\n');
        std::fs::write(&log, bad).unwrap();
        assert!(read_state(&dir, false).is_err());
        let r = read_state(&dir, true).unwrap();
        assert!(r.snapshot_lost && r.damaged >= 2);
        assert!(r.state.leases.contains_key("L-old") && r.state.leases.contains_key("L-new"));
        assert!(r.state.is_consumed("g9", ""));
        assert_eq!(r.last_n, 50);
        std::fs::remove_dir_all(dir).ok();
    }

    /// D3-01: the broker writes a deleted snapshot again from memory at its next tick.
    #[test]
    fn a_deleted_snapshot_is_written_again_by_the_running_broker() {
        let dir = test_dir("journal-snap-rewrite");
        let mut j = open(&dir);
        j.append(Rec::LeaseOpen(lease("L1"))).unwrap();
        j.maybe_compact(&now(), || Ok(Box::new(())));
        std::fs::remove_file(dir.join(SNAPSHOT)).unwrap();
        j.maybe_compact(&now(), || Ok(Box::new(())));
        assert!(j.healthy());
        drop(j);
        let r = read_state(&dir, false).unwrap();
        assert!(r.state.leases.contains_key("L1"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn compaction_keeps_state_and_prunes_other_boots() {
        let dir = test_dir("journal-compact");
        let mut j = open(&dir);
        j.append(consume("g1", "n1")).unwrap();
        j.append(Rec::Consume(Consumed {
            grant_id: "old".into(),
            nonce: "n0".into(),
            grant_type: "launch".into(),
            local_id: None,
            lease_id: None,
            boot_id: "boot-old".into(),
            at_wall: 1,
            attempt_id: None,
            slot_id: None,
        }))
        .unwrap();
        j.append(Rec::Policy {
            revision: 17,
            digest: "d".into(),
            issued_at: 5,
        })
        .unwrap();
        j.records_since_compact = COMPACT_RECORDS;
        j.maybe_compact(&now(), || Ok(Box::new(())));
        assert!(j.healthy());
        j.append(consume("g2", "n2")).unwrap();
        drop(j);
        let r = read_state(&dir, false).unwrap();
        assert!(r.state.is_consumed("g1", ""));
        assert!(r.state.is_consumed("g2", ""));
        assert!(!r.state.is_consumed("old", ""));
        assert_eq!(r.state.policy_floor, 17);
        std::fs::remove_dir_all(dir).ok();
    }

    // ------------------------------------------------------------ step dating (answer 3, S1.1 and S1.2)

    /// A native lease of the lab's shape: opened at `now()`, its grant held, prepared.
    fn native_open() -> Vec<Rec> {
        let mut o = lease("L1");
        o.kind = LeaseKind::Native;
        vec![
            Rec::LeaseOpen(o),
            held("g1", "n1", "L1"),
            native_step(Step::ExchangePrepared {
                grant_id: "g1".into(),
                prompt_kind: Some(PromptKind::Program),
                file_held: true,
                evidence_class: None,
                class_reason: None,
            }),
        ]
    }

    fn native_step(s: Step) -> Rec {
        Rec::LeaseStep {
            lease_id: "L1".into(),
            step: s,
            actor: Some("broker".into()),
        }
    }

    fn native_release(at_wall: i64) -> Rec {
        Rec::NativeRelease {
            lease_id: "L1".into(),
            auth_s: Some(30),
            consumed: Consumed {
                grant_id: "g1".into(),
                nonce: "n1".into(),
                grant_type: "native_release".into(),
                local_id: Some("l1".into()),
                lease_id: Some("L1".into()),
                boot_id: "boot-a".into(),
                at_wall,
                attempt_id: None,
                slot_id: None,
            },
        }
    }

    fn first_process() -> Step {
        Step::FirstProcess {
            clock_changed: false,
            pid: 9868,
            created_at: 0,
            noticed_at: 0,
            image: r"C:\Windows\System32\cmd.exe".into(),
            matches: Some(true),
            sha256: None,
        }
    }

    fn workload(state: WorkloadState) -> Step {
        Step::Workload { state, reason: None }
    }

    fn at(base: i64, s: i64) -> Now {
        Now {
            wall: base + s,
            interrupt_ms: 50_000 + (s.max(0) as u64) * 1000,
            boot_id: "boot-a".into(),
        }
    }

    /// A journal whose clock the test moves ([`Journal::set_clock`]); the clock reads `base` plus the seconds set.
    fn clocked(dir: &Path) -> (Journal, std::sync::Arc<std::sync::atomic::AtomicI64>) {
        use std::sync::atomic::{AtomicI64, Ordering};
        let secs = std::sync::Arc::new(AtomicI64::new(0));
        let mut j = open(dir);
        let base = now().wall;
        let s = secs.clone();
        j.set_clock(move || at(base, s.load(Ordering::SeqCst)));
        (j, secs)
    }

    /// Answer 3 (S1.1, S1.2): the broker writes its own clock marks only in the first seconds of each minute, and a
    /// step was dated by the last one, so every step of a minute read that minute's mark (`workload.ended_at` before
    /// the release). Now a step 16 to 46 s after the opening, within one minute, reads its own second, the work
    /// ends after the release, a second step in the same second writes no second mark, and a restart reads the same.
    #[test]
    fn each_lease_step_is_dated_to_its_own_second() {
        use std::sync::atomic::Ordering;
        let dir = test_dir("journal-step-dating");
        let base = now().wall;
        let (mut j, secs) = clocked(&dir);
        // The minute's mark, written by the broker's tick just before the lease opened.
        j.append(Rec::Clock { mark: (&now()).into() }).unwrap();
        for r in native_open() {
            j.append(r).unwrap();
        }
        let set = |s: i64| secs.store(s, Ordering::SeqCst);
        set(16);
        j.append(native_release(base + 16)).unwrap();
        set(20);
        let n = j.next_n;
        j.append(native_step(Step::Authenticated {
            session_id: 2,
            logon_id: "0x0:0x2b4accd".into(),
        }))
        .unwrap();
        assert_eq!(j.next_n, n + 2, "a mark, then the step");
        let n = j.next_n;
        j.append(native_step(Step::CredentialClosed)).unwrap();
        assert_eq!(j.next_n, n + 1, "the same second: no second mark");
        set(25);
        j.append(native_step(first_process())).unwrap();
        set(30);
        j.append(native_step(workload(WorkloadState::Running))).unwrap();
        set(46);
        j.append(native_step(workload(WorkloadState::Ended))).unwrap();
        let check = |st: &JournalState, when: &str| {
            let x = st.leases["L1"].exchange.clone().unwrap();
            assert_eq!(x.released_wall, Some(base + 16), "{when}");
            assert_eq!(x.authenticated_wall, Some(base + 20), "{when}");
            assert_eq!(x.credential_closed_wall, Some(base + 20), "{when}");
            assert_eq!(x.started_wall, Some(base + 25), "{when}");
            assert_eq!(x.workload_ended_wall, Some(base + 46), "{when}");
            assert!(
                x.workload_ended_wall >= x.released_wall,
                "{when}: the work ends after the release"
            );
            assert!(!x.signed_in_after_close, "{when}");
        };
        check(j.state(), "as written");
        drop(j);
        check(&read_state(&dir, false).unwrap().state, "after a restart");
        std::fs::remove_dir_all(dir).ok();
    }

    /// A step is never dated before an earlier step or before its lease's opening: a clock set back writes no mark
    /// (the high-water mark dates the step, and rollback detection is unchanged), and a step whose clock reads before
    /// the opening is dated at the opening.
    #[test]
    fn a_step_is_never_dated_before_the_release_or_a_step_before_a_clock_reset() {
        let base = now().wall;
        let mark = |wall: i64| crate::clock::ClockMark {
            wall,
            interrupt_ms: 1,
            boot_id: "boot-a".into(),
        };
        let mut st = JournalState::default();
        st.apply(&Rec::Clock { mark: mark(base) });
        for r in native_open() {
            st.apply(&r);
        }
        // The release's time is its own reading, with no mark at or after it yet.
        st.apply(&native_release(base + 30));
        st.apply(&native_step(Step::Authenticated {
            session_id: 2,
            logon_id: "0x0:0x9".into(),
        }));
        let x = st.leases["L1"].exchange.clone().unwrap();
        assert_eq!(x.released_wall, Some(base + 30));
        assert_eq!(x.authenticated_wall, Some(base + 30), "never before the release");
        assert_eq!(x.auth_s, Some(30), "the sign-in window is kept with the release");
        // A later mark, then a `ClockReset` that lowers it: a step after it is never dated before the earlier step.
        st.apply(&Rec::Clock { mark: mark(base + 40) });
        st.apply(&native_step(Step::CredentialClosed));
        st.apply(&Rec::ClockReset { mark: mark(base + 5) });
        st.apply(&native_step(workload(WorkloadState::Ended)));
        let x = st.leases["L1"].exchange.clone().unwrap();
        assert_eq!(x.credential_closed_wall, Some(base + 40));
        assert_eq!(x.workload_ended_wall, Some(base + 40));
    }

    /// A release record from before W5HL-L1 has no sign-in window: it folds as before, with none.
    #[test]
    fn an_old_release_record_folds_without_a_sign_in_window() {
        let mut v = serde_json::to_value(native_release(now().wall + 30)).unwrap();
        assert_eq!(v["r"], "native_release");
        assert!(v.as_object_mut().unwrap().remove("auth_s").is_some());
        let old: Rec = serde_json::from_value(v).unwrap();
        let mut st = JournalState::default();
        for r in native_open() {
            st.apply(&r);
        }
        st.apply(&old);
        let x = st.leases["L1"].exchange.clone().unwrap();
        assert_eq!(x.released_wall, Some(now().wall + 30));
        assert_eq!(x.auth_s, None);
    }

    #[test]
    fn a_step_is_never_dated_before_an_earlier_step_or_the_opening() {
        use std::sync::atomic::Ordering;
        let dir = test_dir("journal-step-floor");
        let base = now().wall;
        let (mut j, secs) = clocked(&dir);
        j.append(Rec::Clock { mark: (&now()).into() }).unwrap();
        for r in native_open() {
            j.append(r).unwrap();
        }
        secs.store(30, Ordering::SeqCst);
        j.append(native_release(base + 30)).unwrap();
        j.append(native_step(Step::Authenticated {
            session_id: 2,
            logon_id: "0x0:0x9".into(),
        }))
        .unwrap();
        // The clock is set back 20 s.
        secs.store(10, Ordering::SeqCst);
        let n = j.next_n;
        j.append(native_step(workload(WorkloadState::Ended))).unwrap();
        assert_eq!(j.next_n, n + 1, "no mark from a clock set back");
        assert_eq!(j.state().clock.as_ref().map(|m| m.wall), Some(base + 30));
        let x = j.state().leases["L1"].exchange.clone().unwrap();
        assert_eq!(x.workload_ended_wall, Some(base + 30));
        assert!(x.workload_ended_wall >= x.authenticated_wall);
        drop(j);
        std::fs::remove_dir_all(dir).ok();

        // A lease opened 100 s after the last mark while the clock reads 50 s after it: dated at the opening.
        let dir = test_dir("journal-step-floor-open");
        let (mut j, secs) = clocked(&dir);
        j.append(Rec::Clock { mark: (&now()).into() }).unwrap();
        let mut recs = native_open();
        if let Rec::LeaseOpen(o) = &mut recs[0] {
            o.opened_wall = base + 100;
        }
        for r in recs {
            j.append(r).unwrap();
        }
        secs.store(50, Ordering::SeqCst);
        j.append(native_release(base + 100)).unwrap();
        j.append(native_step(Step::Authenticated {
            session_id: 2,
            logon_id: "0x0:0x9".into(),
        }))
        .unwrap();
        let x = j.state().leases["L1"].exchange.clone().unwrap();
        assert_eq!(x.authenticated_wall, Some(base + 100));
        drop(j);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A step the supervisor or the sweep writes to `cleanup.jnl` is dated to its own second too: its batch gets a
    /// mark ahead of it. A batch without a lease step gets no mark.
    #[test]
    fn a_supervisor_step_is_dated_in_the_cleanup_log() {
        let dir = test_dir("journal-cleanup-dating");
        let base = now().wall;
        let mut j = open(&dir);
        j.append(Rec::Clock { mark: (&now()).into() }).unwrap();
        for r in native_open() {
            j.append(r).unwrap();
        }
        j.append(native_release(base + 16)).unwrap();
        drop(j);
        let note = Rec::Note {
            category: "test".into(),
            message: "a note".into(),
        };
        append_cleanup_at(&dir, std::slice::from_ref(&note), &at(base, 40)).unwrap();
        let st = read_state(&dir, false).unwrap().state;
        assert_eq!(
            st.clock.as_ref().map(|m| m.wall),
            Some(base),
            "no mark without a lease step"
        );
        append_cleanup_at(&dir, &[native_step(workload(WorkloadState::Terminated))], &at(base, 46)).unwrap();
        let st = read_state(&dir, false).unwrap().state;
        let x = st.leases["L1"].exchange.clone().unwrap();
        assert_eq!(x.workload_ended_wall, Some(base + 46));
        assert!(x.workload_ended_wall >= x.released_wall);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A journal written before step marks folds by the same rule: every step of a minute reads that minute's mark,
    /// except that no step reads earlier than the release or a step before it (W5SD-N2: the old fold dated these at
    /// the minute's mark, 16 s before the release), and an exchange from an older snapshot reads
    /// `signed_in_after_close` as false.
    #[test]
    fn an_old_journal_folds_unchanged() {
        let base = now().wall;
        let mut recs = vec![Rec::Clock { mark: (&now()).into() }];
        recs.extend(native_open());
        recs.extend([
            native_release(base + 16),
            native_step(Step::Authenticated {
                session_id: 2,
                logon_id: "0x0:0x9".into(),
            }),
            native_step(Step::CredentialClosed),
            native_step(first_process()),
            native_step(workload(WorkloadState::Ended)),
        ]);
        let x = fold(&recs).leases["L1"].exchange.clone().unwrap();
        assert_eq!(x.released_wall, Some(base + 16));
        assert_eq!(x.authenticated_wall, Some(base + 16));
        assert_eq!(x.credential_closed_wall, Some(base + 16));
        assert_eq!(x.started_wall, Some(base + 16));
        assert_eq!(x.workload_ended_wall, Some(base + 16));
        let mut v = serde_json::to_value(&x).unwrap();
        v.as_object_mut().unwrap().remove("signed_in_after_close");
        let old: ExchangeView = serde_json::from_value(v).unwrap();
        assert!(!old.signed_in_after_close);
    }

    /// `native_sign_in_after_failure` is judged by the journal's order, not by two dates that can share a second: a
    /// sign-in journaled after the credential's close sets `signed_in_after_close`; one journaled before it does not.
    #[test]
    fn the_order_of_the_sign_in_and_the_close_is_kept_within_a_second() {
        let base = now().wall;
        let signed = native_step(Step::Authenticated {
            session_id: 2,
            logon_id: "0x0:0x9".into(),
        });
        let close = native_step(Step::CredentialClosed);
        for (order, after) in [
            (vec![close.clone(), signed.clone()], true),
            (vec![signed, close], false),
        ] {
            let mut recs = vec![Rec::Clock { mark: (&now()).into() }];
            recs.extend(native_open());
            recs.push(native_release(base));
            recs.extend(order);
            let x = fold(&recs).leases["L1"].exchange.clone().unwrap();
            assert_eq!(x.authenticated_wall, x.credential_closed_wall, "one second");
            assert_eq!(x.signed_in_after_close, after);
        }
    }

    /// W3V2-L7: a revoke the journal cannot write still refuses from memory, and the snapshot that makes the journal
    /// writable again writes it, so it also refuses after a restart. A revoke already recorded is accepted again
    /// without a new record (the server resends every unexpired revoke after each `register`).
    #[test]
    fn a_revoke_the_journal_could_not_write_refuses_from_memory_and_is_written_on_recovery() {
        let dir = test_dir("journal-revoke-kept");
        let mut j = open(&dir);
        let revoke = |id: &str| Rec::RevokeGrant {
            grant_id: id.into(),
            boot_id: now().boot_id,
        };
        // Accepted twice, written once.
        j.append_revoke(revoke("g1")).unwrap();
        let next = j.next_n;
        j.append_revoke(revoke("g1")).unwrap();
        assert_eq!(j.next_n, next, "a repeated revoke writes nothing");
        // The journal fails (as a full disk would): the revoke is refused by the write, kept in memory.
        j.file = None;
        assert!(j.append_revoke(revoke("g2")).is_err());
        assert!(!j.healthy());
        assert!(j.state().is_revoked("g2"), "the grant check refuses it from memory");
        // While it stays unavailable, a revoke of a lease is kept the same way.
        assert!(j
            .append_revoke(Rec::RevokeLease {
                lease_id: "L7".into(),
                boot_id: now().boot_id,
            })
            .is_err());
        assert!(j.state().is_revoked("L7"));
        // Other records are not kept when they fail.
        assert!(j.append(consume("g9", "n9")).is_err());
        assert!(!j.state().is_consumed("g9", ""));
        // Recovery writes the kept revokes before the journal counts as healthy; a restart reads them.
        assert!(j.try_recover(&now()));
        drop(j);
        let r = read_state(&dir, false).unwrap();
        assert!(r.state.is_revoked("g1"));
        assert!(r.state.is_revoked("g2"));
        assert!(r.state.is_revoked("L7"));
        assert!(!r.state.is_revoked("g3"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn cleanup_records_from_other_processes_are_folded() {
        let dir = test_dir("journal-cleanup");
        let mut j = open(&dir);
        j.append(Rec::LeaseOpen(lease("L1"))).unwrap();
        append_cleanup(
            &dir,
            &[
                Rec::LeaseStep {
                    lease_id: "L1".into(),
                    step: Step::AccountDeleted,
                    actor: Some("supervisor".into()),
                },
                Rec::LeaseStep {
                    lease_id: "L1".into(),
                    step: Step::Closed {
                        checks: vec![],
                        verified: true,
                        details: vec![],
                    },
                    actor: Some("supervisor".into()),
                },
            ],
        )
        .unwrap();
        // A reader sees it at once; the writer after a refresh.
        assert!(!read_state(&dir, false).unwrap().state.leases["L1"].is_open());
        assert!(j.state().leases["L1"].is_open());
        j.refresh_cleanup();
        assert!(!j.state().leases["L1"].is_open());
        // And it survives the writer's next compaction.
        j.records_since_compact = COMPACT_RECORDS;
        j.maybe_compact(&now(), || Ok(Box::new(())));
        drop(j);
        let r = read_state(&dir, false).unwrap();
        assert!(!r.state.leases["L1"].is_open());
        assert!(r.state.leases["L1"].has("account_deleted"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_verified_closure_is_final() {
        let mut s = JournalState::default();
        s.apply(&Rec::LeaseOpen(lease("L1")));
        let step = |step| Rec::LeaseStep {
            lease_id: "L1".into(),
            step,
            actor: None,
        };
        s.apply(&step(Step::CleanupPending {
            checks: vec![],
            details: vec!["profile".into()],
        }));
        assert_eq!(s.leases["L1"].closed, Some(false));
        s.apply(&step(Step::Closed {
            checks: vec![],
            verified: true,
            details: vec![],
        }));
        s.apply(&step(Step::CleanupPending {
            checks: vec![],
            details: vec!["late".into()],
        }));
        assert_eq!(s.leases["L1"].closed, Some(true));
    }

    #[test]
    fn the_policy_floor_only_rises() {
        let mut s = JournalState::default();
        s.apply(&Rec::Policy {
            revision: 20,
            digest: "a".into(),
            issued_at: 0,
        });
        s.apply(&Rec::Policy {
            revision: 10,
            digest: "b".into(),
            issued_at: 0,
        });
        assert_eq!(s.policy_floor, 20);
        assert_eq!(s.policy_digest.as_deref(), Some("a"));
    }

    /// Decision 84: a refused newer bundle stands until a policy of at least its revision is accepted; an older one
    /// accepted meanwhile does not clear it, and a later refusal of a lower revision does not lower it.
    #[test]
    fn a_refused_newer_bundle_stands_until_its_revision_is_accepted() {
        let mut s = JournalState::default();
        let policy = |revision| Rec::Policy {
            revision,
            digest: "d".into(),
            issued_at: 0,
        };
        let refused = |revision: i64, status: &str| Rec::PolicyRefused {
            revision,
            status: status.into(),
        };
        s.apply(&policy(10));
        s.apply(&refused(30, "malformed"));
        s.apply(&refused(20, "too_old"));
        assert_eq!(
            s.policy_refused.as_ref().map(|r| (r.revision, r.status.as_str())),
            Some((30, "malformed"))
        );
        s.apply(&policy(25));
        assert_eq!(s.policy_refused.as_ref().map(|r| r.revision), Some(30));
        s.apply(&policy(30));
        assert_eq!(s.policy_refused, None);
        // It survives a snapshot.
        s.apply(&refused(40, "malformed"));
        let back: JournalState = serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
        assert_eq!(back.policy_refused.map(|r| r.revision), Some(40));
    }

    /// W3V12-N1: the server sends its bundle again at every register, so the same refusal comes back after each
    /// start. What the journal holds, before or after a restart, is not news; another reason or revision is.
    #[test]
    fn a_standing_refusal_is_journaled_once() {
        use crate::policy::RefusedBundle;
        let bundle = |revision: i64, status: &str| RefusedBundle {
            revision,
            status: status.into(),
        };
        let mut s = JournalState::default();
        assert!(bundle(30, "malformed").is_new(s.policy_refused.as_ref()));
        s.apply(&Rec::PolicyRefused {
            revision: 30,
            status: "malformed".into(),
        });
        assert!(!bundle(30, "malformed").is_new(s.policy_refused.as_ref()));
        // After a restart, from the snapshot.
        let back: JournalState = serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
        assert!(!bundle(30, "malformed").is_new(back.policy_refused.as_ref()));
        // The same revision refused for another reason, or another revision: journaled and reported.
        assert!(bundle(30, "bad_signature").is_new(back.policy_refused.as_ref()));
        assert!(bundle(31, "malformed").is_new(back.policy_refused.as_ref()));
    }

    #[test]
    fn the_clock_mark_keeps_the_latest_wall_time() {
        let mut s = JournalState::default();
        s.apply(&Rec::Clock {
            mark: ClockMark {
                wall: 100,
                interrupt_ms: 1,
                boot_id: "b".into(),
            },
        });
        s.apply(&Rec::Clock {
            mark: ClockMark {
                wall: 50,
                interrupt_ms: 2,
                boot_id: "b".into(),
            },
        });
        assert_eq!(s.clock.unwrap().wall, 100);
    }

    #[test]
    fn a_failed_write_makes_the_journal_unavailable_until_recovered() {
        let dir = test_dir("journal-fail");
        let mut j = open(&dir);
        j.file = None;
        j.healthy = true;
        assert!(j.append(consume("g1", "n1")).is_err());
        assert!(!j.healthy());
        assert!(j.append(consume("g2", "n2")).is_err());
        assert!(j.try_recover(&now()));
        j.append(consume("g3", "n3")).unwrap();
        assert!(!j.state().is_consumed("g1", ""));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_clock_reset_replaces_the_mark() {
        let mut s = JournalState::default();
        s.apply(&Rec::Clock {
            mark: ClockMark {
                wall: 10_000,
                interrupt_ms: 1,
                boot_id: "b".into(),
            },
        });
        s.apply(&Rec::ClockReset {
            mark: ClockMark {
                wall: 5_000,
                interrupt_ms: 2,
                boot_id: "b".into(),
            },
        });
        assert_eq!(s.clock.as_ref().unwrap().wall, 5_000);
        // A later ordinary mark rises from there again.
        s.apply(&Rec::Clock {
            mark: ClockMark {
                wall: 5_100,
                interrupt_ms: 3,
                boot_id: "b".into(),
            },
        });
        assert_eq!(s.clock.unwrap().wall, 5_100);
    }
}
