//! Closing what a lease created (design 7.3 steps 3 to 8, contract "Lease lifecycle"). Shared by the broker, the
//! supervisor, and the scheduled sweep; whoever runs it holds the cleanup lock.
//!
//! Every step is idempotent and is reported through `sink` as a journal step when it was confirmed. A pass reports
//! two things apart (D25): the *access checks* (processes ended, sessions logged off, account disabled and out of
//! Administrators, logon rights and desktop access removed), which decide `access_closed` or `closure_unverified`;
//! and the *disposal steps* (account, profile, staging folder, lease task deleted), which are maintenance and never
//! reopen access. A disposal step that failed is retried later; an access check that failed is an access incident.
//!
//! Safety rule: an account is touched only when it carries the product prefix and exactly this lease's comment (and,
//! when the journal recorded a SID, that SID). Anything else with the same name is not this lease's and is left
//! alone.

use std::io;
use std::path::Path;
use std::time::Duration;

use zeroize::Zeroizing;

use kajigger_jit_common::consts::{TEMP_ACCOUNT_COMMENT, TEMP_ACCOUNT_PREFIX};

use kajigger_jit_common::states::DisposalState;

use crate::journal::{AccountPlan, LeaseKind, LeaseView, Step};
use crate::sys::lsa::{LogoffRead, Lookup};
use crate::wire::v2::{AccessCheck, DisposalStep};

/// `itkjjit_` and 8 lowercase hex characters.
pub fn is_temp_name(name: &str) -> bool {
    name.strip_prefix(TEMP_ACCOUNT_PREFIX)
        .is_some_and(|rest| rest.len() == 8 && rest.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

/// The lease ID in a product account comment, when the comment is exactly ours.
pub fn lease_of_comment(comment: &str) -> Option<&str> {
    comment
        .strip_prefix(TEMP_ACCOUNT_COMMENT)
        .filter(|id| crate::util::is_uuid(id))
}

pub fn plan_for(lease_id: &str, random4: [u8; 4]) -> AccountPlan {
    AccountPlan {
        name: format!("{TEMP_ACCOUNT_PREFIX}{}", crate::util::hex(&random4)),
        comment: format!("{TEMP_ACCOUNT_COMMENT}{lease_id}"),
    }
}

/// A random password for a temporary account: 32 random bytes as base64 with a fixed prefix that satisfies the
/// Windows complexity rules. It never leaves the broker (except to the logon pipe for QR sign-in, or the provider's
/// pipe for a native release) and is wiped when dropped.
pub fn new_password() -> anyhow::Result<Zeroizing<String>> {
    use base64::Engine;
    let bytes = Zeroizing::new(crate::util::random_bytes::<32>()?);
    // Built in one buffer sized up front (4 + 44 characters), so no reallocation leaves a copy behind.
    let mut password = Zeroizing::new(String::with_capacity(48));
    password.push_str("Aa1!");
    base64::engine::general_purpose::STANDARD.encode_string(&bytes[..], &mut password);
    debug_assert_eq!(password.len(), 48);
    Ok(password)
}

/// Closes a released native credential by the account's SID (section 11.5): the account disabled first (by SID,
/// whatever its name now, W3-L1), then a new random password, then the disabled state confirmed. A deleted account
/// has no credential left. Closing ends no token or process that exists (H19).
pub fn close_credential_by_sid(sid: &str) -> io::Result<()> {
    use crate::sys::accounts;
    if accounts::disabled_by_sid(sid)?.is_none() {
        return Ok(());
    }
    accounts::disable_by_sid(sid)?;
    let fresh = new_password().map_err(|e| io::Error::other(e.to_string()))?;
    accounts::set_password_by_sid(sid, &fresh)?;
    drop(fresh);
    match accounts::disabled_by_sid(sid)? {
        Some(false) => Err(io::Error::other("the account is still enabled")),
        Some(true) | None => Ok(()),
    }
}

/// What a native lease's closure adds (section 11.5): its credential and its LSA logon sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeTarget {
    /// The credential was released (it may have reached Windows).
    pub released: bool,
    /// Its close is journaled.
    pub credential_closed: bool,
    /// When the release was journaled (wall seconds): the release's own logon session starts after it (answer 2).
    pub released_wall: Option<i64>,
    /// The latest the release's own logon session can have started ([`held_until`], W5HL-L1).
    pub held_until_wall: Option<i64>,
}

/// The latest a logon session of the release can have started (pure; W5HL-L1): the credential's close, after which the
/// account is disabled with a new password, and the release plus the sign-in window (`native_auth_s`, journaled with
/// the release), whichever is earlier. An honest release signs in well inside the window, while the close's date can
/// be late (a broker that was down, a close that kept failing) or dated forward by a clock change, so the window caps
/// it; it also keeps the first closure pass and its retries on the same bound (W5HL2-N1). With only one known, that
/// one; with neither (a journal from before W5HL-L1, with no close), no session passes as the release's.
pub fn held_until(x: &crate::journal::ExchangeView) -> Option<i64> {
    let window = x
        .released_wall
        .zip(x.auth_s)
        .map(|(r, a)| r.saturating_add(a.min(i64::MAX as u64) as i64));
    match (x.credential_closed_wall, window) {
        (Some(c), Some(w)) => Some(c.min(w)),
        (c, w) => c.or(w),
    }
}

/// The workload end a closure of a native lease records (pure; lab 0.1.29, leases 771cf346 and 39; Fable's W5E-L2 and
/// N2), from the lease's journal view as it stands when the closure writes its verdict: `None` unless a process of
/// the account was seen and its end is not on record (the workload `running`, or the exchange `started` before a
/// workload step) and the closure's `processes_ended` passed. Then `ended` only when the work finished on its own just
/// before the close: this is the lease's `first_pass` (no closure of it began before, [`LeaseView::closure_begun`]),
/// it ended no process or session of the account ([`Outcome::ended_work`]), and the machine did not restart since the
/// lease's deadline was set. Otherwise `terminated`: this pass ended the work, or an earlier pass did (a retry after a
/// pass whose `processes_ended` failed or was unknown, or a closure begun before the broker stopped, Fable's W5F-L1),
/// or the restart did. The watch records `terminated` only for a lease still open; every closure records this one,
/// whoever closes: the broker (`close_inner`), the next broker after a restart (`cleanup_journal_lease`), the
/// supervisor, or the sweep.
pub fn workload_end_step(view: &LeaseView, boot_id: &str, first_pass: bool, o: &Outcome) -> Option<Step> {
    use kajigger_jit_common::states::{ExchangeState, WorkloadState};
    let open = view.exchange.as_ref().is_some_and(|x| {
        x.workload == WorkloadState::Running
            || (x.workload == WorkloadState::NotStarted && x.state == ExchangeState::Started)
    });
    let passed = o
        .checks
        .iter()
        .any(|c| c.check == PROCESSES_ENDED && c.result == "pass");
    (open && passed).then(|| Step::Workload {
        state: if o.ended_work || !first_pass || view.deadline.boot_id != boot_id {
            WorkloadState::Terminated
        } else {
            WorkloadState::Ended
        },
        reason: None,
    })
}

/// The native part of a lease's closure target, from its journal view: `None` for other leases (W3-M3: the broker,
/// the supervisor, and the sweep close a native lease the same way).
pub fn native_target(view: &LeaseView) -> Option<NativeTarget> {
    (view.open.kind == LeaseKind::Native).then(|| NativeTarget {
        released: view.exchange.as_ref().is_some_and(|x| x.released_wall.is_some()),
        released_wall: view.exchange.as_ref().and_then(|x| x.released_wall),
        held_until_wall: view.exchange.as_ref().and_then(held_until),
        credential_closed: view
            .exchange
            .as_ref()
            .is_some_and(|x| x.credential_closed_wall.is_some()),
    })
}

/// How long the LSA check waits for a logon session to go once the account's processes ended: LSA can list a
/// session for a moment after its last process (W3-L9).
const LSA_SETTLE: Duration = Duration::from_secs(3);

/// The native checks (D25, section 11.5): the credential closed (`credential_closed`) and no LSA logon session of the
/// account left (`sessions_logged_off`, merged with the account closure's own check). A check that could not be made
/// is `unknown`, never passed. The one session that may stay is the release's own logon, held by Windows with nothing
/// running in it after the account is deleted ([`held_logon_check`], answer 2).
pub fn native_checks(n: NativeTarget, sid: Option<&str>) -> Vec<AccessCheck> {
    let mut out = Vec::new();
    let Some(sid) = sid else {
        out.push(access_check(CREDENTIAL_CLOSED, CheckResult::NotApplicable, None));
        return out;
    };
    let disabled = crate::sys::accounts::disabled_by_sid(sid);
    let credential = credential_check(n, &disabled);
    let credential_closed = credential.result == CheckResult::Pass.as_str();
    out.push(credential);
    let until = std::time::Instant::now() + LSA_SETTLE;
    let mut prev: Option<LogoffRead> = None;
    let mut now = crate::sys::lsa::logoff_read(sid);
    // Decision 82: a skipped session is judged at the next read, so the first read with one is always followed by
    // another. The read the time limit ends on has no next read: a session first skipped there is asked about once
    // more, alone (decision 85).
    while !lsa_logoff_settled(&now) && (prev.is_none() || std::time::Instant::now() < until) {
        std::thread::sleep(Duration::from_millis(250));
        prev = now.ok();
        now = crate::sys::lsa::logoff_read(sid);
    }
    let asked: Vec<Lookup> = first_skipped(prev.as_ref(), &now)
        .into_iter()
        .map(crate::sys::lsa::lookup)
        .collect();
    let mut logoff = lsa_logoff_check(prev.as_ref(), &now, sid, &asked);
    // Only sessions the LSA described are left: is each the release's own logon, held with nothing running in it? The
    // account and its processes are read again right after the LSA read. A session the LSA could not describe is judged
    // as decisions 82 and 85 have it, never passed over (`held_logon_candidate`).
    if let Ok(read) = &now {
        if held_logon_candidate(prev.as_ref(), read, &asked, sid) {
            let held = HeldLogon {
                sessions: &read.sessions,
                released_wall: n.released_wall,
                held_until_wall: n.held_until_wall,
                credential_closed,
                account_gone: matches!(crate::sys::accounts::name_of_recorded_sid(sid), Ok(None))
                    && matches!(crate::sys::accounts::is_admin_member(sid), Ok(false)),
                running: crate::sys::procs::account_running(sid),
            };
            if let Some(pass) = held_logon_check(&held) {
                let detail = pass.detail.as_deref().unwrap_or_default();
                // One session is what the lab saw at every release; more are named the same, at Warn, so a second
                // logon in the window is not lost in the pass (W5HL-N2).
                if read.sessions.len() > 1 {
                    log::warn!("{SESSIONS_LOGGED_OFF} passes with more than one session left: {detail}");
                } else {
                    log::info!("{SESSIONS_LOGGED_OFF} passes: {detail}");
                }
                logoff = pass;
            }
        }
    }
    out.push(logoff);
    out
}

/// The logon IDs the last read (`now`) skipped and the read before it (`prev`) did not (pure): the ones the closure
/// asks the LSA about once more, alone (decision 85).
pub fn first_skipped(prev: Option<&LogoffRead>, now: &io::Result<LogoffRead>) -> Vec<u64> {
    let Ok(now) = now else { return Vec::new() };
    first_skipped_in(prev, now)
}

/// [`first_skipped`] for a read that succeeded.
fn first_skipped_in(prev: Option<&LogoffRead>, now: &LogoffRead) -> Vec<u64> {
    now.skipped
        .iter()
        .filter(|id| !prev.is_some_and(|p| p.skipped.contains(id)))
        .copied()
        .collect()
}

/// Whether [`held_logon_check`] may judge this read (pure): sessions of the account are left, and the LSA described
/// every one of them in `read.sessions`. A session the LSA could not describe is judged as decisions 82 and 85 have it,
/// not left to the next retry: one still undescribed at the next read, or one first skipped at this read that is the
/// account's or still unread when asked alone (`asked`, one answer for each of [`first_skipped`]), keeps
/// `sessions_logged_off` failed, because the held check sees only described sessions. One that is gone or another
/// user's when asked alone does not stop the read being judged: every native release leaves a held session, and a
/// session that ends just as it is listed must not turn an honest closure into `closure_unverified` (Fable's addendum
/// on W5HL-N1).
pub fn held_logon_candidate(prev: Option<&LogoffRead>, read: &LogoffRead, asked: &[Lookup], sid: &str) -> bool {
    read.left > 0
        && read.left == read.sessions.len()
        && still_undescribed(prev, read) == 0
        && asked.len() == first_skipped_in(prev, read).len()
        && !asked.iter().any(|a| *a == Lookup::Unread || asked_is_account(a, sid))
}

/// Whether one answer of decision 85's asking alone is a session of the account (SID `sid`, case ignored).
fn asked_is_account(a: &Lookup, sid: &str) -> bool {
    matches!(a, Lookup::Described(Some(s)) if s.eq_ignore_ascii_case(sid))
}

/// How much earlier than the journaled release (or later than the credential's close) a logon session of the release
/// may say it started: the times are read from the same clock, in whole seconds, a moment apart.
pub const RELEASE_LOGON_TOLERANCE_S: i64 = 5;

/// The LSA logon type of an interactive sign-in, which a credential the prompt returns makes.
const LOGON_INTERACTIVE: u32 = 2;

/// What [`held_logon_check`] decides on, read in one closure pass right after the LSA read.
#[derive(Debug, Clone)]
pub struct HeldLogon<'a> {
    /// The account's logon sessions the LSA listed and described.
    pub sessions: &'a [crate::sys::lsa::LogonSession],
    /// When the release was journaled.
    pub released_wall: Option<i64>,
    /// The latest a session of the release can have started ([`held_until`]).
    pub held_until_wall: Option<i64>,
    /// The `credential_closed` check passed.
    pub credential_closed: bool,
    /// The recorded SID no longer resolves (the account is deleted), and it is not a member of Administrators.
    pub account_gone: bool,
    /// Whether any process runs as the account, by `processes_ended`'s rule (`None`: it cannot be told, W3V2-L4).
    pub running: Option<bool>,
}

/// Answer 2 (S1.1, S1.2): a logon session the release made can outlive the account. Windows held the release's
/// interactive logon (with the account's loaded profile) after the account was deleted and every process of it ended,
/// so every honest native release stayed `closure_unverified` until a restart. `sessions_logged_off` passes, naming
/// what is left, when all of these hold (pure): the account is gone (its SID no longer resolves, it is not in
/// Administrators, and the credential check passed); no process runs as it; and every session left is an interactive
/// logon that started no earlier than the release and no later than the credential's close (or, with no close
/// journaled, the end of the sign-in window), each within [`RELEASE_LOGON_TOLERANCE_S`] (W5HL-L1: a later logon needs
/// a password someone else set, so it is not the release's). The caller passes only reads [`held_logon_candidate`]
/// allows: every session left described, and none the LSA could not describe still unsettled (decisions 82 and 85).
/// Anything else still fails: another logon type, a session from before the release or after the close, a process of
/// the account, or an account that still exists.
///
/// Why this is safe: nothing runs as the logon, its credentials are dead (the account is deleted, its password
/// changed), and only a holder with `SeAssignPrimaryTokenPrivilege` or `SeImpersonatePrivilege` could use the token.
pub fn held_logon_check(h: &HeldLogon) -> Option<AccessCheck> {
    let released = h.released_wall?;
    let until = h.held_until_wall?;
    let own = |s: &crate::sys::lsa::LogonSession| {
        s.logon_type == LOGON_INTERACTIVE
            && s.logon_time != 0
            && s.logon_time >= released - RELEASE_LOGON_TOLERANCE_S
            && s.logon_time <= until.saturating_add(RELEASE_LOGON_TOLERANCE_S)
    };
    if !h.credential_closed
        || !h.account_gone
        || h.running != Some(false)
        || h.sessions.is_empty()
        || !h.sessions.iter().all(own)
    {
        return None;
    }
    const NAMED: usize = 4;
    let mut named: Vec<String> = h
        .sessions
        .iter()
        .take(NAMED)
        .map(|s| {
            format!(
                "{}, interactive, since {}",
                crate::util::clean_text_max(&s.logon_id, 24),
                crate::util::rfc3339_unix(s.logon_time)
            )
        })
        .collect();
    if h.sessions.len() > NAMED {
        named.push(format!("and {} more", h.sessions.len() - NAMED));
    }
    let n = h.sessions.len();
    Some(access_check(
        SESSIONS_LOGGED_OFF,
        CheckResult::Pass,
        Some(format!(
            "the account is deleted and no process runs as it; Windows still lists {n} logon session{} of it from the \
             release with nothing running in {} ({}), which Windows keeps until the next restart at the latest",
            if n == 1 { "" } else { "s" },
            if n == 1 { "it" } else { "them" },
            named.join("; ")
        )),
    ))
}

/// How many sessions the LSA could not describe at the read before `now` and still could not at `now` (decision 82).
fn still_undescribed(prev: Option<&LogoffRead>, now: &LogoffRead) -> usize {
    prev.map_or(0, |p| p.skipped.iter().filter(|id| now.skipped.contains(id)).count())
}

/// Whether one LSA read settles the logoff check (pure): no session of the account and every listed session
/// described, or a read that failed. A session left, or one the LSA could not describe, is read again until
/// [`LSA_SETTLE`] (decisions 76 and 82).
pub fn lsa_logoff_settled(read: &io::Result<LogoffRead>) -> bool {
    !matches!(read, Ok(r) if r.left > 0 || !r.skipped.is_empty())
}

/// The LSA's `sessions_logged_off` check from the last read of the account's sessions (`now`) and the read before it
/// (`prev`, none when `now` is the first) (pure). A session of the account left fails it. A session the LSA could
/// not describe fails it only when the next read still lists it undescribed (decision 82, W3V8-L3): logon IDs are
/// not reused within a boot, so one that is gone from the next read ended, and one described there counts by its
/// user like any other. A session that ends as it is listed, which any user can cause, then cannot hold a closure
/// open, while one that stays undescribed still reads `closure_unverified`, as decision 76 has it, and is retried.
/// A session first skipped at the last read has no next read, so it is asked about once more, alone (`asked`, one
/// answer for each of [`first_skipped`], decision 85): gone passes, described counts by its user (the account's, of
/// SID `sid`, is a session left), and anything else fails it as two skips in a row do. A failed read is `unknown`.
pub fn lsa_logoff_check(
    prev: Option<&LogoffRead>,
    now: &io::Result<LogoffRead>,
    sid: &str,
    asked: &[Lookup],
) -> AccessCheck {
    let now = match now {
        Ok(now) => now,
        Err(e) => return access_check(SESSIONS_LOGGED_OFF, CheckResult::Unknown, Some(e.to_string())),
    };
    let left = now.left + asked.iter().filter(|a| asked_is_account(a, sid)).count();
    let still = still_undescribed(prev, now) + asked.iter().filter(|a| **a == Lookup::Unread).count();
    match (left, still) {
        (0, 0) => access_check(SESSIONS_LOGGED_OFF, CheckResult::Pass, None),
        (0, still) => access_check(
            SESSIONS_LOGGED_OFF,
            CheckResult::Fail,
            Some(format!(
                "{still} logon sessions could not be read at two reads in a row, so the account's logoff is not \
                 confirmed"
            )),
        ),
        (left, 0) => access_check(
            SESSIONS_LOGGED_OFF,
            CheckResult::Fail,
            Some(format!("{left} logon sessions of the account are left")),
        ),
        (left, still) => access_check(
            SESSIONS_LOGGED_OFF,
            CheckResult::Fail,
            Some(format!(
                "{left} logon sessions of the account are left, and {still} could not be read at two reads in a row"
            )),
        ),
    }
}

/// The `credential_closed` check from what the journal says and whether the account is disabled now (pure).
pub fn credential_check(n: NativeTarget, disabled: &io::Result<Option<bool>>) -> AccessCheck {
    match (n.released, n.credential_closed, disabled) {
        // Never enabled, never released: nothing to close.
        (false, _, Ok(Some(true)) | Ok(None)) => access_check(CREDENTIAL_CLOSED, CheckResult::NotApplicable, None),
        (true, true, Ok(Some(true)) | Ok(None)) => access_check(CREDENTIAL_CLOSED, CheckResult::Pass, None),
        (_, _, Ok(Some(false))) => access_check(
            CREDENTIAL_CLOSED,
            CheckResult::Fail,
            Some("the account is still enabled".into()),
        ),
        (_, _, Err(e)) => access_check(CREDENTIAL_CLOSED, CheckResult::Unknown, Some(e.to_string())),
        // A deleted account's SID is never used again: the released password opens nothing.
        (true, false, Ok(None)) => access_check(
            CREDENTIAL_CLOSED,
            CheckResult::Pass,
            Some("the account no longer exists".into()),
        ),
        (true, false, Ok(Some(true))) => access_check(
            CREDENTIAL_CLOSED,
            CheckResult::Fail,
            Some("the released password was not changed".into()),
        ),
    }
}

/// What to close.
pub struct Target<'a> {
    pub lease_id: &'a str,
    pub account: Option<&'a AccountPlan>,
    pub recorded_sid: Option<&'a str>,
    /// Logon SID and session whose desktop access was granted.
    pub desktop: Option<(&'a str, u32)>,
    pub broker_exe: &'a Path,
    pub staging_root: &'a Path,
    /// Steps already confirmed (from the journal), skipped this time.
    pub done: &'a dyn Fn(&str) -> bool,
    /// Tries at deleting the profile, 2 s apart: a first closure tries twice (the hive may still be unloading); a
    /// retry of an old lease tries once, so it never holds up the closure of a live one (its retries back off).
    pub profile_attempts: u32,
    /// A native lease: its credential is closed first and its native checks added ([`native_target`]).
    pub native: Option<NativeTarget>,
}

/// One closure pass: the access checks (D25, a security fact) and the disposal steps (maintenance), apart.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// `processes_ended`, `sessions_logged_off`, `account_disabled`, `admin_membership_removed`,
    /// `logon_rights_removed`, `desktop_access_removed` (and, native leases, `credential_closed`, added by the caller).
    pub checks: Vec<AccessCheck>,
    /// `account_deleted`, `profile_deleted`, `staging_deleted`, `lease_task_deleted`.
    pub disposal: Vec<DisposalStep>,
    pub details: Vec<String>,
    /// Something that looks like the lease's account could not be proved to be it (urgent: report as critical).
    pub mismatch: bool,
    /// The account is gone but its profile folder is removed only at the next restart
    /// (`sys::profile::Deletion::AtRestart`): disposal waits, reported once as a warning.
    pub restart: bool,
    /// This closure ended something of the account's: it terminated one of its processes or logged off one of its
    /// sessions ([`workload_end_step`] tells work it ended from work that had already ended).
    pub ended_work: bool,
}

impl Outcome {
    /// Every access check passed or does not apply (D25).
    pub fn access_closed(&self) -> bool {
        access_closed(&self.checks)
    }

    /// The journal records that end this pass: its disposal steps, then the access verdict (`Closed` with
    /// `verified: true` for `access_closed`, `CleanupPending` for `closure_unverified`).
    pub fn final_steps(&self) -> Vec<Step> {
        let verdict = if self.access_closed() {
            Step::Closed {
                verified: true,
                details: self.details.clone(),
                checks: self.checks.clone(),
            }
        } else {
            Step::CleanupPending {
                details: self.details.clone(),
                checks: self.checks.clone(),
            }
        };
        vec![
            Step::Disposal {
                steps: self.disposal.clone(),
            },
            verdict,
        ]
    }

    /// The closure's verdict as one log line (lab 0.1.29): access closed or closure unverified, each access check and
    /// its result (with its detail when it did not pass), the disposal steps, and the details. Logged by every path
    /// that journals a verdict ([`Outcome::log_verdict`]), so a closure that ended nothing (a native lease with no
    /// process) is in the log like one that did.
    pub fn verdict_line(&self, actor: &str, lease_id: &str) -> String {
        let verdict = if self.access_closed() {
            "access closed"
        } else {
            "closure unverified (cleanup pending)"
        };
        let checks: Vec<String> = self
            .checks
            .iter()
            .map(|c| match (&c.detail, c.result.as_str()) {
                (Some(d), r) if r != "pass" && r != "not_applicable" => format!("{} {r} ({d})", c.check),
                (_, r) => format!("{} {r}", c.check),
            })
            .collect();
        let mut line = format!("{actor}: lease {lease_id}: {verdict}; checks: {}", checks.join(", "));
        if !self.disposal.is_empty() {
            let steps: Vec<String> = self
                .disposal
                .iter()
                .map(|d| format!("{} {}", d.step, d.result))
                .collect();
            line.push_str(&format!("; disposal: {}", steps.join(", ")));
        }
        if !self.details.is_empty() {
            line.push_str(&format!("; {}", self.details.join("; ")));
        }
        line
    }

    /// Logs [`Outcome::verdict_line`]: a warning when access closure is not verified.
    pub fn log_verdict(&self, actor: &str, lease_id: &str) {
        if self.access_closed() {
            log::info!("{}", self.verdict_line(actor, lease_id));
        } else {
            log::warn!("{}", self.verdict_line(actor, lease_id));
        }
    }

    /// Takes in another pass's results (the account closure after the job's own check).
    pub fn merge(&mut self, other: Outcome) {
        for c in other.checks {
            merge_check(&mut self.checks, c);
        }
        self.disposal.extend(other.disposal);
        self.details.extend(other.details);
        self.mismatch |= other.mismatch;
        self.restart |= other.restart;
        self.ended_work |= other.ended_work;
    }

    /// Adds a check made outside [`close`] (the job's processes, a native lease's credential).
    pub fn add_check(&mut self, name: &str, result: CheckResult, detail: Option<String>) {
        if let Some(d) = detail.as_ref().filter(|_| result != CheckResult::Pass) {
            self.details.push(d.clone());
        }
        self.check(name, result, detail);
    }

    fn check(&mut self, name: &str, result: CheckResult, detail: Option<String>) {
        merge_check(&mut self.checks, access_check(name, result, detail));
    }

    fn dispose(&mut self, step: &str, result: &str, tried: bool, detail: Option<String>) {
        self.disposal.push(DisposalStep {
            step: step.into(),
            result: result.into(),
            attempts: u32::from(tried),
            detail,
        });
    }
}

// Access checks (D25), in the order the lease envelope lists them.
pub const PROCESSES_ENDED: &str = "processes_ended";
pub const SESSIONS_LOGGED_OFF: &str = "sessions_logged_off";
pub const ACCOUNT_DISABLED: &str = "account_disabled";
pub const ADMIN_MEMBERSHIP_REMOVED: &str = "admin_membership_removed";
pub const LOGON_RIGHTS_REMOVED: &str = "logon_rights_removed";
pub const DESKTOP_ACCESS_REMOVED: &str = "desktop_access_removed";
pub const CREDENTIAL_CLOSED: &str = "credential_closed";
const CHECK_ORDER: [&str; 7] = [
    PROCESSES_ENDED,
    SESSIONS_LOGGED_OFF,
    ACCOUNT_DISABLED,
    ADMIN_MEMBERSHIP_REMOVED,
    LOGON_RIGHTS_REMOVED,
    DESKTOP_ACCESS_REMOVED,
    CREDENTIAL_CLOSED,
];

// Disposal steps (D25).
pub const ACCOUNT_DELETED: &str = "account_deleted";
pub const PROFILE_DELETED: &str = "profile_deleted";
pub const STAGING_DELETED: &str = "staging_deleted";
pub const LEASE_TASK_DELETED: &str = "lease_task_deleted";
pub const DONE: &str = "done";
pub const PENDING: &str = "pending";
pub const FAILED: &str = "failed";

/// A disposal backlog older than this is no longer retried by itself: someone has to look (`intervention`).
pub const DISPOSAL_RETRY_LIMIT_S: i64 = 7 * 86_400;

/// The result of one access check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckResult {
    Pass,
    Fail,
    NotApplicable,
    /// The check could not be made, which counts as not passed.
    Unknown,
}

impl CheckResult {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckResult::Pass => "pass",
            CheckResult::Fail => "fail",
            CheckResult::NotApplicable => "not_applicable",
            CheckResult::Unknown => "unknown",
        }
    }

    /// How bad a result is when two passes report the same check: fail, then unknown, then pass, then not
    /// applicable.
    fn severity(result: &str) -> u8 {
        match result {
            "fail" => 3,
            "pass" => 1,
            "not_applicable" => 0,
            _ => 2,
        }
    }
}

pub fn access_check(name: &str, result: CheckResult, detail: Option<String>) -> AccessCheck {
    AccessCheck {
        check: name.into(),
        result: result.as_str().into(),
        detail: detail.map(|d| crate::util::clean_text_max(&d, 300)),
    }
}

/// What logging off an account's sign-ins found (see [`sessions_check`]).
#[derive(Debug, PartialEq)]
pub struct SessionsChecked {
    pub result: CheckResult,
    /// The check's own detail: why it could not be made.
    pub detail: Option<String>,
    /// Sessions logged off.
    pub logged_off: Vec<u32>,
    /// Lines for the lease's details.
    pub details: Vec<String>,
}

/// The closure's `processes_ended` check from what `kill_user` found (pure): a process of the account left is a
/// failure; a listing that failed, or a process outside session 0 whose user cannot be told either way (it may be the
/// account's still running, W3V2-L4), leaves it `unknown`, so the closure reads `closure_unverified` and is retried;
/// otherwise it passes, noting processes whose token could not be read but that Windows reports as another user's.
pub fn processes_check(r: &io::Result<crate::sys::procs::KillReport>) -> (CheckResult, Option<String>) {
    match r {
        Ok(r) if !r.failed.is_empty() => (
            CheckResult::Fail,
            Some(format!(
                "{} processes of the account could not be ended",
                r.failed.len()
            )),
        ),
        Ok(r) if !r.untold.is_empty() => (
            CheckResult::Unknown,
            Some(format!(
                "{} processes outside session 0 have no user that can be read, so they may be the account's",
                r.untold.len()
            )),
        ),
        Ok(r) => (
            CheckResult::Pass,
            (!r.unknown.is_empty()).then(|| {
                format!(
                    "{} processes could not be inspected (not attributable to the account)",
                    r.unknown.len()
                )
            }),
        ),
        Err(e) => (
            CheckResult::Unknown,
            Some(format!("processes of the account could not be listed: {e}")),
        ),
    }
}

/// Logs off every session signed in as `sid` (pure over the listing and `logoff`, D25): `pass` when each one went,
/// `fail` when one did not. A listing that failed leaves the check `unknown`, never "no sessions", so the closure reads
/// `closure_unverified` and is retried (W3-L9); so does a session with someone signed in whose SID could not be read
/// (it may be the account's; the verification's nit 1). A session with nobody signed in names no user at all.
pub fn sessions_check(
    listed: io::Result<Vec<crate::sys::sessions::SessionEntry>>,
    sid: &str,
    mut logoff: impl FnMut(u32) -> io::Result<()>,
) -> SessionsChecked {
    let sessions = match listed {
        Ok(s) => s,
        Err(e) => {
            let d = format!("the sessions could not be read: {e}");
            return SessionsChecked {
                result: CheckResult::Unknown,
                detail: Some(d.clone()),
                logged_off: Vec::new(),
                details: vec![d],
            };
        }
    };
    let mut out = SessionsChecked {
        result: CheckResult::Pass,
        detail: None,
        logged_off: Vec::new(),
        details: Vec::new(),
    };
    for s in sessions.iter().filter(|s| s.user_sid.as_deref() == Some(sid)) {
        match logoff(s.id) {
            Ok(()) => out.logged_off.push(s.id),
            Err(e) => {
                out.result = CheckResult::Fail;
                out.details.push(format!("session {} was not logged off: {e}", s.id));
            }
        }
    }
    let unreadable: Vec<String> = sessions
        .iter()
        .filter(|s| s.user_sid.is_none() && s.user_name.is_some())
        .map(|s| s.id.to_string())
        .collect();
    if !unreadable.is_empty() {
        let d = format!(
            "the user of session {} could not be read, so it may be the account's",
            unreadable.join(", ")
        );
        if out.result == CheckResult::Pass {
            out.result = CheckResult::Unknown;
            out.detail = Some(d.clone());
        }
        out.details.push(d);
    }
    out
}

/// Adds a check, or merges it into the same check already there: the worse result wins, and its detail with it.
pub fn merge_check(checks: &mut Vec<AccessCheck>, c: AccessCheck) {
    match checks.iter_mut().find(|x| x.check == c.check) {
        Some(x) => {
            if CheckResult::severity(&c.result) > CheckResult::severity(&x.result) {
                *x = c;
            } else if c.result == x.result && x.detail.is_none() {
                // The same result: a detail one of them names is kept (a pass that names what it allowed, answer 2).
                x.detail = c.detail;
            }
        }
        None => checks.push(c),
    }
    checks.sort_by_key(|x| CHECK_ORDER.iter().position(|n| *n == x.check).unwrap_or(usize::MAX));
}

/// Access is closed when every check passed or does not apply, and there is at least one check (pure, D25). A check
/// that could not be made (`unknown`) is not passed.
pub fn access_closed(checks: &[AccessCheck]) -> bool {
    !checks.is_empty()
        && checks
            .iter()
            .all(|c| c.result == "pass" || c.result == "not_applicable")
}

/// Folds the disposal steps of a new pass into what earlier passes recorded (pure): a step done stays done, and the
/// attempts add up.
pub fn fold_disposal(earlier: &mut Vec<DisposalStep>, pass: &[DisposalStep]) {
    for s in pass {
        match earlier.iter_mut().find(|e| e.step == s.step) {
            Some(e) if e.result == DONE => {}
            Some(e) => {
                e.result = s.result.clone();
                e.attempts += s.attempts;
                e.detail = s.detail.clone();
            }
            None => earlier.push(s.clone()),
        }
    }
}

/// The disposal state of a lease (pure, D25). `since_wall`: when access was closed (disposal began).
pub fn disposal_state(steps: &[DisposalStep], since_wall: Option<i64>, now_wall: i64) -> DisposalState {
    if steps.is_empty() {
        return DisposalState::NotRequired;
    }
    if steps.iter().all(|s| s.result == DONE) {
        return DisposalState::Complete;
    }
    if since_wall.is_some_and(|w| now_wall - w > DISPOSAL_RETRY_LIMIT_S) {
        return DisposalState::Intervention;
    }
    if steps.iter().all(|s| s.attempts <= 1) {
        DisposalState::Pending
    } else {
        DisposalState::Retrying
    }
}

/// Runs every closure step for one lease. The access checks are made again on every pass (never trusted from an
/// earlier one); disposal steps already confirmed are skipped.
#[cfg(windows)]
pub fn close(t: &Target, sink: &mut dyn FnMut(Step)) -> Outcome {
    use crate::sys;
    let mut o = Outcome::default();
    // A native lease: a released credential is closed before anything else (disabled first), whoever runs this.
    let mut native = t.native;
    if let (Some(n), Some(sid)) = (native.as_mut(), t.recorded_sid) {
        if n.released && !n.credential_closed {
            match close_credential_by_sid(sid) {
                Ok(()) => {
                    sink(Step::CredentialClosed);
                    n.credential_closed = true;
                }
                Err(e) => o.details.push(format!("the released credential was not closed: {e}")),
            }
        }
    }
    if let Some(plan) = t.account {
        close_account(plan, t, sink, &mut o);
    }
    if let Some(n) = native {
        for c in native_checks(n, t.recorded_sid) {
            merge_check(&mut o.checks, c);
        }
    }
    match t.desktop {
        Some(_) if (t.done)("desktop_revoked") => o.check(DESKTOP_ACCESS_REMOVED, CheckResult::Pass, None),
        Some((logon_sid, session)) => match sys::desktop::revoke(t.broker_exe, session, logon_sid) {
            Ok(()) => {
                sink(Step::DesktopRevoked);
                o.check(DESKTOP_ACCESS_REMOVED, CheckResult::Pass, None);
            }
            Err(e) => {
                o.details.push(format!("desktop access was not removed: {e}"));
                o.check(DESKTOP_ACCESS_REMOVED, CheckResult::Fail, Some(e.to_string()));
            }
        },
        None => o.check(DESKTOP_ACCESS_REMOVED, CheckResult::NotApplicable, None),
    }
    if (t.done)("staging_removed") {
        o.dispose(STAGING_DELETED, DONE, false, None);
    } else {
        match crate::evidence::remove_staging(t.staging_root, t.lease_id) {
            Ok(()) => {
                sink(Step::StagingRemoved);
                o.dispose(STAGING_DELETED, DONE, true, None);
            }
            Err(e) => {
                o.details.push(format!("the staging folder was not removed: {e}"));
                o.dispose(STAGING_DELETED, FAILED, true, Some(e.to_string()));
            }
        }
    }
    if (t.done)("task_removed") {
        o.dispose(LEASE_TASK_DELETED, DONE, false, None);
    } else {
        match sys::tasks::delete(&sys::tasks::lease_task_name(t.lease_id)) {
            Ok(_) => {
                sink(Step::TaskRemoved);
                o.dispose(LEASE_TASK_DELETED, DONE, true, None);
            }
            Err(e) => {
                o.details.push(format!("the backstop task was not removed: {e}"));
                o.dispose(LEASE_TASK_DELETED, FAILED, true, Some(e.to_string()));
            }
        }
    }
    o
}

/// Which account a lease's closure acts on (D21: identified by its recorded SID, never by its comment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// The lease's account exists: `name` and `sid`.
    Ours { name: String, sid: String },
    /// The recorded SID now has a name without the product prefix (someone renamed it). The SID is authoritative:
    /// the account is closed by SID all the same, and the change raises a critical alert.
    Renamed { name: String, sid: String },
    /// No account of this lease exists any more (or it was never created).
    Gone,
    /// Something exists that the closure must not touch; the text says what (an urgent closure failure).
    Mismatch(String),
}

/// Decides which account to close (pure).
/// - With a recorded SID: the account that SID names (SIDs are never reused); renamed away from the product prefix it
///   is still closed, with an alert; a SID that no longer resolves means the account is gone.
/// - Without one (a crash between creation and the record): the account with the planned name, when its comment is
///   this lease's or the registry marker names this lease; anything else with that name is a mismatch.
pub fn identify(
    plan: &AccountPlan,
    lease_id: &str,
    recorded_sid: Option<&str>,
    name_of_sid: Option<&str>,
    by_name: Option<(Option<&str>, &str)>,
    marker: Option<(&str, Option<&str>)>,
) -> Identity {
    if let Some(sid) = recorded_sid {
        return match name_of_sid {
            Some(name) if is_temp_name(&name.to_ascii_lowercase()) => Identity::Ours {
                name: name.to_string(),
                sid: sid.to_string(),
            },
            Some(name) => Identity::Renamed {
                name: name.to_string(),
                sid: sid.to_string(),
            },
            None => Identity::Gone,
        };
    }
    match by_name {
        None => Identity::Gone,
        Some((sid, comment)) => {
            let marker_ok = marker.is_some_and(|(l, msid)| l == lease_id && msid.is_none_or(|m| Some(m) == sid));
            match sid {
                Some(sid) if comment == plan.comment || marker_ok => Identity::Ours {
                    name: plan.name.clone(),
                    sid: sid.to_string(),
                },
                _ => Identity::Mismatch(
                    "an account with this lease's name exists but cannot be proved to be this lease's".into(),
                ),
            }
        }
    }
}

/// The account part of a closure: disable, leave Administrators, sign-ins and processes end, logon rights go (the
/// access checks), then the account and its profile are deleted (disposal).
#[cfg(windows)]
fn close_account(plan: &AccountPlan, t: &Target, sink: &mut dyn FnMut(Step), o: &mut Outcome) {
    use crate::sys;
    let lease_id = t.lease_id;
    // What nothing could be checked against: every account check is unknown, and the account is not deleted.
    let unknown = |o: &mut Outcome, why: &str| {
        for c in [
            ACCOUNT_DISABLED,
            ADMIN_MEMBERSHIP_REMOVED,
            SESSIONS_LOGGED_OFF,
            PROCESSES_ENDED,
            LOGON_RIGHTS_REMOVED,
        ] {
            o.check(c, CheckResult::Unknown, Some(why.to_string()));
        }
        o.dispose(ACCOUNT_DELETED, FAILED, true, Some(why.to_string()));
    };
    if !is_temp_name(&plan.name) || lease_of_comment(&plan.comment) != Some(lease_id) {
        let why = "the journal's account entry is not a product account; nothing was touched";
        o.details.push(why.into());
        unknown(o, why);
        return;
    }
    let recorded_sid = t.recorded_sid;
    let name_of_sid = recorded_sid
        .and_then(|s| sys::accounts::lookup_sid(s).ok())
        .map(|(n, _, _)| n);
    let by_name = match sys::accounts::get(&plan.name) {
        Ok(u) => u,
        Err(e) => {
            let why = format!("the account could not be read: {e}");
            o.details.push(why.clone());
            unknown(o, &why);
            return;
        }
    };
    let marker = sys::reg::read_account_marker(&plan.name);
    let identity = identify(
        plan,
        lease_id,
        recorded_sid,
        name_of_sid.as_deref(),
        by_name.as_ref().map(|u| (u.sid.as_deref(), u.comment.as_str())),
        marker.as_ref().map(|(l, s)| (l.as_str(), s.as_deref())),
    );
    let admin_check = |o: &mut Outcome, sid: &str| match sys::accounts::is_admin_member(sid) {
        Ok(false) => o.check(ADMIN_MEMBERSHIP_REMOVED, CheckResult::Pass, None),
        Ok(true) => o.check(
            ADMIN_MEMBERSHIP_REMOVED,
            CheckResult::Fail,
            Some("the account is still a member of Administrators".into()),
        ),
        Err(e) => o.check(ADMIN_MEMBERSHIP_REMOVED, CheckResult::Unknown, Some(e.to_string())),
    };
    let sid = match &identity {
        Identity::Mismatch(m) => {
            o.mismatch = true;
            o.details.push(m.clone());
            unknown(o, m);
            o.check(ACCOUNT_DISABLED, CheckResult::Fail, Some(m.clone()));
            return;
        }
        Identity::Ours { sid, .. } | Identity::Renamed { sid, .. } => {
            if let Identity::Renamed { name, .. } = &identity {
                // Enforced and reported, never one instead of the other.
                o.mismatch = true;
                o.details.push(format!(
                    "the lease's account was renamed (now {}); it is closed by its recorded SID",
                    crate::util::clean_text_max(name, 64)
                ));
            }
            // Disabled first, by SID: no new sign-in from here on, whatever its name or comment says.
            match sys::accounts::disable_by_sid(sid) {
                Ok(()) => {
                    sink(Step::AccountDisabled);
                    o.check(ACCOUNT_DISABLED, CheckResult::Pass, None);
                }
                Err(e) => {
                    o.details.push(format!("the account was not disabled: {e}"));
                    o.check(ACCOUNT_DISABLED, CheckResult::Fail, Some(e.to_string()));
                }
            }
            if let Err(e) = sys::accounts::remove_from_administrators(sid) {
                o.details
                    .push(format!("the account was not removed from Administrators: {e}"));
            }
            admin_check(o, sid);
            Some(sid.clone())
        }
        Identity::Gone => {
            o.check(
                ACCOUNT_DISABLED,
                CheckResult::Pass,
                Some("the account no longer exists".into()),
            );
            let sid = recorded_sid
                .map(String::from)
                .or_else(|| by_name.as_ref().and_then(|u| u.sid.clone()));
            match sid.as_deref() {
                Some(sid) => admin_check(o, sid),
                None => o.check(ADMIN_MEMBERSHIP_REMOVED, CheckResult::NotApplicable, None),
            }
            sid
        }
    };
    match sid.as_deref() {
        Some(sid) => {
            // Sign-ins of that SID end, then any process left.
            let s = sessions_check(sys::sessions::list(), sid, |id| sys::sessions::logoff(id, true));
            for id in &s.logged_off {
                sink(Step::LoggedOff { session_id: *id });
            }
            o.ended_work |= !s.logged_off.is_empty();
            o.details.extend(s.details.iter().cloned());
            o.check(SESSIONS_LOGGED_OFF, s.result, s.detail);
            let killed = sys::procs::kill_user(sid);
            o.ended_work |= killed.as_ref().is_ok_and(|r| !r.terminated.is_empty());
            let (result, detail) = processes_check(&killed);
            if result == CheckResult::Pass {
                sink(Step::ProcessesEnded);
            }
            o.details.extend(detail.iter().cloned());
            o.check(PROCESSES_ENDED, result, detail);
            match sys::accounts::remove_rights(sid) {
                Ok(()) => {
                    sink(Step::RightsRemoved);
                    o.check(LOGON_RIGHTS_REMOVED, CheckResult::Pass, None);
                }
                Err(e) => {
                    o.details
                        .push(format!("the account's logon rights were not removed: {e}"));
                    o.check(LOGON_RIGHTS_REMOVED, CheckResult::Fail, Some(e.to_string()));
                }
            }
        }
        None => {
            for c in [SESSIONS_LOGGED_OFF, PROCESSES_ENDED, LOGON_RIGHTS_REMOVED] {
                o.check(c, CheckResult::NotApplicable, None);
            }
        }
    }
    // Disposal from here on: nothing below can reopen access.
    let mut delete_error = None;
    if let Identity::Ours { sid, .. } | Identity::Renamed { sid, .. } = &identity {
        if let Err(e) = sys::accounts::delete_by_sid(sid) {
            delete_error = Some(e.to_string());
        }
    }
    // Deleted only when proved: the SID no longer resolves, it is not in Administrators, and no account of the
    // planned name carries it.
    let gone = match sid.as_deref() {
        Some(sid) => {
            !sys::accounts::sid_exists(sid)
                && matches!(sys::accounts::is_admin_member(sid), Ok(false))
                && sys::accounts::get(&plan.name)
                    .ok()
                    .flatten()
                    .is_none_or(|u| u.sid.as_deref() != Some(sid))
        }
        None => sys::accounts::get(&plan.name).ok().flatten().is_none(),
    };
    if gone {
        sink(Step::AccountDeleted);
        o.dispose(ACCOUNT_DELETED, DONE, !(t.done)("account_deleted"), None);
    } else {
        let d = delete_error.unwrap_or_else(|| "the account still exists".into());
        o.details.push(format!("the account was not deleted: {d}"));
        o.dispose(ACCOUNT_DELETED, FAILED, true, Some(d));
    }
    let _ = sys::reg::unhide_account(&plan.name);
    match sid.as_deref() {
        Some(_) if (t.done)("profile_deleted") => o.dispose(PROFILE_DELETED, DONE, false, None),
        Some(sid) => {
            let mut deleted = false;
            let mut at_restart = None;
            let mut last = String::new();
            for attempt in 0..t.profile_attempts.max(1) {
                if attempt > 0 {
                    std::thread::sleep(Duration::from_secs(2));
                }
                match sys::profile::delete(sid, &plan.name) {
                    Ok(sys::profile::Deletion::Done) => {
                        deleted = true;
                        break;
                    }
                    Ok(sys::profile::Deletion::AtRestart(text)) => at_restart = Some(text),
                    Err(e) => {
                        at_restart = None;
                        last = e.to_string();
                    }
                }
            }
            if deleted {
                sink(Step::ProfileDeleted);
                o.dispose(PROFILE_DELETED, DONE, true, None);
            } else if let Some(text) = at_restart.filter(|_| gone) {
                // The account is gone; only its folder waits for the restart, and the broker or the sweep deletes it
                // then (`Step::ProfileAtRestart`).
                sink(Step::ProfileAtRestart);
                o.restart = true;
                o.details.push(text.clone());
                o.dispose(PROFILE_DELETED, PENDING, true, Some(text));
            } else {
                o.details.push(format!("the account's profile was not deleted: {last}"));
                o.dispose(PROFILE_DELETED, FAILED, true, Some(last));
            }
        }
        None => {
            sink(Step::ProfileDeleted);
            o.dispose(PROFILE_DELETED, DONE, false, None);
        }
    }
    if o.access_closed() && gone {
        let _ = sys::reg::remove_account_marker(&plan.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_is_closed_only_when_every_check_passes_or_does_not_apply() {
        let c = |n: &str, r: CheckResult| access_check(n, r, None);
        assert!(!access_closed(&[]), "nothing checked is not closed");
        assert!(access_closed(&[
            c(PROCESSES_ENDED, CheckResult::Pass),
            c(DESKTOP_ACCESS_REMOVED, CheckResult::NotApplicable),
        ]));
        for bad in [CheckResult::Fail, CheckResult::Unknown] {
            assert!(!access_closed(&[
                c(PROCESSES_ENDED, CheckResult::Pass),
                c(ACCOUNT_DISABLED, bad)
            ]));
        }
        // The worse of two reports of one check wins: the job ended, but a process of the account was left.
        let mut checks = Vec::new();
        merge_check(&mut checks, c(PROCESSES_ENDED, CheckResult::Pass));
        merge_check(
            &mut checks,
            access_check(PROCESSES_ENDED, CheckResult::Fail, Some("1 left".into())),
        );
        merge_check(&mut checks, c(PROCESSES_ENDED, CheckResult::Pass));
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].result, "fail");
        assert_eq!(checks[0].detail.as_deref(), Some("1 left"));
        merge_check(&mut checks, c(SESSIONS_LOGGED_OFF, CheckResult::Unknown));
        merge_check(&mut checks, c(SESSIONS_LOGGED_OFF, CheckResult::Pass));
        assert_eq!(
            checks[1].result, "unknown",
            "a check not made is not passed by another pass"
        );
        // Listed in the contract's order.
        merge_check(&mut checks, c(CREDENTIAL_CLOSED, CheckResult::Pass));
        merge_check(&mut checks, c(ACCOUNT_DISABLED, CheckResult::Pass));
        let order: Vec<&str> = checks.iter().map(|x| x.check.as_str()).collect();
        assert_eq!(
            order,
            [
                PROCESSES_ENDED,
                SESSIONS_LOGGED_OFF,
                ACCOUNT_DISABLED,
                CREDENTIAL_CLOSED
            ]
        );
    }

    #[test]
    fn disposal_is_maintenance_with_its_own_states() {
        let step = |name: &str, result: &str, attempts: u32| DisposalStep {
            step: name.into(),
            result: result.into(),
            attempts,
            detail: None,
        };
        assert_eq!(disposal_state(&[], None, 0), DisposalState::NotRequired);
        assert_eq!(
            disposal_state(&[step(ACCOUNT_DELETED, DONE, 1)], Some(0), 10),
            DisposalState::Complete
        );
        assert_eq!(
            disposal_state(&[step(PROFILE_DELETED, FAILED, 1)], Some(0), 10),
            DisposalState::Pending
        );
        assert_eq!(
            disposal_state(&[step(PROFILE_DELETED, PENDING, 3)], Some(0), 10),
            DisposalState::Retrying
        );
        assert_eq!(
            disposal_state(&[step(PROFILE_DELETED, FAILED, 3)], Some(0), DISPOSAL_RETRY_LIMIT_S + 1),
            DisposalState::Intervention
        );
        // Folding passes: done stays done; attempts add up; a new step is added.
        let mut earlier = vec![step(ACCOUNT_DELETED, DONE, 1), step(PROFILE_DELETED, FAILED, 1)];
        fold_disposal(
            &mut earlier,
            &[
                step(ACCOUNT_DELETED, FAILED, 1),
                step(PROFILE_DELETED, DONE, 1),
                step(STAGING_DELETED, DONE, 1),
            ],
        );
        assert_eq!(earlier[0].result, DONE);
        assert_eq!(earlier[0].attempts, 1);
        assert_eq!((earlier[1].result.as_str(), earlier[1].attempts), (DONE, 2));
        assert_eq!(earlier.len(), 3);
    }

    #[test]
    fn a_pass_records_its_disposal_then_its_verdict() {
        let mut o = Outcome::default();
        o.add_check(PROCESSES_ENDED, CheckResult::Pass, None);
        o.dispose(PROFILE_DELETED, FAILED, true, Some("in use".into()));
        let steps = o.final_steps();
        assert!(matches!(steps[0], Step::Disposal { .. }));
        assert!(
            matches!(steps[1], Step::Closed { verified: true, .. }),
            "a disposal failure is not an access failure"
        );
        o.add_check(ACCOUNT_DISABLED, CheckResult::Unknown, Some("could not read".into()));
        assert!(matches!(o.final_steps()[1], Step::CleanupPending { .. }));
        assert_eq!(o.details, vec!["could not read".to_string()]);
    }

    /// Lab 0.1.29: every closure's verdict is one log line, a closure that ended nothing included.
    #[test]
    fn the_verdict_is_one_line() {
        let mut o = Outcome::default();
        o.add_check(PROCESSES_ENDED, CheckResult::NotApplicable, None);
        assert_eq!(
            o.verdict_line("broker", "L1"),
            "broker: lease L1: access closed; checks: processes_ended not_applicable"
        );
        o.add_check(ACCOUNT_DISABLED, CheckResult::Pass, None);
        o.dispose(ACCOUNT_DELETED, DONE, true, None);
        assert_eq!(
            o.verdict_line("sweep", "L1"),
            concat!(
                "sweep: lease L1: access closed; checks: processes_ended not_applicable, account_disabled pass; ",
                "disposal: account_deleted done"
            )
        );
        o.add_check(SESSIONS_LOGGED_OFF, CheckResult::Unknown, Some("could not read".into()));
        let line = o.verdict_line("supervisor", "L1");
        assert!(
            line.starts_with("supervisor: lease L1: closure unverified (cleanup pending); checks: "),
            "{line}"
        );
        assert!(line.contains("sessions_logged_off unknown (could not read)"), "{line}");
        assert!(line.ends_with("; could not read"), "{line}");
    }

    #[test]
    fn product_names_and_comments() {
        assert!(is_temp_name("itkjjit_0a1b2c3d"));
        assert!(!is_temp_name("itkjjit_0A1B2C3D"));
        assert!(!is_temp_name("itkjjit_0a1b2c3"));
        assert!(!is_temp_name("Administrator"));
        assert!(!is_temp_name("itkjjit_0a1b2c3d1"));
        let id = crate::util::new_uuid();
        let plan = plan_for(&id, [0x0a, 0x1b, 0x2c, 0x3d]);
        assert_eq!(plan.name, "itkjjit_0a1b2c3d");
        assert_eq!(lease_of_comment(&plan.comment), Some(id.as_str()));
        assert_eq!(lease_of_comment("ITKJ JIT temporary account not-a-uuid"), None);
        assert_eq!(lease_of_comment(&format!("x{}", plan.comment)), None);
    }

    #[test]
    fn accounts_are_identified_by_recorded_sid() {
        let id = crate::util::new_uuid();
        let plan = plan_for(&id, [1, 2, 3, 4]);
        let sid = "S-1-5-21-1-2-3-1005";
        // Recorded SID: whatever the comment says, the SID decides.
        assert_eq!(
            identify(
                &plan,
                &id,
                Some(sid),
                Some("itkjjit_01020304"),
                Some((Some(sid), "changed comment")),
                None
            ),
            Identity::Ours {
                name: "itkjjit_01020304".into(),
                sid: sid.into()
            }
        );
        // Even renamed within the product prefix.
        assert!(matches!(
            identify(&plan, &id, Some(sid), Some("itkjjit_ffffffff"), None, None),
            Identity::Ours { .. }
        ));
        // Renamed away from the prefix: still this lease's account (closed by SID, with an alert).
        assert_eq!(
            identify(&plan, &id, Some(sid), Some("pat"), None, None),
            Identity::Renamed {
                name: "pat".into(),
                sid: sid.into()
            }
        );
        // The SID no longer resolves.
        assert_eq!(
            identify(&plan, &id, Some(sid), None, Some((Some("S-1-5-21-9"), "x")), None),
            Identity::Gone
        );
        // No recorded SID: the comment or the marker proves it.
        assert!(matches!(
            identify(&plan, &id, None, None, Some((Some(sid), &plan.comment)), None),
            Identity::Ours { .. }
        ));
        assert!(matches!(
            identify(
                &plan,
                &id,
                None,
                None,
                Some((Some(sid), "other")),
                Some((&id, Some(sid)))
            ),
            Identity::Ours { .. }
        ));
        assert!(matches!(
            identify(
                &plan,
                &id,
                None,
                None,
                Some((Some(sid), "other")),
                Some((&id, Some("S-1-5-21-9")))
            ),
            Identity::Mismatch(_)
        ));
        assert!(matches!(
            identify(&plan, &id, None, None, Some((Some(sid), "other")), None),
            Identity::Mismatch(_)
        ));
        assert_eq!(identify(&plan, &id, None, None, None, None), Identity::Gone);
    }

    /// W3-L9: sessions that cannot be enumerated never read as "no sessions"; the check is `unknown` and access is not
    /// closed. Only the account's own sessions are logged off.
    #[test]
    fn a_session_list_that_cannot_be_read_never_passes_the_sign_in_check() {
        use crate::sys::sessions::{ConnectState, SessionEntry};
        const SID: &str = "S-1-5-21-1-2-3-2001";
        let entry = |id: u32, sid: &str| SessionEntry {
            id,
            state: ConnectState::Active,
            user_sid: Some(sid.into()),
            user_name: None,
            logon_id: None,
            locked: None,
        };
        let failed = sessions_check(Err(io::Error::other("enumeration failed")), SID, |_| {
            panic!("nothing is logged off when nothing could be read")
        });
        assert_eq!(failed.result, CheckResult::Unknown);
        assert!(failed
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("could not be read")));
        assert!(!access_closed(&[access_check(
            SESSIONS_LOGGED_OFF,
            failed.result,
            failed.detail
        )]));
        // Nothing of the account signed in: passed.
        let none = sessions_check(Ok(vec![entry(1, "S-1-5-21-1-2-3-1001")]), SID, |_| {
            panic!("not the account's")
        });
        assert_eq!((none.result, none.logged_off.len()), (CheckResult::Pass, 0));
        // The account's sessions are logged off; another user's is left alone.
        let mut asked = Vec::new();
        let done = sessions_check(
            Ok(vec![entry(1, "S-1-5-21-1-2-3-1001"), entry(3, SID), entry(4, SID)]),
            SID,
            |id| {
                asked.push(id);
                Ok(())
            },
        );
        assert_eq!((done.result, done.logged_off), (CheckResult::Pass, vec![3, 4]));
        assert_eq!(asked, [3, 4]);
        // One that does not go fails the check.
        let stuck = sessions_check(Ok(vec![entry(3, SID), entry(4, SID)]), SID, |id| {
            if id == 4 {
                Err(io::Error::other("busy"))
            } else {
                Ok(())
            }
        });
        assert_eq!((stuck.result, stuck.logged_off), (CheckResult::Fail, vec![3]));
        assert_eq!(stuck.details.len(), 1);
        // Someone is signed in to session 5, but whose SID could not be read: it may be the account's, so `unknown`
        // (the verification's nit 1). A session with nobody signed in names no user and changes nothing.
        let nobody = SessionEntry {
            user_sid: None,
            ..entry(6, SID)
        };
        let unreadable = SessionEntry {
            user_sid: None,
            user_name: Some(r"PC\itkjjit_0a1b2c3d".into()),
            ..entry(5, SID)
        };
        let blind = sessions_check(Ok(vec![entry(3, SID), unreadable.clone(), nobody.clone()]), SID, |_| {
            Ok(())
        });
        assert_eq!((blind.result, blind.logged_off), (CheckResult::Unknown, vec![3]));
        assert!(blind.detail.as_deref().is_some_and(|d| d.contains("session 5")));
        assert!(!access_closed(&[access_check(
            SESSIONS_LOGGED_OFF,
            blind.result,
            blind.detail
        )]));
        let quiet = sessions_check(Ok(vec![nobody]), SID, |_| Ok(()));
        assert_eq!(quiet.result, CheckResult::Pass);
        // A failure stays the worse result.
        let both = sessions_check(Ok(vec![entry(4, SID), unreadable]), SID, |_| {
            Err(io::Error::other("busy"))
        });
        assert_eq!(both.result, CheckResult::Fail);
    }

    /// W3V2-L4: a process outside session 0 whose user cannot be told either way may be the account's still running,
    /// so the closure's process check is `unknown`, never `pass`; a process of the account left is still a failure.
    #[test]
    fn a_process_whose_user_cannot_be_told_never_passes_the_process_check() {
        use crate::sys::procs::KillReport;
        let report = |failed: Vec<u32>, unknown: Vec<u32>, untold: Vec<u32>| -> io::Result<KillReport> {
            Ok(KillReport {
                terminated: vec![10],
                failed,
                unknown,
                untold,
            })
        };
        assert_eq!(
            processes_check(&report(vec![], vec![], vec![])),
            (CheckResult::Pass, None)
        );
        let (result, detail) = processes_check(&report(vec![], vec![7], vec![]));
        assert_eq!(
            result,
            CheckResult::Pass,
            "another user's process, as Windows reports it"
        );
        assert!(detail.unwrap().contains("1 processes could not be inspected"));
        let (result, detail) = processes_check(&report(vec![], vec![7], vec![8, 9]));
        assert_eq!(result, CheckResult::Unknown);
        assert!(detail.unwrap().contains("2 processes outside session 0"));
        assert_eq!(processes_check(&report(vec![3], vec![], vec![8])).0, CheckResult::Fail);
        assert_eq!(
            processes_check(&Err(io::Error::other("no list"))).0,
            CheckResult::Unknown
        );
    }

    #[test]
    fn the_credential_check_passes_only_for_a_closed_or_gone_credential() {
        use std::io;
        let n = |released, credential_closed| NativeTarget {
            released,
            credential_closed,
            released_wall: None,
            held_until_wall: None,
        };
        let result = |c: AccessCheck| c.result;
        let is = |r: CheckResult| r.as_str().to_string();
        let disabled: io::Result<Option<bool>> = Ok(Some(true));
        let enabled: io::Result<Option<bool>> = Ok(Some(false));
        let gone: io::Result<Option<bool>> = Ok(None);
        let unreadable: io::Result<Option<bool>> = Err(io::Error::other("refused"));
        // Never released: nothing to close while the account stays disabled.
        assert_eq!(
            result(credential_check(n(false, false), &disabled)),
            is(CheckResult::NotApplicable)
        );
        assert_eq!(
            result(credential_check(n(false, false), &enabled)),
            is(CheckResult::Fail)
        );
        // Released: passed only once closed (or the account is gone, its SID never used again).
        assert_eq!(
            result(credential_check(n(true, true), &disabled)),
            is(CheckResult::Pass)
        );
        assert_eq!(result(credential_check(n(true, false), &gone)), is(CheckResult::Pass));
        assert_eq!(
            result(credential_check(n(true, false), &disabled)),
            is(CheckResult::Fail)
        );
        assert_eq!(result(credential_check(n(true, true), &enabled)), is(CheckResult::Fail));
        // D25: a check that could not be made is never passed (W3-M3, W3-L9).
        assert_eq!(
            result(credential_check(n(true, true), &unreadable)),
            is(CheckResult::Unknown)
        );
    }
    /// Decisions 76, 82 and 85: logged off only with no session of the account left; a session the LSA could not
    /// describe fails the check only while it stays undescribed when read again: at the next read, or asked about
    /// alone after the last one (W3V8-L3, W3V9-L3).
    #[test]
    fn a_logon_session_the_lsa_could_not_describe_fails_logoff_only_while_it_stays() {
        const SID: &str = "S-1-5-21-1-2-3-1005";
        let is = |r: CheckResult| r.as_str().to_string();
        let read = |left: usize, skipped: &[u64]| LogoffRead {
            left,
            skipped: skipped.to_vec(),
            ..Default::default()
        };
        let ok = |r: LogoffRead| -> io::Result<LogoffRead> { Ok(r) };
        let check = |prev: Option<&LogoffRead>, now: &io::Result<LogoffRead>, asked: &[Lookup]| {
            lsa_logoff_check(prev, now, SID, asked)
        };
        let gone = read(0, &[]);
        let pass = check(None, &ok(gone.clone()), &[]);
        assert_eq!(pass.check, SESSIONS_LOGGED_OFF);
        assert_eq!(pass.result, is(CheckResult::Pass));
        assert!(lsa_logoff_settled(&ok(gone.clone())));
        // A session left fails, and is read again until the LSA settles.
        let left = check(Some(&gone), &ok(read(2, &[])), &[]);
        assert_eq!(left.result, is(CheckResult::Fail));
        assert_eq!(left.detail.as_deref(), Some("2 logon sessions of the account are left"));
        assert!(!lsa_logoff_settled(&ok(read(2, &[]))));
        // A skipped session is never settled by the read that skipped it: the closure reads again.
        assert!(!lsa_logoff_settled(&ok(read(0, &[0x3e7_0001]))));
        // Still listed and undescribed at the next read: it fails, as a session still present does (decision 76).
        // 0xc3, first skipped at the last read, was gone when asked alone.
        let stays = check(
            Some(&read(0, &[0xa1, 0xb2])),
            &ok(read(0, &[0xb2, 0xc3])),
            &[Lookup::Gone],
        );
        assert_eq!(stays.result, is(CheckResult::Fail));
        assert_eq!(
            stays.detail.as_deref(),
            Some("1 logon sessions could not be read at two reads in a row, so the account's logoff is not confirmed")
        );
        let both = check(Some(&read(0, &[0xb2])), &ok(read(1, &[0xb2])), &[]);
        assert_eq!(
            both.detail.as_deref(),
            Some("1 logon sessions of the account are left, and 1 could not be read at two reads in a row")
        );
        // Gone from the next read (it ended), or first skipped at the last read and then gone or another user's when
        // asked alone: a session that ends as it is listed, which any user can cause, never holds the closure open.
        for (prev, now, asked) in [
            (read(0, &[0xa1]), read(0, &[]), vec![]),
            (read(0, &[0xa1]), read(0, &[0xc3]), vec![Lookup::Gone]),
            (
                read(0, &[0xa1, 0xb2]),
                read(0, &[0xc3, 0xd4]),
                vec![Lookup::Described(Some("S-1-5-18".into())), Lookup::Described(None)],
            ),
        ] {
            assert_eq!(
                check(Some(&prev), &ok(now.clone()), &asked).result,
                is(CheckResult::Pass),
                "{prev:?} then {now:?}, asked {asked:?}"
            );
        }
        // Described at the next read, it counts by its user: the account's is a session left.
        assert_eq!(
            check(Some(&read(0, &[0xa1])), &ok(read(1, &[])), &[]).result,
            is(CheckResult::Fail)
        );
        // Decision 85 (W3V9-L3): first skipped at the read the time limit ends on, then asked about alone. The
        // account's (its SID in any case) is a session left; one the LSA still does not describe fails as two skips in
        // a row do.
        let ours = check(
            Some(&gone),
            &ok(read(0, &[0xc3])),
            &[Lookup::Described(Some(SID.to_lowercase()))],
        );
        assert_eq!(ours.result, is(CheckResult::Fail));
        assert_eq!(ours.detail.as_deref(), Some("1 logon sessions of the account are left"));
        let unread = check(Some(&gone), &ok(read(0, &[0xc3])), &[Lookup::Unread]);
        assert_eq!(unread.result, is(CheckResult::Fail));
        assert_eq!(
            unread.detail.as_deref(),
            Some("1 logon sessions could not be read at two reads in a row, so the account's logoff is not confirmed")
        );
        // The IDs asked about: those the last read skipped and the one before it did not; none after a failed read.
        assert_eq!(
            first_skipped(Some(&read(0, &[0xa1, 0xb2])), &ok(read(0, &[0xb2, 0xc3]))),
            [0xc3]
        );
        assert_eq!(first_skipped(None, &ok(read(0, &[0xc3]))), [0xc3]);
        assert!(first_skipped(Some(&read(0, &[0xa1])), &ok(read(0, &[0xa1]))).is_empty());
        // D25: a read that failed is `unknown`, and settles (nothing to wait for).
        let unreadable: io::Result<LogoffRead> = Err(io::Error::other("LSA failed"));
        assert!(first_skipped(Some(&read(0, &[0xa1])), &unreadable).is_empty());
        assert_eq!(
            check(Some(&read(0, &[0xa1])), &unreadable, &[]).result,
            is(CheckResult::Unknown)
        );
        assert!(lsa_logoff_settled(&unreadable));
    }

    // ------------------------------------------------------------ the release's held logon (answer 2, S1.1, S1.2)

    const RELEASED: i64 = 1_796_778_024; // 2026-12-09T01:00:24Z
    /// The credential closed at the sign-in, a few seconds after the release.
    const CLOSED: i64 = RELEASED + 3;

    fn logon(id: &str, logon_type: u32, logon_time: i64) -> crate::sys::lsa::LogonSession {
        crate::sys::lsa::LogonSession {
            logon_id: id.into(),
            session_id: 1,
            logon_type,
            logon_time,
        }
    }

    fn held(sessions: &[crate::sys::lsa::LogonSession]) -> HeldLogon<'_> {
        HeldLogon {
            sessions,
            released_wall: Some(RELEASED),
            held_until_wall: Some(CLOSED),
            credential_closed: true,
            account_gone: true,
            running: Some(false),
        }
    }

    /// S1.1: lease dd41ac38's account was deleted and nothing ran as it, but Windows still listed the release's
    /// interactive logon (0x2904836) with its loaded profile, so `sessions_logged_off` failed until a restart. With
    /// all four conditions, the check passes and names what is left.
    #[test]
    fn the_release_s_own_logon_passes_with_a_named_detail_when_all_four_hold() {
        let left = [logon("0x0000000002904836", 2, RELEASED)];
        let pass = held_logon_check(&held(&left)).expect("passes");
        assert_eq!(pass.check, SESSIONS_LOGGED_OFF);
        assert_eq!(pass.result, "pass");
        assert_eq!(
            pass.detail.as_deref(),
            Some(
                "the account is deleted and no process runs as it; Windows still lists 1 logon session of it from the \
                 release with nothing running in it (0x0000000002904836, interactive, since 2026-12-09T01:00:24Z), \
                 which Windows keeps until the next restart at the latest"
            )
        );
        // A few seconds before the journaled release (the two clocks' whole seconds) still counts; two such logons
        // (a linked pair) are named both.
        let two = [
            logon("0x0000000002b4accd", 2, RELEASED - RELEASE_LOGON_TOLERANCE_S),
            logon("0x0000000002b4acce", 2, RELEASED + 1),
        ];
        let pass = held_logon_check(&held(&two)).expect("passes");
        assert!(pass
            .detail
            .unwrap()
            .contains("2 logon sessions of it from the release with nothing running in them (0x0000000002b4accd"));
    }

    /// The negative cases: a session of another logon type, one that started before the release, a process of the
    /// account (or processes that cannot be told), an account that still exists (or is still an administrator), a
    /// credential not closed, a lease without a release time, and a time the LSA did not give all keep the check
    /// failing, as before.
    #[test]
    fn any_other_session_left_still_fails_logoff() {
        let own = logon("0x0000000002904836", 2, RELEASED);
        // Another type: network (3), batch (4), service (5), remote interactive (10), cached (11).
        for t in [3, 4, 5, 10, 11] {
            let left = [logon("0x0000000002904836", t, RELEASED)];
            assert!(held_logon_check(&held(&left)).is_none(), "type {t}");
            let mixed = [own.clone(), logon("0x0000000000aa0001", t, RELEASED + 2)];
            assert!(held_logon_check(&held(&mixed)).is_none(), "own and type {t}");
        }
        // Started before the release.
        let early = [logon("0x0000000002904836", 2, RELEASED - RELEASE_LOGON_TOLERANCE_S - 1)];
        assert!(held_logon_check(&held(&early)).is_none());
        let unknown_time = [logon("0x0000000002904836", 2, 0)];
        assert!(held_logon_check(&held(&unknown_time)).is_none());
        let left = [own];
        // A process of the account, or processes outside session 0 that cannot be told.
        for running in [Some(true), None] {
            assert!(
                held_logon_check(&HeldLogon { running, ..held(&left) }).is_none(),
                "{running:?}"
            );
        }
        // The account still exists (or its SID cannot be checked), or its credential is not closed.
        assert!(held_logon_check(&HeldLogon {
            account_gone: false,
            ..held(&left)
        })
        .is_none());
        assert!(held_logon_check(&HeldLogon {
            credential_closed: false,
            ..held(&left)
        })
        .is_none());
        // No release time (never released, or a caller that does not know it).
        assert!(held_logon_check(&HeldLogon {
            released_wall: None,
            ..held(&left)
        })
        .is_none());
        // Nothing left is decided by the LSA check itself.
        assert!(held_logon_check(&held(&[])).is_none());
    }

    /// Answer 2 with decisions 82 and 85 (WS8's c05668e, restored after 9a4a80c on Fable's addendum on W5HL-N1): the
    /// held check judges a read only when the LSA described every session of the account left in it. One still
    /// undescribed at the next read, or one first skipped at the last read that is the account's or still unread when
    /// asked alone, keeps `sessions_logged_off` failed. One first skipped and then gone or another user's does not stop
    /// the judgment, so a session that ends just as it is listed cannot turn an honest closure into
    /// `closure_unverified`.
    #[test]
    fn the_held_check_judges_only_a_read_whose_sessions_left_were_all_described() {
        const SID: &str = "S-1-5-21-1-2-3-1005";
        let read = |sessions: &[crate::sys::lsa::LogonSession], skipped: &[u64]| LogoffRead {
            left: sessions.len(),
            skipped: skipped.to_vec(),
            sessions: sessions.to_vec(),
        };
        let ok = |r: LogoffRead| -> io::Result<LogoffRead> { Ok(r) };
        let own = [logon("0x0000000002904836", 2, RELEASED)];
        let now = read(&own, &[]);
        assert!(held_logon_candidate(None, &now, &[], SID));
        // Skipped at the read before and gone from this one: it ended (decision 82).
        assert!(held_logon_candidate(Some(&read(&own, &[0xa1])), &now, &[], SID));
        // First skipped at the last read, then gone or not the account's when asked alone (decision 85): judged, and
        // the LSA check's own failure is the described session alone, which the held check sees.
        let first = read(&own, &[0xc3]);
        assert_eq!(first_skipped(Some(&now), &ok(first.clone())), [0xc3]);
        for asked in [
            Lookup::Gone,
            Lookup::Described(Some("S-1-5-18".into())),
            Lookup::Described(None),
        ] {
            let asked = [asked];
            assert!(held_logon_candidate(Some(&now), &first, &asked, SID), "{asked:?}");
            let check = lsa_logoff_check(Some(&now), &ok(first.clone()), SID, &asked);
            assert_eq!(
                check.detail.as_deref(),
                Some("1 logon sessions of the account are left"),
                "{asked:?}"
            );
        }
        // The account's (its SID in any case) or unread when asked alone: not described in the read, so not judged,
        // and the LSA check counts it beyond the described session.
        for (asked, detail) in [
            (
                Lookup::Described(Some(SID.to_lowercase())),
                "2 logon sessions of the account are left",
            ),
            (
                Lookup::Unread,
                "1 logon sessions of the account are left, and 1 could not be read at two reads in a row",
            ),
        ] {
            let asked = [asked];
            assert!(!held_logon_candidate(Some(&now), &first, &asked, SID), "{asked:?}");
            let check = lsa_logoff_check(Some(&now), &ok(first.clone()), SID, &asked);
            assert_eq!(check.detail.as_deref(), Some(detail), "{asked:?}");
        }
        // A session first skipped at the last read with no answer for it is not judged (the caller must ask).
        assert!(!held_logon_candidate(Some(&now), &first, &[], SID));
        assert!(!held_logon_candidate(None, &read(&own, &[0x2904837]), &[], SID));
        // Still undescribed at the next read (decision 82).
        assert!(!held_logon_candidate(
            Some(&read(&own, &[0xb2])),
            &read(&own, &[0xb2]),
            &[],
            SID
        ));
        // Nothing left (the check passes without it), or a session left that the read did not describe.
        assert!(!held_logon_candidate(None, &read(&[], &[]), &[], SID));
        assert!(!held_logon_candidate(
            None,
            &read(&[], &[0x2904837]),
            &[Lookup::Gone],
            SID
        ));
        let undescribed = LogoffRead {
            left: 2,
            ..read(&own, &[])
        };
        assert!(!held_logon_candidate(None, &undescribed, &[], SID));
    }

    /// The pass's detail survives the merge with the account closure's own `sessions_logged_off` pass (which names
    /// nothing), and a failure from either still wins.
    #[test]
    fn a_pass_that_names_what_it_allowed_keeps_its_detail_in_the_merge() {
        let left = [logon("0x0000000002904836", 2, RELEASED)];
        let named = held_logon_check(&held(&left)).unwrap();
        let mut checks = Vec::new();
        merge_check(&mut checks, access_check(SESSIONS_LOGGED_OFF, CheckResult::Pass, None));
        merge_check(&mut checks, named.clone());
        assert_eq!(checks[0].detail, named.detail);
        merge_check(
            &mut checks,
            access_check(SESSIONS_LOGGED_OFF, CheckResult::Fail, Some("1 left".into())),
        );
        assert_eq!(checks[0].result, "fail");
        assert_eq!(checks[0].detail.as_deref(), Some("1 left"));
    }

    /// The closure's native target carries the journaled release time; before the release there is none.
    #[test]
    fn the_native_target_carries_the_release_time() {
        use crate::journal::{Consumed, Held, LeaseOpen, Rec};
        let at = crate::clock::Now {
            wall: RELEASED - 10,
            interrupt_ms: 1,
            boot_id: "boot-a".into(),
        };
        let mut st = crate::journal::JournalState::default();
        st.apply(&Rec::LeaseOpen(LeaseOpen {
            lease_id: "L1".into(),
            kind: LeaseKind::Native,
            local_id: None,
            grant_id: Some("g1".into()),
            requester_sid: None,
            session_id: Some(1),
            account: None,
            deadline: crate::clock::Deadline::after(&at, 600),
            grace_s: 60,
            technician: None,
            parent_lease: None,
            opened_wall: at.wall,
            route: None,
            attempt_id: None,
        }));
        st.apply(&Rec::GrantHeld(Held {
            grant_id: "g1".into(),
            nonce: "n1".into(),
            lease_id: "L1".into(),
            attempt_id: None,
            slot_id: None,
            redeem_by_wall: RELEASED + 60,
            boot_id: "boot-a".into(),
            redeem: None,
        }));
        st.apply(&Rec::LeaseStep {
            lease_id: "L1".into(),
            step: Step::ExchangePrepared {
                grant_id: "g1".into(),
                prompt_kind: None,
                file_held: false,
                evidence_class: None,
                class_reason: None,
            },
            actor: None,
        });
        assert_eq!(native_target(&st.leases["L1"]).unwrap().released_wall, None);
        st.apply(&Rec::NativeRelease {
            lease_id: "L1".into(),
            auth_s: Some(30),
            consumed: Consumed {
                grant_id: "g1".into(),
                nonce: "n1".into(),
                grant_type: "native_release".into(),
                local_id: None,
                lease_id: Some("L1".into()),
                boot_id: "boot-a".into(),
                at_wall: RELEASED,
                attempt_id: None,
                slot_id: None,
            },
        });
        let t = native_target(&st.leases["L1"]).unwrap();
        assert!(t.released);
        assert_eq!(t.released_wall, Some(RELEASED));
        // W5HL-L1: with no close journaled, the release's logon started within the sign-in window.
        assert_eq!(t.held_until_wall, Some(RELEASED + 30));
        // Once the close is journaled, by the close.
        st.apply(&Rec::Clock {
            mark: crate::clock::ClockMark {
                wall: CLOSED,
                interrupt_ms: 2,
                boot_id: "boot-a".into(),
            },
        });
        st.apply(&Rec::LeaseStep {
            lease_id: "L1".into(),
            step: Step::CredentialClosed,
            actor: None,
        });
        assert_eq!(native_target(&st.leases["L1"]).unwrap().held_until_wall, Some(CLOSED));
    }

    /// W5HL-L1: the release's own logon started by the credential's close at the latest (or, with no close journaled,
    /// within the sign-in window journaled with the release). A logon after that needs a password someone else set:
    /// it is not the release's and still fails, and so does every session when the bound is not known (a journal from
    /// before the bound).
    #[test]
    fn a_logon_after_the_credential_closed_still_fails_logoff() {
        let at_bound = [logon("0x0000000002904836", 2, CLOSED + RELEASE_LOGON_TOLERANCE_S)];
        assert!(held_logon_check(&held(&at_bound)).is_some(), "within the tolerance");
        let after = [logon("0x0000000002904836", 2, CLOSED + RELEASE_LOGON_TOLERANCE_S + 1)];
        assert!(held_logon_check(&held(&after)).is_none());
        let minutes_later = [logon("0x0000000002b40001", 2, CLOSED + 300)];
        assert!(held_logon_check(&held(&minutes_later)).is_none());
        // Next to the release's own: the pair fails.
        let pair = [logon("0x0000000002904836", 2, RELEASED), minutes_later[0].clone()];
        assert!(held_logon_check(&held(&pair)).is_none());
        // No bound known: nothing passes as the release's.
        let own = [logon("0x0000000002904836", 2, RELEASED)];
        assert!(held_logon_check(&HeldLogon {
            held_until_wall: None,
            ..held(&own)
        })
        .is_none());
        // The bound itself: the earlier of the close and the release plus the window; either alone; else none.
        let mut x = crate::journal::ExchangeView::new("g1", RELEASED - 10);
        assert_eq!(held_until(&x), None);
        x.released_wall = Some(RELEASED);
        assert_eq!(held_until(&x), None, "an older journal: no window recorded");
        x.auth_s = Some(30);
        assert_eq!(held_until(&x), Some(RELEASED + 30));
        x.credential_closed_wall = Some(CLOSED);
        assert_eq!(held_until(&x), Some(CLOSED));
        x.auth_s = None;
        assert_eq!(held_until(&x), Some(CLOSED), "an older journal with a close: the close");
    }

    /// W5HL2-N1: a close journaled late (a broker that was down, a close that kept failing) or dated forward does not
    /// move the bound out: the sign-in window caps it, so a logon minutes after the release still fails, and the
    /// first closure pass (before the close was journaled) and its retries (after) judge by the same bound.
    #[test]
    fn a_late_dated_close_does_not_move_the_held_logon_bound() {
        let mut x = crate::journal::ExchangeView::new("g1", RELEASED - 10);
        x.released_wall = Some(RELEASED);
        x.auth_s = Some(30);
        let before_close = held_until(&x);
        x.credential_closed_wall = Some(RELEASED + 600);
        assert_eq!(held_until(&x), Some(RELEASED + 30));
        assert_eq!(
            held_until(&x),
            before_close,
            "the first pass and a retry use the same bound"
        );
        let bound = |x: &crate::journal::ExchangeView| HeldLogon {
            held_until_wall: held_until(x),
            ..held(&[])
        };
        let late = [logon("0x0000000002b40001", 2, RELEASED + 300)];
        assert!(held_logon_check(&HeldLogon {
            sessions: &late,
            ..bound(&x)
        })
        .is_none());
        let own = [logon("0x0000000002904836", 2, RELEASED + 2)];
        assert!(held_logon_check(&HeldLogon {
            sessions: &own,
            ..bound(&x)
        })
        .is_some());
    }
}
