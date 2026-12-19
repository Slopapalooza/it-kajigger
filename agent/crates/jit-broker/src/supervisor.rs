//! The supervisor service (`itkj-jit-broker.exe service supervisor`) and the scheduled sweep (`sweep`).
//!
//! Both read the journal and enforce temporary-account deadlines without the broker (design 7.1, 16.3): a lease
//! past its hard deadline, from an earlier boot, or (for a QR sign-in) whose broker is not running is closed here
//! with the same closure steps the broker uses, under the cleanup lock, recorded in `cleanup.jnl`. The sweep also
//! reconciles orphaned product accounts and stale backstop tasks. Neither accepts any command text or credential.

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use serde_json::json;

use kajigger_jit_common::consts;

use crate::cleanup;
use crate::clock::Now;
use crate::journal::{self, LeaseKind, LeaseView, Rec, Step};
use crate::paths::Paths;
use crate::sys;
use crate::sys::service::ServiceEvent;

/// A QR sign-in lease, or a native lease whose credential was released, whose broker has been gone this long is
/// closed: the session would otherwise stay signed in, or the released account stay enabled with nothing watching it
/// (W3-M4). Short: a broker that comes back closes every lease an earlier broker left open anyway, so waiting for it
/// gains nothing, and design D5 bounds the whole closure at 15 seconds.
const BROKER_GONE_LOGIN_S: u64 = 2;
/// Any other lease whose broker has been gone this long is closed (a managed launch's job was killed with the broker,
/// and a prepared native account was never enabled; the account remains).
const BROKER_GONE_S: u64 = 90;
/// How long after a hard deadline the supervisor waits for a running broker to close the lease itself.
const BROKER_MARGIN_S: u64 = 30;
/// How many never-closed leases the supervisor closes at the same time.
const PARALLEL_CLOSURES: usize = 8;
/// D3-01: how long the journal may stay unreadable, or readable only without its snapshot, before the supervisor
/// reconciles product accounts by their registry markers ([`orphans`]), and how often it does so after that. A broker
/// that runs writes a lost snapshot again within seconds, so this waits for damage that stays.
const JOURNAL_TROUBLE_S: u64 = 60;

/// Appends to `cleanup.jnl` from this process, one at a time (closures run in parallel threads).
static APPEND: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Whether the broker service state counts as "gone" (pure): stopped, removed, or starting or stopping. An unknown
/// state (the query failed) does not count: a broker that still runs keeps its own leases.
pub fn broker_gone(state: sys::service::SvcState) -> bool {
    use sys::service::SvcState::*;
    matches!(state, Stopped | Missing | StartPending | StopPending)
}

/// The supervisor service body.
pub fn run(events: Receiver<ServiceEvent>) -> anyhow::Result<()> {
    let paths = Paths::system();
    for dir in paths.all_private_dirs() {
        sys::fs::ensure_private_dir(dir, sys::fs::SDDL_PRIVATE_DIR)?;
    }
    crate::logging::init(&paths.logs, "supervisor");
    crate::trust::check_data(&paths).map_err(|e| anyhow::anyhow!("the data folder is not trusted: {e}"))?;
    for p in [
        "SeTcbPrivilege",
        "SeDebugPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege",
    ] {
        let _ = sys::token::enable_privilege(p);
    }
    log::info!("supervisor started");
    let mut broker_gone_since: Option<u64> = None;
    let mut retries = Retries::default();
    let mut tick: u64 = 0;
    let mut trouble = Trouble::default();
    loop {
        // The broker's state every second (a killed broker is noticed within a second); a pass over the journal
        // every 5 seconds while the broker runs, every second while it is gone.
        let now = sys::time::now();
        let (broker_state, _) = sys::service::query(consts::BROKER_SERVICE);
        let gone = broker_gone(broker_state);
        if !gone {
            broker_gone_since = None;
        } else if broker_gone_since.is_none() {
            broker_gone_since = Some(now.interrupt_ms);
            log::info!("the broker is not running ({broker_state:?})");
        }
        if tick.is_multiple_of(5) {
            heartbeat(&paths);
        }
        if gone || tick.is_multiple_of(5) {
            let gone_s = broker_gone_since.map(|t| now.interrupt_ms.saturating_sub(t) / 1000);
            let intact = match enforce(&paths, &now, gone_s, "supervisor", Some(&mut retries)) {
                Ok(intact) => intact,
                Err(e) => {
                    log::warn!("supervisor pass: {e:#}");
                    false
                }
            };
            if trouble.observe(intact, now.interrupt_ms) {
                log::warn!(
                    "supervisor: the journal has been unreadable or damaged for {JOURNAL_TROUBLE_S} s; reconciling product accounts by their markers"
                );
                if let Err(e) = orphans(&paths, &now) {
                    log::warn!("supervisor: orphan reconciliation: {e:#}");
                }
            }
        }
        tick += 1;
        match events.recv_timeout(Duration::from_secs(1)) {
            Ok(ServiceEvent::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
        }
    }
    let _ = std::fs::remove_file(paths.supervisor_heartbeat());
    log::info!("supervisor stopped");
    Ok(())
}

fn heartbeat(paths: &Paths) {
    let now = sys::time::now();
    let body =
        json!({"boot_id": now.boot_id, "interrupt_ms": now.interrupt_ms, "wall": now.wall, "pid": std::process::id()});
    if let Err(e) = sys::fs::write_file_atomic(
        &paths.supervisor_heartbeat(),
        body.to_string().as_bytes(),
        sys::fs::SDDL_PRIVATE_FILE,
    ) {
        log::warn!("the heartbeat could not be written: {e}");
    }
}

/// Whether a lease must be closed now by the supervisor or the sweep (pure).
pub fn due(l: &LeaseView, now: &Now, broker_gone_s: Option<u64>) -> bool {
    if !l.is_open()
        || l.open.kind == LeaseKind::Techmode
            && l.open.account.is_none()
            && l.deadline.boot_id == now.boot_id
            && !l.hard_deadline().passed(now)
    {
        return false;
    }
    if l.open.account.is_none() {
        // Technician Mode leases hold nothing on the machine; they are closed (recorded) once past their deadline.
        return l.hard_deadline().passed(now);
    }
    // While the broker runs it closes its own leases at the hard deadline; the supervisor steps in shortly after.
    let margin = if broker_gone_s.is_none() { BROKER_MARGIN_S } else { 0 };
    if l.hard_deadline().plus(margin).passed(now) {
        return true;
    }
    match broker_gone_s {
        Some(s) if gone_soon(l) => s >= BROKER_GONE_LOGIN_S,
        Some(s) => s >= BROKER_GONE_S,
        None => false,
    }
}

/// Leases the supervisor closes 2 s after their broker is gone: a QR sign-in, and a native lease whose credential was
/// released (its processes belong to no job of the broker, W3-M4).
fn gone_soon(l: &LeaseView) -> bool {
    match l.open.kind {
        LeaseKind::Login => true,
        LeaseKind::Native => l.exchange.as_ref().is_some_and(|x| x.released_wall.is_some()),
        _ => false,
    }
}

/// D3-01: when the supervisor falls back to [`orphans`] (pure): once the journal has stayed unreadable or damaged for
/// [`JOURNAL_TROUBLE_S`], and then at most that often while it stays so.
#[derive(Default)]
pub struct Trouble {
    since_ms: Option<u64>,
    last_run_ms: Option<u64>,
}

impl Trouble {
    /// Records one pass (`intact`: the journal was read whole) and says whether to reconcile now.
    pub fn observe(&mut self, intact: bool, now_ms: u64) -> bool {
        if intact {
            *self = Trouble::default();
            return false;
        }
        let since = *self.since_ms.get_or_insert(now_ms);
        let window = JOURNAL_TROUBLE_S * 1000;
        let due = now_ms.saturating_sub(since) >= window
            && self.last_run_ms.is_none_or(|t| now_ms.saturating_sub(t) >= window);
        if due {
            self.last_run_ms = Some(now_ms);
        }
        due
    }
}

/// When the supervisor tries a lease in cleanup pending again: at least a minute apart, doubling up to an hour.
#[derive(Default)]
pub struct Retries {
    next: std::collections::HashMap<String, (u64, u64)>,
}

impl Retries {
    pub fn ready(&self, lease_id: &str, now_ms: u64) -> bool {
        self.next.get(lease_id).is_none_or(|(at, _)| now_ms >= *at)
    }

    pub fn failed(&mut self, lease_id: &str, now_ms: u64) {
        let backoff = self.next.get(lease_id).map(|(_, b)| (b * 2).min(3600)).unwrap_or(60);
        self.next
            .insert(lease_id.to_string(), (now_ms + backoff * 1000, backoff));
    }

    pub fn done(&mut self, lease_id: &str) {
        self.next.remove(lease_id);
    }
}

/// One pass: close every lease that is due (and, with `retries`, whose retry time came), under the cleanup lock.
/// Returns whether the journal was read whole: false when it had damaged lines or was read without its snapshot
/// (D3-01; the leases it still names are closed all the same, and the caller reconciles the rest by their markers).
pub fn enforce(
    paths: &Paths,
    now: &Now,
    broker_gone_s: Option<u64>,
    actor: &str,
    retries: Option<&mut Retries>,
) -> anyhow::Result<bool> {
    let read = journal::read_state(&paths.journal, true)?;
    let intact = read.damaged == 0 && !read.snapshot_lost;
    let ready = |l: &LeaseView, r: &Option<&mut Retries>| {
        r.as_ref().is_none_or(|r| r.ready(&l.open.lease_id, now.interrupt_ms))
    };
    let any = read
        .state
        .open_leases()
        .any(|l| due(l, now, broker_gone_s) && ready(l, &retries));
    if !any {
        return Ok(intact);
    }
    // Waits for the broker if it is closing something itself; every step is idempotent.
    let _lock = sys::fs::lock_file(&paths.cleanup_lock(), true, true)?;
    // Read again under the lock: the broker may have closed some meanwhile.
    let read = journal::read_state(&paths.journal, true)?;
    let due_now: Vec<LeaseView> = read
        .state
        .open_leases()
        .filter(|l| due(l, now, broker_gone_s) && ready(l, &retries))
        .cloned()
        .collect();
    // Leases never closed yet (sessions, processes, an enabled account) go first, several at a time (each closes
    // its own account and sessions); stale cleanup retries after, one by one.
    let (live, stale): (Vec<LeaseView>, Vec<LeaseView>) = due_now.into_iter().partition(|l| l.closed.is_none());
    let mut results: Vec<(String, bool)> = Vec::new();
    for batch in live.chunks(PARALLEL_CLOSURES) {
        std::thread::scope(|scope| {
            let handles: Vec<_> = batch
                .iter()
                .map(|view| {
                    log::info!("{actor}: closing lease {} ({:?})", view.open.lease_id, view.open.kind);
                    scope.spawn(move || close_from_journal(paths, view, now, actor))
                })
                .collect();
            for (view, h) in batch.iter().zip(handles) {
                // A panicking closure counts as failed (retried later).
                results.push((view.open.lease_id.clone(), h.join().unwrap_or(false)));
            }
        });
    }
    for view in &stale {
        log::info!("{actor}: closing lease {} ({:?})", view.open.lease_id, view.open.kind);
        results.push((view.open.lease_id.clone(), close_from_journal(paths, view, now, actor)));
    }
    if let Some(r) = retries {
        for (lease_id, ok) in results {
            if ok {
                r.done(&lease_id);
            } else {
                r.failed(&lease_id, now.interrupt_ms);
            }
        }
    }
    Ok(intact)
}

/// The records worth writing (pure): a step already recorded, a second `closing`, or the same cleanup-pending
/// details again are left out, so retries journal only what changed.
pub fn changed_records(view: &LeaseView, recs: Vec<Rec>) -> Vec<Rec> {
    recs.into_iter()
        .filter(|rec| match rec {
            Rec::LeaseStep {
                step: Step::Closing { .. },
                ..
            } => view.closing.is_none(),
            Rec::LeaseStep {
                step: Step::CleanupPending { details, checks },
                ..
            } => !(view.closed == Some(false) && view.details == *details && view.checks == *checks),
            Rec::LeaseStep {
                step: Step::Disposal { steps },
                ..
            } => steps.iter().any(|s| s.attempts > 0),
            Rec::LeaseStep {
                step: Step::Closed { .. },
                ..
            } => true,
            // Written only when the workload's end is not on record (`cleanup::workload_end_step`), although a
            // `workload` step (its start) is.
            Rec::LeaseStep {
                step: Step::Workload { .. },
                ..
            } => true,
            Rec::LeaseStep { step, .. } => !view.has(journal::step_name(step)),
            _ => true,
        })
        .collect()
}

fn close_from_journal(paths: &Paths, view: &LeaseView, now: &Now, actor: &str) -> bool {
    let lease_id = view.open.lease_id.clone();
    // `closing` is journaled before the pass ends anything (Fable's W5G-N1): a stop between ending the processes and
    // the records below leaves the closure on record as begun, so the next pass is no first pass
    // (`LeaseView::closure_begun`) and never records work it ended as `ended`.
    if view.closing.is_none() {
        let closing = Rec::LeaseStep {
            lease_id: lease_id.clone(),
            step: Step::Closing {
                reason: format!("enforced by the {actor}"),
            },
            actor: Some(actor.into()),
        };
        let _one = APPEND.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = journal::append_cleanup(&paths.journal, &[closing]) {
            log::error!("{actor}: the closure of lease {lease_id} could not be journaled: {e}");
        }
    }
    let mut recs = Vec::new();
    let mut ok = true;
    let mut details = Vec::new();
    // The closure disables the account first, then logs off the sessions whose user is its SID.
    let broker_exe = paths.broker_exe();
    let target = cleanup::Target {
        lease_id: &lease_id,
        account: view.open.account.as_ref(),
        recorded_sid: view.account_sid.as_deref(),
        desktop: view
            .desktop
            .as_ref()
            .filter(|_| view.deadline.boot_id == now.boot_id)
            .map(|(s, n)| (s.as_str(), *n)),
        broker_exe: &broker_exe,
        staging_root: &paths.staging,
        done: &|s| view.has(s),
        profile_attempts: if view.closed.is_none() { 2 } else { 1 },
        // A native lease: its credential closed first and its native checks, as when the broker closes it (W3-M3).
        native: cleanup::native_target(view),
    };
    let mut outcome = if view.open.account.is_some() || view.open.kind != LeaseKind::Techmode {
        cleanup::close(&target, &mut |s| {
            recs.push(Rec::LeaseStep {
                lease_id: lease_id.clone(),
                step: s,
                actor: Some(actor.into()),
            })
        })
    } else {
        cleanup::Outcome::default()
    };
    if outcome.checks.is_empty() {
        outcome.add_check(cleanup::PROCESSES_ENDED, cleanup::CheckResult::NotApplicable, None);
    }
    ok &= outcome.access_closed();
    if outcome.mismatch {
        // Reported by the broker as a critical event (it relays journal notes).
        recs.push(Rec::Note {
            category: "closure_mismatch".into(),
            message: format!("lease {lease_id}: {}", outcome.details.join("; ")),
        });
    }
    // A profile folder that waits for the restart is in the journal (`Step::ProfileAtRestart`); the broker sends its
    // one warning when it reports this closure.
    details.extend(outcome.details.clone());
    outcome.details = details.clone();
    // The end of a native lease's work, before the verdict (W5E-L2).
    if let Some(step) = cleanup::workload_end_step(view, &now.boot_id, !view.closure_begun(), &outcome) {
        recs.push(Rec::LeaseStep {
            lease_id: lease_id.clone(),
            step,
            actor: Some(actor.into()),
        });
    }
    for fin in outcome.final_steps() {
        recs.push(Rec::LeaseStep {
            lease_id: lease_id.clone(),
            step: fin,
            actor: Some(actor.into()),
        });
    }
    let recs = changed_records(view, recs);
    if !recs.is_empty() {
        let _one = APPEND.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = journal::append_cleanup(&paths.journal, &recs) {
            log::error!("{actor}: the cleanup of lease {lease_id} could not be journaled: {e}");
        }
    }
    // The verdict in the log, as when the broker closes a lease (lab 0.1.29).
    outcome.log_verdict(actor, &lease_id);
    ok
}

/// Profile folders that waited for a restart (`Step::ProfileAtRestart`, `sys::profile::Deletion::AtRestart`): each
/// is deleted now unless Windows still holds its hive, and `ProfileDeleted` is journaled. Only for a SID that no
/// longer resolves (the closure proved the account gone; checked again). Returns the failures as (lease ID, text); a
/// folder still held is not a failure. Used by the broker (after a start, hourly), the sweep, and uninstall.
pub fn finish_profiles_at_restart(paths: &Paths, actor: &str) -> Vec<(String, String)> {
    let waiting = |s: &journal::JournalState| s.profiles_at_restart().next().is_some();
    if !journal::read_state(&paths.journal, true).is_ok_and(|r| waiting(&r.state)) {
        return Vec::new();
    }
    let Ok(_lock) = sys::fs::lock_file(&paths.cleanup_lock(), true, true) else {
        return Vec::new();
    };
    // Read again under the lock: another try may have finished meanwhile.
    let Ok(fresh) = journal::read_state(&paths.journal, true) else {
        return Vec::new();
    };
    let mut recs = Vec::new();
    let mut failures = Vec::new();
    for view in fresh.state.profiles_at_restart() {
        let (Some(sid), Some(plan)) = (view.account_sid.as_deref(), view.open.account.as_ref()) else {
            continue;
        };
        let lease_id = view.open.lease_id.clone();
        if sys::accounts::sid_exists(sid) {
            failures.push((
                lease_id,
                "the account's SID resolves again; the folder was left alone".into(),
            ));
            continue;
        }
        match sys::profile::delete(sid, &plan.name) {
            Ok(sys::profile::Deletion::Done) => {
                log::info!("{actor}: the profile folder of lease {lease_id} was deleted after the restart");
                recs.push(Rec::LeaseStep {
                    lease_id,
                    step: Step::ProfileDeleted,
                    actor: Some(actor.into()),
                });
            }
            Ok(sys::profile::Deletion::AtRestart(_)) => {}
            Err(e) => {
                log::warn!("{actor}: the profile folder of lease {lease_id} was not deleted: {e}");
                failures.push((lease_id, e.to_string()));
            }
        }
    }
    if !recs.is_empty() {
        let _one = APPEND.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = journal::append_cleanup(&paths.journal, &recs) {
            log::error!("{actor}: deleted profile folders could not be journaled: {e}");
        }
    }
    failures
}

/// `sweep`: one pass of the supervisor's enforcement, then orphan accounts, stale tasks, and profile folders that
/// waited for a restart. Exit code 0 when nothing is left open that is due.
pub fn sweep() -> i32 {
    let paths = Paths::system();
    crate::logging::init(&paths.logs, "sweep");
    for p in [
        "SeTcbPrivilege",
        "SeDebugPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege",
    ] {
        let _ = sys::token::enable_privilege(p);
    }
    if !paths.journal.exists() {
        return 0;
    }
    let now = sys::time::now();
    let (broker_state, _) = sys::service::query(consts::BROKER_SERVICE);
    // The sweep cannot tell how long the broker has been gone; when it is not running, treat it as gone long enough.
    let gone = broker_gone(broker_state).then_some(u64::MAX);
    let mut code = 0;
    match enforce(&paths, &now, gone, "sweep", None) {
        Ok(true) => {}
        Ok(false) => log::warn!("sweep: the journal is damaged; product accounts are reconciled by their markers"),
        Err(e) => {
            log::warn!("sweep: {e:#}");
            code = 1;
        }
    }
    if let Err(e) = orphans(&paths, &now) {
        log::warn!("sweep: orphan reconciliation: {e:#}");
        code = 1;
    }
    if !finish_profiles_at_restart(&paths, "sweep").is_empty() {
        code = 1;
    }
    code
}

/// Product accounts that no open lease accounts for (D21): an `itkjjit_` account is removed only when the journal or
/// the registry marker names its SID (or, for a crash between creation and the record, when the journal listed its
/// name with this comment before creating it and the marker names the same lease). Any other `itkjjit_` account is
/// reported and left alone. Lease tasks of closed leases and markers without an account are removed.
///
/// D3-01: a journal that cannot be read at all does not stop this. The registry marker proves an account's SID on its
/// own, so every account a marker proves is closed (fail closed: an open lease the journal could not show is ended
/// early rather than left open); tasks and markers are left alone until the journal can be read.
pub(crate) fn orphans(paths: &Paths, now: &Now) -> anyhow::Result<()> {
    let read = journal::read_state(&paths.journal, true);
    let markers_only = read.is_err();
    if let Err(e) = &read {
        log::warn!("orphan reconciliation without the journal ({e}): every account a product marker proves is closed");
    }
    let read_again = || -> anyhow::Result<journal::JournalState> {
        if markers_only {
            return Ok(journal::JournalState::default());
        }
        Ok(journal::read_state(&paths.journal, true)?.state)
    };
    let state = &read.map(|r| r.state).unwrap_or_default();
    let users = sys::accounts::list()?;
    let mut notes = Vec::new();
    for u in users
        .iter()
        .filter(|u| cleanup::is_temp_name(&u.name.to_ascii_lowercase()))
    {
        let marker = sys::reg::read_account_marker(&u.name);
        let Some(lease_id) = provable_lease(
            state,
            &u.name,
            u.sid.as_deref(),
            &u.comment,
            marker.as_ref().map(|(l, s)| (l.as_str(), s.as_deref())),
        ) else {
            notes.push(Rec::Note {
                category: "unknown_account".into(),
                message: format!(
                    "An account named like a product account could not be proved to be one and was left alone: {}",
                    u.name
                ),
            });
            continue;
        };
        if state
            .leases
            .get(&lease_id)
            .is_some_and(|l| l.is_open() && !due(l, now, None))
        {
            continue;
        }
        let _lock = sys::fs::lock_file(&paths.cleanup_lock(), true, true)?;
        // Read again under the lock right before deleting: the broker or the supervisor may have acted meanwhile.
        let fresh = read_again()?;
        let again = provable_lease(
            &fresh,
            &u.name,
            u.sid.as_deref(),
            &u.comment,
            marker.as_ref().map(|(l, s)| (l.as_str(), s.as_deref())),
        );
        let still_live = fresh
            .leases
            .get(&lease_id)
            .is_some_and(|l| l.is_open() && !due(l, now, None));
        let same_account = sys::accounts::get(&u.name)
            .ok()
            .flatten()
            .is_some_and(|x| x.sid == u.sid);
        if again.as_deref() != Some(lease_id.as_str()) || still_live || !same_account {
            continue;
        }
        let lease = fresh.leases.get(&lease_id);
        // Proven only by the registry marker while its comment no longer names that lease: someone changed it.
        let marker_only = fresh
            .leases
            .values()
            .all(|l| l.account_sid.as_deref() != u.sid.as_deref())
            && cleanup::lease_of_comment(&u.comment) != Some(lease_id.as_str());
        if marker_only {
            notes.push(Rec::Note {
                category: "closure_mismatch".into(),
                message: format!(
                    "account {} carries a changed comment; it is removed by its SID (proven by the product marker)",
                    u.name
                ),
            });
        }
        log::info!("sweep: removing orphaned product account {}", u.name);
        let plan = lease
            .and_then(|l| l.open.account.clone())
            .unwrap_or_else(|| journal::AccountPlan {
                name: u.name.clone(),
                comment: u.comment.clone(),
            });
        let target = cleanup::Target {
            lease_id: &lease_id,
            account: Some(&plan),
            recorded_sid: u.sid.as_deref(),
            desktop: None,
            broker_exe: &paths.broker_exe(),
            staging_root: &paths.staging,
            done: &|_| false,
            profile_attempts: 1,
            native: lease.and_then(cleanup::native_target),
        };
        // As in `close_from_journal` (W5G-N1): a lease's closure is on record as begun before anything is ended.
        if let Some(view) = lease.filter(|v| !v.closure_begun()) {
            let closing = Rec::LeaseStep {
                lease_id: view.open.lease_id.clone(),
                step: Step::Closing {
                    reason: "enforced by the sweep".into(),
                },
                actor: Some("sweep".into()),
            };
            let _ = journal::append_cleanup(&paths.journal, &[closing]);
        }
        let mut recs = Vec::new();
        let outcome = cleanup::close(&target, &mut |s| {
            recs.push(Rec::LeaseStep {
                lease_id: lease_id.clone(),
                step: s,
                actor: Some("sweep".into()),
            })
        });
        if outcome.mismatch {
            recs.push(Rec::Note {
                category: "closure_mismatch".into(),
                message: format!("account {}: {}", u.name, outcome.details.join("; ")),
            });
        }
        if let Some(view) = lease {
            // The end of a native lease's work, before the verdict (W5E-L2).
            if let Some(step) = cleanup::workload_end_step(view, &now.boot_id, !view.closure_begun(), &outcome) {
                recs.push(Rec::LeaseStep {
                    lease_id: lease_id.clone(),
                    step,
                    actor: Some("sweep".into()),
                });
            }
            for fin in outcome.final_steps() {
                recs.push(Rec::LeaseStep {
                    lease_id: lease_id.clone(),
                    step: fin,
                    actor: Some("sweep".into()),
                });
            }
            outcome.log_verdict("sweep", &lease_id);
        }
        let _ = journal::append_cleanup(&paths.journal, &recs);
    }
    if markers_only {
        return Ok(());
    }
    // Lease tasks whose lease is closed (or unknown and long past).
    for id in sys::tasks::lease_tasks().unwrap_or_default() {
        let open = state.leases.get(&id).is_some_and(|l| l.is_open());
        if !open {
            let _ = sys::tasks::delete(&sys::tasks::lease_task_name(&id));
        }
    }
    // Markers without an account.
    for name in sys::reg::account_markers() {
        if cleanup::is_temp_name(&name) && sys::accounts::get(&name).ok().flatten().is_none() {
            let open = state
                .open_leases()
                .any(|l| l.open.account.as_ref().is_some_and(|a| a.name == name));
            if !open {
                let _ = sys::reg::remove_account_marker(&name);
                let _ = sys::reg::unhide_account(&name);
            }
        }
    }
    if !notes.is_empty() {
        let _lock = sys::fs::lock_file(&paths.cleanup_lock(), true, true)?;
        let _ = journal::append_cleanup(&paths.journal, &notes);
    }
    Ok(())
}

/// The lease an `itkjjit_` account provably belongs to (pure, see [`orphans`]).
pub fn provable_lease(
    state: &journal::JournalState,
    name: &str,
    sid: Option<&str>,
    comment: &str,
    marker: Option<(&str, Option<&str>)>,
) -> Option<String> {
    let sid = sid?;
    // The journal recorded this SID for a lease.
    if let Some(l) = state.leases.values().find(|l| l.account_sid.as_deref() == Some(sid)) {
        return Some(l.open.lease_id.clone());
    }
    // The marker (written by the broker, under HKLM) names this SID.
    if let Some((lease, Some(msid))) = marker {
        if msid == sid && crate::util::is_uuid(lease) {
            return Some(lease.to_string());
        }
    }
    // Created, then a crash before its SID was recorded: the journal listed the name and comment first, and the
    // marker names the same lease.
    let by_comment = cleanup::lease_of_comment(comment)?;
    let listed = state.leases.get(by_comment).is_some_and(|l| {
        l.account_sid.is_none()
            && l.open
                .account
                .as_ref()
                .is_some_and(|a| a.name == name && a.comment == comment)
    });
    (listed && marker.is_some_and(|(l, msid)| l == by_comment && msid.is_none())).then(|| by_comment.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Deadline;
    use crate::journal::{AccountPlan, LeaseOpen};

    fn view(kind: LeaseKind, deadline_s: u64, boot: &str) -> LeaseView {
        let n = Now {
            wall: 1000,
            interrupt_ms: 10_000,
            boot_id: boot.into(),
        };
        let mut s = journal::JournalState::default();
        s.apply(&Rec::LeaseOpen(LeaseOpen {
            route: None,
            attempt_id: None,
            lease_id: "L".into(),
            kind,
            local_id: None,
            grant_id: None,
            requester_sid: None,
            session_id: Some(1),
            account: (kind != LeaseKind::Techmode).then(|| AccountPlan {
                name: "itkjjit_00000000".into(),
                comment: "c".into(),
            }),
            deadline: Deadline::after(&n, deadline_s),
            grace_s: 60,
            technician: None,
            parent_lease: None,
            opened_wall: 1000,
        }));
        s.leases["L"].clone()
    }

    #[test]
    fn leases_are_due_at_the_hard_deadline_after_a_reboot_or_when_the_broker_is_gone() {
        let at = |wall, ms, boot: &str| Now {
            wall,
            interrupt_ms: ms,
            boot_id: boot.into(),
        };
        let app = view(LeaseKind::App, 600, "b1");
        assert!(!due(&app, &at(1500, 510_000, "b1"), None));
        // Deadline 1600 plus 60 s of grace.
        assert!(!due(&app, &at(1650, 660_000, "b1"), None));
        assert!(!due(&app, &at(1661, 661_000, "b1"), None));
        assert!(due(&app, &at(1661, 661_000, "b1"), Some(0)));
        assert!(due(&app, &at(1691, 691_000, "b1"), None));
        assert!(due(&app, &at(1100, 5_000, "b2"), None));
        assert!(!due(&app, &at(1100, 110_000, "b1"), Some(30)));
        assert!(due(&app, &at(1100, 110_000, "b1"), Some(BROKER_GONE_S)));
        let login = view(LeaseKind::Login, 600, "b1");
        assert!(!due(&login, &at(1100, 110_000, "b1"), Some(BROKER_GONE_LOGIN_S - 1)));
        assert!(due(&login, &at(1100, 110_000, "b1"), Some(BROKER_GONE_LOGIN_S)));
        let tm = view(LeaseKind::Techmode, 600, "b1");
        assert!(!due(&tm, &at(1100, 110_000, "b1"), Some(u64::MAX)));
        assert!(due(&tm, &at(1700, 700_000, "b1"), None));
        // Interrupt time alone (the wall clock was set back) is enough.
        assert!(due(&app, &at(1000, 700_000, "b1"), None));
        // W3-M4: a native lease whose credential was released is closed 2 s after its broker is gone; a prepared
        // one (never enabled) waits like any other.
        let mut native = view(LeaseKind::Native, 600, "b1");
        assert!(!due(&native, &at(1100, 110_000, "b1"), Some(BROKER_GONE_LOGIN_S)));
        assert!(due(&native, &at(1100, 110_000, "b1"), Some(BROKER_GONE_S)));
        let mut x = journal::ExchangeView::new("g", 1000);
        x.released_wall = Some(1005);
        native.exchange = Some(x);
        assert!(!due(&native, &at(1100, 110_000, "b1"), Some(BROKER_GONE_LOGIN_S - 1)));
        assert!(due(&native, &at(1100, 110_000, "b1"), Some(BROKER_GONE_LOGIN_S)));
        // While the broker runs, the usual margin past the hard deadline.
        assert!(!due(&native, &at(1100, 110_000, "b1"), None));
    }

    #[test]
    fn orphan_accounts_are_removed_only_when_provable() {
        let mut st = journal::JournalState::default();
        let lease = crate::util::new_uuid();
        let plan = cleanup::plan_for(&lease, [1, 2, 3, 4]);
        let n = Now {
            wall: 1000,
            interrupt_ms: 1,
            boot_id: "b".into(),
        };
        st.apply(&Rec::LeaseOpen(LeaseOpen {
            route: None,
            attempt_id: None,
            lease_id: lease.clone(),
            kind: LeaseKind::App,
            local_id: None,
            grant_id: None,
            requester_sid: None,
            session_id: None,
            account: Some(plan.clone()),
            deadline: Deadline::after(&n, 60),
            grace_s: 0,
            technician: None,
            parent_lease: None,
            opened_wall: 1000,
        }));
        let sid = "S-1-5-21-1-2-3-1009";
        // Listed name and comment, marker for the same lease without a SID yet: provable.
        assert_eq!(
            provable_lease(&st, &plan.name, Some(sid), &plan.comment, Some((&lease, None))),
            Some(lease.clone())
        );
        // Listed but no marker: not provable.
        assert_eq!(provable_lease(&st, &plan.name, Some(sid), &plan.comment, None), None);
        // A changed comment with nothing else: not provable.
        assert_eq!(provable_lease(&st, &plan.name, Some(sid), "anything", None), None);
        // The marker names its SID: provable, whatever the comment.
        let other = crate::util::new_uuid();
        assert_eq!(
            provable_lease(&st, "itkjjit_aaaaaaaa", Some(sid), "x", Some((&other, Some(sid)))),
            Some(other.clone())
        );
        assert_eq!(
            provable_lease(
                &st,
                "itkjjit_aaaaaaaa",
                Some(sid),
                "x",
                Some((&other, Some("S-1-5-21-9")))
            ),
            None
        );
        // The journal recorded its SID: provable.
        st.apply(&Rec::LeaseStep {
            lease_id: lease.clone(),
            step: Step::AccountCreated { sid: sid.into() },
            actor: None,
        });
        assert_eq!(
            provable_lease(&st, "itkjjit_ffffffff", Some(sid), "changed", None),
            Some(lease)
        );
    }

    #[test]
    fn only_a_broker_known_not_to_run_is_gone() {
        use crate::sys::service::SvcState;
        assert!(broker_gone(SvcState::Stopped));
        assert!(broker_gone(SvcState::Missing));
        assert!(broker_gone(SvcState::StopPending));
        assert!(broker_gone(SvcState::StartPending));
        assert!(!broker_gone(SvcState::Running));
        assert!(!broker_gone(SvcState::Other));
    }

    #[test]
    fn markers_reconcile_only_after_the_journal_stays_damaged() {
        let mut t = Trouble::default();
        assert!(!t.observe(false, 1_000));
        assert!(!t.observe(false, 30_000));
        assert!(t.observe(false, 61_000));
        assert!(!t.observe(false, 62_000), "at most once a minute");
        assert!(t.observe(false, 121_000));
        // An intact read starts over.
        assert!(!t.observe(true, 122_000));
        assert!(!t.observe(false, 123_000));
        assert!(!t.observe(false, 150_000));
    }

    #[test]
    fn retries_back_off_and_reset() {
        let mut r = Retries::default();
        assert!(r.ready("L", 0));
        r.failed("L", 1_000);
        assert!(!r.ready("L", 60_000));
        assert!(r.ready("L", 61_000));
        r.failed("L", 61_000);
        assert!(!r.ready("L", 180_000));
        assert!(r.ready("L", 181_000));
        r.done("L");
        assert!(r.ready("L", 0));
    }

    #[test]
    fn retries_journal_only_what_changed() {
        let mut v = view(LeaseKind::App, 600, "b1");
        v.done.insert("account_disabled".into());
        v.closing = Some("x".into());
        v.closed = Some(false);
        v.details = vec!["profile".into()];
        let step = |s| Rec::LeaseStep {
            lease_id: "L".into(),
            step: s,
            actor: None,
        };
        let out = changed_records(
            &v,
            vec![
                step(Step::Closing { reason: "again".into() }),
                step(Step::AccountDisabled),
                step(Step::AccountDeleted),
                step(Step::CleanupPending {
                    checks: vec![],
                    details: vec!["profile".into()],
                }),
            ],
        );
        assert_eq!(out, vec![step(Step::AccountDeleted)]);
        let out = changed_records(
            &v,
            vec![step(Step::CleanupPending {
                checks: vec![],
                details: vec!["other".into()],
            })],
        );
        assert_eq!(out.len(), 1);
        // A workload end (W5E-L2): its start's `workload` step is on record, and the end is written all the same.
        v.done.insert("workload".into());
        let end = step(Step::Workload {
            state: kajigger_jit_common::states::WorkloadState::Terminated,
            reason: None,
        });
        assert_eq!(changed_records(&v, vec![end.clone()]), vec![end]);
    }
}
