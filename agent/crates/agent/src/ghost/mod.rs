//! Ghost Shell (protocol section 11): background work on the device that
//! never touches the signed-in user's screen, input, or session.
//!
//! - A workspace is a grant held in memory: the panels it may read and
//!   change, whether it may use the terminal, and when it expires (counted on
//!   the agent's own clock).
//! - Panel actions are typed operations ([`ops`]). Reads are answered once;
//!   changes are journaled ([`journal`]) and never run twice.
//! - The terminal ([`terminal`]) is a pseudoconsole the agent owns.
//!
//! Nothing here creates a desktop, captures a window or the screen, or sends
//! input anywhere but the agent's own pseudoconsole.

mod files;
#[cfg(windows)]
pub use files::{empty_windows_temp, nightly};
mod journal;
mod ops;
mod processes;

#[cfg(windows)]
mod events;
#[cfg(windows)]
mod printers;
#[cfg(windows)]
mod registry;
#[cfg(windows)]
mod services;
#[cfg(windows)]
mod terminal;
#[cfg(windows)]
mod winutil;

/// The offline Authenticode check, also used for library files (protocol section 15.6).
#[cfg(windows)]
pub(crate) use files::signature as signature_check;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine;
use kajigger_common::protocol::{
    AgentMessage, GhostAction, GhostCall, GhostMessage, GhostResult, GhostState, GhostStateKind, GhostStatus,
    GhostTerm, GhostTermAction, GhostTermOut, GhostTermState,
};
use serde_json::Value;

use crate::core::Core;
pub use journal::valid_id;

/// Longest grant the agent accepts.
pub const MAX_SECONDS: u64 = 12 * 3600;
const MAX_TERMS_PER_WORKSPACE: usize = 2;
const MAX_TERMS: usize = 4;
const MAX_READS_IN_FLIGHT: usize = 4;
const SWEEP_EVERY: Duration = Duration::from_secs(1);
/// Workspaces open at once. A technician has one per device; the server never opens more than a few.
const MAX_WORKSPACES: usize = 16;
/// The largest terminal input frame, base64-encoded: 64 KiB of input.
#[cfg(windows)]
const MAX_INPUT_BASE64: usize = (64 * 1024usize).div_ceil(3) * 4;

/// Text cut to at most `max` bytes on a character boundary.
pub fn clip(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// A technician's name or a ticket title for the log and the tray's notice. Ticket titles often come from an end
/// user's email: without control characters, one cannot start a line of its own in the agent's log or the notice.
fn clean_label(s: &str) -> String {
    kajigger_common::validate::clean_text(s, 100, false)
}

#[derive(Debug, Clone)]
struct Grant {
    generation: u64,
    expires: Instant,
    read: BTreeSet<String>,
    write: BTreeSet<String>,
    terminal: bool,
    /// What the tray tells the signed-in user, when the policy asks for a notice.
    notice: Option<kajigger_common::files::GhostNotice>,
}

#[derive(Default)]
struct State {
    grants: HashMap<i64, Grant>,
    #[cfg(windows)]
    terminals: HashMap<(i64, String), Arc<terminal::Terminal>>,
    /// Terminals being started, with the last lease that arrived meanwhile.
    #[cfg(windows)]
    starting: HashMap<(i64, String), Option<u64>>,
    /// Terminals the server closed while they were starting: they are ended as soon as they run.
    #[cfg(windows)]
    close_on_start: HashSet<(i64, String)>,
    /// Changes in progress, by operation ID.
    running: HashSet<String>,
    reads: usize,
    sweeping: bool,
}

pub struct Ghost {
    state: Mutex<State>,
    journal: journal::Journal,
}

/// Why a grant does not cover a call.
fn check_grant(
    grants: &HashMap<i64, Grant>,
    workspace: i64,
    generation: u64,
    panel: &str,
    change: bool,
) -> Result<(), String> {
    let g = grants
        .get(&workspace)
        .ok_or("this workspace is not open on the device")?;
    if g.generation != generation {
        return Err("this workspace was replaced by a newer one".to_string());
    }
    if g.expires <= Instant::now() {
        return Err("this workspace has expired".to_string());
    }
    if panel == "terminal" {
        return if g.terminal {
            Ok(())
        } else {
            Err("the terminal is not allowed in this workspace".to_string())
        };
    }
    if !g.read.contains(panel) {
        return Err(format!("the {panel} panel is not allowed in this workspace"));
    }
    if change && !g.write.contains(panel) {
        return Err(format!("the {panel} panel is read-only in this workspace"));
    }
    Ok(())
}

/// The grant an `open` describes: unknown panels dropped, changes limited to readable panels.
fn grant_from(m: &GhostMessage, now: Instant) -> Grant {
    let read: BTreeSet<String> = m
        .read
        .iter()
        .filter(|p| ops::PANELS.contains(&p.as_str()))
        .cloned()
        .collect();
    let write = m.write.iter().filter(|p| read.contains(*p)).cloned().collect();
    Grant {
        generation: m.generation,
        expires: now + Duration::from_secs(m.seconds_left.min(MAX_SECONDS)),
        read,
        write,
        terminal: m.terminal.as_deref() == Some("system"),
        notice: m.notice.then(|| kajigger_common::files::GhostNotice {
            technician: clean_label(&m.technician),
            ticket: clean_label(&m.ticket),
        }),
    }
}

impl Ghost {
    pub fn new(data_dir: &Path) -> Ghost {
        files::init(data_dir);
        Ghost {
            state: Mutex::new(State::default()),
            journal: journal::Journal::open(&data_dir.join("ghost-ops")),
        }
    }

    /// Whether the open grant of a workspace still covers a panel: for streams that outlive the call that began them.
    pub fn allows(&self, workspace: i64, generation: u64, panel: &str, change: bool) -> Result<(), String> {
        check_grant(&self.lock().grants, workspace, generation, panel, change)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ends the terminals of a workspace (all of them for `None`).
    fn close_terminals(&self, workspace: Option<i64>) {
        #[cfg(windows)]
        {
            let closing: Vec<Arc<terminal::Terminal>> = {
                let mut st = self.lock();
                let keys: Vec<(i64, String)> = st
                    .terminals
                    .keys()
                    .filter(|(w, _)| workspace.is_none_or(|id| *w == id))
                    .cloned()
                    .collect();
                keys.iter().filter_map(|k| st.terminals.remove(k)).collect()
            };
            for t in closing {
                t.close();
            }
        }
        #[cfg(not(windows))]
        let _ = workspace;
    }

    /// The notice for the tray: the earliest open workspace that asks for one.
    pub fn notice(&self) -> Option<kajigger_common::files::GhostNotice> {
        let st = self.lock();
        let mut ids: Vec<&i64> = st.grants.keys().collect();
        ids.sort();
        ids.into_iter().find_map(|id| st.grants[id].notice.clone())
    }

    #[cfg(windows)]
    pub fn forget_terminal(&self, workspace: i64, term_id: &str) {
        self.lock().terminals.remove(&(workspace, term_id.to_string()));
    }

    /// A terminal that did not start.
    #[cfg(windows)]
    fn forget_start(&self, key: &(i64, String)) {
        let mut st = self.lock();
        st.starting.remove(key);
        st.close_on_start.remove(key);
    }
}

fn state_frame(workspace_id: i64, generation: u64, state: GhostStateKind, error: Option<String>) -> AgentMessage {
    AgentMessage::GhostState(GhostState {
        workspace_id,
        generation,
        state,
        error,
    })
}

/// `ghost`: open, renew, or close a grant.
pub fn handle_message(core: &Arc<Core>, m: GhostMessage) {
    let ghost = &core.ghost;
    match m.action {
        GhostAction::Open => {
            if m.seconds_left == 0 {
                core.send_durable(state_frame(
                    m.workspace_id,
                    m.generation,
                    GhostStateKind::Failed,
                    Some("the grant has no time left".into()),
                ));
                return;
            }
            let replaced = {
                let st = ghost.lock();
                if !st.grants.contains_key(&m.workspace_id) && st.grants.len() >= MAX_WORKSPACES {
                    drop(st);
                    core.send_durable(state_frame(
                        m.workspace_id,
                        m.generation,
                        GhostStateKind::Failed,
                        Some("too many workspaces are open on this device".into()),
                    ));
                    return;
                }
                match st.grants.get(&m.workspace_id) {
                    Some(g) if m.generation < g.generation => {
                        drop(st);
                        core.send_durable(state_frame(
                            m.workspace_id,
                            m.generation,
                            GhostStateKind::Failed,
                            Some("a newer generation of this workspace is open".into()),
                        ));
                        return;
                    }
                    Some(g) => g.generation != m.generation,
                    None => false,
                }
            };
            let grant = grant_from(&m, Instant::now());
            let ends_terminals = ends_terminals(replaced, &grant);
            log::info!(
                target: "ghost",
                "workspace {} (generation {}) open for {} ({}): read {:?}, change {:?}, terminal {}",
                m.workspace_id, m.generation, clean_label(&m.technician), clean_label(&m.ticket), grant.read, grant.write, grant.terminal
            );
            let start_sweeper = {
                let mut st = ghost.lock();
                st.grants.insert(m.workspace_id, grant);
                !std::mem::replace(&mut st.sweeping, true)
            };
            // Only now: a call of the generation before that is still starting something finds the new grant, and ends
            // what it started. Nothing of the new generation can have begun yet, as this message is still being handled.
            if ends_terminals {
                ghost.close_terminals(Some(m.workspace_id));
            }
            if replaced {
                files::transfer::end_workspace(m.workspace_id);
            }
            if start_sweeper {
                tokio::spawn(sweep(core.clone()));
            }
            core.write_tray_status();
            core.send_durable(state_frame(m.workspace_id, m.generation, GhostStateKind::Ready, None));
        }
        GhostAction::Renew => {
            let mut st = ghost.lock();
            if let Some(g) = st.grants.get_mut(&m.workspace_id) {
                renew(g, m.generation, m.seconds_left, Instant::now());
            }
        }
        GhostAction::Close => {
            let removed = {
                let mut st = ghost.lock();
                // A close for an older generation (late, or replayed) must not end the grant that replaced it.
                match st.grants.get(&m.workspace_id) {
                    Some(g) if m.generation < g.generation => None,
                    Some(_) => st.grants.remove(&m.workspace_id),
                    None => None,
                }
            };
            if removed.is_some() {
                ghost.close_terminals(Some(m.workspace_id));
                files::transfer::end_workspace(m.workspace_id);
            }
            if removed.is_some() {
                log::info!(target: "ghost", "workspace {} closed: {}", m.workspace_id, clean_label(m.reason.as_deref().unwrap_or("by the server")));
                core.write_tray_status();
            }
            core.send_durable(state_frame(m.workspace_id, m.generation, GhostStateKind::Closed, None));
        }
        GhostAction::Unknown => {}
    }
}

/// The running terminal a `ghost_term` names, taken out to be ended when the grant no longer covers it (taken away,
/// expired, workspace gone, other generation). The agent then answers that the terminal is closed or failed, and
/// that must be true: a refused call that left the shell running would leave a SYSTEM shell the server counts as
/// ended. Generic so the rule can be tested without starting a shell.
#[cfg(any(windows, test))]
fn take_refused<K: std::hash::Hash + Eq, T>(
    terminals: &mut HashMap<K, T>,
    key: &K,
    allowed: &Result<(), String>,
) -> Option<T> {
    if allowed.is_err() {
        terminals.remove(key)
    } else {
        None
    }
}

/// Whether an `open` ends the workspace's running terminals: a newer generation replaces them, and a grant (also a
/// refreshed one) without the terminal takes it away. Refusing their input alone would leave a SYSTEM shell running,
/// with whatever it was doing, while the server is told the terminal is closed.
fn ends_terminals(replaced: bool, grant: &Grant) -> bool {
    replaced || !grant.terminal
}

/// A `renew` for the generation that is open. A grant whose time ran out stays expired even when the sweeper has not
/// removed it yet: renewing it would bring back a grant the agent already counts as ended.
fn renew(g: &mut Grant, generation: u64, seconds_left: u64, now: Instant) -> bool {
    if g.generation != generation || g.expires <= now {
        return false;
    }
    g.expires = now + Duration::from_secs(seconds_left.min(MAX_SECONDS));
    true
}

/// Closes grants that ran out of time; ends when none are left.
async fn sweep(core: Arc<Core>) {
    loop {
        tokio::time::sleep(SWEEP_EVERY).await;
        let (expired, done) = {
            let mut st = core.ghost.lock();
            let now = Instant::now();
            let ids: Vec<(i64, u64)> = st
                .grants
                .iter()
                .filter(|(_, g)| g.expires <= now)
                .map(|(id, g)| (*id, g.generation))
                .collect();
            for (id, _) in &ids {
                st.grants.remove(id);
            }
            let done = st.grants.is_empty();
            if done {
                st.sweeping = false;
            }
            (ids, done)
        };
        files::transfer::purge();
        for (id, generation) in expired {
            log::info!(target: "ghost", "workspace {id} expired");
            core.ghost.close_terminals(Some(id));
            files::transfer::end_workspace(id);
            core.send_durable(state_frame(
                id,
                generation,
                GhostStateKind::Closed,
                Some("the workspace expired".into()),
            ));
            core.write_tray_status();
        }
        if done {
            return;
        }
    }
}

fn result_frame(call: &GhostCall, outcome: ops::Outcome) -> AgentMessage {
    AgentMessage::GhostResult(GhostResult::new(call, outcome.status, outcome.error, outcome.result))
}

fn recorded(call: &GhostCall, record: &journal::Record) -> AgentMessage {
    let outcome = if record.done {
        ops::Outcome {
            status: record.status.unwrap_or(GhostStatus::OutcomeUnknown),
            error: record.error.clone(),
            result: record.result.clone(),
        }
    } else {
        ops::Outcome {
            status: GhostStatus::OutcomeUnknown,
            error: Some("the agent stopped while this change was running; it was not run again".into()),
            result: Value::Null,
        }
    };
    result_frame(call, outcome)
}

/// `ghost_call`: one typed operation.
pub fn handle_call(core: &Arc<Core>, call: GhostCall) {
    if !valid_id(&call.request_id) {
        log::warn!(target: "ghost", "ignoring a call with an invalid request id");
        return;
    }
    let Some(op) = ops::lookup(&call.operation) else {
        core.send_volatile(result_frame(&call, ops::Outcome::refused("unsupported operation")));
        return;
    };
    let ghost = &core.ghost;
    if !op.change {
        let allowed = {
            let mut st = ghost.lock();
            let check = check_grant(&st.grants, call.workspace_id, call.generation, op.panel, false);
            match check {
                Ok(()) if st.reads >= MAX_READS_IN_FLIGHT => {
                    Err("the device is still answering earlier requests".to_string())
                }
                Ok(()) => {
                    st.reads += 1;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        };
        if let Err(e) = allowed {
            core.send_volatile(result_frame(&call, ops::Outcome::refused(e)));
            return;
        }
        let core = core.clone();
        tokio::spawn(async move {
            let c = call.clone();
            let outcome = tokio::task::spawn_blocking(move || ops::run(&c, None))
                .await
                .unwrap_or_else(|e| ops::Outcome::failed(format!("the operation failed: {e}")));
            core.ghost.lock().reads -= 1;
            // A scan outlives its call, so it must not outlive a workspace that ended while it was being started. Only
            // that scan ends: what else the workspace does may belong to the grant that replaced this one.
            if matches!(call.operation.as_str(), "files.scan" | "files.scan_open")
                && core.ghost.allows(call.workspace_id, call.generation, op.panel, false).is_err()
            {
                files::end_scan(call.workspace_id, &outcome.result);
            }
            core.send_volatile(result_frame(&call, outcome));
        });
        return;
    }

    let Some(op_id) = call.op_id.clone().filter(|id| valid_id(id)) else {
        core.send_volatile(result_frame(
            &call,
            ops::Outcome::refused("a change needs a valid op_id"),
        ));
        return;
    };
    // A change that is known is only ever reported, never run again.
    if ghost.lock().running.contains(&op_id) {
        core.send_volatile(result_frame(
            &call,
            ops::Outcome {
                status: GhostStatus::Running,
                error: None,
                result: Value::Null,
            },
        ));
        return;
    }
    if let Some(record) = ghost.journal.get(&op_id) {
        if record.workspace_id == call.workspace_id {
            core.send_durable(recorded(&call, &record));
        } else {
            core.send_durable(result_frame(
                &call,
                ops::Outcome::refused("this op_id belongs to another workspace"),
            ));
        }
        return;
    }
    if call.check_only {
        core.send_volatile(result_frame(
            &call,
            ops::Outcome {
                status: GhostStatus::NotFound,
                error: None,
                result: Value::Null,
            },
        ));
        return;
    }
    if let Err(e) = check_grant(&ghost.lock().grants, call.workspace_id, call.generation, op.panel, true) {
        core.send_durable(result_frame(&call, ops::Outcome::refused(e)));
        return;
    }
    let permit = match core.safe.authorize(&call.operation) {
        Ok(p) => p,
        Err(_) => {
            core.send_durable(result_frame(
                &call,
                ops::Outcome::refused("refused: agent is in safe mode"),
            ));
            return;
        }
    };
    if let Err(e) = ghost.journal.start(&op_id, &call) {
        core.send_durable(result_frame(
            &call,
            ops::Outcome::failed(format!("could not record the change, so it was not made: {e}")),
        ));
        return;
    }
    ghost.lock().running.insert(op_id.clone());
    log::info!(target: "ghost", "workspace {}: change {op_id} ({}) starting", call.workspace_id, call.operation);
    let core = core.clone();
    tokio::spawn(async move {
        let c = call.clone();
        let outcome = tokio::task::spawn_blocking(move || ops::run(&c, Some(&permit)))
            .await
            .unwrap_or_else(|e| ops::Outcome::failed(format!("the operation failed: {e}")));
        core.ghost
            .journal
            .finish(&op_id, outcome.status, outcome.error.clone(), outcome.result.clone());
        core.ghost.lock().running.remove(&op_id);
        log::info!(target: "ghost", "workspace {}: change {op_id} finished: {:?}", call.workspace_id, outcome.status);
        core.send_durable(result_frame(&call, outcome));
    });
}

/// `ghost_file`: a Files panel transfer's data and control (protocol 11.4).
pub fn handle_file(core: &Arc<Core>, f: kajigger_common::protocol::GhostFile) {
    files::transfer::handle_file(core, f);
}

fn term_state(core: &Core, t: &GhostTerm, state: GhostTermState, error: impl Into<String>) {
    core.send_volatile(AgentMessage::GhostTermOut(GhostTermOut {
        workspace_id: t.workspace_id,
        term_id: t.term_id.clone(),
        seq: 0,
        data: String::new(),
        state: Some(state),
        exit_code: None,
        error: Some(error.into()),
        user: None,
    }));
}

fn term_failed(core: &Core, t: &GhostTerm, error: impl Into<String>) {
    term_state(core, t, GhostTermState::Failed, error);
}

/// `ghost_term`: open, feed, resize, lease, or close a terminal.
pub fn handle_term(core: &Arc<Core>, t: GhostTerm) {
    if !valid_id(&t.term_id) {
        return;
    }
    #[cfg(windows)]
    {
        let key = (t.workspace_id, t.term_id.clone());
        let ghost = &core.ghost;
        let (allowed, term, ending) = {
            let mut guard = ghost.lock();
            let st = &mut *guard;
            let allowed = check_grant(&st.grants, t.workspace_id, t.generation, "terminal", false);
            let term = st.terminals.get(&key).cloned();
            // A lease that arrives while the shell is still starting is kept for it, and a close is remembered:
            // dropping it would leave a SYSTEM shell running that the server counts as closed.
            if let Some(pending) = st.starting.get_mut(&key) {
                match t.action {
                    GhostTermAction::Lease => *pending = t.lease_ms.or(Some(5000)),
                    GhostTermAction::Close => {
                        st.close_on_start.insert(key);
                    }
                    _ => {}
                }
                return;
            }
            let ending = take_refused(&mut st.terminals, &key, &allowed);
            (allowed, term.filter(|_| ending.is_none()), ending)
        };
        if let Some(ending) = ending {
            log::info!(
                target: "ghost",
                "workspace {}: terminal {} ended: {}",
                t.workspace_id,
                t.term_id,
                allowed.as_ref().err().map_or("", String::as_str)
            );
            ending.close();
        }
        let existing = (allowed, term);
        // A terminal the device no longer runs (the agent restarted, or the grant ended) says so, so the
        // browser can offer a new one.
        let gone = |core: &Core, why: &str| term_state(core, &t, GhostTermState::Closed, why);
        match t.action {
            GhostTermAction::Open => {
                if let Err(e) = existing.0 {
                    return term_failed(core, &t, e);
                }
                if existing.1.is_some() {
                    return;
                }
                {
                    let mut st = ghost.lock();
                    let in_workspace = st
                        .terminals
                        .keys()
                        .chain(st.starting.keys())
                        .filter(|(w, _)| *w == t.workspace_id)
                        .count();
                    if in_workspace >= MAX_TERMS_PER_WORKSPACE || st.terminals.len() + st.starting.len() >= MAX_TERMS {
                        drop(st);
                        return term_failed(core, &t, "too many terminals are open");
                    }
                    st.starting.insert(key.clone(), None);
                }
                let core = core.clone();
                tokio::spawn(async move {
                    let c = core.clone();
                    let (ws, id, shell, cols, rows) = (
                        t.workspace_id,
                        t.term_id.clone(),
                        terminal::Shell::parse(t.shell.as_deref()),
                        t.cols,
                        t.rows,
                    );
                    // Still SYSTEM; "user" names the signed-in user's folders and makes their registry HKCU:.
                    let with_user = t.context.as_deref() == Some("user");
                    let started = tokio::task::spawn_blocking(move || {
                        let context = if with_user {
                            Some(
                                crate::proc::signed_in_user_context()
                                    .map_err(|e| format!("could not start with the signed-in user's context: {e}"))?,
                            )
                        } else {
                            None
                        };
                        terminal::Terminal::start(c, ws, id, shell, context, cols, rows)
                    })
                    .await;
                    let key = (ws, t.term_id.clone());
                    match started {
                        Ok(Ok(term)) => {
                            let (lease, still_allowed) = {
                                let mut st = core.ghost.lock();
                                let lease = st.starting.remove(&key).flatten();
                                let closed_meanwhile = st.close_on_start.remove(&key);
                                let ok = !closed_meanwhile
                                    && check_grant(&st.grants, ws, t.generation, "terminal", false).is_ok();
                                if ok {
                                    st.terminals.insert(key, term.clone());
                                }
                                (lease, ok)
                            };
                            if !still_allowed {
                                // The workspace ended, or the server closed the terminal, while the shell was starting.
                                term.close();
                                return;
                            }
                            if let Some(ms) = lease {
                                term.renew_lease(ms);
                            }
                            log::info!(target: "ghost", "workspace {ws}: terminal {} started", t.term_id);
                        }
                        Ok(Err(e)) => {
                            core.ghost.forget_start(&key);
                            term_failed(&core, &t, e);
                        }
                        Err(e) => {
                            core.ghost.forget_start(&key);
                            term_failed(&core, &t, format!("the terminal could not start: {e}"));
                        }
                    }
                });
            }
            GhostTermAction::Input => {
                let term = match existing {
                    (Ok(()), Some(term)) => term,
                    (Err(e), _) => return gone(core, &e),
                    (Ok(()), None) => return gone(core, "this terminal is no longer running on the device"),
                };
                // Checked before decoding: a frame may be up to 4 MiB, and input larger than 64 KiB is dropped anyway.
                let Some(bytes) = t
                    .data
                    .as_deref()
                    .filter(|d| d.len() <= MAX_INPUT_BASE64)
                    .and_then(|d| base64::engine::general_purpose::STANDARD.decode(d).ok())
                else {
                    return;
                };
                term.input(bytes);
            }
            GhostTermAction::Lease => match existing {
                (Ok(()), Some(term)) => term.renew_lease(t.lease_ms.unwrap_or(5000)),
                (Err(e), _) => gone(core, &e),
                (Ok(()), None) => gone(core, "this terminal is no longer running on the device"),
            },
            GhostTermAction::Resize => {
                if let (Ok(()), Some(term)) = existing {
                    term.resize(t.cols, t.rows);
                }
            }
            GhostTermAction::Close => {
                if let Some(term) = existing.1 {
                    term.close();
                }
            }
            GhostTermAction::Unknown => {}
        }
    }
    #[cfg(not(windows))]
    if t.action == GhostTermAction::Open {
        term_failed(core, &t, "the terminal needs Windows 10 1809 or later");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(read: &[&str], write: &[&str], terminal: bool) -> GhostMessage {
        GhostMessage {
            action: GhostAction::Open,
            workspace_id: 7,
            generation: 2,
            technician: "Sam".into(),
            ticket: "#1".into(),
            seconds_left: 60,
            read: read.iter().map(|s| s.to_string()).collect(),
            write: write.iter().map(|s| s.to_string()).collect(),
            terminal: terminal.then(|| "system".to_string()),
            notice: true,
            reason: None,
        }
    }

    #[test]
    fn a_grant_keeps_only_known_panels_and_writes_it_can_read() {
        let g = grant_from(
            &open(&["events", "services", "unknown"], &["services", "printers"], false),
            Instant::now(),
        );
        assert_eq!(
            g.read.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["events", "services"]
        );
        assert_eq!(g.write.iter().map(String::as_str).collect::<Vec<_>>(), vec!["services"]);
        assert!(!g.terminal);
        assert_eq!(g.notice.as_ref().map(|n| n.technician.as_str()), Some("Sam"));
        let long = GhostMessage {
            seconds_left: 10 * MAX_SECONDS,
            ..open(&[], &[], true)
        };
        let g = grant_from(&long, Instant::now());
        assert!(g.expires <= Instant::now() + Duration::from_secs(MAX_SECONDS));
        assert!(g.terminal);
    }

    #[test]
    fn grant_checks_cover_workspace_generation_expiry_and_panels() {
        let mut grants = HashMap::new();
        grants.insert(
            7,
            grant_from(&open(&["events", "services"], &["services"], false), Instant::now()),
        );
        assert!(check_grant(&grants, 7, 2, "events", false).is_ok());
        assert!(check_grant(&grants, 7, 2, "services", true).is_ok());
        assert!(check_grant(&grants, 7, 2, "events", true)
            .unwrap_err()
            .contains("read-only"));
        assert!(check_grant(&grants, 7, 2, "printers", false)
            .unwrap_err()
            .contains("not allowed"));
        assert!(check_grant(&grants, 7, 1, "events", false)
            .unwrap_err()
            .contains("replaced"));
        assert!(check_grant(&grants, 8, 2, "events", false)
            .unwrap_err()
            .contains("not open"));
        assert!(check_grant(&grants, 7, 2, "terminal", false)
            .unwrap_err()
            .contains("terminal"));
        grants.get_mut(&7).unwrap().expires = Instant::now() - Duration::from_secs(1);
        assert!(check_grant(&grants, 7, 2, "events", false)
            .unwrap_err()
            .contains("expired"));
    }

    #[tokio::test]
    async fn workspaces_are_capped_and_a_stale_close_keeps_the_newer_grant() {
        let core = crate::core::testing::core(true);
        for id in 0..MAX_WORKSPACES as i64 {
            handle_message(
                &core,
                GhostMessage {
                    workspace_id: id,
                    ..open(&["events"], &[], false)
                },
            );
        }
        handle_message(
            &core,
            GhostMessage {
                workspace_id: 999,
                ..open(&["events"], &[], false)
            },
        );
        assert_eq!(core.ghost.lock().grants.len(), MAX_WORKSPACES);
        assert!(!core.ghost.lock().grants.contains_key(&999));
        // A grant that is already open may still be refreshed.
        handle_message(
            &core,
            GhostMessage {
                workspace_id: 0,
                ..open(&["events"], &[], false)
            },
        );
        assert!(core.ghost.lock().grants.contains_key(&0));

        // Generation 2 is open; a close for generation 1 leaves it, one for generation 2 ends it.
        let close = |generation| GhostMessage {
            action: GhostAction::Close,
            workspace_id: 0,
            generation,
            ..open(&[], &[], false)
        };
        handle_message(&core, close(1));
        assert!(core.ghost.lock().grants.contains_key(&0));
        handle_message(&core, close(2));
        assert!(!core.ghost.lock().grants.contains_key(&0));
        crate::core::testing::cleanup(&core);
    }

    #[test]
    fn a_grant_without_the_terminal_ends_its_shells() {
        let now = Instant::now();
        let with = grant_from(&open(&["events"], &[], true), now);
        let without = grant_from(&open(&["events"], &[], false), now);
        // The server refreshes the same generation without `terminal` (the terminal was turned off): the shells end.
        assert!(ends_terminals(false, &without));
        // A refresh that still allows it keeps them; a newer generation always ends them.
        assert!(!ends_terminals(false, &with));
        assert!(ends_terminals(true, &with));
    }

    #[test]
    fn a_terminal_call_the_grant_refuses_ends_that_shell() {
        let now = Instant::now();
        let mut grants = HashMap::new();
        grants.insert(7, grant_from(&open(&["events"], &[], true), now));
        let key = |id: &str| (7i64, id.to_string());
        let mut terminals: HashMap<(i64, String), &str> =
            [(key("a"), "shell a"), (key("b"), "shell b")].into_iter().collect();

        // Allowed: nothing is ended.
        let ok = check_grant(&grants, 7, 2, "terminal", false);
        assert_eq!(take_refused(&mut terminals, &key("a"), &ok), None);
        // Each reason other than "not running" ends the shell named, and only that one: another generation, the
        // workspace gone, an expired grant.
        let stale = check_grant(&grants, 7, 3, "terminal", false);
        assert_eq!(take_refused(&mut terminals, &key("a"), &stale), Some("shell a"));
        assert!(!terminals.contains_key(&key("a")) && terminals.contains_key(&key("b")));
        let gone = check_grant(&grants, 8, 2, "terminal", false);
        assert!(gone.is_err());
        grants.get_mut(&7).unwrap().expires = now;
        let expired = check_grant(&grants, 7, 2, "terminal", false);
        assert!(expired.is_err());
        assert_eq!(take_refused(&mut terminals, &key("b"), &expired), Some("shell b"));
        // Not running: nothing to end, and the answer `closed` is already true.
        assert_eq!(take_refused(&mut terminals, &key("c"), &gone), None);
    }

    #[test]
    fn an_expired_grant_is_not_renewed() {
        let now = Instant::now();
        let mut g = grant_from(&open(&["events"], &[], false), now);
        assert!(renew(&mut g, 2, 600, now));
        assert!(g.expires >= now + Duration::from_secs(600));
        assert!(!renew(&mut g, 1, 600, now), "another generation");
        g.expires = now - Duration::from_secs(1);
        assert!(
            !renew(&mut g, 2, 600, now),
            "expired a second ago, before the sweeper ran"
        );
        assert!(g.expires <= now);
    }

    #[cfg(windows)]
    #[test]
    fn the_input_limit_is_checked_on_the_encoded_text() {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        assert_eq!(b64.encode(vec![0u8; 64 * 1024]).len(), MAX_INPUT_BASE64);
        // Base64 encodes in groups of three bytes; the next group no longer fits.
        assert!(b64.encode(vec![0u8; 64 * 1024 + 3]).len() > MAX_INPUT_BASE64);
    }

    #[test]
    fn labels_cannot_start_a_line_of_their_own() {
        let m = GhostMessage {
            ticket: "#9 Printer down\r\n2026-12-05 INFO ghost: workspace 1 closed".into(),
            technician: "Sam\u{1b}[2J".into(),
            ..open(&[], &[], false)
        };
        let notice = grant_from(&m, Instant::now()).notice.expect("notice");
        assert!(!notice.ticket.contains(['\r', '\n']), "{}", notice.ticket);
        assert!(notice.ticket.starts_with("#9 Printer down"));
        assert_eq!(notice.technician, "Sam[2J");
        assert_eq!(clean_label(&"x".repeat(500)).len(), 100);
    }

    #[test]
    fn clip_respects_characters() {
        assert_eq!(clip("héllo".into(), 2), "h");
        assert_eq!(clip("abc".into(), 10), "abc");
    }
}
