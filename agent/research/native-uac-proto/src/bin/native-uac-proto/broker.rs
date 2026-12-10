//! The stub broker (research only): the native route's broker side from plan S2.4, with a lab control pipe in place
//! of the server. Runs as LocalSystem in session 0.
//!
//! - Every connection on the elevation pipe is checked from kernel facts (`verify::check_client`); an attempt is bound
//!   to one verified consent.exe process (ID, creation time, handle kept open) and one tile instance (nonce).
//! - Approval is a stub: automatic after a delay, or by `approve` on the control pipe. Approval creates the temporary
//!   administrator disabled; release rechecks host, attempt, nonce, state, session and user, then enables the account
//!   and sends the credential in the reply. One release per approval.
//! - Watches: the host process's exit (handle wait), the session's state and user, and after release the account's
//!   logon sessions and processes (P6 groundwork), closing the credential per `close_at`.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use itkj_native_uac_proto::facts::{self, Owned};
use itkj_native_uac_proto::proto::{ADMIN_SDDL, CTL_PIPE, DATA_DIR, PIPE_NAME, PIPE_SDDL};
use itkj_native_uac_proto::{log, verify, wipe};
use serde_json::{json, Map, Value};
use windows::Win32::Foundation::{FILETIME, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{GetProcessTimes, WaitForSingleObject};

use crate::{accounts, lsa, pipesrv, spawn};

#[derive(Clone)]
struct Cfg {
    /// "auto": approve after `approve_delay_ms` from hello. "technician": "Yes" sends the request, approval after
    /// `approve_delay_ms` from the send (or by `approve`). "deny": IT does not allow it.
    mode: String,
    /// `None`: wait for `approve` on the control pipe.
    approve_delay_ms: Option<u64>,
    /// Status texts pushed at these offsets (ms) after the request was sent, with no input from the user.
    script: Vec<(u64, String)>,
    /// When to close the credential after release: "first_process" (or after `auth_s` with a sign-in but no
    /// process, plan U9), "sign_in" (the account's first logon session) or "never" (until cleanup).
    close_at: String,
    /// P6: how to close it: "both" (new random password and disabled), "disable" or "password".
    close_how: String,
    /// Lab fault for P4/P6 negatives: "none", "disabled" (the account is left disabled at release) or
    /// "wrong_password" (a password that is not the account's is released).
    release_fault: String,
    /// Work ends when the account has had no process for this many seconds (plan `native_quiet_s`).
    quiet_s: u64,
    /// How long to watch for the account's sign-in and processes after release.
    watch_s: u64,
    /// No sign-in or process within this many seconds: `credential_unused`, closed.
    auth_s: u64,
    observe: bool,
    /// Extra time the observer process stays alive after reading (lab: lets P0 kill it mid-prompt).
    observer_linger_ms: u64,
    /// Plan Q1: the observer opens "Show more details" when the path is not visible (lab switch, default off).
    observe_details: bool,
    /// Wait budget (U8): after this many seconds the text says the request is still with IT.
    wait_s: u64,
    approver: String,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            mode: "auto".into(),
            approve_delay_ms: Some(1500),
            script: Vec::new(),
            close_at: "first_process".into(),
            close_how: "both".into(),
            release_fault: "none".into(),
            quiet_s: 15,
            watch_s: 45,
            auth_s: 30,
            observe: true,
            observer_linger_ms: 0,
            observe_details: false,
            wait_s: 120,
            approver: "Lab Technician".into(),
        }
    }
}

impl Cfg {
    fn to_json(&self) -> Value {
        json!({
            "mode": self.mode, "approve_delay_ms": self.approve_delay_ms, "script": self.script,
            "close_at": self.close_at, "close_how": self.close_how, "release_fault": self.release_fault, "quiet_s": self.quiet_s, "watch_s": self.watch_s, "auth_s": self.auth_s, "observe": self.observe,
            "observer_linger_ms": self.observer_linger_ms, "observe_details": self.observe_details, "wait_s": self.wait_s, "approver": self.approver,
        })
    }

    fn merge(&mut self, v: &Value) {
        if let Some(s) = v["mode"].as_str() {
            self.mode = s.into();
        }
        if v.get("approve_delay_ms").is_some() {
            self.approve_delay_ms = v["approve_delay_ms"].as_u64();
        }
        if let Some(a) = v["script"].as_array() {
            self.script = a
                .iter()
                .filter_map(|e| Some((e[0].as_u64()?, e[1].as_str()?.to_string())))
                .collect();
        }
        if let Some(s) = v["close_at"].as_str() {
            self.close_at = s.into();
        }
        if let Some(s) = v["close_how"].as_str() {
            self.close_how = s.into();
        }
        if let Some(s) = v["release_fault"].as_str() {
            self.release_fault = s.into();
        }
        if let Some(n) = v["quiet_s"].as_u64() {
            self.quiet_s = n;
        }
        if let Some(n) = v["watch_s"].as_u64() {
            self.watch_s = n;
        }
        if let Some(n) = v["auth_s"].as_u64() {
            self.auth_s = n;
        }
        if let Some(b) = v["observe"].as_bool() {
            self.observe = b;
        }
        if let Some(b) = v["observe_details"].as_bool() {
            self.observe_details = b;
        }
        if let Some(n) = v["observer_linger_ms"].as_u64() {
            self.observer_linger_ms = n;
        }
        if let Some(n) = v["wait_s"].as_u64() {
            self.wait_s = n;
        }
        if let Some(s) = v["approver"].as_str() {
            self.approver = s.into();
        }
    }
}

struct Acct {
    name: String,
    sid: String,
    password: Option<String>,
}

struct Attempt {
    id: String,
    nonce: String,
    pid: u32,
    created: Option<u64>,
    session: u32,
    hwnd: isize,
    process: Arc<Owned>,
    user_at_hello: Option<String>,
    state: String,
    text: String,
    version: u64,
    t: Map<String, Value>,
    account: Option<Acct>,
    releases: u32,
    release_requests: Vec<Value>,
    acks: Vec<Value>,
    results: Vec<Value>,
    observation: Option<Value>,
    signin: Value,
    reason: Option<String>,
    host: Value,
}

impl Attempt {
    fn summary(&self) -> Value {
        json!({
            "id": self.id, "nonce": self.nonce, "pid": self.pid, "session": self.session, "hwnd": self.hwnd,
            "user_at_hello": self.user_at_hello, "state": self.state, "text": self.text, "version": self.version,
            "t": self.t, "account": self.account.as_ref().map(|a| json!({ "name": a.name, "sid": a.sid })),
            "releases": self.releases, "reason": self.reason,
        })
    }

    fn full(&self) -> Value {
        let mut v = self.summary();
        v["release_requests"] = self.release_requests.clone().into();
        v["acks"] = self.acks.clone().into();
        v["results"] = self.results.clone().into();
        v["observation"] = self.observation.clone().unwrap_or(Value::Null);
        v["signin"] = self.signin.clone();
        v["host"] = self.host.clone();
        v
    }
}

#[derive(Default)]
struct Broker {
    cfg: Cfg,
    attempts: Vec<Attempt>,
    seq: u64,
}

fn global() -> &'static (Mutex<Broker>, Condvar) {
    static B: OnceLock<(Mutex<Broker>, Condvar)> = OnceLock::new();
    B.get_or_init(|| (Mutex::new(Broker::default()), Condvar::new()))
}

fn lock() -> MutexGuard<'static, Broker> {
    global().0.lock().unwrap_or_else(|p| p.into_inner())
}

fn blog(event: &str, detail: Value) {
    log::write("broker.log", event, detail);
}

const TERMINAL: [&str; 6] = ["released", "closed", "prompt_closed", "superseded", "voided", "denied_final"];

/// Sets state and text, bumps the version and wakes long polls.
fn bump(a: &mut Attempt, state: &str, text: &str) {
    a.state = state.into();
    a.text = text.into();
    a.version += 1;
    a.t.insert(format!("{state}_v{}", a.version), log::now_ms().into());
    blog("state", json!({ "attempt": a.id, "state": state, "text": text, "version": a.version }));
    global().1.notify_all();
}

fn find<'a>(b: &'a mut Broker, id: &str) -> Option<&'a mut Attempt> {
    b.attempts.iter_mut().find(|a| a.id == id)
}

fn exit_time_ms(h: HANDLE) -> Option<f64> {
    let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    // SAFETY: valid handle and out pointers.
    unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) }.ok()?;
    Some(log::filetime_ms((u64::from(e.dwHighDateTime) << 32) | u64::from(e.dwLowDateTime)))
}

pub fn serve() -> Value {
    let _ = std::fs::create_dir_all(DATA_DIR);
    let _ = std::fs::create_dir_all(format!(r"{DATA_DIR}\obs"));
    blog("start", json!({ "pipe": PIPE_NAME, "sddl": PIPE_SDDL, "server": facts::this_process(), "appinfo_pid": verify::appinfo_pid() }));
    std::thread::spawn(|| {
        let e = pipesrv::serve(CTL_PIPE, ADMIN_SDDL, Arc::new(|m, _| ctl(m)));
        blog("fatal", json!({ "pipe": CTL_PIPE, "error": e }));
    });
    let e = pipesrv::serve(PIPE_NAME, PIPE_SDDL, Arc::new(elev));
    blog("fatal", json!({ "pipe": PIPE_NAME, "error": e }));
    json!({ "error": e })
}

fn elev(msg: Value, pipe: HANDLE) -> Value {
    let ev = msg["event"].as_str().unwrap_or("").to_string();
    let v = verify::check_client(pipe);
    if !v.trusted || ev == "hello" || ev == "release" {
        blog(
            "connection",
            json!({ "request_event": ev, "attempt": msg["attempt"], "trusted": v.trusted, "reasons": v.reasons, "verified_facts": v.facts, "claimed_by_client": msg["claimed"]["exe"] }),
        );
    }
    match ev.as_str() {
        "hello" => hello(&msg, v),
        "status" => status(&msg, &v),
        "submit" => submit(&msg, &v),
        "release" => release(&msg, &v),
        "ack" | "result" | "bye" => record(&ev, &msg, &v),
        _ => json!({ "ok": false, "reason": "unknown event" }),
    }
}

/// The attempt this connection may act on, or why not.
fn bound(b: &mut Broker, msg: &Value, v: &verify::Verdict) -> Result<usize, String> {
    if !v.trusted {
        return Err(format!("consumer_unverified: {}", v.reasons.join("; ")));
    }
    let id = msg["attempt"].as_str().unwrap_or("");
    let i = b.attempts.iter().position(|a| a.id == id).ok_or("unknown attempt")?;
    let a = &b.attempts[i];
    if msg["nonce"].as_str() != Some(a.nonce.as_str()) {
        return Err("nonce does not match the attempt's tile instance".into());
    }
    if v.pid != a.pid || v.created != a.created {
        return Err(format!("host process {} is not the attempt's host {}", v.pid, a.pid));
    }
    Ok(i)
}

fn hello(msg: &Value, mut v: verify::Verdict) -> Value {
    if !v.trusted {
        return json!({ "ok": false, "verdict": "refused", "reasons": v.reasons });
    }
    let Some(process) = v.process.take() else {
        return json!({ "ok": false, "verdict": "refused", "reasons": ["no process handle"] });
    };
    let nonce = msg["nonce"].as_str().unwrap_or("").to_string();
    if nonce.len() < 16 {
        return json!({ "ok": false, "verdict": "refused", "reasons": ["no instance nonce"] });
    }
    let session = v.session.unwrap_or(0);
    let user = lsa::session_state(session).0;
    let mut b = lock();
    b.seq += 1;
    let id = format!("a{}", b.seq);
    // A new tile instance in the same host replaces every earlier one there: a late approval can never reach it.
    for a in b.attempts.iter_mut() {
        if a.pid == v.pid && a.created == v.created && !TERMINAL.contains(&a.state.as_str()) {
            a.reason = Some(format!("superseded by {id}"));
            bump(a, "superseded", "This request was replaced by a newer one.");
        }
    }
    let cfg = b.cfg.clone();
    let (state, text) = match cfg.mode.as_str() {
        "technician" => ("ready", "Choose Yes to send this request to IT.".to_string()),
        "deny" => ("denied", "IT does not allow this here. Ask IT for help.".to_string()),
        _ => ("checking", "Checking with IT...".to_string()),
    };
    let mut t = Map::new();
    t.insert("hello".into(), log::now_ms().into());
    let process = Arc::new(process);
    let a = Attempt {
        id: id.clone(),
        nonce,
        pid: v.pid,
        created: v.created,
        session,
        hwnd: msg["hwnd"].as_i64().unwrap_or(0) as isize,
        process: process.clone(),
        user_at_hello: user.clone(),
        state: state.into(),
        text: text.clone(),
        version: 1,
        t,
        account: None,
        releases: 0,
        release_requests: Vec::new(),
        acks: Vec::new(),
        results: Vec::new(),
        observation: None,
        signin: Value::Null,
        reason: None,
        host: v.facts.clone(),
    };
    let hwnd = a.hwnd;
    b.attempts.push(a);
    drop(b);
    blog("attempt", json!({ "attempt": id, "pid": v.pid, "session": session, "user": user, "hwnd": hwnd, "state": state }));
    {
        let id = id.clone();
        std::thread::spawn(move || host_watch(id, process, session, user));
    }
    if cfg.observe {
        let id = id.clone();
        let pid = v.pid;
        std::thread::spawn(move || observe(id, hwnd, pid, session));
    }
    if cfg.mode == "auto" {
        if let Some(d) = cfg.approve_delay_ms {
            let id = id.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(d));
                approve(&id, true);
            });
        }
    }
    json!({ "ok": true, "verdict": "trusted", "attempt": id, "state": state, "text": text, "version": 1 })
}

/// Waits for the host's exit (and notices a disconnected or switched session meanwhile).
fn host_watch(id: String, process: Arc<Owned>, session: u32, user: Option<String>) {
    loop {
        // SAFETY: the attempt's process handle, kept open by the Arc.
        let r = unsafe { WaitForSingleObject(process.0, 250) };
        if r == WAIT_OBJECT_0 {
            let seen = log::now_ms();
            let exited = exit_time_ms(process.0);
            let mut b = lock();
            if let Some(a) = find(&mut b, &id) {
                a.t.insert("host_exit_seen".into(), seen.into());
                a.t.insert("host_exit".into(), exited.into());
                blog("host_exit", json!({ "attempt": id, "exit_ms": exited, "seen_ms": seen, "detect_ms": exited.map(|e| seen - e) }));
                if !TERMINAL.contains(&a.state.as_str()) {
                    a.reason = Some("prompt_closed".into());
                    bump(a, "prompt_closed", "The prompt closed.");
                } else {
                    global().1.notify_all();
                }
            }
            return;
        }
        if r != WAIT_TIMEOUT {
            return;
        }
        let (now_user, st) = lsa::session_state(session);
        if st != Some(0) || now_user != user {
            let mut b = lock();
            if let Some(a) = find(&mut b, &id) {
                if !TERMINAL.contains(&a.state.as_str()) {
                    a.reason = Some(format!("session_changed: state {st:?}, user {now_user:?}"));
                    a.t.insert("session_changed".into(), log::now_ms().into());
                    bump(a, "voided", "The Windows session changed. Start the program again.");
                }
            }
        }
    }
}

/// Runs the observer for an attempt (LocalSystem, the attempt's session, the secure desktop) and keeps its result.
fn observe(id: String, hwnd: isize, pid: u32, session: u32) {
    let (linger, details) = {
        let b = lock();
        (b.cfg.observer_linger_ms, b.cfg.observe_details)
    };
    let out = format!(r"{DATA_DIR}\obs\{id}.json");
    let _ = std::fs::remove_file(&out);
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let cmd = format!(
        "\"{exe}\" observe --hwnd {hwnd} --pid {pid} --out \"{out}\" --linger {linger}{}",
        if details { " --open-details" } else { "" }
    );
    let t0 = log::now_ms();
    let r = spawn::as_system(session, r"WinSta0\Winlogon", &cmd);
    let (code, child_pid) = match &r {
        Ok(c) => (c.wait(10_000 + linger as u32), Some(c.pid)),
        Err(_) => (None, None),
    };
    let ms = log::now_ms() - t0;
    let obs: Value = std::fs::read_to_string(&out)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "ok": false, "reason": "no observer output", "spawn": r.as_ref().err() }));
    let evidence = crate::observe::evidence(&obs);
    let summary = json!({ "observer_pid": child_pid, "exit": code, "ms": ms, "fields": obs["fields"], "ok": obs["ok"], "reason": obs["reason"], "evidence": evidence, "opened_details": obs["opened_details"] });
    blog("observation", json!({ "attempt": id, "summary": summary }));
    let mut b = lock();
    if let Some(a) = find(&mut b, &id) {
        a.observation = Some(json!({ "summary": summary, "raw": obs }));
    }
}

/// Approves an attempt: creates the temporary administrator disabled, then says "Approved".
fn approve(id: &str, automatic: bool) -> Value {
    {
        let b = lock();
        let Some(a) = b.attempts.iter().find(|a| a.id == id) else {
            return json!({ "ok": false, "reason": "unknown attempt" });
        };
        if !["checking", "requested", "ready"].contains(&a.state.as_str()) {
            return json!({ "ok": false, "reason": format!("attempt is {}", a.state) });
        }
    }
    let t0 = log::now_ms();
    let name = accounts::new_name();
    let mut pw = accounts::new_password();
    let r = accounts::create_disabled(&name, &pw);
    let prepare_ms = log::now_ms() - t0;
    let mut b = lock();
    let approver = b.cfg.approver.clone();
    let Some(a) = find(&mut b, id) else {
        wipe(&mut pw);
        return json!({ "ok": false, "reason": "attempt gone" });
    };
    match r {
        Ok(sid) => {
            a.t.insert("prepared".into(), log::now_ms().into());
            a.t.insert("prepare_ms".into(), prepare_ms.into());
            blog("prepared", json!({ "attempt": id, "account": name, "sid": sid, "ms": prepare_ms, "disabled": true }));
            if !["checking", "requested", "ready"].contains(&a.state.as_str()) {
                // The prompt went away while the account was made: undo it.
                wipe(&mut pw);
                let st = a.state.clone();
                drop(b);
                let _ = accounts::delete(&name, Some(&sid));
                return json!({ "ok": false, "reason": format!("attempt became {st}") });
            }
            a.account = Some(Acct { name, sid, password: Some(pw) });
            let text = if automatic {
                "Allowed by IT policy. Choose Yes to continue.".to_string()
            } else {
                format!("Approved by {approver}. Choose Yes to continue.")
            };
            bump(a, "approved", &text);
            json!({ "ok": true, "attempt": id })
        }
        Err(e) => {
            wipe(&mut pw);
            blog("prepare_failed", json!({ "attempt": id, "error": e }));
            bump(a, "failed", "Admin Access could not prepare access. Choose No.");
            json!({ "ok": false, "reason": e })
        }
    }
}

fn status(msg: &Value, v: &verify::Verdict) -> Value {
    let since = msg["since"].as_u64().unwrap_or(0);
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut b = lock();
    let i = match bound(&mut b, msg, v) {
        Ok(i) => i,
        Err(e) => return json!({ "ok": false, "state": "voided", "reason": e }),
    };
    let id = b.attempts[i].id.clone();
    loop {
        let Some(a) = b.attempts.iter().find(|a| a.id == id) else {
            return json!({ "ok": false, "state": "voided", "reason": "attempt gone" });
        };
        if a.version != since || Instant::now() >= deadline {
            return json!({ "ok": true, "state": a.state, "text": a.text, "version": a.version });
        }
        let left = deadline.saturating_duration_since(Instant::now());
        b = global().1.wait_timeout(b, left).map(|(g, _)| g).unwrap_or_else(|p| p.into_inner().0);
    }
}

fn submit(msg: &Value, v: &verify::Verdict) -> Value {
    let mut b = lock();
    let i = match bound(&mut b, msg, v) {
        Ok(i) => i,
        Err(e) => return json!({ "ok": false, "reason": e }),
    };
    let cfg = b.cfg.clone();
    let a = &mut b.attempts[i];
    if a.state != "ready" {
        return json!({ "ok": false, "reason": format!("attempt is {}", a.state), "state": a.state, "text": a.text, "version": a.version });
    }
    a.t.insert("submitted".into(), log::now_ms().into());
    bump(a, "requested", "Sent to IT. Waiting for an answer.");
    let (id, state, text, version) = (a.id.clone(), a.state.clone(), a.text.clone(), a.version);
    drop(b);
    if let Some(d) = cfg.approve_delay_ms {
        let id = id.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(d));
            approve(&id, false);
        });
    }
    for (off, line) in cfg.script.clone() {
        let id = id.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(off));
            let mut b = lock();
            if let Some(a) = find(&mut b, &id) {
                if a.state == "requested" {
                    bump(a, "requested", &line);
                }
            }
        });
    }
    {
        let id = id.clone();
        let wait_s = cfg.wait_s;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(wait_s));
            let mut b = lock();
            if let Some(a) = find(&mut b, &id) {
                if a.state == "requested" {
                    a.t.insert("wait_budget".into(), log::now_ms().into());
                    bump(a, "requested", "Your request is still with IT. You can choose No: IT's answer will be kept for your next try.");
                }
            }
        });
    }
    json!({ "ok": true, "state": state, "text": text, "version": version })
}

fn release(msg: &Value, v: &verify::Verdict) -> Value {
    let probe = msg["probe"] == true;
    let mut b = lock();
    let cfg_watch = Watch { watch_s: b.cfg.watch_s, auth_s: b.cfg.auth_s, quiet_s: b.cfg.quiet_s, close_at: b.cfg.close_at.clone(), close_how: b.cfg.close_how.clone() };
    let fault = b.cfg.release_fault.clone();
    let req = json!({ "t": log::now_ms(), "pid": v.pid, "trusted": v.trusted, "probe": probe, "serialization": msg["serialization"] });
    let refuse = |b: &mut Broker, reason: String| {
        let id = msg["attempt"].as_str().unwrap_or("");
        if let Some(a) = find(b, id) {
            let mut r = req.clone();
            r["refused"] = reason.clone().into();
            a.release_requests.push(r);
        }
        blog("release_refused", json!({ "attempt": id, "reason": reason, "probe": probe, "client_pid": v.pid, "verified_facts": v.facts }));
        json!({ "ok": false, "reason": reason, "text": "IT did not release access for this prompt." })
    };
    let i = match bound(&mut b, msg, v) {
        Ok(i) => i,
        Err(e) => return refuse(&mut b, e),
    };
    // SAFETY: the attempt's process handle.
    if unsafe { WaitForSingleObject(b.attempts[i].process.0, 0) } != WAIT_TIMEOUT {
        return refuse(&mut b, "host process has exited".into());
    }
    let a = &b.attempts[i];
    if a.state != "approved" {
        let r = format!("attempt is {}, not approved", a.state);
        return refuse(&mut b, r);
    }
    if a.releases > 0 {
        return refuse(&mut b, "already released once (one approval, one release)".into());
    }
    let (now_user, st) = lsa::session_state(a.session);
    if st != Some(0) || now_user != a.user_at_hello {
        let r = format!("session changed (state {st:?}, user {now_user:?})");
        return refuse(&mut b, r);
    }
    let Some(acct) = a.account.as_ref() else {
        return refuse(&mut b, "no account prepared".into());
    };
    if acct.password.is_none() {
        return refuse(&mut b, "credential already handed out".into());
    }
    // Journal before anything leaves the broker.
    let name = acct.name.clone();
    let sid = acct.sid.clone();
    blog("released", json!({ "attempt": a.id, "account": name, "client_pid": v.pid, "verified_facts": v.facts, "lab_fault": fault }));
    if fault != "disabled" {
        if let Err(e) = accounts::enable(&name) {
            return refuse(&mut b, format!("could not enable the account: {e}"));
        }
    }
    let a = &mut b.attempts[i];
    let mut password = a.account.as_mut().and_then(|x| x.password.take()).unwrap_or_default();
    if fault == "wrong_password" {
        // Lab fault: the real password is dropped and a different one is released.
        wipe(&mut password);
        password = accounts::new_password();
    }
    if fault != "none" {
        a.t.insert("lab_fault".into(), fault.clone().into());
    }
    a.releases += 1;
    a.t.insert("released".into(), log::now_ms().into());
    let mut r = req.clone();
    r["released"] = true.into();
    a.release_requests.push(r);
    let id = a.id.clone();
    bump(a, "released", "Approved. Windows is signing in the temporary administrator.");
    drop(b);
    {
        let (name, sid, id) = (name.clone(), sid.clone(), id.clone());
        std::thread::spawn(move || signin_watch(id, name, sid, cfg_watch));
    }
    let reply = json!({ "ok": true, "user": name, "domain": std::env::var("COMPUTERNAME").unwrap_or_default(), "password": password });
    wipe(&mut password);
    reply
}

fn record(ev: &str, msg: &Value, v: &verify::Verdict) -> Value {
    let mut b = lock();
    let i = match bound(&mut b, msg, v) {
        Ok(i) => i,
        Err(e) => {
            blog("record_refused", json!({ "event": ev, "attempt": msg["attempt"], "reason": e }));
            return json!({ "ok": false, "reason": e });
        }
    };
    let mut m = msg.clone();
    if let Some(o) = m.as_object_mut() {
        o.remove("nonce");
        o.insert("t".into(), log::now_ms().into());
    }
    let a = &mut b.attempts[i];
    blog(ev, json!({ "attempt": a.id, "msg": m }));
    match ev {
        "ack" => {
            a.acks.push(m.clone());
            if msg["outcome"] == "dropped" {
                if let Some(acct) = a.account.as_ref() {
                    let name = acct.name.clone();
                    let _ = accounts::close_credential(&name);
                    a.t.insert("credential_closed".into(), log::now_ms().into());
                }
            }
        }
        "result" => a.results.push(m),
        _ => {}
    }
    json!({ "ok": true })
}

/// What the watch after a release does (from the configuration at release time).
struct Watch {
    watch_s: u64,
    auth_s: u64,
    quiet_s: u64,
    close_at: String,
    close_how: String,
}

/// After release: the account's logon sessions and processes, with the time each was first seen; closes the
/// credential per `close_at` and `close_how`; and tracks the work: it has ended once the account has had no process
/// for `quiet_s` after having had one. A sign-in with no process ever seen is reported as `no_process` (completion
/// unknown: the work may run under another identity, such as the Windows Installer service), never as ended.
fn signin_watch(id: String, name: String, sid: String, w: Watch) {
    let start = log::now_ms();
    let mut cache = lsa::ProcCache::default();
    let mut sessions: Vec<Value> = Vec::new();
    let mut procs: Vec<Value> = Vec::new();
    let mut closed: Option<(f64, String)> = None;
    let mut sweeps = 0u64;
    let mut last_alive: Option<f64> = None;
    let mut quiet_since: Option<f64> = None;
    let mut work_ended: Option<f64> = None;
    let mut max_alive = 0usize;
    while log::now_ms() - start < (w.watch_s * 1000) as f64 {
        sweeps += 1;
        let now = log::now_ms();
        for s in lsa::logon_sessions(&sid) {
            if !sessions.iter().any(|x| x["logon_id"] == s["logon_id"]) {
                let mut s = s;
                s["seen_ms"] = now.into();
                s["after_release_ms"] = (now - start).into();
                sessions.push(s);
            }
        }
        let alive = cache.of(&sid);
        max_alive = max_alive.max(alive.len());
        for (pid, ppid, exe) in &alive {
            if !procs.iter().any(|x| x["pid"] == *pid) {
                let mut p = facts::process_facts(*pid).unwrap_or_else(|| json!({ "pid": pid }));
                p["exe"] = exe.clone().into();
                p["parent_pid"] = (*ppid).into();
                p["parent"] = facts::all_processes().into_iter().find(|(x, _, _)| x == ppid).map(|(_, _, n)| n).into();
                p["seen_ms"] = now.into();
                p["after_release_ms"] = (now - start).into();
                procs.push(p);
            }
        }
        if !alive.is_empty() {
            last_alive = Some(now);
            quiet_since = None;
        } else if !procs.is_empty() && work_ended.is_none() {
            let q = *quiet_since.get_or_insert(now);
            if now - q >= (w.quiet_s * 1000) as f64 {
                work_ended = Some(q);
                blog("work_ended", json!({ "attempt": id, "after_release_ms": q - start, "processes_seen": procs.len() }));
            }
        }
        if closed.is_none() {
            let late = now - start > (w.auth_s * 1000) as f64;
            let why = match w.close_at.as_str() {
                "sign_in" if !sessions.is_empty() => Some("sign_in"),
                "first_process" if !procs.is_empty() => Some("first_process"),
                "first_process" if late && !sessions.is_empty() => Some("auth_s_without_process"),
                "never" => None,
                _ if late && sessions.is_empty() && procs.is_empty() => Some("credential_unused"),
                _ => None,
            };
            if let Some(why) = why {
                let (pw, dis) = match w.close_how.as_str() {
                    "disable" => (false, true),
                    "password" => (true, false),
                    _ => (true, true),
                };
                let r = accounts::close_with(&name, pw, dis);
                closed = Some((log::now_ms(), format!("{why}: {r:?}")));
                blog("credential_closed", json!({ "attempt": id, "why": why, "how": w.close_how, "after_release_ms": log::now_ms() - start, "sessions_seen": sessions.len(), "processes_seen": procs.len(), "result": format!("{r:?}") }));
            }
        }
        if closed.is_some() && work_ended.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let still: Vec<u32> = procs
        .iter()
        .filter_map(|p| p["pid"].as_u64().map(|x| x as u32))
        .filter(|pid| facts::process_user_sid(*pid).as_deref() == Some(sid.as_str()))
        .collect();
    let work_state = if work_ended.is_some() {
        "ended"
    } else if !still.is_empty() || quiet_since.is_none() && !procs.is_empty() {
        "running"
    } else if !procs.is_empty() {
        "ending"
    } else if !sessions.is_empty() {
        "no_process"
    } else {
        "no_sign_in"
    };
    let summary = json!({
        "release_ms": start, "sessions": sessions, "processes": procs, "still_running": still, "sweeps": sweeps,
        "credential_closed": closed.as_ref().map(|(t, w)| json!({ "ms": t, "after_release_ms": t - start, "why": w })),
        "work": { "state": work_state, "ended_ms": work_ended, "last_alive_ms": last_alive, "max_alive": max_alive, "quiet_s": w.quiet_s },
    });
    blog("signin", json!({ "attempt": id, "account": name, "summary": summary }));
    let mut b = lock();
    if let Some(a) = find(&mut b, &id) {
        if let Some((t, _)) = &closed {
            a.t.insert("credential_closed".into(), (*t).into());
        }
        if let Some(t) = work_ended {
            a.t.insert("work_ended".into(), t.into());
        }
        a.signin = summary;
    }
}

fn ctl(m: Value) -> Value {
    match m["cmd"].as_str().unwrap_or("") {
        "ping" => json!({ "ok": true, "server": facts::this_process() }),
        "config" => {
            let mut b = lock();
            if let Some(set) = m.get("set") {
                b.cfg.merge(set);
                blog("config", json!({ "cfg": b.cfg.to_json() }));
            }
            json!({ "ok": true, "cfg": b.cfg.to_json() })
        }
        "list" => {
            let b = lock();
            json!({ "ok": true, "attempts": b.attempts.iter().map(|a| a.summary()).collect::<Vec<_>>() })
        }
        "get" => {
            let b = lock();
            let id = m["attempt"].as_str().unwrap_or("");
            let a = if id == "latest" { b.attempts.last() } else { b.attempts.iter().find(|a| a.id == id) };
            a.map(|a| json!({ "ok": true, "attempt": a.full() })).unwrap_or_else(|| json!({ "ok": false }))
        }
        "approve" => {
            let id = {
                let b = lock();
                let id = m["attempt"].as_str().unwrap_or("latest");
                if id == "latest" { b.attempts.last().map(|a| a.id.clone()) } else { Some(id.to_string()) }
            };
            match id {
                Some(id) => approve(&id, false),
                None => json!({ "ok": false, "reason": "no attempt" }),
            }
        }
        "deny" | "text" => {
            let mut b = lock();
            let id = m["attempt"].as_str().unwrap_or("latest").to_string();
            let a = if id == "latest" { b.attempts.last_mut() } else { find(&mut b, &id) };
            match a {
                Some(a) if m["cmd"] == "deny" => {
                    bump(a, "denied", "IT did not approve this request.");
                    json!({ "ok": true })
                }
                Some(a) => {
                    let (st, t) = (a.state.clone(), m["text"].as_str().unwrap_or("").to_string());
                    bump(a, &st, &t);
                    json!({ "ok": true, "version": a.version })
                }
                None => json!({ "ok": false }),
            }
        }
        "cleanup" => {
            let names = accounts::list();
            let out: Vec<Value> = names.iter().map(|n| accounts::delete(n, None).unwrap_or_else(|e| json!({ "name": n, "error": e }))).collect();
            blog("cleanup", json!({ "deleted": out }));
            json!({ "ok": true, "deleted": out })
        }
        "accounts" => json!({ "ok": true, "accounts": accounts::list() }),
        "reset" => {
            lock().attempts.clear();
            json!({ "ok": true })
        }
        _ => json!({ "ok": false, "reason": "unknown cmd" }),
    }
}
