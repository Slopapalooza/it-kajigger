//! Moving to the server's new address (docs/agent-protocol.md section 2.5).
//!
//! While the server's address is https and the agent uses another one, the server sends `server_address`. The
//! agent checks the new address first: `GET /agent/v1/whoami` there must answer for this device, over a TLS
//! connection this machine trusts. Only then does it save the address, keep the old one as `previous_server`, and
//! reconnect. When no session at the new address is welcomed within a few attempts (or the server there does not
//! know the device), the agent goes back to the previous address and tries the new one again later.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use kajigger_common::protocol::{Event, EventKind, Severity};
use serde::Deserialize;
use serde_json::json;

use crate::config::ServerUrl;
use crate::core::Core;

/// How long an address that failed its check is not checked again (the server repeats the offer every 15 minutes).
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
/// How long an address the agent had to go back from is left alone.
const RETRY_AFTER_REVERT: Duration = Duration::from_secs(24 * 60 * 60);
/// How often the same failure is reported to the server.
const REPORT_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// Different addresses the agent checks in a day. The server only ever offers its own address, so more than this
/// means something else is sending offers (the device key goes to each address checked).
const TARGETS_PER_DAY: usize = 3;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// Sessions at the new address that may fail before the agent goes back...
const FALLBACK_AFTER: u32 = 3;
/// ...and how long it must have been failing: a server restart right after the move is no reason to go back.
const FALLBACK_WINDOW: Duration = Duration::from_secs(10 * 60);
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);

/// What the agent remembers about moves while it runs. The addresses checked in the last day are also kept on disk
/// (B-20): a restart of the service must not give whoever sends offers three more addresses to send the device key to.
#[derive(Default)]
pub struct Relocation {
    state: Mutex<State>,
    file: Option<std::path::PathBuf>,
}

#[derive(Default)]
struct State {
    busy: bool,
    /// Addresses that failed, and until when they are left alone.
    not_before: HashMap<String, Instant>,
    /// When a failure for an address was last reported.
    reported: HashMap<String, Instant>,
    /// Addresses checked in the last day, and until when each counts (first checked + a day).
    checked: HashMap<String, Instant>,
    /// Failed sessions at the new address since the move, and when the first of them failed.
    failures: u32,
    first_failure: Option<Instant>,
}

impl Relocation {
    /// With the addresses checked in the last day read from `file` (wall-clock times of the first check).
    pub fn load(file: std::path::PathBuf) -> Relocation {
        let stored: HashMap<String, u64> = std::fs::read(&file)
            .ok()
            .filter(|b| b.len() <= 64 * 1024)
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut state = State::default();
        let now = Instant::now();
        let wall = unix_now();
        for (url, at) in stored.into_iter().take(64) {
            // A time ahead of the clock counts for a whole day from now.
            let age = Duration::from_secs(wall.saturating_sub(at));
            if age < DAY {
                state.checked.insert(url, now + (DAY - age));
            }
        }
        Relocation {
            state: Mutex::new(state),
            file: Some(file),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `url` may be checked now; records it (on disk too) when it may.
    fn may_check(&self, url: &str) -> bool {
        let mut s = self.lock();
        let had = s.checked.len();
        if !s.may_check(url) {
            return false;
        }
        if s.checked.len() != had {
            if let Some(file) = &self.file {
                let now = Instant::now();
                let wall = unix_now();
                let stored: HashMap<&String, u64> = s
                    .checked
                    .iter()
                    .map(|(u, until)| (u, wall.saturating_sub((DAY.saturating_sub(until.saturating_duration_since(now))).as_secs())))
                    .collect();
                if let Err(e) = kajigger_common::files::write_json_atomic(file, &stored) {
                    log::warn!(target: "session", "could not store the addresses checked today: {e}");
                }
            }
        }
        true
    }

    fn should_report(&self, url: &str) -> bool {
        let mut s = self.lock();
        let due = s.reported.get(url).is_none_or(|t| t.elapsed() >= REPORT_EVERY);
        if due {
            s.reported.insert(url.to_string(), Instant::now());
        }
        due
    }
}

impl State {
    fn reset_failures(&mut self) {
        self.failures = 0;
        self.first_failure = None;
    }

    /// Forgets what has expired, so the maps stay as small as the number of addresses checked in a day.
    fn prune(&mut self) {
        let now = Instant::now();
        self.not_before.retain(|_, t| now < *t);
        self.reported.retain(|_, t| t.elapsed() < REPORT_EVERY);
        self.checked.retain(|_, until| now < *until);
    }

    /// Whether `url` may be checked now; records it when it may.
    fn may_check(&mut self, url: &str) -> bool {
        self.prune();
        if self.busy || self.not_before.contains_key(url) {
            return false;
        }
        if !self.checked.contains_key(url) {
            if self.checked.len() >= TARGETS_PER_DAY {
                log::warn!(target: "session", "not checking {url}: {TARGETS_PER_DAY} other addresses were offered today");
                return false;
            }
            self.checked.insert(url.to_string(), Instant::now() + DAY);
        }
        self.busy = true;
        true
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Deserialize)]
struct Whoami {
    device_id: i64,
}

/// Handles `server_address`. Runs as its own task: the check may take up to half a minute.
pub async fn handle(core: Arc<Core>, url: String) {
    let config = core.config();
    let current = config.server.clone();
    let target = match ServerUrl::parse(&url) {
        Ok(t) => t,
        Err(e) => {
            log::warn!(target: "session", "the server sent an address that is not usable: {e:#}");
            return;
        }
    };
    // Never from https to plain http, never to a path (the server sends only scheme, host and port), and nothing to
    // do when nothing changes.
    if !target.is_tls() || !target.is_origin() || target == current {
        return;
    }
    // A move waits until the last one is settled.
    if config.previous_server.is_some() {
        return;
    }
    // Lockdown lets the agent reach only the address it uses; the move waits until the isolation ends (the server
    // repeats the offer).
    if core.isolation_actual() {
        log::info!(target: "session", "the server's address is now {}; the agent moves once network isolation ends", target.as_str());
        if core.relocation.should_report(&format!("isolated {}", target.as_str())) {
            core.emit_event(Event::other(
                EventKind::ServerAddress,
                Severity::Info,
                format!(
                    "The agent moves to {} once network isolation ends; until then it keeps using {}.",
                    target.as_str(),
                    current.as_str()
                ),
                json!({"state": "waiting", "from": current.as_str(), "to": target.as_str()}),
            ));
        }
        return;
    }
    if !core.relocation.may_check(target.as_str()) {
        return;
    }
    let result = check(&core, &target).await;
    core.relocation.lock().busy = false;
    match result {
        Ok(()) => {
            // Settled again under the lock: another message may have arrived meanwhile.
            let mut moved = false;
            core.update_config(|c| {
                if c.server == current && c.previous_server.is_none() {
                    c.previous_server = Some(c.server.clone());
                    c.server = target.clone();
                    moved = true;
                }
            });
            if !moved {
                return;
            }
            core.relocation.lock().reset_failures();
            log::info!(target: "session", "moving to the server's new address {} (from {})", target.as_str(), current.as_str());
            core.emit_event(Event::other(
                EventKind::ServerAddress,
                Severity::Info,
                format!("The agent moved to {} (from {}).", target.as_str(), current.as_str()),
                json!({"state": "moved", "from": current.as_str(), "to": target.as_str()}),
            ));
            core.reconnect.notify_one();
        }
        Err(e) => {
            core.relocation
                .lock()
                .not_before
                .insert(target.as_str().to_string(), Instant::now() + RETRY_AFTER);
            log::warn!(
                target: "session",
                "the server's new address {} cannot be used yet: {e:#}; the agent stays on {}",
                target.as_str(),
                current.as_str()
            );
            if core.relocation.should_report(target.as_str()) {
                core.emit_event(Event::other(
                    EventKind::ServerAddress,
                    Severity::Warning,
                    format!(
                        "The agent cannot use the server's new address {}: {e:#}. It keeps using {} and tries again later.",
                        target.as_str(),
                        current.as_str()
                    ),
                    json!({"state": "failed", "from": current.as_str(), "to": target.as_str(), "error": format!("{e:#}")}),
                ));
            }
        }
    }
}

/// Asks the new address who this device is. Redirects are not followed (the shared HTTP client refuses them).
async fn check(core: &Core, target: &ServerUrl) -> Result<()> {
    let config = core.config();
    let key = config.device_key.clone().context("the agent has no device key")?;
    let request = core
        .http
        .get(target.agent_endpoint("/whoami"))
        .bearer_auth(key.expose())
        .send();
    let response = tokio::time::timeout(CHECK_TIMEOUT, request)
        .await
        .map_err(|_| anyhow!("no answer within {} seconds", CHECK_TIMEOUT.as_secs()))?
        .map_err(|e| anyhow!("could not connect: {}", cause(&e)))?;
    let status = response.status();
    if !status.is_success() {
        bail!("the server there answered {status}");
    }
    let body = crate::net::read_body_limited(response, 4096).await?;
    let who: Whoami = serde_json::from_slice(&body).context("the answer there is not from IT-Kajigger")?;
    if Some(who.device_id) != config.device_id {
        bail!("the server there does not know this device");
    }
    Ok(())
}

/// The innermost cause of a request error (for example "invalid peer certificate: UnknownIssuer").
fn cause(e: &(dyn std::error::Error + 'static)) -> String {
    let mut last: &dyn std::error::Error = e;
    while let Some(next) = last.source() {
        last = next;
    }
    last.to_string()
}

/// A session at `connected_to` was welcomed: a move to it is complete.
pub fn session_welcomed(core: &Core, connected_to: &ServerUrl) {
    let config = core.config();
    if config.previous_server.is_some() && config.server == *connected_to {
        core.update_config(|c| c.previous_server = None);
        core.relocation.lock().reset_failures();
        log::info!(target: "session", "the move to {} is complete", connected_to.as_str());
    }
}

/// A session at `connected_to` failed. Right after a move, a few failures over ten minutes (or one `unknown_device`,
/// with `now`) send the agent back to the address it came from. Returns true when it went back.
pub fn session_failed(core: &Core, connected_to: &ServerUrl, reason: &str, now: bool) -> bool {
    let config = core.config();
    let Some(previous) = config.previous_server.clone() else {
        return false;
    };
    if config.server != *connected_to {
        return false;
    }
    {
        let mut s = core.relocation.lock();
        s.failures += 1;
        let since = *s.first_failure.get_or_insert_with(Instant::now);
        if !now && (s.failures < FALLBACK_AFTER || since.elapsed() < FALLBACK_WINDOW) {
            return false;
        }
        s.reset_failures();
        s.not_before
            .insert(connected_to.as_str().to_string(), Instant::now() + RETRY_AFTER_REVERT);
    }
    core.update_config(|c| {
        c.server = previous.clone();
        c.previous_server = None;
    });
    log::warn!(
        target: "session",
        "the new address {} did not work ({reason}); the agent went back to {}",
        connected_to.as_str(),
        previous.as_str()
    );
    core.emit_event(Event::other(
        EventKind::ServerAddress,
        Severity::Warning,
        format!(
            "The agent went back to {} because the new address {} did not work: {reason}.",
            previous.as_str(),
            connected_to.as_str()
        ),
        json!({"state": "reverted", "from": connected_to.as_str(), "to": previous.as_str(), "error": reason}),
    ));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Secret;
    use crate::core::testing;
    use kajigger_common::protocol::AgentMessage;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn url(s: &str) -> ServerUrl {
        ServerUrl::parse(s).expect("url")
    }

    fn enrolled(server: &str) -> Arc<Core> {
        let core = testing::core(true);
        core.update_config(|c| {
            c.server = url(server);
            c.device_id = Some(42);
            c.device_key = Some(Secret::new(format!("kjd_42_{}", "k".repeat(43))));
        });
        core
    }

    /// The `server_address` events waiting in the outbox, as (state, message).
    fn events(core: &Core) -> Vec<(String, String)> {
        core.outbox
            .pending(100)
            .into_iter()
            .filter_map(|(_, m)| match m {
                AgentMessage::Event(e) if e.kind == EventKind::ServerAddress => {
                    Some((e.data["state"].as_str().unwrap_or_default().to_string(), e.message))
                }
                _ => None,
            })
            .collect()
    }

    /// Answers one HTTP request with `status` and `body`, and returns the request it read.
    async fn answer_once(status: &'static str, body: &'static str) -> (u16, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.expect("read");
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.expect("write");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        (port, task)
    }

    #[tokio::test]
    async fn the_check_asks_the_new_address_who_this_device_is() {
        let core = enrolled("http://127.0.0.1:1");
        let (port, request) = answer_once("200 OK", r#"{"device_id":42}"#).await;
        check(&core, &url(&format!("http://127.0.0.1:{port}")))
            .await
            .expect("this device");
        let request = request.await.expect("join");
        assert!(request.starts_with("GET /agent/v1/whoami "), "{request}");
        assert!(
            request.contains(&format!("authorization: Bearer kjd_42_{}", "k".repeat(43))),
            "{request}"
        );

        let (port, _) = answer_once("200 OK", r#"{"device_id":7}"#).await;
        let e = check(&core, &url(&format!("http://127.0.0.1:{port}")))
            .await
            .expect_err("another device");
        assert!(e.to_string().contains("does not know this device"), "{e:#}");

        let (port, _) = answer_once("401 Unauthorized", r#"{"code":"unknown_device"}"#).await;
        let e = check(&core, &url(&format!("http://127.0.0.1:{port}")))
            .await
            .expect_err("unknown");
        assert!(e.to_string().contains("401"), "{e:#}");

        let (port, _) = answer_once("200 OK", "<html>a web page</html>").await;
        let e = check(&core, &url(&format!("http://127.0.0.1:{port}")))
            .await
            .expect_err("not ours");
        assert!(e.to_string().contains("not from IT-Kajigger"), "{e:#}");

        let (port, _) = answer_once("302 Found", "").await;
        let e = check(&core, &url(&format!("http://127.0.0.1:{port}")))
            .await
            .expect_err("redirects are not followed");
        assert!(e.to_string().contains("302"), "{e:#}");
        testing::cleanup(&core);
    }

    #[tokio::test]
    async fn plain_http_a_path_the_same_address_and_an_unsettled_move_change_nothing() {
        let core = enrolled("http://rmm.example.com:8080");
        handle(core.clone(), "http://other.example.com".into()).await;
        handle(core.clone(), "http://rmm.example.com:8080/".into()).await;
        handle(core.clone(), "https://rmm.example.com/somewhere".into()).await;
        handle(core.clone(), "not a url".into()).await;
        assert_eq!(core.config().server.as_str(), "http://rmm.example.com:8080");
        assert!(core.config().previous_server.is_none());
        assert!(events(&core).is_empty());

        // While a move is unsettled, another one waits.
        core.update_config(|c| c.previous_server = Some(url("http://old.example.com")));
        handle(core.clone(), "https://rmm.example.com".into()).await;
        assert_eq!(core.config().server.as_str(), "http://rmm.example.com:8080");
        testing::cleanup(&core);
    }

    #[tokio::test]
    async fn an_address_that_fails_its_check_is_reported_once_and_not_used() {
        let core = enrolled("http://127.0.0.1:1");
        // Nothing listens on port 1 of this machine: the check cannot connect.
        handle(core.clone(), "https://127.0.0.1:1".into()).await;
        assert_eq!(core.config().server.as_str(), "http://127.0.0.1:1");
        assert!(core.config().previous_server.is_none());
        let reported = events(&core);
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert_eq!(reported[0].0, "failed");
        assert!(
            reported[0].1.contains("keeps using http://127.0.0.1:1"),
            "{}",
            reported[0].1
        );
        // The same address is left alone for a while, and not reported again.
        handle(core.clone(), "https://127.0.0.1:1".into()).await;
        assert_eq!(events(&core).len(), 1);
        testing::cleanup(&core);
    }

    #[test]
    fn a_move_that_does_not_work_goes_back_after_three_failed_sessions_over_ten_minutes() {
        let core = enrolled("https://rmm.example.com");
        core.update_config(|c| c.previous_server = Some(url("http://10.0.0.5:8080")));
        let new = url("https://rmm.example.com");
        // A session at the old address ending says nothing about the new one.
        assert!(!session_failed(&core, &url("http://10.0.0.5:8080"), "moving", false));
        assert!(!session_failed(&core, &new, "connection refused", false));
        assert!(!session_failed(&core, &new, "connection refused", false));
        // Three quick failures are a restart, not a broken address.
        assert!(!session_failed(&core, &new, "connection refused", false));
        assert_eq!(core.config().server.as_str(), "https://rmm.example.com");
        let Some(earlier) = Instant::now().checked_sub(FALLBACK_WINDOW) else {
            testing::cleanup(&core);
            return;
        };
        core.relocation.lock().first_failure = Some(earlier);
        assert!(session_failed(&core, &new, "connection refused", false));
        let config = core.config();
        assert_eq!(config.server.as_str(), "http://10.0.0.5:8080");
        assert!(config.previous_server.is_none());
        let reported = events(&core);
        assert_eq!(reported.last().map(|r| r.0.as_str()), Some("reverted"));
        // Saved: a restart keeps the old address.
        let stored = crate::config::AgentConfig::load(&core.paths)
            .expect("load")
            .expect("present");
        assert_eq!(stored.server.as_str(), "http://10.0.0.5:8080");
        assert!(stored.previous_server.is_none());
        testing::cleanup(&core);
    }

    #[test]
    fn an_unknown_device_at_the_new_address_goes_back_at_once_and_a_welcome_settles_the_move() {
        let core = enrolled("https://rmm.example.com");
        core.update_config(|c| c.previous_server = Some(url("http://10.0.0.5:8080")));
        let stored = crate::config::AgentConfig::load(&core.paths)
            .expect("load")
            .expect("present");
        assert_eq!(
            stored.previous_server.as_ref().map(ServerUrl::as_str),
            Some("http://10.0.0.5:8080")
        );
        assert!(session_failed(
            &core,
            &url("https://rmm.example.com"),
            "unknown device",
            true
        ));
        assert_eq!(core.config().server.as_str(), "http://10.0.0.5:8080");
        assert!(core.config().device_key.is_some(), "the key is kept");

        core.update_config(|c| {
            c.previous_server = Some(c.server.clone());
            c.server = url("https://rmm.example.com");
        });
        // A welcome from the old address (the session that was being left) settles nothing.
        session_welcomed(&core, &url("http://10.0.0.5:8080"));
        assert!(core.config().previous_server.is_some());
        session_welcomed(&core, &url("https://rmm.example.com"));
        assert!(core.config().previous_server.is_none());
        assert!(!session_failed(
            &core,
            &url("https://rmm.example.com"),
            "later trouble",
            true
        ));
        assert_eq!(core.config().server.as_str(), "https://rmm.example.com");
        testing::cleanup(&core);
    }

    #[test]
    fn only_a_few_different_addresses_are_checked_in_a_day() {
        let mut s = State::default();
        for i in 0..TARGETS_PER_DAY {
            let target = format!("https://a{i}.example.com");
            assert!(s.may_check(&target), "{target}");
            s.busy = false;
        }
        assert!(!s.may_check("https://another.example.com"));
        // One already checked today may be checked again once its pause is over.
        assert!(s.may_check("https://a0.example.com"));
        assert!(!s.may_check("https://a1.example.com"), "one check at a time");
        s.busy = false;
        s.not_before
            .insert("https://a1.example.com".into(), Instant::now() + RETRY_AFTER);
        assert!(!s.may_check("https://a1.example.com"));
    }

    /// B-20: the addresses checked today are still counted after a restart.
    #[test]
    fn the_daily_limit_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("kajigger-relocate-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("relocation-checks.json");
        let r = Relocation::load(file.clone());
        for i in 0..TARGETS_PER_DAY {
            assert!(r.may_check(&format!("https://a{i}.example.com")));
            r.lock().busy = false;
        }
        let again = Relocation::load(file.clone());
        assert!(!again.may_check("https://another.example.com"), "still three today");
        assert!(again.may_check("https://a0.example.com"));
        // A day later they no longer count.
        let old: HashMap<String, u64> = (0..TARGETS_PER_DAY)
            .map(|i| (format!("https://a{i}.example.com"), unix_now() - DAY.as_secs() - 1))
            .collect();
        std::fs::write(&file, serde_json::to_vec(&old).expect("json")).expect("write");
        assert!(Relocation::load(file).may_check("https://another.example.com"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_isolated_agent_waits_and_says_so_once() {
        let core = enrolled("http://rmm.example.com:8080");
        core.lockdown.pretend_isolated(true);
        handle(core.clone(), "https://rmm.example.com".into()).await;
        handle(core.clone(), "https://rmm.example.com".into()).await;
        assert_eq!(core.config().server.as_str(), "http://rmm.example.com:8080");
        let reported = events(&core);
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert_eq!(reported[0].0, "waiting");
        testing::cleanup(&core);
    }
}
