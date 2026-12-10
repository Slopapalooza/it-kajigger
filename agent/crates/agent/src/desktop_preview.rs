//! Desktop previews (protocol section 13).
//!
//! When the policy turns them on, the agent sends a small picture of the console session's screen every
//! `interval_minutes`, and one more whenever a technician asks for it. The service runs in session 0 and cannot see
//! anyone's screen, so it starts `itkj-tray.exe --desktop-preview` in the console session with the signed-in user's
//! token; the helper writes a JPEG to a pipe the service holds and exits. Nothing is written to disk and nothing is
//! queued: a preview taken while the agent is offline is dropped.
//!
//! No preview is taken when nobody is signed in at the console, the console session is disconnected (its user
//! moved to a remote session), the session is locked, or the sign-in screen or a UAC prompt is showing. The agent
//! reports which of these it found instead.

use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::Engine;
use futures_util::future::BoxFuture;
use kajigger_common::preview::{jpeg_size, MAX_BYTES};
use kajigger_common::protocol::{AgentMessage, DesktopPreview, DesktopPreviewRequest, PreviewStatus};
use kajigger_common::validate::clean_text;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::core::Core;

/// How long the helper may take.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(30);
/// Requests waiting to be answered; more than this are answered together anyway.
const MAX_PENDING_REQUESTS: usize = 8;
/// How often the loop looks again while the agent is not connected.
const OFFLINE_RECHECK: Duration = Duration::from_secs(15);

/// What one attempt found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub status: PreviewStatus,
    /// `DOMAIN\user` at the console, when known.
    pub user: String,
    /// The JPEG when `status` is `Ok`.
    pub jpeg: Vec<u8>,
    pub error: Option<String>,
}

impl Attempt {
    pub fn status(status: PreviewStatus, user: impl Into<String>) -> Attempt {
        Attempt {
            status,
            user: user.into(),
            jpeg: Vec::new(),
            error: None,
        }
    }
    pub fn failed(user: impl Into<String>, error: impl Into<String>) -> Attempt {
        Attempt {
            error: Some(error.into()),
            ..Attempt::status(PreviewStatus::Failed, user)
        }
    }
}

/// Takes one preview.
pub trait Capturer: Send + Sync {
    fn capture(&self) -> BoxFuture<'_, Attempt>;
}

/// The agent's preview state: how pictures are taken and the requests waiting for one.
pub struct Previews {
    capturer: RwLock<Arc<dyn Capturer>>,
    requests: Mutex<Vec<String>>,
    wake: Notify,
}

impl Previews {
    pub fn new(capturer: Arc<dyn Capturer>) -> Previews {
        Previews {
            capturer: RwLock::new(capturer),
            requests: Mutex::new(Vec::new()),
            wake: Notify::new(),
        }
    }

    /// The real machine.
    pub fn system() -> Previews {
        Previews::new(Arc::new(SystemCapturer))
    }

    /// Puts a different capturer in place (tests).
    #[cfg(test)]
    pub fn replace_capturer(&self, capturer: Arc<dyn Capturer>) {
        *self.capturer.write().unwrap_or_else(|e| e.into_inner()) = capturer;
    }

    async fn capture(&self) -> Attempt {
        let capturer = self.capturer.read().unwrap_or_else(|e| e.into_inner()).clone();
        capturer.capture().await
    }

    fn request(&self, id: String) {
        {
            let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            if requests.len() >= MAX_PENDING_REQUESTS {
                requests.remove(0);
            }
            requests.push(id);
        }
        self.wake.notify_one();
    }

    fn take_requests(&self) -> Vec<String> {
        std::mem::take(&mut *self.requests.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// `desktop_preview_request`: answered by the loop as soon as it wakes.
pub fn handle_request(core: &Arc<Core>, request: DesktopPreviewRequest) {
    let id = clean_text(&request.request_id, 100, false);
    core.previews.request(id);
}

/// Builds the `desktop_preview` frame for an attempt.
pub fn frame(attempt: Attempt, request_id: Option<String>, captured_at: String) -> DesktopPreview {
    let mut preview = DesktopPreview {
        request_id: request_id.filter(|id| !id.is_empty()),
        status: attempt.status,
        captured_at,
        user: clean_text(&attempt.user, 200, false),
        width: 0,
        height: 0,
        image: String::new(),
        error: attempt
            .error
            .map(|e| clean_text(&e, 300, false))
            .filter(|e| !e.is_empty()),
    };
    if attempt.status == PreviewStatus::Ok {
        match check_jpeg(&attempt.jpeg) {
            Ok((width, height)) => {
                preview.width = u32::from(width);
                preview.height = u32::from(height);
                preview.image = base64::engine::general_purpose::STANDARD.encode(&attempt.jpeg);
            }
            Err(e) => {
                preview.status = PreviewStatus::Failed;
                preview.error = Some(e);
            }
        }
    }
    preview
}

/// The helper's output must be a JPEG of a sensible size.
fn check_jpeg(bytes: &[u8]) -> Result<(u16, u16), String> {
    if bytes.is_empty() {
        return Err("the tray helper returned no picture (it may be older than the agent)".to_string());
    }
    if bytes.len() > MAX_BYTES {
        return Err("the picture is larger than 1 MiB".to_string());
    }
    jpeg_size(bytes).ok_or_else(|| "the tray helper returned something that is not a JPEG".to_string())
}

/// Takes a preview (or answers that previews are off) and sends it.
async fn send_one(core: &Core, request_id: Option<String>, enabled: bool) -> PreviewStatus {
    let attempt = if enabled {
        core.previews.capture().await
    } else {
        Attempt::status(PreviewStatus::Disabled, "")
    };
    let now = kajigger_common::timefmt::format_rfc3339(time::OffsetDateTime::now_utc());
    let preview = frame(attempt, request_id, now);
    let status = preview.status;
    if let Some(error) = &preview.error {
        log::debug!(target: "preview", "desktop preview: {error}");
    }
    core.send_volatile_wait(AgentMessage::DesktopPreview(preview)).await;
    status
}

/// When the next scheduled preview is due, given the last one.
pub fn next_due(last: Option<Instant>, interval: Duration, now: Instant) -> Duration {
    match last {
        None => Duration::ZERO,
        Some(at) => interval.saturating_sub(now.saturating_duration_since(at)),
    }
}

pub async fn run(core: Arc<Core>) {
    let mut last: Option<Instant> = None;
    let mut last_status: Option<PreviewStatus> = None;
    loop {
        let policy = core.policy().config.desktop_preview.clone();
        let ready = core.is_connected() && core.is_approved();
        let requests = core.previews.take_requests();
        if ready && !requests.is_empty() {
            // One picture answers every request that is waiting.
            let status = send_one(&core, requests.last().cloned(), policy.enabled).await;
            if policy.enabled {
                last = Some(Instant::now());
                note(&mut last_status, status);
            }
        } else if ready && policy.enabled && next_due(last, policy.interval(), Instant::now()).is_zero() {
            let status = send_one(&core, None, true).await;
            last = Some(Instant::now());
            note(&mut last_status, status);
        }
        if !policy.enabled {
            last = None;
            last_status = None;
        }

        let pause = if !ready {
            OFFLINE_RECHECK
        } else if policy.enabled {
            next_due(last, policy.interval(), Instant::now()).max(Duration::from_secs(1))
        } else {
            Duration::from_secs(3600)
        };
        tokio::select! {
            _ = tokio::time::sleep(pause) => {}
            _ = core.policy_changed.notified() => {}
            _ = core.previews.wake.notified() => {}
            _ = core.stop.canceled() => return,
        }
    }
}

/// Logs when what the previews find changes (not every five minutes).
fn note(last: &mut Option<PreviewStatus>, status: PreviewStatus) {
    if *last != Some(status) {
        log::info!(target: "preview", "desktop previews: {status:?}");
        *last = Some(status);
    }
}

// ---------------------------------------------------------------- the machine

struct SystemCapturer;

impl Capturer for SystemCapturer {
    fn capture(&self) -> BoxFuture<'_, Attempt> {
        Box::pin(system_capture())
    }
}

#[cfg(windows)]
async fn system_capture() -> Attempt {
    use crate::platform::win;
    use crate::proc::{Command, RunAs};
    use kajigger_common::preview::{exit, TRAY_PREVIEW_ARG};

    let Ok(console) = tokio::task::spawn_blocking(|| {
        win::console_user_session().map(|session| {
            let locked = win::session_locked(session.id);
            (session, locked)
        })
    })
    .await
    else {
        return Attempt::failed("", "the console session could not be read");
    };
    let Some((session, locked)) = console else {
        return Attempt::status(PreviewStatus::NoUser, "");
    };
    if locked == Some(true) {
        return Attempt::status(PreviewStatus::Locked, session.user);
    }
    let helper = match std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(kajigger_common::paths::TRAY_EXE)))
    {
        Some(p) if p.is_file() => p,
        _ => {
            return Attempt::failed(
                session.user,
                "the tray helper (itkj-tray.exe) is not installed next to the agent",
            )
        }
    };
    // As LocalSystem the helper runs as the user in the console session. A development agent started by hand
    // runs it as itself, in its own session.
    let run_as = if crate::platform::is_system() {
        RunAs::SessionUser(session.id)
    } else {
        RunAs::Agent
    };
    let command = Command::new(helper).arg(TRAY_PREVIEW_ARG).run_as(run_as);
    let output = match crate::proc::capture(command, CAPTURE_TIMEOUT, MAX_BYTES + 1).await {
        Ok(o) => o,
        Err(e) if e.to_string() == kajigger_common::protocol::NO_USER_SIGNED_IN => {
            return Attempt::status(PreviewStatus::NoUser, "");
        }
        Err(e) => return Attempt::failed(session.user, format!("the tray helper could not be started: {e}")),
    };
    let reason = || {
        let text = output.stderr_text();
        let text = text.trim();
        if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        }
    };
    match output.exit_code {
        Some(exit::OK) => Attempt {
            status: PreviewStatus::Ok,
            user: session.user,
            jpeg: output.stdout,
            error: None,
        },
        Some(exit::LOCKED) => Attempt::status(PreviewStatus::Locked, session.user),
        Some(code) => Attempt::failed(
            session.user,
            reason().unwrap_or_else(|| format!("the tray helper ended with exit code {code}")),
        ),
        None => Attempt::failed(session.user, "the tray helper did not finish within 30 seconds"),
    }
}

#[cfg(not(windows))]
async fn system_capture() -> Attempt {
    Attempt::failed("", crate::platform::UNSUPPORTED)
}

#[cfg(test)]
pub mod fake {
    use super::*;

    /// Hands out prepared attempts in order (the last one repeats) and counts the calls.
    pub struct Scripted {
        pub attempts: Mutex<Vec<Attempt>>,
        pub calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Capturer for Scripted {
        fn capture(&self) -> BoxFuture<'_, Attempt> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
            let next = if attempts.len() > 1 {
                attempts.remove(0)
            } else {
                attempts
                    .first()
                    .cloned()
                    .unwrap_or_else(|| Attempt::status(PreviewStatus::NoUser, ""))
            };
            Box::pin(async move { next })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny but complete JPEG header (the frame is all that is checked).
    fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08];
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1, 0xFF, 0xD9]);
        out
    }

    #[test]
    fn a_picture_becomes_base64_with_its_size() {
        let attempt = Attempt {
            status: PreviewStatus::Ok,
            user: "CORP\\jo".into(),
            jpeg: jpeg(1280, 720),
            error: None,
        };
        let f = frame(attempt, Some("r1".into()), "2026-12-01T10:00:00Z".into());
        assert_eq!(f.status, PreviewStatus::Ok);
        assert_eq!((f.width, f.height), (1280, 720));
        assert_eq!(f.request_id.as_deref(), Some("r1"));
        assert_eq!(f.user, "CORP\\jo");
        let back = base64::engine::general_purpose::STANDARD
            .decode(&f.image)
            .expect("base64");
        assert_eq!(back, jpeg(1280, 720));
    }

    #[test]
    fn bad_output_from_the_helper_is_a_failure_without_an_image() {
        for (bytes, words) in [
            (Vec::new(), "no picture"),
            (b"\x89PNG\r\n\x1a\nxxxx".to_vec(), "not a JPEG"),
            (vec![0u8; MAX_BYTES + 1], "larger than 1 MiB"),
        ] {
            let attempt = Attempt {
                status: PreviewStatus::Ok,
                user: String::new(),
                jpeg: bytes,
                error: None,
            };
            let f = frame(attempt, None, "t".into());
            assert_eq!(f.status, PreviewStatus::Failed);
            assert!(f.image.is_empty());
            assert!(f.error.as_deref().unwrap_or_default().contains(words), "{words}");
        }
    }

    #[test]
    fn statuses_carry_no_image_and_clean_text() {
        let f = frame(
            Attempt::failed("CORP\\jo\r\n", "helper\u{1b}[31m broke\nbadly"),
            Some(String::new()),
            "t".into(),
        );
        assert_eq!(f.status, PreviewStatus::Failed);
        assert!(f.request_id.is_none(), "an empty request id is left out");
        assert_eq!(f.user, "CORP\\jo");
        assert!(!f.error.as_deref().unwrap().contains('\n'));
        let f = frame(Attempt::status(PreviewStatus::Locked, "CORP\\jo"), None, "t".into());
        assert_eq!(f.status, PreviewStatus::Locked);
        assert!(f.image.is_empty() && f.error.is_none());
    }

    #[test]
    fn scheduling() {
        let now = Instant::now();
        let five = Duration::from_secs(300);
        assert_eq!(next_due(None, five, now), Duration::ZERO, "right away the first time");
        assert_eq!(next_due(Some(now), five, now), five);
        let earlier = now - Duration::from_secs(120);
        assert_eq!(next_due(Some(earlier), five, now), Duration::from_secs(180));
        let long_ago = now - Duration::from_secs(1000);
        assert_eq!(next_due(Some(long_ago), five, now), Duration::ZERO);
    }

    /// Desktop preview frames queued for the server.
    async fn frames(core: &Core) -> Vec<DesktopPreview> {
        let mut out = Vec::new();
        let mut queue = core.volatile_rx.lock().await;
        while let Ok(frame) = queue.try_recv() {
            if let AgentMessage::DesktopPreview(p) = frame {
                out.push(p);
            }
        }
        out
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..10_000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("timed out waiting until {what}");
    }

    /// The loop inside the agent: nothing while previews are off, a picture right away once they are on and then
    /// every interval, an extra one for a request, and "disabled" for a request once they are off again. The tray
    /// is told when the policy asks for a notice.
    #[tokio::test(start_paused = true)]
    async fn the_loop_follows_the_policy_and_answers_requests() {
        use crate::core::testing;
        use kajigger_common::protocol::Approval;
        use serde_json::json;
        use std::sync::atomic::Ordering;

        let core = testing::core(false);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        core.previews.replace_capturer(Arc::new(fake::Scripted {
            attempts: Mutex::new(vec![
                Attempt {
                    status: PreviewStatus::Ok,
                    user: "CORP\\jo".into(),
                    jpeg: jpeg(1280, 720),
                    error: None,
                },
                Attempt::status(PreviewStatus::Locked, "CORP\\jo"),
            ]),
            calls: calls.clone(),
        }));
        core.set_connected(true);
        core.set_approval(Approval::Approved);
        let task = tokio::spawn(run(core.clone()));

        // Off by default: nothing is captured, and a request is answered without a picture.
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        handle_request(
            &core,
            DesktopPreviewRequest {
                request_id: "early".into(),
            },
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        let sent = frames(&core).await;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].status, PreviewStatus::Disabled);
        assert_eq!(sent[0].request_id.as_deref(), Some("early"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        core.accept_policy(
            7,
            json!({"desktop_preview": {"enabled": true, "interval_minutes": 5, "notify_user": true}}),
        )
        .await;
        until("the first picture", || calls.load(Ordering::SeqCst) == 1).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let sent = frames(&core).await;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].status, PreviewStatus::Ok);
        assert_eq!((sent[0].width, sent[0].height), (1280, 720));
        assert!(sent[0].request_id.is_none());
        let status: kajigger_common::files::TrayStatus =
            serde_json::from_str(&std::fs::read_to_string(core.paths.status_file()).expect("status")).expect("json");
        assert_eq!(status.preview_notice.map(|n| n.interval_minutes), Some(5));

        // Nothing more before the interval, then the next one.
        tokio::time::sleep(Duration::from_secs(240)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(frames(&core).await[0].status, PreviewStatus::Locked);

        // "Capture now" does not wait for the interval.
        handle_request(
            &core,
            DesktopPreviewRequest {
                request_id: "now".into(),
            },
        );
        until("the requested picture", || calls.load(Ordering::SeqCst) == 3).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(frames(&core).await[0].request_id.as_deref(), Some("now"));

        // Offline: nothing is taken, nothing is queued.
        core.set_connected(false);
        tokio::time::sleep(Duration::from_secs(900)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        core.set_connected(true);

        // Turned off again: no notice, no pictures.
        core.accept_policy(8, json!({})).await;
        let status: kajigger_common::files::TrayStatus =
            serde_json::from_str(&std::fs::read_to_string(core.paths.status_file()).expect("status")).expect("json");
        assert!(status.preview_notice.is_none());
        let before = calls.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1800)).await;
        assert_eq!(calls.load(Ordering::SeqCst), before);

        core.stop.cancel();
        let _ = task.await;
        testing::cleanup(&core);
    }

    #[test]
    fn requests_are_bounded_and_taken_once() {
        let previews = Previews::new(Arc::new(fake::Scripted {
            attempts: Mutex::new(vec![]),
            calls: Arc::default(),
        }));
        for i in 0..20 {
            previews.request(format!("r{i}"));
        }
        let taken = previews.take_requests();
        assert_eq!(taken.len(), MAX_PENDING_REQUESTS);
        assert_eq!(taken.last().map(String::as_str), Some("r19"));
        assert!(previews.take_requests().is_empty());
    }
}
