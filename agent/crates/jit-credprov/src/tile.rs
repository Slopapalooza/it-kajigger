//! The tile's state machine: what the tile shows and when a credential may be handed to Windows.
//!
//! Pure Rust with no Windows calls, so every transition is unit tested. The COM layer (`credential.rs`) and the
//! worker thread (`worker.rs`) share one `Tile` behind a mutex. Every worker result carries the generation it was
//! started for; a result for an older generation (the provider was released, or "Get a new code" was clicked) is
//! dropped, and a credential inside it is wiped on drop.

use std::time::{Duration, Instant};

use kajigger_jit_common::consts::TEMP_ACCOUNT_PREFIX;
use kajigger_jit_common::logon::{ChallengeState, Credential, LogonResponse, Surface};
use kajigger_jit_common::ui::ReasonCode;

/// How long an approved credential may wait for Windows to collect it (`GetSerialization`). After that it is
/// wiped. The broker's own grant-to-logon deadline is the authoritative limit; this only keeps the plaintext short
/// lived in LogonUI.
pub const CREDENTIAL_HOLD: Duration = Duration::from_secs(30);
/// Smallest gap between two challenges, so a held-down key or repeated clicks cannot flood the broker.
pub const MIN_RESTART_GAP: Duration = Duration::from_secs(2);
/// Longest wait for a challenge: the pipe's connect wait (3 s) plus the `begin` deadline (25 s), with margin. The
/// transport's deadlines end the worker's blocked I/O; this ends the tile's wait even if the worker is stuck anyway.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounds applied to the broker's `expires_in_s`.
pub const MIN_EXPIRY_S: u32 = 10;
pub const MAX_EXPIRY_S: u32 = 600;

/// Longest strings accepted from the broker.
const MAX_QR_TEXT: usize = 512;
const MAX_CHALLENGE_ID: usize = 128;
const MAX_NAME: usize = 80;
const MAX_MESSAGE: usize = 200;
const MAX_DOMAIN: usize = 255;
const MAX_PASSWORD: usize = 1024;

pub mod text {
    pub const TITLE: &str = "Temporary technician access";
    pub const IDLE: &str = "Select this option to get a sign-in code for a technician.";
    pub const CONNECTING: &str = "Getting a sign-in code\u{2026}";
    pub const WAITING: &str =
        "Scan the code with your phone, sign in, and type this match code into the portal to approve.";
    pub const APPROVED: &str = "Approved. Signing in\u{2026}";
    pub const SIGNING_IN: &str = "Signing in\u{2026}";
    pub const DENIED: &str = "A technician denied this sign-in request.";
    pub const EXPIRED: &str = "The code expired before anyone approved it.";
    pub const NEW_CODE: &str = "Get a new code";
    pub const UNREACHABLE: &str = "The access service on this device is not responding. Use another sign-in option.";
    pub const NO_ANSWER: &str =
        "The access service on this device did not answer in time. Get a new code to try again.";
    pub const LOST: &str = "The connection to the access service was lost. Get a new code to try again.";
    pub const OFFLINE: &str =
        "This device cannot reach the management server, and temporary technician access needs it. Use another sign-in option.";
    pub const NOT_AVAILABLE: &str =
        "Temporary technician access is not available on this device right now. Use another sign-in option.";
    pub const TURNED_OFF: &str = "Temporary technician access is turned off for this device.";
    pub const PAUSED: &str = "Temporary technician access is paused for this device.";
    pub const TOO_MANY: &str = "Too many sign-in codes were requested. Wait a minute, then get a new code.";
    pub const UNLOCK_ONLY_TEMP: &str =
        "Temporary technician access can unlock only a technician session whose access period is still active.";
    pub const BAD_ANSWER: &str =
        "The access service sent an answer this screen cannot use. Get a new code to try again.";
    pub const BAD_CREDENTIAL: &str = "The approval could not be used on this screen. Get a new code to try again.";
    pub const FAILED: &str = "The sign-in request failed. Get a new code to try again.";
    pub const TIMED_OUT: &str = "Windows did not finish the sign-in in time. Get a new code to try again.";
    pub const SIGNIN_FAILED: &str =
        "Windows could not sign in with the temporary account. Get a new code to try again.";
    pub const INTERNAL: &str = "Something went wrong on this screen. Get a new code to try again.";
}

/// A challenge the broker issued and the tile shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub id: String,
    pub qr_text: String,
    pub match_code: String,
    pub device_name: String,
    pub company_name: String,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Denied, with the broker's (cleaned) explanation if it sent one; it replaces `text::DENIED`.
    Denied(Option<String>),
    Expired,
    /// Sign-in is not possible right now; the text says why.
    Unavailable(String),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Nothing running (not selected yet, or stopped).
    Idle,
    /// The worker is connecting to the broker and asking for a challenge.
    Connecting,
    /// The QR code is on screen; the worker polls.
    Waiting(Challenge),
    /// The broker released a credential; Windows has not collected it yet.
    Approved {
        since: Instant,
    },
    /// The serialization was handed to Windows.
    SigningIn,
    Ended(Outcome),
}

/// What the worker should do after handing a poll answer to the tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Keep polling.
    Continue,
    /// Stop; the challenge is finished on the broker side.
    Stop,
    /// Stop and tell the broker to cancel the challenge.
    Cancel,
}

/// Everything the tile shows, derived from the phase. `None` hides a field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct View {
    pub status: String,
    pub match_code: Option<String>,
    pub place: Option<String>,
    pub countdown: Option<String>,
    pub link: Option<String>,
    /// The text to encode as a QR code, when one is shown.
    pub qr: Option<String>,
    pub new_code: bool,
}

pub struct Tile {
    surface: Surface,
    generation: u64,
    phase: Phase,
    credential: Option<Credential>,
    /// Whether `CredentialsChanged` was already raised for the current approval.
    signaled: bool,
    last_start: Option<Instant>,
    /// A start deferred by `MIN_RESTART_GAP`: the tile shows "Getting a sign-in code" and `start_due` hands out the
    /// generation once this time has come.
    due: Option<Instant>,
    /// Unlock only: the locked temporary account's user name. The released credential must name it.
    expected_user: Option<String>,
}

impl Tile {
    pub fn new(surface: Surface) -> Tile {
        Tile {
            surface,
            generation: 0,
            phase: Phase::Idle,
            credential: None,
            signaled: false,
            last_start: None,
            due: None,
            expected_user: None,
        }
    }

    pub fn surface(&self) -> Surface {
        self.surface
    }

    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn set_expected_user(&mut self, user: Option<String>) {
        self.expected_user = user;
    }

    /// The tile was selected: start a challenge unless one is already running. Returns the generation for the
    /// worker to use.
    pub fn select(&mut self, now: Instant) -> Option<u64> {
        match self.phase {
            Phase::Idle | Phase::Ended(_) => self.begin_attempt(now),
            _ => None,
        }
    }

    /// "Get a new code": drop the current challenge (the worker cancels it on the broker) and start another.
    pub fn new_code(&mut self, now: Instant) -> Option<u64> {
        match self.phase {
            Phase::Idle | Phase::Waiting(_) | Phase::Ended(_) => self.begin_attempt(now),
            _ => None,
        }
    }

    /// Starts an attempt now, or, within `MIN_RESTART_GAP` of the last one, schedules it for when the gap has passed
    /// (`start_due`). Either way the tile shows that it is getting a code, so a selected tile is never left idle.
    fn begin_attempt(&mut self, now: Instant) -> Option<u64> {
        self.credential = None;
        self.generation += 1;
        self.phase = Phase::Connecting;
        self.signaled = false;
        match self.last_start {
            Some(last) if now.saturating_duration_since(last) < MIN_RESTART_GAP => {
                self.due = Some(last + MIN_RESTART_GAP);
                None
            }
            _ => {
                self.due = None;
                self.last_start = Some(now);
                Some(self.generation)
            }
        }
    }

    /// A deferred start whose time has come: returns the generation for the worker to use.
    pub fn start_due(&mut self, now: Instant) -> Option<u64> {
        match self.due {
            Some(at) if now >= at && self.phase == Phase::Connecting => {
                self.due = None;
                self.last_start = Some(now);
                Some(self.generation)
            }
            _ => None,
        }
    }

    /// The tile was deselected. A challenge keeps running until it ends or expires: the lock screen returns to its
    /// curtain after about 30 seconds without input and deselects the tile while the technician may still be
    /// approving on the phone (lab, Windows 11). Selecting the tile again shows the same challenge. An approved
    /// credential is kept until Windows collects it or `CREDENTIAL_HOLD` passes, because LogonUI may reselect tiles
    /// while it re-enumerates after `CredentialsChanged`. Only a start that was merely scheduled (`MIN_RESTART_GAP`)
    /// is dropped.
    pub fn deselect(&mut self) {
        if self.phase == Phase::Connecting && self.due.is_some() {
            self.stop();
        }
    }

    /// Whether a challenge is being fetched or shown (the worker is polling it).
    pub fn pending(&self) -> bool {
        matches!(self.phase, Phase::Connecting | Phase::Waiting(_))
    }

    /// Stops everything and wipes any credential (provider or credential released).
    pub fn stop(&mut self) {
        self.credential = None;
        self.due = None;
        self.generation += 1;
        self.phase = Phase::Idle;
        self.signaled = false;
    }

    /// After a panic while the lock was held: wipe and show a failure (fail closed).
    pub fn fault(&mut self) {
        self.credential = None;
        self.due = None;
        self.generation += 1;
        self.phase = Phase::Ended(Outcome::Failed(text::INTERNAL.into()));
        self.signaled = false;
    }

    /// Whether the worker for `generation` should keep going.
    pub fn is_active(&self, generation: u64) -> bool {
        generation == self.generation && matches!(self.phase, Phase::Connecting | Phase::Waiting(_))
    }

    /// The worker could not reach the broker.
    pub fn unreachable(&mut self, generation: u64) {
        if self.is_active(generation) {
            self.phase = Phase::Ended(Outcome::Unavailable(text::UNREACHABLE.into()));
        }
    }

    /// The pipe failed after `begin` worked.
    pub fn lost(&mut self, generation: u64) {
        if self.is_active(generation) {
            self.phase = Phase::Ended(Outcome::Unavailable(text::LOST.into()));
        }
    }

    /// The answer to `begin`. Returns `false` when the worker should stop (and cancel the challenge if the answer
    /// named one).
    pub fn begun(&mut self, generation: u64, resp: &LogonResponse, now: Instant) -> bool {
        if !self.is_active(generation) || self.phase != Phase::Connecting {
            return false;
        }
        if !resp.ok {
            let code = resp.error.as_ref().map(|e| e.code);
            let message = resp.error.as_ref().map(|e| e.message.as_str());
            self.phase = Phase::Ended(Outcome::Unavailable(self.unavailable_text(code, message)));
            return false;
        }
        match challenge_from(resp, now) {
            Some(c) => {
                self.phase = Phase::Waiting(c);
                true
            }
            None => {
                self.phase = Phase::Ended(Outcome::Failed(text::BAD_ANSWER.into()));
                false
            }
        }
    }

    /// The words for a refusal. The broker's own message wins when it sends one (cleaned and cut to length), because
    /// it knows why: an update drain, a revoked device key, a technician outside the device's scope. The fixed texts
    /// cover answers without a message.
    fn unavailable_text(&self, code: Option<ReasonCode>, message: Option<&str>) -> String {
        if let Some(m) = message.map(|m| clean(m, MAX_MESSAGE)).filter(|m| !m.is_empty()) {
            return m;
        }
        let unlock = self.surface == Surface::Unlock;
        match code {
            Some(ReasonCode::ConnectivityRequired) => text::OFFLINE.into(),
            Some(ReasonCode::Halted) => text::PAUSED.into(),
            Some(ReasonCode::RateLimited | ReasonCode::Cooldown) => text::TOO_MANY.into(),
            _ if unlock => text::UNLOCK_ONLY_TEMP.into(),
            Some(ReasonCode::PolicyDenied) => text::TURNED_OFF.into(),
            _ => text::NOT_AVAILABLE.into(),
        }
    }

    /// A `poll` answer. Takes ownership so a credential the tile does not keep is wiped right here.
    pub fn polled(&mut self, generation: u64, mut resp: LogonResponse, now: Instant) -> Verdict {
        if !self.is_active(generation) || !matches!(self.phase, Phase::Waiting(_)) {
            return Verdict::Cancel;
        }
        let credential = resp.credential.take();
        if !resp.ok {
            let code = resp.error.as_ref().map(|e| e.code);
            self.phase = match code {
                Some(ReasonCode::ExpiredGrant) => Phase::Ended(Outcome::Expired),
                _ => Phase::Ended(Outcome::Failed(text::FAILED.into())),
            };
            return Verdict::Cancel;
        }
        let message = resp
            .message
            .as_deref()
            .map(|m| clean(m, MAX_MESSAGE))
            .filter(|m| !m.is_empty());
        match resp.state {
            Some(ChallengeState::Pending) => {
                if credential.is_some() {
                    // A credential with a pending state is not a release; refuse it.
                    self.phase = Phase::Ended(Outcome::Failed(text::BAD_ANSWER.into()));
                    return Verdict::Cancel;
                }
                Verdict::Continue
            }
            Some(ChallengeState::Approved) => match credential {
                Some(c) if self.acceptable(&c) => {
                    self.credential = Some(c);
                    self.phase = Phase::Approved { since: now };
                    self.signaled = false;
                    Verdict::Stop
                }
                _ => {
                    self.phase = Phase::Ended(Outcome::Failed(text::BAD_CREDENTIAL.into()));
                    Verdict::Cancel
                }
            },
            Some(ChallengeState::Denied) => {
                self.phase = Phase::Ended(Outcome::Denied(message));
                Verdict::Stop
            }
            Some(ChallengeState::Expired) => {
                self.phase = Phase::Ended(Outcome::Expired);
                Verdict::Stop
            }
            Some(ChallengeState::Unavailable) => {
                self.phase = Phase::Ended(Outcome::Unavailable(self.unavailable_text(None, message.as_deref())));
                Verdict::Stop
            }
            Some(ChallengeState::Failed) | None => {
                self.phase = Phase::Ended(Outcome::Failed(message.unwrap_or_else(|| text::FAILED.into())));
                Verdict::Cancel
            }
        }
    }

    /// Checks a released credential before keeping it. Only the module's own temporary accounts are ever submitted,
    /// and on unlock only the locked temporary account.
    fn acceptable(&self, c: &Credential) -> bool {
        if !is_temp_account_name(&c.username) {
            return false;
        }
        match self.surface {
            Surface::Logon => {}
            Surface::Unlock => match &self.expected_user {
                Some(u) if u.eq_ignore_ascii_case(&c.username) => {}
                _ => return false,
            },
        }
        let domain_ok = c.domain.chars().count() <= MAX_DOMAIN
            && c.domain
                .chars()
                .all(|ch| !ch.is_control() && !matches!(ch, '\\' | '/' | '@'));
        let pw_len = c.password.chars().count();
        domain_ok && (1..=MAX_PASSWORD).contains(&pw_len) && !c.password.contains('\0')
    }

    /// Time-based transitions. Returns `true` if the phase changed.
    pub fn tick(&mut self, now: Instant) -> bool {
        match &self.phase {
            Phase::Connecting
                if self.due.is_none()
                    && self
                        .last_start
                        .is_some_and(|s| now.saturating_duration_since(s) >= CONNECT_TIMEOUT) =>
            {
                // The worker for this generation is no longer active; an answer it still gets is dropped (and its
                // challenge canceled).
                self.phase = Phase::Ended(Outcome::Failed(text::NO_ANSWER.into()));
                true
            }
            Phase::Waiting(c) if now >= c.expires_at => {
                self.phase = Phase::Ended(Outcome::Expired);
                true
            }
            Phase::Approved { since } if now.saturating_duration_since(*since) >= CREDENTIAL_HOLD => {
                self.credential = None;
                self.phase = Phase::Ended(Outcome::Failed(text::TIMED_OUT.into()));
                true
            }
            _ => false,
        }
    }

    /// True once per approval: the moment to raise `CredentialsChanged` so LogonUI asks for the auto-logon tile.
    pub fn take_signal(&mut self) -> bool {
        if self.autologon_ready() && !self.signaled {
            self.signaled = true;
            return true;
        }
        false
    }

    /// Whether `GetCredentialCount` may ask for auto-logon with this tile.
    pub fn autologon_ready(&self) -> bool {
        matches!(self.phase, Phase::Approved { .. }) && self.credential.is_some()
    }

    /// Hands the credential over for serialization (once).
    pub fn take_credential(&mut self) -> Option<Credential> {
        if !matches!(self.phase, Phase::Approved { .. }) {
            return None;
        }
        let c = self.credential.take()?;
        self.phase = Phase::SigningIn;
        Some(c)
    }

    /// Building the serialization failed.
    pub fn serialization_failed(&mut self) {
        self.credential = None;
        self.phase = Phase::Ended(Outcome::Failed(text::SIGNIN_FAILED.into()));
    }

    /// Windows reported the sign-in result.
    pub fn sign_in_result(&mut self, success: bool) {
        if self.phase == Phase::SigningIn && !success {
            self.phase = Phase::Ended(Outcome::Failed(text::SIGNIN_FAILED.into()));
        }
    }

    pub fn view(&self, now: Instant) -> View {
        let unlock = self.surface == Surface::Unlock;
        match &self.phase {
            Phase::Idle => View {
                status: text::IDLE.into(),
                ..View::default()
            },
            // The link stays while the next code is fetched: LogonUI leaves a tile whose focused field disappears
            // (seen in the lab after "Get a new code"), and a click now is deferred or rate limited anyway.
            Phase::Connecting => View {
                status: text::CONNECTING.into(),
                new_code: true,
                ..View::default()
            },
            Phase::Waiting(c) => View {
                status: text::WAITING.into(),
                match_code: Some(format!("Match code: {} {}", &c.match_code[..3], &c.match_code[3..])),
                place: place(&c.company_name, &c.device_name),
                countdown: Some(countdown(c.expires_at.saturating_duration_since(now))),
                link: Some(format!("Or open {}", c.qr_text)),
                qr: Some(c.qr_text.clone()),
                new_code: true,
            },
            Phase::Approved { .. } => View {
                status: text::APPROVED.into(),
                ..View::default()
            },
            Phase::SigningIn => View {
                status: text::SIGNING_IN.into(),
                ..View::default()
            },
            Phase::Ended(o) => {
                let (status, new_code) = match o {
                    Outcome::Denied(None) => (text::DENIED.to_string(), true),
                    // The broker's explanation replaces the general text; both together said the same thing twice.
                    Outcome::Denied(Some(m)) => (m.clone(), true),
                    Outcome::Expired => (text::EXPIRED.to_string(), true),
                    // On the unlock screen an unavailable answer shows the message and nothing else.
                    Outcome::Unavailable(t) => (t.clone(), !unlock),
                    Outcome::Failed(t) => (t.clone(), true),
                };
                View {
                    status,
                    new_code,
                    ..View::default()
                }
            }
        }
    }
}

fn challenge_from(resp: &LogonResponse, now: Instant) -> Option<Challenge> {
    let id = resp.challenge_id.as_deref()?;
    let id_ok = !id.is_empty()
        && id.len() <= MAX_CHALLENGE_ID
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let qr = resp.qr_text.as_deref()?;
    let qr_ok = qr.len() <= MAX_QR_TEXT
        && (qr.starts_with("https://") || qr.starts_with("http://"))
        && qr.bytes().all(|b| b.is_ascii_graphic());
    let code = resp.match_code.as_deref()?;
    let code_ok = code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit());
    let expires = resp.expires_in_s?.clamp(MIN_EXPIRY_S, MAX_EXPIRY_S);
    if !(id_ok && qr_ok && code_ok) {
        return None;
    }
    Some(Challenge {
        id: id.to_string(),
        qr_text: qr.to_string(),
        match_code: code.to_string(),
        device_name: clean(resp.device_name.as_deref().unwrap_or(""), MAX_NAME),
        company_name: clean(resp.company_name.as_deref().unwrap_or(""), MAX_NAME),
        expires_at: now + Duration::from_secs(expires as u64),
    })
}

/// What the tile asks the broker for in one LogonUI scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The surface sent with `begin`.
    pub ask: Surface,
    /// The temporary account the released credential must name (unlock); `None` accepts any temporary account.
    pub expected_user: Option<String>,
    /// Hand the credential to Windows as an unlock (`KerbWorkstationUnlockLogon`), only in LogonUI's unlock scenario.
    pub unlock_logon: bool,
}

/// Decides the plan for LogonUI's scenario (`scenario`: `Logon` for `CPUS_LOGON`, `Unlock` for
/// `CPUS_UNLOCK_WORKSTATION`). `session_owner`: the user of the session LogonUI runs in, which on the default lock
/// screen is the locked session's user. `locked_user`: in the unlock scenario, the locked temporary account from the
/// user array. `None` means no tile.
pub fn plan(scenario: Surface, session_owner: Option<&str>, locked_user: Option<&str>) -> Option<Plan> {
    match scenario {
        Surface::Logon => Some(match session_owner.filter(|n| is_temp_account_name(n)) {
            // The lock screen of a technician session: unlock that session, never a second account.
            Some(name) => Plan {
                ask: Surface::Unlock,
                expected_user: Some(name.to_string()),
                unlock_logon: false,
            },
            None => Plan {
                ask: Surface::Logon,
                expected_user: None,
                unlock_logon: false,
            },
        }),
        Surface::Unlock => {
            let name = locked_user.filter(|n| is_temp_account_name(n))?;
            Some(Plan {
                ask: Surface::Unlock,
                expected_user: Some(name.to_string()),
                unlock_logon: true,
            })
        }
    }
}

/// `itkjjit_` followed by exactly 8 lowercase hexadecimal characters (contract section 2).
pub fn is_temp_account_name(name: &str) -> bool {
    match name.strip_prefix(TEMP_ACCOUNT_PREFIX) {
        Some(rest) => rest.len() == 8 && rest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        None => false,
    }
}

/// Every character of Unicode general category Cf (format), as of Unicode 16.0: bidirectional marks, embeddings,
/// overrides, and isolates; zero-width spaces and joiners; the soft hyphen; invisible math operators; interlinear
/// annotation; prepended number signs; and the tag characters. None of them draws anything a status line needs, and
/// they can reorder text, hide it, or carry a hidden sentence (tags mirror ASCII).
const FORMAT: &[(char, char)] = &[
    ('\u{00ad}', '\u{00ad}'),
    ('\u{0600}', '\u{0605}'),
    ('\u{061c}', '\u{061c}'),
    ('\u{06dd}', '\u{06dd}'),
    ('\u{070f}', '\u{070f}'),
    ('\u{0890}', '\u{0891}'),
    ('\u{08e2}', '\u{08e2}'),
    ('\u{180e}', '\u{180e}'),
    ('\u{200b}', '\u{200f}'),
    ('\u{202a}', '\u{202e}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206f}'),
    ('\u{feff}', '\u{feff}'),
    ('\u{fff9}', '\u{fffb}'),
    ('\u{110bd}', '\u{110bd}'),
    ('\u{110cd}', '\u{110cd}'),
    ('\u{13430}', '\u{1343f}'),
    ('\u{1bca0}', '\u{1bca3}'),
    ('\u{1d173}', '\u{1d17a}'),
    ('\u{e0001}', '\u{e0001}'),
    ('\u{e0020}', '\u{e007f}'),
];

fn is_format(ch: char) -> bool {
    FORMAT.iter().any(|&(lo, hi)| (lo..=hi).contains(&ch))
}

/// Removes control (Cc) and format (Cf) characters, collapses whitespace, and cuts to `max` characters, so text from
/// the broker cannot reshape the screen or hide text in it.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut last_space = true;
    for ch in s.chars() {
        if is_format(ch) {
            continue;
        }
        let ch = if ch.is_control() || ch.is_whitespace() { ' ' } else { ch };
        if ch == ' ' {
            if last_space {
                continue;
            }
            last_space = true;
        } else {
            last_space = false;
        }
        if count == max {
            break;
        }
        out.push(ch);
        count += 1;
    }
    out.trim_end().to_string()
}

fn place(company: &str, device: &str) -> Option<String> {
    match (company.is_empty(), device.is_empty()) {
        (false, false) => Some(format!("{company}, device {device}")),
        (false, true) => Some(company.to_string()),
        (true, false) => Some(format!("Device {device}")),
        (true, true) => None,
    }
}

fn countdown(left: Duration) -> String {
    let s = left.as_secs() + u64::from(left.subsec_nanos() > 0);
    format!("This code expires in {}:{:02}", s / 60, s % 60)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use kajigger_jit_common::ui::ErrorBody;

    pub fn begin_ok() -> LogonResponse {
        LogonResponse {
            id: 1,
            ok: true,
            challenge_id: Some("3f0c1d2e-aaaa-4bbb-8ccc-0123456789ab".into()),
            qr_text: Some("https://rmm.example.com/jit/qr/3f0c1d2e-aaaa-4bbb-8ccc-0123456789ab".into()),
            match_code: Some("123456".into()),
            expires_in_s: Some(60),
            device_name: Some("PC-042".into()),
            company_name: Some("Contoso".into()),
            ..Default::default()
        }
    }

    pub fn poll(state: ChallengeState) -> LogonResponse {
        LogonResponse {
            id: 2,
            ok: true,
            state: Some(state),
            ..Default::default()
        }
    }

    pub fn approved(user: &str) -> LogonResponse {
        LogonResponse {
            credential: Some(Credential {
                username: user.into(),
                domain: ".".into(),
                password: "Xy7-secret".into(),
            }),
            ..poll(ChallengeState::Approved)
        }
    }

    fn waiting_at(t: &mut Tile, g: u64, now: Instant) -> u64 {
        assert!(t.begun(g, &begin_ok(), now));
        g
    }

    fn waiting(t: &mut Tile, now: Instant) -> u64 {
        let g = t.select(now).unwrap();
        assert!(t.begun(g, &begin_ok(), now));
        g
    }

    #[test]
    fn selecting_starts_one_attempt() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        assert_eq!(t.view(now).status, text::IDLE);
        let g = t.select(now).unwrap();
        assert!(t.is_active(g));
        assert_eq!(t.view(now).status, text::CONNECTING);
        assert!(
            t.view(now).new_code,
            "the clicked link stays on screen while the next code is fetched"
        );
        assert_eq!(t.select(now), None, "a second select while connecting starts nothing");
    }

    #[test]
    fn waiting_view_shows_code_place_countdown_and_qr() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        waiting(&mut t, now);
        let v = t.view(now + Duration::from_millis(15_500));
        assert_eq!(v.match_code.as_deref(), Some("Match code: 123 456"));
        assert_eq!(v.place.as_deref(), Some("Contoso, device PC-042"));
        assert_eq!(v.countdown.as_deref(), Some("This code expires in 0:45"));
        assert!(v
            .qr
            .as_deref()
            .unwrap()
            .ends_with("/jit/qr/3f0c1d2e-aaaa-4bbb-8ccc-0123456789ab"));
        assert!(v.new_code);
        assert!(!t.autologon_ready());
    }

    #[test]
    fn approval_holds_the_credential_until_taken_once() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        assert_eq!(t.polled(g, poll(ChallengeState::Pending), now), Verdict::Continue);
        assert_eq!(t.polled(g, approved("itkjjit_0a1b2c3d"), now), Verdict::Stop);
        assert!(t.autologon_ready());
        assert!(t.take_signal());
        assert!(!t.take_signal(), "CredentialsChanged is raised once per approval");
        let c = t.take_credential().unwrap();
        assert_eq!(c.username, "itkjjit_0a1b2c3d");
        assert!(t.take_credential().is_none());
        assert!(!t.autologon_ready());
        assert_eq!(t.phase(), &Phase::SigningIn);
        t.sign_in_result(false);
        assert_eq!(t.view(now).status, text::SIGNIN_FAILED);
    }

    #[test]
    fn foreign_or_malformed_credentials_are_refused() {
        let now = Instant::now();
        for user in [
            "Administrator",
            "itkjjit_0A1B2C3D",
            "itkjjit_0a1b2c3",
            "itkjjit_0a1b2c3dd",
            "xitkjjit_0a1b2c3d",
        ] {
            let mut t = Tile::new(Surface::Logon);
            let g = waiting(&mut t, now);
            assert_eq!(t.polled(g, approved(user), now), Verdict::Cancel, "{user}");
            assert!(!t.autologon_ready());
            assert_eq!(t.view(now).status, text::BAD_CREDENTIAL);
        }
        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        let mut r = approved("itkjjit_0a1b2c3d");
        r.credential.as_mut().unwrap().password.clear();
        assert_eq!(t.polled(g, r, now), Verdict::Cancel);
        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        let mut r = approved("itkjjit_0a1b2c3d");
        r.credential.as_mut().unwrap().domain = "EVIL\\X".into();
        assert_eq!(t.polled(g, r, now), Verdict::Cancel);
        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        let mut r = poll(ChallengeState::Pending);
        r.credential = approved("itkjjit_0a1b2c3d").credential.take();
        assert_eq!(
            t.polled(g, r, now),
            Verdict::Cancel,
            "a credential without approval is refused"
        );
        assert!(!t.autologon_ready());
    }

    #[test]
    fn unlock_accepts_only_the_locked_temporary_account() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Unlock);
        let g = waiting(&mut t, now);
        assert_eq!(
            t.polled(g, approved("itkjjit_0a1b2c3d"), now),
            Verdict::Cancel,
            "no locked user known"
        );

        let mut t = Tile::new(Surface::Unlock);
        t.set_expected_user(Some("itkjjit_11111111".into()));
        let g = waiting(&mut t, now);
        assert_eq!(
            t.polled(g, approved("itkjjit_0a1b2c3d"), now),
            Verdict::Cancel,
            "another account"
        );

        let mut t = Tile::new(Surface::Unlock);
        t.set_expected_user(Some("itkjjit_0a1b2c3d".into()));
        let g = waiting(&mut t, now);
        assert_eq!(t.polled(g, approved("itkjjit_0a1b2c3d"), now), Verdict::Stop);
        assert!(t.autologon_ready());
    }

    #[test]
    fn unlock_unavailable_shows_only_a_message() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Unlock);
        let g = t.select(now).unwrap();
        let r = LogonResponse {
            id: 1,
            ok: false,
            error: Some(ErrorBody {
                code: ReasonCode::PolicyDenied,
                message: " \r\n ".into(),
                correlation_id: "c".into(),
            }),
            ..Default::default()
        };
        assert!(!t.begun(g, &r, now));
        let v = t.view(now);
        assert_eq!(v.status, text::UNLOCK_ONLY_TEMP);
        assert_eq!(
            v,
            View {
                status: text::UNLOCK_ONLY_TEMP.into(),
                ..View::default()
            }
        );
    }

    fn refused(surface: Surface, code: ReasonCode, message: &str) -> View {
        let now = Instant::now();
        let mut t = Tile::new(surface);
        let g = t.select(now).unwrap();
        let r = LogonResponse {
            id: 1,
            ok: false,
            error: Some(ErrorBody {
                code,
                message: message.into(),
                correlation_id: String::new(),
            }),
            ..Default::default()
        };
        assert!(!t.begun(g, &r, now));
        t.view(now)
    }

    #[test]
    fn a_refusal_shows_the_brokers_message() {
        let drain = "Administrator access is being updated. Try again in a few minutes.";
        let v = refused(Surface::Logon, ReasonCode::EnforcementUnavailable, drain);
        assert_eq!(v.status, drain);
        assert!(v.new_code);
        assert!(v.qr.is_none());
        // A server refusal passed on with its reason code and message.
        let scope = "The technician may not sign in to this device.";
        assert_eq!(refused(Surface::Logon, ReasonCode::PolicyDenied, scope).status, scope);
        // The unlock screen too: the broker knows whether access is turned off or the session is not a technician's.
        let off = "Temporary technician access is turned off for this device.";
        assert_eq!(refused(Surface::Unlock, ReasonCode::PolicyDenied, off).status, off);
    }

    #[test]
    fn a_refusal_message_is_cleaned_and_cut() {
        let v = refused(
            Surface::Logon,
            ReasonCode::EnforcementUnavailable,
            "Being\r\n updated\u{202e}.",
        );
        assert_eq!(v.status, "Being updated.");
        let long = "a".repeat(MAX_MESSAGE * 2);
        let v = refused(Surface::Logon, ReasonCode::PolicyDenied, &long);
        assert_eq!(v.status.chars().count(), MAX_MESSAGE);
        // Nothing left after cleaning: the fixed text.
        let v = refused(Surface::Logon, ReasonCode::EnforcementUnavailable, "\u{2066}\t");
        assert_eq!(v.status, text::NOT_AVAILABLE);
    }

    #[test]
    fn begin_errors_map_to_plain_words() {
        let now = Instant::now();
        for (code, want) in [
            (ReasonCode::ConnectivityRequired, text::OFFLINE),
            (ReasonCode::PolicyDenied, text::TURNED_OFF),
            (ReasonCode::EnforcementUnavailable, text::NOT_AVAILABLE),
            (ReasonCode::Halted, text::PAUSED),
            (ReasonCode::RateLimited, text::TOO_MANY),
        ] {
            let mut t = Tile::new(Surface::Logon);
            let g = t.select(now).unwrap();
            let r = LogonResponse {
                id: 1,
                ok: false,
                error: Some(ErrorBody {
                    code,
                    message: String::new(),
                    correlation_id: String::new(),
                }),
                ..Default::default()
            };
            assert!(!t.begun(g, &r, now));
            let v = t.view(now);
            assert_eq!(v.status, want);
            assert!(v.new_code);
            assert!(v.qr.is_none());
        }
    }

    #[test]
    fn malformed_begin_answers_fail_closed() {
        let now = Instant::now();
        let bad: Vec<fn(&mut LogonResponse)> = vec![
            |r| r.match_code = Some("12345".into()),
            |r| r.match_code = Some("12345a".into()),
            |r| r.challenge_id = Some("../../x".into()),
            |r| r.challenge_id = None,
            |r| r.qr_text = Some("javascript:alert(1)".into()),
            |r| r.qr_text = Some(format!("https://x/{}", "a".repeat(600))),
            |r| r.qr_text = Some("https://x/ y".into()),
            |r| r.expires_in_s = None,
        ];
        for f in bad {
            let mut t = Tile::new(Surface::Logon);
            let g = t.select(now).unwrap();
            let mut r = begin_ok();
            f(&mut r);
            assert!(!t.begun(g, &r, now));
            assert_eq!(t.view(now).status, text::BAD_ANSWER);
        }
    }

    #[test]
    fn expiry_is_clamped_and_enforced_locally() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g = t.select(now).unwrap();
        let mut r = begin_ok();
        r.expires_in_s = Some(100_000);
        assert!(t.begun(g, &r, now));
        assert!(!t.tick(now + Duration::from_secs(MAX_EXPIRY_S as u64 - 1)));
        assert!(t.tick(now + Duration::from_secs(MAX_EXPIRY_S as u64)));
        assert_eq!(t.phase(), &Phase::Ended(Outcome::Expired));
        assert!(!t.is_active(g));
    }

    #[test]
    fn an_uncollected_credential_is_wiped_after_the_hold() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        t.polled(g, approved("itkjjit_0a1b2c3d"), now);
        t.deselect();
        assert!(
            t.autologon_ready(),
            "deselecting during re-enumeration keeps the approval"
        );
        assert!(t.tick(now + CREDENTIAL_HOLD));
        assert!(!t.autologon_ready());
        assert!(t.take_credential().is_none());
        assert_eq!(t.view(now).status, text::TIMED_OUT);
    }

    #[test]
    fn stale_generations_are_ignored_and_wiped() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g1 = waiting(&mut t, now);
        t.stop();
        assert_eq!(t.phase(), &Phase::Idle);
        assert_eq!(t.polled(g1, approved("itkjjit_0a1b2c3d"), now), Verdict::Cancel);
        assert!(!t.autologon_ready());

        let later = now + MIN_RESTART_GAP;
        let g2 = t.select(later).unwrap();
        assert!(
            !t.begun(g1, &begin_ok(), later),
            "an old worker cannot fill the new attempt"
        );
        assert!(t.begun(g2, &begin_ok(), later));
    }

    #[test]
    fn new_code_restarts_but_is_rate_limited() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g1 = waiting(&mut t, now);
        assert_eq!(t.new_code(now + Duration::from_millis(500)), None);
        assert_eq!(t.phase(), &Phase::Connecting);
        assert_eq!(
            t.new_code(now + Duration::from_millis(900)),
            None,
            "repeated clicks while a start is pending start nothing more"
        );
        let g2 = t.start_due(now + MIN_RESTART_GAP).unwrap();
        assert!(g2 > g1);
        assert!(!t.is_active(g1));
        let g3 = waiting_at(&mut t, g2, now + MIN_RESTART_GAP);
        assert_eq!(t.new_code(now + 2 * MIN_RESTART_GAP), Some(g3 + 1));
    }

    #[test]
    fn denied_and_expired_offer_a_new_code() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        let mut r = poll(ChallengeState::Denied);
        r.message = Some("Call the help desk.\u{202e}evil".into());
        assert_eq!(t.polled(g, r, now), Verdict::Stop);
        let v = t.view(now);
        assert_eq!(v.status, "Call the help desk.evil", "one explanation, not two");
        assert!(v.new_code);

        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        assert_eq!(t.polled(g, poll(ChallengeState::Expired), now), Verdict::Stop);
        assert_eq!(t.view(now).status, text::EXPIRED);
    }

    #[test]
    fn deselecting_keeps_the_challenge_and_reselecting_shows_it_again() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        let shown = t.view(now);
        // The lock screen returned to its curtain while the technician approves on the phone.
        t.deselect();
        assert!(t.is_active(g), "the challenge keeps running");
        assert!(t.pending());
        let later = now + Duration::from_secs(40);
        assert_eq!(t.select(later), None, "no new challenge on reselect");
        assert_eq!(t.view(later).match_code, shown.match_code);
        // An approval that arrives while the tile is deselected is kept for Windows.
        t.deselect();
        assert_eq!(t.polled(g, approved("itkjjit_0a1b2c3d"), later), Verdict::Stop);
        assert!(t.autologon_ready());
        // A challenge that ends while deselected starts over on the next selection.
        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        t.deselect();
        assert!(t.tick(now + Duration::from_secs(MAX_EXPIRY_S as u64)));
        assert!(!t.is_active(g));
        assert!(t.select(now + Duration::from_secs(MAX_EXPIRY_S as u64)).is_some());
    }

    #[test]
    fn reselecting_within_the_restart_gap_starts_once_the_gap_has_passed() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g1 = t.select(now).unwrap();
        // The broker could not be reached, and the tile is selected again at once.
        t.unreachable(g1);
        assert!(!t.is_active(g1));
        let soon = now + Duration::from_millis(500);
        assert_eq!(t.select(soon), None, "no second worker inside the gap");
        assert_eq!(
            t.view(soon).status,
            text::CONNECTING,
            "the selected tile is never left idle"
        );
        assert_eq!(t.start_due(now + MIN_RESTART_GAP - Duration::from_millis(1)), None);
        let g2 = t.start_due(now + MIN_RESTART_GAP).unwrap();
        assert!(g2 > g1 && t.is_active(g2));
        assert_eq!(t.start_due(now + MIN_RESTART_GAP), None, "handed out once");
        assert!(t.begun(g2, &begin_ok(), now + MIN_RESTART_GAP));
    }

    #[test]
    fn a_deferred_start_is_dropped_on_deselect() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g = t.select(now).unwrap();
        t.unreachable(g);
        assert_eq!(t.select(now + Duration::from_millis(100)), None);
        t.deselect();
        assert_eq!(t.start_due(now + MIN_RESTART_GAP), None);
        assert_eq!(t.view(now + MIN_RESTART_GAP).status, text::IDLE);
    }

    #[test]
    fn get_a_new_code_inside_the_gap_is_deferred_not_ignored() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g1 = waiting(&mut t, now);
        assert_eq!(t.new_code(now + Duration::from_millis(300)), None);
        assert!(!t.is_active(g1), "the old challenge's worker cancels it");
        assert!(t.start_due(now + MIN_RESTART_GAP).is_some());
    }

    #[test]
    fn a_broker_that_never_answers_ends_the_wait() {
        for surface in [Surface::Logon, Surface::Unlock] {
            let now = Instant::now();
            let mut t = Tile::new(surface);
            let g = t.select(now).unwrap();
            assert!(!t.tick(now + CONNECT_TIMEOUT - Duration::from_millis(1)));
            assert!(t.tick(now + CONNECT_TIMEOUT));
            assert!(!t.is_active(g), "the stuck worker's generation is no longer active");
            let v = t.view(now + CONNECT_TIMEOUT);
            assert_eq!(v.status, text::NO_ANSWER);
            assert!(v.new_code);
            // A late answer is not shown.
            assert!(!t.begun(g, &begin_ok(), now + CONNECT_TIMEOUT));
            assert_eq!(t.view(now + CONNECT_TIMEOUT).status, text::NO_ANSWER);
        }
    }

    #[test]
    fn the_waiting_text_never_claims_the_portal_shows_the_code() {
        assert!(!text::WAITING.contains("portal must show"));
        assert!(text::WAITING.contains("type this match code into the portal"));
    }

    #[test]
    fn fault_wipes_and_fails_closed() {
        let now = Instant::now();
        let mut t = Tile::new(Surface::Logon);
        let g = waiting(&mut t, now);
        t.polled(g, approved("itkjjit_0a1b2c3d"), now);
        t.fault();
        assert!(!t.autologon_ready());
        assert!(t.take_credential().is_none());
        assert_eq!(t.view(now).status, text::INTERNAL);
    }

    #[test]
    fn clean_strips_controls_and_cuts() {
        assert_eq!(clean("  a\r\n\tb\u{0}c  ", 10), "a b c");
        assert_eq!(clean("abcdef", 3), "abc");
        assert_eq!(clean("x\u{2067}y", 10), "xy");
    }

    #[test]
    fn clean_strips_invisible_formatting() {
        for ch in [
            '\u{061c}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}', '\u{202e}', '\u{2060}', '\u{2066}',
            '\u{feff}',
        ] {
            assert_eq!(clean(&format!("a{ch}b{ch}"), 10), "ab", "{:04X}", ch as u32);
        }
        // Stripped characters do not count toward the limit.
        assert_eq!(clean("\u{feff}\u{200b}abc", 3), "abc");
    }

    #[test]
    fn clean_strips_every_format_character() {
        // Both ends of every range, and the ones review 4 named.
        for &(lo, hi) in FORMAT {
            for ch in [lo, hi] {
                assert_eq!(clean(&format!("a{ch}b"), 10), "ab", "{:04X}", ch as u32);
            }
        }
        for ch in [
            '\u{00ad}',
            '\u{180e}',
            '\u{2061}',
            '\u{2062}',
            '\u{2063}',
            '\u{2064}',
            '\u{206a}',
            '\u{206f}',
            '\u{fff9}',
            '\u{fffa}',
            '\u{fffb}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{e007f}',
        ] {
            assert!(is_format(ch), "{:04X}", ch as u32);
        }
        // A whole sentence hidden in tag characters disappears.
        let hidden: String = "ignore this"
            .chars()
            .map(|c| char::from_u32(0xe0000 + c as u32).unwrap())
            .collect();
        assert_eq!(clean(&format!("Approved.{hidden}"), 50), "Approved.");
        // The ranges are sorted and disjoint, and visible neighbors stay.
        assert!(FORMAT.windows(2).all(|w| w[0].1 < w[1].0) && FORMAT.iter().all(|r| r.0 <= r.1));
        for ch in [
            '\u{00ac}',
            '\u{00ae}',
            '\u{0606}',
            '\u{2065}',
            '\u{2070}',
            '\u{fffc}',
            '\u{e0080}',
            'é',
            '😀',
        ] {
            assert!(!is_format(ch), "{:04X}", ch as u32);
        }
    }

    #[test]
    fn plans_for_each_screen() {
        // Sign-in screen (no one signed in to LogonUI's session) and a user's own lock screen: a new account.
        for owner in [None, Some("jitlab"), Some("itkjjit_0A1B2C3D")] {
            let p = plan(Surface::Logon, owner, None).unwrap();
            assert_eq!(
                (p.ask, p.expected_user, p.unlock_logon),
                (Surface::Logon, None, false),
                "{owner:?}"
            );
        }
        // Lock screen of a technician session (CPUS_LOGON in that session): unlock it, as an interactive logon.
        let p = plan(Surface::Logon, Some("itkjjit_0a1b2c3d"), None).unwrap();
        assert_eq!(
            (p.ask, p.expected_user.as_deref(), p.unlock_logon),
            (Surface::Unlock, Some("itkjjit_0a1b2c3d"), false)
        );
        // Unlock scenario: only a locked temporary account, handed over as an unlock.
        let p = plan(Surface::Unlock, None, Some("itkjjit_0a1b2c3d")).unwrap();
        assert_eq!(
            (p.ask, p.expected_user.as_deref(), p.unlock_logon),
            (Surface::Unlock, Some("itkjjit_0a1b2c3d"), true)
        );
        assert_eq!(plan(Surface::Unlock, None, Some("jitlab")), None);
        assert_eq!(plan(Surface::Unlock, Some("itkjjit_0a1b2c3d"), None), None);
    }
}
