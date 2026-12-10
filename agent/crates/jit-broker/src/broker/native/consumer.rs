//! Verifying the process that hosts the elevation prompt (D27, contract sections 3.4 and 11.1). WS5a.
//!
//! The consumer is `consent.exe` in `System32`, running as SYSTEM at system integrity in the requester's session
//! (the token's session equals the pipe client's and is not 0), started by the Application Information service
//! (its process ID read at each check, never cached, and the parent older than the client), signed "Microsoft
//! Windows" (an unreadable image is a refusal), and connected to the elevation pipe from that same process (checked
//! from the pipe client's process ID, not from anything the client says). Image path and parent are both required:
//! the secure credential dialog matches on everything else (gate review H9). The certified
//! scope is checked per prompt, at `hello` and again at release: the session is the physical console session and
//! not remote, its user is not a member of Administrators, and the prompt's window is on the secure desktop
//! (otherwise `unsupported_route`). Every fact must hold; the verdict names every one that does not. A refused
//! `hello` is also reported to the server as a warning `event` naming them.
//!
//! Pure: [`super::host`] reads the facts on Windows; the tests feed the prototype's P2 cases.

use std::path::{Path, PathBuf};

use crate::callers::{same_path, SID_SYSTEM};
use crate::util::{clean_text_max, rfc3339_unix};
use crate::wire::v2::HostFacts;

/// The integrity RID of the system level (`SECURITY_MANDATORY_SYSTEM_RID`).
pub const RID_SYSTEM: u32 = 0x4000;
const RID_HIGH: u32 = 0x3000;
const RID_MEDIUM: u32 = 0x2000;
const RID_LOW: u32 = 0x1000;
/// The service whose process starts `consent.exe`.
pub const APPINFO_SERVICE: &str = "Appinfo";
/// The subject the image's signer must carry: common name and organization (read from the certificate the broker
/// verified, never from the file's version resource).
const WINDOWS_SIGNER_CN: &str = "Microsoft Windows";
const WINDOWS_SIGNER_O: &str = "Microsoft Corporation";
/// `FILETIME` ticks between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// One consumer check (section 11.1), in the order the contract lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// The image, read from the process handle, is `%SystemRoot%\System32\consent.exe`.
    Image,
    /// The token user is SYSTEM.
    User,
    /// The token's integrity level is system.
    Integrity,
    /// The token's session is the pipe client's session, and not session 0.
    Session,
    /// The parent is the running process of the Application Information service, older than the client.
    Parent,
    /// The image is signed by Microsoft Windows (a signature that cannot be read is a refusal).
    Signer,
    /// The pipe's client process, read again after every other fact, is that process.
    PipeClient,
}

impl Check {
    pub fn name(self) -> &'static str {
        match self {
            Check::Image => "image",
            Check::User => "user",
            Check::Integrity => "integrity",
            Check::Session => "session",
            Check::Parent => "parent",
            Check::Signer => "signer",
            Check::PipeClient => "pipe_client",
        }
    }
}

/// The signature of the client's image file, as the broker verified it from its own handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerFacts {
    /// The file could not be opened or its signature could not be read.
    Unreadable,
    /// `state` is a `wire::signature_state` value; `subject` the signer certificate's subject (X.500, most
    /// significant part last reversed, as `CertNameToStrW` gives it).
    Read { state: String, subject: Option<String> },
}

/// The client's parent, read now by the process ID Windows recorded for the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentFacts {
    pub pid: u32,
    /// `FILETIME` ticks.
    pub created: u64,
    pub image: Option<PathBuf>,
}

/// What the broker read about an elevation pipe client, from the connection and the process handle it holds (never
/// from a message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub pid: u32,
    /// `FILETIME` ticks.
    pub created: u64,
    pub image: PathBuf,
    pub user_sid: String,
    pub integrity_rid: Option<u32>,
    pub token_session: u32,
    pub pipe_session: u32,
    /// `None` when Windows recorded no parent, or the parent no longer runs or cannot be opened.
    pub parent: Option<ParentFacts>,
    /// The process ID of the Application Information service, when it runs.
    pub appinfo_pid: Option<u32>,
    pub signer: SignerFacts,
    pub pipe_client_pid: Option<u32>,
    /// When the broker accepted the connection (`FILETIME` ticks): the client must be older.
    pub connected_at: u64,
}

/// The broker's conclusion about a pipe client: the facts it reports, and every check that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// `verified` is true exactly when `failed` is empty.
    pub facts: HostFacts,
    pub failed: Vec<Check>,
}

impl Verdict {
    pub fn verified(&self) -> bool {
        self.failed.is_empty()
    }

    /// The names of the failed checks, for the `native_consumer_refused` event.
    pub fn failed_names(&self) -> Vec<&'static str> {
        self.failed.iter().map(|c| c.name()).collect()
    }
}

/// `%SystemRoot%\System32\consent.exe` under `windows`.
pub fn consent_path(windows: &Path) -> PathBuf {
    windows.join(kajigger_jit_common::consts::CONSENT_EXE_REL)
}

/// The parts of an X.500 name as `CertNameToStrW` writes it (`CN=a, O="b, c", C=US`): `(key, value)` pairs, values
/// unquoted. Commas inside quotes belong to the value.
fn name_parts(name: &str) -> Vec<(String, String)> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' | ';' if !quoted => parts.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    parts.push(current);
    parts
        .into_iter()
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((k.trim().to_ascii_uppercase(), v.trim().to_string()))
        })
        .collect()
}

/// The single value of `key` in a name; `None` when it is missing or appears more than once.
fn name_value(name: &str, key: &str) -> Option<String> {
    let mut values = name_parts(name).into_iter().filter(|(k, _)| k == key).map(|(_, v)| v);
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

/// Whether a verified signature is Windows' own: a trusted chain whose signer is `CN=Microsoft Windows,
/// O=Microsoft Corporation`.
pub fn is_windows_signer(signer: &SignerFacts) -> bool {
    match signer {
        SignerFacts::Read { state, subject } => {
            state == crate::wire::signature_state::TRUSTED
                && subject.as_deref().is_some_and(|s| {
                    name_value(s, "CN").as_deref() == Some(WINDOWS_SIGNER_CN)
                        && name_value(s, "O").as_deref() == Some(WINDOWS_SIGNER_O)
                })
        }
        SignerFacts::Unreadable => false,
    }
}

/// The signer's common name for `host.signer`, cleaned.
fn signer_name(signer: &SignerFacts) -> Option<String> {
    match signer {
        SignerFacts::Read { state, subject } if state != crate::wire::signature_state::UNSIGNED => subject
            .as_deref()
            .and_then(|s| name_value(s, "CN"))
            .map(|cn| clean_text_max(&cn, 200))
            .filter(|cn| !cn.is_empty()),
        _ => None,
    }
}

/// The integrity level's name for `host.integrity`.
pub fn integrity_name(rid: Option<u32>) -> &'static str {
    match rid {
        Some(r) if r >= RID_SYSTEM => "system",
        Some(r) if r >= RID_HIGH => "high",
        Some(r) if r >= RID_MEDIUM => "medium",
        Some(r) if r >= RID_LOW => "low",
        _ => "untrusted",
    }
}

/// `FILETIME` ticks as RFC 3339 (whole seconds).
pub fn filetime_text(ticks: u64) -> String {
    rfc3339_unix((ticks.saturating_sub(FILETIME_UNIX_EPOCH) / 10_000_000) as i64)
}

/// Every consumer check that fails for `p`, in contract order. `consent` is `%SystemRoot%\System32\consent.exe`.
pub fn failed_checks(p: &Probe, consent: &Path) -> Vec<Check> {
    let mut failed = Vec::new();
    if !same_path(&p.image, consent) {
        failed.push(Check::Image);
    }
    if p.user_sid != SID_SYSTEM {
        failed.push(Check::User);
    }
    // Exactly system: a protected-process level is not what `consent.exe` runs at.
    if !p
        .integrity_rid
        .is_some_and(|r| (RID_SYSTEM..RID_SYSTEM + RID_LOW).contains(&r))
    {
        failed.push(Check::Integrity);
    }
    if p.token_session != p.pipe_session || p.pipe_session == 0 {
        failed.push(Check::Session);
    }
    // The recorded parent must be the Application Information service's process as it runs now, and older than the
    // client: a parent ID reused by a process that started later is not the parent.
    let parent_ok = match (&p.parent, p.appinfo_pid) {
        (Some(parent), Some(appinfo)) => parent.pid == appinfo && parent.created < p.created,
        _ => false,
    };
    if !parent_ok {
        failed.push(Check::Parent);
    }
    if !is_windows_signer(&p.signer) {
        failed.push(Check::Signer);
    }
    // The connection's client is this process: its ID, and a process created after the connection was accepted
    // cannot have opened it (a reused ID; security review F3).
    if p.pipe_client_pid != Some(p.pid) || p.created >= p.connected_at {
        failed.push(Check::PipeClient);
    }
    failed
}

/// The verdict on a pipe client, with the facts the broker reports (`host`) whether or not it passed.
pub fn verdict(p: &Probe, consent: &Path) -> Verdict {
    let failed = failed_checks(p, consent);
    let parent_is_appinfo = p
        .parent
        .as_ref()
        .is_some_and(|parent| Some(parent.pid) == p.appinfo_pid && parent.created < p.created);
    let facts = HostFacts {
        image: clean_text_max(&p.image.to_string_lossy(), 520),
        pid: p.pid,
        created_at: filetime_text(p.created),
        session_id: p.token_session,
        user_sid: clean_text_max(&p.user_sid, 200),
        integrity: integrity_name(p.integrity_rid).to_string(),
        signer: signer_name(&p.signer),
        parent_image: p
            .parent
            .as_ref()
            .and_then(|parent| parent.image.as_ref())
            .map(|i| clean_text_max(&i.to_string_lossy(), 520)),
        parent_service: parent_is_appinfo.then(|| APPINFO_SERVICE.to_string()),
        verified: failed.is_empty(),
    };
    Verdict { facts, failed }
}

/// The certified scope's facts about a prompt's session and window (section 11.1). `None` is a fact that could not
/// be read, which fails its check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeFacts {
    pub session_id: u32,
    /// `WTSGetActiveConsoleSessionId`.
    pub console_session: Option<u32>,
    /// `WTSIsRemoteSession` for the prompt's session.
    pub remote: Option<bool>,
    /// The session user's token lists Administrators (`S-1-5-32-544`) in any state, deny-only included.
    pub user_is_admin: Option<bool>,
    /// Windows shows a standard user's elevation prompt on the secure desktop (UAC on, credential prompt on the
    /// secure desktop). The observer confirms the window's own desktop when it reads the prompt (WS5b).
    pub secure_desktop: Option<bool>,
    /// The window handle the provider reported (0 when it had none).
    pub window: u64,
}

/// Why a prompt is outside the certified scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeIssue {
    NotConsole,
    Remote,
    Administrator,
    NotSecureDesktop,
}

impl ScopeIssue {
    pub fn name(self) -> &'static str {
        match self {
            ScopeIssue::NotConsole => "not_console",
            ScopeIssue::Remote => "remote",
            ScopeIssue::Administrator => "administrator",
            ScopeIssue::NotSecureDesktop => "not_secure_desktop",
        }
    }
}

/// Every scope check that fails. Empty: the prompt is in scope.
pub fn scope_issues(s: &ScopeFacts) -> Vec<ScopeIssue> {
    let mut issues = Vec::new();
    if s.console_session != Some(s.session_id) || s.session_id == 0 {
        issues.push(ScopeIssue::NotConsole);
    }
    if s.remote != Some(false) {
        issues.push(ScopeIssue::Remote);
    }
    if s.user_is_admin != Some(false) {
        issues.push(ScopeIssue::Administrator);
    }
    if s.secure_desktop != Some(true) || s.window == 0 {
        issues.push(ScopeIssue::NotSecureDesktop);
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOWS: &str = r"C:\Windows";
    /// 2026-12-07T18:00:00Z in FILETIME ticks.
    const T0: u64 = FILETIME_UNIX_EPOCH + 1_796_666_400 * 10_000_000;
    const SECOND: u64 = 10_000_000;
    const APPINFO: u32 = 1180;
    const USER: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const WINDOWS_SUBJECT: &str = "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";

    fn consent() -> PathBuf {
        consent_path(Path::new(WINDOWS))
    }

    fn windows_signed() -> SignerFacts {
        SignerFacts::Read {
            state: "trusted".into(),
            subject: Some(WINDOWS_SUBJECT.into()),
        }
    }

    fn svchost() -> Option<ParentFacts> {
        Some(ParentFacts {
            pid: APPINFO,
            created: T0 - 3600 * SECOND,
            image: Some(PathBuf::from(r"C:\Windows\System32\svchost.exe")),
        })
    }

    /// A genuine prompt: `consent.exe` as SYSTEM in session 2, started by the Appinfo service.
    fn genuine() -> Probe {
        Probe {
            pid: 4242,
            created: T0,
            image: consent(),
            user_sid: SID_SYSTEM.into(),
            integrity_rid: Some(RID_SYSTEM),
            token_session: 2,
            pipe_session: 2,
            parent: svchost(),
            appinfo_pid: Some(APPINFO),
            signer: windows_signed(),
            pipe_client_pid: Some(4242),
            connected_at: T0 + 3600 * SECOND,
        }
    }

    fn failed(p: &Probe) -> Vec<Check> {
        failed_checks(p, &consent())
    }

    #[test]
    fn a_genuine_prompt_is_verified_with_the_sample_facts() {
        let v = verdict(&genuine(), &consent());
        assert!(v.verified(), "{v:?}");
        let sample: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../../docs/jit-samples/up-native-attempt.json"
        ))
        .unwrap();
        let want: HostFacts = serde_json::from_value(sample["host"].clone()).unwrap();
        assert_eq!(v.facts, want);
    }

    /// Prototype P2: our program, and our program renamed `consent.exe` in another folder, as LocalSystem in session
    /// 0 and as the user in session 1, presenting a held attempt's real id. Refused on image, signature and parent,
    /// and also user, integrity or session where those differ.
    #[test]
    fn impostors_in_session_0_and_as_the_user_are_refused() {
        for image in [r"C:\Lab\impostor.exe", r"C:\Lab\consent.exe"] {
            let unsigned = SignerFacts::Read {
                state: "unsigned".into(),
                subject: None,
            };
            let as_system_in_0 = Probe {
                pid: 5000,
                image: image.into(),
                token_session: 0,
                pipe_session: 0,
                parent: None,
                signer: unsigned.clone(),
                pipe_client_pid: Some(5000),
                connected_at: T0 + 3600 * SECOND,
                ..genuine()
            };
            assert_eq!(
                failed(&as_system_in_0),
                vec![Check::Image, Check::Session, Check::Parent, Check::Signer]
            );
            let as_user_in_1 = Probe {
                user_sid: USER.into(),
                integrity_rid: Some(RID_MEDIUM),
                token_session: 1,
                pipe_session: 1,
                ..as_system_in_0.clone()
            };
            assert_eq!(
                failed(&as_user_in_1),
                vec![
                    Check::Image,
                    Check::User,
                    Check::Integrity,
                    Check::Parent,
                    Check::Signer
                ]
            );
            assert!(!verdict(&as_user_in_1, &consent()).facts.verified);
        }
    }

    /// Prototype P2: the same, as LocalSystem in the console session on the secure desktop (the closest a program
    /// gets to `consent.exe` without being it): refused on image, signature and parent only.
    #[test]
    fn an_impostor_as_system_in_the_console_session_is_refused_on_image_signature_and_parent() {
        let p = Probe {
            pid: 5100,
            image: r"C:\Lab\consent.exe".into(),
            parent: Some(ParentFacts {
                pid: 3300,
                created: T0 - SECOND,
                image: Some(r"C:\Lab\labhand.exe".into()),
            }),
            signer: SignerFacts::Read {
                state: "unsigned".into(),
                subject: None,
            },
            pipe_client_pid: Some(5100),
            connected_at: T0 + 3600 * SECOND,
            ..genuine()
        };
        assert_eq!(failed(&p), vec![Check::Image, Check::Parent, Check::Signer]);
    }

    /// Prototype P2: the ordinary credential dialog runs in `CredentialUIBroker.exe` as the user at medium
    /// integrity: refused on image, user, integrity and parent (its signature is Windows', its session the user's).
    #[test]
    fn the_ordinary_credential_dialog_is_refused() {
        let p = Probe {
            pid: 6000,
            image: r"C:\Windows\System32\CredentialUIBroker.exe".into(),
            user_sid: USER.into(),
            integrity_rid: Some(RID_MEDIUM),
            token_session: 1,
            pipe_session: 1,
            parent: Some(ParentFacts {
                pid: 900,
                created: T0 - 60 * SECOND,
                image: Some(r"C:\Windows\System32\svchost.exe".into()),
            }),
            pipe_client_pid: Some(6000),
            connected_at: T0 + 3600 * SECOND,
            ..genuine()
        };
        assert_eq!(
            failed(&p),
            vec![Check::Image, Check::User, Check::Integrity, Check::Parent]
        );
    }

    /// Prototype P2 and lesson 10: the secure credential dialog runs in `LogonUI.exe` as LocalSystem on the secure
    /// desktop of the user's session, parent `winlogon.exe`, with a Windows signature. Only the image and the parent
    /// tell it from `consent.exe`; both checks stay.
    #[test]
    fn the_secure_credential_dialog_is_refused_on_image_and_parent_alone() {
        let p = Probe {
            pid: 7000,
            image: r"C:\Windows\System32\LogonUI.exe".into(),
            token_session: 1,
            pipe_session: 1,
            parent: Some(ParentFacts {
                pid: 640,
                created: T0 - 3600 * SECOND,
                image: Some(r"C:\Windows\System32\winlogon.exe".into()),
            }),
            pipe_client_pid: Some(7000),
            connected_at: T0 + 3600 * SECOND,
            ..genuine()
        };
        assert_eq!(failed(&p), vec![Check::Image, Check::Parent]);
    }

    #[test]
    fn the_parent_must_be_the_running_appinfo_process_and_older_than_the_client() {
        // The Appinfo service is not running, or its process ID is unknown.
        assert_eq!(
            failed(&Probe {
                appinfo_pid: None,
                ..genuine()
            }),
            vec![Check::Parent]
        );
        // The recorded parent ID now names a process started after the client (the real parent ended and the ID
        // was reused, here by a restarted Appinfo).
        let reused = Probe {
            parent: Some(ParentFacts {
                pid: APPINFO,
                created: T0 + SECOND,
                image: Some(r"C:\Windows\System32\svchost.exe".into()),
            }),
            ..genuine()
        };
        assert_eq!(failed(&reused), vec![Check::Parent]);
        assert_eq!(verdict(&reused, &consent()).facts.parent_service, None);
        let same_instant = Probe {
            parent: Some(ParentFacts {
                created: T0,
                ..svchost().unwrap()
            }),
            ..genuine()
        };
        assert_eq!(failed(&same_instant), vec![Check::Parent]);
        assert_eq!(
            failed(&Probe {
                parent: None,
                ..genuine()
            }),
            vec![Check::Parent]
        );
    }

    #[test]
    fn the_pipe_client_must_be_the_process_examined() {
        assert_eq!(
            failed(&Probe {
                pipe_client_pid: Some(4243),
                connected_at: T0 + 3600 * SECOND,
                ..genuine()
            }),
            vec![Check::PipeClient]
        );
        assert_eq!(
            failed(&Probe {
                pipe_client_pid: None,
                ..genuine()
            }),
            vec![Check::PipeClient]
        );
        // A process created after the connection was accepted did not open it: its ID was reused (F3).
        for created in [T0 + 3600 * SECOND, T0 + 3601 * SECOND] {
            assert_eq!(failed(&Probe { created, ..genuine() }), vec![Check::PipeClient]);
        }
    }

    #[test]
    fn sessions_integrity_and_paths() {
        assert_eq!(
            failed(&Probe {
                token_session: 3,
                ..genuine()
            }),
            vec![Check::Session]
        );
        for rid in [None, Some(RID_HIGH), Some(0x5000)] {
            assert_eq!(
                failed(&Probe {
                    integrity_rid: rid,
                    ..genuine()
                }),
                vec![Check::Integrity],
                "{rid:?}"
            );
        }
        // Case and the `\\?\` prefix do not matter; any other spelling is refused (the safe direction).
        for ok in [
            r"c:\windows\system32\CONSENT.EXE",
            r"\\?\C:\Windows\System32\consent.exe",
        ] {
            assert!(failed(&Probe {
                image: ok.into(),
                ..genuine()
            })
            .is_empty());
        }
        for bad in [
            r"C:\Windows\SysWOW64\consent.exe",
            r"C:\Windows\System32\..\System32\consent.exe",
            r"\\localhost\c$\Windows\System32\consent.exe",
        ] {
            assert_eq!(
                failed(&Probe {
                    image: bad.into(),
                    ..genuine()
                }),
                vec![Check::Image],
                "{bad}"
            );
        }
    }

    #[test]
    fn only_a_trusted_windows_signature_counts() {
        let with = |state: &str, subject: Option<&str>| SignerFacts::Read {
            state: state.into(),
            subject: subject.map(String::from),
        };
        assert!(is_windows_signer(&windows_signed()));
        assert!(!is_windows_signer(&SignerFacts::Unreadable));
        for bad in [
            with("untrusted_root", Some(WINDOWS_SUBJECT)),
            with("invalid", Some(WINDOWS_SUBJECT)),
            with("unsigned", None),
            with("trusted", None),
            with(
                "trusted",
                Some("CN=Microsoft Windows Publisher, O=Microsoft Corporation, C=US"),
            ),
            with("trusted", Some("CN=Microsoft Windows, O=Contoso Ltd., C=US")),
            with(
                "trusted",
                Some(r#"CN="Microsoft Windows, O=Microsoft Corporation", O=Contoso, C=US"#),
            ),
            with(
                "trusted",
                Some("CN=Microsoft Windows, CN=Contoso, O=Microsoft Corporation"),
            ),
        ] {
            assert!(!is_windows_signer(&bad), "{bad:?}");
        }
        assert_eq!(
            failed(&Probe {
                signer: SignerFacts::Unreadable,
                ..genuine()
            }),
            vec![Check::Signer]
        );
        let quoted = r#"CN=Microsoft Windows, O="Microsoft Corporation", C=US"#;
        assert!(is_windows_signer(&with("trusted", Some(quoted))));
        assert_eq!(name_value(r#"O="a ""b"", c""#, "O").as_deref(), Some(r#"a "b", c"#));
    }

    #[test]
    fn reported_facts_are_cleaned_and_named() {
        assert_eq!(integrity_name(Some(0x4000)), "system");
        assert_eq!(integrity_name(Some(0x3000)), "high");
        assert_eq!(integrity_name(Some(0x2000)), "medium");
        assert_eq!(integrity_name(Some(0x1000)), "low");
        assert_eq!(integrity_name(Some(0)), "untrusted");
        assert_eq!(integrity_name(None), "untrusted");
        assert_eq!(filetime_text(T0), "2026-12-07T18:00:00Z");
        assert_eq!(filetime_text(0), "1970-01-01T00:00:00Z");
        let p = Probe {
            image: "C:\\Lab\\a\u{202e}b.exe".into(),
            ..genuine()
        };
        assert_eq!(verdict(&p, &consent()).facts.image, r"C:\Lab\ab.exe");
    }

    fn in_scope() -> ScopeFacts {
        ScopeFacts {
            session_id: 1,
            console_session: Some(1),
            remote: Some(false),
            user_is_admin: Some(false),
            secure_desktop: Some(true),
            window: 0x1234,
        }
    }

    #[test]
    fn the_certified_scope_is_checked_per_prompt_and_unknown_facts_fail() {
        assert!(scope_issues(&in_scope()).is_empty());
        let cases = [
            (
                ScopeFacts {
                    console_session: Some(2),
                    ..in_scope()
                },
                vec![ScopeIssue::NotConsole],
            ),
            (
                ScopeFacts {
                    console_session: None,
                    ..in_scope()
                },
                vec![ScopeIssue::NotConsole],
            ),
            (
                ScopeFacts {
                    session_id: 0,
                    console_session: Some(0),
                    ..in_scope()
                },
                vec![ScopeIssue::NotConsole],
            ),
            (
                ScopeFacts {
                    remote: Some(true),
                    ..in_scope()
                },
                vec![ScopeIssue::Remote],
            ),
            (
                ScopeFacts {
                    remote: None,
                    ..in_scope()
                },
                vec![ScopeIssue::Remote],
            ),
            (
                ScopeFacts {
                    user_is_admin: Some(true),
                    ..in_scope()
                },
                vec![ScopeIssue::Administrator],
            ),
            (
                ScopeFacts {
                    user_is_admin: None,
                    ..in_scope()
                },
                vec![ScopeIssue::Administrator],
            ),
            (
                ScopeFacts {
                    secure_desktop: Some(false),
                    ..in_scope()
                },
                vec![ScopeIssue::NotSecureDesktop],
            ),
            (
                ScopeFacts {
                    window: 0,
                    ..in_scope()
                },
                vec![ScopeIssue::NotSecureDesktop],
            ),
        ];
        for (facts, want) in cases {
            assert_eq!(scope_issues(&facts), want, "{facts:?}");
        }
    }

    /// Read-only: `consent.exe` on this machine carries the signature the check expects.
    #[test]
    fn consent_on_this_machine_is_signed_by_windows() {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| WINDOWS.into());
        let path = consent_path(Path::new(&windows));
        let signer = super::super::host::signer_at(&path);
        assert!(is_windows_signer(&signer), "{signer:?}");
        assert_eq!(signer_name(&signer).as_deref(), Some(WINDOWS_SIGNER_CN));
    }
}
