//! Who may use each pipe (contract section 3), decided from what the connection says about the caller, never from
//! a message. Pure: the Windows layer fills [`Caller`]; tests inject values.

use std::path::{Path, PathBuf};

pub const SID_SYSTEM: &str = "S-1-5-18";
const SID_ANONYMOUS: &str = "S-1-5-7";
const SID_LOCAL_SERVICE: &str = "S-1-5-19";
const SID_NETWORK_SERVICE: &str = "S-1-5-20";

/// `SECURITY_IMPERSONATION_LEVEL` values.
#[allow(dead_code)] // Named for the tests and for reading.
pub const LEVEL_IDENTIFICATION: u32 = 1;
pub const LEVEL_IMPERSONATION: u32 = 2;

/// What the connection says about the caller.
#[derive(Debug, Clone)]
pub struct Caller {
    pub pid: u32,
    pub pipe_session_id: u32,
    pub process_session_id: u32,
    pub token_session_id: u32,
    pub image: PathBuf,
    /// From the client's thread token (what the connection presents).
    pub user_sid: String,
    pub user_name: String,
    pub logon_id: u64,
    /// `TokenImpersonationLevel` of the thread token (1 identification, 2 impersonation, 3 delegation).
    pub impersonation_level: u32,
    /// From the client process's own token.
    pub process_user_sid: String,
    pub process_logon_id: u64,
}

#[cfg(windows)]
impl From<crate::sys::pipe::ClientIdentity> for Caller {
    fn from(c: crate::sys::pipe::ClientIdentity) -> Caller {
        Caller {
            pid: c.pid,
            pipe_session_id: c.pipe_session_id,
            process_session_id: c.process_session_id,
            token_session_id: c.token_session_id,
            image: c.image,
            user_sid: c.user_sid,
            user_name: c.user_name,
            logon_id: c.logon_id,
            impersonation_level: c.impersonation_level,
            process_user_sid: c.process_user_sid,
            process_logon_id: c.process_logon_id,
        }
    }
}

/// Compares two Win32 paths: case-insensitive, `\\?\` prefix ignored, no other normalization (a caller whose
/// image path is spelled differently is refused, which is the safe direction).
pub fn same_path(a: &Path, b: &Path) -> bool {
    fn norm(p: &Path) -> String {
        let s = p.to_string_lossy();
        let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
        s.to_lowercase()
    }
    norm(a) == norm(b)
}

fn sessions_agree(c: &Caller) -> bool {
    c.pipe_session_id == c.process_session_id && c.process_session_id == c.token_session_id
}

/// The UI pipe: a signed-in user in an interactive session. Service accounts, anonymous callers, and session 0
/// are refused. The client must allow impersonation (the `jit-common` client does on this pipe), and the token it
/// presents must be its process's own (same user and logon session), so a process cannot speak for a token it
/// merely holds at identification level. Whether the caller is one of the module's temporary accounts is checked
/// by the broker (it knows their SIDs).
pub fn check_ui(c: &Caller) -> Result<(), &'static str> {
    if c.impersonation_level < LEVEL_IMPERSONATION {
        return Err("the caller does not allow impersonation");
    }
    if c.user_sid != c.process_user_sid || c.logon_id != c.process_logon_id {
        return Err("the caller presents a token that is not its process's own");
    }
    if !sessions_agree(c) {
        return Err("the caller's sessions do not agree");
    }
    if c.process_session_id == 0 {
        return Err("callers in session 0 are not served");
    }
    if matches!(
        c.user_sid.as_str(),
        SID_SYSTEM | SID_LOCAL_SERVICE | SID_NETWORK_SERVICE | SID_ANONYMOUS
    ) {
        return Err("service accounts are not served");
    }
    if !crate::util::is_sid(&c.user_sid) || c.logon_id == 0 {
        return Err("the caller has no usable identity");
    }
    Ok(())
}

/// The logon pipe: `%SystemRoot%\System32\LogonUI.exe` running as SYSTEM in the session named in `begin`.
pub fn check_logon(c: &Caller, system32: &Path, session_id: u32) -> Result<(), &'static str> {
    if !same_path(&c.image, &system32.join("LogonUI.exe")) {
        return Err("only the Windows sign-in screen may use this pipe");
    }
    if c.user_sid != SID_SYSTEM {
        return Err("the sign-in screen must run as SYSTEM");
    }
    if !sessions_agree(c) || c.process_session_id != session_id {
        return Err("the session does not match");
    }
    Ok(())
}

/// The agent pipe: `%ProgramFiles%\ITKJ\Endpoint Agent\itkj-agent.exe` running as SYSTEM in session 0, and, when
/// the agent service's process ID is known, that process.
pub fn check_agent(c: &Caller, program_files: &Path, agent_service_pid: Option<u32>) -> Result<(), &'static str> {
    let expected = program_files.join(kajigger_jit_common::consts::AGENT_EXE_REL);
    if !same_path(&c.image, &expected) {
        return Err("only the endpoint agent may use this pipe");
    }
    if c.user_sid != SID_SYSTEM || c.process_session_id != 0 || !sessions_agree(c) {
        return Err("the endpoint agent must run as the SYSTEM service");
    }
    if agent_service_pid.is_some_and(|pid| pid != c.pid) {
        return Err("the caller is not the running agent service");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> Caller {
        Caller {
            pid: 1234,
            pipe_session_id: 2,
            process_session_id: 2,
            token_session_id: 2,
            image: PathBuf::from(r"C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe"),
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            user_name: "PC\\pat".into(),
            logon_id: 0xa1b2c3,
            impersonation_level: LEVEL_IMPERSONATION,
            process_user_sid: "S-1-5-21-1-2-3-1001".into(),
            process_logon_id: 0xa1b2c3,
        }
    }

    fn logonui(session: u32) -> Caller {
        Caller {
            pid: 800,
            pipe_session_id: session,
            process_session_id: session,
            token_session_id: session,
            image: PathBuf::from(r"C:\Windows\System32\LogonUI.exe"),
            user_sid: SID_SYSTEM.into(),
            user_name: "NT AUTHORITY\\SYSTEM".into(),
            logon_id: 0x3e7,
            impersonation_level: LEVEL_IDENTIFICATION,
            process_user_sid: SID_SYSTEM.into(),
            process_logon_id: 0x3e7,
        }
    }

    #[test]
    fn ui_callers() {
        assert!(check_ui(&user()).is_ok());
        assert!(check_ui(&Caller {
            process_session_id: 0,
            pipe_session_id: 0,
            token_session_id: 0,
            ..user()
        })
        .is_err());
        assert!(check_ui(&Caller {
            user_sid: SID_SYSTEM.into(),
            ..user()
        })
        .is_err());
        assert!(check_ui(&Caller {
            token_session_id: 3,
            ..user()
        })
        .is_err());
        assert!(check_ui(&Caller {
            logon_id: 0,
            process_logon_id: 0,
            ..user()
        })
        .is_err());
    }

    #[test]
    fn ui_callers_must_allow_impersonation_and_present_their_own_token() {
        assert!(
            check_ui(&Caller {
                impersonation_level: 3,
                ..user()
            })
            .is_ok(),
            "delegation is more than enough"
        );
        assert!(check_ui(&Caller {
            impersonation_level: LEVEL_IDENTIFICATION,
            ..user()
        })
        .is_err());
        assert!(check_ui(&Caller {
            impersonation_level: 0,
            ..user()
        })
        .is_err());
        // A thread token of another user, or of another logon session of the same user.
        assert!(check_ui(&Caller {
            process_user_sid: "S-1-5-21-1-2-3-1002".into(),
            ..user()
        })
        .is_err());
        assert!(check_ui(&Caller {
            process_logon_id: 0xa1b2c4,
            ..user()
        })
        .is_err());
        assert!(check_ui(&Caller {
            user_sid: "S-1-5-21-1-2-3-1002".into(),
            ..user()
        })
        .is_err());
    }

    #[test]
    fn the_logon_pipe_needs_no_impersonation() {
        let sys32 = Path::new(r"C:\Windows\System32");
        assert!(check_logon(
            &Caller {
                impersonation_level: LEVEL_IDENTIFICATION,
                ..logonui(1)
            },
            sys32,
            1
        )
        .is_ok());
    }

    #[test]
    fn only_logonui_as_system_in_the_named_session() {
        let sys32 = Path::new(r"C:\Windows\System32");
        assert!(check_logon(&logonui(1), sys32, 1).is_ok());
        assert!(check_logon(
            &Caller {
                image: PathBuf::from(r"\\?\C:\WINDOWS\system32\logonui.exe"),
                ..logonui(1)
            },
            sys32,
            1
        )
        .is_ok());
        assert!(check_logon(&logonui(1), sys32, 2).is_err());
        assert!(check_logon(
            &Caller {
                image: PathBuf::from(r"C:\Users\pat\LogonUI.exe"),
                ..logonui(1)
            },
            sys32,
            1
        )
        .is_err());
        assert!(check_logon(
            &Caller {
                user_sid: "S-1-5-21-1-2-3-1001".into(),
                ..logonui(1)
            },
            sys32,
            1
        )
        .is_err());
        assert!(check_logon(
            &Caller {
                image: PathBuf::from(r"C:\Windows\System32\consent.exe"),
                ..logonui(1)
            },
            sys32,
            1
        )
        .is_err());
    }

    #[test]
    fn only_the_agent_service() {
        let pf = Path::new(r"C:\Program Files");
        let agent = Caller {
            pid: 500,
            pipe_session_id: 0,
            process_session_id: 0,
            token_session_id: 0,
            image: PathBuf::from(r"C:\Program Files\ITKJ\Endpoint Agent\itkj-agent.exe"),
            user_sid: SID_SYSTEM.into(),
            user_name: String::new(),
            logon_id: 0x3e7,
            impersonation_level: LEVEL_IDENTIFICATION,
            process_user_sid: SID_SYSTEM.into(),
            process_logon_id: 0x3e7,
        };
        assert!(check_agent(&agent, pf, Some(500)).is_ok());
        assert!(check_agent(&agent, pf, None).is_ok());
        assert!(check_agent(&agent, pf, Some(501)).is_err());
        assert!(check_agent(
            &Caller {
                image: PathBuf::from(r"C:\Temp\itkj-agent.exe"),
                ..agent.clone()
            },
            pf,
            None
        )
        .is_err());
        assert!(check_agent(
            &Caller {
                process_session_id: 1,
                pipe_session_id: 1,
                token_session_id: 1,
                ..agent.clone()
            },
            pf,
            None
        )
        .is_err());
        assert!(check_agent(
            &Caller {
                user_sid: "S-1-5-21-1-2-3-500".into(),
                ..agent
            },
            pf,
            None
        )
        .is_err());
    }
}
