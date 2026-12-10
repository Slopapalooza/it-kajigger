//! What the prompt side and the Security log add to a released native lease (D27, contract section 11.5). WS5b.
//!
//! The exchange states, the workload, the first process and its comparison with the held file are WS3's
//! (`broker::sidlease`: `next_exchange`, `next_workload`, `on_first_process`, which also raises `native_mismatch` and
//! `native_first_process_unseen`, the latter only in the two cases of contract item 80: the first process ended before
//! it could be opened with nothing of the account still running, or the account signed in and no process was ever
//! seen). The native route feeds it what only the prompt side sees, and this module holds the pure rules for that:
//!
//! - [`classify_failure`]: a 4625 for the account marks the release `failed` (`sign_in_failed`) only when its caller
//!   is the verified host by process ID and image, other than the type 11 `0xC000010B` one every good release logs
//!   (H17). From any other caller (a `runas` or a network attempt with a wrong password) it changes nothing and is an
//!   event (`native_foreign_sign_in_failure`, N4). The logon session decides; security-log events only confirm,
//!   because audit policy can turn them off.
//! - [`quiet_end_failed`]: the third failure signal (N16, provisional until matrix check 5): the released instance
//!   said `bye` or its connection ended, and [`QUIET_END_WAIT`] later the host still lives with no logon session for
//!   the account.
//! - A logon session seen after `failed` wins: the exchange becomes `authenticated` (WS3's fold) and a warning event
//!   records the contradiction ([`EVENT_SIGN_IN_AFTER_FAILURE`], raised by `watch`).

use std::time::Duration;

/// Event categories the native watch raises (contract section 11.5).
pub const EVENT_FOREIGN_FAILURE: &str = "native_foreign_sign_in_failure";
pub const EVENT_SIGN_IN_AFTER_FAILURE: &str = "native_sign_in_after_failure";

/// How long after the released instance went away the host must still live, with no logon session, for N16.
pub const QUIET_END_WAIT: Duration = Duration::from_secs(5);

/// The logon type and status of the 4625 every good release logs beside its 4624 events (prototype P4 and P6, H17).
pub const RELEASE_NOISE_LOGON_TYPE: u32 = 11;
pub const STATUS_INVALID_LOGON_TYPE: u32 = 0xC000_010B;

/// The NULL SID: what a 4625 carries when Windows did not resolve the account.
const NULL_SID: &str = "S-1-0-0";

/// The temporary account a native lease prepared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub sid: String,
    pub name: String,
    /// The computer's name: a local account's domain in the Security log.
    pub domain: String,
}

/// The fields of a 4625 (failed sign-in) that matter here. Which of them Windows fills is a lab check (section 12).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FailedSignIn {
    pub target_sid: Option<String>,
    pub target_name: String,
    pub target_domain: String,
    pub logon_type: u32,
    pub status: u32,
    pub sub_status: u32,
    /// The process that asked for the sign-in.
    pub caller_pid: Option<u32>,
    pub caller_image: Option<String>,
}

/// The verified host of the prompt the credential went to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub pid: u32,
    pub image: String,
}

/// What a 4625 means for a native lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureSignal {
    /// Not about this account.
    NotThisAccount,
    /// The type 11 `0xC000010B` 4625 the verified host logs on every good release: normal, raises nothing (H17).
    ReleaseNoise,
    /// The verified host's sign-in failed: Windows rejected the credential (`failed`, `sign_in_failed`).
    Rejected,
    /// Someone else tried the account (a `runas`, a network sign-in): changes nothing; an event (N4).
    Foreign,
}

/// Whether a 4625 names the account: by SID when Windows resolved one, otherwise by name and the computer's domain.
fn names_account(f: &FailedSignIn, a: &Account) -> bool {
    match f.target_sid.as_deref().filter(|s| !s.is_empty() && *s != NULL_SID) {
        Some(sid) => sid.eq_ignore_ascii_case(&a.sid),
        None => {
            f.target_name.eq_ignore_ascii_case(&a.name)
                && (f.target_domain.is_empty() || f.target_domain.eq_ignore_ascii_case(&a.domain))
        }
    }
}

/// What a 4625 means (section 11.5, H17, N4). The caller must be the verified host by process ID and image; anything
/// short of that is foreign, and foreign never marks the release failed.
pub fn classify_failure(f: &FailedSignIn, account: &Account, host: &Host) -> FailureSignal {
    if !names_account(f, account) {
        return FailureSignal::NotThisAccount;
    }
    let from_host = f.caller_pid == Some(host.pid)
        && f.caller_image
            .as_deref()
            .is_some_and(|image| same_path(image, &host.image));
    if !from_host {
        return FailureSignal::Foreign;
    }
    if f.logon_type == RELEASE_NOISE_LOGON_TYPE && f.status == STATUS_INVALID_LOGON_TYPE {
        FailureSignal::ReleaseNoise
    } else {
        FailureSignal::Rejected
    }
}

/// N16: after the released instance said `bye` or its connection ended, and [`QUIET_END_WAIT`] passed, the host
/// still lives and no logon session for the account appeared. A good release ends the prompt; a rejected one keeps it
/// open for another try.
pub fn quiet_end_failed(host_alive: bool, signed_in: bool) -> bool {
    host_alive && !signed_in
}

/// The same path, ignoring case and a `\\?\` prefix.
fn same_path(a: &str, b: &str) -> bool {
    let strip = |p: &str| p.strip_prefix(r"\\?\").unwrap_or(p).to_string();
    strip(a).eq_ignore_ascii_case(&strip(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> Account {
        Account {
            sid: "S-1-5-21-1-2-3-1050".into(),
            name: "itkj-jit-4f2a".into(),
            domain: "PC01".into(),
        }
    }

    fn host() -> Host {
        Host {
            pid: 4242,
            image: r"C:\Windows\System32\consent.exe".into(),
        }
    }

    /// The 4625 of prototype P4 (`results.jsonl`): type 11, `0xc000010b`, sub-status 0, caller `consent.exe`.
    fn release_noise() -> FailedSignIn {
        FailedSignIn {
            target_sid: Some(NULL_SID.into()),
            target_name: "itkj-jit-4f2a".into(),
            target_domain: "PC01".into(),
            logon_type: 11,
            status: 0xC000_010B,
            sub_status: 0,
            caller_pid: Some(4242),
            caller_image: Some(r"C:\Windows\System32\consent.exe".into()),
        }
    }

    #[test]
    fn the_release_noise_raises_nothing() {
        assert_eq!(
            classify_failure(&release_noise(), &account(), &host()),
            FailureSignal::ReleaseNoise
        );
    }

    #[test]
    fn only_the_verified_host_marks_a_release_failed() {
        let wrong = FailedSignIn {
            logon_type: 2,
            status: 0xC000_006D,
            sub_status: 0xC000_006A,
            ..release_noise()
        };
        assert_eq!(classify_failure(&wrong, &account(), &host()), FailureSignal::Rejected);
        // Type 11 with another status from the host is a rejection too.
        let other = FailedSignIn {
            status: 0xC000_006D,
            ..release_noise()
        };
        assert_eq!(classify_failure(&other, &account(), &host()), FailureSignal::Rejected);
        // Another caller: a `runas` with a wrong password, a network sign-in, another consent.exe, no caller.
        for f in [
            FailedSignIn {
                caller_pid: Some(777),
                caller_image: Some(r"C:\Windows\System32\runas.exe".into()),
                ..wrong.clone()
            },
            FailedSignIn {
                caller_pid: Some(777),
                ..wrong.clone()
            },
            FailedSignIn {
                caller_image: Some(r"C:\Users\pat\consent.exe".into()),
                ..wrong.clone()
            },
            FailedSignIn {
                caller_pid: None,
                caller_image: None,
                logon_type: 3,
                ..wrong.clone()
            },
        ] {
            assert_eq!(
                classify_failure(&f, &account(), &host()),
                FailureSignal::Foreign,
                "{f:?}"
            );
        }
    }

    #[test]
    fn a_4625_for_another_account_is_not_ours() {
        let other_name = FailedSignIn {
            target_name: "administrator".into(),
            ..release_noise()
        };
        assert_eq!(
            classify_failure(&other_name, &account(), &host()),
            FailureSignal::NotThisAccount
        );
        let other_domain = FailedSignIn {
            target_domain: "CONTOSO".into(),
            ..release_noise()
        };
        assert_eq!(
            classify_failure(&other_domain, &account(), &host()),
            FailureSignal::NotThisAccount
        );
        // A resolved SID decides over the name.
        let other_sid = FailedSignIn {
            target_sid: Some("S-1-5-21-9-9-9-500".into()),
            ..release_noise()
        };
        assert_eq!(
            classify_failure(&other_sid, &account(), &host()),
            FailureSignal::NotThisAccount
        );
        let our_sid = FailedSignIn {
            target_sid: Some("s-1-5-21-1-2-3-1050".into()),
            target_name: String::new(),
            ..release_noise()
        };
        assert_eq!(
            classify_failure(&our_sid, &account(), &host()),
            FailureSignal::ReleaseNoise
        );
    }

    #[test]
    fn the_quiet_end_signal() {
        assert!(quiet_end_failed(true, false));
        assert!(!quiet_end_failed(false, false), "a good release ends the prompt");
        assert!(!quiet_end_failed(true, true), "a sign-in wins");
    }
}
