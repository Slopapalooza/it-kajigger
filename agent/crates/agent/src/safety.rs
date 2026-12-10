//! Safe mode, enforced in one place.
//!
//! Every function in this agent that changes system protection, installs or
//! removes software, controls services or processes, or restarts the machine
//! takes a [`SystemChange`] argument. The only way to obtain one is
//! [`SafeMode::authorize`], which refuses when the agent runs with `--safe`.
//! The type has a private field, so no other module can construct it and no
//! code path can reach a mutating function without passing this gate.

use std::fmt;

use kajigger_common::protocol::{SAFE_MODE_REFUSAL, SAFE_MODE_REFUSED_KINDS};

/// Proof that a system-changing action was authorized. Cannot be built outside this module.
#[derive(Debug)]
pub struct SystemChange {
    _private: (),
}

impl SystemChange {
    /// A second permit for work that moves to another thread. It can only
    /// be made from an existing permit, so it grants nothing new.
    pub fn again(&self) -> SystemChange {
        SystemChange { _private: () }
    }
}

/// Returned when safe mode refuses an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SAFE_MODE_REFUSAL)
    }
}

impl std::error::Error for Refused {}

/// What a job kind is allowed to do.
#[derive(Debug)]
pub enum JobPermit {
    /// The kind never needs to change the system (scripts, scans, inventory).
    Unrestricted,
    /// The kind changes the system and the agent is allowed to do so.
    Change(SystemChange),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafeMode {
    enabled: bool,
}

impl SafeMode {
    pub fn new(enabled: bool) -> SafeMode {
        SafeMode { enabled }
    }

    pub fn is_enabled(self) -> bool {
        self.enabled
    }

    /// The single gate for system-changing actions.
    pub fn authorize(self, what: &str) -> Result<SystemChange, Refused> {
        if self.enabled {
            log::warn!(target: "safety", "refused in safe mode: {what}");
            Err(Refused)
        } else {
            Ok(SystemChange { _private: () })
        }
    }

    /// Decides whether a job kind may run. Kinds listed in protocol section 5
    /// need a [`SystemChange`]; everything else is unrestricted.
    pub fn permit_job(self, kind: &str) -> Result<JobPermit, Refused> {
        if SAFE_MODE_REFUSED_KINDS.contains(&kind) {
            self.authorize(kind).map(JobPermit::Change)
        } else {
            Ok(JobPermit::Unrestricted)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::protocol::JOB_KINDS;

    #[test]
    fn safe_mode_refuses_every_listed_kind() {
        let safe = SafeMode::new(true);
        for kind in SAFE_MODE_REFUSED_KINDS {
            let err = safe.permit_job(kind).expect_err(kind);
            assert_eq!(err.to_string(), "refused: agent is in safe mode");
        }
    }

    #[test]
    fn safe_mode_allows_the_other_kinds() {
        let safe = SafeMode::new(true);
        for kind in JOB_KINDS.iter().filter(|k| !SAFE_MODE_REFUSED_KINDS.contains(k)) {
            assert!(matches!(safe.permit_job(kind), Ok(JobPermit::Unrestricted)), "{kind}");
        }
        for kind in [
            "script",
            "command",
            "patch_scan",
            "av_scan",
            "av_update",
            "inventory",
            "list_processes",
        ] {
            assert!(matches!(safe.permit_job(kind), Ok(JobPermit::Unrestricted)), "{kind}");
        }
    }

    #[test]
    fn normal_mode_grants_changes() {
        let normal = SafeMode::new(false);
        for kind in SAFE_MODE_REFUSED_KINDS {
            assert!(matches!(normal.permit_job(kind), Ok(JobPermit::Change(_))), "{kind}");
        }
        assert!(normal.authorize("firewall").is_ok());
    }

    #[test]
    fn safe_mode_never_authorizes() {
        let safe = SafeMode::new(true);
        for what in ["firewall", "defender preferences", "self-update", "anything"] {
            assert_eq!(safe.authorize(what).expect_err(what), Refused);
        }
    }
}
