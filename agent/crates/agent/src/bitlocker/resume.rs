//! The `bitlocker_resume` job (protocol section 3.3): switch the protectors of the Windows drive on again.
//!
//! For a drive that is fully encrypted while its protection is suspended. The volume is read again on the device first;
//! a drive without a TPM protector or a recovery password is refused before any change, since switching such a drive
//! on could leave nobody able to unlock it. The job succeeds only once the drive reports protection on.

use kajigger_common::protocol::{BitlockerResumePayload, Section};
use serde_json::{json, Value};

use super::enable::{clip, mount_point, Ops, SystemOps, VolumeState};
use super::readiness;
use crate::jobs::output::Outcome;
use crate::jobs::{JobCtx, JobResult};
use crate::proc::CancelFlag;
use crate::safety::SystemChange;

/// The drive Windows runs from.
fn windows_drive() -> String {
    let drive = readiness::drive(&std::env::var("SystemDrive").unwrap_or_default());
    if drive.is_empty() {
        "C:".to_string()
    } else {
        drive
    }
}

/// Why this drive's protection is not switched on, if it is not.
fn refusal(v: &VolumeState, mount: &str) -> Option<String> {
    if v.status != "fully_encrypted" {
        let status = if v.status.is_empty() {
            "in an unknown state".to_string()
        } else {
            v.status.replace('_', " ")
        };
        return Some(format!(
            "{mount} is not fully encrypted ({status}); nothing was changed."
        ));
    }
    // TPM alone, or with a PIN, a startup key, or a network key: all start with it.
    if !v.protectors.iter().any(|p| p.kind.starts_with("tpm")) {
        return Some(format!("{mount} has no TPM protector; nothing was changed."));
    }
    if !v.protectors.iter().any(|p| p.kind == "recovery_password") {
        return Some(format!("{mount} has no recovery password; nothing was changed."));
    }
    None
}

fn result(mount: &str, v: &VolumeState) -> Value {
    json!({
        "mount_point": mount,
        "status": v.status,
        "protection": v.protection,
        "percent": v.percent,
        "method": v.method,
    })
}

/// The job, without the job plumbing. Returns the final `result` or the error.
pub(crate) async fn flow(
    ops: &impl Ops,
    windows_drive: &str,
    permit: &SystemChange,
    payload: &BitlockerResumePayload,
    cancel: &CancelFlag,
    say: &(dyn Fn(&str) + Sync),
) -> Result<Value, String> {
    let mount = mount_point(&payload.mount_point).ok_or("mount_point must be a drive such as C:")?;
    if mount != windows_drive {
        return Err(format!(
            "BitLocker can only be resumed here for the Windows drive ({windows_drive}), not {mount}."
        ));
    }
    let before = ops
        .volume(&mount)
        .await
        .map_err(|e| format!("{mount} could not be read: {e}"))?;
    if before.protection == "on" {
        say(&format!("BitLocker already protects {mount}; nothing was changed."));
        return Ok(result(&mount, &before));
    }
    if let Some(refusal) = refusal(&before, &mount) {
        return Err(refusal);
    }
    if cancel.is_canceled() {
        return Err("Canceled before anything was changed.".into());
    }
    say(&format!(
        "{mount} is encrypted and its protection is suspended. Turning protection on again."
    ));
    ops.resume(permit, &mount)
        .await
        .map_err(|e| format!("Resume-BitLocker failed: {}", clip(&e, 400)))?;
    let after = ops
        .volume(&mount)
        .await
        .map_err(|e| format!("Resume-BitLocker ran, but {mount} could not be read afterward: {e}"))?;
    if after.protection != "on" {
        return Err(format!(
            "Resume-BitLocker ran, but {mount} still reports protection {}.",
            if after.protection.is_empty() {
                "unknown"
            } else {
                after.protection.as_str()
            }
        ));
    }
    say(&format!("BitLocker protects {mount} again."));
    Ok(result(&mount, &after))
}

/// The job handler. It shares the lock of `bitlocker_enable`: one of either at a time.
pub async fn run(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: BitlockerResumePayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(_only_job) = ctx.core.bitlocker.begin_enable() else {
        return JobResult::failed("Another job is changing BitLocker right now; nothing was changed.");
    };
    let reporter = ctx.reporter.clone();
    let say = move |line: &str| reporter.line(line);
    let outcome = match flow(&SystemOps, &windows_drive(), permit, &payload, &ctx.cancel, &say).await {
        Ok(result) => Outcome::success().with_result(result),
        Err(e) => Outcome::failed(e),
    };
    JobResult::done(outcome).refresh(&[Section::Encryption])
}

#[cfg(test)]
mod tests {
    use super::super::enable::{EnableOptions, NewKey, Protector};
    use super::super::readiness::Readiness;
    use super::*;
    use crate::safety::SafeMode;
    use std::sync::Mutex;

    /// A drive whose protection is suspended. Everything but reading and resuming fails the test.
    struct Fake {
        log: Mutex<Vec<&'static str>>,
        volume: Mutex<VolumeState>,
        resume_error: Option<String>,
        /// `Resume-BitLocker` reports success but protection stays off.
        resume_ignored: bool,
    }

    impl Fake {
        fn suspended() -> Fake {
            Fake {
                log: Mutex::new(vec![]),
                volume: Mutex::new(VolumeState {
                    status: "fully_encrypted".into(),
                    protection: "off".into(),
                    percent: 100,
                    method: "XtsAes256".into(),
                    protectors: ["tpm", "recovery_password"].map(protector).to_vec(),
                }),
                resume_error: None,
                resume_ignored: false,
            }
        }
        fn with(change: impl FnOnce(&mut VolumeState)) -> Fake {
            let f = Fake::suspended();
            change(&mut f.volume.lock().expect("v"));
            f
        }
        fn log(&self) -> Vec<&'static str> {
            self.log.lock().expect("log").clone()
        }
    }

    fn protector(kind: &str) -> Protector {
        Protector {
            id: format!("{kind}-id"),
            kind: kind.into(),
        }
    }

    impl Ops for Fake {
        async fn readiness(&self) -> Result<Readiness, String> {
            panic!("resuming runs no prerequisite checks")
        }
        async fn volume(&self, _: &str) -> Result<VolumeState, String> {
            self.log.lock().expect("log").push("volume");
            Ok(self.volume.lock().expect("v").clone())
        }
        async fn add_recovery_password(&self, _: &SystemChange, _: &str) -> Result<NewKey, String> {
            panic!("resuming adds no key")
        }
        async fn enable(&self, _: &SystemChange, _: &str, _: &EnableOptions) -> Result<(), String> {
            panic!("resuming encrypts nothing")
        }
        async fn resume(&self, _: &SystemChange, _: &str) -> Result<(), String> {
            self.log.lock().expect("log").push("resume");
            if let Some(e) = &self.resume_error {
                return Err(e.clone());
            }
            if !self.resume_ignored {
                self.volume.lock().expect("v").protection = "on".into();
            }
            Ok(())
        }
        async fn remove_protector(&self, _: &SystemChange, _: &str, _: &str) -> Result<(), String> {
            panic!("resuming removes no protector")
        }
    }

    async fn go(ops: &Fake, mount: &str, cancel: &CancelFlag) -> Result<Value, String> {
        let permit = SafeMode::new(false).authorize("test").expect("permit");
        let payload = BitlockerResumePayload {
            mount_point: mount.into(),
        };
        flow(ops, "C:", &permit, &payload, cancel, &|_| {}).await
    }

    #[tokio::test]
    async fn a_suspended_drive_is_protected_again() {
        let ops = Fake::suspended();
        let r = go(&ops, "c:\\", &CancelFlag::new()).await.expect("resumed");
        assert_eq!(ops.log(), ["volume", "resume", "volume"]);
        assert_eq!(
            r,
            json!({ "mount_point": "C:", "status": "fully_encrypted", "protection": "on", "percent": 100,
                "method": "XtsAes256" })
        );
        // A PIN next to the TPM counts as a TPM protector.
        let ops = Fake::with(|v| v.protectors[0] = protector("tpm_pin"));
        go(&ops, "C:", &CancelFlag::new()).await.expect("resumed");
    }

    #[tokio::test]
    async fn a_protected_drive_is_left_alone() {
        let ops = Fake::with(|v| v.protection = "on".into());
        let r = go(&ops, "C:", &CancelFlag::new()).await.expect("nothing to do");
        assert_eq!(r["protection"], "on");
        assert_eq!(ops.log(), ["volume"]);
    }

    #[tokio::test]
    async fn anything_else_is_refused_before_a_change() {
        let refused = |change: fn(&mut VolumeState), want: &'static str| async move {
            let ops = Fake::with(change);
            let e = go(&ops, "C:", &CancelFlag::new()).await.expect_err(want);
            assert!(e.contains(want) && e.contains("nothing was changed"), "{e}");
            assert_eq!(ops.log(), ["volume"], "{want}");
        };
        refused(
            |v| v.status = "encryption_in_progress".into(),
            "not fully encrypted (encryption in progress)",
        )
        .await;
        refused(|v| v.status = "fully_decrypted".into(), "not fully encrypted").await;
        refused(|v| v.protectors.retain(|p| p.kind != "tpm"), "no TPM protector").await;
        refused(|v| v.protectors.retain(|p| p.kind == "tpm"), "no recovery password").await;

        let ops = Fake::suspended();
        let e = go(&ops, "D:", &CancelFlag::new()).await.expect_err("a data drive");
        assert!(e.contains("only be resumed here for the Windows drive (C:)"), "{e}");
        let e = go(&ops, r"C:\Windows", &CancelFlag::new()).await.expect_err("a path");
        assert!(e.contains("mount_point"), "{e}");
        assert!(ops.log().is_empty());

        let canceled = CancelFlag::new();
        canceled.cancel();
        let e = go(&ops, "C:", &canceled).await.expect_err("canceled");
        assert!(e.contains("Canceled before anything was changed"), "{e}");
        assert_eq!(ops.log(), ["volume"]);
    }

    #[tokio::test]
    async fn success_needs_protection_on_afterward() {
        let mut ops = Fake::suspended();
        ops.resume_error = Some("Access is denied.".into());
        let e = go(&ops, "C:", &CancelFlag::new()).await.expect_err("failed");
        assert_eq!(e, "Resume-BitLocker failed: Access is denied.");
        let mut ops = Fake::suspended();
        ops.resume_ignored = true;
        let e = go(&ops, "C:", &CancelFlag::new()).await.expect_err("still off");
        assert!(e.contains("still reports protection off"), "{e}");
        assert_eq!(ops.log(), ["volume", "resume", "volume"]);
    }

    #[test]
    fn the_windows_drive_is_a_drive() {
        assert!(mount_point(&windows_drive()).is_some(), "{}", windows_drive());
    }
}
