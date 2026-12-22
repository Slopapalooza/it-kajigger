//! The `bitlocker_enable` job: turn BitLocker on for the Windows drive, recovery key first.
//!
//! The order is what makes it safe:
//!
//! 1. The prerequisite checks run again on the device; anything that fails stops the job before a change.
//! 2. A recovery password protector is added. Nothing is encrypted yet, and the drive works as before.
//! 3. The password goes to the server (`bitlocker_escrow`), over the live connection only, and the job waits
//!    until the server answers that it sealed and stored it (`bitlocker_escrow_ack`). No answer, a refusal, or a
//!    canceled job removes the new protector again: the drive is as it was.
//! 4. Only then the TPM protector is added and encryption starts (`Enable-BitLocker`). If that fails while the
//!    drive is still unencrypted, the protectors the job added are removed again. A drive Windows encrypted already
//!    ("waiting for activation") has nothing to encrypt: `Enable-BitLocker` only adds the TPM protector there, so the
//!    protectors are then switched on (`Resume-BitLocker`, which removes the clear key) and the job succeeds only
//!    once the drive reports protection on.
//!
//! The recovery password never goes to the job output, the log, or the outbox.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use kajigger_common::protocol::{AgentMessage, BitlockerEnablePayload, BitlockerEscrow, RecoveryPassword, Section};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::Instant;

use super::readiness::{self, Readiness, State as Ready};
use super::{key_id, EnableGuard};
use crate::core::Core;
use crate::inventory::encryption::{is_recovery_password, normalize_key_id, snake};
use crate::jobs::output::Outcome;
use crate::jobs::{JobCtx, JobResult};
use crate::proc::CancelFlag;
use crate::safety::SystemChange;

/// How long the job waits for the server to confirm the stored key.
pub const ESCROW_WAIT: Duration = Duration::from_secs(120);
/// How often the key is sent again while no answer has come (the frame is dropped while disconnected).
pub const ESCROW_RESEND: Duration = Duration::from_secs(20);
/// The encryption methods `Enable-BitLocker` takes for the Windows drive.
pub const METHODS: [&str; 4] = ["XtsAes128", "XtsAes256", "Aes128", "Aes256"];

const VOLUME_SCRIPT: &str = r#"
$v = Get-BitLockerVolume -MountPoint $env:KJ_MOUNT
@{ status = [string]$v.VolumeStatus; protection = [string]$v.ProtectionStatus; percent = [int]$v.EncryptionPercentage
   method = [string]$v.EncryptionMethod
   protectors = @($v.KeyProtector | ForEach-Object { @{ id = [string]$_.KeyProtectorId; type = [string]$_.KeyProtectorType } }) } |
    ConvertTo-Json -Depth 4 -Compress
"#;

// The cmdlets print the new recovery password as a warning; warnings are switched off so that it is never in the
// output, and only the JSON below is read.
const ADD_KEY_SCRIPT: &str = r#"
$WarningPreference = 'SilentlyContinue'
$mount = $env:KJ_MOUNT
$before = @((Get-BitLockerVolume -MountPoint $mount).KeyProtector | ForEach-Object { [string]$_.KeyProtectorId })
$null = Add-BitLockerKeyProtector -MountPoint $mount -RecoveryPasswordProtector -WarningAction SilentlyContinue
$new = @((Get-BitLockerVolume -MountPoint $mount).KeyProtector | Where-Object {
    [string]$_.KeyProtectorType -eq 'RecoveryPassword' -and $before -notcontains [string]$_.KeyProtectorId })
@{ keys = @($new | ForEach-Object { @{ id = [string]$_.KeyProtectorId; password = [string]$_.RecoveryPassword } }) } |
    ConvertTo-Json -Depth 4 -Compress
"#;

const ENABLE_SCRIPT: &str = r#"
$WarningPreference = 'SilentlyContinue'
$p = @{ MountPoint = $env:KJ_MOUNT; TpmProtector = $true; WarningAction = 'SilentlyContinue' }
if ($env:KJ_METHOD) { $p.EncryptionMethod = $env:KJ_METHOD }
if ($env:KJ_USED_SPACE_ONLY -eq '1') { $p.UsedSpaceOnly = $true }
if ($env:KJ_SKIP_HARDWARE_TEST -eq '1') { $p.SkipHardwareTest = $true }
$null = Enable-BitLocker @p
'{"ok":true}'
"#;

// Switches the protectors on; on a drive with a clear key this removes it, so the TPM protects the drive from now on.
const RESUME_SCRIPT: &str = r#"
$WarningPreference = 'SilentlyContinue'
$null = Resume-BitLocker -MountPoint $env:KJ_MOUNT -WarningAction SilentlyContinue
'{"ok":true}'
"#;

const REMOVE_SCRIPT: &str = r#"
$WarningPreference = 'SilentlyContinue'
$null = Remove-BitLockerKeyProtector -MountPoint $env:KJ_MOUNT -KeyProtectorId $env:KJ_PROTECTOR -WarningAction SilentlyContinue
'{"ok":true}'
"#;

/// A recovery password protector the job added.
pub struct NewKey {
    /// Uppercase, no braces.
    pub id: String,
    pub password: RecoveryPassword,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Protector {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
}

/// One volume as `Get-BitLockerVolume` reports it, without any password.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct VolumeState {
    pub status: String,
    pub protection: String,
    pub percent: i64,
    pub method: String,
    pub protectors: Vec<Protector>,
}

impl VolumeState {
    fn normalized(mut self) -> VolumeState {
        self.status = snake(&self.status);
        self.protection = self.protection.trim().to_ascii_lowercase();
        for p in &mut self.protectors {
            p.id = key_id(&p.id);
            p.kind = snake(&p.kind);
        }
        self
    }

    fn has(&self, id: &str) -> bool {
        self.protectors.iter().any(|p| p.id == id)
    }
}

/// What `Enable-BitLocker` is asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnableOptions {
    /// None for a drive Windows already encrypted (its method is fixed).
    pub method: Option<String>,
    pub used_space_only: bool,
    pub skip_hardware_test: bool,
}

/// What the job does to the machine. The real one runs PowerShell; tests use a fake.
pub(crate) trait Ops {
    async fn readiness(&self) -> Result<Readiness, String>;
    async fn volume(&self, mount: &str) -> Result<VolumeState, String>;
    async fn add_recovery_password(&self, permit: &SystemChange, mount: &str) -> Result<NewKey, String>;
    async fn enable(&self, permit: &SystemChange, mount: &str, options: &EnableOptions) -> Result<(), String>;
    /// `Resume-BitLocker`: switches the drive's protectors on.
    async fn resume(&self, permit: &SystemChange, mount: &str) -> Result<(), String>;
    async fn remove_protector(&self, permit: &SystemChange, mount: &str, id: &str) -> Result<(), String>;
}

/// Hands a key to the server and waits until it is stored.
pub(crate) trait Escrower {
    async fn escrow(&self, mount: &str, key: &NewKey) -> Result<(), String>;
}

/// Removes the job's new recovery key when the job ends (its future dropped at the hard deadline, or 15 seconds
/// after a cancel) while the key's fate is still open: added, but neither confirmed as stored nor removed by the job.
/// On a slow machine the job's own removal can be cut short by that drop, and the key would stay on the drive.
///
/// The removal then runs as a task of its own that owns everything it needs, including the single-job guard, so no
/// second job starts until it is done. It is disarmed before `Enable-BitLocker` starts, and it only ever names the
/// key this job added.
pub(crate) struct KeyCleanup {
    removal: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl KeyCleanup {
    /// `removal` runs only if the cleanup is dropped while armed.
    pub(crate) fn new(removal: impl Future<Output = ()> + Send + 'static) -> KeyCleanup {
        KeyCleanup {
            removal: Some(Box::pin(removal)),
        }
    }

    /// The key's fate is decided: stored by the server, or removed (or its removal failed) by the job itself.
    fn disarm(&mut self) {
        self.removal = None;
    }
}

impl Drop for KeyCleanup {
    fn drop(&mut self) {
        let Some(removal) = self.removal.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(removal);
            }
            // Only when the runtime itself is gone (the agent is stopping); the next `encryption` inventory reports
            // the key and escrows it.
            Err(_) => {
                log::warn!(target: "bitlocker", "the job ended before its new recovery key was removed again; it stays on the drive")
            }
        }
    }
}

/// The removal a dropped job leaves behind, for the real machine: holds the single-job guard until it is done.
fn leftover_key_removal(slot: Arc<EnableGuard>, permit: SystemChange, mount: String, id: String) -> KeyCleanup {
    KeyCleanup::new(async move {
        log::warn!(target: "bitlocker", "the job ended before the server confirmed the new recovery key (key ID {id}); removing it from {mount}");
        match SystemOps.remove_protector(&permit, &mount, &id).await {
            Ok(()) => {
                log::info!(target: "bitlocker", "removed the new recovery key (key ID {id}) the ended job left on {mount}")
            }
            Err(e) => {
                log::error!(target: "bitlocker", "the new recovery key (key ID {id}) could not be removed from {mount}: {e}; it encrypts nothing and the next encryption inventory escrows it")
            }
        }
        drop(slot);
    })
}

/// `C:` or `c:\` to `C:`; anything else is refused.
pub fn mount_point(raw: &str) -> Option<String> {
    let m = readiness::drive(raw);
    let b = m.as_bytes();
    (b.len() == 2 && b[0].is_ascii_uppercase() && b[1] == b':').then_some(m)
}

pub fn method(raw: &str) -> Option<&'static str> {
    METHODS.iter().copied().find(|m| m.eq_ignore_ascii_case(raw.trim()))
}

pub(crate) fn clip(s: &str, n: usize) -> String {
    s.trim().chars().take(n).collect()
}

/// The job, without the job plumbing. Returns the final `result` or the error.
pub(crate) async fn flow(
    ops: &impl Ops,
    escrow: &impl Escrower,
    permit: &SystemChange,
    payload: &BitlockerEnablePayload,
    cancel: &CancelFlag,
    say: &(dyn Fn(&str) + Sync),
    leftover: &(dyn Fn(&str, &str) -> KeyCleanup + Sync),
) -> Result<Value, String> {
    let mount = mount_point(&payload.mount_point).ok_or("mount_point must be a drive such as C:")?;
    let method = method(&payload.encryption_method)
        .ok_or("encryption_method must be XtsAes128, XtsAes256, Aes128, or Aes256")?;

    say(&format!("Checking that BitLocker can be turned on for {mount}."));
    let ready = ops
        .readiness()
        .await
        .map_err(|e| format!("The prerequisite checks could not run: {e}"))?;
    if ready.mount_point != mount {
        return Err(format!(
            "BitLocker can only be turned on here for the Windows drive ({}), not {mount}.",
            ready.mount_point
        ));
    }
    if ready.state != Ready::Ready {
        return Err(format!(
            "BitLocker cannot be turned on for {mount}: {}.",
            ready.blocking_summary()
        ));
    }
    let before = ops
        .volume(&mount)
        .await
        .map_err(|e| format!("{mount} could not be read: {e}"))?;
    // Windows may have encrypted the drive already and only wait for a protector; its method is then fixed.
    let already_encrypted = before.status == "fully_encrypted";
    if !already_encrypted {
        if let Some(required) = ready.policy_method.as_deref() {
            if !required.eq_ignore_ascii_case(method) {
                return Err(format!(
                    "Group policy requires {required} for the Windows drive; choose that method."
                ));
            }
        }
        if let Some(required) = ready.policy_used_space_only {
            if required != payload.used_space_only {
                return Err(format!(
                    "Group policy requires {} encryption for the Windows drive.",
                    if required { "used-space-only" } else { "full" }
                ));
            }
        }
    }
    if cancel.is_canceled() {
        return Err("Canceled before anything was changed.".into());
    }

    let key = ops
        .add_recovery_password(permit, &mount)
        .await
        .map_err(|e| format!("A recovery key could not be added to {mount}: {e}. Nothing was changed."))?;
    // Armed from here until the key's fate is decided, with nothing awaited in between.
    let mut cleanup = leftover(&mount, &key.id);
    say(&format!("Added a recovery password protector (key ID {}).", key.id));
    say("Sending the recovery key to the server and waiting until it confirms that the key is stored.");

    let stored = match escrow.escrow(&mount, &key).await {
        Ok(()) if cancel.is_canceled() => Err("the job was canceled".to_string()),
        other => other,
    };
    if let Err(why) = stored {
        say("The key was not confirmed as stored. Removing the new recovery key again.");
        let removed = ops.remove_protector(permit, &mount, &key.id).await;
        cleanup.disarm();
        return Err(match removed {
            Ok(()) => format!(
                "The server did not confirm that it stored the recovery key ({why}). The new recovery key was removed again and BitLocker was not turned on."
            ),
            Err(e) => format!(
                "The server did not confirm that it stored the recovery key ({why}), and the new recovery key (key ID {}) could not be removed again: {e}. BitLocker was not turned on.",
                key.id
            ),
        });
    }
    // Stored: the key stays, and nothing may remove it once Enable-BitLocker starts.
    cleanup.disarm();
    let protector_id = key.id.clone();
    drop(key);
    say("The server stored the recovery key. Adding the TPM protector and turning BitLocker on.");

    // On a drive that is already encrypted, Enable-BitLocker never runs the hardware test and encrypts nothing.
    let options = EnableOptions {
        method: (!already_encrypted).then(|| method.to_string()),
        used_space_only: !already_encrypted && payload.used_space_only,
        skip_hardware_test: already_encrypted || !payload.hardware_test,
    };
    if let Err(e) = ops.enable(permit, &mount, &options).await {
        let reason = format!("Enable-BitLocker failed: {}", clip(&e, 400));
        return Err(undo_unfinished(ops, permit, &mount, &before, &reason, say).await);
    }
    // There it only adds the TPM protector: the clear key stays and protection stays off until the protectors are
    // switched on (seen on Windows 11 25H2). Resume-BitLocker does that; the drive must then report protection on.
    if already_encrypted {
        if let Err(e) = ops.resume(permit, &mount).await {
            let reason = format!("Turning protection on failed: {}", clip(&e, 400));
            return Err(undo_unfinished(ops, permit, &mount, &before, &reason, say).await);
        }
    }

    let after = ops.volume(&mount).await.unwrap_or_default();
    if already_encrypted && after.protection != "on" {
        let reason = format!(
            "The TPM protector was added, but {mount} still reports protection {}",
            if after.protection.is_empty() {
                "unknown"
            } else {
                after.protection.as_str()
            }
        );
        return Err(undo_unfinished(ops, permit, &mount, &before, &reason, say).await);
    }
    if already_encrypted {
        say(&format!(
            "BitLocker now protects {mount}. Windows had encrypted it already, so nothing needs to be encrypted."
        ));
    } else if options.skip_hardware_test {
        say(&format!(
            "BitLocker is on for {mount}. Encryption runs in the background and the device can be used meanwhile."
        ));
    } else {
        say(&format!(
            "BitLocker is set up for {mount}. Windows tests the TPM at the next restart and starts encrypting after it."
        ));
    }
    Ok(json!({
        "mount_point": mount,
        "protector_id": protector_id,
        "status": after.status,
        "protection": after.protection,
        "percent": after.percent,
        "method": after.method,
        "used_space_only": options.used_space_only,
        "restart_required": !options.skip_hardware_test,
    }))
}

/// Turning BitLocker on did not finish (`reason` says why). While the drive is still as it was (unprotected, not
/// being encrypted), the protectors this job added come off again.
async fn undo_unfinished(
    ops: &impl Ops,
    permit: &SystemChange,
    mount: &str,
    before: &VolumeState,
    reason: &str,
    say: &(dyn Fn(&str) + Sync),
) -> String {
    let now = match ops.volume(mount).await {
        Ok(v) => v,
        Err(e) => {
            return format!(
            "{reason}. {mount} could not be read afterward ({e}), so nothing was undone. The recovery key is stored."
        )
        }
    };
    if now.protection == "on" || now.status != before.status {
        return format!(
            "{reason}. {mount} changed meanwhile (now {}, protection {}), so nothing was undone. The recovery key is stored.",
            now.status.replace('_', " "),
            now.protection
        );
    }
    say("Turning BitLocker on did not finish. Removing the protectors this job added.");
    let mut left = Vec::new();
    for p in now.protectors.iter().filter(|p| !before.has(&p.id)) {
        if let Err(e) = ops.remove_protector(permit, mount, &p.id).await {
            left.push(format!("{} ({e})", p.id));
        }
    }
    if left.is_empty() {
        format!("{reason}. The protectors this job added were removed; {mount} is as it was.")
    } else {
        format!(
            "{reason}. These protectors could not be removed again: {}.",
            left.join(", ")
        )
    }
}

// ---------------------------------------------------------------- the real machine

pub(crate) struct SystemOps;

const SCRIPT_TIMEOUT: Duration = Duration::from_secs(180);

impl Ops for SystemOps {
    async fn readiness(&self) -> Result<Readiness, String> {
        crate::inventory::encryption::readiness()
            .await
            .map_err(|e| format!("{e:#}"))
    }

    async fn volume(&self, mount: &str) -> Result<VolumeState, String> {
        let v: VolumeState = crate::ps::run_json(VOLUME_SCRIPT, &[("KJ_MOUNT", mount.to_string())], SCRIPT_TIMEOUT)
            .await
            .map_err(|e| format!("{e:#}"))?;
        Ok(v.normalized())
    }

    async fn add_recovery_password(&self, permit: &SystemChange, mount: &str) -> Result<NewKey, String> {
        #[derive(Deserialize)]
        struct Added {
            #[serde(default)]
            keys: Vec<AddedKey>,
        }
        #[derive(Deserialize)]
        struct AddedKey {
            #[serde(default)]
            id: String,
            password: RecoveryPassword,
        }
        // The output holds the password: parsed straight into `RecoveryPassword` (which wipes itself) and wiped at
        // once, never kept as a JSON value.
        let mut out = crate::ps::run_secret(ADD_KEY_SCRIPT, &[("KJ_MOUNT", mount.to_string())], SCRIPT_TIMEOUT)
            .await
            .map_err(|e| format!("{e:#}"))?;
        let parsed = crate::ps::parse_json::<Added>(&out).map_err(|e| format!("{e:#}"));
        kajigger_common::secret::wipe_string(&mut out);
        let mut keys = parsed?.keys;
        match keys.len() {
            0 => Err("Windows reported no new recovery password".into()),
            1 => {
                let one = keys.remove(0);
                let id = normalize_key_id(&one.id).ok_or("Windows reported a key protector ID that is not valid")?;
                if !is_recovery_password(one.password.expose().trim()) {
                    let _ = self.remove_protector(permit, mount, &id).await;
                    return Err(
                        "Windows returned a recovery password that is not 48 digits; it was removed again".into(),
                    );
                }
                // `[string]` of the protector's password has no blanks around it; a copy is made only if it had.
                let password = if one.password.expose().trim().len() == one.password.expose().len() {
                    one.password
                } else {
                    RecoveryPassword::new(one.password.expose().trim())
                };
                Ok(NewKey { id, password })
            }
            _ => {
                let several = keys;
                Err(format!(
                    "{} new recovery passwords appeared at once ({}); nothing else was changed",
                    several.len(),
                    several.iter().map(|k| key_id(&k.id)).collect::<Vec<_>>().join(", ")
                ))
            }
        }
    }

    async fn enable(&self, _: &SystemChange, mount: &str, options: &EnableOptions) -> Result<(), String> {
        let env = [
            ("KJ_MOUNT", mount.to_string()),
            ("KJ_METHOD", options.method.clone().unwrap_or_default()),
            (
                "KJ_USED_SPACE_ONLY",
                if options.used_space_only { "1" } else { "0" }.to_string(),
            ),
            (
                "KJ_SKIP_HARDWARE_TEST",
                if options.skip_hardware_test { "1" } else { "0" }.to_string(),
            ),
        ];
        crate::ps::run(ENABLE_SCRIPT, &env, SCRIPT_TIMEOUT)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }

    async fn resume(&self, _: &SystemChange, mount: &str) -> Result<(), String> {
        crate::ps::run(RESUME_SCRIPT, &[("KJ_MOUNT", mount.to_string())], SCRIPT_TIMEOUT)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }

    async fn remove_protector(&self, _: &SystemChange, mount: &str, id: &str) -> Result<(), String> {
        let id = normalize_key_id(id).ok_or("not a key protector ID")?;
        let env = [("KJ_MOUNT", mount.to_string()), ("KJ_PROTECTOR", format!("{{{id}}}"))];
        crate::ps::run(REMOVE_SCRIPT, &env, SCRIPT_TIMEOUT)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }
}

/// Time kept back at the end of the job's timeout for removing the new key again after an unanswered escrow.
/// The job runner drops a job at its timeout (plus a short wind-down); a wait that ran into that would leave
/// the new key on the drive without the job removing it, unlike the protocol promises.
pub const REMOVE_RESERVE: Duration = Duration::from_secs(60);

/// The shortest job time limit the job accepts: the checks and the new key (well under a minute), a fair chance
/// for the server's answer, and [`REMOVE_RESERVE`]. With less, the wait for the answer would end before it began,
/// and every attempt would add a key only to remove it again.
pub const MIN_JOB_TIMEOUT: Duration = Duration::from_secs(180);

/// Why a job with this time limit is refused before it changes anything, if it is.
fn too_short(timeout: Duration) -> Option<String> {
    (timeout < MIN_JOB_TIMEOUT).then(|| {
        format!(
            "The job's time limit ({} seconds) is too short to store the recovery key on the server (at least {} seconds are needed); nothing was changed.",
            timeout.as_secs(),
            MIN_JOB_TIMEOUT.as_secs()
        )
    })
}

/// Sends the key over the live connection and waits for `bitlocker_escrow_ack`.
pub(crate) struct ServerEscrow {
    pub core: Arc<Core>,
    pub job_id: u64,
    pub cancel: CancelFlag,
    /// The wait ends here at the latest, whatever [`ESCROW_WAIT`] allows.
    pub job_deadline: Instant,
}

impl ServerEscrow {
    async fn wait(&self, mount: &str, key: &NewKey) -> Result<(), String> {
        let (mut answer, _waiting) = self.core.bitlocker.expect_ack_guarded(self.job_id, &key.id);
        let deadline = (Instant::now() + ESCROW_WAIT).min(self.job_deadline);
        loop {
            if self.core.is_connected() && self.core.is_approved() {
                // Volatile: kept in memory only, never in the outbox on disk.
                self.core.send_volatile(AgentMessage::BitlockerEscrow(BitlockerEscrow {
                    job_id: self.job_id,
                    mount_point: mount.to_string(),
                    protector_id: key.id.clone(),
                    password: key.password.clone(),
                }));
            }
            let next = (Instant::now() + ESCROW_RESEND).min(deadline);
            tokio::select! {
                ack = &mut answer => {
                    return match ack {
                        Ok(a) if a.stored => Ok(()),
                        Ok(a) => Err(a
                            .error
                            .map(|e| clip(&e, 300))
                            .filter(|e| !e.is_empty())
                            .unwrap_or_else(|| "the server did not store it".to_string())),
                        Err(_) => Err("the answer was lost".to_string()),
                    };
                }
                _ = tokio::time::sleep_until(next) => {}
                _ = self.cancel.canceled() => return Err("the job was canceled".to_string()),
            }
            if Instant::now() >= deadline {
                return Err(if deadline < self.job_deadline {
                    format!("no answer from the server within {} seconds", ESCROW_WAIT.as_secs())
                } else {
                    "no answer from the server before the job's time ran out".to_string()
                });
            }
        }
    }
}

impl Escrower for ServerEscrow {
    async fn escrow(&self, mount: &str, key: &NewKey) -> Result<(), String> {
        self.wait(mount, key).await
    }
}

/// The job handler.
pub async fn run(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: BitlockerEnablePayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Some(refusal) = too_short(ctx.timeout) {
        return JobResult::failed(refusal);
    }
    let Some(only_job) = ctx.core.bitlocker.begin_enable() else {
        return JobResult::failed("Another job is turning BitLocker on right now; nothing was changed.");
    };
    // Shared with a removal that outlives the job, so no second job starts before that removal is done.
    let only_job = Arc::new(only_job);
    let leftover = |mount: &str, id: &str| {
        leftover_key_removal(only_job.clone(), permit.again(), mount.to_string(), id.to_string())
    };
    let escrow = ServerEscrow {
        core: ctx.core.clone(),
        job_id: ctx.job.job_id,
        cancel: ctx.cancel.clone(),
        job_deadline: Instant::now() + ctx.timeout.saturating_sub(REMOVE_RESERVE),
    };
    let reporter = ctx.reporter.clone();
    let say = move |line: &str| reporter.line(line);
    let outcome = match flow(&SystemOps, &escrow, permit, &payload, &ctx.cancel, &say, &leftover).await {
        Ok(result) => Outcome::success().with_result(result),
        Err(e) => Outcome::failed(e),
    };
    // Shows the new state, and starts the progress refresh while the drive is being encrypted.
    JobResult::done(outcome).refresh(&[Section::Encryption])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::SafeMode;
    use kajigger_common::protocol::BitlockerEscrowAck;
    use std::sync::Mutex;

    const KEY: &str = "1B2C3D4E-0000-4A5B-8C9D-0123456789AB";
    const TPM: &str = "AAAAAAAA-0000-4A5B-8C9D-0123456789AB";
    const OLD: &str = "BBBBBBBB-0000-4A5B-8C9D-0123456789AB";
    const PASSWORD: &str = "111111-222222-333333-444444-555555-666666-777777-888888";

    fn permit() -> SystemChange {
        SafeMode::new(false).authorize("test").expect("permit")
    }

    fn ready() -> Readiness {
        Readiness {
            mount_point: "C:".into(),
            state: Ready::Ready,
            ready: true,
            policy_method: None,
            policy_used_space_only: None,
            checks: vec![],
        }
    }

    fn decrypted() -> VolumeState {
        VolumeState {
            status: "fully_decrypted".into(),
            protection: "off".into(),
            percent: 0,
            method: "None".into(),
            protectors: vec![],
        }
    }

    fn payload() -> BitlockerEnablePayload {
        serde_json::from_value(json!({ "mount_point": "C:" })).expect("payload")
    }

    struct Fake {
        log: Mutex<Vec<String>>,
        ready: Readiness,
        volume: Mutex<VolumeState>,
        /// `Enable-BitLocker` fails with this.
        enable_error: Option<String>,
        /// ... after it already started encrypting.
        enable_started: bool,
        /// `Resume-BitLocker` fails with this.
        resume_error: Option<String>,
        /// `Resume-BitLocker` reports success but protection stays off.
        resume_ignored: bool,
        /// `Enable-BitLocker` adds the TPM protector and then never returns.
        enable_hangs: bool,
        /// Each removal waits for a permit here first.
        remove_gate: Option<Arc<tokio::sync::Semaphore>>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                log: Mutex::new(vec![]),
                ready: ready(),
                volume: Mutex::new(decrypted()),
                enable_error: None,
                enable_started: false,
                resume_error: None,
                resume_ignored: false,
                enable_hangs: false,
                remove_gate: None,
            }
        }
        /// Encrypted by Windows, waiting for activation: no protectors, protection off.
        fn encrypted_by_windows() -> Fake {
            let ops = Fake::new();
            {
                let mut v = ops.volume.lock().expect("v");
                v.status = "fully_encrypted".into();
                v.method = "XtsAes128".into();
            }
            ops
        }
        fn note(&self, s: impl Into<String>) {
            self.log.lock().expect("log").push(s.into());
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().expect("log").clone()
        }
        fn protectors(&self) -> Vec<String> {
            self.volume
                .lock()
                .expect("v")
                .protectors
                .iter()
                .map(|p| p.id.clone())
                .collect()
        }
    }

    impl Ops for Fake {
        async fn readiness(&self) -> Result<Readiness, String> {
            self.note("readiness");
            Ok(self.ready.clone())
        }
        async fn volume(&self, _: &str) -> Result<VolumeState, String> {
            self.note("volume");
            Ok(self.volume.lock().expect("v").clone())
        }
        async fn add_recovery_password(&self, _: &SystemChange, _: &str) -> Result<NewKey, String> {
            self.note("add");
            self.volume.lock().expect("v").protectors.push(Protector {
                id: KEY.into(),
                kind: "recovery_password".into(),
            });
            Ok(NewKey {
                id: KEY.into(),
                password: RecoveryPassword::new(PASSWORD),
            })
        }
        async fn enable(&self, _: &SystemChange, _: &str, options: &EnableOptions) -> Result<(), String> {
            self.note(format!(
                "enable {} used={} skip_test={}",
                options.method.as_deref().unwrap_or("-"),
                options.used_space_only,
                options.skip_hardware_test
            ));
            if self.enable_hangs {
                self.volume.lock().expect("v").protectors.push(Protector {
                    id: TPM.into(),
                    kind: "tpm".into(),
                });
                std::future::pending::<()>().await;
            }
            let mut v = self.volume.lock().expect("v");
            v.protectors.push(Protector {
                id: TPM.into(),
                kind: "tpm".into(),
            });
            match &self.enable_error {
                // As Windows does: an encrypted drive only gains the TPM protector; its protection stays off.
                None if v.status == "fully_encrypted" => Ok(()),
                None => {
                    v.protection = "on".into();
                    v.status = "encryption_in_progress".into();
                    Ok(())
                }
                Some(e) => {
                    if self.enable_started {
                        v.status = "encryption_in_progress".into();
                    }
                    Err(e.clone())
                }
            }
        }
        async fn resume(&self, _: &SystemChange, _: &str) -> Result<(), String> {
            self.note("resume");
            if let Some(e) = &self.resume_error {
                return Err(e.clone());
            }
            if !self.resume_ignored {
                self.volume.lock().expect("v").protection = "on".into();
            }
            Ok(())
        }
        async fn remove_protector(&self, _: &SystemChange, _: &str, id: &str) -> Result<(), String> {
            if let Some(gate) = &self.remove_gate {
                gate.acquire().await.expect("gate").forget();
            }
            self.note(format!("remove {id}"));
            self.volume.lock().expect("v").protectors.retain(|p| p.id != id);
            Ok(())
        }
    }

    struct FakeServer {
        answer: Result<(), String>,
        got: Mutex<Vec<(String, String)>>,
        /// Never answers.
        silent: bool,
    }

    impl FakeServer {
        fn answering(answer: Result<(), String>) -> FakeServer {
            FakeServer {
                answer,
                got: Mutex::new(vec![]),
                silent: false,
            }
        }
        fn silent() -> FakeServer {
            FakeServer {
                silent: true,
                ..FakeServer::answering(Ok(()))
            }
        }
    }

    impl Escrower for FakeServer {
        async fn escrow(&self, mount: &str, key: &NewKey) -> Result<(), String> {
            self.got
                .lock()
                .expect("got")
                .push((mount.to_string(), key.password.expose().to_string()));
            if self.silent {
                std::future::pending::<()>().await;
            }
            self.answer.clone()
        }
    }

    async fn go(
        ops: &Fake,
        server: &FakeServer,
        payload: &BitlockerEnablePayload,
    ) -> (Result<Value, String>, Vec<String>) {
        let lines = Mutex::new(Vec::<String>::new());
        let say = |l: &str| lines.lock().expect("lines").push(l.to_string());
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let leftover = |_: &str, _: &str| {
            let fired = fired.clone();
            KeyCleanup::new(async move { fired.store(true, std::sync::atomic::Ordering::SeqCst) })
        };
        let r = flow(ops, server, &permit(), payload, &CancelFlag::new(), &say, &leftover).await;
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert!(
            !fired.load(std::sync::atomic::Ordering::SeqCst),
            "a job that ends on its own leaves nothing to clean up"
        );
        let out = lines.into_inner().expect("lines");
        (r, out)
    }

    /// Runs the job until it waits for something that never comes, then drops it, as the job runner does at its
    /// hard deadline. The cleanup is wired as in `run`: it holds the single-job guard until its removal is done.
    async fn drop_while_waiting(ops: &Arc<Fake>, server: &FakeServer, state: &crate::bitlocker::State) {
        let slot = Arc::new(state.begin_enable().expect("no other job"));
        let leftover = move |mount: &str, id: &str| {
            let (ops, slot, mount, id) = (ops.clone(), slot.clone(), mount.to_string(), id.to_string());
            KeyCleanup::new(async move {
                let _ = ops.remove_protector(&permit(), &mount, &id).await;
                drop(slot);
            })
        };
        let say = |_: &str| {};
        let (permit, payload, cancel) = (permit(), payload(), CancelFlag::new());
        let job = flow(&**ops, server, &permit, &payload, &cancel, &say, &leftover);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), job).await.is_err(),
            "the job was still waiting when it was dropped"
        );
    }

    async fn settle(done: impl Fn() -> bool) {
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while !done() && std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// A job dropped while it waits for the server, or while it removes the key itself, still has the key removed,
    /// by a task of its own that keeps a second job out until it is done.
    #[tokio::test]
    async fn a_job_dropped_before_the_key_is_settled_still_removes_it() {
        for server in [FakeServer::silent(), FakeServer::answering(Err("refused".into()))] {
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let mut fake = Fake::new();
            fake.remove_gate = Some(gate.clone());
            let ops = Arc::new(fake);
            let state = crate::bitlocker::State::default();
            drop_while_waiting(&ops, &server, &state).await;
            assert_eq!(ops.protectors(), [KEY], "the removal waits at the gate");
            assert!(
                state.begin_enable().is_none(),
                "no second job while the key is being removed"
            );

            gate.add_permits(1);
            settle(|| ops.protectors().is_empty()).await;
            assert!(ops.protectors().is_empty(), "the key the job added is gone");
            assert_eq!(
                ops.log().iter().filter(|l| l.starts_with("remove")).collect::<Vec<_>>(),
                [&format!("remove {KEY}")],
                "only that key, once"
            );
            settle(|| state.begin_enable().is_some()).await;
            assert!(state.begin_enable().is_some(), "free again once the removal is done");
        }
    }

    /// Once Enable-BitLocker has started the stored key protects the drive: a drop then removes nothing.
    #[tokio::test]
    async fn a_job_dropped_during_enable_removes_nothing() {
        let mut fake = Fake::new();
        fake.enable_hangs = true;
        let ops = Arc::new(fake);
        let state = crate::bitlocker::State::default();
        drop_while_waiting(&ops, &FakeServer::answering(Ok(())), &state).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(!ops.log().iter().any(|l| l.starts_with("remove")), "{:?}", ops.log());
        assert_eq!(ops.protectors(), [KEY, TPM]);
        assert!(state.begin_enable().is_some(), "the job's guard went with it");
    }

    #[tokio::test]
    async fn the_key_is_stored_before_encryption_starts() {
        let ops = Fake::new();
        let server = FakeServer::answering(Ok(()));
        let (r, lines) = go(&ops, &server, &payload()).await;
        let result = r.expect("success");
        assert_eq!(
            ops.log(),
            [
                "readiness",
                "volume",
                "add",
                "enable XtsAes128 used=true skip_test=true",
                "volume"
            ]
        );
        assert_eq!(
            server.got.lock().expect("got").as_slice(),
            [("C:".to_string(), PASSWORD.to_string())]
        );
        assert_eq!(result["protector_id"], KEY);
        assert_eq!(result["status"], "encryption_in_progress");
        assert_eq!(result["restart_required"], false);
        let all = format!("{lines:?}{result}");
        assert!(
            !all.contains("111111"),
            "the password is never in the output or the result"
        );
    }

    #[tokio::test]
    async fn a_refused_or_missing_answer_removes_the_new_key_and_encrypts_nothing() {
        for answer in ["the server refused it", "no answer from the server within 120 seconds"] {
            let ops = Fake::new();
            let server = FakeServer::answering(Err(answer.into()));
            let (r, _) = go(&ops, &server, &payload()).await;
            let e = r.expect_err("must fail");
            assert!(e.contains(answer), "{e}");
            assert!(e.contains("removed again"), "{e}");
            assert_eq!(
                ops.log(),
                ["readiness", "volume", "add", format!("remove {KEY}").as_str()]
            );
            assert!(ops.protectors().is_empty(), "the drive is as it was");
        }
    }

    #[tokio::test]
    async fn a_failed_enable_removes_what_the_job_added_and_nothing_else() {
        let mut ops = Fake::new();
        ops.volume.lock().expect("v").protectors.push(Protector {
            id: OLD.into(),
            kind: "recovery_password".into(),
        });
        ops.enable_error = Some("The TPM is not ready".into());
        let server = FakeServer::answering(Ok(()));
        let (r, _) = go(&ops, &server, &payload()).await;
        let e = r.expect_err("must fail");
        assert!(e.contains("The TPM is not ready") && e.contains("is as it was"), "{e}");
        let log = ops.log();
        assert!(log.contains(&format!("remove {KEY}")));
        assert!(log.contains(&format!("remove {TPM}")));
        assert!(
            !log.contains(&format!("remove {OLD}")),
            "a protector that was there before stays"
        );
        assert_eq!(ops.protectors(), [OLD]);
    }

    #[tokio::test]
    async fn nothing_is_undone_once_encryption_has_started() {
        let mut ops = Fake::new();
        ops.enable_error = Some("timed out".into());
        ops.enable_started = true;
        let server = FakeServer::answering(Ok(()));
        let (r, _) = go(&ops, &server, &payload()).await;
        let e = r.expect_err("must fail");
        assert!(
            e.contains("nothing was undone") && e.contains("recovery key is stored"),
            "{e}"
        );
        assert!(!ops.log().iter().any(|l| l.starts_with("remove")));
    }

    #[tokio::test]
    async fn failing_checks_stop_the_job_before_any_change() {
        let mut ops = Fake::new();
        ops.ready.state = Ready::Blocked;
        ops.ready.ready = false;
        ops.ready.checks = vec![readiness::Check {
            id: "tpm".into(),
            label: "TPM".into(),
            status: readiness::Status::Fail,
            detail: "No TPM was found.".into(),
            fix: String::new(),
        }];
        let server = FakeServer::answering(Ok(()));
        let (r, _) = go(&ops, &server, &payload()).await;
        assert_eq!(
            r.expect_err("blocked"),
            "BitLocker cannot be turned on for C:: TPM: No TPM was found.."
        );
        assert_eq!(ops.log(), ["readiness"]);
        assert!(server.got.lock().expect("got").is_empty());
    }

    #[tokio::test]
    async fn only_the_windows_drive_and_known_methods_are_accepted() {
        let ops = Fake::new();
        let server = FakeServer::answering(Ok(()));
        let mut p = payload();
        p.mount_point = "D:".into();
        let e = go(&ops, &server, &p).await.0.expect_err("D:");
        assert!(e.contains("only be turned on here for the Windows drive"), "{e}");
        p.mount_point = "C:\\Windows".into();
        assert!(go(&ops, &server, &p).await.0.expect_err("path").contains("mount_point"));
        let mut p = payload();
        p.encryption_method = "Rot13".into();
        assert!(go(&ops, &server, &p)
            .await
            .0
            .expect_err("method")
            .contains("encryption_method"));
        assert!(!ops.log().contains(&"add".to_string()));
    }

    #[tokio::test]
    async fn group_policy_settings_are_respected_before_any_change() {
        let mut ops = Fake::new();
        ops.ready.policy_method = Some("XtsAes256".into());
        let server = FakeServer::answering(Ok(()));
        let e = go(&ops, &server, &payload()).await.0.expect_err("policy method");
        assert!(e.contains("requires XtsAes256"), "{e}");
        ops.ready.policy_method = None;
        ops.ready.policy_used_space_only = Some(false);
        let e = go(&ops, &server, &payload()).await.0.expect_err("policy type");
        assert!(e.contains("full encryption"), "{e}");
        assert!(!ops.log().contains(&"add".to_string()));

        let mut p = payload();
        p.used_space_only = false;
        p.encryption_method = "xtsaes128".into();
        p.hardware_test = true;
        let r = go(&ops, &server, &p)
            .await
            .0
            .expect("full encryption as the policy wants");
        assert_eq!(r["restart_required"], true);
        assert!(ops
            .log()
            .contains(&"enable XtsAes128 used=false skip_test=false".to_string()));
    }

    #[tokio::test]
    async fn a_drive_windows_already_encrypted_is_protected_with_its_method() {
        let ops = Fake::encrypted_by_windows();
        let server = FakeServer::answering(Ok(()));
        // The hardware test does not apply: Windows skips it for a drive that is already encrypted.
        let mut p = payload();
        p.hardware_test = true;
        let (r, lines) = go(&ops, &server, &p).await;
        let r = r.expect("activates");
        // Enable-BitLocker leaves protection off there; Resume-BitLocker switches it on, and the drive is read again.
        assert_eq!(
            ops.log(),
            [
                "readiness",
                "volume",
                "add",
                "enable - used=false skip_test=true",
                "resume",
                "volume"
            ]
        );
        assert_eq!(r["protection"], "on");
        assert_eq!(r["status"], "fully_encrypted");
        assert_eq!(r["method"], "XtsAes128");
        assert_eq!(r["restart_required"], false);
        assert!(
            lines.last().expect("lines").starts_with("BitLocker now protects C:."),
            "{lines:?}"
        );
    }

    /// VM 161: Enable-BitLocker added the TPM protector and reported success, yet protection stayed off.
    #[tokio::test]
    async fn an_encrypted_drive_whose_protection_does_not_turn_on_is_put_back() {
        for (error, ignored) in [(Some("Access is denied."), false), (None, true)] {
            let mut ops = Fake::encrypted_by_windows();
            ops.resume_error = error.map(String::from);
            ops.resume_ignored = ignored;
            let server = FakeServer::answering(Ok(()));
            let (r, lines) = go(&ops, &server, &payload()).await;
            let e = r.expect_err("protection stayed off");
            match error {
                Some(err) => assert!(e.starts_with(&format!("Turning protection on failed: {err}")), "{e}"),
                None => assert!(e.contains("still reports protection off"), "{e}"),
            }
            assert!(
                e.ends_with("The protectors this job added were removed; C: is as it was."),
                "{e}"
            );
            assert!(
                ops.protectors().is_empty(),
                "the recovery key and the TPM protector came off again"
            );
            assert!(!lines.iter().any(|l| l.contains("now protects")), "{lines:?}");
        }
    }

    #[tokio::test]
    async fn the_server_escrow_waits_for_the_matching_answer() {
        let core = crate::core::testing::core(false);
        let escrow = ServerEscrow {
            core: core.clone(),
            job_id: 41,
            cancel: CancelFlag::new(),
            job_deadline: Instant::now() + Duration::from_secs(3600),
        };
        let key = NewKey {
            id: KEY.into(),
            password: RecoveryPassword::new(PASSWORD),
        };
        let answer = {
            let core = core.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                core.bitlocker.on_ack(BitlockerEscrowAck {
                    job_id: 41,
                    protector_id: KEY.into(),
                    stored: true,
                    error: None,
                });
            }
        };
        let (r, ()) = tokio::join!(escrow.escrow("C:", &key), answer);
        r.expect("stored");

        let refuse = {
            let core = core.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                core.bitlocker.on_ack(BitlockerEscrowAck {
                    job_id: 41,
                    protector_id: format!("{{{}}}", KEY.to_lowercase()),
                    stored: false,
                    error: Some("the job is not running".into()),
                });
            }
        };
        let (r, ()) = tokio::join!(escrow.escrow("C:", &key), refuse);
        assert_eq!(r.expect_err("refused"), "the job is not running");
        crate::core::testing::cleanup(&core);
    }

    #[tokio::test(start_paused = true)]
    async fn the_server_escrow_gives_up_after_its_wait_or_when_canceled() {
        let core = crate::core::testing::core(false);
        let key = NewKey {
            id: KEY.into(),
            password: RecoveryPassword::new(PASSWORD),
        };
        let escrow = ServerEscrow {
            core: core.clone(),
            job_id: 42,
            cancel: CancelFlag::new(),
            job_deadline: Instant::now() + Duration::from_secs(3600),
        };
        let started = Instant::now();
        let e = escrow.escrow("C:", &key).await.expect_err("no answer");
        assert!(e.contains("within 120 seconds"), "{e}");
        let waited = started.elapsed();
        assert!(
            waited >= ESCROW_WAIT && waited < ESCROW_WAIT + Duration::from_secs(1),
            "{waited:?}"
        );

        let cancel = CancelFlag::new();
        cancel.cancel();
        let escrow = ServerEscrow {
            core: core.clone(),
            job_id: 43,
            cancel,
            job_deadline: Instant::now() + Duration::from_secs(3600),
        };
        assert_eq!(
            escrow.escrow("C:", &key).await.expect_err("canceled"),
            "the job was canceled"
        );
        crate::core::testing::cleanup(&core);
    }

    /// The job runner drops a job at its timeout; the wait ends before that so the new key is still removed.
    #[tokio::test(start_paused = true)]
    async fn the_server_escrow_ends_before_the_job_runs_out_of_time() {
        let core = crate::core::testing::core(false);
        let key = NewKey {
            id: KEY.into(),
            password: RecoveryPassword::new(PASSWORD),
        };
        let escrow = ServerEscrow {
            core: core.clone(),
            job_id: 44,
            cancel: CancelFlag::new(),
            job_deadline: Instant::now() + Duration::from_secs(30),
        };
        let started = Instant::now();
        let e = escrow.escrow("C:", &key).await.expect_err("out of time");
        assert!(e.contains("time ran out"), "{e}");
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_secs(30) && waited < Duration::from_secs(31),
            "{waited:?}"
        );
        assert!(core.bitlocker.lock_is_empty(), "nothing waits for an answer any more");
        crate::core::testing::cleanup(&core);
    }

    /// A time limit shorter than the escrow needs would end the wait for the server at once: refused up front.
    #[test]
    fn a_job_too_short_to_escrow_is_refused_before_any_change() {
        assert!(
            too_short(Duration::from_secs(600)).is_none(),
            "the server's usual limit"
        );
        assert!(too_short(MIN_JOB_TIMEOUT).is_none());
        let refusal = too_short(Duration::from_secs(60)).expect("refused");
        assert!(refusal.contains("nothing was changed"), "{refusal}");
        assert!(MIN_JOB_TIMEOUT > REMOVE_RESERVE + Duration::from_secs(60));
    }

    #[test]
    fn inputs_are_validated() {
        assert_eq!(mount_point("c:").as_deref(), Some("C:"));
        assert_eq!(mount_point("C:\\").as_deref(), Some("C:"));
        assert!(mount_point("CC:").is_none());
        assert!(mount_point("1:").is_none());
        assert_eq!(method("xtsaes256"), Some("XtsAes256"));
        assert!(method("Hardware").is_none());
        let v = VolumeState {
            status: "FullyDecrypted".into(),
            protection: "Off".into(),
            percent: 0,
            method: String::new(),
            protectors: vec![Protector {
                id: "{1b2c3d4e-0000-4a5b-8c9d-0123456789ab}".into(),
                kind: "RecoveryPassword".into(),
            }],
        }
        .normalized();
        assert_eq!((v.status.as_str(), v.protection.as_str()), ("fully_decrypted", "off"));
        assert_eq!(
            v.protectors[0],
            Protector {
                id: KEY.into(),
                kind: "recovery_password".into()
            }
        );
        assert!(format!("{:?}", RecoveryPassword::new(PASSWORD)).contains("***"));
    }
}
