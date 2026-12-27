//! `update_repair`: the repairs for Windows updates that keep failing (protocol section 3).
//!
//! - **`reset_update_files`** sets Windows Update's own files aside, as Microsoft describes it: its services are stopped,
//!   and its folders renamed. Windows makes new ones and downloads what it needs again. When something is in the way, the
//!   folders get their names back. The services always start again, also when the job is canceled.
//! - **`repair_system_files`** has Windows repair its component store (DISM), then its system files (System File Checker).
//! - **`free_disk_space`** deletes old temporary files of Windows, and Windows components that updates have replaced.
//!   Updates that are installed can still be uninstalled afterwards: `/ResetBase` is never used.
//!
//! None of them restarts the device. The server decides when a repair runs, and tries the update again afterwards.

use std::time::Duration;

use kajigger_common::protocol::{Section, UpdateRepair, UpdateRepairPayload};
use serde_json::json;
use tokio::sync::{Mutex, MutexGuard};

use super::output::{Outcome, Reporter};
use super::{JobCtx, JobResult};
use crate::platform;
use crate::proc::{self, CancelFlag, Command, Ended};
use crate::safety::SystemChange;

/// One installation or repair of updates at a time.
static ALONE: Mutex<()> = Mutex::const_new(());

/// How long setting the files aside may take: three services, each with two minutes to stop.
const RESET_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const MAX_SFC_OUTPUT: usize = 1024 * 1024;
/// DISM: it worked, and the device has to restart.
const RESTART_NEEDED: i32 = 3010;

const RESET_SCRIPT: &str = r#"
$names = 'wuauserv', 'bits', 'cryptsvc'
$suffix = '.itkj-old'
$windows = [Environment]::GetFolderPath('Windows')
$folders = "$windows\SoftwareDistribution\DataStore", "$windows\SoftwareDistribution\Download", "$windows\System32\catroot2"
$restart = @()
foreach ($n in $names) {
    $s = Get-Service -Name $n
    foreach ($d in $s.DependentServices) { if ($d.Status -eq 'Running' -and $restart -notcontains $d.Name) { $restart += $d.Name } }
    if ($s.Status -ne 'Stopped') { $restart += $n }
}
function KjStop {
    foreach ($n in $names) {
        $s = Get-Service -Name $n
        if ($s.Status -eq 'Stopped') { continue }
        Stop-Service -Name $n -Force -WarningAction SilentlyContinue
        $s.WaitForStatus('Stopped', [timespan]::FromMinutes(2))
    }
}
$moved = @()
$problem = $null
try {
    Write-Output 'Stopping the services of Windows Update...'
    KjStop
    foreach ($f in $folders) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $old = $f + $suffix
        if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
        for ($try = 1; ; $try++) {
            # Windows starts these services again whenever something asks for them.
            try { KjStop; Rename-Item -LiteralPath $f -NewName ((Split-Path -Leaf $f) + $suffix); break }
            catch { if ($try -ge 5) { throw }; Start-Sleep -Seconds 3 }
        }
        $moved += $f
        Write-Output ('Set aside: ' + $f)
    }
} catch {
    $problem = $_.Exception.Message
    foreach ($f in $moved) {
        try {
            if (Test-Path -LiteralPath $f) { Write-Output ('Stays set aside, since Windows has made a new one already: ' + $f); continue }
            Rename-Item -LiteralPath ($f + $suffix) -NewName (Split-Path -Leaf $f)
            Write-Output ('Put back: ' + $f)
        } catch { Write-Output ('Could not put back ' + $f + ': ' + $_.Exception.Message) }
    }
} finally {
    foreach ($n in $restart) {
        try { Start-Service -Name $n -WarningAction SilentlyContinue }
        catch { Write-Output ('The service ' + $n + ' did not start again: ' + $_.Exception.Message) }
    }
}
if ($problem) {
    Write-Output ('Windows Update''s files could not all be set aside: ' + $problem)
    exit 1
}
# Downloads are of no use any longer, and can be many gigabytes. The other two stay until the next reset.
try { Remove-Item -LiteralPath ("$windows\SoftwareDistribution\Download" + $suffix) -Recurse -Force }
catch { if (Test-Path -LiteralPath ("$windows\SoftwareDistribution\Download" + $suffix)) { Write-Output 'Some old downloads could not be deleted yet.' } }
Write-Output 'Windows Update starts over: it downloads what it needs again.'
"#;

/// Waits until no other installation or repair of updates runs in this agent.
pub async fn alone(reporter: &Reporter) -> MutexGuard<'static, ()> {
    if let Ok(guard) = ALONE.try_lock() {
        return guard;
    }
    reporter.line("Waiting for another installation or repair of updates to end...");
    ALONE.lock().await
}

pub async fn run(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: UpdateRepairPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let alone = alone(&ctx.reporter).await;
    let result = match payload.repair {
        UpdateRepair::ResetUpdateFiles => reset_update_files(ctx, permit, alone).await,
        UpdateRepair::RepairSystemFiles => repair_system_files(ctx, permit).await,
        UpdateRepair::FreeDiskSpace => free_disk_space(ctx, permit).await,
    };
    match result {
        Ok(result) => JobResult::done(Outcome::success().with_result(result)),
        Err(outcome) => JobResult::done(outcome),
    }
}

async fn reset_update_files(
    ctx: &JobCtx,
    _permit: &SystemChange,
    alone: MutexGuard<'static, ()>,
) -> Result<serde_json::Value, Outcome> {
    // A scan needs the services this stops.
    let _scan = ctx.core.hold_inventory(Section::Patches).await;
    let reporter = ctx.reporter.clone();
    // In a task of its own, which goes on when the job is canceled: stopped halfway, it would leave the services stopped.
    let work = tokio::spawn(async move {
        let _alone = alone;
        let mut sink = |stream: proc::Stream, bytes: &[u8]| reporter.push_bytes(stream, bytes);
        let cmd = crate::ps::command(RESET_SCRIPT, &[]).merged();
        proc::run(cmd, RESET_TIMEOUT, &CancelFlag::new(), &mut sink).await
    });
    match work.await {
        Ok(Ok(Ended::Exited(0))) => Ok(json!({})),
        Ok(Ok(Ended::Exited(_))) => Err(Outcome::failed("Windows Update's files could not be set aside")),
        Ok(Ok(ended)) => Err(Outcome::from_ended(ended)),
        Ok(Err(e)) => Err(Outcome::failed(format!("could not start the repair: {e}"))),
        Err(e) => Err(Outcome::failed(format!("the repair stopped: {e}"))),
    }
}

/// Runs DISM on the running Windows. `Ok(true)`: it wants a restart.
async fn dism(ctx: &JobCtx, _permit: &SystemChange, action: &str) -> Result<bool, Outcome> {
    let cmd = Command::new(platform::system_program("dism.exe"))
        .args(["/Online", "/Cleanup-Image", action, "/NoRestart"])
        .merged();
    match ctx.run_process(cmd).await {
        Ok(Ended::Exited(0)) => Ok(false),
        Ok(Ended::Exited(RESTART_NEEDED)) => Ok(true),
        Ok(Ended::Exited(code)) => Err(Outcome {
            exit_code: Some(code),
            ..Outcome::failed(format!("DISM ended with {}", exit_text(code)))
        }),
        Ok(ended) => Err(Outcome::from_ended(ended)),
        Err(e) => Err(Outcome::failed(format!("could not start DISM: {e}"))),
    }
}

/// DISM's exit code is Windows' error code, as a negative number for most of them.
fn exit_text(code: i32) -> String {
    if code < 0 {
        crate::update_failures::code(code.into()).unwrap_or_default()
    } else {
        format!("code {code}")
    }
}

async fn repair_system_files(ctx: &JobCtx, permit: &SystemChange) -> Result<serde_json::Value, Outcome> {
    ctx.reporter
        .line("Repairing the component store with DISM. This can take half an hour...");
    let restart = dism(ctx, permit, "/RestoreHealth").await?;
    ctx.reporter
        .line("Checking the system files with System File Checker...");
    let cmd = Command::new(platform::system_program("sfc.exe"))
        .arg("/scannow")
        .merged();
    let (code, output) = sfc(ctx, cmd).await?;
    for line in sfc_lines(&output) {
        ctx.reporter.line(&line);
    }
    // What it could not repair need not be what the update fails on: the next try shows that.
    if code != 0 {
        ctx.reporter.line(&format!(
            "System File Checker ended with code {code}. Its details are in C:\\Windows\\Logs\\CBS\\CBS.log."
        ));
    }
    if restart {
        ctx.reporter.line("The device has to restart to finish the repair.");
    }
    Ok(json!({ "sfc_exit_code": code, "reboot_required": restart }))
}

/// Runs System File Checker. Its output is read whole: it is not in the text encoding the job's output expects.
async fn sfc(ctx: &JobCtx, cmd: Command) -> Result<(i32, Vec<u8>), Outcome> {
    let mut output = Vec::new();
    let mut sink = |_: proc::Stream, bytes: &[u8]| {
        let room = MAX_SFC_OUTPUT.saturating_sub(output.len());
        output.extend_from_slice(&bytes[..bytes.len().min(room)]);
    };
    let ended = proc::run(cmd, ctx.timeout, &ctx.cancel, &mut sink).await;
    match ended {
        Ok(Ended::Exited(code)) => Ok((code, output)),
        Ok(ended) => Err(Outcome::from_ended(ended)),
        Err(e) => Err(Outcome::failed(format!("could not start System File Checker: {e}"))),
    }
}

/// The lines of System File Checker's output worth keeping. It writes UTF-16 to a pipe, and its progress as hundreds of
/// lines with a percentage.
fn sfc_lines(output: &[u8]) -> Vec<String> {
    let wide = output.len() >= 2 && output.iter().skip(1).step_by(2).filter(|b| **b == 0).count() * 4 > output.len();
    let text = if wide {
        let units: Vec<u16> = output.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
        String::from_utf16_lossy(&units)
    } else {
        proc::decode_output(output)
    };
    text.split(['\r', '\n'])
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains('%'))
        .map(|l| kajigger_common::validate::clean_text(l, 400, false))
        .collect()
}

async fn free_disk_space(ctx: &JobCtx, permit: &SystemChange) -> Result<serde_json::Value, Outcome> {
    let before = crate::update_failures::free_bytes();
    ctx.reporter
        .line("Deleting temporary files of Windows that are older than a week...");
    match empty_windows_temp(permit).await {
        Ok(line) => ctx.reporter.line(&line),
        Err(e) => ctx
            .reporter
            .line(&format!("The temporary files were left as they are: {e}")),
    }
    ctx.reporter
        .line("Removing Windows components that updates have replaced...");
    let restart = dism(ctx, permit, "/StartComponentCleanup").await?;
    let after = crate::update_failures::free_bytes();
    if let (Some(before), Some(after)) = (before, after) {
        ctx.reporter.line(&freed_line(before, after));
    }
    Ok(json!({ "free_before": before, "free_after": after, "reboot_required": restart }))
}

fn freed_line(before: u64, after: u64) -> String {
    let gb = |b: u64| format!("{:.1} GB", b as f64 / f64::from(1u32 << 30));
    format!(
        "{} are free now, {} more than before.",
        gb(after),
        gb(after.saturating_sub(before))
    )
}

#[cfg(windows)]
async fn empty_windows_temp(permit: &SystemChange) -> Result<String, String> {
    let permit = permit.again();
    tokio::task::spawn_blocking(move || crate::ghost::empty_windows_temp(&permit))
        .await
        .map_err(|e| e.to_string())?
        .map(|(items, bytes)| format!("{items} items deleted, {:.1} MB.", bytes as f64 / f64::from(1u32 << 20)))
}

#[cfg(not(windows))]
async fn empty_windows_temp(_permit: &SystemChange) -> Result<String, String> {
    Err("only Windows has them".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reset_only_touches_what_microsoft_names() {
        // Nothing that changes a service's settings or permissions, registers files, or resets the network. A service that is only
        // stopped leaves no event 7040, so the agent never takes its own repair for another program that disables Windows Update.
        for word in [
            "sc.exe",
            "sdset",
            "Set-Service",
            "StartupType",
            "CurrentControlSet",
            "regsvr32",
            "netsh",
            "Restart-Computer",
            "shutdown",
        ] {
            assert!(!RESET_SCRIPT.contains(word), "{word}");
        }
        assert!(RESET_SCRIPT.is_ascii());
    }

    #[test]
    fn exit_codes_are_shown_the_way_people_look_them_up() {
        assert_eq!(exit_text(-2146498529), "0x800F081F");
        assert_eq!(exit_text(87), "code 87");
    }

    #[test]
    fn system_file_checker_is_read_in_its_own_encoding() {
        let text = "\r\nBeginning system scan.\r\n\rVerification 5% complete.\rVerification 100% complete.\r\n\r\nWindows Resource Protection did not find any integrity violations.\r\n";
        let expected = [
            "Beginning system scan.",
            "Windows Resource Protection did not find any integrity violations.",
        ];
        let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(sfc_lines(&wide), expected);
        assert_eq!(sfc_lines(text.as_bytes()), expected);
        assert!(sfc_lines(&[]).is_empty());
    }

    #[test]
    fn freed_space_reads_well() {
        assert_eq!(
            freed_line(10 << 30, 13 << 30),
            "13.0 GB are free now, 3.0 GB more than before."
        );
        // Other programs write files meanwhile.
        assert_eq!(
            freed_line(10 << 30, 9 << 30),
            "9.0 GB are free now, 0.0 GB more than before."
        );
    }
}
