//! Running the agent's own (embedded) PowerShell scripts.
//!
//! The script text is a compile-time constant and travels over standard
//! input; the command line is fixed. Everything that varies (ids, names,
//! policy documents) is passed through `KJ_*` environment variables and read
//! by the script as data, so nothing from the server is ever parsed as code.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::de::DeserializeOwned;

use crate::platform;
use crate::proc::{self, Command};

const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Prepended to every embedded script.
const PREAMBLE: &str = r#"
# The global scope matters: cmdlets that live in script modules (Defender,
# NetSecurity, Storage and other CDXML modules) read their preferences from
# there, not from the scope of the script that calls them. Without this a
# failing Set-MpPreference or New-NetFirewallRule would only print an error
# and the script would carry on as if it had worked.
$global:ErrorActionPreference = 'Stop'
$global:ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function KjDate($d) {
    if ($null -eq $d) { return $null }
    try { return ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { return $null }
}
function KjTry([scriptblock]$block) {
    try { return & $block } catch { return $null }
}
"#;

/// The fixed bootstrap: read the script from standard input and run it.
const BOOTSTRAP: &str = "& ([ScriptBlock]::Create([Console]::In.ReadToEnd()))";

/// Arguments every PowerShell invocation of the agent uses.
pub const BASE_ARGS: [&str; 5] = ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"];

/// Builds the command for an embedded script.
pub fn command(script: &'static str, env: &[(&str, String)]) -> Command {
    debug_assert!(script.is_ascii(), "embedded scripts must be ASCII");
    let mut cmd = Command::new(platform::powershell_path())
        .args(BASE_ARGS)
        .arg("-Command")
        .arg(BOOTSTRAP);
    for (key, value) in search_paths() {
        cmd = cmd.env(key, value);
    }
    for (key, value) in env {
        cmd = cmd.env(*key, value.clone());
    }
    cmd.stdin(format!("{PREAMBLE}\n{script}\n").into_bytes())
}

/// Where the agent's own scripts find modules and programs. The scripts call inbox cmdlets
/// (`Get-BitLockerVolume`, `Get-MpThreatDetection`, `New-NetFirewallRule`, ...) and Windows tools by name, and
/// PowerShell takes the first module or program of that name along `PSModulePath` and `PATH`. An administrator may
/// have added a folder that users can write to (a vendor's tools under `C:\` or `%ProgramData%`); a module or
/// program planted there would then run as SYSTEM in place of the real one. So the agent's own scripts get only
/// the two administrators-only module folders, and Windows' own folders ahead of everything else in `PATH`.
/// Technician scripts (`jobs::script`) keep the machine's settings: what they load is the script's choice.
#[cfg(windows)]
fn search_paths() -> Vec<(String, String)> {
    let system = crate::platform::win::system_dir();
    let windows = system
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| system.clone());
    let program_files = std::env::var_os("ProgramW6432")
        .or_else(|| std::env::var_os("ProgramFiles"))
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files"));
    let modules = format!(
        "{};{}",
        program_files.join(r"WindowsPowerShell\Modules").display(),
        system.join(r"WindowsPowerShell\v1.0\Modules").display()
    );
    let mut path = [
        system.clone(),
        windows,
        system.join("Wbem"),
        system.join(r"WindowsPowerShell\v1.0"),
    ]
    .iter()
    .map(|p| p.display().to_string())
    .collect::<Vec<_>>()
    .join(";");
    if let Some(rest) = std::env::var_os("PATH").and_then(|p| p.into_string().ok()) {
        path.push(';');
        path.push_str(&rest);
    }
    vec![("PSModulePath".to_string(), modules), ("PATH".to_string(), path)]
}

#[cfg(not(windows))]
fn search_paths() -> Vec<(String, String)> {
    Vec::new()
}

/// Runs an embedded script and returns its standard output.
pub async fn run(script: &'static str, env: &[(&str, String)], timeout: Duration) -> Result<String> {
    let captured = proc::capture(command(script, env), timeout, MAX_OUTPUT_BYTES)
        .await
        .context("could not start PowerShell")?;
    match captured.exit_code {
        Some(0) => Ok(captured.stdout_text()),
        Some(code) => {
            let stderr = captured.stderr_text();
            bail!("PowerShell exited with code {code}: {}", first_error_line(&stderr))
        }
        None => bail!("PowerShell did not finish within {} seconds", timeout.as_secs()),
    }
}

/// As [`run`], for a script whose output holds a secret (a BitLocker recovery password): the output's buffers are wiped
/// on the way (see `proc::Command::secret_output`), and so are the captured bytes once the text has been made from
/// them. The caller owns the returned text and wipes it once parsed (`kajigger_common::secret::wipe_string`).
pub async fn run_secret(script: &'static str, env: &[(&str, String)], timeout: Duration) -> Result<String> {
    let mut captured = proc::capture(command(script, env).secret(), timeout, MAX_OUTPUT_BYTES)
        .await
        .context("could not start PowerShell")?;
    let result = match captured.exit_code {
        Some(0) => Ok(captured.stdout_text()),
        Some(code) => Err(anyhow!(
            "PowerShell exited with code {code}: {}",
            first_error_line(&captured.stderr_text())
        )),
        None => Err(anyhow!(
            "PowerShell did not finish within {} seconds",
            timeout.as_secs()
        )),
    };
    kajigger_common::secret::wipe_bytes(&mut captured.stdout);
    kajigger_common::secret::wipe_bytes(&mut captured.stderr);
    result
}

/// Runs an embedded script that prints one JSON document.
pub async fn run_json<T: DeserializeOwned>(
    script: &'static str,
    env: &[(&str, String)],
    timeout: Duration,
) -> Result<T> {
    let out = run(script, env, timeout).await?;
    parse_json(&out)
}

/// Parses the JSON document in a script's output, tolerating stray text before it.
pub fn parse_json<T: DeserializeOwned>(out: &str) -> Result<T> {
    let trimmed = out.trim().trim_start_matches('\u{feff}');
    let start = trimmed
        .find(['{', '['])
        .ok_or_else(|| anyhow!("the script printed no JSON"))?;
    serde_json::from_str(&trimmed[start..]).context("the script printed invalid JSON")
}

/// The error message from PowerShell's error stream, on one line and bounded. PowerShell wraps the message at the
/// console width (at word boundaries) and follows it with where the error happened ("At line:2 char:5", then lines
/// starting with `+`); the message lines are joined again and the rest is left out.
pub fn first_error_line(stderr: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for l in stderr.lines().map(str::trim) {
        if l.is_empty() {
            if parts.is_empty() {
                continue;
            }
            break;
        }
        if l.starts_with('+') || l.starts_with("At line:") || (l.starts_with("At ") && l.contains(" char:")) {
            break;
        }
        parts.push(l);
    }
    let mut line = if parts.is_empty() {
        "no error text".to_string()
    } else {
        parts.join(" ")
    };
    if line.len() > 500 {
        let mut cut = 500;
        while !line.is_char_boundary(cut) {
            cut -= 1;
        }
        line.truncate(cut);
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A secret run hands back the whole output, across many chunks and several growths of the capture buffer, and
    /// reports a failing script as `run` does.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_secret_run_returns_the_same_text() {
        const BIG: &str = "Write-Output ('0123456789' * 30000)";
        let secret = run_secret(BIG, &[], Duration::from_secs(60)).await.expect("secret");
        assert_eq!(secret, run(BIG, &[], Duration::from_secs(60)).await.expect("plain"));
        assert_eq!(secret.trim_end().len(), 300_000);
        const FAILS: &str = "throw 'no such volume'";
        let e = run_secret(FAILS, &[], Duration::from_secs(60))
            .await
            .expect_err("fails");
        assert!(format!("{e:#}").contains("no such volume"), "{e:#}");
    }

    /// The agent's own scripts never take modules from a folder an administrator added to the machine's module
    /// path, and Windows' own folders come first in `PATH`.
    #[cfg(windows)]
    #[test]
    fn own_scripts_load_modules_and_programs_from_windows_folders() {
        let cmd = command("Write-Output 1", &[("KJ_X", "y".to_string())]);
        let get = |name: &str| {
            cmd.env
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let system = crate::platform::win::system_dir();
        let modules = get("PSModulePath");
        let parts: Vec<&str> = modules.split(';').collect();
        assert_eq!(parts.len(), 2, "{modules}");
        assert!(parts[0].ends_with(r"\WindowsPowerShell\Modules"), "{modules}");
        assert!(parts[1].eq_ignore_ascii_case(&system.join(r"WindowsPowerShell\v1.0\Modules").display().to_string()));
        let path = get("PATH");
        assert!(
            path.to_ascii_lowercase()
                .starts_with(&format!("{};", system.display()).to_ascii_lowercase()),
            "{path}"
        );
        assert_eq!(get("KJ_X"), "y");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn own_scripts_see_the_pinned_module_path() {
        let out = run(
            "($env:PSModulePath -split ';' | Where-Object { $_ }) -join '|'",
            &[],
            Duration::from_secs(60),
        )
        .await
        .expect("powershell");
        let system = crate::platform::win::system_dir()
            .join(r"WindowsPowerShell\v1.0\Modules")
            .display()
            .to_string()
            .to_ascii_lowercase();
        let entries: Vec<String> = out.trim().split('|').map(str::to_ascii_lowercase).collect();
        assert!(entries.contains(&system), "{out}");
        // PowerShell adds the account's own Documents folder; nothing else from outside Windows' folders appears.
        assert!(entries.len() <= 3, "{out}");
    }

    #[test]
    fn json_is_found_after_noise() {
        let v: serde_json::Value = parse_json("WARNING: something\r\n{\"a\":1}\r\n").expect("json");
        assert_eq!(v["a"], 1);
        assert!(parse_json::<serde_json::Value>("no json here").is_err());
        assert!(parse_json::<serde_json::Value>("{broken").is_err());
    }

    #[test]
    fn error_line_is_bounded() {
        assert_eq!(
            first_error_line("\r\n  boom  \r\nAt line:1 char:1\r\n+ boom\r\n"),
            "boom"
        );
        assert_eq!(first_error_line("boom\r\n\r\nlater"), "boom");
        assert_eq!(first_error_line(""), "no error text");
        assert_eq!(first_error_line("\r\nAt line:1 char:1\r\n"), "no error text");
        assert_eq!(first_error_line(&"x".repeat(2000)).len(), 500);
    }

    /// What VM 161 printed when a bootable disc stopped Enable-BitLocker: the message wrapped at 120 columns.
    #[test]
    fn a_wrapped_error_message_is_joined_again() {
        let stderr = "Add-TpmProtectorInternal : BitLocker Drive Encryption detected bootable media (CD or DVD) in the computer. Remove the \r\n\
            media and restart the computer before configuring BitLocker. \r\n\
            At C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\Modules\\BitLocker\\BitLocker.psm1:2095 char:31\r\n\
            + ...   $Result = Add-TpmProtectorInternal $BitLockerVolumeInternal.MountPoint\r\n\
            +                 ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\r\n\
            \x20   + CategoryInfo          : NotSpecified: (:) [Write-Error], COMException\r\n";
        assert_eq!(
            first_error_line(stderr),
            "Add-TpmProtectorInternal : BitLocker Drive Encryption detected bootable media (CD or DVD) in the computer. \
             Remove the media and restart the computer before configuring BitLocker."
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn runs_a_script_with_environment_data() {
        // The value would be dangerous if it were ever parsed as code.
        let hostile = "'; exit 9; '$(throw 1)`\"".to_string();
        let v: serde_json::Value = run_json(
            "@{ value = $env:KJ_VALUE; length = $env:KJ_VALUE.Length; when = (KjDate ([datetime]'2026-01-02T03:04:05Z')) } | ConvertTo-Json -Compress",
            &[("KJ_VALUE", hostile.clone())],
            Duration::from_secs(60),
        )
        .await
        .expect("run");
        assert_eq!(v["value"], hostile);
        assert_eq!(v["length"], hostile.chars().count());
        assert_eq!(v["when"], "2026-01-02T03:04:05Z");
    }

    /// Module cmdlets must fail the script too. `Get-NetFirewallRule` is such
    /// a cmdlet and asking for a rule that does not exist changes nothing.
    #[cfg(windows)]
    #[tokio::test]
    async fn errors_from_module_cmdlets_stop_the_script() {
        let result = run(
            "Get-NetFirewallRule -Name 'KajiggerNoSuchRuleForTests' | Out-Null
Write-Output 'reached the end'",
            &[],
            Duration::from_secs(120),
        )
        .await;
        let err = result.expect_err("the script must not carry on after a module cmdlet failed");
        assert!(!err.to_string().contains("reached the end"));

        // An explicit request to continue is still honored.
        let out = run(
            "Get-NetFirewallRule -Name 'KajiggerNoSuchRuleForTests' -ErrorAction SilentlyContinue | Out-Null
Write-Output 'reached the end'",
            &[],
            Duration::from_secs(120),
        )
        .await
        .expect("continues");
        assert_eq!(out.trim(), "reached the end");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn script_errors_are_reported() {
        let err = run("throw 'kaboom'", &[], Duration::from_secs(60))
            .await
            .expect_err("must fail");
        assert!(err.to_string().contains("kaboom"), "{err}");
    }
}
