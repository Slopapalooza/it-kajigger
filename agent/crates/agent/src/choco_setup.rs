//! Chocolatey for Business settings (protocol section 3, `chocolatey` in the payload of a job that runs Chocolatey):
//! the license, Chocolatey's licensed extension, and the package sources. They are applied before the job runs
//! Chocolatey. What was applied is remembered (a digest, the sources the agent added, whether it placed the license),
//! so a job whose settings did not change runs no extra commands, and only what the agent added is ever removed.

use std::path::{Path, PathBuf};

use kajigger_common::protocol::{ChocoSettings, ChocoSourceSetting};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::jobs::JobCtx;
use crate::proc::{Command, Ended};
use crate::safety::SystemChange;

const LICENSE_FILE: &str = "chocolatey.license.xml";
const STATE_FILE: &str = "chocolatey-settings.json";
const EXTENSION: &str = "chocolatey.extension";
const MAX_LICENSE: usize = 64 << 10;

/// The settings a job carries, or `None` when it carries none (Chocolatey stays as it is).
pub fn from_payload(payload: &serde_json::Value) -> Option<ChocoSettings> {
    payload
        .get("chocolatey")
        .filter(|v| v.is_object())
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

fn plain(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(char::is_control)
}

fn valid_source(s: &ChocoSourceSetting) -> Result<(), String> {
    let name_ok = !s.name.is_empty()
        && s.name.len() <= 50
        && s.name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    let lower = s.name.to_ascii_lowercase();
    if !name_ok || lower == "chocolatey" || lower == "chocolatey.licensed" {
        return Err(format!("{:?} is not a source name the server could have sent", s.name));
    }
    let url_ok = (s.url.starts_with("https://") || s.url.starts_with("http://"))
        && plain(&s.url, 500)
        && !s.url.contains(|c: char| c.is_whitespace() || c == '"' || c == '\'');
    if !url_ok {
        return Err(format!("the address of {} is not an http or https address", s.name));
    }
    if s.priority > 100 || !plain(&s.username, 200) || !plain(&s.password, 200) {
        return Err(format!("the settings of {} are out of range", s.name));
    }
    Ok(())
}

/// Checks settings before anything is changed.
pub fn validate(s: &ChocoSettings) -> Result<(), String> {
    if s.license.len() > MAX_LICENSE || (!s.license.is_empty() && !s.license.trim_start().starts_with('<')) {
        return Err("the Chocolatey license sent is not a license file".to_string());
    }
    for src in &s.sources {
        valid_source(src)?;
    }
    Ok(())
}

/// Chocolatey's license folder: `<root>\license` for `<root>\choco.exe` (or `<root>\bin\choco.exe`).
pub fn license_dir(choco: &Path) -> Option<PathBuf> {
    let dir = choco.parent()?;
    let root = if dir
        .file_name()
        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("bin"))
    {
        dir.parent()?
    } else {
        dir
    };
    Some(root.join("license"))
}

/// Chocolatey's configuration folder (`<root>\config`, beside the license folder), where `choco source add` keeps
/// source passwords, protected only with machine-wide DPAPI that any local user can undo.
pub fn config_dir(choco: &Path) -> Option<PathBuf> {
    Some(license_dir(choco)?.parent()?.join("config"))
}

/// Whether settings hold a source password or user name.
pub fn has_credentials(s: &ChocoSettings) -> bool {
    s.sources.iter().any(|x| !x.password.is_empty() || !x.username.is_empty())
}

/// Closes Chocolatey's configuration to everyone but SYSTEM and Administrators (B-15): the folder (protected, so the
/// file Chocolatey writes next inherits the same rules) and `chocolatey.config` in it. Ordinary users then cannot read
/// the source passwords; Chocolatey run by an ordinary user can no longer read its configuration either. Applied each
/// time settings with credentials come with a job, so a Chocolatey upgrade that reset the rules is closed again.
fn close_config(choco: &Path) -> Result<(), String> {
    let dir = config_dir(choco).ok_or("Chocolatey's folder was not found")?;
    let root = dir.parent().ok_or("Chocolatey's folder was not found")?;
    crate::platform::check_trusted_folder(root).map_err(|e| format!("Chocolatey's folder is not trusted: {e}"))?;
    if !dir.exists() {
        return Ok(());
    }
    crate::platform::restrict_dir(&dir, crate::platform::DirAcl::Private)
        .map_err(|e| format!("Chocolatey's configuration folder could not be closed to users: {e}"))?;
    let file = dir.join("chocolatey.config");
    if file.exists() {
        crate::platform::restrict_file_private(&file)
            .map_err(|e| format!("Chocolatey's configuration could not be closed to users: {e}"))?;
    }
    Ok(())
}

/// `choco source add`, which also updates a source of that name.
pub fn source_add_command(_permit: &SystemChange, choco: &Path, s: &ChocoSourceSetting) -> Command {
    let mut cmd = Command::new(choco).args([
        "source".to_string(),
        "add".to_string(),
        format!("--name={}", s.name),
        format!("--source={}", s.url),
        format!("--priority={}", s.priority),
    ]);
    if !s.username.is_empty() {
        cmd = cmd.arg(format!("--user={}", s.username));
    }
    if !s.password.is_empty() {
        cmd = cmd.arg(format!("--password={}", s.password));
    }
    cmd.arg("--no-color").merged()
}

/// `choco source remove|enable|disable --name=<name>`.
pub fn source_command(_permit: &SystemChange, choco: &Path, verb: &str, name: &str) -> Command {
    Command::new(choco)
        .args(["source", verb, &format!("--name={name}"), "--no-color"])
        .merged()
}

/// What the agent applied last.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Applied {
    /// SHA-256 of the settings as applied.
    pub digest: String,
    /// The sources the agent added, which are the only ones it removes.
    pub sources: Vec<String>,
    /// The agent put the license in place, so it may remove it.
    pub license: bool,
}

pub fn digest(s: &ChocoSettings) -> String {
    let bytes = serde_json::to_vec(s).unwrap_or_default();
    Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn read_applied(path: &Path) -> Applied {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Sources the agent added before that the settings no longer name.
pub fn stale_sources<'a>(applied: &'a Applied, s: &ChocoSettings) -> Vec<&'a str> {
    applied
        .sources
        .iter()
        .filter(|old| !s.sources.iter().any(|n| n.name.eq_ignore_ascii_case(old)))
        .map(String::as_str)
        .collect()
}

async fn run(ctx: &JobCtx, cmd: Command, what: &str) -> Result<(), String> {
    match ctx.run_process(cmd).await {
        Ok(Ended::Exited(0)) => Ok(()),
        Ok(Ended::Exited(code)) => Err(format!("{what} failed with exit code {code}")),
        Ok(other) => Err(format!("{what} did not finish ({other:?})")),
        Err(e) => Err(format!("{what} could not start: {e}")),
    }
}

/// Applies the settings a job carries, before it runs Chocolatey (`choco` is the trusted executable).
pub async fn apply(ctx: &JobCtx, permit: &SystemChange, choco: &Path, s: &ChocoSettings) -> Result<(), String> {
    validate(s)?;
    let state_path = ctx.core.paths.data_dir.join(STATE_FILE);
    let applied = read_applied(&state_path);
    let dir = license_dir(choco).ok_or("Chocolatey's folder was not found")?;
    let license_path = dir.join(LICENSE_FILE);
    let license_in_place =
        s.license.is_empty() || std::fs::read(&license_path).ok().as_deref() == Some(s.license.as_bytes());
    let digest = digest(s);
    if applied.digest == digest && license_in_place {
        if has_credentials(s) {
            close_config(choco)?;
        }
        return Ok(());
    }

    // The license: put in place, or removed when the agent placed it and the settings no longer have one.
    // The agent counts the license as its own whenever the settings carry one, so it is removed when they stop.
    let placed = !s.license.is_empty();
    if placed {
        if !license_in_place {
            let root = dir.parent().ok_or("Chocolatey's folder was not found")?;
            crate::platform::check_trusted_folder(root).map_err(|e| format!("the license is not written: {e}"))?;
            std::fs::create_dir_all(&dir).map_err(|e| format!("the license folder could not be made: {e}"))?;
            if dir.exists() {
                crate::platform::check_trusted_folder(&dir).map_err(|e| format!("the license is not written: {e}"))?;
            }
            std::fs::write(&license_path, s.license.as_bytes())
                .map_err(|e| format!("the license could not be written: {e}"))?;
            ctx.reporter.line("Put the Chocolatey license in place.");
        }
        let has_extension = matches!(crate::choco::list_installed(Some(permit)).await, Ok(Some(list)) if list.iter().any(|p| p.id.eq_ignore_ascii_case(EXTENSION)));
        if !has_extension {
            ctx.reporter.line("Installing Chocolatey's licensed extension...");
            let cmd =
                crate::choco::install_command(permit, choco, EXTENSION, None, None).map_err(|e| format!("{e:#}"))?;
            let cmd = cmd.args(ctx.choco_proxy().map(|p| p.option()));
            run(ctx, cmd, "installing Chocolatey's licensed extension").await?;
        }
    } else if applied.license && license_path.exists() {
        std::fs::remove_file(&license_path).map_err(|e| format!("the old license could not be removed: {e}"))?;
        ctx.reporter
            .line("Removed the Chocolatey license that is no longer set in IT-Kajigger.");
    }

    // Sources: the settings' own, then the ones the agent added before that are gone, then the community repository.
    for src in &s.sources {
        run(
            ctx,
            source_add_command(permit, choco, src),
            &format!("setting the package source {}", src.name),
        )
        .await?;
    }
    for old in stale_sources(&applied, s) {
        if let Err(e) = run(
            ctx,
            source_command(permit, choco, "remove", old),
            &format!("removing the package source {old}"),
        )
        .await
        {
            ctx.reporter.line(&format!("{e}."));
        }
    }
    let verb = if s.community { "enable" } else { "disable" };
    run(
        ctx,
        source_command(permit, choco, verb, "chocolatey"),
        &format!("{verb} Chocolatey's community repository"),
    )
    .await?;
    if has_credentials(s) {
        close_config(choco)?;
        ctx.reporter
            .line("Chocolatey's configuration, which holds the source password, is readable by administrators only.");
    }
    if !s.sources.is_empty() || !s.community {
        ctx.reporter.line(&format!(
            "Chocolatey package sources set: {}{}.",
            if s.sources.is_empty() {
                "none of your own".to_string()
            } else {
                s.sources.iter().map(|x| x.name.as_str()).collect::<Vec<_>>().join(", ")
            },
            if s.community {
                ", and the community repository"
            } else {
                "; the community repository is off"
            }
        ));
    }

    let next = Applied {
        digest,
        sources: s.sources.iter().map(|x| x.name.clone()).collect(),
        license: placed,
    };
    if let Ok(bytes) = serde_json::to_vec(&next) {
        if let Err(e) = std::fs::write(&state_path, bytes) {
            log::warn!(target: "choco", "could not remember the Chocolatey settings: {e}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(name: &str, url: &str) -> ChocoSourceSetting {
        ChocoSourceSetting {
            name: name.into(),
            url: url.into(),
            priority: 1,
            username: String::new(),
            password: String::new(),
        }
    }

    fn settings(sources: Vec<ChocoSourceSetting>) -> ChocoSettings {
        ChocoSettings {
            license: String::new(),
            sources,
            community: true,
        }
    }

    #[test]
    fn payload_and_validation() {
        let job = serde_json::json!({"package": "zoom", "chocolatey": {"license": "<license/>", "sources": [{"name": "internal", "url": "https://repo/x", "priority": 2, "username": "u", "password": "p"}], "community": false}});
        let s = from_payload(&job).expect("settings");
        assert_eq!(s.sources[0].priority, 2);
        assert!(!s.community);
        assert!(validate(&s).is_ok());
        assert!(from_payload(&serde_json::json!({"package": "zoom"})).is_none());
        assert!(from_payload(&serde_json::json!({"chocolatey": null})).is_none());
        // Debug never shows the secrets.
        let shown = format!("{s:?}");
        assert!(!shown.contains("<license/>") && !shown.contains("\"p\"") && shown.contains("<set>"));

        for bad in [
            src("bad name", "https://x"),
            src("chocolatey", "https://x"),
            src("-x", "https://x"),
            src("a", "ftp://x"),
            src("a", "https://x y"),
            src("a", "https://x\"y"),
        ] {
            assert!(validate(&settings(vec![bad.clone()])).is_err(), "{bad:?}");
        }
        let mut s = settings(vec![]);
        s.license = "not a license".into();
        assert!(validate(&s).is_err());
    }

    #[test]
    fn license_folder() {
        assert_eq!(
            license_dir(Path::new(r"C:\ProgramData\chocolatey\choco.exe")),
            Some(PathBuf::from(r"C:\ProgramData\chocolatey\license"))
        );
        assert_eq!(
            license_dir(Path::new(r"C:\ProgramData\chocolatey\bin\choco.exe")),
            Some(PathBuf::from(r"C:\ProgramData\chocolatey\license"))
        );
    }

    #[test]
    fn the_configuration_is_closed_only_for_settings_with_credentials() {
        assert_eq!(
            config_dir(Path::new(r"C:\ProgramData\chocolatey\bin\choco.exe")),
            Some(PathBuf::from(r"C:\ProgramData\chocolatey\config"))
        );
        let mut s = settings(vec![src("feed", "https://example.invalid/")]);
        assert!(!has_credentials(&s));
        s.sources[0].password = "p".into();
        assert!(has_credentials(&s));
        s.sources[0].password.clear();
        s.sources[0].username = "u".into();
        assert!(has_credentials(&s));
    }

    #[test]
    fn commands_and_state() {
        let permit = crate::safety::SafeMode::new(false).authorize("test").expect("permit");
        let choco = Path::new(r"C:\ProgramData\chocolatey\choco.exe");
        let mut s = src("internal", "https://repo.example.com/choco/");
        let add = source_add_command(&permit, choco, &s);
        assert_eq!(
            add.args,
            [
                "source",
                "add",
                "--name=internal",
                "--source=https://repo.example.com/choco/",
                "--priority=1",
                "--no-color"
            ]
        );
        s.username = "svc".into();
        s.password = "p w".into();
        let add = source_add_command(&permit, choco, &s);
        assert!(add.args.contains(&"--user=svc".to_string()) && add.args.contains(&"--password=p w".to_string()));
        assert_eq!(
            source_command(&permit, choco, "disable", "chocolatey").args,
            ["source", "disable", "--name=chocolatey", "--no-color"]
        );

        let applied = Applied {
            digest: String::new(),
            sources: vec!["old".into(), "Internal".into()],
            license: false,
        };
        assert_eq!(stale_sources(&applied, &settings(vec![s.clone()])), ["old"]);
        // The digest follows every setting, secrets included.
        let a = settings(vec![s.clone()]);
        let mut b = a.clone();
        b.sources[0].password = "other".into();
        assert_ne!(digest(&a), digest(&b));
        assert_eq!(digest(&a), digest(&a.clone()));
    }
}
