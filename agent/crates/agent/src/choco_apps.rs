//! Chocolatey packages that install a Windows app package (MSIX or APPX) instead of a program.
//!
//! Their scripts call `Add-AppxPackage`, which installs an app for the account that calls it. Windows refuses that for
//! the system account, which the agent runs as ("the Local System account is not allowed to perform this operation"),
//! so such a package can never be installed or updated the usual way. A package that used to install a program and now
//! installs an app often stops even earlier, and asks for the program to be uninstalled first; doing that would leave
//! the device with neither.
//!
//! The agent adds the app for all users instead (`Add-AppxProvisionedPackage`), which the system account may do. Windows
//! then gives it to who is signed in, and to everyone else when they sign in. `jobs::software` does the whole of it, in
//! an order that leaves something that works wherever it stops:
//!
//! 1. The app is added for all users, from the file in the package Chocolatey downloaded and set aside.
//! 2. Chocolatey records the package as installed, without its scripts.
//! 3. The program an older version of the package installed is removed.
//!
//! Only a package whose script installs an app and nothing else is treated this way ([`script_only_adds_an_app`]), and
//! only when the app is in the package itself.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use kajigger_common::validate::{clean_text, is_valid_package_id, is_valid_package_version};
use sha2::{Digest, Sha256};

use crate::platform;
use crate::safety::SystemChange;

/// How long Windows may take to add or remove an app.
const APP_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// Most files looked at in a package's folder, and how deep.
const MAX_FILES: usize = 4000;
const MAX_DEPTH: usize = 5;
const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

/// Which app a package file holds, from its manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    pub publisher: String,
    pub version: String,
    /// `x64`, `x86`, `arm64`, or `neutral` in lower case; a bundle has none.
    pub arch: Option<String>,
    /// A library other apps need, not an app of its own.
    pub framework: bool,
}

/// The app of a package, and the libraries the package brings for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    pub file: PathBuf,
    pub identity: Identity,
    pub dependencies: Vec<PathBuf>,
}

/// What [`read_folder`] finds in a package.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// It installs something else, or more than an app: its failure has another reason.
    NotAnApp,
    App(App),
    /// It installs an app the agent cannot add, with the reason as the end of a sentence.
    Unusable(String),
}

/// The versions a Chocolatey run named for a package: the one it tried to install, and the one it found installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versions {
    pub tried: String,
    pub installed: Option<String>,
}

/// Reads [`Versions`] from a run's output: `imageglass v10.0.6.906 [Approved]` and `You have imageglass v8.11.12.6
/// installed. Version 10.0.6.906 is available based on your source(s).`
pub fn versions(output: &str, package: &str) -> Option<Versions> {
    // "imageglass v1.2.3 ..." at the start of `text`: the version.
    let named = |text: &str| -> Option<String> {
        let (id, rest) = text.split_once(' ')?;
        if !id.eq_ignore_ascii_case(package) {
            return None;
        }
        let version = rest.strip_prefix('v')?.split_whitespace().next()?;
        is_valid_package_version(version).then(|| version.to_string())
    };
    let mut tried = None;
    let mut installed = None;
    for line in output.lines().map(str::trim_end) {
        if let Some(rest) = line.strip_prefix("You have ") {
            if let Some(v) = named(rest) {
                installed = Some(v);
            }
        } else if let Some(v) = named(line) {
            tried = Some(v);
        }
    }
    Some(Versions {
        tried: tried?,
        installed,
    })
}

/// The folder Chocolatey keeps a package in whose installation failed: `lib-bad\<package>\<version>`.
pub fn failed_folder(root: &Path, package: &str, version: &str) -> Option<PathBuf> {
    if !is_valid_package_id(package) || !is_valid_package_version(version) {
        return None;
    }
    let dir = root.join("lib-bad").join(package).join(version);
    dir.is_dir().then_some(dir)
}

/// The folder of an installed package: `lib\<package>`.
pub fn installed_folder(root: &Path, package: &str) -> Option<PathBuf> {
    if !is_valid_package_id(package) {
        return None;
    }
    let dir = root.join("lib").join(package);
    dir.is_dir().then_some(dir)
}

/// Whether an install script adds an app for the account that runs it, and does nothing else that installs. A script
/// that also runs an installer is left alone: the app alone would not be what the package installs.
pub fn script_only_adds_an_app(script: &str) -> bool {
    let code: String = script
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| code.contains(w));
    has(&["add-appxpackage", "add-apppackage"])
        && !has(&[
            // Adds it for all users itself, which works for the agent.
            "add-appxprovisionedpackage",
            "add-provisionedapppackage",
            "add-provisionedappxpackage",
            "add-provisionedappsharedpackagecontainer",
            "dism",
            // Runs an installer.
            "install-chocolatey",
            "start-chocolateyprocess",
            "start-process",
            "msiexec",
            "invoke-expression",
        ])
}

/// The files of a package's folder. Links are not followed.
fn files_in(folder: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut open = vec![(folder.to_path_buf(), 0)];
    while let Some((dir, depth)) = open.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                if depth < MAX_DEPTH {
                    open.push((entry.path(), depth + 1));
                }
            } else if kind.is_file() {
                files.push(entry.path());
                if files.len() == MAX_FILES {
                    return files;
                }
            }
        }
    }
    files.sort();
    files
}

fn has_extension(path: &Path, extensions: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| extensions.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

fn read_limited(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The architectures of apps this device can run, best first.
pub fn architectures() -> &'static [&'static str] {
    match std::env::consts::ARCH {
        "aarch64" => &["arm64", "neutral", "x64", "x86"],
        "x86" => &["x86", "neutral"],
        _ => &["x64", "neutral", "x86"],
    }
}

/// Looks for the app in a package's folder.
pub fn read_folder(folder: &Path, architectures: &[&str]) -> Found {
    let files = files_in(folder);
    let script = files.iter().find(|f| {
        f.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("chocolateyInstall.ps1"))
    });
    let adds_app = script
        .and_then(|s| read_limited(s, MAX_SCRIPT_BYTES).ok())
        .is_some_and(|b| script_only_adds_an_app(&String::from_utf8_lossy(&b)));
    if !adds_app {
        return Found::NotAnApp;
    }
    let mut apps = Vec::new();
    for file in files
        .iter()
        .filter(|f| has_extension(f, &["msix", "appx", "msixbundle", "appxbundle"]))
    {
        match read_identity(file) {
            Ok(identity) => apps.push((file.clone(), identity)),
            Err(e) => {
                let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
                return Found::Unusable(format!("its app file {name} cannot be read: {e:#}"));
            }
        }
    }
    choose(apps, architectures)
}

/// Picks the app for this device, and the libraries that go with it.
fn choose(files: Vec<(PathBuf, Identity)>, architectures: &[&str]) -> Found {
    // A bundle holds every architecture, so it comes first.
    let rank = |i: &Identity| match i.arch.as_deref() {
        None => Some(0),
        Some(arch) => architectures.iter().position(|a| *a == arch).map(|p| p + 1),
    };
    let (libraries, apps): (Vec<_>, Vec<_>) = files.into_iter().partition(|(_, i)| i.framework);
    let Some((_, first)) = apps.first() else {
        return Found::Unusable("its script downloads the app, which is not in the package".to_string());
    };
    if apps
        .iter()
        .any(|(_, i)| i.name != first.name || i.publisher != first.publisher)
    {
        return Found::Unusable("it holds more than one app".to_string());
    }
    let best = apps
        .into_iter()
        .filter_map(|(file, i)| rank(&i).map(|r| (r, file, i)))
        .min_by_key(|(r, _, _)| *r);
    let Some((_, file, identity)) = best else {
        return Found::Unusable("it has no app for this device's processor".to_string());
    };
    Found::App(App {
        file,
        identity,
        dependencies: libraries
            .into_iter()
            .filter(|(_, i)| rank(i).is_some())
            .map(|(f, _)| f)
            .collect(),
    })
}

/// Reads which app a file holds: an `.msix` has its manifest at the top, a bundle has one of its own.
fn read_identity(file: &Path) -> Result<Identity> {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(file)?)?;
    let bundle = has_extension(file, &["msixbundle", "appxbundle"]);
    let name = if bundle {
        "AppxMetadata/AppxBundleManifest.xml"
    } else {
        "AppxManifest.xml"
    };
    let mut text = Vec::new();
    archive
        .by_name(name)
        .map_err(|_| anyhow!("it has no manifest"))?
        .take(MAX_MANIFEST_BYTES)
        .read_to_end(&mut text)?;
    parse_identity(&String::from_utf8_lossy(&text), bundle).ok_or_else(|| anyhow!("its manifest does not name the app"))
}

/// The attributes of the first `<tag ...>` of an XML text at or after `from`, and where the tag ends. Enough for the
/// flat elements read here; Windows checks the manifest itself, with the app's signature, when it adds the app.
fn attributes(xml: &str, tag: &str, from: usize) -> Option<(Vec<(String, String)>, usize)> {
    let open = format!("<{tag}");
    let mut at = from;
    let start = loop {
        let found = at + xml.get(at..)?.find(&open)?;
        let after = found + open.len();
        // "<Identity " and not "<IdentityOther".
        if xml[after..].starts_with(|c: char| c.is_whitespace() || c == '/' || c == '>') {
            break after;
        }
        at = after;
    };
    let mut out = Vec::new();
    let mut rest = &xml[start..];
    loop {
        rest = rest.trim_start();
        if rest.starts_with('>') || rest.starts_with("/>") {
            return Some((out, xml.len() - rest.len()));
        }
        let (name, value) = rest.split_once('=')?;
        let value = value.trim_start();
        let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let end = value[1..].find(quote)? + 1;
        out.push((name.trim().to_string(), unescape(&value[1..end])));
        rest = &value[end + 1..];
    }
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn get<'a>(attributes: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attributes.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn parse_identity(xml: &str, bundle: bool) -> Option<Identity> {
    let (a, _) = attributes(xml, "Identity", 0)?;
    let name = get(&a, "Name")?;
    // What Windows allows in a name; the scripts below look apps up by it.
    let valid = (3..=50).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if !valid {
        return None;
    }
    let version = get(&a, "Version")?;
    if !is_valid_package_version(version) {
        return None;
    }
    let framework = xml.split_once("<Framework>").is_some_and(|(_, rest)| {
        rest.split('<')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    });
    Some(Identity {
        name: name.to_string(),
        publisher: get(&a, "Publisher")?.to_string(),
        version: version.to_string(),
        arch: (!bundle).then(|| {
            get(&a, "ProcessorArchitecture")
                .unwrap_or("neutral")
                .to_ascii_lowercase()
        }),
        framework: framework && !bundle,
    })
}

/// Adds an app for all users. Windows checks its signature. Regions: without the parameter, Windows only adds an app
/// that the Start menu layout pins.
const ADD_SCRIPT: &str = r#"
try {
$add = @{ Online = $true; PackagePath = $env:KJ_FILE; SkipLicense = $true }
if ($env:KJ_DEPENDENCIES) { $add.DependencyPackagePath = $env:KJ_DEPENDENCIES -split '\|' }
if ((Get-Command Add-AppxProvisionedPackage).Parameters.ContainsKey('Regions')) { $add.Regions = 'all' }
$null = Add-AppxProvisionedPackage @add
$added = @(Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $env:KJ_NAME })
@{ added = ($added.Count -gt 0); error = '' } | ConvertTo-Json -Compress
} catch { @{ added = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Compress }
"#;

/// Removes an app for all users, those who sign in later included. Only the one of this publisher: another may have an
/// app of the same name.
const REMOVE_SCRIPT: &str = r#"
function ForNewUsers { Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $env:KJ_NAME -and $_.PublisherId -eq $env:KJ_PUBLISHER } }
function ForUsers { Get-AppxPackage -AllUsers -Name $env:KJ_NAME -PackageTypeFilter Main, Bundle | Where-Object { $_.PublisherId -eq $env:KJ_PUBLISHER } }
$found = @(ForNewUsers).Count + @(ForUsers).Count
foreach ($p in @(ForNewUsers)) { $null = Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName }
foreach ($a in @(ForUsers)) { Remove-AppxPackage -Package $a.PackageFullName -AllUsers }
@{ found = $found; left = @(ForNewUsers).Count + @(ForUsers).Count } | ConvertTo-Json -Compress
"#;

/// The ID Windows gives a publisher, the last part of an app's full name: the first 8 bytes of the SHA-256 of the
/// publisher's name (UTF-16), as 13 characters of 5 bits.
fn publisher_id(publisher: &str) -> String {
    let name: Vec<u8> = publisher.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let hash = Sha256::digest(&name);
    let bits = hash[..8].iter().fold(0u128, |n, b| (n << 8) | u128::from(*b)) << 1;
    (0..13)
        .rev()
        .map(|n| char::from(b"0123456789abcdefghjkmnpqrstvwxyz"[(bits >> (5 * n)) as usize & 31]))
        .collect()
}

/// Adds the app for all users.
pub async fn add_for_all_users(_permit: &SystemChange, app: &App) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Added {
        added: bool,
        error: String,
    }
    // The files come from Chocolatey's folder. They are used only when nobody but administrators can change them.
    let mut dependencies = Vec::new();
    let file = platform::trusted_program_path(&app.file)?;
    for d in &app.dependencies {
        dependencies.push(platform::trusted_program_path(d)?.to_string_lossy().into_owned());
    }
    let result: Added = crate::ps::run_json(
        ADD_SCRIPT,
        &[
            ("KJ_FILE", file.to_string_lossy().into_owned()),
            ("KJ_DEPENDENCIES", dependencies.join("|")),
            ("KJ_NAME", app.identity.name.clone()),
        ],
        APP_TIMEOUT,
    )
    .await?;
    if !result.error.trim().is_empty() {
        bail!("{}", clean_text(&result.error, 400, false));
    }
    if !result.added {
        bail!("Windows reported no error, but does not list the app");
    }
    Ok(())
}

/// Removes the app for all users. Returns whether it was there.
pub async fn remove_for_all_users(_permit: &SystemChange, app: &Identity) -> Result<bool> {
    #[derive(serde::Deserialize)]
    struct Removed {
        found: u32,
        left: u32,
    }
    let result: Removed = crate::ps::run_json(
        REMOVE_SCRIPT,
        &[
            ("KJ_NAME", app.name.clone()),
            ("KJ_PUBLISHER", publisher_id(&app.publisher)),
        ],
        APP_TIMEOUT,
    )
    .await?;
    if result.left > 0 {
        bail!("Windows still lists it");
    }
    Ok(result.found > 0)
}

/// A program Chocolatey noted when a package installed it: its uninstall registry key and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub key: String,
    pub name: String,
}

/// The programs a version of a package installed, from the note Chocolatey keeps for its own uninstaller
/// (`.chocolatey\<package>.<version>\.registry`). Empty when there is no note.
pub fn programs_of(root: &Path, package: &str, version: &str) -> Vec<Installed> {
    if !is_valid_package_id(package) || !is_valid_package_version(version) {
        return Vec::new();
    }
    let note = root
        .join(".chocolatey")
        .join(format!("{package}.{version}"))
        .join(".registry");
    read_limited(&note, MAX_SCRIPT_BYTES)
        .map(|b| parse_programs(&String::from_utf8_lossy(&b)))
        .unwrap_or_default()
}

fn parse_programs(xml: &str) -> Vec<Installed> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some((key, end)) = attributes(xml, "key", at) {
        at = end;
        // This key's own part of the note.
        let part = xml[end..].split("</key>").next().unwrap_or_default();
        let path = part
            .split_once("<KeyPath>")
            .and_then(|(_, rest)| rest.split_once("</KeyPath>"))
            .map(|(path, _)| unescape(path.trim()));
        let (Some(path), Some(name)) = (path, get(&key, "displayName")) else {
            continue;
        };
        let machine = path.to_ascii_uppercase().starts_with(r"HKEY_LOCAL_MACHINE\");
        let subkey = path.rsplit('\\').next().unwrap_or_default();
        let name = clean_text(name, 256, false);
        if machine && !subkey.is_empty() && !name.is_empty() {
            out.push(Installed {
                key: subkey.to_string(),
                name,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// What the imageglass package's install script does in version 10 (shortened).
    const APP_SCRIPT: &str = "$FileName = $(Join-Path $ToolsDir ImageGlass_10.0.6.906_win-x64.msix);\r\n\
        #The .msixbundle format is not supported on Windows 10 version 1709 and 1803.\r\n\
        If ($InstalledApps -and -not $env:ChocolateyForce) { Throw \"completely uninstall this package first\"; }\r\n\
        Add-AppxPackage -Path $FileName;\r\n";

    /// Its app's manifest (shortened).
    const MANIFEST: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" IgnorableNamespaces="uap rescap">
  <Identity Name="DuongDieuPhap.ImageGlass" Publisher="CN=&quot;Duong, Phap&quot;, O=Duong Dieu Phap, C=VN" Version="10.0.906.0" ProcessorArchitecture="x64" />
  <Properties><DisplayName>ImageGlass</DisplayName></Properties>
</Package>"#;

    /// The end of a real run that failed (Chocolatey 2.8).
    const REFUSED: &str = concat!(
        "Chocolatey v2.8.0\r\n",
        "Upgrading the following packages:\r\n",
        "imageglass\r\n",
        "By upgrading, you accept licenses for the packages.\r\n",
        "\r\n",
        "You have imageglass v8.11.12.6 installed. Version 10.0.6.906 is available based on your source(s).\r\n",
        "Downloading package from source 'https://community.chocolatey.org/api/v2/'\r\n",
        "\r\n",
        "dotnet-8.0-runtime v8.0.34 [Approved]\r\n",
        "imageglass v10.0.6.906 (forced) [Approved]\r\n",
        "imageglass package files upgrade completed. Performing other installation steps.\r\n",
        "ERROR: This package has undergone a format change from a legacy MSI to a modern MSIX.\r\n",
        "The upgrade of imageglass was NOT successful.\r\n",
    );

    /// Chocolatey's note about what version 8 installed (shortened).
    const NOTE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<registrySnapshot xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <user>S-1-5-18</user>
  <keys>
    <key installerType="Msi" displayName="ImageGlass" displayVersion="8.11.12.6">
      <RegistryView>Registry64</RegistryView>
      <KeyPath>HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{4BB5E23F-B567-48A8-9692-803B9359CC17}</KeyPath>
      <UninstallString><![CDATA[MsiExec.exe /I{4BB5E23F-B567-48A8-9692-803B9359CC17}]]></UninstallString>
    </key>
  </keys>
</registrySnapshot>"#;

    struct Folder(PathBuf);
    impl Folder {
        fn new() -> Folder {
            let dir = std::env::temp_dir().join(format!("kajigger-apps-{}", uuid::Uuid::new_v4().as_simple()));
            std::fs::create_dir_all(dir.join("tools")).unwrap();
            Folder(dir)
        }
        fn write(&self, name: &str, bytes: &[u8]) -> &Folder {
            std::fs::write(self.0.join(name), bytes).unwrap();
            self
        }
        fn app(&self, name: &str, manifest: &str) -> &Folder {
            let entry = if name.ends_with("bundle") {
                "AppxMetadata/AppxBundleManifest.xml"
            } else {
                "AppxManifest.xml"
            };
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            zip.start_file(entry, zip::write::SimpleFileOptions::default()).unwrap();
            zip.write_all(manifest.as_bytes()).unwrap();
            self.write(&format!("tools/{name}"), &zip.finish().unwrap().into_inner())
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn identity(name: &str, arch: Option<&str>, framework: bool) -> Identity {
        Identity {
            name: name.into(),
            publisher: "CN=Someone".into(),
            version: "1.0.0.0".into(),
            arch: arch.map(Into::into),
            framework,
        }
    }

    #[test]
    fn versions_of_a_run() {
        assert_eq!(
            versions(REFUSED, "ImageGlass"),
            Some(Versions {
                tried: "10.0.6.906".into(),
                installed: Some("8.11.12.6".into())
            })
        );
        // A first installation names no version before.
        assert_eq!(
            versions("imageglass v10.0.6.906 [Approved]\r\n", "imageglass"),
            Some(Versions {
                tried: "10.0.6.906".into(),
                installed: None
            })
        );
        // Another package's lines, one that only starts the same included, say nothing about this one.
        assert_eq!(versions("imageglass.beta v11.0 [Approved]\r\n", "imageglass"), None);
        assert_eq!(versions("imageglass vv/..\\x\r\n", "imageglass"), None);
        assert_eq!(versions("", "imageglass"), None);
    }

    #[test]
    fn scripts_that_only_add_an_app() {
        assert!(script_only_adds_an_app(APP_SCRIPT));
        assert!(!script_only_adds_an_app("Install-ChocolateyPackage @packageArgs"));
        // The app is only a part of what these install, or they add it for all users themselves.
        for more in [
            "Install-ChocolateyInstallPackage @args",
            "Start-Process setup.exe",
            "msiexec /i x.msi",
            "Add-AppxProvisionedPackage -Online -PackagePath $f -SkipLicense",
            "DISM /Online /Add-ProvisionedAppxPackage",
        ] {
            assert!(!script_only_adds_an_app(&format!("{APP_SCRIPT}{more}\r\n")), "{more}");
        }
        assert!(!script_only_adds_an_app(
            "  # Add-AppxPackage -Path $f\r\nWrite-Host hi"
        ));
    }

    #[test]
    fn the_app_of_a_package() {
        let f = Folder::new();
        f.write("tools/chocolateyinstall.ps1", APP_SCRIPT.as_bytes())
            .app("ImageGlass_10.0.6.906_win-x64.msix", MANIFEST);
        let Found::App(app) = read_folder(&f.0, &["x64", "neutral", "x86"]) else {
            panic!("no app: {:?}", read_folder(&f.0, &["x64"]));
        };
        assert!(app.file.ends_with("ImageGlass_10.0.6.906_win-x64.msix"));
        assert_eq!(app.identity.name, "DuongDieuPhap.ImageGlass");
        assert_eq!(app.identity.publisher, r#"CN="Duong, Phap", O=Duong Dieu Phap, C=VN"#);
        assert_eq!(app.identity.version, "10.0.906.0");
        assert!(app.dependencies.is_empty());
        let Found::Unusable(why) = read_folder(&f.0, &["arm64"]) else {
            panic!()
        };
        assert!(why.contains("processor"), "{why}");

        // A package with an ordinary installer failed for another reason, whatever else is in it.
        f.write("tools/chocolateyinstall.ps1", b"Install-ChocolateyPackage @packageArgs");
        assert_eq!(read_folder(&f.0, &["x64"]), Found::NotAnApp);
    }

    #[test]
    fn packages_the_agent_cannot_use() {
        let f = Folder::new();
        f.write("tools/chocolateyInstall.ps1", APP_SCRIPT.as_bytes());
        let Found::Unusable(why) = read_folder(&f.0, &["x64"]) else {
            panic!()
        };
        assert!(why.contains("downloads"), "{why}");
        f.write("tools/broken.msix", b"not an archive");
        let Found::Unusable(why) = read_folder(&f.0, &["x64"]) else {
            panic!()
        };
        assert!(why.contains("broken.msix"), "{why}");
        // A name the scripts could not look up as it is.
        f.app("broken.msix", &MANIFEST.replace("DuongDieuPhap.ImageGlass", "Image*"));
        assert!(matches!(read_folder(&f.0, &["x64"]), Found::Unusable(_)));
        assert_eq!(read_folder(&f.0.join("missing"), &["x64"]), Found::NotAnApp);
    }

    #[test]
    fn a_bundle_and_its_library() {
        let f = Folder::new();
        f.write("tools/chocolateyinstall.ps1", APP_SCRIPT.as_bytes())
            .app(
                "App.msixbundle",
                r#"<Bundle><Identity Name='Some.App' Publisher='CN=Someone' Version='2.0.0.0'/><Packages><Package Type="application"/></Packages></Bundle>"#,
            )
            .app(
                "VCLibs.x64.appx",
                r#"<Package><Identity Name="Microsoft.VCLibs" ProcessorArchitecture="x64" Publisher="CN=Microsoft" Version="14.0.0.0" /><Properties><Framework>true</Framework></Properties></Package>"#,
            );
        let Found::App(app) = read_folder(&f.0, &["x64"]) else {
            panic!()
        };
        assert_eq!(app.identity.name, "Some.App");
        assert_eq!(app.identity.arch, None);
        assert_eq!(app.dependencies.len(), 1);
        assert!(app.dependencies[0].ends_with("VCLibs.x64.appx"));
    }

    #[test]
    fn the_app_for_this_processor() {
        let files = |list: &[(&str, Option<&str>, bool)]| {
            list.iter()
                .enumerate()
                .map(|(n, (name, arch, framework))| (PathBuf::from(format!("{n}")), identity(name, *arch, *framework)))
                .collect::<Vec<_>>()
        };
        let both = files(&[
            ("App", Some("x86"), false),
            ("App", Some("arm64"), false),
            ("App", Some("x64"), false),
        ]);
        let Found::App(app) = choose(both.clone(), &["x64", "neutral", "x86"]) else {
            panic!()
        };
        assert_eq!(app.file, PathBuf::from("2"));
        let Found::App(app) = choose(both, &["arm64", "neutral", "x64", "x86"]) else {
            panic!()
        };
        assert_eq!(app.file, PathBuf::from("1"));
        // Which of two apps the package is about is not the agent's to guess.
        let two = files(&[("App", Some("x64"), false), ("Other", Some("x64"), false)]);
        assert_eq!(
            choose(two, &["x64"]),
            Found::Unusable("it holds more than one app".into())
        );
    }

    #[test]
    fn programs_an_older_version_installed() {
        assert_eq!(
            parse_programs(NOTE),
            [Installed {
                key: "{4BB5E23F-B567-48A8-9692-803B9359CC17}".into(),
                name: "ImageGlass".into()
            }]
        );
        // One user's program is not removed by the agent; a note without programs has none.
        assert_eq!(
            parse_programs(&NOTE.replace("HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER")),
            []
        );
        assert_eq!(parse_programs("<registrySnapshot><keys /></registrySnapshot>"), []);
        assert_eq!(parse_programs("<key displayName=\"x"), []);
    }

    #[test]
    fn ids_of_publishers() {
        for (publisher, id) in [
            (
                "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                "8wekyb3d8bbwe",
            ),
            (
                "CN=Duong Dieu Phap, O=Duong Dieu Phap, S=T\u{e2}y Ninh, C=VN",
                "dhvarhd5k2r8t",
            ),
        ] {
            assert_eq!(publisher_id(publisher), id);
        }
    }

    #[test]
    fn folders_come_from_valid_names_only() {
        let f = Folder::new();
        std::fs::create_dir_all(f.0.join(r"lib-bad/imageglass/10.0.6.906")).unwrap();
        assert!(failed_folder(&f.0, "imageglass", "10.0.6.906").is_some());
        assert!(failed_folder(&f.0, "imageglass", "10.0.6.907").is_none());
        assert!(failed_folder(&f.0, "imageglass", "..").is_none());
        assert!(failed_folder(&f.0, "..", "10.0.6.906").is_none());
        assert!(installed_folder(&f.0, "imageglass").is_none());
    }
}
