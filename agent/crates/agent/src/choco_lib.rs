//! Package files Chocolatey cannot read.
//!
//! Chocolatey keeps the package file of everything it installed (`lib\<id>\<id>.nupkg`) and reads all of them before it
//! does anything. One that is damaged (empty or full of zeros after a power cut, cut short on a full disk) stops it: it
//! then lists, installs, updates, and uninstalls nothing on the device, whichever package the job is about, and ends with
//! `'C:\ProgramData\chocolatey\lib\DotNet3.5\DotNet3.5.nupkg' is not a valid nupkg file.`
//!
//! All it reads there is the package's description, which it also keeps unpacked beside the file (`<id>.nuspec`). The
//! agent makes the file again from that. It does not install the package again: that would download it, run its scripts,
//! and remove what they once put in the package's folder, which for some packages is the program itself.
//!
//! When the description is damaged too, the agent sets the file aside. Chocolatey then works again and no longer lists
//! that package; the program it installed stays.
//!
//! [`crate::choco`] runs Chocolatey, and calls [`repair`] only for a file Chocolatey itself refused.

use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, SystemTime};

use kajigger_common::validate::{is_valid_package_id, is_valid_package_version};

use crate::choco_files::parts;
use crate::safety::SystemChange;

/// What Chocolatey says after the path of a package file it cannot read.
const CANNOT_READ: &str = "' is not a valid nupkg file";
/// A file younger than this may be one another Chocolatey is still writing, which looks damaged too.
const SETTLED: Duration = Duration::from_secs(15 * 60);
const MAX_NUSPEC_BYTES: u64 = 1024 * 1024;

/// The package whose file Chocolatey could not read, from its output. Only the package's name is taken from there.
pub fn damaged(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let before = &line[..line.find(CANNOT_READ)?];
        let path = parts(&before[before.rfind('\'')? + 1..]);
        let [.., lib, package, file] = path[..] else {
            return None;
        };
        let own = lib.eq_ignore_ascii_case("lib") && file.eq_ignore_ascii_case(&format!("{package}.nupkg"));
        (own && is_valid_package_id(package)).then(|| package.to_string())
    })
}

/// What was done about a damaged package file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repair {
    /// Made again from the description beside it, for this version.
    MadeAgain(String),
    /// Its description is damaged too: renamed to `<id>.nupkg.damaged`.
    SetAside,
}

impl Repair {
    /// The line for the job's output.
    pub fn describe(&self, package: &str) -> String {
        let stopped =
            format!("Chocolatey's package file of {package} is damaged, which stops Chocolatey on this device.");
        match self {
            Repair::MadeAgain(version) => format!(
                "{stopped} The agent made the file again from the description beside it ({package} {version}). The \
                 program was not touched."
            ),
            Repair::SetAside => format!(
                "{stopped} The description beside it is damaged too, so the agent set the file aside. Chocolatey no \
                 longer lists {package}. The program stays: install the package again to keep it up to date."
            ),
        }
    }
}

/// Why a file was left as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// It is new, so it may only look damaged because another Chocolatey is still writing it.
    New,
    /// The reason, to follow a colon.
    Because(String),
}

/// Puts the damaged file of `package` right. `again`: the file made before was refused as well, so it is set aside.
pub fn repair(_permit: &SystemChange, root: &Path, package: &str, again: bool) -> Result<Repair, Left> {
    if !is_valid_package_id(package) {
        return Err(Left::Because("its name is not one of a package".to_string()));
    }
    let file = root.join("lib").join(package).join(format!("{package}.nupkg"));
    // Nobody but SYSTEM and administrators can swap the file or its folder for a link in the meantime.
    let file = crate::platform::trusted_program_path(&file).map_err(|e| Left::Because(e.to_string()))?;
    if !again && written_within(&file, SETTLED) {
        return Err(Left::New);
    }
    put_right(&file, package, again).map_err(|e| Left::Because(e.to_string()))
}

fn put_right(file: &Path, package: &str, again: bool) -> std::io::Result<Repair> {
    let folder = file.parent().unwrap_or(file);
    if !again {
        if let Some((version, nuspec)) = description(folder, package) {
            // Beside it first, then in its place in one step: Chocolatey never finds half a file.
            let new = folder.join(format!("{package}.nupkg.{}", uuid::Uuid::new_v4().as_simple()));
            let made = make(package, &nuspec)
                .and_then(|bytes| std::fs::write(&new, bytes))
                .and_then(|()| std::fs::rename(&new, file));
            if made.is_err() {
                let _ = std::fs::remove_file(&new);
            }
            return made.map(|()| Repair::MadeAgain(version));
        }
    }
    std::fs::rename(file, folder.join(format!("{package}.nupkg.damaged")))?;
    Ok(Repair::SetAside)
}

/// Whether a file was made or changed in the last `time`. A copied file keeps the date of its original, so both count.
fn written_within(file: &Path, time: Duration) -> bool {
    let Ok(about) = std::fs::metadata(file) else {
        return false;
    };
    [about.modified(), about.created()]
        .into_iter()
        .flatten()
        .any(|at| SystemTime::now().duration_since(at).is_ok_and(|age| age < time))
}

/// The text of the first `<tag>` in `xml`.
fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let rest = xml.split_once(&format!("<{tag}>"))?.1;
    Some(rest.split_once(&format!("</{tag}>"))?.0.trim())
}

/// The version and the text of the description Chocolatey keeps beside a package file, when it is whole and of that
/// package.
fn description(folder: &Path, package: &str) -> Option<(String, Vec<u8>)> {
    let mut bytes = Vec::new();
    std::fs::File::open(folder.join(format!("{package}.nuspec")))
        .ok()?
        .take(MAX_NUSPEC_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    if !text.trim_end().ends_with("</package>") {
        return None;
    }
    let about = text.split_once("<metadata")?.1;
    let version = element(about, "version")?;
    let whole = element(about, "id")?.eq_ignore_ascii_case(package) && is_valid_package_version(version);
    whole.then(|| (version.to_string(), bytes.clone()))
}

/// A package file with only the description in it.
fn make(package: &str, nuspec: &[u8]) -> std::io::Result<Vec<u8>> {
    const TYPES: &str = concat!(
        r#"<?xml version="1.0" encoding="utf-8"?>"#,
        r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">"#,
        r#"<Default Extension="nuspec" ContentType="application/octet" /></Types>"#
    );
    let options = zip::write::SimpleFileOptions::default();
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    archive.start_file("[Content_Types].xml", options)?;
    archive.write_all(TYPES.as_bytes())?;
    archive.start_file(format!("{package}.nuspec"), options)?;
    archive.write_all(nuspec)?;
    Ok(archive.finish()?.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// From a real job (Chocolatey 2.7.4).
    const REFUSED: &str = concat!(
        "Chocolatey installed 0/0 packages. \r\n",
        "'C:\\ProgramData\\chocolatey\\lib\\DotNet3.5\\DotNet3.5.nupkg' is not a valid nupkg file. Error: 'The file is not a valid nupkg. ",
        "File path: C:\\ProgramData\\chocolatey\\lib\\DotNet3.5\\DotNet3.5.nupkg'.\r\n",
    );

    const NUSPEC: &str = concat!(
        "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n",
        "<package xmlns=\"http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd\">\r\n  <metadata>\r\n",
        "    <id>DotNet3.5</id>\r\n    <version>3.5.20160716</version>\r\n    <title>.NET 3.5</title>\r\n",
        "  </metadata>\r\n</package>\r\n",
    );

    #[test]
    fn the_damaged_package_is_named() {
        assert_eq!(damaged(REFUSED).as_deref(), Some("DotNet3.5"));
        assert_eq!(damaged("Chocolatey installed 1/1 packages.\r\n"), None);
        for other in [
            // A download, a file of another name, and names that are no package's.
            REFUSED.replace(r"\lib\", r"\cache\"),
            REFUSED.replace(r"\DotNet3.5.nupkg' is", r"\Other.nupkg' is"),
            REFUSED.replace("DotNet3.5", ".."),
            REFUSED.replace("DotNet3.5", "a;b"),
            "' is not a valid nupkg file".to_string(),
        ] {
            assert_eq!(damaged(&other), None, "{other}");
        }
    }

    fn package(nuspec: Option<&str>) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kj-lib-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(dir.join("tools")).unwrap();
        std::fs::write(dir.join("tools").join("app.exe"), b"the program").unwrap();
        let file = dir.join("DotNet3.5.nupkg");
        std::fs::write(&file, [0u8; 64]).unwrap();
        if let Some(text) = nuspec {
            std::fs::write(dir.join("DotNet3.5.nuspec"), text).unwrap();
        }
        (dir, file)
    }

    #[test]
    fn a_damaged_file_is_made_again_from_its_description() {
        let (dir, file) = package(Some(NUSPEC));
        assert_eq!(
            put_right(&file, "DotNet3.5", false).unwrap(),
            Repair::MadeAgain("3.5.20160716".into())
        );
        let mut archive = zip::ZipArchive::new(std::fs::File::open(&file).unwrap()).unwrap();
        let mut text = String::new();
        archive
            .by_name("DotNet3.5.nuspec")
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, NUSPEC);
        assert_eq!(
            std::fs::read(dir.join("tools").join("app.exe")).unwrap(),
            b"the program"
        );
        // Nothing else is left behind: the file, its description, and the package's own folder.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3);
        // Chocolatey refused that one too.
        assert_eq!(put_right(&file, "DotNet3.5", true).unwrap(), Repair::SetAside);
        assert!(!file.exists() && dir.join("DotNet3.5.nupkg.damaged").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_whose_description_is_damaged_is_set_aside() {
        let zeros = "\0".repeat(200);
        let short = &NUSPEC[..NUSPEC.len() - 20];
        let other = NUSPEC.replace("<id>DotNet3.5", "<id>DotNet4");
        let version = NUSPEC.replace("3.5.20160716", "not a version");
        for nuspec in [None, Some(zeros.as_str()), Some(short), Some(&other), Some(&version)] {
            let (dir, file) = package(nuspec);
            assert_eq!(
                put_right(&file, "DotNet3.5", false).unwrap(),
                Repair::SetAside,
                "{nuspec:?}"
            );
            assert!(!file.exists() && dir.join("DotNet3.5.nupkg.damaged").exists());
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn a_file_another_chocolatey_may_be_writing_is_left_alone() {
        let (dir, file) = package(None);
        assert!(written_within(&file, SETTLED));
        assert!(!written_within(&file, Duration::ZERO));
        assert!(!written_within(&dir.join("none"), SETTLED));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
