//! What the file library accepts (protocol sections 15.1, 15.2, and 15.4): the IT folder and archive folders, file
//! names, file entries, and the paths inside an archive. Text only: nothing here touches the file system, so every
//! rule is tested on any machine.

use std::path::{Path, PathBuf};

use kajigger_common::protocol::LibraryFileEntry;

/// Longest IT folder or archive folder, in characters, after expansion.
pub const MAX_FOLDER_CHARS: usize = 200;
/// Longest `name` of a library file.
pub const MAX_NAME_CHARS: usize = 120;
/// Longest path of an entry inside an archive, relative to the folder it is unpacked into.
pub const MAX_ENTRY_PATH_CHARS: usize = 200;
/// Most entries an archive may have.
pub const MAX_ARCHIVE_ENTRIES: usize = 20_000;
/// Most bytes an archive may unpack to.
pub const MAX_UNPACKED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Largest library file (the server's limit, section 12 of the design).
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Most library files one job may name.
pub const MAX_JOB_FILES: usize = 20;
/// The library's own folder in the IT folder.
pub const LIBRARY_DIR: &str = "Library";
/// Where downloads land before they are checked (in `Library`).
pub const STAGING_DIR: &str = ".staging";

/// Folder names at the root of a drive that Windows uses: the IT folder, an archive folder, and anything under them
/// are refused there. Any first-level name that starts with `$` is refused too (`$Recycle.Bin`, `$WinREAgent`).
const WINDOWS_ROOT_FOLDERS: &[&str] = &[
    "windows",
    "users",
    "documents and settings",
    "recovery",
    "boot",
    "efi",
    "perflogs",
    "system volume information",
    "config.msi",
];

/// Where Windows and the agent keep what the IT folder must never be: a value is checked against these after it is
/// expanded. Built from the agent's own environment by [`Places::system`]; tests make their own.
#[derive(Debug, Clone)]
pub struct Places {
    /// `C:`.
    pub system_drive: String,
    pub program_data: String,
    pub program_files: String,
    pub program_files_x86: Option<String>,
    pub system_root: String,
    /// The profiles folder (`C:\Users`).
    pub profiles: String,
    /// `%ProgramData%\ITKJ`: the agent's vendor folder, which is also the default IT folder.
    pub vendor_dir: String,
    /// The agent's data folder (`%ProgramData%\ITKJ\Endpoint Agent`).
    pub data_dir: String,
    /// Folders the agent or its modules keep programs in, with everything under them: `%ProgramFiles%\ITKJ`,
    /// `%ProgramFiles%\ITKJ-Remote`, and the folders of installations under the old name.
    pub program_dirs: Vec<String>,
}

impl Places {
    /// The places on this machine, for the agent with data folder `data_dir`.
    pub fn system(data_dir: &Path) -> Places {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let system_drive = var("SystemDrive").unwrap_or_else(|| "C:".to_string());
        let program_data = var("ProgramData").unwrap_or_else(|| format!(r"{system_drive}\ProgramData"));
        let program_files = var("ProgramW6432")
            .or_else(|| var("ProgramFiles"))
            .unwrap_or_else(|| format!(r"{system_drive}\Program Files"));
        let program_files_x86 = var("ProgramFiles(x86)");
        let system_root = var("SystemRoot").unwrap_or_else(|| format!(r"{system_drive}\Windows"));
        let profiles = profiles_dir().unwrap_or_else(|| format!(r"{system_drive}\Users"));
        let vendor_dir = format!(r"{program_data}\ITKJ");
        let mut program_dirs = vec![
            format!(r"{program_files}\ITKJ"),
            format!(r"{program_files}\ITKJ-Remote"),
            format!(r"{program_files}\Kajigger"),
            format!(r"{program_data}\Kajigger"),
        ];
        let install = kajigger_common::paths::install_dir();
        program_dirs.push(install.to_string_lossy().into_owned());
        Places {
            system_drive,
            program_data,
            program_files,
            program_files_x86,
            system_root,
            profiles,
            vendor_dir,
            data_dir: data_dir.to_string_lossy().into_owned(),
            program_dirs,
        }
    }

    /// Whether `path` is the vendor folder `%ProgramData%\ITKJ`.
    pub fn is_vendor_dir(&self, path: &Path) -> bool {
        same_path(&path.to_string_lossy(), &self.vendor_dir)
    }
}

/// `ProfilesDirectory` from the registry, expanded (`C:\Users`).
#[cfg(windows)]
fn profiles_dir() -> Option<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    let key = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()?;
    let raw: String = key.get_value("ProfilesDirectory").ok()?;
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let expanded = replace_token(&raw, "%SystemDrive%", &drive);
    (!expanded.contains('%') && expanded.len() > 3).then_some(expanded)
}

#[cfg(not(windows))]
fn profiles_dir() -> Option<String> {
    None
}

fn replace_token(text: &str, token: &str, value: &str) -> String {
    match text.get(..token.len()) {
        Some(head) if head.eq_ignore_ascii_case(token) => format!("{value}{}", &text[token.len()..]),
        _ => text.to_string(),
    }
}

/// The components of a path below its drive (`C:\a\b` gives `a`, `b`), compared without case.
fn parts(path: &str) -> Vec<String> {
    path.get(3..)
        .unwrap_or("")
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn drive_of(path: &str) -> Option<char> {
    let b = path.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then(|| (b[0] as char).to_ascii_uppercase())
}

/// Whether `a` and `b` name the same folder (case ignored).
pub fn same_path(a: &str, b: &str) -> bool {
    drive_of(a).is_some() && drive_of(a) == drive_of(b) && parts(a) == parts(b)
}

/// Whether `inner` is `outer` or inside it (case ignored).
pub fn within(inner: &str, outer: &str) -> bool {
    if drive_of(inner).is_none() || drive_of(inner) != drive_of(outer) {
        return false;
    }
    let (i, o) = (parts(inner), parts(outer));
    i.len() >= o.len() && i[..o.len()] == o[..]
}

/// Whether two folders are the same or one is inside the other.
pub fn overlaps(a: &str, b: &str) -> bool {
    within(a, b) || within(b, a)
}

/// Why one path segment (a folder or file name) is not acceptable, or `None`: `.` and `..`, a name that ends in a dot
/// or a space (Windows drops them, so the name would mean another file), a reserved device name (`CON`, `NUL.txt`,
/// `COM1`), and `<>:"|?*`, slashes, and control characters.
pub fn segment_problem(segment: &str) -> Option<String> {
    if segment.is_empty() {
        return Some("a folder name is empty".to_string());
    }
    if segment == "." || segment == ".." {
        return Some(format!("{segment} is not allowed in a path"));
    }
    if segment.ends_with('.') || segment.ends_with(' ') {
        return Some(format!("{segment:?} ends in a dot or a space"));
    }
    if let Some(c) = segment
        .chars()
        .find(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '/' | '\\' | '%') || c.is_control())
    {
        return Some(if c.is_control() {
            "a name contains a control character".to_string()
        } else {
            format!("{segment:?} contains {c:?}")
        });
    }
    if is_reserved_device_name(segment) {
        return Some(format!("{segment} is a reserved device name"));
    }
    None
}

/// `CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9` (with superscript digits too), `CONIN$`, `CONOUT$`, also
/// with an extension (`NUL.txt`) or spaces before it.
fn is_reserved_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or("").trim_end_matches(' ');
    let upper = stem.to_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) {
        return true;
    }
    let mut chars = upper.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let rest: Vec<char> = chars.collect();
    (prefix == "COM" || prefix == "LPT")
        && rest.len() == 1
        && (rest[0].is_ascii_digit() || matches!(rest[0], '\u{b9}' | '\u{b2}' | '\u{b3}'))
}

/// Why a library file's `name` is not acceptable, or `None`. The segment rules, at most 120 characters, and no name
/// the library uses for itself: nothing that starts with a dot (`.staging`, archives being unpacked) or with `~itkj-`
/// (files set aside).
pub fn name_problem(name: &str) -> Option<String> {
    if name.chars().count() > MAX_NAME_CHARS {
        return Some(format!("the name is longer than {MAX_NAME_CHARS} characters"));
    }
    if let Some(problem) = segment_problem(name) {
        return Some(problem);
    }
    if name.starts_with('.') || name.to_ascii_lowercase().starts_with("~itkj-") {
        return Some(format!("{name} is a name the library keeps for itself"));
    }
    None
}

/// The IT folder or an archive folder, expanded and checked (section 15.1). `raw` may start with `%SystemDrive%`,
/// `%ProgramData%`, or `%ProgramFiles%` (case ignored); `allow_vendor` lets the agent's vendor folder
/// (`%ProgramData%\ITKJ`) through, which is the default IT folder but never an archive folder (unpacking into it
/// would replace the agent's data folder). The error says why, in words for the technician.
pub fn expand_folder(raw: &str, places: &Places, allow_vendor: bool) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("no folder is set".to_string());
    }
    if raw.chars().any(char::is_control) {
        return Err("the folder contains a control character".to_string());
    }
    let text = raw.replace('/', "\\");
    let expanded = if let Some(after) = text.strip_prefix('%') {
        let end = after
            .find('%')
            .ok_or_else(|| "the folder starts with % but names no variable".to_string())?;
        let (token, rest) = (&after[..end], &after[end + 1..]);
        let base = match token.to_ascii_lowercase().as_str() {
            "systemdrive" => places.system_drive.clone(),
            "programdata" => places.program_data.clone(),
            "programfiles" => places.program_files.clone(),
            _ => {
                return Err(format!(
                    "%{token}% cannot be used; only %SystemDrive%, %ProgramData%, and %ProgramFiles% can"
                ))
            }
        };
        if !(rest.is_empty() || rest.starts_with('\\')) {
            return Err(format!("%{token}% must be followed by \\"));
        }
        format!("{base}{rest}")
    } else {
        text
    };
    if expanded.contains('%') {
        return Err("% is allowed only in %SystemDrive%, %ProgramData%, or %ProgramFiles% at the start".to_string());
    }
    if expanded.starts_with(r"\\") {
        return Err("a network or device path cannot be used; give a folder on a local drive".to_string());
    }
    let b = expanded.as_bytes();
    if !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return Err("the folder must be a full path on a drive, such as C:\\IT".to_string());
    }
    let mut path = format!("{}:{}", (b[0] as char).to_ascii_uppercase(), &expanded[2..]);
    if path.len() > 3 && path.ends_with('\\') {
        path.pop();
    }
    if path.len() <= 3 {
        return Err("the root of a drive cannot be used".to_string());
    }
    if path.chars().count() > MAX_FOLDER_CHARS {
        return Err(format!("the folder is longer than {MAX_FOLDER_CHARS} characters"));
    }
    for segment in path[3..].split('\\') {
        if let Some(problem) = segment_problem(segment) {
            return Err(problem);
        }
    }
    if let Some(why) = protected_place(&path, places, allow_vendor) {
        return Err(why);
    }
    Ok(PathBuf::from(path))
}

/// Why `path` (expanded, on a drive) is a folder Windows, other programs, or the agent itself depend on, or `None`.
/// The agent locks the folder it is given and resets the permissions inherited below it, so such a folder is never
/// accepted.
fn protected_place(path: &str, places: &Places, allow_vendor: bool) -> Option<String> {
    let first = parts(path).into_iter().next().unwrap_or_default();
    if WINDOWS_ROOT_FOLDERS.contains(&first.as_str()) || first.starts_with('$') {
        let shown = path.get(3..).and_then(|rest| rest.split('\\').next()).unwrap_or("");
        return Some(format!(
            "{}{shown} is a folder Windows uses",
            path.get(..3).unwrap_or("")
        ));
    }
    for (folder, what) in [
        (Some(&places.program_data), "%ProgramData%"),
        (Some(&places.program_files), "%ProgramFiles%"),
        (places.program_files_x86.as_ref(), "%ProgramFiles(x86)%"),
    ] {
        if folder.is_some_and(|f| same_path(path, f)) {
            return Some(format!("{what} itself cannot be used; give a folder inside it"));
        }
    }
    if within(path, &places.system_root) {
        return Some("folders under %SystemRoot% cannot be used".to_string());
    }
    if within(path, &places.profiles) {
        return Some(format!("folders under {} cannot be used", places.profiles));
    }
    if within(path, &places.data_dir) {
        return Some("the agent's data folder and folders under it cannot be used".to_string());
    }
    if places.program_dirs.iter().any(|dir| within(path, dir)) {
        return Some("the agent's program folders and folders under them cannot be used".to_string());
    }
    // A folder that holds one of those (other than the vendor folder, the default IT folder) would get their rules.
    let vendor = same_path(path, &places.vendor_dir);
    if vendor && !allow_vendor {
        return Some(format!(
            "{} holds the agent's data folder and cannot be used",
            places.vendor_dir
        ));
    }
    let holds = [
        &places.system_root,
        &places.profiles,
        &places.data_dir,
        &places.program_data,
        &places.program_files,
    ]
    .into_iter()
    .chain(places.program_files_x86.as_ref())
    .chain(places.program_dirs.iter())
    .any(|inner| within(inner, path));
    if holds && !vendor {
        return Some("the folder holds folders Windows or the agent use".to_string());
    }
    None
}

/// What a library file becomes on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A file in `Library`.
    File,
    /// An archive unpacked into a folder in `Library`.
    LibraryFolder,
    /// An archive unpacked into a folder of its own (`path`).
    Folder,
}

impl Kind {
    pub fn is_archive(self) -> bool {
        self != Kind::File
    }
}

/// A file entry that passed its checks, with where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub entry: LibraryFileEntry,
    pub kind: Kind,
    /// The file (`Kind::File`) or the folder an archive is unpacked into.
    pub path: PathBuf,
}

/// Checks a file entry and works out where it goes, given the IT folder in use. The error is the reason the file
/// cannot be placed.
pub fn target(entry: &LibraryFileEntry, it_folder: &Path, places: &Places) -> Result<Target, String> {
    if entry.file_id <= 0 || entry.version_id <= 0 {
        return Err("the file entry has no valid file or version number".to_string());
    }
    if !kajigger_common::validate::is_sha256_hex(&entry.sha256) {
        return Err("the file entry has no valid SHA-256".to_string());
    }
    if entry.size > MAX_FILE_BYTES {
        return Err("the file is larger than 4 GiB".to_string());
    }
    if let Some(problem) = name_problem(&entry.name) {
        return Err(problem);
    }
    let mut entry = entry.clone();
    entry.sha256 = entry.sha256.to_ascii_lowercase();
    let library = it_folder.join(LIBRARY_DIR);
    let (kind, path) = match entry.unpack.as_str() {
        "none" => (Kind::File, library.join(&entry.name)),
        "library" => (Kind::LibraryFolder, library.join(&entry.name)),
        "folder" => {
            let raw = entry
                .path
                .as_deref()
                .ok_or_else(|| "the archive has no folder to unpack into".to_string())?;
            let path = expand_folder(raw, places, false)?;
            let text = path.to_string_lossy();
            if within(&text, &library.to_string_lossy()) {
                return Err("an archive's own folder cannot be inside Library".to_string());
            }
            if within(&it_folder.to_string_lossy(), &text) {
                return Err(
                    "an archive cannot be unpacked into the IT folder itself or a folder that holds it".to_string(),
                );
            }
            (Kind::Folder, path)
        }
        other => {
            return Err(format!(
                "this agent cannot place a file with unpack {:?}",
                kajigger_common::validate::clean_text(other, 32, false)
            ))
        }
    };
    if path.to_string_lossy().chars().count() > MAX_FOLDER_CHARS + MAX_NAME_CHARS + 10 {
        return Err("the path is too long".to_string());
    }
    Ok(Target { entry, kind, path })
}

/// The targets of a policy's files. A file whose place is taken by an earlier one (the same path, or an archive folder
/// inside or around another's) fails, as does one the checks refuse; the others go ahead.
pub fn targets(
    entries: &[LibraryFileEntry],
    it_folder: &Path,
    places: &Places,
) -> (Vec<Target>, Vec<(LibraryFileEntry, String)>) {
    let mut ok: Vec<Target> = Vec::new();
    let mut failed = Vec::new();
    for entry in entries {
        if ok.iter().any(|t| t.entry.file_id == entry.file_id) {
            failed.push((entry.clone(), "the file is listed twice".to_string()));
            continue;
        }
        match target(entry, it_folder, places) {
            Ok(t) => match ok.iter().find(|o| clashes(o, &t)) {
                Some(other) => failed.push((
                    entry.clone(),
                    format!("{} is already the place of {}", t.path.display(), other.entry.name),
                )),
                None => ok.push(t),
            },
            Err(e) => failed.push((entry.clone(), e)),
        }
    }
    (ok, failed)
}

/// Whether two targets want the same place: the same path, or (for archive folders) one inside the other.
pub fn clashes(a: &Target, b: &Target) -> bool {
    let (pa, pb) = (a.path.to_string_lossy(), b.path.to_string_lossy());
    if a.kind.is_archive() || b.kind.is_archive() {
        overlaps(&pa, &pb)
    } else {
        same_path(&pa, &pb)
    }
}

/// Why a path inside an archive is not acceptable, or `None` (section 15.4): absolute paths, drives, `..`, `:`,
/// reserved device names, segments that end in a dot or a space, control characters, and paths over 200 characters.
/// `/` and `\` both separate folders; a trailing one marks a folder.
pub fn archive_path_problem(name: &str) -> Option<String> {
    let shown = kajigger_common::validate::clean_text(name, 120, false);
    if name.is_empty() {
        return Some("an entry has no name".to_string());
    }
    if name.chars().count() > MAX_ENTRY_PATH_CHARS {
        return Some(format!("{shown} is longer than {MAX_ENTRY_PATH_CHARS} characters"));
    }
    if name.starts_with(['/', '\\']) {
        return Some(format!("{shown} is an absolute path"));
    }
    if name.contains(':') {
        return Some(format!("{shown} names a drive or a stream"));
    }
    let trimmed = name.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return Some(format!("{shown} has no name"));
    }
    for segment in trimmed.split(['/', '\\']) {
        if segment.is_empty() {
            return Some(format!("{shown} has an empty folder name"));
        }
        if segment == ".." || segment == "." {
            return Some(format!("{shown} has a {segment} segment"));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Some(format!("{shown} has a name that ends in a dot or a space"));
        }
        if segment
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Some(format!("{shown} has a character Windows does not allow in names"));
        }
        if is_reserved_device_name(segment) {
            return Some(format!("{shown} has a reserved device name"));
        }
    }
    None
}

/// The relative path of an archive entry with Windows separators, without a trailing one.
pub fn archive_relative(name: &str) -> String {
    name.trim_end_matches(['/', '\\']).replace('/', "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn places() -> Places {
        Places {
            system_drive: "C:".into(),
            program_data: r"C:\ProgramData".into(),
            program_files: r"C:\Program Files".into(),
            program_files_x86: Some(r"C:\Program Files (x86)".into()),
            system_root: r"C:\WINDOWS".into(),
            profiles: r"C:\Users".into(),
            vendor_dir: r"C:\ProgramData\ITKJ".into(),
            data_dir: r"C:\ProgramData\ITKJ\Endpoint Agent".into(),
            program_dirs: vec![
                r"C:\Program Files\ITKJ".into(),
                r"C:\Program Files\ITKJ-Remote".into(),
                r"C:\Program Files\Kajigger".into(),
                r"C:\ProgramData\Kajigger".into(),
                r"C:\Program Files\ITKJ\Endpoint Agent".into(),
            ],
        }
    }

    fn ok(raw: &str) -> String {
        expand_folder(raw, &places(), true)
            .unwrap_or_else(|e| panic!("{raw}: {e}"))
            .to_string_lossy()
            .into_owned()
    }

    fn refused(raw: &str) -> String {
        match expand_folder(raw, &places(), true) {
            Ok(p) => panic!("{raw} was accepted as {}", p.display()),
            Err(e) => e,
        }
    }

    #[test]
    fn it_folders_are_expanded_from_the_three_tokens_only() {
        assert_eq!(ok(r"%ProgramData%\ITKJ"), r"C:\ProgramData\ITKJ");
        assert_eq!(ok(r"%programdata%\ITKJ\"), r"C:\ProgramData\ITKJ");
        assert_eq!(ok(r"%SystemDrive%\IT"), r"C:\IT");
        assert_eq!(ok(r"%PROGRAMFILES%\Acme Tools"), r"C:\Program Files\Acme Tools");
        assert_eq!(ok(r"c:\IT\Tools"), r"C:\IT\Tools");
        assert_eq!(ok("D:/IT/Tools"), r"D:\IT\Tools");
        assert!(refused(r"%TEMP%\IT").contains("cannot be used"));
        assert!(refused(r"%USERPROFILE%\IT").contains("cannot be used"));
        assert!(refused(r"%SystemDrive%IT").contains("followed by"));
        assert!(refused(r"%SystemDrive%\IT%x%").contains('%'));
        assert!(refused(r"C:\IT\50%").contains('%'));
        assert!(refused("%ProgramData").contains('%'));
        assert!(refused("").contains("no folder"));
    }

    #[test]
    fn it_folders_must_be_plain_local_folders() {
        for bad in [
            r"\\server\share\IT",
            r"\\?\C:\IT",
            r"\\.\C:\IT",
            r"IT",
            r"C:IT",
            r"C:\",
            r"%SystemDrive%",
            r"%SystemDrive%\",
            r"C:\IT\..\Windows",
            r"C:\IT\.\x",
            r"C:\IT.",
            r"C:\IT \x",
            r"C:\IT\CON",
            r"C:\IT\nul.txt",
            r"C:\IT\COM1",
            r"C:\IT\lpt9.log",
            r"C:\IT\a<b",
            r"C:\IT\a|b",
            r"C:\IT\a?b",
            r"C:\IT\a*b",
            r#"C:\IT\a"b"#,
            r"C:\IT\a:b",
            "C:\\IT\\a\u{7}b",
            r"C:\IT\\x",
        ] {
            refused(bad);
        }
        let long = format!(r"C:\{}", "a".repeat(MAX_FOLDER_CHARS));
        assert!(refused(&long).contains("longer"));
        assert_eq!(
            ok(&format!(r"C:\{}", "a".repeat(MAX_FOLDER_CHARS - 3))).len(),
            MAX_FOLDER_CHARS
        );
        // Names that only look like device names are fine.
        assert_eq!(ok(r"C:\IT\CONSOLE\COM10\LPTX"), r"C:\IT\CONSOLE\COM10\LPTX");
    }

    #[test]
    fn folders_windows_and_the_agent_use_are_refused() {
        for bad in [
            r"%ProgramData%",
            r"C:\ProgramData",
            r"%ProgramFiles%",
            r"C:\Program Files (x86)",
            r"C:\Windows\Temp\IT",
            r"%SystemDrive%\WINDOWS",
            r"C:\Users\Public\IT",
            r"C:\Users",
            r"D:\Users\x",
            r"C:\Documents and Settings\x",
            r"C:\Recovery",
            r"C:\Boot\x",
            r"C:\EFI",
            r"C:\PerfLogs",
            r"C:\System Volume Information",
            r"C:\Config.Msi\x",
            r"C:\$Recycle.Bin",
            r"E:\$WinREAgent\x",
            r"%ProgramData%\ITKJ\Endpoint Agent",
            r"%ProgramData%\ITKJ\Endpoint Agent\Library",
            r"%ProgramFiles%\ITKJ",
            r"%ProgramFiles%\ITKJ\JIT",
            r"%ProgramFiles%\ITKJ\Endpoint Agent\x",
            r"%ProgramFiles%\ITKJ-Remote",
            r"%ProgramFiles%\Kajigger\x",
            r"%ProgramData%\Kajigger",
        ] {
            refused(bad);
        }
        // Folders inside %ProgramData% and %ProgramFiles% are fine, and so is the vendor folder for the IT folder.
        assert_eq!(ok(r"%ProgramData%\Acme"), r"C:\ProgramData\Acme");
        assert_eq!(ok(r"%ProgramFiles%\ITKJ Tools"), r"C:\Program Files\ITKJ Tools");
        assert_eq!(ok(r"%ProgramData%\ITKJ\Tools"), r"C:\ProgramData\ITKJ\Tools");
        // The vendor folder is never an archive folder: unpacking there would replace the agent's data folder.
        assert!(expand_folder(r"%ProgramData%\ITKJ", &places(), false).is_err());
        assert!(expand_folder(r"%ProgramData%\ITKJ\Scanner", &places(), false).is_ok());
    }

    #[test]
    fn names_follow_the_segment_rules() {
        for good in ["setup.exe", "office-config-acme.xml", "Acme Tool (x64) v2,1+", "a"] {
            assert_eq!(name_problem(good), None, "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a.",
            "a ",
            "CON",
            "aux.txt",
            "a/b",
            r"a\b",
            "a:b",
            "a\u{0}b",
            ".staging",
            ".hidden",
            "~itkj-1.old",
            "50%",
        ] {
            assert!(name_problem(bad).is_some(), "{bad:?}");
        }
        assert!(name_problem(&"a".repeat(MAX_NAME_CHARS + 1)).is_some());
        assert_eq!(name_problem(&"a".repeat(MAX_NAME_CHARS)), None);
    }

    fn entry(id: i64, name: &str, unpack: &str, path: Option<&str>) -> LibraryFileEntry {
        LibraryFileEntry {
            file_id: id,
            version_id: id * 10,
            name: name.into(),
            sha256: "AB".repeat(32),
            size: 10,
            hidden: false,
            unpack: unpack.into(),
            path: path.map(str::to_string),
        }
    }

    #[test]
    fn targets_are_worked_out_and_checked() {
        let it = Path::new(r"C:\ProgramData\ITKJ");
        let t = target(&entry(1, "setup.exe", "none", None), it, &places()).expect("file");
        assert_eq!(
            (t.kind, t.path.clone()),
            (Kind::File, PathBuf::from(r"C:\ProgramData\ITKJ\Library\setup.exe"))
        );
        assert_eq!(t.entry.sha256, "ab".repeat(32), "kept in lowercase");
        let t = target(&entry(2, "AcmeTool", "library", None), it, &places()).expect("library folder");
        assert_eq!(t.kind, Kind::LibraryFolder);
        assert_eq!(t.path, PathBuf::from(r"C:\ProgramData\ITKJ\Library\AcmeTool"));
        let t = target(
            &entry(3, "Scanner", "folder", Some(r"%ProgramFiles%\Acme Scanner")),
            it,
            &places(),
        )
        .expect("own folder");
        assert_eq!(
            (t.kind, t.path),
            (Kind::Folder, PathBuf::from(r"C:\Program Files\Acme Scanner"))
        );

        let refuse = |e: LibraryFileEntry| target(&e, it, &places()).expect_err("refused");
        assert!(refuse(entry(4, "x", "folder", None)).contains("no folder"));
        assert!(refuse(entry(4, "x", "folder", Some(r"%ProgramData%\ITKJ\Library\x"))).contains("inside Library"));
        assert!(refuse(entry(4, "x", "folder", Some(r"%ProgramData%\ITKJ"))).contains("data folder"));
        assert!(refuse(entry(4, "x", "folder", Some(r"C:\Windows\x"))).contains("Windows uses"));
        assert!(refuse(entry(4, "x", "tar", None)).contains("unpack"));
        assert!(refuse(entry(4, "CON", "none", None)).contains("reserved"));
        let mut bad = entry(4, "x", "none", None);
        bad.sha256 = "zz".into();
        assert!(refuse(bad).contains("SHA-256"));
        let mut bad = entry(4, "x", "none", None);
        bad.size = MAX_FILE_BYTES + 1;
        assert!(refuse(bad).contains("4 GiB"));
        let mut bad = entry(4, "x", "none", None);
        bad.version_id = 0;
        assert!(refuse(bad).contains("version"));
        // An archive folder around the IT folder would replace it.
        let it = Path::new(r"C:\IT\Main");
        assert!(target(&entry(5, "x", "folder", Some(r"C:\IT")), it, &places()).is_err());
        assert!(target(&entry(5, "x", "folder", Some(r"C:\IT\Main\Tools")), it, &places()).is_ok());
    }

    #[test]
    fn later_files_that_want_a_taken_place_fail() {
        let it = Path::new(r"C:\IT");
        let (ok, failed) = targets(
            &[
                entry(1, "setup.exe", "none", None),
                entry(2, "SETUP.EXE", "none", None),
                entry(3, "Scanner", "folder", Some(r"C:\Tools\Scanner")),
                entry(4, "Inner", "folder", Some(r"C:\Tools\Scanner\Inner")),
                entry(5, "Outer", "folder", Some(r"C:\Tools")),
                entry(6, "Other", "folder", Some(r"C:\Tools\Other")),
                entry(1, "again.exe", "none", None),
                entry(7, "Tool", "library", None),
                entry(8, "tool", "none", None),
            ],
            it,
            &places(),
        );
        let ids: Vec<i64> = ok.iter().map(|t| t.entry.file_id).collect();
        assert_eq!(ids, vec![1, 3, 6, 7]);
        let failed_ids: Vec<i64> = failed.iter().map(|(e, _)| e.file_id).collect();
        assert_eq!(failed_ids, vec![2, 4, 5, 1, 8]);
    }

    #[test]
    fn archive_paths_are_checked() {
        for good in [
            "setup.exe",
            "bin/tool.exe",
            "bin\\x64\\tool.dll",
            "docs/",
            "a b/c.d.txt",
            "Ünïcode/ok",
        ] {
            assert_eq!(archive_path_problem(good), None, "{good}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "\\Windows\\x",
            "C:/x",
            "C:x",
            "a/../b",
            "../x",
            "./x",
            "a//b",
            "file.txt:stream",
            "CON",
            "bin/nul.dll",
            "a./b",
            "a /b",
            "a\u{1}b",
            "a*b",
            "a?b",
            "a|b",
            "/",
        ] {
            assert!(archive_path_problem(bad).is_some(), "{bad:?}");
        }
        assert!(archive_path_problem(&"a/".repeat(101)).is_some());
        assert_eq!(archive_relative("bin/x64/"), r"bin\x64");
    }

    #[test]
    fn paths_compare_without_case() {
        assert!(same_path(r"C:\ProgramData\ITKJ", r"c:\programdata\itkj\"));
        assert!(within(r"C:\A\B", r"c:\a"));
        assert!(!within(r"C:\AB", r"C:\A"));
        assert!(!within(r"D:\A", r"C:\A"));
        assert!(overlaps(r"C:\A", r"C:\A\B") && overlaps(r"C:\A\B", r"C:\A"));
        assert!(!overlaps(r"C:\A\B", r"C:\A\C"));
    }
}
