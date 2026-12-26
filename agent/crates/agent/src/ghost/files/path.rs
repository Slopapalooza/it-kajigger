//! Paths the Files panel accepts, and the files it lists but never reads or changes.
//!
//! Only a path on a drive letter is accepted (`C:\Users\sam\report.pdf`). A network path (`\\server\share`) is
//! refused here, before anything touches the file system: the agent runs as SYSTEM, and Windows would sign in to that
//! server as the computer, which a relay attack can use against other servers in the network (the same reason the
//! Printers panel only opens printers the device lists). Mapped drives are refused where the drive is resolved
//! (`win.rs`), and links are never followed by a path: the agent opens one component at a time.

/// A path on a drive letter, split into its components (never `.` or `..`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPath {
    /// The drive letter, upper case.
    pub drive: char,
    pub parts: Vec<String>,
}

/// Why a path was refused. The text is for the technician.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    Network,
    Device,
    Invalid(String),
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathError::Network => f.write_str(
                "network paths are refused: as SYSTEM, Windows would sign in to that computer as this device; \
                 open the share on the computer that holds it",
            ),
            PathError::Device => f.write_str("device and \\\\?\\ paths are refused; use a path on a drive letter"),
            PathError::Invalid(why) => f.write_str(why),
        }
    }
}

/// Longest path accepted, in UTF-16 units (what Windows allows with long path support).
pub const MAX_PATH_UNITS: usize = 32_000;
/// Longest single name, in UTF-16 units.
pub const MAX_NAME_UNITS: usize = 255;

fn invalid(why: impl Into<String>) -> PathError {
    PathError::Invalid(why.into())
}

/// Checks one component of a path that already exists. Names Windows keeps literally through the native API (a
/// trailing dot, `NUL`) are accepted here, because the agent never hands them to Win32 path parsing.
fn check_component(c: &str) -> Result<(), PathError> {
    if c.is_empty() {
        return Err(invalid("the path has an empty component (two backslashes in a row)"));
    }
    if c == "." || c == ".." {
        return Err(invalid("the path may not contain . or .. components"));
    }
    if c.encode_utf16().count() > MAX_NAME_UNITS {
        return Err(invalid("a name in the path is longer than 255 characters"));
    }
    if c.contains(':') {
        return Err(invalid("alternate data streams (a colon in a name) are not supported"));
    }
    if c.chars().any(|ch| ch.is_control() || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*')) {
        return Err(invalid("the path contains a character Windows does not allow in names"));
    }
    Ok(())
}

impl LocalPath {
    /// Parses `C:\dir\file`, `C:\`, or `C:`. Forward slashes count as backslashes; one trailing backslash is allowed.
    pub fn parse(text: &str) -> Result<LocalPath, PathError> {
        let s = text.replace('/', "\\");
        if s.starts_with("\\\\") {
            let rest = &s[2..];
            let upper = rest.to_ascii_uppercase();
            // \\?\UNC\server\share and \\.\UNC\... name a share too.
            if upper.starts_with("?\\UNC\\") || upper.starts_with(".\\UNC\\") {
                return Err(PathError::Network);
            }
            if rest.starts_with('?') || rest.starts_with('.') {
                return Err(PathError::Device);
            }
            return Err(PathError::Network);
        }
        if s.starts_with("\\??\\") || s.starts_with('\\') {
            return Err(if s.starts_with("\\??\\") {
                PathError::Device
            } else {
                invalid("the path must start with a drive letter, such as C:\\")
            });
        }
        let mut chars = s.chars();
        let (Some(letter), Some(':')) = (chars.next(), chars.next()) else {
            return Err(invalid("the path must start with a drive letter, such as C:\\"));
        };
        if !letter.is_ascii_alphabetic() {
            return Err(invalid("the path must start with a drive letter, such as C:\\"));
        }
        let rest = &s[2..];
        if !rest.is_empty() && !rest.starts_with('\\') {
            return Err(invalid("a drive-relative path (C:name) is not accepted; give the full path"));
        }
        if s.encode_utf16().count() > MAX_PATH_UNITS {
            return Err(invalid("the path is too long"));
        }
        let rest = rest.strip_prefix('\\').unwrap_or(rest);
        let rest = rest.strip_suffix('\\').unwrap_or(rest);
        let mut parts = Vec::new();
        if !rest.is_empty() {
            for c in rest.split('\\') {
                check_component(c)?;
                parts.push(c.to_string());
            }
        }
        Ok(LocalPath {
            drive: letter.to_ascii_uppercase(),
            parts,
        })
    }

    pub fn root(drive: char) -> LocalPath {
        LocalPath {
            drive: drive.to_ascii_uppercase(),
            parts: Vec::new(),
        }
    }

    /// How long the path is, in UTF-16 units.
    pub fn length(&self) -> usize {
        // The drive letter and its colon, then a backslash before every name.
        2 + self.parts.iter().map(|p| 1 + p.encode_utf16().count()).sum::<usize>()
    }

    /// The last component, or `None` for a drive's root.
    pub fn name(&self) -> Option<&str> {
        self.parts.last().map(String::as_str)
    }

    pub fn parent(&self) -> Option<LocalPath> {
        if self.parts.is_empty() {
            return None;
        }
        Some(LocalPath {
            drive: self.drive,
            parts: self.parts[..self.parts.len() - 1].to_vec(),
        })
    }

    /// The path of an entry in this folder. The name was listed by Windows, so it is only checked for what would
    /// make the result another path.
    pub fn child(&self, name: &str) -> LocalPath {
        let mut parts = self.parts.clone();
        parts.push(name.to_string());
        LocalPath {
            drive: self.drive,
            parts,
        }
    }

    /// The path as the technician sees it: `C:\` for a root, `C:\dir\file` otherwise.
    pub fn display(&self) -> String {
        if self.parts.is_empty() {
            format!("{}:\\", self.drive)
        } else {
            format!("{}:\\{}", self.drive, self.parts.join("\\"))
        }
    }

    /// The names in lower case, to compare them as Windows does.
    pub fn lower(&self) -> Vec<String> {
        self.parts.iter().map(|p| p.to_lowercase()).collect()
    }
}

/// Checks a name a technician chose (a rename's new name, an upload's file name): what [`LocalPath::parse`] checks
/// for components, and also what Win32 would treat differently from the native API, so the result is a name every
/// Windows program can open: no trailing dot or space, no device name (`CON`, `NUL.txt`).
pub fn check_new_name(name: &str) -> Result<(), PathError> {
    if name.contains('\\') || name.contains('/') {
        return Err(invalid("a name may not contain a backslash or a slash"));
    }
    check_component(name)?;
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(invalid("a name may not end with a dot or a space"));
    }
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.chars().nth(3).is_some_and(|c| c.is_ascii_digit() || "¹²³".contains(c)));
    if reserved {
        return Err(invalid(format!("{name} is a device name in Windows and cannot be used for a file")));
    }
    Ok(())
}

/// Folders and files the panel lists but never reads, changes, or deletes, and what they hold. They are credential
/// stores: the registry hives and their backups (which hold the local account database and the LSA secrets), the
/// Active Directory database, the data protection keys and saved credentials, private keys, memory written to
/// disk, and the agent's own data folder with its device key. A copy made elsewhere cannot be recognized; a hard link
/// is (see `win.rs`).
pub fn protected(path: &LocalPath, agent_data: Option<&LocalPath>) -> Option<&'static str> {
    if let Some(data) = agent_data {
        if data.drive == path.drive
            && path.parts.len() >= data.parts.len()
            && data.lower().iter().zip(path.lower()).all(|(a, b)| *a == b)
        {
            return Some("the agent's own data, with its device key");
        }
    }
    let parts = path.lower();
    let has_pair = |a: &str, b: &[&str]| parts.windows(2).any(|w| w[0] == a && b.contains(&w[1].as_str()));
    if parts.windows(2).any(|w| (w[0] == "system32" || w[0] == "syswow64") && w[1] == "config") {
        return Some("registry hives and their backups");
    }
    if has_pair("windows", &["repair"]) {
        return Some("registry backups");
    }
    if parts.iter().any(|p| p == "ntds") || parts.last().is_some_and(|n| n == "ntds.dit") {
        return Some("the Active Directory database");
    }
    if has_pair("microsoft", &["protect"]) {
        return Some("data protection keys");
    }
    if has_pair("microsoft", &["credentials", "vault"]) {
        return Some("saved credentials");
    }
    if has_pair("microsoft", &["crypto"]) {
        return Some("private keys");
    }
    if let Some(name) = parts.last() {
        if name.starts_with("ntuser.dat") || name.starts_with("usrclass.dat") || name == "ntuser.man" {
            return Some("a user's registry hive");
        }
        if parts.len() == 1 && matches!(name.as_str(), "hiberfil.sys" | "pagefile.sys" | "swapfile.sys") {
            return Some("memory written to disk");
        }
    }
    None
}

/// Where Windows and the agent are installed, for [`kept`] and [`system_tree`].
#[derive(Debug, Clone, Default)]
pub struct SystemFolders {
    /// The Windows folder (`C:\Windows`).
    pub windows: Option<LocalPath>,
    /// The folder of the agent's own program.
    pub agent_program: Option<LocalPath>,
}

/// The Windows folder.
pub fn windows(sys: &SystemFolders) -> LocalPath {
    sys.windows.clone().unwrap_or_else(|| LocalPath {
        drive: 'C',
        parts: vec!["Windows".into()],
    })
}

/// A folder whose content `files.empty` deletes: what is in it is there to be thrown away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    WindowsTemp,
    UserTemp,
    RecycleBin,
}

impl Place {
    pub fn name(self) -> &'static str {
        match self {
            Place::WindowsTemp => "windows_temp",
            Place::UserTemp => "user_temp",
            Place::RecycleBin => "recycle_bin",
        }
    }

    /// How long an item stays at least. A program that is installing or updating may still need what it unpacked.
    pub fn min_hours(self) -> u32 {
        match self {
            Place::WindowsTemp | Place::UserTemp => 24,
            Place::RecycleBin => 0,
        }
    }
}

/// Whether `path` is one of the folders `files.empty` takes: the temporary folder of Windows, that of a user in
/// `Users` on the Windows drive, or a drive's recycle bin.
pub fn place(path: &LocalPath, sys: &SystemFolders) -> Option<Place> {
    let parts = path.lower();
    let windows = windows(sys);
    if path.drive == windows.drive {
        if parts == windows.child("temp").lower() {
            return Some(Place::WindowsTemp);
        }
        if parts.len() == 5 && parts[0] == "users" && parts[2..] == ["appdata", "local", "temp"] {
            return Some(Place::UserTemp);
        }
    }
    (parts == ["$recycle.bin"]).then_some(Place::RecycleBin)
}

impl LocalPath {
    /// Whether this path is `other` or inside it.
    pub fn within(&self, other: &LocalPath) -> bool {
        self.drive == other.drive
            && self.parts.len() >= other.parts.len()
            && other.lower().iter().zip(self.lower()).all(|(a, b)| *a == b)
    }
}

/// Folders whose own name is kept: they are never deleted, moved, or renamed, because Windows, installed programs, or
/// signed-in users depend on finding them where they are. What is inside them may still change (one item at a time,
/// and never one of these). The answer says what the folder is.
pub fn kept(path: &LocalPath, sys: &SystemFolders) -> Option<&'static str> {
    let parts = path.lower();
    if parts.is_empty() {
        return Some("a drive's root folder");
    }
    let windows = windows(sys);
    if path == &windows || (path.drive == windows.drive && path.lower() == windows.lower()) {
        return Some("the Windows folder");
    }
    if path.parent().is_some_and(|parent| parent.lower() == windows.lower() && parent.drive == windows.drive)
        && parts.last().is_some_and(|n| n == "temp")
    {
        return Some("Windows' temporary folder");
    }
    if let Some(program) = &sys.agent_program {
        if path.lower() == program.lower() && path.drive == program.drive {
            return Some("the agent's own program folder");
        }
    }
    if parts.len() == 1 {
        let why = match parts[0].as_str() {
            "program files" | "program files (x86)" => Some("where programs are installed"),
            "programdata" => Some("programs' shared data"),
            "users" => Some("the folder of the user profiles"),
            "system volume information" => Some("Windows' restore points and volume data"),
            "$recycle.bin" => Some("the recycle bin"),
            "recovery" | "boot" | "efi" => Some("what Windows starts and recovers from"),
            "windows" => Some("a Windows folder"),
            _ => None,
        };
        if why.is_some() {
            return why;
        }
    }
    if parts.len() == 2 && parts[0] == "users" {
        return Some("a user profile folder");
    }
    None
}

/// Trees in which whole folders are never deleted or moved: the Windows folder (except what is inside its temporary
/// folder) and the agent's own program folder. Single files and empty folders there are left to Windows' own
/// permissions, as before.
pub fn system_tree(path: &LocalPath, sys: &SystemFolders) -> Option<&'static str> {
    let windows = windows(sys);
    if path.within(&windows) {
        let temp = windows.child("Temp");
        if path.within(&temp) && path.parts.len() > temp.parts.len() {
            return None;
        }
        return Some("inside the Windows folder");
    }
    if sys.agent_program.as_ref().is_some_and(|program| path.within(program)) {
        return Some("inside the agent's own program folder");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> LocalPath {
        LocalPath::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn drive_paths_parse() {
        assert_eq!(p("c:").display(), "C:\\");
        assert_eq!(p("C:\\").display(), "C:\\");
        assert!(p("C:\\").parts.is_empty());
        assert_eq!(p("C:/Users/sam/").display(), "C:\\Users\\sam");
        let deep = p(r"D:\Data\Reports 2026\Q4 report.final.xlsx");
        assert_eq!(deep.drive, 'D');
        assert_eq!(deep.name(), Some("Q4 report.final.xlsx"));
        assert_eq!(deep.parent().unwrap().display(), r"D:\Data\Reports 2026");
        assert_eq!(p("C:\\Windows").child("System32").display(), r"C:\Windows\System32");
        assert!(p("C:\\").parent().is_none());
        // Names Windows keeps literally through the native API are accepted for existing files.
        assert_eq!(p(r"C:\odd\name.").name(), Some("name."));
    }

    #[test]
    fn network_paths_are_refused_before_anything_is_opened() {
        for s in [
            r"\\server\share",
            r"\\server\share\file.txt",
            r"\\203.0.113.9\c$",
            "//server/share",
            r"\\?\UNC\server\share\x",
            r"\\.\UNC\server\share",
            r"\\attacker.example@SSL\DavWWWRoot\x",
        ] {
            assert_eq!(LocalPath::parse(s), Err(PathError::Network), "{s}");
        }
        for s in [r"\\?\C:\Windows", r"\\.\PhysicalDrive0", r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\x", r"\??\C:\x"] {
            assert_eq!(LocalPath::parse(s), Err(PathError::Device), "{s}");
        }
        assert!(PathError::Network.to_string().contains("network paths are refused"));
    }

    #[test]
    fn odd_paths_are_refused() {
        for s in [
            "",
            "Windows",
            r"\Windows",
            "C:Windows",
            r"C:\a\\b",
            r"C:\a\..\Windows",
            r"C:\.\a",
            r"C:\file.txt:secret",
            r"C:\*.txt",
            r"C:\a?",
            "C:\\a\u{0}b",
            "1:\\x",
        ] {
            assert!(matches!(LocalPath::parse(s), Err(PathError::Invalid(_))), "{s:?}");
        }
        let long = format!("C:\\{}", "a".repeat(256));
        assert!(LocalPath::parse(&long).is_err());
        let very_long = format!("C:\\{}", ["abcdefghij"; 3300].join("\\"));
        assert!(LocalPath::parse(&very_long).is_err());
        // Long paths are fine up to the limit.
        let ok = format!("C:\\{}", ["abcdefghij"; 2000].join("\\"));
        assert_eq!(p(&ok).parts.len(), 2000);
    }

    #[test]
    fn new_names_must_work_everywhere() {
        for ok in ["report.pdf", "Q4 numbers (final).xlsx", "ünïcode.txt", ".gitignore"] {
            assert!(check_new_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a\\b", "a/b", "..", "CON", "nul.txt", "Com1", "LPT9.log", "name.", "name ", "a:b", "x*"] {
            assert!(check_new_name(bad).is_err(), "{bad:?}");
        }
        assert!(check_new_name("console.log").is_ok());
        assert!(check_new_name("COM10").is_ok());
    }

    #[test]
    fn credential_stores_are_recognized() {
        let data = p(r"C:\ProgramData\ITKJ\Endpoint Agent");
        let cases = [
            (r"C:\Windows\System32\config\SAM", true),
            (r"C:\WINDOWS\system32\CONFIG\SECURITY", true),
            (r"C:\Windows\System32\config\RegBack\SYSTEM", true),
            (r"C:\Windows\System32\config\SYSTEM.LOG1", true),
            (r"C:\Windows\System32\config", true),
            (r"D:\Windows\System32\config\SAM", true),
            (r"C:\Windows\SysWOW64\config\systemprofile\x", true),
            (r"C:\Windows\repair\SAM", true),
            (r"C:\Windows\NTDS\ntds.dit", true),
            (r"E:\AD\ntds.dit", true),
            (r"C:\Users\sam\NTUSER.DAT", true),
            (r"C:\Users\sam\ntuser.dat.LOG1", true),
            (r"C:\Users\sam\AppData\Local\Microsoft\Windows\UsrClass.dat", true),
            (r"C:\Users\sam\AppData\Roaming\Microsoft\Protect\S-1-5-21-1\abc", true),
            (r"C:\Users\sam\AppData\Local\Microsoft\Credentials\DFBE70A7", true),
            (r"C:\ProgramData\Microsoft\Vault\x", true),
            (r"C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys\x", true),
            (r"C:\Windows\System32\Microsoft\Protect\S-1-5-18\User\x", true),
            (r"C:\hiberfil.sys", true),
            (r"C:\pagefile.sys", true),
            (r"C:\ProgramData\ITKJ\Endpoint Agent\config.json", true),
            (r"C:\ProgramData\ITKJ\endpoint agent", true),
            (r"C:\Windows\System32\drivers\etc\hosts", false),
            (r"C:\Windows\System32", false),
            (r"C:\Windows\Minidump\120126-1.dmp", false),
            (r"C:\Users\sam\Documents\config\notes.txt", false),
            (r"C:\backup\pagefile.sys", false),
            (r"C:\ProgramData\ITKJ\Endpoint Agent2\x", false),
            (r"C:\ProgramData\ITKJ", false),
        ];
        for (s, want) in cases {
            assert_eq!(protected(&p(s), Some(&data)).is_some(), want, "{s}");
        }
        assert_eq!(protected(&p(r"C:\Windows\System32\config\SAM"), None), Some("registry hives and their backups"));
    }

    #[test]
    fn kept_folders_stay_where_they_are() {
        let sys = SystemFolders {
            windows: Some(p(r"C:\WINDOWS")),
            agent_program: Some(p(r"C:\Program Files\ITKJ\Endpoint Agent")),
        };
        for (s, kept_too) in [
            (r"C:\", true),
            (r"D:\", true),
            (r"C:\Windows", true),
            (r"C:\Windows\Temp", true),
            (r"C:\Program Files", true),
            (r"C:\Program Files (x86)", true),
            (r"C:\ProgramData", true),
            (r"C:\Users", true),
            (r"C:\Users\sam", true),
            (r"C:\Users\Public", true),
            (r"D:\System Volume Information", true),
            (r"C:\$Recycle.Bin", true),
            (r"C:\Program Files\ITKJ\Endpoint Agent", true),
            (r"C:\Windows\Temp\setup", false),
            (r"C:\Users\sam\Documents", false),
            (r"C:\Program Files\Old App", false),
            (r"C:\ProgramData\Old App", false),
            (r"D:\Data", false),
            (r"C:\Program Files\ITKJ", false),
        ] {
            assert_eq!(kept(&p(s), &sys).is_some(), kept_too, "{s}");
        }
        assert_eq!(kept(&p(r"C:\Users\sam"), &sys), Some("a user profile folder"));
        // Without a known Windows folder, C:\Windows is assumed.
        assert!(kept(&p(r"C:\Windows"), &SystemFolders::default()).is_some());
    }

    #[test]
    fn whole_folders_inside_windows_are_left_alone() {
        let sys = SystemFolders {
            windows: Some(p(r"C:\Windows")),
            agent_program: Some(p(r"C:\Program Files\ITKJ\Endpoint Agent")),
        };
        for (s, inside) in [
            (r"C:\Windows", true),
            (r"C:\WINDOWS\System32\drivers", true),
            (r"C:\Windows\SoftwareDistribution\Download", true),
            (r"C:\Windows\Temp", true),
            (r"C:\Windows\Temp\setup", false),
            (r"C:\Windows\Temp\a\b", false),
            (r"C:\Windows2\x", false),
            (r"D:\Windows\x", false),
            (r"C:\Program Files\ITKJ\Endpoint Agent\logs", true),
            (r"C:\Program Files\Old App", false),
        ] {
            assert_eq!(system_tree(&p(s), &sys).is_some(), inside, "{s}");
        }
        assert!(p(r"C:\a\b").within(&p(r"c:\A")));
        assert!(!p(r"C:\ab").within(&p(r"C:\a")));
        assert!(p(r"C:\a").within(&p(r"C:\")));
    }

    #[test]
    fn places_are_the_temporary_folders_and_the_recycle_bin() {
        let sys = SystemFolders { windows: Some(p(r"C:\Windows")), agent_program: None };
        assert_eq!(place(&p(r"c:\WINDOWS\temp"), &sys), Some(Place::WindowsTemp));
        assert_eq!(place(&p(r"C:\Users\sam\AppData\Local\Temp"), &sys), Some(Place::UserTemp));
        assert_eq!(place(&p(r"C:\$Recycle.Bin"), &sys), Some(Place::RecycleBin));
        assert_eq!(place(&p(r"D:\$RECYCLE.BIN"), &sys), Some(Place::RecycleBin));
        for not in [
            r"C:\",
            r"C:\Windows",
            r"D:\Windows\Temp",
            r"C:\Windows\Temp\x",
            r"C:\Temp",
            r"C:\Users\sam",
            r"C:\Users\sam\AppData\Local",
            r"C:\Users\sam\AppData\Local\Temp\x",
            r"C:\Users\sam\AppData\Roaming\Temp",
            r"D:\Users\sam\AppData\Local\Temp",
            r"C:\$Recycle.Bin\S-1-5-18",
            r"C:\x\$Recycle.Bin",
        ] {
            assert_eq!(place(&p(not), &sys), None, "{not}");
        }
    }
}
