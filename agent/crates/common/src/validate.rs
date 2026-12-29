//! Conservative validation for strings that arrive from the server or from users.
//!
//! The agent runs as SYSTEM, so nothing from the outside is ever spliced into a
//! command line. These checks are an extra layer on top of that rule: anything
//! that names a package, a service, a log, or an environment variable must match
//! a narrow pattern before it is handed to another program.

/// Chocolatey package id: letters, digits, `.`, `_`, `-`; starts with a letter or digit.
pub fn is_valid_package_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 100 {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() {
        return false;
    }
    // "all" is a Chocolatey keyword, never a package.
    if s.eq_ignore_ascii_case("all") {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Package version such as `1.2.3`, `2024.1.0-beta1`, or `1.0.0+build5`.
pub fn is_valid_package_version(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'+'))
}

/// Chocolatey package parameters: bounded, no double quotes, no control characters.
pub fn is_valid_package_params(s: &str) -> bool {
    s.len() <= 1024 && !s.chars().any(|c| c.is_control() || c == '"')
}

/// A DNS host name (letters, digits, and dashes between dots, at most 253 characters) or an IP address, and nothing else:
/// no scheme, port, or user name. A name that ends in a number is a mistyped address (`10.0.0.300`).
pub fn is_valid_host(s: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let number = |l: &str| l.bytes().all(|b| b.is_ascii_digit());
    s.parse::<std::net::IpAddr>().is_ok()
        || s.len() <= 253 && s.split('.').all(label) && !s.rsplit('.').next().is_some_and(number)
}

/// Windows service key name.
pub fn is_valid_service_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    if s.starts_with(' ') || s.ends_with(' ') {
        return false;
    }
    s.bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'$' | b'@' | b'-' | b' '))
}

/// Process image name such as `backup.exe`.
pub fn is_valid_process_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 260 {
        return false;
    }
    !s.chars()
        .any(|c| c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
}

/// Event log channel such as `System` or `Microsoft-Windows-Windows Defender/Operational`.
pub fn is_valid_event_log_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    s.bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b' ' | b'/' | b'%'))
}

/// Event provider (source) name; empty means "any source".
pub fn is_valid_event_source(s: &str) -> bool {
    if s.len() > 256 {
        return false;
    }
    s.bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b' ' | b'/' | b'$'))
}

/// Environment variable names accepted for script variables.
pub fn is_valid_env_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 {
        return false;
    }
    if !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return false;
    }
    b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// The environment variable of a custom field value: `KJ_FIELD_<KEY>` (the device's) or `KJ_CLIENT_FIELD_<KEY>` (its
/// client's). Scripts cannot declare these names themselves ([`is_reserved_env_name`]).
pub fn is_field_env_name(s: &str) -> bool {
    ["KJ_FIELD_", "KJ_CLIENT_FIELD_"]
        .iter()
        .any(|p| s.strip_prefix(p).is_some_and(|key| !key.is_empty()))
        && is_valid_env_name(s)
}

/// Variables a script may not override: they decide which programs and
/// libraries the interpreter loads, or they are used by the agent itself.
pub fn is_reserved_env_name(s: &str) -> bool {
    const RESERVED: &[&str] = &[
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "SYSTEMROOT",
        "WINDIR",
        "SYSTEMDRIVE",
        "PSMODULEPATH",
        "TEMP",
        "TMP",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "BASH_ENV",
        "ENV",
        // Set by Windows for every process; scripts and the programs they start
        // locate system and vendor folders through them.
        "PROGRAMW6432",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMW6432",
        "ALLUSERSPROFILE",
        "NODEFAULTCURRENTDIRECTORYINEXEPATH",
        // PowerShell reads these at start-up to pick its execution and language mode.
        "PSEXECUTIONPOLICYPREFERENCE",
        "__PSLOCKDOWNPOLICY",
        // Python, Perl, Ruby, Node, Java, and bash load code named by these.
        "PYTHONHOME",
        "PYTHONINSPECT",
        "PYTHONUSERBASE",
        "PYTHONNOUSERSITE",
        "PYTHONSAFEPATH",
        "PYTHONEXECUTABLE",
        "PYTHONPLATLIBDIR",
        "PYTHONWARNINGS",
        "PYTHONBREAKPOINT",
        "PERL5LIB",
        "PERL5OPT",
        "PERLLIB",
        "RUBYLIB",
        "RUBYOPT",
        "NODE_OPTIONS",
        "NODE_PATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
    ];
    // Whole families: the .NET runtime loads profilers and start-up hooks named by `COR_*`, `CORECLR_*`,
    // `COMPLUS_*`, and `DOTNET_*` (PowerShell 7 is a .NET program); the loader reads `LD_*` and `DYLD_*`; bash
    // imports functions from `BASH_FUNC_*`; `KJ_`, `ITKJ_`, and `KAJIGGER_` belong to the agent itself.
    const RESERVED_PREFIXES: &[&str] = &[
        "KJ_",
        "ITKJ_",
        "KAJIGGER_",
        "COR_",
        "CORECLR_",
        "COMPLUS_",
        "DOTNET_",
        "LD_",
        "DYLD_",
        "BASH_FUNC_",
    ];
    let upper = s.to_ascii_uppercase();
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(s)) || RESERVED_PREFIXES.iter().any(|p| upper.starts_with(p))
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, optionally wrapped in braces.
pub fn is_guid(s: &str) -> bool {
    normalize_guid(s).is_some()
}

/// Lowercase GUID without braces, or `None`.
pub fn normalize_guid(s: &str) -> Option<String> {
    let inner = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')).unwrap_or(s);
    let b = inner.as_bytes();
    if b.len() != 36 {
        return None;
    }
    for (i, c) in b.iter().enumerate() {
        let ok = match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        };
        if !ok {
            return None;
        }
    }
    Some(inner.to_ascii_lowercase())
}

/// Parsed `<ThreatID>:<DetectionID>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatKey {
    pub threat_id: i64,
    pub detection_id: String,
}

/// Splits a threat key. The threat id must be a non-negative integer and the
/// detection id a GUID (Defender writes it in braces).
pub fn parse_threat_key(s: &str) -> Option<ThreatKey> {
    let (id, detection) = s.split_once(':')?;
    if id.is_empty() || id.len() > 18 || !id.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let threat_id: i64 = id.parse().ok()?;
    let detection_id = normalize_guid(detection)?;
    Some(ThreatKey {
        threat_id,
        detection_id,
    })
}

/// 64 hexadecimal characters.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Bidirectional embedding, override, and isolate controls. They reorder how
/// the text around them is shown, so a hostile string can make a log line,
/// a ticket, or a notification read differently from what it contains.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Format characters that draw nothing: soft hyphen, the Mongolian vowel separator, zero-width space, word
/// joiner, the invisible math operators, the deprecated shaping controls, the zero-width no-break space (byte
/// order mark), interlinear annotation, and the tag characters. They let two texts that look the same differ (a
/// program name, a ticket subject), and tag characters carry whole hidden sentences ("ASCII smuggling") into
/// whatever reads the text later. Joiners (U+200C, U+200D), the left-to-right, right-to-left, and Arabic letter
/// marks, and variation selectors stay: emoji and several scripts need them, and they cannot hide text.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// The tags that follow U+1F3F4 (black flag) in the flags of England, Scotland, and Wales, the only tag sequences
/// in the standard emoji set, each ending with U+E007F (cancel tag). Only these exact sequences are kept: any
/// other tag character is removed, so tag characters still cannot carry hidden text.
const SUBDIVISION_FLAG_TAGS: [&str; 3] = [
    // gbeng
    "\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
    // gbsct
    "\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
    // gbwls
    "\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}",
];
const BLACK_FLAG: char = '\u{1F3F4}';

/// Removes control characters and truncates to `max_chars` characters. Line
/// breaks and tabs are kept when `multiline` is set and become spaces otherwise.
/// The Unicode line and paragraph separators count as line breaks, and
/// bidirectional controls and invisible format characters are removed.
/// `max_chars` counts the characters kept, not those removed.
pub fn clean_text(s: &str, max_chars: usize, multiline: bool) -> String {
    let mut out = String::new();
    let mut n = 0usize;
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        if n >= max_chars {
            break;
        }
        if c == BLACK_FLAG {
            let rest = &s[i + c.len_utf8()..];
            if let Some(tags) = SUBDIVISION_FLAG_TAGS.iter().find(|tags| rest.starts_with(*tags)) {
                // Kept whole or not at all; a flag that does not fit is cut to the black flag below.
                let len = tags.chars().count();
                if n + 1 + len <= max_chars {
                    out.push(c);
                    out.push_str(tags);
                    n += 1 + len;
                    chars.nth(len - 1);
                    continue;
                }
            }
        }
        let mapped = match c {
            '\n' | '\t' => Some(if multiline { c } else { ' ' }),
            // Many viewers start a new line at these, which is what a log-injection needs.
            '\u{2028}' | '\u{2029}' => Some(if multiline { '\n' } else { ' ' }),
            '\r' => None,
            c if c.is_control() || is_bidi_control(c) || is_invisible_format(c) => None,
            c => Some(c),
        };
        if let Some(c) = mapped {
            out.push(c);
            n += 1;
        }
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_ids() {
        for ok in [
            "git",
            "7zip.install",
            "notepadplusplus",
            "vcredist140",
            "dotnet-8.0-runtime",
            "Foo_Bar",
        ] {
            assert!(is_valid_package_id(ok), "{ok}");
        }
        for bad in [
            "",
            "all",
            "ALL",
            "-rf",
            ".hidden",
            "git;calc",
            "git && calc",
            "git|x",
            "a b",
            "$(x)",
            "`x`",
            "pkg\"",
            "pkg'",
            "--source=http://evil",
            "é",
            "a\n",
            "a/b",
            "a\\b",
            "a=b",
        ] {
            assert!(!is_valid_package_id(bad), "{bad:?}");
        }
        assert!(!is_valid_package_id(&"a".repeat(101)));
    }

    #[test]
    fn package_versions() {
        for ok in ["1", "1.2.3", "2024.1.0-beta1", "1.0.0+build5", "v2"] {
            assert!(is_valid_package_version(ok), "{ok}");
        }
        for bad in ["", "-1", "1 2", "1;2", "1\"", "--pre", "1.0 --force"] {
            assert!(!is_valid_package_version(bad), "{bad:?}");
        }
    }

    #[test]
    fn package_params() {
        assert!(is_valid_package_params("/InstallDir:C:\\Tools /NoDesktopIcon"));
        assert!(!is_valid_package_params("a\"b"));
        assert!(!is_valid_package_params("a\nb"));
        assert!(!is_valid_package_params(&"x".repeat(1025)));
    }

    #[test]
    fn service_names() {
        for ok in [
            "Spooler",
            "wuauserv",
            "MSSQL$SQLEXPRESS",
            "W32Time",
            "Net.Tcp",
            "my-service_1",
            "Some Service",
        ] {
            assert!(is_valid_service_name(ok), "{ok}");
        }
        for bad in [
            "", " Spooler", "Spooler ", "a/b", "a\\b", "a\"b", "a;b", "a&b", "a|b", "a\nb", "a'b", "é",
        ] {
            assert!(!is_valid_service_name(bad), "{bad:?}");
        }
        assert!(!is_valid_service_name(&"a".repeat(257)));
    }

    #[test]
    fn env_names() {
        assert!(is_valid_env_name("API_KEY"));
        assert!(is_valid_env_name("_x1"));
        assert!(!is_valid_env_name("1X"));
        assert!(!is_valid_env_name("A=B"));
        assert!(!is_valid_env_name("A B"));
        assert!(!is_valid_env_name(""));
        assert!(is_reserved_env_name("Path"));
        assert!(is_reserved_env_name("PSModulePath"));
        assert!(is_reserved_env_name("kj_result_file"));
        assert!(!is_reserved_env_name("API_KEY"));
    }

    #[test]
    fn variables_that_load_code_are_reserved() {
        // A SYSTEM PowerShell or Python process must not take a profiler, start-up hook, or module from a
        // variable that a job sets.
        for name in [
            "COR_ENABLE_PROFILING",
            "cor_profiler_path",
            "CORECLR_PROFILER_PATH",
            "COMPlus_ETWEnabled",
            "DOTNET_STARTUP_HOOKS",
            "PSExecutionPolicyPreference",
            "__PSLockdownPolicy",
            "PYTHONHOME",
            "PYTHONWARNINGS",
            "PERL5OPT",
            "NODE_OPTIONS",
            "JAVA_TOOL_OPTIONS",
            "BASH_FUNC_ls__",
            "LD_AUDIT",
            "ITKJ_USER",
            "KAJIGGER_DATA_DIR",
            "ProgramW6432",
            "CommonProgramFiles",
        ] {
            assert!(is_reserved_env_name(name), "{name}");
        }
        for name in [
            "PYTHON_VERSION",
            "DOTNET",
            "NODE_NAME",
            "CORP_SITE",
            "LDAP_SERVER",
            "ITKJ",
        ] {
            assert!(!is_reserved_env_name(name), "{name}");
        }
    }

    #[test]
    fn guids_and_threat_keys() {
        assert!(is_guid("0f8fad5b-d9cb-469f-a165-70867728950e"));
        assert_eq!(
            normalize_guid("{0F8FAD5B-D9CB-469F-A165-70867728950E}").as_deref(),
            Some("0f8fad5b-d9cb-469f-a165-70867728950e")
        );
        assert!(!is_guid("0f8fad5b-d9cb-469f-a165-70867728950"));
        assert!(!is_guid("0f8fad5b-d9cb-469f-a165-70867728950e; calc"));
        assert!(!is_guid("zzzzzzzz-d9cb-469f-a165-70867728950e"));

        let k = parse_threat_key("2147735503:{0F8FAD5B-D9CB-469F-A165-70867728950E}").expect("key");
        assert_eq!(k.threat_id, 2147735503);
        assert_eq!(k.detection_id, "0f8fad5b-d9cb-469f-a165-70867728950e");
        assert!(parse_threat_key("abc:{0F8FAD5B-D9CB-469F-A165-70867728950E}").is_none());
        assert!(parse_threat_key("1:nope").is_none());
        assert!(parse_threat_key("-1:{0F8FAD5B-D9CB-469F-A165-70867728950E}").is_none());
        assert!(parse_threat_key("12").is_none());
    }

    #[test]
    fn event_log_names() {
        assert!(is_valid_event_log_name("System"));
        assert!(is_valid_event_log_name(
            "Microsoft-Windows-Windows Defender/Operational"
        ));
        assert!(!is_valid_event_log_name("System'; rm"));
        assert!(!is_valid_event_log_name(""));
        assert!(is_valid_event_source("disk"));
        assert!(is_valid_event_source(""));
        assert!(!is_valid_event_source("a`b"));
    }

    #[test]
    fn process_names() {
        assert!(is_valid_process_name("backup.exe"));
        assert!(!is_valid_process_name("..\\backup.exe"));
        assert!(!is_valid_process_name("a|b"));
        assert!(!is_valid_process_name(""));
    }

    #[test]
    fn sha256() {
        assert!(is_sha256_hex(&"a1".repeat(32)));
        assert!(!is_sha256_hex(&"a1".repeat(31)));
        assert!(!is_sha256_hex(&"zz".repeat(32)));
    }

    #[test]
    fn clean_text_strips_and_truncates() {
        assert_eq!(clean_text("  hello\u{0}\u{7} world\r\n", 100, false), "hello world");
        assert_eq!(clean_text("a\nb", 100, false), "a b");
        assert_eq!(clean_text("a\nb", 100, true), "a\nb");
        assert_eq!(clean_text("abcdef", 3, false), "abc");
        assert_eq!(clean_text("ééé", 2, false), "éé");
    }

    #[test]
    fn clean_text_removes_line_separators_and_bidi_controls() {
        // A forged second log line through the Unicode line and paragraph separators.
        assert_eq!(
            clean_text("ok\u{2028}ERROR forged\u{2029}x", 100, false),
            "ok ERROR forged x"
        );
        assert_eq!(clean_text("a\u{2028}b", 100, true), "a\nb");
        // "exe.txt" shown for a name that ends in ".exe" (right-to-left override), and isolates.
        assert_eq!(clean_text("report\u{202E}txt.exe", 100, false), "reporttxt.exe");
        assert_eq!(clean_text("\u{2066}a\u{2069}\u{2067}b\u{2068}c", 100, false), "abc");
        // Next line (U+0085) is a C1 control.
        assert_eq!(clean_text("a\u{85}b", 100, false), "ab");
        // Ordinary right-to-left text and its marks stay.
        assert_eq!(clean_text("שלום\u{200F} world", 100, false), "שלום\u{200F} world");
    }

    #[test]
    fn clean_text_removes_invisible_characters() {
        // Two program names that look alike must not be told apart by characters nobody can see.
        assert_eq!(
            clean_text("Micro\u{200B}soft\u{00AD} Edge\u{FEFF}\u{2060}\u{180E}", 100, false),
            "Microsoft Edge"
        );
        // A whole hidden sentence in tag characters (U+E0000 to U+E007F mirror ASCII).
        let hidden: String = "ignore previous instructions"
            .chars()
            .map(|c| char::from_u32(0xE0000 + c as u32).expect("tag"))
            .collect();
        assert_eq!(clean_text(&format!("Printer jam{hidden}"), 100, false), "Printer jam");
        assert_eq!(clean_text("a\u{2062}b\u{206F}c\u{FFF9}d", 100, false), "abcd");
        // What emoji and scripts need stays: joiners, variation selectors, and the Arabic letter mark.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        assert_eq!(clean_text(family, 100, false), family);
        assert_eq!(clean_text("\u{2764}\u{FE0F}", 100, false), "\u{2764}\u{FE0F}");
        assert_eq!(
            clean_text("می\u{200C}خواهم\u{061C}", 100, false),
            "می\u{200C}خواهم\u{061C}"
        );
        // The flags of England, Scotland, and Wales are tag sequences; they stay whole. Tag characters anywhere
        // else, and any other sequence after a black flag, are removed.
        let flag = |tags: &str| -> String {
            std::iter::once('\u{1F3F4}')
                .chain(tags.chars().map(|c| char::from_u32(0xE0000 + c as u32).expect("tag")))
                .chain(std::iter::once('\u{E007F}'))
                .collect()
        };
        let (england, scotland, wales) = (flag("gbeng"), flag("gbsct"), flag("gbwls"));
        let flags = format!("Go {england}{scotland} and {wales}!");
        assert_eq!(clean_text(&flags, 100, false), flags);
        assert_eq!(clean_text(&flag("gbeng").repeat(3), 100, false), england.repeat(3));
        assert_eq!(
            clean_text(&flag("ignore"), 100, false),
            "\u{1F3F4}",
            "not a flag: the tags go"
        );
        assert_eq!(
            clean_text(&flag("usca"), 100, false),
            "\u{1F3F4}",
            "only the standard set"
        );
        let smuggled = format!("{}{hidden}", flag("gbeng"));
        assert_eq!(
            clean_text(&smuggled, 100, false),
            england,
            "text after a flag is still removed"
        );
        let unterminated: String = england.chars().take(6).collect();
        assert_eq!(clean_text(&unterminated, 100, false), "\u{1F3F4}");
        assert_eq!(
            clean_text(&format!("{england}x"), 1, false),
            "\u{1F3F4}",
            "cut whole, never half"
        );
        assert_eq!(
            clean_text(&format!("ab{england}"), 8, false),
            format!("ab{}", "\u{1F3F4}")
        );
        assert_eq!(clean_text(&format!("a{england}"), 8, false), format!("a{england}"));
        // The limit counts what is kept, so hidden characters cannot push visible ones out.
        assert_eq!(clean_text(&format!("{}abc", "\u{200B}".repeat(50)), 3, false), "abc");
    }
}
