//! Defender exclusions (plan item 47: an installed, healthy antivirus is not a scan). A file Defender is told to
//! skip is not scanned by a custom scan either, yet `MpCmdRun` can still end with "no threats". So the broker reads
//! the path and extension exclusions itself and reports such a file as not scanned. Matching is deliberately wider
//! than Defender's own: a pattern the broker cannot read exactly covers more, never less. Pure; unit-tested.

/// Environment variables that name the same folder for every account, expanded from the broker's own environment.
/// Any other variable (one that differs per user, such as `%USERPROFILE%`, or one the broker does not know) becomes
/// a wildcard, so the pattern covers every value it could have.
pub const MACHINE_WIDE: [&str; 9] = [
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PROGRAMDATA",
    "ALLUSERSPROFILE",
    "COMMONPROGRAMFILES",
];

/// Expands `%NAME%` in an exclusion pattern: machine-wide names through `lookup` (when it knows them), everything
/// else to `*`. A lone `%` is kept as text.
pub fn expand(pattern: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = pattern;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                let upper = name.to_ascii_uppercase();
                let value = MACHINE_WIDE
                    .contains(&upper.as_str())
                    .then(|| lookup(&upper))
                    .flatten()
                    .filter(|v| !v.is_empty() && !v.contains('%'));
                out.push_str(&value.unwrap_or_else(|| "*".into()));
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Case-insensitive wildcard match of a whole text: `*` matches any run of characters, backslashes included (wider
/// than Defender, which matches within one folder name), `?` any one character.
fn glob(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

fn lower_chars(s: &str) -> Vec<char> {
    s.chars().flat_map(char::to_lowercase).collect()
}

/// Whether a path exclusion (already expanded) covers `path`: the path itself, or a folder above it. A pattern with
/// no backslash (a bare file or folder name) is also matched against each name in the path, which is wider than
/// Defender's own matching and so only counts more files as not scanned (security review F15). An empty pattern
/// covers nothing.
pub fn path_covered(pattern: &str, path: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('\\');
    if pattern.is_empty() {
        return false;
    }
    let pattern = lower_chars(pattern);
    let path = lower_chars(path);
    // The file itself and every folder above it, each as a whole text.
    let mut ends: Vec<usize> = path
        .iter()
        .enumerate()
        .filter(|(_, c)| **c == '\\')
        .map(|(i, _)| i)
        .collect();
    ends.push(path.len());
    if ends.iter().any(|&end| end > 0 && glob(&pattern, &path[..end])) {
        return true;
    }
    !pattern.contains(&'\\')
        && path
            .split(|c| *c == '\\')
            .any(|name| !name.is_empty() && glob(&pattern, name))
}

/// Whether an extension exclusion (`exe`, `.exe`, or `*.exe`) covers `path`'s extension.
pub fn extension_covered(pattern: &str, path: &str) -> bool {
    let pattern = pattern.trim().trim_start_matches('*').trim_start_matches('.');
    if pattern.is_empty() {
        return false;
    }
    let name = path.rsplit('\\').next().unwrap_or(path);
    match name.rsplit_once('.') {
        Some((_, ext)) => glob(&lower_chars(pattern), &lower_chars(ext)),
        None => false,
    }
}

/// Whether any of the exclusions covers `path`.
pub fn covered(paths: &[String], extensions: &[String], path: &str, lookup: &dyn Fn(&str) -> Option<String>) -> bool {
    paths.iter().any(|p| path_covered(&expand(p, lookup), path))
        || extensions.iter().any(|e| extension_covered(e, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name {
            "PROGRAMFILES" => Some(r"C:\Program Files".into()),
            "SYSTEMROOT" | "WINDIR" => Some(r"C:\Windows".into()),
            _ => None,
        }
    }

    #[test]
    fn folders_and_files_are_covered_with_everything_below() {
        let p = r"C:\Program Files\Contoso\app.exe";
        assert!(path_covered(r"C:\Program Files\Contoso", p));
        assert!(
            path_covered(r"c:\program files\contoso\", p),
            "case and a trailing backslash do not matter"
        );
        assert!(path_covered(r"C:\Program Files\Contoso\app.exe", p));
        assert!(
            !path_covered(r"C:\Program Files\Cont", p),
            "a folder name is matched whole"
        );
        assert!(!path_covered(r"C:\Program Files\Contoso\app.ex", p));
        assert!(!path_covered("", p));
        assert!(!path_covered(r"D:\", p));
        assert!(path_covered(r"C:\", p));
    }

    #[test]
    fn wildcards_match_widely() {
        let p = r"C:\Users\pat\Downloads\setup.exe";
        assert!(path_covered(r"C:\Users\*\Downloads", p));
        assert!(
            path_covered(r"C:\Users\*.exe", p),
            "a star crosses folders here, which only widens"
        );
        assert!(path_covered(r"C:\Users\p?t", p));
        assert!(!path_covered(r"C:\Users\p?\Downloads", p));
        assert!(path_covered("*", p));
        // F15: a bare name matches the file name, or a folder name, anywhere.
        assert!(path_covered("setup.exe", p));
        assert!(path_covered("SETUP.*", p));
        assert!(path_covered("Downloads", p));
        assert!(!path_covered("setup.ex", p));
        assert!(!path_covered("other.exe", p));
    }

    #[test]
    fn variables_expand_or_widen() {
        assert_eq!(expand(r"%ProgramFiles%\Contoso", &env), r"C:\Program Files\Contoso");
        assert_eq!(expand(r"%USERPROFILE%\Downloads", &env), r"*\Downloads");
        assert_eq!(expand(r"%NOT_KNOWN%\x", &env), r"*\x");
        assert_eq!(
            expand(r"%ProgramData%\x", &env),
            r"*\x",
            "known but not set here: wildcard"
        );
        assert_eq!(expand(r"C:\100%\x", &env), r"C:\100%\x");
        assert_eq!(expand("%%", &env), "%%");
        let lookup_with_percent = |_: &str| Some("%OTHER%".to_string());
        assert_eq!(expand(r"%WINDIR%\x", &lookup_with_percent), r"*\x");
        let p = r"C:\Users\pat\Downloads\setup.exe";
        assert!(covered(&[r"%USERPROFILE%\Downloads".into()], &[], p, &env));
        assert!(!covered(&[r"%ProgramFiles%\Contoso".into()], &[], p, &env));
    }

    #[test]
    fn extensions_are_compared_without_dots_or_stars() {
        let p = r"C:\x\Setup.EXE";
        for e in ["exe", ".exe", "*.exe", " EXE "] {
            assert!(extension_covered(e, p), "{e}");
        }
        assert!(!extension_covered("ex", p));
        assert!(!extension_covered("msi", p));
        assert!(!extension_covered("", p));
        assert!(!extension_covered("exe", r"C:\x.d\noext"));
        assert!(covered(&[], &["msi".into(), "exe".into()], p, &env));
    }
}
