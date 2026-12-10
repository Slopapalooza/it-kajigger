//! The manifest digest (contract section 5.1, manifest v2 of D24), argument redaction for display, and the
//! arguments the broker accepts for Windows Installer packages.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use kajigger_jit_common::states::{Closure, EvidenceClass, Identity, PromptKind, Route};

/// The adapter revision of each route this broker implements (D26). The capability report states the same.
pub const ADAPTER_REV: u32 = 1;

/// The 16 fields of manifest v2 (D24, `docs/jit-admin.md` section 5.1). Fields that do not apply are `None`
/// (written as `null`, never omitted).
#[derive(Debug, Clone, PartialEq)]
pub struct ManifestV2 {
    /// `app | task | techmode_launch`
    pub kind: String,
    pub route: Route,
    pub identity: Identity,
    pub adapter_rev: u32,
    pub closure: Closure,
    pub sha256: Option<String>,
    /// The exact command line after the program (`arguments.exact`).
    pub arguments: Option<String>,
    pub working_dir: Option<String>,
    pub item_id: Option<String>,
    pub params: Option<Value>,
    pub evidence_class: Option<EvidenceClass>,
    /// Native route: the path the prompt showed.
    pub path: Option<String>,
    pub program_name: Option<String>,
    pub prompt_kind: Option<PromptKind>,
    pub publisher: Option<String>,
}

impl ManifestV2 {
    /// A managed launch of a file (`app` or `techmode_launch`): SHA-256, exact arguments, working folder, and the
    /// catalog item when it came from one.
    pub fn app(kind: &str, sha256: &str, arguments: &str, working_dir: Option<&str>, item_id: Option<&str>) -> Self {
        ManifestV2 {
            kind: kind.into(),
            route: Route::ManagedLaunch,
            identity: Identity::TempAccount,
            adapter_rev: ADAPTER_REV,
            closure: Closure::Job,
            sha256: Some(sha256.into()),
            arguments: Some(arguments.into()),
            working_dir: working_dir.map(String::from),
            item_id: item_id.map(String::from),
            params: None,
            evidence_class: None,
            path: None,
            program_name: None,
            prompt_kind: None,
            publisher: None,
        }
    }

    /// A catalog task (`task` or `techmode_launch`), run by the broker itself: the item and its exact parameters, and
    /// for `software.install` the package's SHA-256.
    pub fn task(kind: &str, package_sha256: Option<&str>, item_id: &str, params: &Value) -> Self {
        ManifestV2 {
            kind: kind.into(),
            route: Route::FixedTask,
            identity: Identity::BrokerTask,
            adapter_rev: ADAPTER_REV,
            closure: Closure::Task,
            sha256: package_sha256.filter(|s| !s.is_empty()).map(String::from),
            arguments: None,
            working_dir: None,
            item_id: Some(item_id.into()),
            params: Some(params.clone()),
            evidence_class: None,
            path: None,
            program_name: None,
            prompt_kind: None,
            publisher: None,
        }
    }

    /// A native prompt (D27, section 5.1): what the prompt showed and the class the broker gave it. `path` and
    /// `arguments` whenever the prompt showed them, `sha256` whenever the broker measured the file (any class). Nothing
    /// about one prompt (process, window, time), so a fresh prompt for the same program has the same digest. The
    /// native route builds its manifest here (`native::request::manifest`, WS5 seam 9).
    #[allow(clippy::too_many_arguments)]
    pub fn native(
        class: EvidenceClass,
        kind: PromptKind,
        program_name: Option<&str>,
        publisher: Option<&str>,
        path: Option<&str>,
        arguments: Option<&str>,
        sha256: Option<&str>,
    ) -> Self {
        ManifestV2 {
            kind: "app".into(),
            route: Route::NativeUac,
            identity: Identity::TempAccount,
            adapter_rev: ADAPTER_REV,
            closure: Closure::Sid,
            sha256: sha256.filter(|s| !s.is_empty()).map(String::from),
            arguments: arguments.map(String::from),
            working_dir: None,
            item_id: None,
            params: None,
            evidence_class: Some(class),
            path: path.map(String::from),
            program_name: program_name.map(String::from),
            prompt_kind: Some(kind),
            publisher: publisher.map(String::from),
        }
    }

    /// The manifest object with all 16 keys.
    pub fn to_value(&self) -> Value {
        json!({
            "v": kajigger_jit_common::states::MANIFEST_VERSION,
            "kind": self.kind,
            "route": self.route,
            "identity": self.identity,
            "adapter_rev": self.adapter_rev,
            "closure": self.closure,
            "sha256": self.sha256,
            "arguments": self.arguments,
            "working_dir": self.working_dir,
            "item_id": self.item_id,
            "params": self.params,
            "evidence_class": self.evidence_class,
            "path": self.path,
            "program_name": self.program_name,
            "prompt_kind": self.prompt_kind,
            "publisher": self.publisher,
        })
    }

    /// The canonical JSON the digest covers: keys sorted by their bytes at every depth, no whitespace.
    pub fn canonical(&self) -> String {
        canonical_json(&self.to_value())
    }

    /// Lowercase hex SHA-256 over `itkj-jit-manifest-v2`, LF, and the canonical JSON (D24). Computed by the broker
    /// only; the server stores it and binds grants to it.
    pub fn digest(&self) -> String {
        let mut m = Vec::new();
        m.extend_from_slice(b"itkj-jit-manifest-v2\n");
        m.extend_from_slice(self.canonical().as_bytes());
        crate::util::hex(&Sha256::digest(&m))
    }
}

/// JSON with object keys sorted at every level, no whitespace. Independent of serde_json's map ordering feature.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Names whose value is a secret (compared ignoring case): `name=value`, `name:value`, or `--name value` (the next
/// token). Short or common switches (`/p`, `-k`, `key`, `pin`, `pass`, `license`) are not on the list: hiding a port
/// or a path makes the display misleading, and the exact string is always kept for `jit.security`.
const SECRET_NAMES: [&str; 8] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "credential",
];
/// Any name containing one of these (compared ignoring case) is a secret too (`DBPASSWORD`, `client_secret`).
const SECRET_PARTS: [&str; 3] = ["password", "secret", "token"];
/// Longest `arguments.display`, in characters, before the marker that says how much more there is.
pub const DISPLAY_MAX_CHARS: usize = 4096;

/// `arguments.display` with what an approver needs to know about it (contract 5.1, D21).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayArgs {
    /// The text to show.
    pub display: String,
    /// How many values were replaced with `****`.
    pub redacted: u32,
    /// Whether the text was cut; it then ends with `... N more characters not shown`.
    pub truncated: bool,
}

fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_NAMES.contains(&lower.as_str()) || SECRET_PARTS.iter().any(|part| lower.contains(part))
}

/// `arguments.display` (contract 5.1, D21): the exact argument string with values whose name says they are secret
/// replaced by `****`. Handles `password=x`, `/password:x`, `-pwd=x`, `--password x`, `PASSWORD="a b"`,
/// `/apikey:x`, `--client-secret x`. Everything else is kept as typed, minus control and direction-override
/// characters. Never cut silently: text over [`DISPLAY_MAX_CHARS`] is cut and ends with
/// `... N more characters not shown`, and `truncated` says so.
pub fn display_arguments(exact: &str) -> DisplayArgs {
    let tokens = split_tokens(exact);
    let mut out = String::new();
    let mut redacted = 0u32;
    let mut hide_next = false;
    for (i, tok) in tokens.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if hide_next {
            out.push_str("****");
            redacted += 1;
            hide_next = false;
            continue;
        }
        let bare = tok.trim_start_matches(['-', '/']);
        let (name, sep) = match bare.find(['=', ':']) {
            Some(pos) => (&bare[..pos], Some(pos)),
            None => (bare, None),
        };
        match (is_secret_name(name), sep) {
            (true, Some(pos)) => {
                let prefix_len = tok.len() - bare.len() + pos + 1;
                out.push_str(&tok[..prefix_len]);
                out.push_str("****");
                redacted += 1;
            }
            // A secret switch on its own (`--password`, `/token`) hides the next token.
            (true, None) if tok.starts_with(['-', '/']) => {
                out.push_str(tok);
                hide_next = true;
            }
            _ => out.push_str(tok),
        }
    }
    let clean = crate::util::clean_text_max(&out, usize::MAX);
    let total = clean.chars().count();
    if total <= DISPLAY_MAX_CHARS {
        return DisplayArgs {
            display: clean,
            redacted,
            truncated: false,
        };
    }
    let mut display: String = clean.chars().take(DISPLAY_MAX_CHARS).collect();
    display.push_str(&format!(" ... {} more characters not shown", total - DISPLAY_MAX_CHARS));
    DisplayArgs {
        display,
        redacted,
        truncated: true,
    }
}

/// Splits an argument string into whitespace-separated tokens, keeping double-quoted runs (with their quotes)
/// inside one token. Only for display and validation; the program receives the exact string.
pub fn split_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Properties a Windows Installer command line may never set from a request: they load other code or packages
/// (`TRANSFORMS`, `PATCH`), change what is removed or repaired, or write logs to arbitrary files.
const MSI_DENIED_PROPERTIES: [&str; 12] = [
    "TRANSFORMS",
    "PATCH",
    "MSIPATCHREMOVE",
    "REMOVE",
    "REINSTALL",
    "REINSTALLMODE",
    "MSINEWINSTANCE",
    "MSIINSTANCEGUID",
    "MSILOGGINGMODE",
    "ADDSOURCE",
    "ADVERTISE",
    "COMPANYNAME_OVERRIDE",
];

/// Switches allowed after `msiexec.exe /i <package>`.
const MSI_SWITCHES: [&str; 6] = ["/qn", "/qb", "/qb!", "/passive", "/norestart", "/quiet"];

/// Validates the argument string of an MSI request and returns the tokens to put after `/i "<package>"`. Only the
/// UI switches in [`MSI_SWITCHES`] and `NAME=value` public properties (upper case `[A-Z0-9_.]`, not in the denied
/// list) are accepted; a value may be quoted, may not start with `\\` (network paths), and may not contain `"`
/// inside. Anything else (`/x`, `/a`, `/p`, `/l*v <file>`, `/f`, transforms, patches) is refused.
pub fn msi_arguments(exact: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for tok in split_tokens(exact) {
        let lower = tok.to_ascii_lowercase();
        if MSI_SWITCHES.contains(&lower.as_str()) {
            out.push(lower);
            continue;
        }
        let Some(eq) = tok.find('=') else {
            return Err(format!(
                "the installer option {} is not allowed",
                crate::util::clean_text_max(&tok, 64)
            ));
        };
        let (name, value) = (&tok[..eq], &tok[eq + 1..]);
        let name_ok = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_' || c == b'.')
            && name.as_bytes()[0].is_ascii_uppercase();
        if !name_ok {
            return Err("installer properties must be public properties (upper case names)".into());
        }
        if MSI_DENIED_PROPERTIES.contains(&name) {
            return Err(format!("the installer property {name} is not allowed"));
        }
        let inner = match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            Some(v) => v,
            None if value.contains('"') => return Err("installer property values cannot contain quotes".into()),
            None => value,
        };
        if inner.contains('"') || inner.starts_with(r"\\") || inner.chars().any(|c| c.is_control()) {
            return Err(format!("the value of {name} is not allowed"));
        }
        out.push(tok.clone());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample(text: &str) -> (Value, String, String) {
        let v: Value = serde_json::from_str(text).unwrap();
        (
            v["manifest"].clone(),
            v["canonical"].as_str().unwrap().to_string(),
            v["digest"].as_str().unwrap().to_string(),
        )
    }

    /// The shared vectors (`docs/jit-samples/manifest-v2-*.json`): the server's tests read the same files.
    #[test]
    fn manifest_v2_matches_the_shared_vectors() {
        let (m, canonical, digest) = sample(include_str!("../../../../docs/jit-samples/manifest-v2-managed.json"));
        let ours = ManifestV2::app(
            "app",
            "5d41402abc4b2a76b9719d911017c5925d41402abc4b2a76b9719d911017c592",
            "/S",
            Some(r"C:\Users\pat\Downloads"),
            None,
        );
        assert_eq!(ours.to_value(), m);
        assert_eq!(ours.canonical(), canonical);
        assert_eq!(ours.digest(), digest);
        assert_eq!(
            digest,
            "252e1f2bed43b069b662c99903419b3567fa91e9d0eba371710d5e8ef874a06a"
        );

        let (m, canonical, digest) = sample(include_str!("../../../../docs/jit-samples/manifest-v2-native.json"));
        let ours = ManifestV2::native(
            EvidenceClass::Displayed,
            PromptKind::Program,
            Some("Contoso Label Setup"),
            Some("Contoso Ltd."),
            None,
            None,
            None,
        );
        assert_eq!(ours.to_value(), m);
        assert_eq!(ours.canonical(), canonical);
        assert_eq!(ours.digest(), digest);
        assert_eq!(
            digest,
            "b2259c40c1ae735f7422ce54eb5d0567f81c09e37c92caa356d71ae67fa5b09e"
        );
    }

    #[test]
    fn manifest_v2_writes_all_sixteen_keys_and_binds_each() {
        let m = ManifestV2::task("task", None, "c-3", &json!({"b": 1, "a": {"y": 2, "x": 1}}));
        let v = m.to_value();
        assert_eq!(v.as_object().unwrap().len(), 16);
        assert_eq!(v.as_object().unwrap().values().filter(|x| x.is_null()).count(), 8);
        assert_eq!(v["route"], "fixed_task");
        assert_eq!(v["closure"], "task");
        // Keys sorted at every depth, params included; equal content gives the same digest whatever the key order.
        let same = ManifestV2::task("task", None, "c-3", &json!({"a": {"x": 1, "y": 2}, "b": 1}));
        assert_eq!(m.digest(), same.digest());
        assert!(m.canonical().contains(r#""params":{"a":{"x":1,"y":2},"b":1}"#));
        // Every field counts: route, class, kind, publisher, arguments.
        let base = ManifestV2::native(
            EvidenceClass::Identified,
            PromptKind::Program,
            Some("Tool"),
            Some("Contoso"),
            Some(r"C:\Program Files\Tool\tool.exe"),
            Some("/x"),
            Some("ab"),
        );
        let mut variants = vec![base.clone()];
        let mut v1 = base.clone();
        v1.evidence_class = Some(EvidenceClass::Displayed);
        variants.push(v1);
        let mut v2 = base.clone();
        v2.prompt_kind = Some(PromptKind::InstallerPackage);
        variants.push(v2);
        let mut v3 = base.clone();
        v3.publisher = Some("Contoso Inc.".into());
        variants.push(v3);
        let mut v4 = base.clone();
        v4.arguments = Some(String::new());
        variants.push(v4);
        let mut v5 = base.clone();
        v5.arguments = None;
        variants.push(v5);
        let mut v6 = base.clone();
        v6.route = Route::ManagedLaunch;
        variants.push(v6);
        let digests: std::collections::BTreeSet<String> = variants.iter().map(|m| m.digest()).collect();
        assert_eq!(digests.len(), variants.len(), "an empty command line never equals none");
        // The SHA-256 is bound whenever it was measured, whatever the class; an empty one counts as not measured.
        let displayed = ManifestV2::native(
            EvidenceClass::Displayed,
            PromptKind::Program,
            Some("Tool"),
            None,
            None,
            None,
            Some("ab"),
        );
        assert_eq!(displayed.sha256.as_deref(), Some("ab"));
        let unmeasured = ManifestV2::native(
            EvidenceClass::Displayed,
            PromptKind::Program,
            Some("Tool"),
            None,
            None,
            None,
            Some(""),
        );
        assert_eq!(unmeasured.sha256, None);
    }

    #[test]
    fn canonical_json_escapes_only_what_json_requires() {
        assert_eq!(
            canonical_json(&json!({"b": 1, "a": [3, {"d": 1, "c": 2}]})),
            r#"{"a":[3,{"c":2,"d":1}],"b":1}"#
        );
        // Control characters as \u00XX in lowercase hex, the short forms where JSON has them, nothing else.
        assert_eq!(
            canonical_json(&json!("a\"b\\c\u{8}\u{c}\n\r\t\u{1}\u{1f}é/")),
            r#""a\"b\\c\b\f\n\r\t\u0001\u001fé/""#
        );
    }

    fn shown(exact: &str) -> String {
        display_arguments(exact).display
    }

    #[test]
    fn secrets_are_hidden_in_the_display_form() {
        assert_eq!(shown(r"/S /D=C:\X"), r"/S /D=C:\X");
        assert_eq!(shown("PASSWORD=hunter2 /qn"), "PASSWORD=**** /qn");
        assert_eq!(shown("/password:hunter2"), "/password:****");
        assert_eq!(shown("--password hunter2 --port 80"), "--password **** --port 80");
        assert_eq!(shown("-pwd=x"), "-pwd=****");
        assert_eq!(shown(r#"DBPASSWORD="a b" X=1"#), "DBPASSWORD=**** X=1");
        assert_eq!(
            shown("/apikey:abc /API_KEY=d --Credential e"),
            "/apikey:**** /API_KEY=**** --Credential ****"
        );
        assert_eq!(
            shown("--client-secret s -AccessToken t passwd:u"),
            "--client-secret **** -AccessToken **** passwd:****"
        );
    }

    #[test]
    fn short_and_common_switches_are_shown() {
        for exact in [
            "/p:x",
            "-p 8080",
            "KEY=1",
            "/key abc",
            "-pin 1234",
            "/pass x",
            "LICENSE=ABC-123",
            "--k v",
        ] {
            let d = display_arguments(exact);
            assert_eq!(d.display, exact);
            assert_eq!(d.redacted, 0, "{exact}");
        }
    }

    #[test]
    fn the_display_says_how_many_values_were_hidden() {
        let d = display_arguments("/S PASSWORD=a --token b /secret:c X=1");
        assert_eq!(d.display, "/S PASSWORD=**** --token **** /secret:**** X=1");
        assert_eq!(d.redacted, 3);
        assert!(!d.truncated);
        assert_eq!(display_arguments("").redacted, 0);
        // A secret switch at the end hides nothing and counts nothing.
        assert_eq!(display_arguments("--password").redacted, 0);
    }

    #[test]
    fn long_arguments_are_cut_with_a_visible_marker() {
        let exact = format!("/S {}", "a".repeat(DISPLAY_MAX_CHARS + 100));
        let d = display_arguments(&exact);
        assert!(d.truncated);
        let hidden = exact.chars().count() - DISPLAY_MAX_CHARS;
        assert!(d.display.ends_with(&format!(" ... {hidden} more characters not shown")));
        assert!(d.display.starts_with("/S aaa"));
        // Exactly at the cap: shown whole.
        let fits = "b".repeat(DISPLAY_MAX_CHARS);
        let d = display_arguments(&fits);
        assert!(!d.truncated);
        assert_eq!(d.display, fits);
        // Counted in characters, not bytes.
        let d = display_arguments(&"\u{e9}".repeat(DISPLAY_MAX_CHARS + 1));
        assert!(d.truncated && d.display.ends_with(" ... 1 more characters not shown"));
        // A secret beyond the cut is still counted.
        let d = display_arguments(&format!("{} PASSWORD=x", "c".repeat(DISPLAY_MAX_CHARS)));
        assert!(d.truncated);
        assert_eq!(d.redacted, 1);
    }

    #[test]
    fn msi_arguments_allow_only_ui_switches_and_public_properties() {
        assert_eq!(
            msi_arguments("/qn ALLUSERS=1 INSTALLDIR=\"C:\\Program Files\\X\"")
                .unwrap()
                .len(),
            3
        );
        assert!(msi_arguments("").unwrap().is_empty());
        for bad in [
            "/x",
            "/a",
            "/l*v C:\\Windows\\x.log",
            "TRANSFORMS=evil.mst",
            "PATCH=x.msp",
            "lowercase=1",
            "INSTALLDIR=\\\\server\\share",
            "A=\"x\"y\"",
            "/p x.msp",
        ] {
            assert!(msi_arguments(bad).is_err(), "{bad}");
        }
    }
}
