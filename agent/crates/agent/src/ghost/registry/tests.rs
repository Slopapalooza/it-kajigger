//! The registry panel's rules, against the in-memory registry.

use kajigger_common::protocol::GhostStatus;

use super::memory::Memory;
use super::*;

const WINLOGON: &str = r"REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const CONTOSO: &str = r"REGISTRY\MACHINE\SOFTWARE\Contoso";
const USER_SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

fn dword(n: u32) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

fn registry() -> Memory {
    let m = Memory::new();
    m.key(r"REGISTRY\MACHINE\SAM\SAM\Domains\Account\Users");
    m.set(r"REGISTRY\MACHINE\SAM\SAM\Domains\Account\Users\000001F4", "V", REG_BINARY, &[1, 2, 3]);
    m.set(r"REGISTRY\MACHINE\SECURITY\Policy\Secrets\DefaultPassword\CurrVal", "", REG_NONE, b"hunter2");
    m.set(WINLOGON, "DefaultUserName", REG_SZ, &encode_text("frontdesk"));
    m.set(WINLOGON, "DefaultPassword", REG_SZ, &encode_text("Spring2026!"));
    m.set(WINLOGON, "AutoAdminLogon", REG_SZ, &encode_text("1"));
    m.set(WINLOGON, "PasswordExpiryWarning", REG_DWORD, &dword(5));
    m.set(CONTOSO, "", REG_SZ, &encode_text("Contoso line of business"));
    m.set(CONTOSO, "Server", REG_SZ, &encode_text("app01.contoso.local"));
    m.set(CONTOSO, "Port", REG_DWORD, &dword(8443));
    m.set(CONTOSO, "Seats", REG_QWORD, &u64::MAX.to_le_bytes());
    m.set(CONTOSO, "Paths", REG_MULTI_SZ, &encode_lines(&["C:\\Contoso".into(), "D:\\Shared".into()]));
    m.set(CONTOSO, "Blob", REG_BINARY, &vec![0xab; SHOW_BYTES + 10]);
    m.set(&format!(r"{CONTOSO}\Modules\Billing"), "Enabled", REG_DWORD, &dword(1));
    m.set(&format!(r"{CONTOSO}\Modules\Billing"), "DbPassword", REG_SZ, &encode_text("s3cret"));
    m.set(&format!(r"{CONTOSO}\Modules\Reports"), "Folder", REG_EXPAND_SZ, &encode_text("%ProgramData%\\Contoso"));
    m.set(r"REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Contoso", "Server", REG_SZ, &encode_text("legacy01"));
    m.set(
        r"REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\ITKJEndpointAgent",
        "Start",
        REG_DWORD,
        &dword(2),
    );
    m.set(r"REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Spooler", "Start", REG_DWORD, &dword(2));
    m.key(r"REGISTRY\MACHINE\SYSTEM\CurrentControlSet");
    m.link(r"REGISTRY\MACHINE\SYSTEM\CurrentControlSet", r"REGISTRY\MACHINE\SYSTEM\ControlSet001");
    m.deny(r"REGISTRY\MACHINE\SOFTWARE\Locked");
    m.set(&format!(r"REGISTRY\USER\{USER_SID}\Software\Microsoft\Office"), "Theme", REG_DWORD, &dword(3));
    m.key(&format!(r"REGISTRY\USER\{USER_SID}_Classes"));
    m.key(r"REGISTRY\USER\S-1-5-18");
    m.key(r"REGISTRY\USER\.DEFAULT");
    Memory {
        users: vec![
            (USER_SID.into(), r"CONTOSO\tross".into()),
            ("S-1-5-18".into(), r"NT AUTHORITY\SYSTEM".into()),
        ],
        signed_in: vec![USER_SID.into()],
        ..m
    }
}

/// Searches share the device-wide cap of two at once: tests that search take turns.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn call(op: &str, params: Value, expect: Value) -> GhostCall {
    GhostCall {
        request_id: "r-1".into(),
        workspace_id: 7,
        generation: 1,
        operation: op.into(),
        op_id: Some("op-1".into()),
        check_only: false,
        params,
        expect,
    }
}

fn listing(h: &Memory, root: &str, path: &str) -> Outcome {
    list(h, &json!({ "root": root, "path": path }))
}

fn value_of<'a>(o: &'a Outcome, name: &str) -> &'a Value {
    o.result["values"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("{name} is listed"))
}

/// Runs the change an answer says undoes it.
fn run_undo(h: &Memory, o: &Outcome) -> Outcome {
    let u = &o.result["undo"];
    let c = call(u["operation"].as_str().unwrap(), u["params"].clone(), u["expect"].clone());
    match u["operation"].as_str().unwrap() {
        "registry.set_value" => set_value(h, &c),
        "registry.delete_value" => delete_value(h, &c),
        "registry.rename_value" => rename_value(h, &c),
        "registry.delete_key" => delete_key(h, &c),
        "registry.restore_key" => restore_key(h, &c),
        other => panic!("{other}"),
    }
}

// ---------------------------------------------------------------- SAM and SECURITY

#[test]
fn sam_and_security_are_refused_by_name() {
    let _one = serial();
    let h = registry();
    for path in ["SAM", r"SAM\SAM\Domains\Account\Users", "Security", r"SECURITY\Policy\Secrets", r"\sam\"] {
        let o = listing(&h, "HKLM", path);
        assert_eq!(o.status, GhostStatus::Refused, "{path}");
        assert!(o.error.unwrap().contains("password hashes"));
        let s = search(&h, 7, &json!({ "root": "HKLM", "path": path, "query": "a", "search_id": "s1" }));
        assert_eq!(s.status, GhostStatus::Refused, "{path}");
    }
    // Other roots may have keys of that name: only HKLM's are the secret hives.
    assert!(!blocked_by_name(Root::Hku, "SAM"));
    assert!(!blocked_by_name(Root::Hklm, r"SOFTWARE\SAM"));
    // The root lists them, marked, without opening them.
    let root = listing(&h, "HKLM", "");
    let blocked: Vec<&str> = root.result["subkeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["blocked"] == true)
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(blocked, ["SAM", "SECURITY"]);
}

#[test]
fn a_link_into_sam_is_refused_by_where_it_really_leads() {
    let _one = serial();
    let h = registry();
    h.key(r"REGISTRY\MACHINE\SOFTWARE\Shortcut");
    h.link(r"REGISTRY\MACHINE\SOFTWARE\Shortcut", r"REGISTRY\MACHINE\SAM\SAM");
    let o = listing(&h, "HKLM", r"SOFTWARE\Shortcut");
    assert_eq!(o.status, GhostStatus::Refused);
    let o = listing(&h, "HKLM", r"SOFTWARE\Shortcut\Domains");
    assert_eq!(o.status, GhostStatus::Refused);
    // A search never follows the link, so it never reaches the hive.
    let s = search(&h, 7, &json!({ "root": "HKLM", "path": "SOFTWARE", "query": "Domains", "search_id": "s2" }));
    assert_eq!(s.status, GhostStatus::Ok);
    assert_eq!(s.result["matches"].as_array().unwrap().len(), 0, "{}", s.result);
    // Changes through it are refused too.
    let set = set_value(
        &h,
        &call(
            "registry.set_value",
            json!({ "root": "HKLM", "path": r"SOFTWARE\Shortcut", "name": "x", "type": "REG_DWORD", "data": 1 }),
            json!({ "exists": false }),
        ),
    );
    assert_eq!(set.status, GhostStatus::Refused);
    assert!(blocked_real(r"\REGISTRY\MACHINE\SECURITY"));
    assert!(blocked_real(r"\registry\machine\sam\SAM"));
    assert!(!blocked_real(r"\REGISTRY\MACHINE\SAMPLE"));
}

#[test]
fn a_search_from_the_root_skips_the_secret_hives() {
    let _one = serial();
    let h = registry();
    let s = search(&h, 7, &json!({ "root": "HKLM", "query": "Users", "search_id": "s3" }));
    assert_eq!(s.status, GhostStatus::Ok);
    let paths: Vec<&str> = s.result["matches"].as_array().unwrap().iter().map(|m| m["path"].as_str().unwrap()).collect();
    assert!(paths.iter().all(|p| !p.to_ascii_uppercase().starts_with("SAM")), "{paths:?}");
    let s = search(&h, 7, &json!({ "root": "HKLM", "query": "hunter2", "search_id": "s4" }));
    assert_eq!(s.result["matches"].as_array().unwrap().len(), 0);
}

// ---------------------------------------------------------------- masking

#[test]
fn secrets_are_masked_and_numbers_are_not() {
    assert!(is_secret("Winlogon", "DefaultPassword", REG_SZ));
    assert!(is_secret("Winlogon", "AltDefaultPassword", REG_SZ));
    assert!(is_secret("Billing", "DbPassword", REG_BINARY));
    assert!(is_secret("Password", "", REG_SZ));
    assert!(is_secret("x", "ClientSecret", REG_EXPAND_SZ));
    assert!(!is_secret("Winlogon", "PasswordExpiryWarning", REG_DWORD));
    assert!(!is_secret("Winlogon", "DefaultUserName", REG_SZ));

    let h = registry();
    let o = listing(&h, "HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
    let pw = value_of(&o, "DefaultPassword");
    assert_eq!(pw["masked"], true);
    assert_eq!(pw["data"], Value::Null);
    assert!(pw["fingerprint"].as_str().unwrap().starts_with("k1:"));
    assert!(!o.result.to_string().contains("Spring2026"), "the secret is never sent");
    let warn = value_of(&o, "PasswordExpiryWarning");
    assert_eq!(warn["data"], 5);
    assert!(warn.get("masked").is_none());
    assert_eq!(value_of(&o, "DefaultUserName")["data"], "frontdesk");

    let full = read_value(&h, &json!({ "root": "HKLM", "path": r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "name": "DefaultPassword" }));
    assert_eq!(full.result["masked"], true);
    assert!(!full.result.to_string().contains("Spring2026"));
}

#[test]
fn masked_data_is_never_searched_or_written() {
    let _one = serial();
    let h = registry();
    let found = |q: &str| {
        let s = search(&h, 7, &json!({ "root": "HKLM", "path": "SOFTWARE", "query": q, "search_id": "s5" }));
        s.result["matches"].as_array().unwrap().clone()
    };
    // Guessing the secret through a data search finds nothing; its name is found.
    assert!(found("Spring2026").is_empty());
    assert!(found("s3cret").is_empty());
    let by_name = found("DefaultPassword");
    assert_eq!(by_name.len(), 1);
    assert_eq!(by_name[0]["kind"], "value");
    assert!(by_name[0].get("data").is_none());

    let winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let listed = listing(&h, "HKLM", winlogon);
    let fp = value_of(&listed, "DefaultPassword")["fingerprint"].clone();
    // Not overwritten, not renamed, and no new secret is written.
    let o = set_value(&h, &call("registry.set_value", json!({ "root": "HKLM", "path": winlogon, "name": "DefaultPassword", "type": "REG_SZ", "data": "x" }), json!({ "exists": true, "fingerprint": fp })));
    assert_eq!(o.status, GhostStatus::Refused);
    let o = set_value(&h, &call("registry.set_value", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "ApiSecret", "type": "REG_SZ", "data": "x" }), json!({ "exists": false })));
    assert_eq!(o.status, GhostStatus::Refused);
    let o = rename_value(&h, &call("registry.rename_value", json!({ "root": "HKLM", "path": winlogon, "name": "DefaultPassword", "new_name": "Visible" }), json!({ "exists": true, "fingerprint": fp })));
    assert_eq!(o.status, GhostStatus::Refused);
    assert_eq!(text_of(&h.get(WINLOGON, "DefaultPassword").unwrap().data), "Spring2026!");

    // An unkeyed hash of a guess is not accepted as the fingerprint of a masked value.
    let guess = fingerprint(&RawValue { name: "DefaultPassword".into(), ty: REG_SZ, data: encode_text("Spring2026!") }, false);
    let o = delete_value(&h, &call("registry.delete_value", json!({ "root": "HKLM", "path": winlogon, "name": "DefaultPassword" }), json!({ "exists": true, "fingerprint": guess })));
    assert_eq!(o.status, GhostStatus::Stale);
    assert!(!o.result.to_string().contains("Spring2026"));

    // It can be deleted (removing a stored sign-in password is a fix), and that cannot be undone from Ghost Shell.
    let o = delete_value(&h, &call("registry.delete_value", json!({ "root": "HKLM", "path": winlogon, "name": "DefaultPassword" }), json!({ "exists": true, "fingerprint": fp })));
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert_eq!(o.result["undo"], Value::Null);
    let reg = o.result["reg"].as_str().unwrap();
    assert!(reg.contains("held a secret") && !reg.contains("Spring2026"), "{reg}");
    assert!(h.get(WINLOGON, "DefaultPassword").is_none());
}

#[test]
fn deleting_a_key_never_exports_its_secrets() {
    let h = registry();
    let path = r"SOFTWARE\Contoso\Modules\Billing";
    let o = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKLM", "path": path }), json!({ "subkeys": 0, "values": 2 })));
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert_eq!(o.result["masked_not_exported"], 1);
    assert!(!o.result.to_string().contains(&hex(&encode_text("s3cret"))));
    // The undo puts back what was exported: the key without the secret.
    let u = run_undo(&h, &o);
    assert_eq!(u.status, GhostStatus::Ok, "{u:?}");
    assert!(h.get(&format!(r"{CONTOSO}\Modules\Billing"), "Enabled").is_some());
    assert!(h.get(&format!(r"{CONTOSO}\Modules\Billing"), "DbPassword").is_none());
}

// ---------------------------------------------------------------- reading

#[test]
fn values_show_their_types() {
    let h = registry();
    let o = listing(&h, "HKLM", r"SOFTWARE\Contoso");
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    let names: Vec<&str> = o.result["values"].as_array().unwrap().iter().map(|v| v["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["", "Blob", "Paths", "Port", "Seats", "Server"], "the default value first, then by name");
    let port = value_of(&o, "Port");
    assert_eq!((port["type"].as_str(), port["format"].as_str(), &port["data"]), (Some("REG_DWORD"), Some("dword"), &json!(8443)));
    let seats = value_of(&o, "Seats");
    assert_eq!(seats["format"], "qword");
    assert_eq!(seats["data"], "18446744073709551615", "a QWORD is a decimal string: it may not fit a JSON number");
    assert_eq!(value_of(&o, "Paths")["data"], json!(["C:\\Contoso", "D:\\Shared"]));
    let blob = value_of(&o, "Blob");
    assert_eq!(blob["format"], "hex");
    assert_eq!(blob["size"], SHOW_BYTES + 10);
    assert_eq!(blob["truncated"], true);
    assert_eq!(blob["data"].as_str().unwrap().len(), SHOW_BYTES * 2);
    assert_eq!(o.result["key"]["values"], 6);
    assert_eq!(o.result["subkeys"][0]["name"], "Modules");
    assert_eq!(o.result["subkeys"][0]["subkeys"], 2);
    assert_eq!(o.result["real"], r"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso");
    let expand = listing(&h, "HKLM", r"SOFTWARE\Contoso\Modules\Reports");
    assert_eq!(value_of(&expand, "Folder")["type"], "REG_EXPAND_SZ");
    assert_eq!(value_of(&expand, "Folder")["data"], "%ProgramData%\\Contoso");
}

#[test]
fn keys_the_agent_cannot_open_say_access_denied() {
    let _one = serial();
    let h = registry();
    let soft = listing(&h, "HKLM", "SOFTWARE");
    let locked = soft.result["subkeys"].as_array().unwrap().iter().find(|s| s["name"] == "Locked").unwrap();
    assert_eq!(locked["denied"], true);
    let o = listing(&h, "HKLM", r"SOFTWARE\Locked");
    assert_eq!(o.status, GhostStatus::Ok);
    assert_eq!(o.result["denied"], true);
    let gone = listing(&h, "HKLM", r"SOFTWARE\Nothing");
    assert_eq!(gone.result["exists"], false);
    let s = search(&h, 7, &json!({ "root": "HKLM", "path": "SOFTWARE", "query": "zzz", "search_id": "s6" }));
    assert_eq!(s.result["denied"], 1);
}

#[test]
fn hku_names_loaded_profiles_and_the_signed_in_user() {
    let h = registry();
    let o = listing(&h, "HKU", "");
    let subkeys = o.result["subkeys"].as_array().unwrap();
    let find = |n: &str| subkeys.iter().find(|s| s["name"] == n).unwrap();
    let user = find(USER_SID);
    assert_eq!(user["user"], r"CONTOSO\tross");
    assert_eq!(user["signed_in"], true);
    let classes = find(&format!("{USER_SID}_Classes"));
    assert_eq!(classes["classes"], true);
    assert_eq!(classes["user"], r"CONTOSO\tross");
    assert!(find("S-1-5-18").get("signed_in").is_none());
    assert!(find(".DEFAULT").get("user").is_none());
}

#[test]
fn the_32_bit_view_reads_wow6432node() {
    let h = registry();
    let o = list(&h, &json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "view": "32" }));
    assert_eq!(value_of(&o, "Server")["data"], "legacy01");
    assert_eq!(o.result["real"], r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Contoso");
    assert_eq!(list(&h, &json!({ "root": "HKLM", "view": "16" })).status, GhostStatus::Failed);
}

#[test]
fn subkeys_come_in_pages() {
    let h = registry();
    for i in 0..30 {
        h.key(&format!(r"REGISTRY\MACHINE\SOFTWARE\Many\Key{i:03}"));
    }
    let o = list(&h, &json!({ "root": "HKLM", "path": r"SOFTWARE\Many", "limit": 10, "offset": 20 }));
    assert_eq!(o.result["subkeys_total"], 30);
    assert_eq!(o.result["subkeys"][0]["name"], "Key020");
    assert_eq!(o.result["more"], false);
    let o = list(&h, &json!({ "root": "HKLM", "path": r"SOFTWARE\Many", "limit": 10 }));
    assert_eq!(o.result["more"], true);
}

#[test]
fn links_are_marked_and_followed_when_opened() {
    let h = registry();
    let sys = listing(&h, "HKLM", "SYSTEM");
    let ccs = sys.result["subkeys"].as_array().unwrap().iter().find(|s| s["name"] == "CurrentControlSet").unwrap();
    assert_eq!(ccs["link"], true);
    let o = listing(&h, "HKLM", r"SYSTEM\CurrentControlSet\Services\Spooler");
    assert_eq!(o.result["real"], r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\Spooler");
}

// ---------------------------------------------------------------- search

#[test]
fn search_finds_keys_value_names_and_data() {
    let _one = serial();
    let h = registry();
    let s = search(&h, 7, &json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "query": "billing", "search_id": "a1" }));
    let m = s.result["matches"].as_array().unwrap();
    assert_eq!(m.len(), 1);
    assert_eq!((m[0]["path"].as_str(), m[0]["kind"].as_str()), (Some(r"SOFTWARE\Contoso\Modules\Billing"), Some("key")));
    let s = search(&h, 7, &json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "query": "APP01", "search_id": "a2" }));
    let m = s.result["matches"].as_array().unwrap();
    assert_eq!((m[0]["kind"].as_str(), m[0]["value"].as_str(), m[0]["data"].as_str()), (Some("data"), Some("Server"), Some("app01.contoso.local")));
    // Numbers are found in decimal and in hex.
    for q in ["8443", "0x000020fb"] {
        let s = search(&h, 7, &json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "query": q, "search_id": "a3" }));
        assert_eq!(s.result["matches"][0]["value"], "Port", "{q}");
    }
    // Only what was asked for.
    let s = search(&h, 7, &json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "query": "app01", "data": false, "search_id": "a4" }));
    assert!(s.result["matches"].as_array().unwrap().is_empty());
    let s = search(&h, 7, &json!({ "root": "HKLM", "query": "x", "keys": false, "values": false, "data": false, "search_id": "a5" }));
    assert_eq!(s.status, GhostStatus::Failed);
    let s = search(&h, 7, &json!({ "root": "HKLM", "query": "  ", "search_id": "a6" }));
    assert_eq!(s.status, GhostStatus::Failed);
    let s = search(&h, 7, &json!({ "root": "HKLM", "query": "x", "search_id": "bad id!" }));
    assert_eq!(s.status, GhostStatus::Failed);
}

#[test]
fn search_stops_at_its_result_limit() {
    let _one = serial();
    let h = registry();
    for i in 0..50 {
        h.key(&format!(r"REGISTRY\MACHINE\SOFTWARE\Many\Match{i:03}"));
    }
    let s = search(&h, 7, &json!({ "root": "HKLM", "path": "SOFTWARE", "query": "match", "max_results": 10, "search_id": "b1" }));
    assert_eq!(s.result["matches"].as_array().unwrap().len(), 10);
    assert_eq!(s.result["stopped"], "limit");
    let s = search(&h, 7, &json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "query": "contoso", "search_id": "b2" }));
    assert_eq!(s.result["stopped"], Value::Null);
}

#[test]
fn searches_are_canceled_by_their_workspace_only_and_capped() {
    let _one = serial();
    let a = Running::begin(41, "c1").unwrap();
    assert!(Running::begin(41, "c1").is_err(), "the same id twice");
    let b = Running::begin(42, "c1").unwrap();
    assert!(Running::begin(43, "c2").err().unwrap().contains("two registry searches"));
    // Another workspace cannot cancel it.
    assert_eq!(cancel_search(99, &json!({ "search_id": "c1" })).result["canceled"], false);
    assert!(!a.canceled() && !b.canceled());
    assert_eq!(cancel_search(41, &json!({ "search_id": "c1" })).result["canceled"], true);
    assert!(a.canceled() && !b.canceled());
    drop(a);
    drop(b);
    assert_eq!(cancel_search(41, &json!({ "search_id": "c1" })).result["canceled"], false, "finished searches are gone");
}

/// A registry that cancels the search the first time the walk opens a subkey.
struct CancelsOnFirstStep<'a>(&'a Memory, i64, &'static str);

impl Hive for CancelsOnFirstStep<'_> {
    type Key = <Memory as Hive>::Key;
    fn open(&self, root: Root, view: View, path: &str, access: Access) -> Result<Self::Key, RegError> {
        self.0.open(root, view, path, access)
    }
    fn open_child(&self, parent: &Self::Key, name: &str, access: Access) -> Result<Self::Key, RegError> {
        cancel_search(self.1, &json!({ "search_id": self.2 }));
        self.0.open_child(parent, name, access)
    }
    fn real_path(&self, key: &Self::Key) -> Result<String, RegError> {
        self.0.real_path(key)
    }
    fn info(&self, key: &Self::Key) -> Result<KeyInfo, RegError> {
        self.0.info(key)
    }
    fn subkey_names(&self, key: &Self::Key) -> Result<Vec<String>, RegError> {
        self.0.subkey_names(key)
    }
    fn values(&self, key: &Self::Key) -> Result<Vec<RawValue>, RegError> {
        self.0.values(key)
    }
    fn value(&self, key: &Self::Key, name: &str) -> Result<Option<RawValue>, RegError> {
        self.0.value(key, name)
    }
    fn is_link(&self, key: &Self::Key) -> bool {
        self.0.is_link(key)
    }
    fn set_value(&self, key: &Self::Key, name: &str, ty: u32, data: &[u8]) -> Result<(), RegError> {
        self.0.set_value(key, name, ty, data)
    }
    fn delete_value(&self, key: &Self::Key, name: &str) -> Result<(), RegError> {
        self.0.delete_value(key, name)
    }
    fn create_child(&self, parent: &Self::Key, name: &str) -> Result<bool, RegError> {
        self.0.create_child(parent, name)
    }
    fn delete_tree(&self, parent: &Self::Key, name: &str) -> Result<(), RegError> {
        self.0.delete_tree(parent, name)
    }
    fn account_name(&self, sid: &str) -> Option<String> {
        self.0.account_name(sid)
    }
    fn signed_in_sids(&self) -> Vec<String> {
        self.0.signed_in_sids()
    }
}

#[test]
fn a_canceled_search_answers_with_what_it_found() {
    let _one = serial();
    let h = registry();
    let s = search(
        &CancelsOnFirstStep(&h, 55, "d1"),
        55,
        &json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "query": "contoso", "search_id": "d1" }),
    );
    assert_eq!(s.status, GhostStatus::Ok);
    assert_eq!(s.result["stopped"], "canceled");
    // The values of the starting key were searched before the walk was stopped.
    assert_eq!(s.result["matches"][0]["value"], "");
    assert_eq!(s.result["keys_scanned"], 2);
}

// ---------------------------------------------------------------- expected values

#[test]
fn every_value_change_needs_what_it_expects_to_replace() {
    let h = registry();
    let p = json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Port", "type": "REG_DWORD", "data": 443 });
    let o = set_value(&h, &call("registry.set_value", p.clone(), Value::Null));
    assert_eq!(o.status, GhostStatus::Refused);
    let o = set_value(&h, &call("registry.set_value", p.clone(), json!({ "exists": true })));
    assert_eq!(o.status, GhostStatus::Refused, "an existing value needs its fingerprint");
    let o = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso" }), json!({})));
    assert_eq!(o.status, GhostStatus::Refused);
    let o = create_key(&h, &call("registry.create_key", json!({ "root": "HKLM", "path": "SOFTWARE", "name": "New" }), json!({})));
    assert_eq!(o.status, GhostStatus::Refused);
    assert_eq!(h.get(CONTOSO, "Port").unwrap().data, dword(8443));
}

#[test]
fn a_value_that_moved_on_is_not_changed() {
    let h = registry();
    let listed = listing(&h, "HKLM", r"SOFTWARE\Contoso");
    let seen = value_of(&listed, "Port").clone();
    // Someone else changes it after the technician looked.
    h.set(CONTOSO, "Port", REG_DWORD, &dword(9000));
    let p = json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Port", "type": "REG_DWORD", "data": "0x1bb" });
    let expect = json!({ "exists": true, "type": "REG_DWORD", "fingerprint": seen["fingerprint"] });
    let o = set_value(&h, &call("registry.set_value", p.clone(), expect));
    assert_eq!(o.status, GhostStatus::Stale);
    assert_eq!(o.result["actual"]["data"], 9000, "the answer shows what it is now");
    assert_eq!(h.get(CONTOSO, "Port").unwrap().data, dword(9000), "nothing changed");
    // A value expected to be new that exists by now.
    let o = set_value(&h, &call("registry.set_value", p.clone(), json!({ "exists": false })));
    assert_eq!(o.status, GhostStatus::Stale);
    // A value that went away.
    let o = delete_value(&h, &call("registry.delete_value", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Gone" }), json!({ "exists": true, "fingerprint": "s1:00" })));
    assert_eq!((o.status, &o.result["actual"]["exists"]), (GhostStatus::Stale, &json!(false)));
    // The type is part of what was seen.
    let fresh = value_of(&listing(&h, "HKLM", r"SOFTWARE\Contoso"), "Port").clone();
    let o = set_value(&h, &call("registry.set_value", p.clone(), json!({ "exists": true, "type": "REG_SZ", "fingerprint": fresh["fingerprint"] })));
    assert_eq!(o.status, GhostStatus::Stale);
    // With what is there now, it goes through.
    let o = set_value(&h, &call("registry.set_value", p, json!({ "exists": true, "type": "REG_DWORD", "fingerprint": fresh["fingerprint"] })));
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert_eq!(h.get(CONTOSO, "Port").unwrap().data, dword(443));
}

#[test]
fn a_key_that_changed_is_not_deleted() {
    let h = registry();
    let o = listing(&h, "HKLM", r"SOFTWARE\Contoso\Modules");
    let k = &o.result["key"];
    h.key(&format!(r"{CONTOSO}\Modules\Payroll"));
    let expect = json!({ "subkeys": k["subkeys"], "values": k["values"], "stamp": k["stamp"] });
    let d = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso\Modules" }), expect));
    assert_eq!(d.status, GhostStatus::Stale);
    assert_eq!(d.result["actual"]["subkeys"], 3);
    assert!(h.exists(&format!(r"{CONTOSO}\Modules\Billing")));
    let c = create_key(&h, &call("registry.create_key", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso\Modules", "name": "PAYROLL" }), json!({ "exists": false })));
    assert_eq!(c.status, GhostStatus::Stale, "names ignore case");
}

#[test]
fn values_are_written_in_the_form_their_type_takes() {
    assert_eq!(encode(REG_DWORD, &json!(1), None).unwrap(), dword(1));
    assert_eq!(encode(REG_DWORD, &json!("0xFFFFFFFF"), None).unwrap(), dword(u32::MAX));
    assert!(encode(REG_DWORD, &json!(u64::from(u32::MAX) + 1), None).is_err());
    assert!(encode(REG_DWORD, &json!(-1), None).is_err());
    assert_eq!(encode(REG_QWORD, &json!("18446744073709551615"), None).unwrap(), u64::MAX.to_le_bytes());
    assert_eq!(encode(REG_SZ, &json!("hi"), None).unwrap(), [b'h', 0, b'i', 0, 0, 0]);
    assert!(encode(REG_SZ, &json!(5), None).is_err());
    assert_eq!(lines_of(&encode(REG_MULTI_SZ, &json!(["a", "b"]), None).unwrap()), ["a", "b"]);
    assert!(encode(REG_MULTI_SZ, &json!(["a", ""]), None).is_err());
    assert_eq!(lines_of(&encode_lines(&[])), Vec::<String>::new());
    assert_eq!(encode(REG_BINARY, &json!("01 0A,ff"), None).unwrap(), [1, 10, 255]);
    assert!(encode(REG_BINARY, &json!("abc"), None).is_err());
    assert!(encode(REG_BINARY, &json!("zz"), None).is_err());
    // `hex` is the exact bytes, for any type (how undo puts a value back).
    assert_eq!(encode(REG_SZ, &Value::Null, Some("6869")).unwrap(), b"hi");
    assert_eq!(parse_type("reg_expand_sz"), Some(REG_EXPAND_SZ));
    assert_eq!(parse_type("0xffff0011"), Some(0xffff_0011));
    assert_eq!(type_name(0xffff_0011), "0xffff0011");
    assert_eq!(parse_type("REG_TEXT"), None);
}

#[test]
fn names_and_paths_are_checked() {
    assert_eq!(clean_path(r"\SOFTWARE\Contoso\").unwrap(), r"SOFTWARE\Contoso");
    assert!(clean_path(r"SOFTWARE\\Contoso").is_err());
    assert!(clean_path(&"k".repeat(256)).is_err());
    assert!(clean_path("a\0b").is_err());
    let h = registry();
    let o = create_key(&h, &call("registry.create_key", json!({ "root": "HKLM", "path": "SOFTWARE", "name": r"a\b" }), json!({ "exists": false })));
    assert_eq!(o.status, GhostStatus::Failed);
    let o = listing(&h, "HKCU", "");
    assert_eq!(o.status, GhostStatus::Failed, "HKCU would be SYSTEM's own: users are under HKU");
}

// ---------------------------------------------------------------- refusals

#[test]
fn the_agents_own_service_hive_tops_and_links_are_not_changed() {
    let h = registry();
    let svc = r"SYSTEM\CurrentControlSet\Services\ITKJEndpointAgent";
    let listed = listing(&h, "HKLM", svc);
    let fp = value_of(&listed, "Start")["fingerprint"].clone();
    let o = set_value(&h, &call("registry.set_value", json!({ "root": "HKLM", "path": svc, "name": "Start", "type": "REG_DWORD", "data": 4 }), json!({ "exists": true, "fingerprint": fp })));
    assert_eq!(o.status, GhostStatus::Refused);
    let o = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKLM", "path": r"SYSTEM\ControlSet001\Services" }), json!({ "subkeys": 2, "values": 0 })));
    assert_eq!(o.status, GhostStatus::Refused, "{o:?}");
    let o = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKLM", "path": "SOFTWARE" }), json!({ "subkeys": 5, "values": 0 })));
    assert_eq!(o.status, GhostStatus::Refused);
    let o = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKU", "path": USER_SID }), json!({ "subkeys": 1, "values": 0 })));
    assert_eq!(o.status, GhostStatus::Refused);
    let o = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKLM", "path": r"SYSTEM\CurrentControlSet" }), json!({ "subkeys": 0, "values": 0 })));
    assert_eq!(o.status, GhostStatus::Refused);
    assert!(o.error.unwrap().contains("link"));
    // Other services are ordinary keys.
    assert!(!touches_agent_service(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Spooler", true));
    assert!(touches_agent_service(r"\REGISTRY\MACHINE\SYSTEM\ControlSet002\Services\kajiggeragent\Parameters", false));
    assert!(!touches_agent_service(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services", false));
    assert!(touches_agent_service(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services", true));
}

#[test]
fn a_tree_with_a_link_or_an_unreadable_key_is_not_deleted() {
    let h = registry();
    h.key(&format!(r"{CONTOSO}\Modules\Billing\Archive"));
    h.link(&format!(r"{CONTOSO}\Modules\Billing\Archive"), r"REGISTRY\MACHINE\SOFTWARE\Microsoft");
    let o = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso\Modules" }), json!({ "subkeys": 2, "values": 0 })));
    assert_eq!(o.status, GhostStatus::Refused);
    assert!(h.exists(&format!(r"{CONTOSO}\Modules")));
    let h = registry();
    h.deny(&format!(r"{CONTOSO}\Modules\Reports"));
    let o = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso\Modules" }), json!({ "subkeys": 2, "values": 0 })));
    assert_eq!(o.status, GhostStatus::Failed);
    assert!(o.error.unwrap().contains("cannot be exported"));
    assert!(h.exists(&format!(r"{CONTOSO}\Modules\Billing")));
}

#[test]
fn a_change_too_large_to_export_is_not_made() {
    let h = registry();
    h.set(CONTOSO, "Huge", REG_BINARY, &vec![1; MAX_EXPORT_BYTES + 1]);
    let fp = value_of(&listing(&h, "HKLM", r"SOFTWARE\Contoso"), "Huge")["fingerprint"].clone();
    let o = delete_value(&h, &call("registry.delete_value", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Huge" }), json!({ "exists": true, "fingerprint": fp })));
    assert_eq!(o.status, GhostStatus::Failed);
    assert!(h.get(CONTOSO, "Huge").is_some());
}

#[test]
fn windows_refusing_a_write_is_a_failure() {
    let mut h = registry();
    h.read_only.push(r"REGISTRY\MACHINE\SOFTWARE\CONTOSO".into());
    let o = set_value(&h, &call("registry.set_value", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "New", "type": "REG_SZ", "data": "x" }), json!({ "exists": false })));
    assert_eq!(o.status, GhostStatus::Failed);
    assert!(o.error.unwrap().contains("access denied"));
}

// ---------------------------------------------------------------- export and undo

#[test]
fn setting_a_value_exports_the_old_one_and_can_be_undone() {
    let h = registry();
    let listed = listing(&h, "HKLM", r"SOFTWARE\Contoso");
    let seen = value_of(&listed, "Server");
    let o = set_value(
        &h,
        &call(
            "registry.set_value",
            json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Server", "type": "REG_SZ", "data": "app02.contoso.local" }),
            json!({ "exists": true, "type": "REG_SZ", "fingerprint": seen["fingerprint"] }),
        ),
    );
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert_eq!(o.result["before"]["data"], "app01.contoso.local");
    assert_eq!(o.result["after"]["data"], "app02.contoso.local");
    assert_eq!(o.result["key"], r"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso");
    let reg = o.result["reg"].as_str().unwrap();
    assert!(reg.starts_with("Windows Registry Editor Version 5.00\r\n"), "{reg}");
    assert!(reg.contains("[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso]\r\n\"Server\"=\"app01.contoso.local\"\r\n"), "{reg}");
    // The undo expects the value it wrote, and puts the old one back.
    let u = run_undo(&h, &o);
    assert_eq!(u.status, GhostStatus::Ok, "{u:?}");
    assert_eq!(text_of(&h.get(CONTOSO, "Server").unwrap().data), "app01.contoso.local");
    // Undone twice: the value is no longer the one the undo replaces.
    assert_eq!(run_undo(&h, &o).status, GhostStatus::Stale);
}

#[test]
fn a_new_value_is_undone_by_deleting_it() {
    let h = registry();
    let o = set_value(&h, &call("registry.set_value", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Timeout", "type": "REG_DWORD", "data": 30 }), json!({ "exists": false })));
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert_eq!(o.result["before"]["exists"], false);
    assert!(o.result["reg"].as_str().unwrap().contains("\"Timeout\"=-\r\n"));
    assert_eq!(o.result["undo"]["operation"], "registry.delete_value");
    assert_eq!(run_undo(&h, &o).status, GhostStatus::Ok);
    assert!(h.get(CONTOSO, "Timeout").is_none());
}

#[test]
fn deleting_and_renaming_values_can_be_undone() {
    let h = registry();
    let listed = listing(&h, "HKLM", r"SOFTWARE\Contoso");
    let fp = |n: &str| value_of(&listed, n)["fingerprint"].clone();
    let o = delete_value(&h, &call("registry.delete_value", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Paths" }), json!({ "exists": true, "fingerprint": fp("Paths") })));
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert!(h.get(CONTOSO, "Paths").is_none());
    assert!(o.result["reg"].as_str().unwrap().contains("\"Paths\"=hex(7):43,00,3a,00"), "{}", o.result["reg"]);
    assert_eq!(run_undo(&h, &o).status, GhostStatus::Ok);
    assert_eq!(lines_of(&h.get(CONTOSO, "Paths").unwrap().data), ["C:\\Contoso", "D:\\Shared"]);

    let o = rename_value(&h, &call("registry.rename_value", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Port", "new_name": "ListenPort" }), json!({ "exists": true, "fingerprint": fp("Port") })));
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert!(h.get(CONTOSO, "Port").is_none());
    assert_eq!(h.get(CONTOSO, "ListenPort").unwrap().data, dword(8443));
    let reg = o.result["reg"].as_str().unwrap();
    assert!(reg.contains("\"ListenPort\"=-\r\n\"Port\"=dword:000020fb\r\n"), "{reg}");
    assert_eq!(run_undo(&h, &o).status, GhostStatus::Ok);
    assert_eq!(h.get(CONTOSO, "Port").unwrap().data, dword(8443));
    assert!(h.get(CONTOSO, "ListenPort").is_none());

    // A name in use is not overwritten.
    let o = rename_value(&h, &call("registry.rename_value", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Port", "new_name": "server" }), json!({ "exists": true, "fingerprint": fp("Port") })));
    assert_eq!(o.status, GhostStatus::Failed);
    // Only the case changes.
    let o = rename_value(&h, &call("registry.rename_value", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Port", "new_name": "PORT" }), json!({ "exists": true, "fingerprint": fp("Port") })));
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert_eq!(h.get(CONTOSO, "PORT").unwrap().name, "PORT");
}

#[test]
fn deleting_a_key_exports_its_tree_and_restores_it_exactly() {
    let h = registry();
    let before = h.top.lock().unwrap().clone();
    let o = listing(&h, "HKLM", r"SOFTWARE\Contoso");
    let k = &o.result["key"];
    let d = delete_key(&h, &call("registry.delete_key", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso" }), json!({ "subkeys": k["subkeys"], "values": k["values"], "stamp": k["stamp"] })));
    assert_eq!(d.status, GhostStatus::Ok, "{d:?}");
    assert!(!h.exists(CONTOSO));
    assert_eq!(d.result["before"]["keys"], 4);
    let reg = d.result["reg"].as_str().unwrap();
    for line in [
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso]\r\n@=\"Contoso line of business\"\r\n",
        "\"Port\"=dword:000020fb\r\n",
        "\"Seats\"=hex(b):ff,ff,ff,ff,ff,ff,ff,ff\r\n",
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso\\Modules\\Reports]\r\n\"Folder\"=hex(2):25,00,50,00",
    ] {
        assert!(reg.contains(line), "{line}\n{reg}");
    }
    assert!(reg.contains("\\\r\n  "), "long hex lines are wrapped");
    let undo = &d.result["undo"];
    assert_eq!(undo["operation"], "registry.restore_key");
    assert_eq!(undo["params"]["root"], "HKLM");
    assert_eq!(undo["params"]["path"], r"SOFTWARE\Contoso");
    assert_eq!(d.result["masked_not_exported"], 1, "Modules\\Billing holds DbPassword");
    let r = run_undo(&h, &d);
    assert_eq!(r.status, GhostStatus::Ok, "{r:?}");
    // Every key and value is back, byte for byte (only write times differ), except the secret that was never
    // exported.
    fn strip(n: &mut super::memory::Node) {
        n.stamp = 0;
        n.values.sort_by(|a, b| a.name.cmp(&b.name));
        n.children.values_mut().for_each(strip);
    }
    let mut after = h.top.lock().unwrap().clone();
    let mut want = before;
    strip(&mut after);
    strip(&mut want);
    let mut billing = &mut want;
    for part in ["registry", "machine", "software", "contoso", "modules", "billing"] {
        billing = billing.children.get_mut(part).expect("the fixture has Contoso\\Modules\\Billing");
    }
    billing.values.retain(|v| v.name != "DbPassword");
    assert_eq!(format!("{after:?}"), format!("{want:?}"));
    // Restoring over a key that exists again changes nothing.
    assert_eq!(run_undo(&h, &d).status, GhostStatus::Stale);
    // And the restore can itself be undone.
    assert_eq!(run_undo(&h, &r).status, GhostStatus::Ok);
    assert!(!h.exists(CONTOSO));
}

#[test]
fn a_created_key_is_undone_while_it_is_still_empty() {
    let h = registry();
    let o = create_key(&h, &call("registry.create_key", json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "name": "Cache" }), json!({ "exists": false })));
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert!(h.exists(&format!(r"{CONTOSO}\Cache")));
    assert!(o.result["reg"].as_str().unwrap().contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso\\Cache]"));
    h.set(&format!(r"{CONTOSO}\Cache"), "Size", REG_DWORD, &dword(1));
    assert_eq!(run_undo(&h, &o).status, GhostStatus::Stale, "it holds a value now");
}

#[test]
fn undo_names_the_real_key_for_the_32_bit_view() {
    let h = registry();
    let fp = value_of(&list(&h, &json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "view": "32" })), "Server")["fingerprint"].clone();
    let o = set_value(
        &h,
        &call(
            "registry.set_value",
            json!({ "root": "HKLM", "path": r"SOFTWARE\Contoso", "view": "32", "name": "Server", "type": "REG_SZ", "data": "legacy02" }),
            json!({ "exists": true, "fingerprint": fp }),
        ),
    );
    assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
    assert_eq!(o.result["undo"]["params"]["path"], r"SOFTWARE\WOW6432Node\Contoso");
    assert_eq!(o.result["undo"]["params"]["view"], "64");
    assert_eq!(text_of(&h.get(CONTOSO, "Server").unwrap().data), "app01.contoso.local", "the 64-bit value is untouched");
    assert_eq!(run_undo(&h, &o).status, GhostStatus::Ok);
    assert_eq!(text_of(&h.get(r"REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Contoso", "Server").unwrap().data), "legacy01");
}

#[test]
fn reg_files_quote_and_wrap_as_registry_editor_does() {
    let mut r = RegFile::new();
    r.key(r"\REGISTRY\USER\S-1-5-18\Software");
    r.value(&RawValue { name: r#"Path "quoted" \ slash"#.into(), ty: REG_SZ, data: encode_text(r"C:\Program Files") });
    r.value(&RawValue { name: "".into(), ty: REG_DWORD, data: dword(255) });
    r.value(&RawValue { name: "Lines".into(), ty: REG_SZ, data: encode_text("a\r\nb") });
    r.value(&RawValue { name: "Odd".into(), ty: 0xffff_0011, data: vec![1] });
    r.remove_value("Gone");
    r.remove_key(r"\REGISTRY\MACHINE\SOFTWARE\Old");
    let text = r.finish();
    assert_eq!(
        text,
        "Windows Registry Editor Version 5.00\r\n\
         \r\n[HKEY_USERS\\S-1-5-18\\Software]\r\n\
         \"Path \\\"quoted\\\" \\\\ slash\"=\"C:\\\\Program Files\"\r\n\
         @=dword:000000ff\r\n\
         \"Lines\"=hex(1):61,00,0d,00,0a,00,62,00,00,00\r\n\
         \"Odd\"=hex(ffff0011):01\r\n\
         \"Gone\"=-\r\n\
         \r\n[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Old]\r\n"
    );
}

#[test]
fn fingerprints_follow_type_and_data_and_mask_secrets() {
    let a = RawValue { name: "x".into(), ty: REG_DWORD, data: dword(1) };
    let b = RawValue { name: "y".into(), ty: REG_DWORD, data: dword(1) };
    let c = RawValue { name: "x".into(), ty: REG_BINARY, data: dword(1) };
    assert_eq!(fingerprint(&a, false), fingerprint(&b, false), "the name is not part of it");
    assert_ne!(fingerprint(&a, false), fingerprint(&c, false));
    assert!(fingerprint(&a, false).starts_with("s1:"));
    let k = fingerprint(&a, true);
    assert!(k.starts_with("k1:"));
    assert_ne!(k[3..], fingerprint(&a, false)[3..]);
    assert_eq!(k, fingerprint(&a, true), "steady while the agent runs");
}
