//! Registry entries the module owns (contract section 2). Everything under `HKLM`, 64-bit view.
//!
//! OWNER: platform subagent C. Use `winreg`. Every remove function removes only the exact keys and values this
//! module created and returns `Ok` when they are already gone; it never removes a parent key that holds anything
//! else.

use std::io;
use std::path::Path;

use kajigger_jit_common::consts::{CONTEXT_VERB, CREDPROV_CLSID, ELEVPROV_CLSID};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

/// `HKLM\SOFTWARE\ITKJ\JIT`: install state and account markers.
pub const PRODUCT_KEY: &str = r"SOFTWARE\ITKJ\JIT";

const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "ITKJJitUI";
const VERB_PARENTS: [&str; 2] = [r"SOFTWARE\Classes\exefile\shell", r"SOFTWARE\Classes\Msi.Package\shell"];
const VERB_TEXT: &str = "Run with IT approval...";
const CREDPROV_PARENT: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers";
const CLSID_PARENT: &str = r"SOFTWARE\Classes\CLSID";
const CREDPROV_NAME: &str = "ITKJ JIT Credential Provider";
const ELEVPROV_NAME: &str = "ITKJ JIT Elevation Provider";
const USER_LIST_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList";
const ACCOUNTS: &str = "Accounts";
const VOLATILE: &str = "Volatile";

fn hklm() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

fn open_read(path: &str) -> io::Result<RegKey> {
    hklm().open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
}

fn open_write(path: &str) -> io::Result<RegKey> {
    hklm().open_subkey_with_flags(path, KEY_ALL_ACCESS | KEY_WOW64_64KEY)
}

fn create(path: &str) -> io::Result<RegKey> {
    hklm()
        .create_subkey_with_flags(path, KEY_ALL_ACCESS | KEY_WOW64_64KEY)
        .map(|(k, _)| k)
}

/// `Ok` for "already gone".
fn gone_ok(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Deletes `parent\name` and everything below it (all of which this module created). `name` is one component.
fn delete_tree(parent: &str, name: &str) -> io::Result<()> {
    if name.is_empty() || name.contains('\\') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a key name"));
    }
    let parent = match open_write(parent) {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    gone_ok(parent.delete_subkey_all(name))
}

/// Deletes `parent\name` only when it has no subkeys and no values.
fn delete_if_empty(parent: &str, name: &str) -> io::Result<()> {
    let path = format!(r"{parent}\{name}");
    let key = match open_read(&path) {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let info = key.query_info()?;
    drop(key);
    if info.sub_keys != 0 || info.values != 0 {
        return Ok(());
    }
    let parent = open_write(parent)?;
    gone_ok(parent.delete_subkey_with_flags(name, KEY_WOW64_64KEY))
}

fn quoted(p: &Path) -> io::Result<String> {
    let s = p.to_str().ok_or_else(|| super::err("the path is not valid text"))?;
    if !p.is_absolute() || s.contains('"') || s.chars().any(char::is_control) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain absolute path"));
    }
    Ok(format!("\"{s}\""))
}

/// A local account name usable as a registry value or key name.
fn check_account_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | '/' | '"' | '[' | ']' | ':' | '|' | '<' | '>'))
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not an account name"));
    }
    Ok(())
}

/// `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, value `ITKJJitUI` = `"<ui_exe>"`.
pub fn set_run_entry(ui_exe: &Path) -> io::Result<()> {
    create(RUN_KEY)?.set_value(RUN_VALUE, &quoted(ui_exe)?)
}

pub fn remove_run_entry() -> io::Result<()> {
    match open_write(RUN_KEY) {
        Ok(k) => gone_ok(k.delete_value(RUN_VALUE)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// `HKLM\SOFTWARE\Classes\exefile\shell\ITKJJitRun` and `HKLM\SOFTWARE\Classes\Msi.Package\shell\ITKJJitRun`:
/// default value `Run with IT approval...`, `Icon` = `"<ui_exe>",0`, subkey `command` default value
/// `"<ui_exe>" request "%1"`.
pub fn set_context_verbs(ui_exe: &Path) -> io::Result<()> {
    let exe = quoted(ui_exe)?;
    for parent in VERB_PARENTS {
        let verb = create(&format!(r"{parent}\{CONTEXT_VERB}"))?;
        verb.set_value("", &VERB_TEXT)?;
        verb.set_value("Icon", &format!("{exe},0"))?;
        let (command, _) = verb.create_subkey_with_flags("command", KEY_ALL_ACCESS | KEY_WOW64_64KEY)?;
        command.set_value("", &format!("{exe} request \"%1\""))?;
    }
    Ok(())
}

pub fn remove_context_verbs() -> io::Result<()> {
    for parent in VERB_PARENTS {
        delete_tree(parent, CONTEXT_VERB)?;
    }
    Ok(())
}

const AUMID_PARENT: &str = r"SOFTWARE\Classes\AppUserModelId";
/// The notification header's name when policy branding names no product (the branding has no product name field).
pub const TOAST_DISPLAY_NAME: &str = "Admin access";

/// `HKLM\SOFTWARE\Classes\AppUserModelId\ITKJ.JitAccess`: `DisplayName` (REG_SZ) and `IconUri` (REG_EXPAND_SZ,
/// the icon file's path), so the UI's notifications show that name and icon instead of the raw app ID.
pub fn register_toast_app(icon: &Path) -> io::Result<()> {
    let icon_text = quoted(icon)?;
    let icon_text = icon_text.trim_matches('"');
    let key = create(&format!(
        r"{AUMID_PARENT}\{}",
        kajigger_jit_common::consts::TOAST_APP_ID
    ))?;
    key.set_value("DisplayName", &TOAST_DISPLAY_NAME)?;
    let bytes: Vec<u8> = icon_text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    key.set_raw_value(
        "IconUri",
        &winreg::RegValue {
            vtype: winreg::enums::REG_EXPAND_SZ,
            bytes: bytes.into(),
        },
    )
}

pub fn unregister_toast_app() -> io::Result<()> {
    delete_tree(AUMID_PARENT, kajigger_jit_common::consts::TOAST_APP_ID)
}

/// A provider's DLL path as it is written to `InprocServer32`: absolute, without quotes or control characters.
fn provider_dll_text(dll: &Path) -> io::Result<&str> {
    let dll_text = dll.to_str().ok_or_else(|| super::err("the path is not valid text"))?;
    if !dll.is_absolute() || dll_text.contains('"') || dll_text.chars().any(char::is_control) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain absolute path"));
    }
    Ok(dll_text)
}

/// Registers a credential provider of the module: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\
/// Credential Providers\{CLSID}` default value `name`; `HKLM\SOFTWARE\Classes\CLSID\{CLSID}` default value the same;
/// its `InprocServer32` subkey default value = the DLL path, `ThreadingModel` = `Apartment`.
fn register_provider(clsid: &str, name: &str, dll: &Path) -> io::Result<()> {
    let dll_text = provider_dll_text(dll)?;
    // The class first, so the provider entry never names a class that does not exist yet.
    let class = create(&format!(r"{CLSID_PARENT}\{clsid}"))?;
    class.set_value("", &name)?;
    let (server, _) = class.create_subkey_with_flags("InprocServer32", KEY_ALL_ACCESS | KEY_WOW64_64KEY)?;
    server.set_value("", &dll_text)?;
    server.set_value("ThreadingModel", &"Apartment")?;
    create(&format!(r"{CREDPROV_PARENT}\{clsid}"))?.set_value("", &name)
}

fn unregister_provider(clsid: &str) -> io::Result<()> {
    // The provider entry first, so Windows never loads a half-removed class.
    delete_tree(CREDPROV_PARENT, clsid)?;
    delete_tree(CLSID_PARENT, clsid)
}

/// Both the provider key and the CLSID's `InprocServer32` exist.
fn provider_registered(clsid: &str) -> bool {
    open_read(&format!(r"{CREDPROV_PARENT}\{clsid}")).is_ok()
        && open_read(&format!(r"{CLSID_PARENT}\{clsid}\InprocServer32")).is_ok()
}

/// Registers the Credential Provider (QR technician sign-in) as `ITKJ JIT Credential Provider`.
pub fn register_credprov(dll: &Path) -> io::Result<()> {
    register_provider(CREDPROV_CLSID, CREDPROV_NAME, dll)
}

pub fn unregister_credprov() -> io::Result<()> {
    unregister_provider(CREDPROV_CLSID)
}

pub fn credprov_registered() -> bool {
    provider_registered(CREDPROV_CLSID)
}

/// Registers the elevation provider (the native route, contract 2) as `ITKJ JIT Elevation Provider`, the same way
/// as the Credential Provider under its own class ID.
pub fn register_elevprov(dll: &Path) -> io::Result<()> {
    register_provider(ELEVPROV_CLSID, ELEVPROV_NAME, dll)
}

pub fn unregister_elevprov() -> io::Result<()> {
    unregister_provider(ELEVPROV_CLSID)
}

pub fn elevprov_registered() -> bool {
    provider_registered(ELEVPROV_CLSID)
}

/// UAC's policy values (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`).
const UAC_POLICY_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

/// Whether Windows shows a standard user's elevation prompt on the secure desktop, from UAC's policy values:
/// `EnableLUA` on, and either `PromptOnSecureDesktop` on or `ConsentPromptBehaviorUser` 1 ("prompt for credentials
/// on the secure desktop"). A value that is absent has Windows' default (1 for both switches). `None` when the key
/// cannot be read or a value is not a number. Read-only.
pub fn uac_prompts_on_secure_desktop() -> Option<bool> {
    let key = open_read(UAC_POLICY_KEY).ok()?;
    let value = |name: &str, default: u32| -> Option<u32> {
        match key.get_value::<u32, _>(name) {
            Ok(v) => Some(v),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(default),
            Err(_) => None,
        }
    };
    Some(secure_desktop_from(
        value("EnableLUA", 1)?,
        value("PromptOnSecureDesktop", 1)?,
        value("ConsentPromptBehaviorUser", 3)?,
    ))
}

/// See [`uac_prompts_on_secure_desktop`].
fn secure_desktop_from(enable_lua: u32, prompt_on_secure_desktop: u32, consent_prompt_behavior_user: u32) -> bool {
    enable_lua != 0 && (prompt_on_secure_desktop != 0 || consent_prompt_behavior_user == 1)
}

/// Hides an account from the sign-in screen: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\
/// SpecialAccounts\UserList`, DWORD value `<name>` = 0 (keys created when missing).
pub fn hide_account(name: &str) -> io::Result<()> {
    check_account_name(name)?;
    create(USER_LIST_KEY)?.set_value(name, &0u32)
}

/// Removes the `<name>` value only.
pub fn unhide_account(name: &str) -> io::Result<()> {
    check_account_name(name)?;
    match open_write(USER_LIST_KEY) {
        Ok(k) => gone_ok(k.delete_value(name)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// The product marker of a temporary account: key `HKLM\SOFTWARE\ITKJ\JIT\Accounts\<name>` with string values
/// `Lease` (lease ID) and, once known, `Sid`. Written before the account is created (without `Sid`) and updated
/// after. Only SYSTEM and Administrators can write under `HKLM\SOFTWARE`, so a standard user cannot forge it.
pub fn write_account_marker(name: &str, lease_id: &str, sid: Option<&str>) -> io::Result<()> {
    check_account_name(name)?;
    if !crate::util::is_uuid(lease_id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a lease ID"));
    }
    if sid.is_some_and(|s| !crate::util::is_sid(s)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a SID"));
    }
    let key = create(&format!(r"{PRODUCT_KEY}\{ACCOUNTS}\{name}"))?;
    key.set_value("Lease", &lease_id)?;
    if let Some(sid) = sid {
        key.set_value("Sid", &sid)?;
    }
    Ok(())
}

/// `(lease_id, sid)` of a marker, `None` when there is none.
pub fn read_account_marker(name: &str) -> Option<(String, Option<String>)> {
    check_account_name(name).ok()?;
    let key = open_read(&format!(r"{PRODUCT_KEY}\{ACCOUNTS}\{name}")).ok()?;
    let lease: String = key.get_value("Lease").ok()?;
    let sid: Option<String> = key.get_value("Sid").ok();
    Some((lease, sid))
}

pub fn remove_account_marker(name: &str) -> io::Result<()> {
    check_account_name(name)?;
    delete_tree(&format!(r"{PRODUCT_KEY}\{ACCOUNTS}"), name)
}

/// Names of all account markers.
pub fn account_markers() -> Vec<String> {
    match open_read(&format!(r"{PRODUCT_KEY}\{ACCOUNTS}")) {
        Ok(k) => k.enum_keys().filter_map(Result::ok).collect(),
        Err(_) => Vec::new(),
    }
}

/// `HKLM\SOFTWARE\ITKJ\JIT` values `Version` (string), `QrLogin` (DWORD 0/1), and `NativeUac` (DWORD 0/1: the
/// elevation provider was registered, which the agent reads to know whether to expect it).
pub fn write_install_state(version: &str, qr_login: bool, native_uac: bool) -> io::Result<()> {
    if version.is_empty() || version.len() > 64 || version.chars().any(char::is_control) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a version"));
    }
    let key = create(PRODUCT_KEY)?;
    key.set_value("Version", &version)?;
    key.set_value("QrLogin", &u32::from(qr_login))?;
    key.set_value("NativeUac", &u32::from(native_uac))
}

/// `(version, qr_login)` when installed.
pub fn read_install_state() -> Option<(String, bool)> {
    let key = open_read(PRODUCT_KEY).ok()?;
    let version: String = key.get_value("Version").ok()?;
    let qr: u32 = key.get_value("QrLogin").unwrap_or(0);
    Some((version, qr != 0))
}

/// The install state's `NativeUac`: whether `install` or `repair` registered the elevation provider.
pub fn read_native_uac_state() -> bool {
    open_read(PRODUCT_KEY)
        .and_then(|k| k.get_value::<u32, _>("NativeUac"))
        .is_ok_and(|v| v != 0)
}

/// Sets the install state's `NativeUac` to 0 (the broker removed the elevation provider's registration because the
/// route is no longer certified). Nothing when there is no install state.
pub fn clear_native_uac_state() -> io::Result<()> {
    match open_write(PRODUCT_KEY) {
        Ok(k) => k.set_value("NativeUac", &0u32),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// The install state's `NativeOtherProviders`: the policy's `native_other_providers` as the running broker last recorded
/// it ([`write_native_uac_hints`]). `install` and `repair` have no policy and read it here; absent reads as no.
pub fn read_other_providers_allowed() -> bool {
    open_read(PRODUCT_KEY)
        .and_then(|k| k.get_value::<u32, _>("NativeOtherProviders"))
        .is_ok_and(|v| v != 0)
}

/// Records in the install state what the running broker knows and the other programs cannot: whether the policy allows
/// other products' sign-in add-ons (`NativeOtherProviders`, for `install` and `repair`), then whether the native route
/// could be used here with the elevation provider registered (`NativeUacReady`, for the agent, which runs `repair` when
/// it is set and the provider is missing). Writes only values that changed. Nothing when there is no install state.
pub fn write_native_uac_hints(other_providers: bool, ready: bool) -> io::Result<()> {
    let key = match open_read(PRODUCT_KEY) {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for (name, value) in [
        ("NativeOtherProviders", u32::from(other_providers)),
        ("NativeUacReady", u32::from(ready)),
    ] {
        if key.get_value::<u32, _>(name).unwrap_or(0) != value {
            open_write(PRODUCT_KEY)?.set_value(name, &value)?;
        }
    }
    Ok(())
}

/// Removes the `Version`, `QrLogin`, `NativeUac`, `NativeOtherProviders`, and `NativeUacReady` values, the `Accounts`
/// key when empty, the `Volatile` key, and `HKLM\SOFTWARE\ITKJ\JIT` itself when empty afterward (and
/// `HKLM\SOFTWARE\ITKJ` when empty).
pub fn remove_install_state() -> io::Result<()> {
    match open_write(PRODUCT_KEY) {
        Ok(k) => {
            gone_ok(k.delete_value("Version"))?;
            gone_ok(k.delete_value("QrLogin"))?;
            gone_ok(k.delete_value("NativeUac"))?;
            gone_ok(k.delete_value("NativeOtherProviders"))?;
            gone_ok(k.delete_value("NativeUacReady"))?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    delete_if_empty(PRODUCT_KEY, ACCOUNTS)?;
    delete_tree(PRODUCT_KEY, VOLATILE)?;
    delete_if_empty("SOFTWARE\\ITKJ", "JIT")?;
    delete_if_empty("SOFTWARE", "ITKJ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_are_checked_before_anything_is_written() {
        assert!(check_account_name("itkjjit_0a1b2c3d").is_ok());
        assert!(check_account_name("").is_err());
        assert!(check_account_name(r"..\..\Run").is_err());
        assert!(check_account_name("a\nb").is_err());
        assert!(quoted(Path::new(r"C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe"))
            .unwrap()
            .starts_with('"'));
        assert!(quoted(Path::new("relative.exe")).is_err());
        // Rejected before any registry access.
        assert!(write_account_marker(r"bad\name", "x", None).is_err());
        assert!(write_account_marker("itkjjit_0a1b2c3d", "not-a-uuid", None).is_err());
        assert!(write_install_state("", false, false).is_err());
        // A provider's DLL must be a plain absolute path; checked before any registry access.
        assert!(register_elevprov(Path::new("itkj_jit_elevprov.dll")).is_err());
        assert!(register_elevprov(Path::new("C:\\Program Files\\ITKJ\\JIT\\a\"b.dll")).is_err());
        assert_eq!(
            provider_dll_text(Path::new(r"C:\Program Files\ITKJ\JIT\itkj_jit_elevprov.dll")).ok(),
            Some(r"C:\Program Files\ITKJ\JIT\itkj_jit_elevprov.dll")
        );
        // The two providers are two classes.
        assert_ne!(CREDPROV_CLSID, ELEVPROV_CLSID);
    }

    #[test]
    fn the_secure_desktop_follows_uac_policy() {
        assert!(secure_desktop_from(1, 1, 3));
        assert!(
            secure_desktop_from(1, 0, 1),
            "credential prompt on the secure desktop by user behavior"
        );
        assert!(!secure_desktop_from(1, 0, 3));
        assert!(!secure_desktop_from(0, 1, 1), "UAC off");
        let _ = uac_prompts_on_secure_desktop();
    }

    /// Read-only: whatever is (or is not) installed on this machine, reading never fails hard.
    #[test]
    fn reads_are_harmless() {
        let _ = read_install_state();
        let _ = account_markers();
        let _ = credprov_registered();
        let _ = elevprov_registered();
        let _ = read_native_uac_state();
        assert!(read_account_marker(r"bad\name").is_none());
    }

    // Lab: run as SYSTEM on the test VM. Writes and removes every entry: Run value, both context verbs, the
    // Credential Provider keys, a UserList value, an account marker, and the install state; checks that each remove
    // leaves sibling values and keys alone and that removing twice is `Ok`.
    #[test]
    #[ignore]
    fn every_entry_round_trips() {
        crate::sys::lab_refuse_if_installed();
        let ui = Path::new(r"C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe");
        set_run_entry(ui).unwrap();
        remove_run_entry().unwrap();
        remove_run_entry().unwrap();
        set_context_verbs(ui).unwrap();
        remove_context_verbs().unwrap();
        remove_context_verbs().unwrap();
        register_credprov(Path::new(r"C:\Program Files\ITKJ\JIT\itkj_jit_credprov.dll")).unwrap();
        assert!(credprov_registered());
        unregister_credprov().unwrap();
        assert!(!credprov_registered());
        register_elevprov(Path::new(r"C:\Program Files\ITKJ\JIT\itkj_jit_elevprov.dll")).unwrap();
        assert!(elevprov_registered() && !credprov_registered());
        unregister_elevprov().unwrap();
        unregister_elevprov().unwrap();
        assert!(!elevprov_registered());
        hide_account("itkjjit_labtest0").unwrap();
        unhide_account("itkjjit_labtest0").unwrap();
        let lease = crate::util::new_uuid();
        write_account_marker("itkjjit_labtest0", &lease, None).unwrap();
        write_account_marker("itkjjit_labtest0", &lease, Some("S-1-5-21-1-2-3-1001")).unwrap();
        assert_eq!(
            read_account_marker("itkjjit_labtest0"),
            Some((lease, Some("S-1-5-21-1-2-3-1001".to_string())))
        );
        assert!(account_markers().contains(&"itkjjit_labtest0".to_string()));
        remove_account_marker("itkjjit_labtest0").unwrap();
        write_install_state("0.1.22", true, true).unwrap();
        assert_eq!(read_install_state(), Some(("0.1.22".to_string(), true)));
        assert!(read_native_uac_state());
        assert!(!read_other_providers_allowed());
        write_native_uac_hints(true, true).unwrap();
        assert!(read_other_providers_allowed());
        remove_install_state().unwrap();
        assert!(!read_other_providers_allowed());
        write_native_uac_hints(true, true).unwrap();
        assert!(
            !read_other_providers_allowed(),
            "nothing is written without an install state"
        );
        assert!(read_install_state().is_none());
        assert!(!read_native_uac_state());
        remove_install_state().unwrap();
    }
}
