//! The registry values of the stage 3 types (16.23, 16.24, 16.29 to 16.31): mapped drives, the default printer mode,
//! OneDrive, Remote Desktop, and Office. Like [`super::desires`], nothing here writes.

use kajigger_common::configs::{
    office_security_key, ConfigItem, ItemState, MappedDrivesSettings, Mode, OfficeSettings, OneDriveSettings,
    PrintersSettings, RemoteDesktopSettings, DEFAULT_PRINTER_KEY, OFFICE_UPDATE_KEY, ONEDRIVE_POLICY, PROTECTED_VIEW_APPS,
    RDP_TCP, TERMINAL_SERVER,
};

use super::desires::{UserWant, Want};
use super::engine::Desire;
use super::sys::{Checked, Hive, RegData, System};

/// Where Windows keeps a mapped drive (16.23).
pub fn drive_key(letter: char) -> String {
    format!(r"Network\{}", letter.to_ascii_uppercase())
}

/// The key of a drive's label: the path with `\` as `#`.
pub fn label_key(path: &str) -> String {
    let unc: Vec<&str> = path.trim_start_matches('\\').split('\\').take(2).collect();
    format!(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##{}",
        unc.join("#")
    )
}

pub const LEGACY_DEFAULT_PRINTER: (&str, &str) =
    (r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "LegacyDefaultPrinterMode");

const TERMINAL_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";

/// Office 16.0 installed, and whether as Click-to-Run (16.31).
pub fn office_installed(reg: &Checked<'_>) -> (bool, bool) {
    let c2r = matches!(
        reg.get(&Hive::Machine, r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration", "VersionToReport"),
        Ok(Some(RegData::Sz(v))) if v.starts_with("16.")
    );
    let msi = [r"SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot", r"SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\InstallRoot"]
        .iter()
        .any(|p| matches!(reg.get(&Hive::Machine, p, "Path"), Ok(Some(_))));
    (c2r || msi, c2r)
}

/// Windows Home (`EditionID` `Core...`).
pub fn home(edition: &str) -> bool {
    edition.starts_with("Core")
}

pub fn onedrive(w: &mut Want, sys: &dyn System, item: &ConfigItem, o: &OneDriveSettings) {
    let id = item.id;
    let dword = |b: bool| RegData::Dword(u32::from(b));
    let mut any = false;
    if let Some(f) = o.folder_backup.as_ref().filter(|_| !item.skips("onedrive:folder_backup")) {
        let k = "onedrive:folder_backup";
        any = true;
        w.desires.push(Desire::value(id, k, ONEDRIVE_POLICY, "KFMSilentOptIn", RegData::Sz(f.tenant_id.clone())));
        for (on, name) in [
            (f.desktop, "KFMSilentOptInDesktop"),
            (f.documents, "KFMSilentOptInDocuments"),
            (f.pictures, "KFMSilentOptInPictures"),
        ] {
            if on {
                w.desires.push(Desire::value(id, k, ONEDRIVE_POLICY, name, RegData::Dword(1)));
            }
        }
        w.desires.push(Desire::value(id, k, ONEDRIVE_POLICY, "KFMSilentOptInWithNotification", dword(f.notify)));
        w.desires.push(Desire::value(id, k, ONEDRIVE_POLICY, "KFMBlockOptOut", dword(f.block_opt_out)));
    }
    if let Some(v) = o.files_on_demand.filter(|_| !item.skips("onedrive:files_on_demand")) {
        any = true;
        w.desires.push(Desire::value(id, "onedrive:files_on_demand", ONEDRIVE_POLICY, "FilesOnDemandEnabled", dword(v)));
    }
    if let Some(v) = o.silent_account_config.filter(|_| !item.skips("onedrive:silent_account_config")) {
        any = true;
        w.desires.push(Desire::value(
            id,
            "onedrive:silent_account_config",
            ONEDRIVE_POLICY,
            "SilentAccountConfig",
            dword(v),
        ));
        if v && !sys.domain_info().entra {
            w.warnings.push((
                id,
                "silent sign-in needs a device joined to Entra ID; users here sign in to OneDrive themselves".into(),
            ));
        }
    }
    if any && !sys.onedrive_installed() {
        w.warnings.push((id, "OneDrive is not installed here; these settings take effect once it is".into()));
    }
}

pub fn remote_desktop(w: &mut Want, reg: &Checked<'_>, item: &ConfigItem, r: &RemoteDesktopSettings, edition: &str) {
    let id = item.id;
    if home(edition) {
        for k in r.keys() {
            if !item.skips(&k) {
                w.held.insert((id, k_owned(&k)));
                w.keys.push((id, k, ItemState::NotApplicable, "Windows Home cannot accept Remote Desktop connections".into()));
            }
        }
        return;
    }
    let gp = |name: &str| matches!(reg.get(&Hive::Machine, TERMINAL_POLICY, name), Ok(Some(_)));
    if let Some(on) = r.enabled.filter(|_| !item.skips("rdp:enabled")) {
        w.desires.push(Desire::value(id, "rdp:enabled", TERMINAL_SERVER, "fDenyTSConnections", RegData::Dword(u32::from(!on))));
        if gp("fDenyTSConnections") {
            w.warnings.push((id, "Group Policy decides enabled here".into()));
        }
    }
    if let Some(on) = r.nla_required.filter(|_| !item.skips("rdp:nla_required")) {
        w.desires.push(Desire::value(id, "rdp:nla_required", RDP_TCP, "UserAuthentication", RegData::Dword(u32::from(on))));
        if gp("UserAuthentication") {
            w.warnings.push((id, "Group Policy decides nla_required here".into()));
        }
    }
}

fn k_owned(k: &str) -> String {
    k.to_string()
}

/// The machine part of `office` (16.31): the update channel, and not-applicable keys when Office is missing.
pub fn office_machine(w: &mut Want, reg: &Checked<'_>, item: &ConfigItem, o: &OfficeSettings) {
    let id = item.id;
    let (installed, c2r) = office_installed(reg);
    if !installed {
        for k in o.keys() {
            if !item.skips(&k) {
                w.keys.push((id, k.clone(), ItemState::NotApplicable, "Office 16.0 is not installed".into()));
                w.held.insert((id, k));
            }
        }
        return;
    }
    if let Some(channel) = o.update_channel.as_ref().filter(|_| !item.skips("office:update_channel")) {
        if c2r {
            w.desires.push(Desire::value(id, "office:update_channel", OFFICE_UPDATE_KEY, "UpdateBranch", RegData::Sz(channel.clone())));
        } else {
            w.keys.push((
                id,
                "office:update_channel".into(),
                ItemState::NotApplicable,
                "the update channel applies to Click-to-Run installs only".into(),
            ));
            w.held.insert((id, "office:update_channel".into()));
        }
    }
}

/// Pushes a desire once per place.
fn push(list: &mut Vec<Desire>, d: Desire) {
    if !list.iter().any(|x| x.path.eq_ignore_ascii_case(&d.path) && x.name == d.name) {
        list.push(d);
    }
}

/// The user values of `office` for one user (not in the default profile).
pub fn office_user(u: &mut UserWant, reg: &Checked<'_>, item: &ConfigItem, o: &OfficeSettings, is_admin: bool) {
    let id = item.id;
    if !o.user() || (o.skip_admins && is_admin) {
        return;
    }
    if !office_installed(reg).0 {
        u.not_applicable.push((id, "Office 16.0 is not installed".into()));
        return;
    }
    u.applies.insert(id);
    for app in &o.apps {
        let sec = office_security_key(app);
        if let Some(b) = o.block_internet_macros {
            let k = format!("office:{app}.block_internet_macros");
            if !item.skips(&k) {
                push(&mut u.main, Desire::value(id, &k, &sec, "blockcontentexecutionfrominternet", RegData::Dword(u32::from(b))));
            }
        }
        if let Some(v) = o.vba_warnings {
            let k = format!("office:{app}.vba_warnings");
            if !item.skips(&k) {
                push(&mut u.main, Desire::value(id, &k, &sec, "vbawarnings", RegData::Dword(v)));
            }
        }
        if let Some((internet, attachments, unsafe_locations)) = o.protected_view {
            let k = format!("office:{app}.protected_view");
            if !PROTECTED_VIEW_APPS.contains(&app.as_str()) || item.skips(&k) {
                continue;
            }
            let pv = format!(r"{sec}\ProtectedView");
            for (on, name) in [
                (internet, "DisableInternetFilesInPV"),
                (attachments, "DisableAttachmentsInPV"),
                (unsafe_locations, "DisableUnsafeLocationsInPV"),
            ] {
                push(&mut u.main, Desire::value(id, &k, &pv, name, RegData::Dword(u32::from(!on))));
            }
        }
    }
}

/// The values of `mapped_drives` for one user (`sid: None` for the default profile, `once` drives only). `ours`
/// says whether the agent wrote a user's `RemotePath` (from the ledger): a drive the user mapped themselves is left
/// alone unless `replace_user_mapping`.
pub fn drives(
    u: &mut UserWant,
    reg: &Checked<'_>,
    item: &ConfigItem,
    m: &MappedDrivesSettings,
    sid: Option<&str>,
    is_admin: bool,
    ours: &dyn Fn(&str, &str) -> bool,
) {
    let id = item.id;
    if m.skip_admins && is_admin {
        return;
    }
    for d in &m.drives {
        let key = d.key();
        if item.skips(&key) || (sid.is_none() && d.mode != Mode::Once) {
            continue;
        }
        let path = drive_key(d.letter);
        if let Some(sid) = sid {
            let theirs = match reg.get(&Hive::User(sid.to_string()), &path, "RemotePath") {
                Ok(Some(RegData::Sz(p))) => !p.eq_ignore_ascii_case(&d.path) && !ours(&path, "RemotePath"),
                _ => false,
            };
            if theirs && !d.replace_user_mapping {
                let p = match reg.get(&Hive::User(sid.to_string()), &path, "RemotePath") {
                    Ok(Some(RegData::Sz(p))) => p,
                    _ => String::new(),
                };
                u.not_applicable.push((id, format!("{}: is mapped to {p} by the user; left as is", d.letter)));
                continue;
            }
        }
        u.applies.insert(id);
        let once = d.mode == Mode::Once;
        for (name, data) in [
            ("RemotePath", RegData::Sz(d.path.clone())),
            ("UserName", RegData::Sz(String::new())),
            ("ProviderName", RegData::Sz("Microsoft Windows Network".into())),
            ("ProviderType", RegData::Dword(0x20000)),
            ("ConnectionType", RegData::Dword(1)),
            ("DeferFlags", RegData::Dword(4)),
        ] {
            let mut x = Desire::value(id, &key, &path, name, data);
            x.once = once;
            x.prune = 1;
            push(&mut u.main, x);
        }
        if let Some(label) = &d.label {
            let mut x = Desire::value(id, &key, &label_key(&d.path), "_LabelFromReg", RegData::Sz(label.clone()));
            x.once = once;
            push(&mut u.main, x);
        }
    }
}

/// `LegacyDefaultPrinterMode` 1, once, for users a printers part sets the default printer for (16.24).
pub fn default_printer_mode(u: &mut UserWant, item: &ConfigItem, p: &PrintersSettings, is_admin: bool) {
    let Some((_, skip_admins)) = &p.default_printer else { return };
    if item.skips(DEFAULT_PRINTER_KEY) || (*skip_admins && is_admin) {
        return;
    }
    u.applies.insert(item.id);
    let (path, name) = LEGACY_DEFAULT_PRINTER;
    let mut d = Desire::value(item.id, DEFAULT_PRINTER_KEY, path, name, RegData::Dword(1));
    d.once = true;
    push(&mut u.main, d);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_places() {
        assert_eq!(drive_key('s'), r"Network\S");
        assert_eq!(
            label_key(r"\\files01.corp.example\shared\sub"),
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##files01.corp.example#shared"
        );
        assert!(home("CoreSingleLanguage") && !home("Professional"));
    }
}
