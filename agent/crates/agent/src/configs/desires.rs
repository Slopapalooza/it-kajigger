//! What each type wants (16.3 to 16.17), worked out from its settings and what the device is: registry values per
//! hive, other places, key states decided before anything is written (not applicable, a guard that holds a change
//! back, an image still on its way), warnings, and keys whose earlier changes stay as they are for now.
//!
//! Nothing here writes. Reads go through [`Checked`] and the [`System`] queries.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use kajigger_common::configs::{
    background_service_key, background_value_key, BackgroundSwitch, ConfigBody, ConfigItem, ExplorerPlace, ExplorerSetting, HardeningSwitch, LibraryImage, Mode, OnDomain, PasswordField,
    RegValueData, Restriction, TaskbarSetting, CLASSIC_MENU_CLSID, MODULE_NAMES, NETBT_INTERFACES, ONEDRIVE_CLSID,
    PERSONALIZATION_CSP,
};

use super::engine::{browser_desires, firefox_desires, taskbar_desires, Desire, PlaceDesire, WINDOWS_11_BUILD};
use super::ledger::Written;
use super::sys::{Checked, Hive, Place, RegData, System};

/// The first build of Windows 11 22H2: LSA protection without a UEFI lock (16.14).
pub const LSA_NO_LOCK_BUILD: u32 = 22621;

/// A library image's state on this device (16.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileState {
    /// In place and checked, at this path.
    Present(String),
    /// On its way.
    Waiting,
    Failed(String),
}

/// The library images items name, by version ID; a version not listed is still on its way.
pub type Files = BTreeMap<i64, FileState>;

/// What the machine-scope types want.
#[derive(Default)]
pub struct Want {
    pub desires: Vec<Desire>,
    pub places: Vec<PlaceDesire>,
    /// Key states decided up front: `(owner, key, state, detail)`.
    pub keys: Vec<(i64, String, kajigger_common::configs::ItemState, String)>,
    pub warnings: Vec<(i64, String)>,
    /// `(owner, key)` whose recorded changes stay as they are this pass (neither undone nor written).
    pub held: BTreeSet<(i64, String)>,
    /// Services whose running state an item wants: `(owner, key, name, running)`.
    pub services: Vec<(i64, String, String, bool)>,
    /// Items with time servers, for the resync and the daily check.
    pub ntp: Vec<(i64, Vec<String>)>,
}

use kajigger_common::configs::ItemState;

impl Want {
    fn key(&mut self, owner: i64, key: &str, state: ItemState, detail: impl Into<String>) {
        self.keys.push((owner, key.to_string(), state, detail.into()));
    }

    fn hold(&mut self, owner: i64, key: &str) {
        self.held.insert((owner, key.to_string()));
    }

    fn value(&mut self, owner: i64, key: &str, path: &str, name: &str, data: RegData) -> &mut Desire {
        self.desires.push(Desire::value(owner, key, path, name, data));
        self.desires.last_mut().expect("just pushed")
    }

    fn place(&mut self, owner: i64, key: &str, place: Place, want: Value) -> &mut PlaceDesire {
        self.places.push(PlaceDesire {
            owner,
            key: key.to_string(),
            place,
            want,
            once: false,
            keep: false,
            revision: 0,
            absent_ok: false,
        });
        self.places.last_mut().expect("just pushed")
    }
}

/// UTF-16LE with a terminating NUL, as hex.
fn utf16_hex(texts: &[&str], extra_nul: bool) -> String {
    let mut bytes = Vec::new();
    for t in texts {
        for u in t.encode_utf16().chain(std::iter::once(0)) {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
    }
    if extra_nul {
        bytes.extend_from_slice(&[0, 0]);
    }
    crate::library::hex(&bytes)
}

/// The registry data a `registry` value writes (16.7).
pub fn reg_data(d: &RegValueData) -> RegData {
    match d {
        RegValueData::Sz(t) => RegData::Sz(t.clone()),
        RegValueData::Dword(n) => RegData::Dword(*n),
        RegValueData::ExpandSz(t) => RegData::Raw {
            ty: 2,
            hex: utf16_hex(&[t], false),
        },
        RegValueData::Qword(n) => RegData::Raw {
            ty: 11,
            hex: crate::library::hex(&n.to_le_bytes()),
        },
        RegValueData::MultiSz(list) => {
            let texts: Vec<&str> = list.iter().map(String::as_str).collect();
            RegData::Raw {
                ty: 7,
                hex: if texts.is_empty() {
                    "00000000".into()
                } else {
                    utf16_hex(&texts, true)
                },
            }
        }
        RegValueData::Binary(b) => RegData::Raw {
            ty: 3,
            hex: crate::library::hex(b),
        },
    }
}

fn enterprise_like(edition: &str) -> bool {
    let e = edition.to_ascii_lowercase();
    e.contains("enterprise") || e.contains("education")
}

fn server(edition: &str) -> bool {
    edition.to_ascii_lowercase().starts_with("server")
}

/// The machine-scope wants of every item (user-scope types contribute their machine parts: the lock screen).
pub fn machine(sys: &dyn System, reg: &Checked<'_>, items: &[ConfigItem], files: &Files) -> Want {
    let mut w = Want::default();
    let build = sys.windows_build();
    let edition = sys.edition();
    let location_off = items
        .iter()
        .any(|i| matches!(&i.body, Ok(ConfigBody::Restrictions(r)) if r.get(Restriction::Location) == Some("off")));
    for item in items {
        let Ok(body) = &item.body else { continue };
        let id = item.id;
        let skip = |k: &str| item.skips(k);
        match body {
            ConfigBody::Browser(b) => w.desires.extend(browser_desires(item, b)),
            ConfigBody::Firefox(f) => w.desires.extend(firefox_desires(item, f)),
            ConfigBody::Registry(r) if !r.user => {
                for v in &r.values {
                    let key = v.key(false);
                    if skip(&key) {
                        continue;
                    }
                    // Checked again here: the agent never trusts what it is sent.
                    if let Some(why) = kajigger_common::configs::registry_refused(&v.path, Some(&v.name), false) {
                        w.key(id, &key, ItemState::Failed, why);
                        continue;
                    }
                    let mut d = match &v.data {
                        Some(data) => Desire::value(id, &key, &v.path, &v.name, reg_data(data)),
                        None => Desire::value(id, &key, &v.path, &v.name, RegData::Dword(0)),
                    };
                    if v.data.is_none() {
                        d.want = Written::Absent;
                    }
                    w.desires.push(d);
                }
            }
            ConfigBody::ScreenLock(l) => {
                use kajigger_common::configs::POLICIES_SYSTEM as P;
                if let Some(m) = l.inactivity_lock_minutes.filter(|_| !skip("screen_lock:inactivity")) {
                    w.value(
                        id,
                        "screen_lock:inactivity",
                        P,
                        "InactivityTimeoutSecs",
                        RegData::Dword(m * 60),
                    )
                    .restart = true;
                }
                if let Some((title, text)) = l.banner.as_ref().filter(|_| !skip("screen_lock:banner")) {
                    w.value(
                        id,
                        "screen_lock:banner",
                        P,
                        "LegalNoticeCaption",
                        RegData::Sz(title.clone()),
                    );
                    w.value(
                        id,
                        "screen_lock:banner",
                        P,
                        "LegalNoticeText",
                        RegData::Sz(text.clone()),
                    );
                }
                if let Some(h) = l.hide_last_user.filter(|_| !skip("screen_lock:hide_last_user")) {
                    w.value(
                        id,
                        "screen_lock:hide_last_user",
                        P,
                        "DontDisplayLastUserName",
                        RegData::Dword(u32::from(h)),
                    );
                }
                if let Some(c) = l.require_ctrl_alt_del.filter(|_| !skip("screen_lock:ctrl_alt_del")) {
                    w.value(
                        id,
                        "screen_lock:ctrl_alt_del",
                        P,
                        "DisableCAD",
                        RegData::Dword(u32::from(!c)),
                    );
                }
            }
            ConfigBody::Restrictions(r) => restrictions(&mut w, sys, item, r, &edition),
            ConfigBody::Hardening(h) => {
                for (sw, on) in &h.switches {
                    let key = sw.key();
                    if skip(&key) {
                        continue;
                    }
                    hardening(&mut w, reg, id, *sw, *on, build);
                }
            }
            ConfigBody::Time(t) => {
                let dc = sys.domain_controller();
                'zone: {
                    if (t.time_zone.is_some() || t.automatic_time_zone.is_some()) && !skip("time:time_zone") {
                        let k = "time:time_zone";
                        let auto = t.automatic_time_zone == Some(true);
                        if let Some(tz) = &t.time_zone {
                            let zones = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones";
                            match reg.subkeys(&Hive::Machine, zones) {
                                Ok(Some(list)) if list.iter().any(|z| z.eq_ignore_ascii_case(tz)) => {
                                    let p = w.place(id, k, Place::TimeZone, json!(tz));
                                    p.keep = true;
                                    p.once = true;
                                    p.revision = item.revision;
                                }
                                Ok(_) => {
                                    w.key(
                                        id,
                                        k,
                                        ItemState::Failed,
                                        format!("this Windows does not know the time zone \"{tz}\""),
                                    );
                                    break 'zone;
                                }
                                Err(e) => {
                                    w.key(id, k, ItemState::Failed, format!("the time zones cannot be read: {e}"));
                                    break 'zone;
                                }
                            }
                        }
                        let start = if auto { 3 } else { 4 };
                        // Part of the goal state when a zone is set; a setting of its own otherwise.
                        w.value(
                            id,
                            k,
                            r"SYSTEM\CurrentControlSet\Services\tzautoupdate",
                            "Start",
                            RegData::Dword(start),
                        )
                        .keep = t.time_zone.is_some();
                        if auto {
                            let denied = reg
                            .get(
                                &Hive::Machine,
                                r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
                                "Value",
                            )
                            .ok()
                            .flatten()
                            .is_some_and(|v| v == RegData::Sz("Deny".into()));
                            if denied || location_off {
                                w.warnings.push((
                                    id,
                                    "Location is off on this device, so Windows cannot set the time zone by itself."
                                        .into(),
                                ));
                            }
                        }
                    }
                }
                if let Some(n) = t.ntp.as_ref().filter(|_| !skip("time:ntp")) {
                    let k = "time:ntp";
                    if dc {
                        w.key(id, k, ItemState::NotApplicable, "this device is a domain controller");
                    } else if n.on_domain == OnDomain::Skip && sys.ad_joined() {
                        w.key(
                            id,
                            k,
                            ItemState::NotApplicable,
                            "joined to a domain; the clock follows the domain",
                        );
                    } else {
                        let servers: Vec<String> = n.servers.iter().map(|s| format!("{s},0x9")).collect();
                        let base = r"SYSTEM\CurrentControlSet\Services\W32Time";
                        w.value(
                            id,
                            k,
                            &format!(r"{base}\Parameters"),
                            "NtpServer",
                            RegData::Sz(servers.join(" ")),
                        );
                        w.value(id, k, &format!(r"{base}\Parameters"), "Type", RegData::Sz("NTP".into()));
                        w.value(
                            id,
                            k,
                            &format!(r"{base}\TimeProviders\NtpClient"),
                            "SpecialPollInterval",
                            RegData::Dword(n.interval_minutes * 60),
                        );
                        w.value(id, k, base, "Start", RegData::Dword(2));
                        w.ntp.push((id, n.servers.clone()));
                    }
                }
            }
            ConfigBody::Wallpaper(wp) => {
                if let Some(img) = wp.lock_screen.as_ref().filter(|_| !skip("wallpaper:lock_screen")) {
                    lock_screen(&mut w, sys, reg, id, img, files, &edition);
                }
                if let Some(d) = wp.desktop.as_ref().filter(|_| !skip("wallpaper:desktop")) {
                    match files.get(&d.file.version_id) {
                        Some(FileState::Present(_)) => {}
                        Some(FileState::Failed(why)) => {
                            w.key(id, "wallpaper:desktop", ItemState::Failed, why.clone());
                            w.hold(id, "wallpaper:desktop");
                        }
                        _ => {
                            w.key(
                                id,
                                "wallpaper:desktop",
                                ItemState::WaitingDownload,
                                "the image is on its way",
                            );
                            w.hold(id, "wallpaper:desktop");
                        }
                    }
                }
            }
            ConfigBody::Power(p) => power(&mut w, sys, reg, items, item, p),
            ConfigBody::OneDrive(o) => super::desires3::onedrive(&mut w, sys, item, o),
            ConfigBody::RemoteDesktop(r) => super::desires3::remote_desktop(&mut w, reg, item, r, &edition),
            ConfigBody::Office(o) => super::desires3::office_machine(&mut w, reg, item, o),
            ConfigBody::LocalAccounts(a) => accounts(&mut w, sys, item, a),
            ConfigBody::PasswordPolicy(p) => {
                let dc = sys.domain_controller();
                let ad = sys.ad_joined();
                let forever = !dc && !(ad && p.on_domain == OnDomain::Skip) && locked_until_unlocked(sys, items);
                for (f, v) in &p.fields {
                    let key = f.key();
                    if skip(&key) {
                        continue;
                    }
                    let lockout = matches!(f, PasswordField::LockoutThreshold | PasswordField::LockoutDurationMinutes);
                    if forever && lockout {
                        w.key(id, &key, ItemState::Failed, LOCKED_UNTIL_UNLOCKED);
                        w.hold(id, &key);
                    } else if dc {
                        w.key(id, &key, ItemState::NotApplicable, "this device is a domain controller");
                    } else if ad && p.on_domain == OnDomain::Skip {
                        w.key(
                            id,
                            &key,
                            ItemState::NotApplicable,
                            "joined to a domain; the domain's password policy applies",
                        );
                    } else {
                        w.place(
                            id,
                            &key,
                            Place::PasswordPolicy {
                                field: f.as_str().into(),
                            },
                            json!(v),
                        );
                    }
                }
            }
            ConfigBody::FeaturesServices(f) => {
                for (name, on) in &f.features {
                    let key = format!("feature:{}", name.to_lowercase());
                    if skip(&key) {
                        continue;
                    }
                    if let Some(why) = kajigger_common::configs::feature_refused(name) {
                        w.key(id, &key, ItemState::Failed, why);
                        continue;
                    }
                    w.place(
                        id,
                        &key,
                        Place::Feature { name: name.clone() },
                        json!(if *on { "enabled" } else { "disabled" }),
                    );
                }
                for s in &f.services {
                    let key = format!("service:{}", s.name.to_lowercase());
                    if skip(&key) {
                        continue;
                    }
                    if let Some(why) = kajigger_common::configs::service_refused(&s.name) {
                        w.key(id, &key, ItemState::Failed, why);
                        continue;
                    }
                    w.place(
                        id,
                        &key,
                        Place::Service { name: s.name.clone() },
                        json!({ "startup": s.startup.as_str() }),
                    );
                    if let Some(r) = s.running {
                        w.services.push((id, key, s.name.clone(), r));
                    }
                }
            }
            ConfigBody::BackgroundActivity(b) => {
                for (sw, off) in &b.switches {
                    background(&mut w, id, *sw, *off, &skip);
                }
            }
            _ => {}
        }
    }
    // The first (strongest) item wanting a place keeps it.
    let mut seen = BTreeSet::new();
    w.desires.retain(|d| {
        seen.insert((
            d.path.to_ascii_lowercase(),
            d.name.as_ref().map(|n| n.to_ascii_lowercase()),
        ))
    });
    let mut seen = BTreeSet::new();
    w.places.retain(|p| seen.insert(p.place.clone()));
    w
}

fn restrictions(
    w: &mut Want,
    sys: &dyn System,
    item: &ConfigItem,
    r: &kajigger_common::configs::RestrictionsSettings,
    edition: &str,
) {
    let id = item.id;
    for (field, choice) in &r.fields {
        let key = field.key();
        if item.skips(&key) {
            continue;
        }
        match field {
            Restriction::ConsumerFeatures if !enterprise_like(edition) => {
                w.key(
                    id,
                    &key,
                    ItemState::NotApplicable,
                    format!("Windows {edition} ignores this setting"),
                );
                continue;
            }
            Restriction::DiagnosticData if *choice == "security" && !enterprise_like(edition) && !server(edition) => {
                w.warnings
                    .push((id, format!("Windows {edition} treats Security as Required.")));
            }
            Restriction::MicrosoftAccounts if *choice == "blocked" => match sys.microsoft_accounts() {
                Ok(list) if !list.is_empty() => {
                    w.key(
                        id,
                        &key,
                        ItemState::Failed,
                        format!(
                            "these accounts sign in with a Microsoft account and would be locked out: {}",
                            list.join(", ")
                        ),
                    );
                    w.hold(id, &key);
                    continue;
                }
                Ok(_) => {}
                Err(e) => {
                    w.key(
                        id,
                        &key,
                        ItemState::Failed,
                        format!("the local accounts cannot be read: {e}"),
                    );
                    w.hold(id, &key);
                    continue;
                }
            },
            _ => {}
        }
        for (path, name, v) in field.values(choice) {
            w.value(id, &key, &path, name, RegData::Dword(v));
        }
    }
}

/// One switch of `background_activity` (16.41). A service or task this Windows does not have is as good as off.
fn background(w: &mut Want, id: i64, sw: BackgroundSwitch, off: bool, skip: &dyn Fn(&str) -> bool) {
    if !off {
        // Nothing is written: holding the keys keeps weaker configurations from turning it off here.
        for key in sw.keys().iter().filter(|k| !skip(k)) {
            w.key(id, key, ItemState::Applied, "");
        }
        return;
    }
    let key = sw.task_key();
    if !skip(&key) {
        for path in sw.tasks() {
            let task = Place::Task { path: (*path).into() };
            w.place(id, &key, task, json!(false)).absent_ok = true;
        }
    }
    for name in sw.services() {
        let key = background_service_key(name);
        if skip(&key) {
            continue;
        }
        let service = Place::Service { name: (*name).into() };
        w.place(id, &key, service, json!({ "startup": "disabled" })).absent_ok = true;
        w.services.push((id, key, (*name).into(), false));
    }
    for (path, name, data) in sw.values() {
        let key = background_value_key(path, name);
        if !skip(&key) {
            w.value(id, &key, path, name, RegData::Dword(*data));
        }
    }
}

fn hardening(w: &mut Want, reg: &Checked<'_>, id: i64, sw: HardeningSwitch, on: bool, build: u32) {
    let key = sw.key();
    match sw {
        HardeningSwitch::Smb1Off => {
            let p = w.place(
                id,
                &key,
                Place::Feature {
                    name: "SMB1Protocol".into(),
                },
                json!(if on { "disabled" } else { "enabled" }),
            );
            p.absent_ok = on;
        }
        HardeningSwitch::NetbiosOff => match reg.subkeys(&Hive::Machine, NETBT_INTERFACES) {
            Ok(Some(list)) => {
                for iface in list.iter().filter(|n| n.to_ascii_lowercase().starts_with("tcpip_")) {
                    w.value(
                        id,
                        &key,
                        &format!(r"{NETBT_INTERFACES}\{iface}"),
                        "NetbiosOptions",
                        RegData::Dword(if on { 2 } else { 0 }),
                    );
                }
            }
            Ok(None) => w.key(
                id,
                &key,
                ItemState::NotApplicable,
                "this device has no NetBIOS over TCP/IP",
            ),
            Err(e) => w.key(
                id,
                &key,
                ItemState::Failed,
                format!("the network adapters cannot be read: {e}"),
            ),
        },
        HardeningSwitch::LsaProtection if build < LSA_NO_LOCK_BUILD => w.key(
            id,
            &key,
            ItemState::NotApplicable,
            "LSA protection without a UEFI lock needs Windows 11 22H2 or later",
        ),
        _ => {
            for (path, name, when_on, when_off) in sw.values() {
                let Some(v) = (if on { when_on } else { when_off }) else {
                    continue;
                };
                w.value(id, &key, path, name, RegData::Dword(v)).restart = sw.needs_restart();
            }
            if sw == HardeningSwitch::PsModuleLogging && on {
                for k in MODULE_NAMES {
                    w.value(id, &key, k, "*", RegData::Sz("*".into()));
                }
            }
        }
    }
}

fn lock_screen(
    w: &mut Want,
    sys: &dyn System,
    reg: &Checked<'_>,
    id: i64,
    img: &LibraryImage,
    files: &Files,
    edition: &str,
) {
    let k = "wallpaper:lock_screen";
    let core_install = reg
        .get(
            &Hive::Machine,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "InstallationType",
        )
        .ok()
        .flatten()
        .is_some_and(|v| v == RegData::Sz("Server Core".into()));
    if edition.to_ascii_lowercase().starts_with("core") {
        w.key(
            id,
            k,
            ItemState::NotApplicable,
            "Windows Home does not take a lock screen image",
        );
        return;
    }
    if core_install {
        w.key(id, k, ItemState::NotApplicable, "this server has no desktop");
        return;
    }
    let _ = sys;
    match files.get(&img.version_id) {
        Some(FileState::Present(path)) => {
            w.value(
                id,
                k,
                PERSONALIZATION_CSP,
                "LockScreenImagePath",
                RegData::Sz(path.clone()),
            );
            w.value(
                id,
                k,
                PERSONALIZATION_CSP,
                "LockScreenImageUrl",
                RegData::Sz(path.clone()),
            );
            w.value(id, k, PERSONALIZATION_CSP, "LockScreenImageStatus", RegData::Dword(1));
            if reg
                .get(
                    &Hive::Machine,
                    r"SOFTWARE\Policies\Microsoft\Windows\Personalization",
                    "LockScreenImage",
                )
                .ok()
                .flatten()
                .is_some()
            {
                w.warnings
                    .push((id, "Group Policy sets the lock screen image; Windows uses that.".into()));
            }
        }
        Some(FileState::Failed(why)) => {
            w.key(id, k, ItemState::Failed, why.clone());
            w.hold(id, k);
        }
        _ => {
            w.key(id, k, ItemState::WaitingDownload, "the image is on its way");
            w.hold(id, k);
        }
    }
}

fn power(
    w: &mut Want,
    sys: &dyn System,
    reg: &Checked<'_>,
    items: &[ConfigItem],
    item: &ConfigItem,
    p: &kajigger_common::configs::PowerSettings,
) {
    let id = item.id;
    let caps = sys.power_caps();
    // The plan the values go into: the one the items set, else the active one (16.9).
    let scheme = values_scheme(sys, items);
    if let Some(plan) = p.plan.filter(|_| !item.skips("power:plan")) {
        if sys.power_scheme_exists(plan.guid()) {
            w.place(id, "power:plan", Place::PowerPlan, json!(plan.guid()));
        } else {
            w.key(
                id,
                "power:plan",
                ItemState::NotApplicable,
                "this device has only the Balanced plan",
            );
        }
    }
    if let Some(h) = p.hibernate.filter(|_| !item.skips("power:hibernate")) {
        if caps.hibernate {
            w.place(id, "power:hibernate", Place::Hibernate, json!(h));
        } else {
            w.key(
                id,
                "power:hibernate",
                ItemState::NotApplicable,
                "this device cannot hibernate",
            );
        }
    }
    for v in &p.values {
        let key = v.key();
        if item.skips(&key) {
            continue;
        }
        if !v.ac && !caps.battery {
            w.key(id, &key, ItemState::NotApplicable, "this device has no battery");
            continue;
        }
        if v.field.field == "lid" && !caps.lid {
            w.key(id, &key, ItemState::NotApplicable, "this device has no lid");
            continue;
        }
        if v.field.field == "hibernate_minutes" && !caps.hibernate {
            w.key(id, &key, ItemState::NotApplicable, "this device cannot hibernate");
            continue;
        }
        let policy = reg
            .get(
                &Hive::Machine,
                &format!(r"SOFTWARE\Policies\Microsoft\Power\PowerSettings\{}", v.field.setting),
                if v.ac { "ACSettingIndex" } else { "DCSettingIndex" },
            )
            .ok()
            .flatten();
        if policy.is_some() {
            w.warnings.push((
                id,
                format!(
                    "Group Policy sets {}; Windows uses that value.",
                    key.trim_start_matches("power:")
                ),
            ));
        }
        let Some(scheme) = scheme.clone() else {
            w.key(id, &key, ItemState::Failed, "could not read the active power plan");
            w.hold(id, &key);
            continue;
        };
        w.place(
            id,
            &key,
            Place::PowerValue {
                scheme,
                subgroup: v.field.subgroup.into(),
                setting: v.field.setting.into(),
                ac: v.ac,
            },
            json!(v.value),
        );
    }
}

/// The power plan timeouts and actions are written to (16.9): the plan an item sets (the first that does and does
/// not skip `power:plan`, when this device has it), else the plan active now. `None` when that cannot be read.
fn values_scheme(sys: &dyn System, items: &[ConfigItem]) -> Option<String> {
    let set = items.iter().find_map(|item| match &item.body {
        Ok(ConfigBody::Power(p)) if !item.skips("power:plan") => p.plan,
        _ => None,
    });
    match set {
        Some(plan) if sys.power_scheme_exists(plan.guid()) => Some(plan.guid().to_string()),
        _ => sys
            .place_read(&Place::PowerPlan)
            .ok()
            .flatten()
            .and_then(|v| v.as_str().map(str::to_ascii_lowercase)),
    }
}

const LOCKED_UNTIL_UNLOCKED: &str = "with this lockout threshold, a locked account would stay locked until an \
     administrator unlocks it (lockout duration 0), which can lock out the built-in Administrator; set \
     lockout_duration_minutes to at least 1. Nothing was changed";

/// Whether the lockout threshold and duration the device would have after the pass (what the items set, else what
/// it has now) lock accounts until an administrator unlocks them (16.16). Each field is taken from the first item
/// that sets it and does not skip it, as the server's `skip` says.
fn locked_until_unlocked(sys: &dyn System, items: &[ConfigItem]) -> bool {
    let wanted = |field: PasswordField| {
        items.iter().find_map(|item| match &item.body {
            Ok(ConfigBody::PasswordPolicy(p)) if !item.skips(&field.key()) => p.get(field),
            _ => None,
        })
    };
    let current = |field: PasswordField| {
        sys.place_read(&Place::PasswordPolicy {
            field: field.as_str().into(),
        })
        .ok()
        .flatten()
        .and_then(|v| v.as_u64())
    };
    let threshold = wanted(PasswordField::LockoutThreshold)
        .map(u64::from)
        .or_else(|| current(PasswordField::LockoutThreshold));
    let duration = wanted(PasswordField::LockoutDurationMinutes)
        .map(u64::from)
        .or_else(|| current(PasswordField::LockoutDurationMinutes));
    threshold.is_some_and(|t| t > 0) && duration == Some(0)
}

fn accounts(w: &mut Want, sys: &dyn System, item: &ConfigItem, a: &kajigger_common::configs::LocalAccountsSettings) {
    let id = item.id;
    let keys = a.keys();
    if sys.domain_controller() {
        for k in keys.iter().filter(|k| !item.skips(k)) {
            w.key(id, k, ItemState::NotApplicable, "this device is a domain controller");
        }
        return;
    }
    if let Some(name) = a
        .rename_to
        .as_ref()
        .filter(|_| !item.skips("accounts:administrator.name"))
    {
        let k = "accounts:administrator.name";
        let current = sys.account(500).ok().flatten().map(|acc| acc.name);
        let taken =
            current.as_deref().is_none_or(|c| !c.eq_ignore_ascii_case(name)) && sys.name_taken(name).unwrap_or(false);
        if taken {
            w.key(
                id,
                k,
                ItemState::Failed,
                format!("the name {name} is taken on this device"),
            );
            w.hold(id, k);
        } else {
            let p = w.place(id, k, Place::AccountName { rid: 500 }, json!(name));
            p.once = true;
            p.keep = true;
            p.revision = item.revision;
        }
    }
    if let Some(d) = a
        .administrator_disabled
        .filter(|_| !item.skips("accounts:administrator.disabled"))
    {
        let k = "accounts:administrator.disabled";
        let enabled_now = sys.account(500).ok().flatten().is_some_and(|acc| !acc.disabled);
        if d && enabled_now && sys.other_admins().unwrap_or(0) == 0 {
            w.key(
                id,
                k,
                ItemState::Failed,
                "it is the only enabled administrator on this device, so it was left on",
            );
            w.hold(id, k);
        } else {
            w.place(id, k, Place::AccountDisabled { rid: 500 }, json!(d));
        }
    }
    if let Some(d) = a.guest_disabled.filter(|_| !item.skips("accounts:guest.disabled")) {
        w.place(
            id,
            "accounts:guest.disabled",
            Place::AccountDisabled { rid: 501 },
            json!(d),
        );
    }
}

// ------------------------------------------------------------------------------------------------------- users

/// What the user-scope types want in one profile.
#[derive(Default)]
pub struct UserWant {
    /// In `HKU\<sid>` (or the default profile).
    pub main: Vec<Desire>,
    /// In `HKU\<sid>_Classes`.
    pub classes: Vec<Desire>,
    /// Items that apply to this user.
    pub applies: BTreeSet<i64>,
    /// `(owner, detail)` for values that do not apply to this user (worst taken per item).
    pub not_applicable: Vec<(i64, String)>,
    /// Desktop wallpaper written: the tray should set it.
    pub wallpaper: bool,
    /// `(owner, key, detail)` for values the agent refuses to write (16.7): reported `failed`, as on the machine.
    pub failed: Vec<(i64, String, String)>,
}

/// The user-scope wants of every item for one profile. `classes_loaded` is whether the user's classes hive can be
/// read (OneDrive entries live there); `None` for the default profile, which gets `once` values only and nothing
/// in a classes hive.
#[allow(clippy::too_many_arguments)]
pub fn user(
    sys: &dyn System,
    reg: &Checked<'_>,
    items: &[ConfigItem],
    sid: Option<&str>,
    is_admin: bool,
    classes_loaded: bool,
    files: &Files,
    ours: &dyn Fn(&str, &str) -> bool,
) -> UserWant {
    let mut u = UserWant::default();
    let build = sys.windows_build();
    let default_only = sid.is_none();
    let push = |list: &mut Vec<Desire>, d: Desire| {
        if !list
            .iter()
            .any(|x| x.path.eq_ignore_ascii_case(&d.path) && x.name == d.name)
        {
            list.push(d);
        }
    };
    for item in items {
        let Ok(body) = &item.body else { continue };
        let id = item.id;
        match body {
            ConfigBody::Taskbar(t) => {
                if t.skip_admins && is_admin {
                    continue;
                }
                let mine = taskbar_desires(item, t, build, default_only);
                if mine.is_empty() {
                    if t.values.iter().all(|v| v.setting == TaskbarSetting::StartAlignment) && build < WINDOWS_11_BUILD
                    {
                        u.not_applicable.push((id, "needs Windows 11".into()));
                    }
                    continue;
                }
                u.applies.insert(id);
                for d in mine {
                    push(&mut u.main, d);
                }
            }
            ConfigBody::Registry(r) if r.user => {
                if r.skip_admins && is_admin {
                    continue;
                }
                u.applies.insert(id);
                for v in &r.values {
                    let key = v.key(true);
                    if item.skips(&key) || (default_only && v.mode != Mode::Once) {
                        continue;
                    }
                    // Checked again here: the agent never trusts what it is sent.
                    if let Some(why) = kajigger_common::configs::registry_refused(&v.path, Some(&v.name), true) {
                        u.failed.push((id, key, why));
                        continue;
                    }
                    let mut d = match &v.data {
                        Some(data) => Desire::value(id, &key, &v.path, &v.name, reg_data(data)),
                        None => Desire::value(id, &key, &v.path, &v.name, RegData::Dword(0)),
                    };
                    if v.data.is_none() {
                        d.want = Written::Absent;
                    }
                    d.once = v.mode == Mode::Once;
                    push(&mut u.main, d);
                }
            }
            ConfigBody::Explorer(e) => {
                if e.skip_admins && is_admin {
                    continue;
                }
                for v in &e.values {
                    let key = v.setting.key();
                    if item.skips(&key) || (default_only && v.mode != Mode::Once) {
                        continue;
                    }
                    let win10 = build < WINDOWS_11_BUILD;
                    if win10 && (!v.setting.on_windows_10() || (v.setting == ExplorerSetting::LaunchTo && v.data == 3))
                    {
                        u.not_applicable
                            .push((id, format!("{} needs Windows 11", v.setting.as_str())));
                        continue;
                    }
                    let once = v.mode == Mode::Once;
                    match v.setting.place() {
                        ExplorerPlace::User { path, name } => {
                            u.applies.insert(id);
                            let mut d = Desire::value(id, &key, path, name, RegData::Dword(v.data));
                            d.once = once;
                            push(&mut u.main, d);
                        }
                        _ if default_only => {}
                        ExplorerPlace::ClassicMenu => {
                            u.applies.insert(id);
                            let path = format!(r"CLSID\{CLASSIC_MENU_CLSID}\InprocServer32");
                            let mut d = Desire::value(id, &key, &path, "", RegData::Sz(String::new()));
                            if v.data == 0 {
                                d.want = Written::Absent;
                            }
                            d.once = once;
                            d.prune = 2;
                            push(&mut u.classes, d);
                        }
                        ExplorerPlace::NavPane { clsid } => {
                            let targets: Vec<String> = if clsid == ONEDRIVE_CLSID {
                                if !classes_loaded {
                                    // Found once the user is signed in; until then it waits like the rest.
                                    u.applies.insert(id);
                                    vec![clsid.to_string()]
                                } else {
                                    onedrive_entries(reg, sid.unwrap_or(""))
                                }
                            } else if reg
                                .subkeys(&Hive::Machine, &format!(r"SOFTWARE\Classes\CLSID\{clsid}"))
                                .ok()
                                .flatten()
                                .is_some()
                            {
                                vec![clsid.to_string()]
                            } else {
                                Vec::new()
                            };
                            if targets.is_empty() {
                                u.not_applicable
                                    .push((id, format!("{} is not on this device", v.setting.as_str())));
                                continue;
                            }
                            u.applies.insert(id);
                            for t in targets {
                                let mut d = Desire::value(
                                    id,
                                    &key,
                                    &format!(r"CLSID\{t}"),
                                    "System.IsPinnedToNameSpaceTree",
                                    RegData::Dword(v.data),
                                );
                                d.once = once;
                                push(&mut u.classes, d);
                            }
                        }
                    }
                }
            }
            ConfigBody::Wallpaper(wp) => {
                let Some(desk) = wp.desktop.as_ref().filter(|_| !item.skips("wallpaper:desktop")) else {
                    continue;
                };
                if wp.skip_admins && is_admin {
                    continue;
                }
                if default_only && desk.mode != Mode::Once {
                    continue;
                }
                let Some(FileState::Present(path)) = files.get(&desk.file.version_id) else {
                    continue;
                };
                u.applies.insert(id);
                let (style, tile) = desk.style.values();
                for (name, data) in [
                    ("Wallpaper", path.as_str()),
                    ("WallpaperStyle", style),
                    ("TileWallpaper", tile),
                ] {
                    let mut d = Desire::value(
                        id,
                        "wallpaper:desktop",
                        r"Control Panel\Desktop",
                        name,
                        RegData::Sz(data.into()),
                    );
                    d.once = desk.mode == Mode::Once;
                    push(&mut u.main, d);
                }
                u.wallpaper = true;
            }
            ConfigBody::MappedDrives(m) => super::desires3::drives(&mut u, reg, item, m, sid, is_admin, ours),
            ConfigBody::Office(o) if !default_only => super::desires3::office_user(&mut u, reg, item, o, is_admin),
            ConfigBody::Printers(p) => super::desires3::default_printer_mode(&mut u, item, p, is_admin),
            _ => {}
        }
    }
    u
}

/// The user's OneDrive entries in their classes hive: the personal one, and the work ones registered under
/// `Explorer\Desktop\NameSpace` whose CLSID has a pin value and a name starting with "OneDrive".
fn onedrive_entries(reg: &Checked<'_>, sid: &str) -> Vec<String> {
    let classes = Hive::User(format!("{sid}{}", super::sys::CLASSES_SUFFIX));
    let user = Hive::User(sid.to_string());
    let pinned = |clsid: &str| {
        reg.get(&classes, &format!(r"CLSID\{clsid}"), "System.IsPinnedToNameSpaceTree")
            .ok()
            .flatten()
            .is_some()
    };
    let mut out = Vec::new();
    if pinned(ONEDRIVE_CLSID) {
        out.push(ONEDRIVE_CLSID.to_string());
    }
    let ns = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace";
    for clsid in reg.subkeys(&user, ns).ok().flatten().unwrap_or_default() {
        if out.iter().any(|x| x.eq_ignore_ascii_case(&clsid)) || !pinned(&clsid) {
            continue;
        }
        let named = reg
            .get(&classes, &format!(r"CLSID\{clsid}"), "")
            .ok()
            .flatten()
            .is_some_and(|v| matches!(v, RegData::Sz(t) if t.starts_with("OneDrive")));
        if named {
            out.push(clsid);
        }
    }
    out
}
