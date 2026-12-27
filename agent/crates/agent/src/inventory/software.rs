//! `software` inventory: the uninstall registry keys plus Chocolatey packages.

use anyhow::Result;
use kajigger_common::validate::clean_text;
use serde::Serialize;
use serde_json::{json, Value};

const MAX_ITEMS: usize = 5000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SoftwareItem {
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    /// `YYYY-MM-DD`.
    pub install_date: Option<String>,
    /// `registry` or `choco`.
    pub source: String,
    pub package_id: Option<String>,
    pub size_bytes: Option<u64>,
    /// SHA-256 of the program's icon as PNG (see `icons.rs`); the server asks for icons it does not have.
    pub icon: Option<String>,
    /// Where the icon is (`DisplayIcon`), already checked; not sent.
    #[serde(skip)]
    pub icon_source: Option<super::icons::IconSource>,
}

/// Registry `InstallDate` (`YYYYMMDD`) to `YYYY-MM-DD`.
/// Whether a key under `HKEY_USERS` is the hive of a person's account (D3-06): a local or domain account
/// (`S-1-5-21-...`) or a Microsoft Entra ID account (`S-1-12-1-...`), not its `_Classes` hive, `.DEFAULT`, or a
/// service account (`S-1-5-18`, `-19`, `-20`).
pub fn is_user_hive(sid: &str) -> bool {
    (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) && !sid.ends_with("_Classes")
}

pub fn parse_install_date(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.len() != 8 || !raw.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let (year, month, day): (u32, u32, u32) =
        (raw[..4].parse().ok()?, raw[4..6].parse().ok()?, raw[6..8].parse().ok()?);
    if !(1980..=2200).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(format!("{:04}-{:02}-{:02}", year, month, day))
}

fn optional(text: String) -> Option<String> {
    let cleaned = clean_text(&text, 256, false);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Sorts and removes duplicates (the same product often appears in more than one hive).
pub fn normalize(mut items: Vec<SoftwareItem>) -> Vec<SoftwareItem> {
    items.sort_by(|a, b| {
        (a.name.to_lowercase(), &a.version, &a.source).cmp(&(b.name.to_lowercase(), &b.version, &b.source))
    });
    items.dedup_by(|a, b| {
        a.name == b.name && a.version == b.version && a.publisher == b.publisher && a.source == b.source
    });
    items.truncate(MAX_ITEMS);
    items
}

#[cfg(windows)]
fn registry_items() -> Vec<SoftwareItem> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
    use winreg::RegKey;

    const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    let mut items = Vec::new();

    let installer_dir = super::icons::expand_env(r"%SystemRoot%\Installer");
    // An MSI-installed program usually leaves `DisplayIcon` empty: Windows Installer keeps its icon as `ProductIcon`
    // under the product's packed code, in `products`.
    let mut read = |parent: &RegKey, products: Option<&RegKey>| {
        for name in parent.enum_keys().flatten().take(MAX_ITEMS) {
            let Ok(key) = parent.open_subkey_with_flags(&name, KEY_READ) else {
                continue;
            };
            let text = |value: &str| key.get_value::<String, _>(value).unwrap_or_default();
            let display_name = clean_text(&text("DisplayName"), 256, false);
            if display_name.is_empty() {
                continue;
            }
            // Hidden components and patches of other products are not "installed software".
            if key.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
                continue;
            }
            if !text("ParentKeyName").is_empty() {
                continue;
            }
            let release_type = text("ReleaseType");
            if ["Security Update", "Update Rollup", "Hotfix"].contains(&release_type.as_str()) {
                continue;
            }
            let size_bytes = key
                .get_value::<u32, _>("EstimatedSize")
                .ok()
                .map(|kb| u64::from(kb) * 1024);
            items.push(SoftwareItem {
                name: display_name,
                version: optional(text("DisplayVersion")),
                publisher: optional(text("Publisher")),
                install_date: parse_install_date(&text("InstallDate")),
                source: "registry".to_string(),
                package_id: None,
                size_bytes,
                icon: None,
                icon_source: super::icons::parse_display_icon(&text("DisplayIcon"), super::icons::expand_env).or_else(
                    || {
                        let products = products?;
                        if key.get_value::<u32, _>("WindowsInstaller").unwrap_or(0) != 1 {
                            return None;
                        }
                        let product = products
                            .open_subkey_with_flags(packed_product_code(&name)?, KEY_READ)
                            .ok()?;
                        let raw: String = product.get_value("ProductIcon").ok()?;
                        super::icons::parse_product_icon(&raw, super::icons::expand_env, &installer_dir)
                    },
                ),
            });
        }
    };

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let machine_products = hklm
        .open_subkey_with_flags(r"SOFTWARE\Classes\Installer\Products", KEY_READ)
        .ok();
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        if let Ok(parent) = hklm.open_subkey_with_flags(UNINSTALL, KEY_READ | view) {
            read(&parent, machine_products.as_ref());
        }
    }
    // Per-user installs of every loaded profile.
    let users = RegKey::predef(HKEY_USERS);
    for sid in users.enum_keys().flatten() {
        if !is_user_hive(&sid) {
            continue;
        }
        if let Ok(parent) = users.open_subkey_with_flags(format!("{sid}\\{UNINSTALL}"), KEY_READ) {
            let products = users
                .open_subkey_with_flags(format!(r"{sid}\Software\Microsoft\Installer\Products"), KEY_READ)
                .ok();
            read(&parent, products.as_ref());
        }
    }
    items
}

/// Windows Installer's packed form of a product code: `{47D89795-2EFC-4BC5-BBF4-DE59E1059816}` becomes
/// `59798D74CFE25CB4BB4FED951E508961` (the first three groups reversed, then each byte's two digits swapped).
pub fn packed_product_code(guid: &str) -> Option<String> {
    let hex: Vec<char> = guid
        .strip_prefix('{')?
        .strip_suffix('}')?
        .chars()
        .filter(|c| *c != '-')
        .collect();
    if hex.len() != 32 || !hex.iter().all(|c| c.is_ascii_hexdigit()) || guid.len() != 38 {
        return None;
    }
    let mut out = String::with_capacity(32);
    for (start, len) in [(0, 8), (8, 4), (12, 4)] {
        out.extend(hex[start..start + len].iter().rev());
    }
    for pair in hex[16..].chunks(2) {
        out.push(pair[1]);
        out.push(pair[0]);
    }
    Some(out.to_ascii_uppercase())
}

#[cfg(not(windows))]
fn registry_items() -> Vec<SoftwareItem> {
    Vec::new()
}

/// Fills in `icon` from each program's `DisplayIcon` (or MSI `ProductIcon`).
fn attach_icons(mut items: Vec<SoftwareItem>) -> Vec<SoftwareItem> {
    let sources: Vec<_> = items.iter().filter_map(|i| i.icon_source.clone()).collect();
    let hashes = super::icons::resolve(&sources);
    for item in &mut items {
        item.icon = item.icon_source.as_ref().and_then(|s| hashes.get(s).cloned());
    }
    items
}

/// The `software` inventory section.
pub async fn collect(safe: crate::safety::SafeMode) -> Result<Value> {
    let mut items = tokio::task::spawn_blocking(|| attach_icons(normalize(registry_items()))).await?;
    match crate::choco::list_installed(crate::choco::repair_permit(safe).as_ref()).await {
        Ok(Some(packages)) => {
            items.extend(packages.into_iter().map(|p| SoftwareItem {
                name: p.id.clone(),
                version: Some(p.version),
                publisher: None,
                install_date: None,
                source: "choco".to_string(),
                package_id: Some(p.id),
                size_bytes: None,
                icon: None,
                icon_source: None,
            }));
        }
        Ok(None) => {}
        Err(e) => log::warn!(target: "inventory", "Chocolatey packages unavailable: {e:#}"),
    }
    Ok(json!({ "items": normalize(items) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entra_id_users_are_read_like_local_and_domain_users() {
        assert!(is_user_hive("S-1-5-21-1-2-3-1001"));
        assert!(is_user_hive("S-1-12-1-1234567-2345678-3456789-4567890"));
        assert!(!is_user_hive("S-1-12-1-1234567-2345678-3456789-4567890_Classes"));
        assert!(!is_user_hive("S-1-5-21-1-2-3-1001_Classes"));
        for other in [".DEFAULT", "S-1-5-18", "S-1-5-19", "S-1-5-20"] {
            assert!(!is_user_hive(other), "{other}");
        }
    }

    fn item(name: &str, version: &str, source: &str) -> SoftwareItem {
        SoftwareItem {
            name: name.into(),
            version: Some(version.into()),
            publisher: None,
            install_date: None,
            source: source.into(),
            package_id: None,
            size_bytes: None,
            icon: None,
            icon_source: None,
        }
    }

    #[test]
    fn packed_product_codes() {
        assert_eq!(
            packed_product_code("{47D89795-2EFC-4BC5-BBF4-DE59E1059816}").as_deref(),
            Some("59798D74CFE25CB4BB4FED951E508961")
        );
        assert_eq!(
            packed_product_code("{ed41cd4e-33bb-400c-ab20-b09388dc83ef}").as_deref(),
            Some("E4DC14DEBB33C004BA020B3988CD38FE")
        );
        for bad in [
            "",
            "Figma",
            "{47D89795-2EFC-4BC5-BBF4-DE59E105981}",
            "{47D89795-2EFC-4BC5-BBF4-DE59E105981G}",
            "47D89795-2EFC-4BC5-BBF4-DE59E1059816",
        ] {
            assert_eq!(packed_product_code(bad), None, "{bad}");
        }
    }

    #[test]
    fn install_dates() {
        assert_eq!(parse_install_date("20240131").as_deref(), Some("2024-01-31"));
        assert_eq!(parse_install_date(" 20240131 ").as_deref(), Some("2024-01-31"));
        for bad in [
            "",
            "2024-01-31",
            "20241301",
            "20240100",
            "1/31/2024",
            "00000000",
            "2024013",
        ] {
            assert_eq!(parse_install_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn duplicates_are_removed_and_order_is_stable() {
        let out = normalize(vec![
            item("Zed", "1", "registry"),
            item("alpha", "2", "registry"),
            item("Zed", "1", "registry"),
            item("Zed", "1", "choco"),
        ]);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].name, "alpha");
    }

    #[test]
    fn item_shape_matches_protocol() {
        let v = serde_json::to_value(item("Git", "2.45", "registry")).expect("json");
        for key in [
            "name",
            "version",
            "publisher",
            "install_date",
            "source",
            "package_id",
            "size_bytes",
            "icon",
        ] {
            assert!(v.get(key).is_some(), "{key}");
        }
        assert!(v["install_date"].is_null());
        assert!(v.get("icon_source").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn registry_has_software() {
        let items = normalize(registry_items());
        assert!(!items.is_empty());
        assert!(items.iter().all(|i| !i.name.is_empty() && i.source == "registry"));
    }
}
