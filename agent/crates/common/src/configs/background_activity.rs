//! Microsoft's background services and scheduled tasks that Windows works without, turned off (protocol section 16.41).
//! What each switch touches is fixed here: a part names switches, never a service, task, or registry value of its own.

use serde_json::{Map, Value};

use super::stage2::{only, opt_flag};

pub const CAPABILITY_BACKGROUND_ACTIVITY: &str = "config.background_activity";

const APP_COMPAT: &str = r"SOFTWARE\Policies\Microsoft\Windows\AppCompat";

/// One switch, `true` for off. The order is the one they are applied in: a service comes before the ones it needs, so
/// each can be stopped (media sharing needs the search service).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackgroundSwitch {
    CompatibilityAppraiserOff,
    ErrorReportingOff,
    TelemetryServiceOff,
    CustomerExperienceOff,
    CompatibilityAssistantOff,
    SysmainOff,
    MediaSharingOff,
    SearchIndexingOff,
    UpdateSharingOff,
    OfflineMapsOff,
    XboxOff,
    WidgetsOff,
}

impl BackgroundSwitch {
    pub const ALL: [BackgroundSwitch; 12] = [
        BackgroundSwitch::CompatibilityAppraiserOff,
        BackgroundSwitch::ErrorReportingOff,
        BackgroundSwitch::TelemetryServiceOff,
        BackgroundSwitch::CustomerExperienceOff,
        BackgroundSwitch::CompatibilityAssistantOff,
        BackgroundSwitch::SysmainOff,
        BackgroundSwitch::MediaSharingOff,
        BackgroundSwitch::SearchIndexingOff,
        BackgroundSwitch::UpdateSharingOff,
        BackgroundSwitch::OfflineMapsOff,
        BackgroundSwitch::XboxOff,
        BackgroundSwitch::WidgetsOff,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            BackgroundSwitch::CompatibilityAppraiserOff => "compatibility_appraiser_off",
            BackgroundSwitch::ErrorReportingOff => "error_reporting_off",
            BackgroundSwitch::TelemetryServiceOff => "telemetry_service_off",
            BackgroundSwitch::CustomerExperienceOff => "customer_experience_off",
            BackgroundSwitch::CompatibilityAssistantOff => "compatibility_assistant_off",
            BackgroundSwitch::SysmainOff => "sysmain_off",
            BackgroundSwitch::MediaSharingOff => "media_sharing_off",
            BackgroundSwitch::SearchIndexingOff => "search_indexing_off",
            BackgroundSwitch::UpdateSharingOff => "update_sharing_off",
            BackgroundSwitch::OfflineMapsOff => "offline_maps_off",
            BackgroundSwitch::XboxOff => "xbox_off",
            BackgroundSwitch::WidgetsOff => "widgets_off",
        }
    }

    /// The services it disables and stops, by key name.
    pub fn services(self) -> &'static [&'static str] {
        match self {
            BackgroundSwitch::CompatibilityAppraiserOff => &["InventorySvc"],
            BackgroundSwitch::ErrorReportingOff => &["WerSvc"],
            BackgroundSwitch::TelemetryServiceOff => &["DiagTrack"],
            BackgroundSwitch::CompatibilityAssistantOff => &["PcaSvc"],
            BackgroundSwitch::SysmainOff => &["SysMain"],
            BackgroundSwitch::MediaSharingOff => &["WMPNetworkSvc"],
            BackgroundSwitch::SearchIndexingOff => &["WSearch"],
            BackgroundSwitch::OfflineMapsOff => &["MapsBroker"],
            // XblGameSave needs XblAuthManager.
            BackgroundSwitch::XboxOff => &["XblGameSave", "XblAuthManager", "XboxGipSvc", "XboxNetApiSvc"],
            BackgroundSwitch::CustomerExperienceOff
            | BackgroundSwitch::UpdateSharingOff
            | BackgroundSwitch::WidgetsOff => &[],
        }
    }

    /// The scheduled tasks it turns off, by path. Windows versions differ in which of them they have.
    pub fn tasks(self) -> &'static [&'static str] {
        match self {
            BackgroundSwitch::CompatibilityAppraiserOff => &[
                r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
                r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser Exp",
                r"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
                r"\Microsoft\Windows\Application Experience\MareBackup",
            ],
            BackgroundSwitch::ErrorReportingOff => &[r"\Microsoft\Windows\Windows Error Reporting\QueueReporting"],
            BackgroundSwitch::CustomerExperienceOff => &[
                r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
                r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
                r"\Microsoft\Windows\Device Information\Device",
                r"\Microsoft\Windows\Device Information\Device User",
                r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
                r"\Microsoft\Windows\Feedback\Siuf\DmClient",
                r"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload",
            ],
            BackgroundSwitch::CompatibilityAssistantOff => {
                &[r"\Microsoft\Windows\Application Experience\PcaPatchDbTask"]
            }
            BackgroundSwitch::OfflineMapsOff => &[
                r"\Microsoft\Windows\Maps\MapsToastTask",
                r"\Microsoft\Windows\Maps\MapsUpdateTask",
            ],
            BackgroundSwitch::XboxOff => &[r"\Microsoft\XblGameSave\XblGameSaveTask"],
            BackgroundSwitch::TelemetryServiceOff
            | BackgroundSwitch::SysmainOff
            | BackgroundSwitch::MediaSharingOff
            | BackgroundSwitch::SearchIndexingOff
            | BackgroundSwitch::UpdateSharingOff
            | BackgroundSwitch::WidgetsOff => &[],
        }
    }

    /// The Windows policies it sets: `HKLM` path, name, `REG_DWORD`.
    pub fn values(self) -> &'static [(&'static str, &'static str, u32)] {
        match self {
            BackgroundSwitch::CompatibilityAppraiserOff => {
                &[(APP_COMPAT, "AITEnable", 0), (APP_COMPAT, "DisableInventory", 1)]
            }
            BackgroundSwitch::ErrorReportingOff => &[(
                r"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting",
                "Disabled",
                1,
            )],
            BackgroundSwitch::CustomerExperienceOff => {
                &[(r"SOFTWARE\Policies\Microsoft\SQMClient\Windows", "CEIPEnable", 0)]
            }
            BackgroundSwitch::CompatibilityAssistantOff => &[(APP_COMPAT, "DisablePCA", 1)],
            // Downloads come straight from Microsoft or a cache server. The service stays: Windows Update needs it.
            BackgroundSwitch::UpdateSharingOff => &[(
                r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
                "DODownloadMode",
                0,
            )],
            BackgroundSwitch::OfflineMapsOff => &[(
                r"SOFTWARE\Policies\Microsoft\Windows\Maps",
                "AutoDownloadAndUpdateMapData",
                0,
            )],
            BackgroundSwitch::XboxOff => &[(r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", 0)],
            // Windows 11's widgets, and Windows 10's news and interests.
            BackgroundSwitch::WidgetsOff => &[
                (r"SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests", 0),
                (r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds", 0),
            ],
            BackgroundSwitch::TelemetryServiceOff
            | BackgroundSwitch::SysmainOff
            | BackgroundSwitch::MediaSharingOff
            | BackgroundSwitch::SearchIndexingOff => &[],
        }
    }

    /// The one key of all its tasks: which of them a Windows version has makes no difference to anyone.
    pub fn task_key(self) -> String {
        format!("background:{}", self.as_str())
    }

    /// The conflict keys of everything it touches. Services share theirs with `features_services`, policies with
    /// `registry` (and so `group_policy`), so no two types ever manage the same thing.
    pub fn keys(self) -> Vec<String> {
        let mut keys = Vec::new();
        if !self.tasks().is_empty() {
            keys.push(self.task_key());
        }
        keys.extend(self.services().iter().map(|s| background_service_key(s)));
        keys.extend(self.values().iter().map(|(p, n, _)| background_value_key(p, n)));
        keys
    }
}

pub fn background_service_key(name: &str) -> String {
    format!("service:{}", name.to_lowercase())
}

pub fn background_value_key(path: &str, name: &str) -> String {
    format!("registry:hklm:{path}|{name}").to_lowercase()
}

/// Whether a scheduled task is one the switches name; no other is ever changed.
pub fn background_task(path: &str) -> bool {
    BackgroundSwitch::ALL
        .iter()
        .any(|s| s.tasks().iter().any(|t| t.eq_ignore_ascii_case(path)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackgroundActivitySettings {
    /// In the order of [`BackgroundSwitch::ALL`]. `false` changes nothing on the device: it only claims the switch's
    /// keys, so a weaker configuration does not turn it off here.
    pub switches: Vec<(BackgroundSwitch, bool)>,
}

impl BackgroundActivitySettings {
    pub fn keys(&self) -> Vec<String> {
        self.switches.iter().flat_map(|(s, _)| s.keys()).collect()
    }
}

pub(super) fn parse_background_activity(s: &Map<String, Value>) -> Result<BackgroundActivitySettings, String> {
    let names: Vec<&str> = BackgroundSwitch::ALL.iter().map(|b| b.as_str()).collect();
    only(s, &names, "")?;
    let mut switches = Vec::new();
    for b in BackgroundSwitch::ALL {
        if let Some(off) = opt_flag(s, b.as_str())? {
            switches.push((b, off));
        }
    }
    if switches.is_empty() {
        return Err("background_activity sets nothing".into());
    }
    Ok(BackgroundActivitySettings { switches })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::super::{registry_refused, service_refused};
    use super::*;
    use serde_json::json;

    fn parse(v: Value) -> Result<BackgroundActivitySettings, String> {
        parse_background_activity(v.as_object().unwrap())
    }

    #[test]
    fn background_activity_rules() {
        let b = parse(json!({ "xbox_off": false, "error_reporting_off": true, "widgets_off": null })).unwrap();
        assert_eq!(
            b.switches,
            [
                (BackgroundSwitch::ErrorReportingOff, true),
                (BackgroundSwitch::XboxOff, false)
            ]
        );
        assert_eq!(
            b.keys(),
            [
                "background:error_reporting_off",
                "service:wersvc",
                r"registry:hklm:software\policies\microsoft\windows\windows error reporting|disabled",
                "background:xbox_off",
                "service:xblgamesave",
                "service:xblauthmanager",
                "service:xboxgipsvc",
                "service:xboxnetapisvc",
                r"registry:hklm:software\policies\microsoft\windows\gamedvr|allowgamedvr",
            ]
        );
        for bad in [
            json!({}),
            json!({ "xbox_off": null }),
            json!({ "xbox_off": "yes" }),
            json!({ "xbox_off": 1 }),
            json!({ "wuauserv_off": true }),
            json!({ "services": ["WerSvc"] }),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_switch_does_something_the_other_types_allow() {
        let mut keys = BTreeSet::new();
        for b in BackgroundSwitch::ALL {
            assert!(!b.keys().is_empty(), "{}", b.as_str());
            for k in b.keys() {
                assert!(keys.insert(k.clone()), "{k} belongs to two switches");
            }
            for s in b.services() {
                assert_eq!(service_refused(s), None, "{s}");
            }
            // The keys are shared with `registry` parts, so the places have to be ones those may write.
            for (path, name, _) in b.values() {
                assert_eq!(registry_refused(path, Some(name), false), None, "{path}|{name}");
            }
            for t in b.tasks() {
                assert!(
                    t.starts_with(r"\Microsoft\") && background_task(&t.to_uppercase()),
                    "{t}"
                );
            }
        }
        for t in [
            "",
            r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan",
            r"\Microsoft\Windows\Application Experience",
            r"\Microsoft\Windows\Application Experience\StartupAppTask",
        ] {
            assert!(!background_task(t), "{t}");
        }
    }
}
