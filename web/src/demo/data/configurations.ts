// Configurations: named bundles of parts. Bluewater Logistics' office Wi-Fi (two networks), browser settings
// and a workstation taskbar for every client, and "Harborview clinic PCs": two clinic networks plus a taskbar that wins
// over the general one on clinical PCs. The policies that apply them are in rmm.ts (Windows workstations, Clinical
// workstations). Part states are made up from each device so they stay the same on every visit: one failure, users
// waiting to sign in, an overridden part, a contested browser setting, and desktops without a Wi-Fi adapter. "Bluewater
// workstation setup" has the stage 3 sections: domain join (whose password the domain refused when it renamed one device), naming,
// a rotating local admin password (adminPasswords below), groups, drives, printers, a root certificate with enterprise
// Wi-Fi, VPN, firewall rules, OneDrive, Office, and Remote Desktop. "Encryption and firewall" is on a pilot, and "Server
// security" only reports.

import { BACKGROUND, backgroundKeys } from "@/lib/configCatalog";
import type { ExcusedFailure } from "@/lib/compliance";
import { browserNames, CONFIG_AGENT, type ConfigDeviceCounts, type ConfigMode, type ConfigRollout, type RolloutRequest } from "@/lib/configurations";
import { groupPolicyDraftOf, groupPolicyKeys } from "@/lib/policyTemplates";
import { deviceByName, devices, type DemoDevice } from "./base";
import { demoGroupPolicy } from "./policyTemplates";
import { configurationTemplates } from "./configurationTemplates";
import { bitlockerState, configurationsOf, groupDevices, groupName, policiesListing } from "./rmm";
import { DemoError, daysAgo, get, hoursAgo, minutesAgo, newId, notSaved, on, type Ctx } from "../server";

type PartType =
  | "wifi" | "browser" | "firefox" | "taskbar" | "explorer" | "wallpaper" | "time" | "power" | "screen_lock" | "local_accounts" | "password_policy"
  | "hardening" | "restrictions" | "features_services" | "registry" | "group_policy" | "script"
  | "domain_join" | "device_name" | "admin_password" | "local_groups" | "mapped_drives" | "printers" | "certificates" | "firewall_rules" | "vpn"
  | "onedrive" | "remote_desktop" | "office" | "bitlocker" | "firewall_profiles" | "background_activity";
/** `has_password`: the part's one secret is stored (a Wi-Fi password, a join password, an L2TP pre-shared key). */
type Part = { id: number; type: PartType; settings: Record<string, any>; has_password: boolean; secret_version: number; refused?: { device_id: number; at: string; detail: string } | null };
type Rec = {
  id: number; name: string; description: string; all_clients: boolean; client_ids: number[];
  device_class: "workstation" | "server" | "all"; parts: Part[]; revision: number;
  created_at: string; created_by_name: string; updated_at: string; updated_by_name: string;
  /** Absent: devices apply it. */
  mode?: ConfigMode;
  /** A running pilot. Devices outside it keep `everyone_parts` (null: they do not have the configuration yet). */
  pilot?: {
    percent: number; group_id: number | null; release_hours: number | null; started_at: string;
    everyone_revision: number | null; everyone_mode: ConfigMode | null; everyone_parts: Part[] | null;
  };
};
type RevisionPart = { id: number; type: PartType; settings: Record<string, any>; secret_changed: boolean };
type Revision = { revision: number; mode?: ConfigMode; parts: RevisionPart[]; note: string | null; changed_at: string; changed_by_name: string };

const CLIENT_NAMES: Record<number, string> = { 1: "Summit Ridge Accounting", 2: "Harborview Dental", 3: "Bluewater Logistics" };
const WORKGROUP_WARNING = "This device is not domain-joined or managed, so Chrome, Edge, and Brave ignore some policies here (for example the homepage and startup pages).";
const TYPES: PartType[] = [
  "wifi", "browser", "firefox", "taskbar", "explorer", "wallpaper", "time", "power", "screen_lock", "local_accounts", "password_policy",
  "hardening", "restrictions", "features_services", "registry", "group_policy", "script",
  "domain_join", "device_name", "admin_password", "local_groups", "mapped_drives", "printers", "certificates", "firewall_rules", "vpn",
  "onedrive", "remote_desktop", "office", "bitlocker", "firewall_profiles", "background_activity",
];
const MULTIPLE = new Set<PartType>(["wifi", "registry", "group_policy", "script", "local_groups", "mapped_drives", "printers", "certificates", "firewall_rules", "vpn"]);
/** The secret a part needs by its settings ("" for none). */
const secretOf = (type: string, s: Record<string, any>) =>
  type === "wifi" ? (s.security === "open" || String(s.security).endsWith("_enterprise") ? "" : "password") : type === "domain_join" ? "password" : type === "vpn" ? (s.tunnel === "l2tp" ? "psk" : "") : "";
const secretField = (type: string) => (type === "wifi" || type === "domain_join" ? "password" : type === "vpn" ? "psk" : "");
const LABELS: Record<string, string> = {
  domain_join: "Domain join", device_name: "Device name", admin_password: "Local admin password", onedrive: "OneDrive", office: "Office security",
  remote_desktop: "Remote Desktop", local_groups: "Local groups", mapped_drives: "Mapped drives", printers: "Printers", certificates: "Certificates",
  firewall_rules: "Firewall rules",
  browser: "Chrome, Edge, and Brave", firefox: "Firefox", taskbar: "Taskbar and Start", explorer: "File Explorer", wallpaper: "Wallpaper and lock screen", time: "Time and time zone",
  power: "Power and sleep", screen_lock: "Screen lock and sign-in", local_accounts: "Local accounts", password_policy: "Password and lockout policy",
  bitlocker: "BitLocker", firewall_profiles: "Windows Firewall", hardening: "Security hardening", restrictions: "Restrictions and privacy", features_services: "Features and services", background_activity: "Background activity", group_policy: "Group Policy settings",
};

// The standard workstation: most of the stage 2 sections in one bundle.
const acme: Record<string, Record<string, any>> = {
  time: { time_zone: "Eastern Standard Time", ntp: { servers: ["time.windows.com", "pool.ntp.org"], interval_minutes: 60, on_domain: "skip" } },
  power: { plan: "balanced", ac: { sleep_minutes: 0, display_minutes: 15 }, dc: { sleep_minutes: 15, display_minutes: 5, lid: "sleep" } },
  screen_lock: { inactivity_lock_minutes: 15, banner: { title: "Acme Ltd.", text: "Authorized use only. Activity on this device may be monitored." }, hide_last_user: true },
  explorer: { skip_admins: false, values: {
    file_extensions: { value: true, mode: "enforce" }, classic_context_menu: { value: true, mode: "once" }, launch_to: { value: "this_pc", mode: "once" },
    show_recent: { value: false, mode: "once" }, nav_gallery: { value: false, mode: "once" }, desktop_this_pc: { value: true, mode: "once" },
  } },
  wallpaper: { desktop: { file: { file_id: 5 }, style: "fill", mode: "once" }, lock_screen: { file: { file_id: 6 } }, skip_admins: false },
  hardening: { smb1_off: true, llmnr_off: true, netbios_off: true, wdigest_off: true, autorun_off: true, ps_script_block_logging: true, smb_signing_required: true },
  restrictions: { removable_storage: "read_only", consumer_features: "off", advertising_id: "off", activity_history: "off" },
  password_policy: { min_length: 12, max_age_days: 0, history: 10, complexity: true, lockout_threshold: 10, lockout_duration_minutes: 15, lockout_reset_minutes: 15, on_domain: "skip" },
  background_activity: { compatibility_appraiser_off: true, error_reporting_off: true, offline_maps_off: true, xbox_off: true, widgets_off: true, search_indexing_off: false },
  features_services: { features: [{ name: "MicrosoftWindowsPowerShellV2Root", state: "disabled" }], services: [{ name: "RemoteRegistry", startup: "disabled", status: "stopped" }] },
  registry: { hive: "machine", values: [{ path: "SOFTWARE\\Acme\\Client", name: "Server", type: "sz", data: "app.acme.example" }, { path: "SOFTWARE\\Acme\\Client", name: "Port", type: "dword", data: 8443 }] },
  group_policy: demoGroupPolicy("machine", [{ policy: "Acme.Policies.Client::AutoUpdate", options: { Channel: "Stable", Hours: 12, Metered: false } }, { policy: "Acme.Policies.Client::HideTips" }]),
  script: {
    run_as: "system", language: "powershell", check: "daily", timeout_seconds: 300,
    detect: "# BitLocker is on for drive C:\nif ((Get-BitLockerVolume -MountPoint C:).ProtectionStatus -eq 'On') { exit 0 } else { exit 1 }\n",
  },
};

// A fictional root (its key was never kept), valid until 2046.
const ACME_ROOT = "-----BEGIN CERTIFICATE-----\nMIIDaTCCAlGgAwIBAgIUH1kRUeMzdRe48UGxkWtI/xicelgwDQYJKoZIhvcNAQEL\nBQAwPDELMAkGA1UEBhMCVVMxETAPBgNVBAoMCEFjbWUgTHRkMRowGAYDVQQDDBFB\nY21lIFJvb3QgQ0EgMjAyNjAeFw0yNjEyMjExNTU0NDlaFw00NjEyMTYxNTU0NDla\nMDwxCzAJBgNVBAYTAlVTMREwDwYDVQQKDAhBY21lIEx0ZDEaMBgGA1UEAwwRQWNt\nZSBSb290IENBIDIwMjYwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDP\nuXFeiw1rb9hk8j0gf020ahB39+iLdJs7tcFYECwc7hAo4cfqaPLaNjuRFPOd8wUN\nXGZmNz9JOPV4dpJuED0kHJEIPiFS4giFntOmcg+wbkYuo2Jmsap9By5kytUFRu3s\nwfmjKMp1x8LOUzjG8TrWAPKIylsQ7699LtV5o/yc7XeE2NbE5MX6FXUpjfj9X7da\niHUZVberzKluxn0TTc2wwkMVUqoykYi1Q1bH4ZwpGMN6EpGOCAjsCFTD8pd0qTN6\nlBL/oUHP+9EzOiZDVlYTHiGvP+ql7IysIi+iAL835qbxupCZWjGsEUvUfToREkwQ\n+IGAZtT6nb3IZxXS+SSHAgMBAAGjYzBhMB0GA1UdDgQWBBSxZHzeLQodfMtdCnc1\n0kJZIEI7ajAfBgNVHSMEGDAWgBSxZHzeLQodfMtdCnc10kJZIEI7ajAPBgNVHRMB\nAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAv72D\nFtKpvEqhXKSWaji9Xup9HnhioAwNK0J5KgqxbwZz7aSjfVL04b9NOfY0qD3dFdJb\nbR/p+xJyWkViIKeb4nyQkzBWlYZjh+hx7MK/dUoglqiFJjfMK1HRg8k4Vmuebdkb\neSRMsUCo3vT0Op5Yl8VG0BctF9xc2w3eO6VPwO44ITRoUJkArqYjze/iQGZuBCx+\nfA3XTDEzBDRun1CEL13k6DJ8vKaZRL2qlBzP7Ra3QLxj4JM0gc8+uMC+idzujxI1\nc9L0ZLfTJ6PjY1fRM/ld1+hjqTInJet8637QJ3HV4+7A9DhJ/hHpAXBd12N2sVhw\n6Av0Zsy6nePb/mtdrw==\n-----END CERTIFICATE-----\n";
const ACME_ROOT_THUMB = "4dc2dd44d256839b85dff2e718a1c611e321e9eb";

/** Bluewater's workstation setup: the stage 3 sections. */
const setup: [PartType, Record<string, any>][] = [
  ["certificates", { certificates: [{ store: "root", name: "Acme Root CA 2026", data: ACME_ROOT }] }],
  ["wifi", {
    ssid: "BWL-Corp", security: "wpa2_enterprise", auto_connect: true, hidden: false,
    eap: { method: "peap_mschapv2", authentication: "machine_or_user", credentials: "windows_sign_in", server_names: ["nps01.bwl.local"], trusted_root_thumbprints: [ACME_ROOT_THUMB] },
  }],
  ["vpn", { name: "Bluewater VPN", server: "vpn.bluewater-logistics.example", tunnel: "ikev2", authentication: "eap_mschapv2", split_tunneling: true, routes: ["10.30.0.0/16"], dns_suffix: "bwl.local", remember_credentials: true, replace_existing: false }],
  ["firewall_rules", { rules: [
    { name: "Dispatch console", direction: "in", action: "allow", protocol: "tcp", local_ports: ["8443"], remote_addresses: ["local_subnet"], program: "%ProgramFiles%\\Dispatch\\console.exe", profiles: ["domain", "private"], enabled: true },
    { name: "No SMB to the internet", direction: "out", action: "block", protocol: "tcp", remote_ports: ["445"], remote_addresses: ["internet"], profiles: ["domain", "private", "public"], enabled: true },
  ] }],
  ["onedrive", { tenant_id: "6f1c2a9e-4b7d-4e2a-9c15-3d8e0b7a5f21", folder_backup: { folders: ["desktop", "documents"], notify: true, block_opt_out: false }, files_on_demand: true }],
  ["office", { apps: ["word", "excel", "powerpoint"], block_internet_macros: true, vba_warnings: "disable_with_notification", protected_view: { internet_files: true, attachments: true }, update_channel: "monthly_enterprise", skip_admins: false }],
  ["mapped_drives", { skip_admins: false, drives: [{ letter: "S", path: "\\\\BWL-FS01\\shared", label: "Shared", mode: "enforce" }, { letter: "H", path: "\\\\BWL-FS01\\home$\\%USERNAME%", label: "Home", mode: "once" }] }],
  ["printers", { shared: [{ path: "\\\\BWL-FS01\\Warehouse" }], tcpip: [{ name: "Dispatch office", address: "10.30.40.60", protocol: "raw", port: 9100, driver: "pcl6", location: "Dispatch" }], default_printer: { printer: "Dispatch office", skip_admins: false } }],
  ["domain_join", { domain: "bwl.local", username: "BWL\\svc-join", ou: "OU=Workstations,OU=Bluewater,DC=bwl,DC=local", reuse_existing_account: false, restart: { mode: "when_idle" } }],
  ["device_name", { pattern: "{client}-{serial:6}", restart: { mode: "at_time", time: "02:00" } }],
  ["admin_password", { account: "named", name: "itkj-admin", take_over_existing: false, every_days: 30, length: 24 }],
  ["local_groups", { groups: [{ group: "administrators", add: ["BWL\\IT Admins"], remove: [] }, { group: "remote_desktop_users", add: ["BWL\\Dispatch"] }] }],
  ["remote_desktop", { enabled: true, nla_required: true, firewall: true }],
];

const browserSettings = {
  browsers: ["chrome", "edge"],
  policies: [
    { name: "HomepageLocation", value: "https://intranet.brightline-it.example", level: "mandatory" },
    { name: "HomepageIsNewTabPage", value: false, level: "mandatory" },
    { name: "ExtensionInstallForcelist", value: ["ghbmnnjooekpmoecnnnilnnbdlolhkhi"], level: "mandatory" },
    { name: "PasswordManagerEnabled", value: false, level: "mandatory" },
    // Dangerous site protection has a different name in each browser, so it is one entry per browser.
    { name: "SafeBrowsingProtectionLevel", value: 1, level: "mandatory", browsers: ["chrome"] },
    { name: "SmartScreenEnabled", value: true, level: "mandatory", browsers: ["edge"] },
    { name: "DefaultNotificationsSetting", value: 2, level: "mandatory" },
  ],
};
/** Revision 3 added Brave, with its own features turned off, and Firefox. */
const browserSettingsNow = {
  browsers: ["chrome", "edge", "brave"],
  policies: [
    ...browserSettings.policies.map((p) => (p.name === "SafeBrowsingProtectionLevel" ? { ...p, browsers: ["chrome", "brave"] } : p)),
    ...["BraveRewardsDisabled", "BraveWalletDisabled", "BraveVPNDisabled", "TorDisabled"].map((name) => ({ name, value: true, level: "mandatory", browsers: ["brave"] })),
  ],
};
const firefoxSettings = {
  policies: [
    { name: "Homepage\\URL", value: "https://intranet.brightline-it.example" },
    { name: "Homepage\\Locked", value: true },
    { name: "OfferToSaveLogins", value: false },
    { name: "DisableTelemetry", value: true },
    { name: "ExtensionSettings", value: { "uBlock0@raymondhill.net": { installation_mode: "force_installed", install_url: "https://addons.mozilla.org/firefox/downloads/latest/uBlock0@raymondhill.net/latest.xpi" } } },
    { name: "Permissions\\Notifications\\BlockNewRequests", value: true },
    { name: "Permissions\\Notifications\\Locked", value: true },
    { name: "Preferences", value: { "dom.webnotifications.enabled": { Status: "locked", Value: false } } },
    { name: "DisableFirefoxStudies", value: true },
  ],
};
/** Revision 1 was for Chrome alone. */
const browserSettingsChromeOnly = {
  browsers: ["chrome"],
  policies: browserSettings.policies.filter((p) => !p.browsers || p.browsers.includes("chrome")).map(({ browsers: _b, ...p }) => p),
};

const office = { ssid: "BWL-Office", security: "wpa2_personal", auto_connect: true, hidden: false };
const guest = { ssid: "BWL-Guest", security: "open", auto_connect: false, hidden: false };
const clinic = { ssid: "HVD-Clinic", security: "wpa3_personal", auto_connect: true, hidden: true };
const imaging = { ssid: "HVD-Imaging", security: "wpa2_personal", auto_connect: true, hidden: false };
const clinicTaskbar = {
  skip_admins: true,
  values: {
    start_alignment: { value: "center", mode: "enforce" }, search: { value: "hidden", mode: "enforce" }, task_view: { value: false, mode: "enforce" }, widgets: { value: false, mode: "enforce" },
  },
};

const encryptionOnly: Part[] = [{ id: 71, type: "bitlocker", settings: { method: "XtsAes128", used_space_only: true }, has_password: false, secret_version: 0 }];

/** What the agent reports when the domain refuses the join account while it renames a device. */
const REFUSED_RENAME = "the domain refused the rename: the user name or password is incorrect (1326); waits until the join password is saved again";
const records: Rec[] = [
  {
    id: 1, name: "Bluewater office Wi-Fi", description: "The warehouse office network for laptops, and the guest network they may join by hand.",
    all_clients: false, client_ids: [3], device_class: "workstation",
    parts: [
      { id: 11, type: "wifi", settings: office, has_password: true, secret_version: 2 },
      { id: 12, type: "wifi", settings: guest, has_password: false, secret_version: 0 },
    ],
    revision: 3, created_at: daysAgo(41), created_by_name: "Priya Shah", updated_at: daysAgo(9), updated_by_name: "Priya Shah",
  },
  {
    id: 2, name: "Browsers: intranet", description: "Opens the intranet, installs the password manager extension, and keeps passwords out of the browser.",
    all_clients: true, client_ids: [], device_class: "workstation",
    parts: [
      { id: 21, type: "browser", settings: browserSettingsNow, has_password: false, secret_version: 0 },
      { id: 22, type: "firefox", settings: firefoxSettings, has_password: false, secret_version: 0 },
    ],
    revision: 3, created_at: daysAgo(30), created_by_name: "Alex Morgan", updated_at: daysAgo(2), updated_by_name: "Alex Morgan",
  },
  {
    id: 3, name: "Workstation taskbar", description: "", all_clients: true, client_ids: [], device_class: "workstation",
    parts: [{
      id: 31, type: "taskbar", has_password: false, secret_version: 0,
      settings: { skip_admins: false, values: { start_alignment: { value: "left", mode: "once" }, search: { value: "icon", mode: "once" }, task_view: { value: false, mode: "once" } } },
    }],
    revision: 1, created_at: daysAgo(18), created_by_name: "Marcus Lee", updated_at: daysAgo(18), updated_by_name: "Marcus Lee",
  },
  {
    id: 4, name: "Harborview clinic PCs", description: "Chairside and imaging PCs: the clinic networks, and a centered taskbar without Search or Widgets so the imaging viewer has the screen.",
    all_clients: false, client_ids: [2], device_class: "workstation",
    parts: [
      { id: 41, type: "wifi", settings: clinic, has_password: true, secret_version: 1 },
      { id: 42, type: "wifi", settings: imaging, has_password: true, secret_version: 1 },
      { id: 43, type: "taskbar", settings: clinicTaskbar, has_password: false, secret_version: 0 },
    ],
    revision: 3, created_at: daysAgo(12), created_by_name: "Jordan Ellis", updated_at: daysAgo(3), updated_by_name: "Jordan Ellis",
  },
  {
    id: 5, name: "Acme standard workstation", description: "The baseline every workstation gets: time, power, screen lock, File Explorer, the company wallpaper, hardening, and a BitLocker check.",
    all_clients: true, client_ids: [], device_class: "workstation",
    parts: (["time", "power", "screen_lock", "explorer", "wallpaper", "hardening", "restrictions", "password_policy", "features_services", "registry", "script", "group_policy", "background_activity"] as PartType[])
      .map((type, i) => ({ id: 51 + i, type, settings: acme[type]!, has_password: false, secret_version: 0 })),
    revision: 1, created_at: daysAgo(15), created_by_name: "Priya Shah", updated_at: daysAgo(15), updated_by_name: "Priya Shah",
  },
  {
    id: 6, name: "Bluewater workstation setup", description: "New and existing Bluewater PCs: the domain, the naming scheme, a rotating admin password, the corporate network, drives, and printers.",
    all_clients: false, client_ids: [3], device_class: "workstation",
    parts: setup.map(([type, settings], i) => ({ id: 160 + i, type, settings, has_password: type === "domain_join", secret_version: type === "domain_join" ? 2 : 0,
      refused: type === "domain_join" ? { device_id: deviceByName("BWL-WS-101")?.id ?? 0, at: hoursAgo(3), detail: REFUSED_RENAME } : null })),
    revision: 2, created_at: daysAgo(6), created_by_name: "Priya Shah", updated_at: daysAgo(2), updated_by_name: "Priya Shah",
  },
  {
    id: 7, name: "Encryption and firewall", description: "BitLocker on by itself, and Windows Firewall kept on. For the cyber insurance questionnaire.",
    all_clients: true, client_ids: [], device_class: "workstation",
    parts: [...encryptionOnly, { id: 72, type: "firewall_profiles", settings: { profiles: ["domain", "private", "public"], block_inbound: true }, has_password: false, secret_version: 0 }],
    revision: 2, created_at: daysAgo(16), created_by_name: "Alex Morgan", updated_at: daysAgo(1), updated_by_name: "Alex Morgan",
    pilot: { percent: 25, group_id: null, release_hours: 72, started_at: daysAgo(1), everyone_revision: 1, everyone_mode: "apply", everyone_parts: encryptionOnly },
  },
  {
    id: 8, name: "Server security", description: "What the servers would need for the security baseline. Nothing is changed on them yet.",
    all_clients: true, client_ids: [], device_class: "server", mode: "report",
    parts: [
      { id: 81, type: "firewall_profiles", settings: { profiles: ["domain", "private", "public"], block_inbound: true }, has_password: false, secret_version: 0 },
      { id: 82, type: "hardening", settings: { smb1_off: true, smb_signing_required: true, llmnr_off: true, wdigest_off: true, autorun_off: true }, has_password: false, secret_version: 0 },
      { id: 83, type: "remote_desktop", settings: { nla_required: true }, has_password: false, secret_version: 0 },
    ],
    revision: 1, created_at: daysAgo(4), created_by_name: "Priya Shah", updated_at: daysAgo(4), updated_by_name: "Priya Shah",
  },
];

const rp = (id: number, type: PartType, settings: Record<string, any>, secret_changed = false): RevisionPart => ({ id, type, settings, secret_changed });
const revisions = new Map<number, Revision[]>([
  [1, [
    { revision: 3, parts: [rp(11, "wifi", office, true), rp(12, "wifi", guest)], note: "New password after the office move; the scanners are wired now", changed_at: daysAgo(9), changed_by_name: "Priya Shah" },
    // The scanner network was removed since: restoring this revision needs its password again, which the server refuses.
    { revision: 2, parts: [rp(11, "wifi", { ...office, auto_connect: false }), rp(12, "wifi", guest), rp(13, "wifi", { ssid: "BWL-Scanners", security: "wpa2_personal", auto_connect: true, hidden: true }, true)], note: "Guest and scanner networks", changed_at: daysAgo(30), changed_by_name: "Priya Shah" },
    { revision: 1, parts: [rp(11, "wifi", { ...office, ssid: "BWL-Warehouse", auto_connect: false }, true)], note: null, changed_at: daysAgo(41), changed_by_name: "Priya Shah" },
  ]],
  [2, [
    { revision: 3, parts: [rp(21, "browser", browserSettingsNow), rp(22, "firefox", firefoxSettings)], note: "Brave and Firefox", changed_at: daysAgo(2), changed_by_name: "Alex Morgan" },
    { revision: 2, parts: [rp(21, "browser", browserSettings)], note: "Edge too", changed_at: daysAgo(6), changed_by_name: "Alex Morgan" },
    { revision: 1, parts: [rp(21, "browser", browserSettingsChromeOnly)], note: null, changed_at: daysAgo(30), changed_by_name: "Alex Morgan" },
  ]],
  [7, [
    { revision: 2, parts: records[6]!.parts.map((p) => rp(p.id, p.type, p.settings)), note: "Windows Firewall too", changed_at: daysAgo(1), changed_by_name: "Alex Morgan" },
    { revision: 1, parts: encryptionOnly.map((p) => rp(p.id, p.type, p.settings)), note: null, changed_at: daysAgo(16), changed_by_name: "Alex Morgan" },
  ]],
  [8, [{ revision: 1, mode: "report", parts: records[7]!.parts.map((p) => rp(p.id, p.type, p.settings)), note: null, changed_at: daysAgo(4), changed_by_name: "Priya Shah" }]],
  [3, [{ revision: 1, parts: [rp(31, "taskbar", records[2]!.parts[0]!.settings)], note: null, changed_at: daysAgo(18), changed_by_name: "Marcus Lee" }]],
  [6, [
    { revision: 2, parts: records[5]!.parts.map((p) => ({ id: p.id, type: p.type, settings: p.settings, secret_changed: p.type === "domain_join" })), note: "New join account password", changed_at: daysAgo(2), changed_by_name: "Priya Shah" },
    { revision: 1, parts: records[5]!.parts.map((p) => ({ id: p.id, type: p.type, settings: p.settings, secret_changed: p.type === "domain_join" })), note: null, changed_at: daysAgo(6), changed_by_name: "Priya Shah" },
  ]],
  [5, [{ revision: 1, parts: records[4]!.parts.map((p) => ({ id: p.id, type: p.type, settings: p.settings, secret_changed: false })), note: null, changed_at: daysAgo(15), changed_by_name: "Priya Shah" }]],
  [4, [
    { revision: 3, parts: [rp(41, "wifi", clinic), rp(42, "wifi", imaging), rp(43, "taskbar", clinicTaskbar)], note: "Enforce the taskbar: staff kept moving Start", changed_at: daysAgo(3), changed_by_name: "Jordan Ellis" },
    {
      revision: 2, parts: [rp(41, "wifi", clinic), rp(42, "wifi", imaging, true), rp(43, "taskbar", { ...clinicTaskbar, skip_admins: false, values: Object.fromEntries(Object.entries(clinicTaskbar.values).map(([k, v]) => [k, { ...v, mode: "once" }])) })],
      note: "Imaging network", changed_at: daysAgo(8), changed_by_name: "Jordan Ellis",
    },
    {
      revision: 1, parts: [rp(41, "wifi", clinic, true), rp(43, "taskbar", { ...clinicTaskbar, skip_admins: false, values: Object.fromEntries(Object.entries(clinicTaskbar.values).map(([k, v]) => [k, { ...v, mode: "once" }])) })],
      note: null, changed_at: daysAgo(12), changed_by_name: "Jordan Ellis",
    },
  ]],
]);

const isServer = (d: DemoDevice) => d.role === "server";
/** The device that is one agent version behind may be too old for configurations. */
const tooOld = (d: DemoDevice) => d.agent_version.localeCompare(CONFIG_AGENT, undefined, { numeric: true }) < 0;
function partLabel(p: { type: string; settings: Record<string, any> }): string {
  if (p.type === "wifi") return String(p.settings.ssid);
  if (p.type === "vpn") return String(p.settings.name);
  if (p.type === "browser") return browserNames(p.settings.browsers);
  if (p.type === "admin_password") return p.settings.account === "builtin" ? "Built-in Administrator" : String(p.settings.name);
  if (p.type === "registry") return `${p.settings.hive === "user" ? "HKCU" : "HKLM"}\\${p.settings.values?.[0]?.path ?? ""}`;
  if (p.type === "script") return String(p.settings.detect ?? "").split("\n")[0]!.replace(/^#\s*/, "") || "Check and fix script";
  return LABELS[p.type] ?? p.type;
}

/** The conflict keys a part sets (agent protocol 16.2 to 16.4). */
function keysOf(p: Part): string[] {
  if (p.type === "wifi") return [`wifi:${String(p.settings.ssid).toLowerCase()}`];
  if (p.type === "taskbar" || p.type === "explorer") return Object.keys(p.settings.values ?? {}).map((k) => `${p.type}:${k}`);
  if (p.type === "registry") return (p.settings.values as { path: string; name: string }[]).map((v) => `registry:${p.settings.hive === "user" ? "hku" : "hklm"}:${v.path}|${v.name}`.toLowerCase());
  if (p.type === "group_policy") return groupPolicyKeys(groupPolicyDraftOf(p.settings, () => ""));
  if (p.type === "script") return [`script:${p.id}`];
  if (p.type === "domain_join") return ["domain:join"];
  if (p.type === "device_name") return ["device:name"];
  if (p.type === "admin_password") return [`accounts:${p.settings.account === "builtin" ? "administrator" : String(p.settings.name).toLowerCase()}.password`];
  if (p.type === "certificates") return [`cert:root:${ACME_ROOT_THUMB}`];
  if (p.type === "vpn") return [`vpn:${String(p.settings.name).toLowerCase()}`];
  if (p.type === "firewall_rules") return [];
  if (p.type === "bitlocker") return ["bitlocker:system"];
  if (p.type === "firewall_profiles") return (p.settings.profiles as string[]).map((x) => `fwprofile:${x}`);
  if (p.type === "local_groups") return (p.settings.groups as { group: string; add?: string[]; remove?: string[] }[]).flatMap((g) => [...(g.add ?? []), ...(g.remove ?? [])].map((m) => `group:${g.group}:${m}`.toLowerCase()));
  if (p.type === "mapped_drives") return (p.settings.drives as { letter: string }[]).map((x) => `drive:${x.letter.toLowerCase()}`);
  if (p.type === "printers") return [...(p.settings.tcpip ?? []).map((x: { name: string }) => `printer:${x.name.toLowerCase()}`), ...(p.settings.shared ?? []).map((x: { path: string }) => `printer:${x.path.toLowerCase()}`)];
  if (p.type === "office" || p.type === "onedrive" || p.type === "remote_desktop") return Object.keys(p.settings).filter((k) => !["skip_admins", "apps", "tenant_id"].includes(k)).map((k) => `${p.type}:${k}`);
  if (p.type === "features_services") return [...(p.settings.features ?? []).map((f: any) => `feature:${f.name.toLowerCase()}`), ...(p.settings.services ?? []).map((x: any) => `service:${x.name.toLowerCase()}`)];
  if (p.type === "background_activity") return BACKGROUND.filter((b) => p.settings[b.key] !== undefined).flatMap(backgroundKeys);
  if (p.type === "firefox") return (p.settings.policies as { name: string }[]).map((x) => `firefox:${x.name.toLowerCase()}`);
  if (p.type !== "browser") return Object.keys(p.settings).filter((k) => !["skip_admins", "on_domain"].includes(k)).map((k) => `${p.type}:${k}`);
  const all = p.settings.browsers as string[];
  return (p.settings.policies as { name: string; browsers?: string[] }[]).flatMap((x) => (x.browsers?.length ? x.browsers : all).map((b) => `${b}:${x.name}`));
}

/** Whether a device is in a configuration's running pilot: its share of the devices, or the group's. */
function inPilot(r: Rec, d: DemoDevice): boolean {
  if (!r.pilot) return false;
  return (d.id * 15 + r.id * 19) % 100 < r.pilot.percent || (!!r.pilot.group_id && groupDevices(r.pilot.group_id).some((x) => x.id === d.id));
}
/** What a device has of a configuration: the current revision, or during a pilot the one the others keep (null: nothing yet). */
function given(r: Rec, d: DemoDevice): { parts: Part[]; mode: ConfigMode; revision: number; pilot: boolean } | null {
  const pilot = inPilot(r, d);
  if (!r.pilot || pilot) return { parts: r.parts, mode: r.mode ?? "apply", revision: r.revision, pilot };
  return r.pilot.everyone_parts && { parts: r.pilot.everyone_parts, mode: r.pilot.everyone_mode ?? "apply", revision: r.pilot.everyone_revision!, pilot };
}

type Taken = { key: string; configuration_id: number; name: string };
/** A device's configurations, strongest first, each part with the keys a stronger part took. */
function resolved(d: DemoDevice) {
  const taken = new Map<string, Rec>();
  const out: { rec: Rec; sources: { kind: "policy"; policy_id: number; policy_name: string }[]; parts: { part: Part; skipped: string[]; by: Taken[] }[] }[] = [];
  for (const item of configurationsOf(d)) {
    const rec = records.find((r) => r.id === item.configuration_id);
    if (!rec) continue;
    if (!rec.all_clients && !rec.client_ids.includes(d.client_id)) continue;
    if (rec.device_class === "workstation" && isServer(d)) continue;
    if (rec.device_class === "server" && !isServer(d)) continue;
    const has = given(rec, d);
    if (!has) continue;
    const parts = has.parts.map((part) => {
      const skipped: string[] = [];
      const by: Taken[] = [];
      for (const k of keysOf(part)) {
        const winner = taken.get(k.toLowerCase());
        if (winner) { skipped.push(k); by.push({ key: k, configuration_id: winner.id, name: winner.name }); }
      }
      return { part, skipped, by };
    });
    // A bundle's own parts never share a key, so its keys are taken only after all its parts are checked.
    // One that only reports takes nothing from the weaker ones.
    if (has.mode === "apply") for (const p of has.parts) for (const k of keysOf(p)) if (!taken.has(k.toLowerCase())) taken.set(k.toLowerCase(), rec);
    out.push({ rec, sources: item.sources, parts });
  }
  return out;
}

/** What a report-only part found: the servers' firewall and old protocols differ here and there. */
function reported(d: DemoDevice, part: Part): { state: string; detail: string | null; keys: { key: string; state: string; detail: string }[] } {
  const keys: { key: string; state: string; detail: string }[] = [];
  if (part.type === "firewall_profiles" && d.hostname === "HVD-APP01") keys.push({ key: "fwprofile:domain", state: "differs", detail: "the firewall is off, would be on" });
  if (part.type === "hardening" && d.hostname.endsWith("FS01")) keys.push({ key: "hardening:smb_signing_required", state: "differs", detail: "SMB signing is not required, would be required" });
  if (part.type === "hardening" && d.hostname === "SRA-FS01") keys.push({ key: "hardening:smb1_off", state: "differs", detail: "SMB1 is on, would be off" });
  return { state: keys.length ? "differs" : "applied", detail: keys.length ? keys.map((k) => k.detail).join("; ") : null, keys };
}

function partState(d: DemoDevice, rec: Rec, part: Part, allSkipped: boolean, index: number, mode: ConfigMode) {
  const user = d.last_user ?? `${d.hostname.slice(0, 3)}\\user`;
  const base = {
    part_id: part.id, type: part.type, label: partLabel(part),
    detail: null as string | null, warnings: [] as string[], keys: [] as { key: string; state: string; detail: string }[],
    users: [] as { sid: string; account: string; state: string; detail: string }[],
    applied_at: daysAgo(2 + (d.id % 5)) as string | null, checked_at: minutesAgo(5 + (d.id % 50)) as string | null, drift_corrections: 0, last_drift_at: null as string | null,
  };
  if (tooOld(d)) return { ...base, state: "unsupported", applied_at: null, checked_at: null, detail: `Needs agent ${CONFIG_AGENT} or later` };
  if (part.type === "bitlocker") {
    // The server settles this one from what the device reported last (agent protocol 16.40).
    const done = { ...base, applied_at: null as string | null };
    switch (bitlockerState(d)) {
      case "protected": return { ...base, state: "applied", detail: "BitLocker is on for C:" };
      case "encrypting": return { ...done, state: "in_progress", detail: "C: is being encrypted" };
      case "tpm_off": return { ...done, state: "failed", detail: "TPM: The TPM is turned off in the firmware. Turn the TPM (Intel PTT or AMD fTPM) on in the firmware setup, then refresh the inventory." };
      case "secure_boot_off": return { ...done, state: "failed", detail: "Secure Boot: Secure Boot is off, so the TPM cannot protect the key on its own. Turn Secure Boot on in the firmware setup, then refresh the inventory." };
      case "no_tpm": return { ...done, state: "not_applicable", detail: "No TPM was found." };
      case "suspended": return { ...done, state: "waiting_restart", detail: "BitLocker is suspended on C:. It is turned back on once the device has restarted and a day has passed" };
      default: return d.online ? { ...done, state: "in_progress", detail: "BitLocker is being turned on for C:" } : { ...done, state: "waiting_network", detail: "BitLocker is turned on when the device is online" };
    }
  }
  if (allSkipped) return { ...base, state: "overridden", applied_at: null, checked_at: null, detail: "A stronger configuration sets everything this part sets." };
  if (!d.online) return { ...base, state: "pending", detail: "The device is offline; it applies the current revision when it reconnects.", checked_at: hoursAgo(26) };
  if (mode === "report") return { ...base, ...reported(d, part), applied_at: null };
  if (part.type === "wifi") {
    if (d.device_type !== "laptop" && (rec.id === 1 || rec.id === 6)) return { ...base, state: "not_applicable", detail: "This device has no Wi-Fi adapter." };
    if (part.id === 41 && index === 1) {
      return { ...base, state: "failed", detail: "The Wi-Fi adapter does not support WPA3-Personal (Intel Dual Band Wireless-AC 8265). Choose WPA2-Personal, or replace the adapter.", applied_at: null };
    }
    return { ...base, state: "applied" };
  }
  if (part.type === "browser") {
    const warnings = d.client_id === 1 ? [WORKGROUP_WARNING] : [];
    if (d.client_id === 3 && index === 0) {
      return {
        ...base, state: "applied", warnings: ["Something else keeps changing Chrome: HomepageLocation, usually Group Policy. The agent sets it again at each hourly check."],
        keys: [{ key: "chrome:HomepageLocation", state: "contested", detail: "Changed back 4 times in the last day" }], drift_corrections: 4, last_drift_at: hoursAgo(1),
      };
    }
    return { ...base, state: "applied", warnings };
  }
  if (part.type === "screen_lock" && d.id % 4 === 0) {
    return { ...base, state: "waiting_restart", detail: "Lock after inactivity takes effect at the next restart." };
  }
  if (part.type === "hardening") {
    if (d.id % 4 === 1) return { ...base, state: "waiting_restart", detail: "Windows turns SMB signing on for the file server at the next restart." };
    return { ...base, state: "applied", keys: [{ key: "hardening:netbios", state: "applied", detail: "2 network adapters" }] };
  }
  if (part.type === "restrictions") {
    return { ...base, state: "applied", keys: [{ key: "restrictions:consumer_features", state: "not_applicable", detail: "Windows Pro ignores this setting" }] };
  }
  if (part.type === "time") {
    return { ...base, state: "applied", warnings: d.id % 5 === 2 ? ["The clock is 95 seconds behind time.windows.com."] : [] };
  }
  if (part.type === "script") {
    if (d.id % 6 === 3) return { ...base, state: "failed", detail: "not compliant. Output: BitLocker is off for C: (ProtectionStatus Off)" };
    return { ...base, state: "applied", detail: "Compliant" };
  }
  if (part.type === "group_policy" && d.id % 5 === 2) {
    const key = "registry:hklm:software\\policies\\acme\\client|hidetips";
    return {
      ...base, state: "applied", drift_corrections: 3, last_drift_at: hoursAgo(2), key_labels: { [key]: "Hide tips and offers" },
      keys: [{ key, state: "contested", detail: "Changed back 3 times in the last day" }],
    };
  }
  if (part.type === "domain_join") {
    return { ...base, state: "applied", detail: "Joined to bwl.local" };
  }
  if (part.type === "device_name") {
    // Renaming a domain member needs the domain join part's account (agent protocol 16.20).
    if (d.id === refusedDevice()?.id) return { ...base, state: "failed", detail: REFUSED_RENAME, applied_at: null, keys: [{ key: "device:name", state: "failed", detail: REFUSED_RENAME }] };
    if (d.id % 4 === 1) return { ...base, state: "waiting_restart", detail: `Renamed to BWL-${d.serial.slice(-6).toUpperCase()}; restarts at 02:00.` };
    return { ...base, state: "applied" };
  }
  if (part.type === "admin_password") {
    const age = (d.id % 20) + 1;
    return {
      ...base, state: "applied",
      rotation: { account: `${d.hostname}\\itkj-admin`, sid: `S-1-5-21-3141592653-589793238-462643383-${1300 + d.id}`, rotated_at: daysAgo(age), due_at: daysAgo(age - 30) },
    };
  }
  if (part.type === "vpn" && d.device_type === "laptop" && d.id % 2 === 0) {
    return { ...base, state: "waiting_network", detail: "Bluewater VPN is connected; it is changed once it disconnects." };
  }
  if (part.type === "onedrive") return { ...base, state: "applied", warnings: d.id % 3 === 0 ? ["OneDrive is not installed here; these settings take effect once it is."] : [] };
  if (part.type === "printers") {
    return { ...base, state: "applied", warnings: ["The driver for \\\\BWL-FS01\\Warehouse could not be installed in advance; users who are not administrators may be asked for an administrator's sign-in when it is first used."].slice(0, d.id % 2) };
  }
  if (part.type === "wallpaper" && d.id % 5 === 1) {
    return { ...base, state: "waiting_download", detail: "Downloading acme-lock.jpg (2.1 MB) from the library.", applied_at: null };
  }
  if (!["taskbar", "explorer", "wallpaper", "mapped_drives", "office"].includes(part.type)) return { ...base, state: "applied" };
  // Taskbar, File Explorer, and the desktop background: the signed-in user has it; every third device has a second user who has not signed in since.
  const users = [{ sid: `S-1-5-21-3141592653-589793238-462643383-${1100 + d.id}`, account: user, state: "applied", detail: part.type === "mapped_drives" && d.id % 5 === 0 ? "H: is mapped to \\\\nas\\old by the user; left as is" : "" }];
  if (d.id % 3 === 0) users.push({ sid: `S-1-5-21-3141592653-589793238-462643383-${1200 + d.id}`, account: `${d.hostname.slice(0, 3)}\\temp.staff`, state: "waiting_sign_in", detail: "" });
  const waiting = users.some((u) => u.state === "waiting_sign_in");
  const drift = part.id === 43 && d.id % 2 === 0;
  return {
    ...base, users, state: waiting ? "waiting_sign_in" : "applied", detail: waiting ? `1 of ${users.length} users waits for sign-in` : null,
    drift_corrections: drift ? 2 : 0, last_drift_at: drift ? daysAgo(1) : null,
    ...(part.type === "explorer" && d.id % 2 === 1 ? { warnings: ["Gallery and the right-click menu change after File Explorer restarts or the user signs in again."] } : {}),
  };
}

/** Failures acknowledged in this visit, and one that was before: a PC whose vendor does not support Secure Boot. */
const acks = new Map<string, { at: string; by_name: string; note: string; excused: boolean }>();
let acksSeeded = false;
function ackOf(deviceId: number, part: { part_id: number; type: string; state: string }) {
  if (!acksSeeded) {
    acksSeeded = true;
    const pc = deviceByName("HVD-WS-102");
    for (const r of records) for (const p of r.parts) if (p.type === "bitlocker") acks.set(`${pc.id}:${p.id}`, { at: daysAgo(9), by_name: "Jordan Ellis", note: "Drives the panoramic X-ray; its vendor does not support Secure Boot", excused: false });
  }
  return part.state === "failed" ? acks.get(`${deviceId}:${part.part_id}`) : undefined;
}

const ORDER = ["failed", "differs", "unsupported", "waiting_secret", "waiting_download", "waiting_network", "waiting_restart", "in_progress", "pending", "removing", "waiting_sign_in", "applied", "acknowledged", "overridden", "not_applicable"];
const worst = (states: string[]) => states.reduce((a, b) => (ORDER.indexOf(b) < ORDER.indexOf(a) ? b : a), "not_applicable");

/** Every device a configuration applies to: its worst part state and a row per part. */
export function deviceRows(r: Rec) {
  const rows: Record<string, any>[] = [];
  const perClient = new Map<number, number>();
  for (const d of devices) {
    const hit = resolved(d).find((x) => x.rec.id === r.id);
    if (!hit) continue;
    const index = perClient.get(d.client_id) ?? 0;
    perClient.set(d.client_id, index + 1);
    const has = given(r, d)!;
    const parts = hit.parts.map(({ part, skipped, by }) => ({
      ...partState(d, r, part, skipped.length > 0 && skipped.length === keysOf(part).length, index, has.mode), skipped_keys: skipped, overridden_by: by,
    })).map((p) => {
      const ack = ackOf(d.id, p);
      return ack ? { ...p, state: "acknowledged", acknowledged: ack } : p;
    });
    rows.push({
      device_id: d.id, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, online: d.online, agent_supported: !tooOld(d),
      sources: hit.sources, state: worst(parts.map((p) => p.state)), revision: tooOld(d) ? null : d.online || r.pilot ? has.revision : Math.max(1, r.revision - 1), parts,
      pilot: has.pilot, mode: has.mode,
    });
  }
  return rows;
}

const hasAck = (d: Record<string, any>) => d.parts.some((p: { state: string }) => p.state === "acknowledged");
const group = (s: string) => (["applied", "differs", "failed"].includes(s) ? s : ["pending", "waiting_sign_in", "waiting_secret", "waiting_download", "waiting_network", "waiting_restart", "in_progress", "removing"].includes(s) ? "waiting" : "other");

/** The device where the domain refused the join account (the first Bluewater workstation that gets the setup bundle). */
function refusedDevice(): DemoDevice | undefined {
  const r = records.find((x) => x.id === 6);
  if (!r?.parts.find((p) => p.type === "domain_join")?.refused) return undefined;
  return devices.find((d) => d.id === r.parts.find((p) => p.type === "domain_join")!.refused!.device_id);
}

const partRow = (p: Part) => {
  const field = secretField(p.type);
  const refusedOn = p.refused ? devices.find((d) => d.id === p.refused!.device_id) : undefined;
  return {
    id: p.id, type: p.type, label: partLabel(p), settings: p.settings, secret_fields: field ? [field] : [], has_secrets: field ? { [field]: p.has_password } : {},
    secret_version: p.secret_version,
    credentials_refused: p.refused ? { secret_version: p.secret_version, at: p.refused.at, detail: p.refused.detail, device: refusedOn ? { id: refusedOn.id, name: refusedOn.hostname } : null } : null,
  };
};

function rolloutOf(r: Rec, n: ConfigDeviceCounts): ConfigRollout | null {
  const p = r.pilot;
  if (!p) return null;
  return {
    stage: "pilot", percent: p.percent, group_id: p.group_id, group_name: p.group_id ? groupName(p.group_id) : "", release_hours: p.release_hours, started_at: p.started_at,
    releases_at: p.release_hours ? new Date(Date.parse(p.started_at) + p.release_hours * 3600_000).toISOString() : null,
    hold: !p.release_hours || !n.failed ? "" : n.failed === 1 ? "1 pilot device failed" : `${n.failed} pilot devices failed`,
    everyone_revision: p.everyone_revision, everyone_mode: p.everyone_mode, devices: n,
  };
}

function row(r: Rec, clientId?: number | null) {
  const rows = deviceRows(r).filter((d) => !clientId || d.client_id === clientId);
  const count = (ds: Record<string, any>[]) => {
    const n = { applied: 0, waiting: 0, differs: 0, failed: 0, other: 0, acknowledged: ds.filter(hasAck).length };
    for (const d of ds) n[group(d.state) as keyof typeof n]++;
    return n;
  };
  const counts = count(rows);
  return {
    id: r.id, name: r.name, description: r.description, all_clients: r.all_clients,
    clients: r.client_ids.map((id) => ({ id, name: CLIENT_NAMES[id] ?? `Client ${id}` })), device_class: r.device_class,
    parts: r.parts.map(partRow), types: TYPES.filter((t) => r.parts.some((p) => p.type === t)),
    mode: r.mode ?? "apply", rollout: rolloutOf(r, count(rows.filter((d) => d.pilot))),
    revision: r.revision, used_by_count: policiesListing(r.id).length, devices: counts, failed: counts.failed,
    created_at: r.created_at, created_by_name: r.created_by_name, updated_at: r.updated_at, updated_by_name: r.updated_by_name,
  };
}

/** A pilot from a request's `rollout`; `before` is what the other devices keep. */
function startPilot(r: Rec, ro: RolloutRequest | undefined, before: { revision: number; mode: ConfigMode; parts: Part[] } | null) {
  if (ro?.stage !== "pilot") return;
  if (!ro.percent && !ro.group_id) throw new DemoError(400, "rollout: choose a device group, a percentage of devices, or both for the pilot", "bad_request");
  r.pilot = {
    percent: ro.percent, group_id: ro.group_id, release_hours: ro.release_hours, started_at: new Date().toISOString(),
    everyone_revision: before?.revision ?? null, everyone_mode: before?.mode ?? null, everyone_parts: before?.parts ?? null,
  };
}

const recOf = (id: string) => {
  const r = records.find((x) => String(x.id) === id);
  if (!r) throw new DemoError(404, "configuration not found", "not_found");
  return r;
};

/** The parts list of a POST or PATCH, checked as the server does, built on the stored parts it names by id. */
function partsOf(body: Record<string, any>, current: Part[]): { parts: Part[]; secretChanged: Set<number> } {
  const list = body.parts as { id?: number; type: PartType; settings: Record<string, any>; secrets?: Record<string, string> }[] | undefined;
  if (!Array.isArray(list) || list.length === 0) throw new DemoError(400, "parts: add at least one part", "bad_request");
  if (list.length > 50) throw new DemoError(400, "parts: at most 50", "bad_request");
  const secretChanged = new Set<number>();
  const ssids = new Set<string>();
  const once = new Set<string>();
  const parts = list.map((p) => {
    if (!TYPES.includes(p.type)) throw new DemoError(400, `parts: unknown type ${p.type}`, "bad_request");
    if (!MULTIPLE.has(p.type)) {
      if (once.has(p.type)) throw new DemoError(400, `parts: ${partLabel(p)} appears twice`, "bad_request");
      once.add(p.type);
    } else if (p.type === "wifi") {
      const k = String(p.settings?.ssid ?? "").toLowerCase();
      if (ssids.has(k)) throw new DemoError(400, `parts: two Wi-Fi networks are named ${p.settings.ssid}`, "bad_request");
      ssids.add(k);
    }
    if (p.type === "wifi" && String(p.settings?.security).endsWith("_enterprise") && !p.settings.eap?.roots_on_devices) {
      const roots = list.filter((x) => x.type === "certificates").flatMap((x) => (x.settings?.certificates ?? []).filter((c: { store: string }) => c.store === "root"));
      if (!roots.length) throw new DemoError(400, `parts: ${p.settings.ssid}: settings.eap.trusted_root_thumbprints: add each root in a certificates part of this configuration, or set roots_on_devices`, "invalid");
    }
    const old = p.id ? current.find((x) => x.id === p.id) : undefined;
    if (p.id && !old) throw new DemoError(400, `parts: part ${p.id} is not in this configuration`, "bad_request");
    if (old && old.type !== p.type) throw new DemoError(400, "parts: the type of a part cannot change", "bad_request");
    const part: Part = old ? { ...old, settings: p.settings } : { id: newId(), type: p.type, settings: p.settings, has_password: false, secret_version: 0 };
    const need = secretOf(p.type, p.settings ?? {});
    const given = (p.secrets as Record<string, string> | undefined)?.[need];
    if (!need) part.has_password = false;
    else if (given) { part.has_password = true; part.secret_version++; part.refused = null; secretChanged.add(part.id); }
    else if (!part.has_password) throw new DemoError(400, `parts: ${partLabel(p)}: secrets.${need}: required`, "invalid");
    // As the server: a new domain or user name also lets devices retry a refused join password.
    if (old?.type === "domain_join" && part.refused && (old.settings.domain !== p.settings?.domain || old.settings.username !== p.settings?.username)) {
      part.refused = null;
      part.secret_version++;
    }
    return part;
  });
  return { parts, secretChanged };
}

function list(ctx: Ctx) {
  const q = ctx.query;
  const clientId = q.get("client_id") ? Number(q.get("client_id")) : null;
  let rows = records.filter((r) => !clientId || r.all_clients || r.client_ids.includes(clientId)).map((r) => row(r, clientId));
  if (q.get("mode")) rows = rows.filter((r) => r.mode === q.get("mode"));
  if (q.get("stage")) rows = rows.filter((r) => (r.rollout ? "pilot" : "all") === q.get("stage"));
  const type = q.get("type");
  if (type) rows = rows.filter((r) => r.types.includes(type as PartType));
  if (q.get("state") === "failed") rows = rows.filter((r) => r.devices.failed > 0);
  const text = (q.get("q") ?? "").trim().toLowerCase();
  if (text) rows = rows.filter((r) => `${r.name} ${r.description} ${r.parts.map((p) => partLabel(p)).join(" ")}`.toLowerCase().includes(text));
  const sort = q.get("sort") || "name";
  const desc = sort.startsWith("-");
  const key = desc ? sort.slice(1) : sort;
  rows.sort((a, b) => {
    const x = (a as any)[key];
    const y = (b as any)[key];
    const c = typeof x === "number" ? x - y : String(x).localeCompare(String(y));
    return (desc ? -c : c) || a.name.localeCompare(b.name);
  });
  const total = rows.length;
  const offset = Number(q.get("offset") || 0);
  const limit = Number(q.get("limit") || 0);
  return { items: limit ? rows.slice(offset, offset + limit) : rows.slice(offset), total };
}

const snapshot = (parts: Part[], changed: Set<number>): RevisionPart[] => parts.map((p) => rp(p.id, p.type, p.settings, changed.has(p.id)));

// ---------------------------------------------------------------- local administrator passwords (16.21)

/** A fictional password, the same for a device and rotation on every visit. */
function fakePassword(seed: number): string {
  const sets = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!#%+-=?@_"];
  let a = (seed * 2654435761) >>> 0;
  // mulberry32: small and evenly spread, enough for made-up passwords.
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  };
  let out = "";
  for (let i = 0; i < 24; i++) {
    const set = sets[i < 4 ? i : next() % 4]!;
    out += set[next() % set.length];
  }
  return out;
}

function adminPasswords(d: DemoDevice) {
  const hit = resolved(d).find((x) => x.parts.some((p) => p.part.type === "admin_password"));
  if (!hit) return { items: [] as Record<string, any>[], total: 0, parts: [] as Record<string, any>[], connected: d.online };
  const part = hit.parts.find((p) => p.part.type === "admin_password")!.part;
  const state = deviceRows(hit.rec).find((r) => r.device_id === d.id)!.parts.find((p: { part_id: number }) => p.part_id === part.id);
  if (tooOld(d)) return { items: [], total: 0, parts: [{ part_id: part.id, configuration_id: hit.rec.id, configuration_name: hit.rec.name, state: state?.state ?? "unsupported", detail: state?.detail ?? null, rotation: null, rotated: true }], connected: d.online };
  const age = (d.id % 20) + 1;
  const sid = `S-1-5-21-3141592653-589793238-462643383-${1300 + d.id}`;
  const base = { part_id: part.id, configuration_id: hit.rec.id, configuration_name: hit.rec.name, account_name: "itkj-admin", account_sid: sid, builtin: false, rotated: true };
  const items = [
    { ...base, id: d.id * 10 + 1, state: "current", escrowed_at: daysAgo(age), set_at: daysAgo(age), replaced_at: null, delete_after: null },
    // Every third device lost power between storing a new password and confirming it: either one works until the next rotation.
    ...(d.id % 3 === 0 ? [{ ...base, id: d.id * 10 + 3, state: "unknown", escrowed_at: hoursAgo(5), set_at: null, replaced_at: null, delete_after: null }] : []),
    { ...base, id: d.id * 10 + 2, state: "replaced", escrowed_at: daysAgo(age + 30), set_at: daysAgo(age + 30), replaced_at: daysAgo(age), delete_after: daysAgo(age - 30) },
  ];
  const parts = [{
    part_id: part.id, configuration_id: hit.rec.id, configuration_name: hit.rec.name, state: state?.state ?? "pending", detail: state?.detail ?? null,
    rotation: state?.rotation ?? null, rotated: true,
  }];
  return { items, total: items.length, parts, connected: d.online };
}

/** A laptop retired from Bluewater Logistics: its record was deleted, the passwords it was given are kept. */
const REMOVED_PASSWORDS = (() => {
  const base = {
    device_id: null, client_id: 3, client_name: CLIENT_NAMES[3]!, device_name: "BWL-LT-188", serial: "LEBWL7K2P", part_id: 170,
    configuration_id: 6, configuration_name: "Bluewater workstation setup", account_name: "itkj-admin",
    account_sid: "S-1-5-21-3141592653-589793238-462643383-1488", builtin: false, device_exists: false, device_online: null,
  };
  return [
    { ...base, id: 9881, state: "current", escrowed_at: daysAgo(52), set_at: daysAgo(52), replaced_at: null, delete_after: null },
    { ...base, id: 9880, state: "replaced", escrowed_at: daysAgo(82), set_at: daysAgo(82), replaced_at: daysAgo(52), delete_after: daysAgo(-8) },
  ];
})();

/** `GET /rmm/admin-passwords`: every stored password, deleted device records included. */
function allAdminPasswords(): Record<string, any>[] {
  const live = devices.flatMap((d) => adminPasswords(d).items.map(({ rotated: _r, ...i }) => ({
    ...i, device_id: d.id, client_id: d.client_id, client_name: CLIENT_NAMES[d.client_id] ?? null, device_name: d.hostname, serial: d.serial,
    device_exists: true, device_online: d.online,
  })));
  return [...live, ...REMOVED_PASSWORDS];
}

/** A device's configurations by state, for its compliance (compliance.ts). */
export function configurationStates(d: DemoDevice): { name: string; state: string; excused: ExcusedFailure[] }[] {
  return resolved(d).map(({ rec }) => {
    const one = deviceRows(rec).find((x) => x.device_id === d.id);
    // An acknowledged failure still counts, unless it was excused too. BitLocker's does not: the encryption check reports it.
    const known = (one?.parts ?? []).filter((p: { state: string; type: string }) => p.state === "acknowledged") as Record<string, any>[];
    const fails = known.some((p) => p.type !== "bitlocker" && !p.acknowledged.excused);
    const excused = known.filter((p) => p.acknowledged.excused).map((p) => ({
      configuration_id: rec.id, configuration_name: rec.name, part: p.label, detail: p.detail ?? "", reason: p.acknowledged.note,
      created_by_name: p.acknowledged.by_name, created_at: p.acknowledged.at,
    }));
    return { name: rec.name, state: fails ? "failed" : String(one?.state), excused };
  });
}

const deviceOf = (id: string) => {
  const d = devices.find((x) => String(x.id) === id);
  if (!d) throw new DemoError(404, "device not found", "not_found");
  return d;
};

export function register() {
  get("/rmm/devices/:id/admin-passwords", (c) => adminPasswords(deviceOf(c.params.id!)));
  on("POST", "/rmm/devices/:id/admin-passwords/:pid/reveal", (c) => {
    const item = adminPasswords(deviceOf(c.params.id!)).items.find((i) => String(i.id) === c.params.pid);
    if (!item) throw new DemoError(404, "password not found", "not_found");
    return { id: item.id, account_name: item.account_name, state: item.state, device_name: deviceOf(c.params.id!).hostname, password: fakePassword(item.id) };
  });
  on("POST", "/rmm/devices/:id/admin-passwords/rotate", (c) => {
    const d = deviceOf(c.params.id!);
    if (!d.online) throw new DemoError(409, "the device is offline; ask again once it is online", "conflict");
    const parts = adminPasswords(d).parts;
    if (!parts.length) throw new DemoError(409, "no local administrator password part applies to this device", "conflict");
    return { requested: parts.map((p) => ({ part_id: p.part_id, label: "itkj-admin" })) };
  });
  on("DELETE", "/rmm/devices/:id/admin-passwords/:pid", () => { throw notSaved(); });
  get("/rmm/admin-passwords", (c) => {
    const q = c.query;
    const text = (q.get("q") ?? "").trim().toLowerCase();
    const rows = allAdminPasswords().filter((r) => (!q.get("client_id") || String(r.client_id) === q.get("client_id"))
      && (!q.get("device_id") || String(r.device_id) === q.get("device_id")) && (!q.get("state") || r.state === q.get("state"))
      && (q.get("orphaned") !== "1" || !r.device_exists)
      && (!text || `${r.device_name} ${r.serial ?? ""} ${r.account_name} ${r.client_name ?? ""}`.toLowerCase().includes(text)));
    const offset = Number(q.get("offset") || 0);
    const limit = Number(q.get("limit") || 0);
    return { items: limit ? rows.slice(offset, offset + limit) : rows.slice(offset), total: rows.length };
  });
  on("POST", "/rmm/admin-passwords/:pid/reveal", (c) => {
    const item = allAdminPasswords().find((i) => String(i.id) === c.params.pid);
    if (!item) throw new DemoError(404, "password not found", "not_found");
    return { id: item.id, account_name: item.account_name, state: item.state, device_name: item.device_name, password: fakePassword(item.id) };
  });
  on("DELETE", "/rmm/admin-passwords/:pid", () => { throw notSaved(); });
  get("/rmm/configurations", list);
  get("/rmm/configurations/:id", (c) => {
    const r = recOf(c.params.id!);
    return { ...row(r, c.query.get("client_id") ? Number(c.query.get("client_id")) : null), used_by: policiesListing(r.id), overrides: [] };
  });
  on("POST", "/rmm/configurations", (c) => {
    const b = (c.body ?? {}) as Record<string, any>;
    if (!String(b.name ?? "").trim()) throw new DemoError(400, "name is required", "bad_request");
    const { parts, secretChanged } = partsOf(b, []);
    const now = new Date().toISOString();
    const r: Rec = {
      id: newId(), name: String(b.name).trim(), description: String(b.description ?? ""), all_clients: b.all_clients !== false,
      client_ids: (b.client_ids ?? []).map(Number), device_class: b.device_class ?? "workstation", parts, revision: 1,
      created_at: now, created_by_name: "Alex Morgan", updated_at: now, updated_by_name: "Alex Morgan", mode: b.mode ?? "apply",
    };
    startPilot(r, b.rollout, null);
    records.push(r);
    revisions.set(r.id, [{ revision: 1, mode: r.mode, parts: snapshot(parts, secretChanged), note: null, changed_at: now, changed_by_name: "Alex Morgan" }]);
    return row(r);
  });
  on("PATCH", "/rmm/configurations/:id", (c) => {
    const r = recOf(c.params.id!);
    const b = (c.body ?? {}) as Record<string, any>;
    if ("name" in b && !String(b.name ?? "").trim()) throw new DemoError(400, "name is required", "bad_request");
    let changed = false;
    if ("parts" in b) {
      const before = { revision: r.revision, mode: r.mode ?? "apply", parts: r.parts };
      const { parts, secretChanged } = partsOf(b, r.parts);
      const mode: ConfigMode = b.mode ?? before.mode;
      changed = mode !== before.mode || secretChanged.size > 0 || JSON.stringify(parts.map((p) => [p.id, p.settings])) !== JSON.stringify(r.parts.map((p) => [p.id, p.settings]));
      if (!changed && b.rollout?.stage === "pilot" && !r.pilot) throw new DemoError(400, "there is no change to try on a pilot: the settings are the ones every device has", "bad_request");
      r.parts = parts;
      r.mode = mode;
      if (changed) {
        // During a pilot a change goes to its devices, and the wait for the release starts over.
        if (r.pilot) r.pilot.started_at = new Date().toISOString();
        else startPilot(r, b.rollout, before);
        r.revision++;
        revisions.get(r.id)?.unshift({ revision: r.revision, mode, parts: snapshot(parts, secretChanged), note: b.note ?? null, changed_at: new Date().toISOString(), changed_by_name: "Alex Morgan" });
      }
    }
    if ("name" in b) r.name = String(b.name).trim();
    if ("description" in b) r.description = String(b.description ?? "");
    if ("all_clients" in b) r.all_clients = !!b.all_clients;
    if ("client_ids" in b) r.client_ids = (b.client_ids ?? []).map(Number);
    if ("device_class" in b) r.device_class = b.device_class;
    r.updated_at = new Date().toISOString();
    r.updated_by_name = "Alex Morgan";
    return row(r);
  });
  on("DELETE", "/rmm/configurations/:id", (c) => {
    const r = recOf(c.params.id!);
    const used = policiesListing(r.id);
    if (used.length) throw new DemoError(409, "the configuration is still in use", "InUse", { used_by: used, overrides: [] });
    records.splice(records.indexOf(r), 1);
    return { ok: true };
  });
  get("/rmm/configuration-templates", () => ({ items: configurationTemplates, total: configurationTemplates.length }));
  on("POST", "/rmm/configurations/:id/copy", (c) => {
    const from = recOf(c.params.id!);
    const name = String(c.body?.name ?? "").trim();
    if (!name) throw new DemoError(400, "name is required", "bad_request");
    if (records.some((r) => r.name.toLowerCase() === name.toLowerCase())) throw new DemoError(409, "a configuration with that name exists", "conflict");
    const now = new Date().toISOString();
    const r: Rec = {
      ...from, id: newId(), name, parts: from.parts.map((p) => ({ ...p, id: newId(), refused: null, secret_version: p.has_password ? 1 : 0 })), revision: 1, pilot: undefined,
      created_at: now, created_by_name: "Alex Morgan", updated_at: now, updated_by_name: "Alex Morgan",
    };
    records.push(r);
    revisions.set(r.id, [{ revision: 1, mode: r.mode, parts: snapshot(r.parts, new Set()), note: `Copied from ${from.name}`, changed_at: now, changed_by_name: "Alex Morgan" }]);
    return row(r);
  });
  on("POST", "/rmm/configurations/:id/rollout/release", (c) => {
    const r = recOf(c.params.id!);
    if (!r.pilot) throw new DemoError(409, "no pilot is running: every device has this configuration already", "conflict");
    r.pilot = undefined;
    return row(r);
  });
  on("POST", "/rmm/configurations/:id/rollout/undo", (c) => {
    const r = recOf(c.params.id!);
    const p = r.pilot;
    if (!p) throw new DemoError(409, "no pilot is running, so there is nothing to undo", "conflict");
    if (!p.everyone_parts) throw new DemoError(409, "no other device has this configuration yet, so there is nothing to go back to. Remove it from its policies instead", "conflict");
    r.parts = p.everyone_parts;
    r.mode = p.everyone_mode ?? "apply";
    r.pilot = undefined;
    r.revision++;
    r.updated_at = new Date().toISOString();
    revisions.get(r.id)!.unshift({ revision: r.revision, mode: r.mode, parts: snapshot(r.parts, new Set()), note: `Undid the pilot (back to revision ${p.everyone_revision})`, changed_at: r.updated_at, changed_by_name: "Alex Morgan" });
    return row(r);
  });
  get("/rmm/configurations/:id/revisions", (c) => {
    const items = revisions.get(recOf(c.params.id!).id) ?? [];
    return { items, total: items.length };
  });
  on("POST", "/rmm/configurations/:id/revisions/:rev/restore", (c) => {
    const r = recOf(c.params.id!);
    const old = (revisions.get(r.id) ?? []).find((x) => String(x.revision) === c.params.rev);
    if (!old) throw new DemoError(404, "revision not found", "not_found");
    // As the server: parts that still exist keep their secrets (an open network drops its password); a part that no
    // longer exists comes back as a new part and cannot have a password, so a secured network refuses the restore.
    const parts = old.parts.map((p) => {
      const now = r.parts.find((x) => x.id === p.id);
      const need = secretOf(p.type, p.settings);
      if (need && !now?.has_password) {
        throw new DemoError(400, `${partLabel(p)}: secrets.${need}: required (no ${need === "psk" ? "pre-shared key" : "password"} is stored)`, "invalid");
      }
      return now ? { ...now, settings: p.settings, has_password: !!need && now.has_password } : { id: newId(), type: p.type, settings: p.settings, has_password: false, secret_version: 0 };
    });
    r.parts = parts;
    r.revision++;
    r.updated_at = new Date().toISOString();
    revisions.get(r.id)!.unshift({ revision: r.revision, parts: snapshot(parts, new Set()), note: `Restored revision ${old.revision}`, changed_at: r.updated_at, changed_by_name: "Alex Morgan" });
    return row(r);
  });
  get("/rmm/configurations/:id/devices", (c) => {
    let rows = deviceRows(recOf(c.params.id!));
    const clientId = c.query.get("client_id");
    if (clientId) rows = rows.filter((d) => String(d.client_id) === clientId);
    const state = c.query.get("state");
    if (state) rows = rows.filter((d) => (state === "acknowledged" ? hasAck(d) : group(d.state) === state));
    if (c.query.get("pilot")) rows = rows.filter((d) => String(d.pilot) === c.query.get("pilot"));
    const text = (c.query.get("q") ?? "").trim().toLowerCase();
    if (text) rows = rows.filter((d) => String(d.device_name).toLowerCase().includes(text));
    const rank = { failed: 0, differs: 1, waiting: 2, applied: 3, other: 4 } as Record<string, number>;
    rows.sort((a, b) => rank[group(a.state)]! - rank[group(b.state)]! || String(a.device_name).localeCompare(String(b.device_name)));
    const total = rows.length;
    const offset = Number(c.query.get("offset") || 0);
    const limit = Number(c.query.get("limit") || 50);
    return { items: rows.slice(offset, offset + limit), total };
  });
  on("POST", "/rmm/configurations/:id/retry", (c) => {
    const r = recOf(c.params.id!);
    const ids = ((c.body?.device_ids ?? []) as number[]).map(Number);
    const rows = deviceRows(r).filter((d) => (ids.length ? ids.includes(d.device_id) : d.state === "failed"));
    const sent = rows.filter((d) => d.online).length;
    return { sent, skipped: rows.filter((d) => !d.online).map((d) => ({ device_id: d.device_id, device_name: d.device_name, reason: "offline" })) };
  });
  const ackCall = (undo: boolean) => (c: Ctx) => {
    const ids = ((c.body?.device_ids ?? []) as number[]).map(Number);
    const only = ((c.body?.part_ids ?? []) as number[]).map(Number);
    const hit = new Set<number>();
    let n = 0;
    const excuse = c.body?.excuse as boolean | undefined;
    if (excuse && !String(c.body?.note ?? "").trim()) throw new DemoError(400, "note: say why the failure is excused from compliance", "bad_request");
    for (const d of deviceRows(recOf(c.params.id!)).filter((x) => ids.includes(x.device_id))) {
      for (const p of d.parts as { part_id: number; state: string; acknowledged?: { note: string; excused: boolean } }[]) {
        const known = p.state === "acknowledged";
        if (only.length ? !only.includes(p.part_id) : !undo && known && (excuse === undefined || p.acknowledged!.excused)) continue;
        if (undo ? !known : !known && p.state !== "failed") continue;
        const key = `${d.device_id}:${p.part_id}`;
        if (undo) acks.delete(key);
        else acks.set(key, { at: new Date().toISOString(), by_name: "Alex Morgan", note: String(c.body?.note ?? "") || (excuse === undefined && p.acknowledged?.excused ? p.acknowledged.note : ""), excused: excuse ?? !!p.acknowledged?.excused });
        hit.add(d.device_id);
        n++;
      }
    }
    return { devices: hit.size, parts: n };
  };
  on("POST", "/rmm/configurations/:id/acknowledge", ackCall(false));
  on("POST", "/rmm/configurations/:id/unacknowledge", ackCall(true));
  on("POST", "/rmm/configurations/:id/policies", () => { throw notSaved(); });
  on("DELETE", "/rmm/configurations/:id/policies/:policyId", () => { throw notSaved(); });
  get("/rmm/devices/:id/configurations", (c) => {
    const d = devices.find((x) => String(x.id) === c.params.id);
    if (!d) throw new DemoError(404, "device not found", "not_found");
    const items = resolved(d).map((x) => {
      const r = x.rec;
      const one = deviceRows(r).find((y) => y.device_id === d.id)!;
      return { configuration_id: r.id, name: r.name, state: one.state, revision: one.revision, current_revision: given(r, d)!.revision, sources: one.sources, parts: one.parts, pilot: one.pilot, mode: one.mode };
    });
    return { supported: !tooOld(d), items, reported_at: d.online ? minutesAgo(4) : hoursAgo(26) };
  });
}
