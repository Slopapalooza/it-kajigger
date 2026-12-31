// Configurations: the shapes of docs/api/rmm.md ("Configurations"), the settings of each part type (agent protocol
// 16.2 to 16.31), and what the configuration pages, the policy editor, and the device page share. A configuration is a
// named bundle of parts of different types (Wi-Fi networks, browsers, Taskbar and Start); policies and device
// overrides attach whole bundles.
import { useQuery } from "@tanstack/react-query";
import {
  AppWindow, BadgeCheck, Ban, BatteryCharging, BrickWall, BrickWallShield, Building, ClipboardList, Clock, Cloud, FileCode, FileText, Flame, FolderOpen, Gauge, HardDrive, Image, KeyRound, KeySquare,
  LayoutPanelLeft, ListTree, Lock, LockKeyhole, Printer, Puzzle, ScreenShare, ShieldCheck, Tag, UserCog, Users, Waypoints, Wifi, type LucideIcon,
} from "lucide-react";
import { groupLabel, KNOWN_FOLDERS, OFFICE_APPS } from "./configStage3";
import { BACKGROUND, EXPLORER, HARDENING, PASSWORD_FIELDS, POWER_FIELDS, RESTRICTIONS } from "./configCatalog";
import { groupPolicyLabel } from "./policyTemplates";
import type { Tone } from "@/components/ui";
import { api, type List } from "./api";
import { useCanEdit, useUser } from "./scope";

export type ConfigType =
  | "wifi" | "browser" | "firefox" | "taskbar" | "explorer" | "wallpaper" | "time" | "power" | "screen_lock" | "local_accounts" | "password_policy"
  | "hardening" | "restrictions" | "features_services" | "registry" | "script"
  | "domain_join" | "device_name" | "admin_password" | "local_groups" | "mapped_drives" | "printers" | "certificates" | "firewall_rules" | "vpn"
  | "onedrive" | "remote_desktop" | "office" | "bitlocker" | "firewall_profiles" | "group_policy" | "background_activity";
export type ConfigScope = "machine" | "user";
export type ConfigDeviceClass = "workstation" | "server" | "all";

// ---------------------------------------------------------------- settings per type

export type WifiSecurity = "wpa2_personal" | "wpa3_personal" | "open" | "wpa2_enterprise" | "wpa3_enterprise";
export type WifiEap = {
  method: "peap_mschapv2"; authentication: "user" | "machine" | "machine_or_user"; credentials: "windows_sign_in" | "prompt";
  server_names: string[]; trusted_root_thumbprints: string[];
};
export type WifiSettings = { ssid: string; security: WifiSecurity; auto_connect: boolean; hidden: boolean; eap?: WifiEap };
export const isEnterprise = (s: string | undefined) => s === "wpa2_enterprise" || s === "wpa3_enterprise";

export type BrowserName = "chrome" | "edge" | "brave";
export type PolicyValue = string | number | boolean | string[];
/** `browsers`: the browsers the entry is for, a subset of the item's; absent means all of them. Names are unique per browser. */
export type BrowserPolicy = { name: string; value: PolicyValue; level: "mandatory" | "recommended"; browsers?: BrowserName[] };
/** The browsers a stored entry applies to. */
export const entryBrowsers = (p: BrowserPolicy, all: BrowserName[]): BrowserName[] => (p.browsers?.length ? p.browsers.filter((b) => all.includes(b)) : all);
export type BrowserSettings = { browsers: BrowserName[]; policies: BrowserPolicy[] };

export type TaskbarKey = "start_alignment" | "search" | "task_view" | "widgets" | "copilot" | "start_recent_files";
export type TaskbarMode = "once" | "enforce";
export type TaskbarValue = { value: string | boolean; mode: TaskbarMode };
export type TaskbarSettings = { skip_admins: boolean; values: Partial<Record<TaskbarKey, TaskbarValue>> };

export type ConfigSettings = WifiSettings | BrowserSettings | TaskbarSettings;

// ---------------------------------------------------------------- API shapes

/** `differs`: a report-only configuration found something other than what it sets. */
export type ConfigDeviceCounts = { applied: number; waiting: number; differs: number; failed: number; other: number; acknowledged?: number };
export const NO_DEVICES: ConfigDeviceCounts = { applied: 0, waiting: 0, differs: 0, failed: 0, other: 0 };

/** `apply`: devices take the settings; `report`: they only say what differs (agent protocol 16.38). */
export type ConfigMode = "apply" | "report";
/**
 * A running pilot: its devices have the current revision, the others keep `everyone_revision` (null: they do not have
 * the configuration yet). `releases_at` is when it goes to everyone by itself; `hold` says why it has not.
 */
export type ConfigRollout = {
  stage: "pilot"; percent: number; group_id: number | null; group_name: string; release_hours: number | null; started_at: string; releases_at: string | null;
  hold: string; everyone_revision: number | null; everyone_mode: ConfigMode | null; devices: ConfigDeviceCounts;
};
/** Who a change goes to, in a create or PATCH request. */
export type RolloutRequest = { stage: "all" } | { stage: "pilot"; percent: number; group_id: number | null; release_hours: number | null };

/** A starting point for a new configuration. Its parts are copied into the new one. */
export type ConfigTemplate = {
  id: string; name: string; description: string; device_class: ConfigDeviceClass; notes: string[];
  parts: { type: ConfigType; label: string; settings: Record<string, any> }[];
};

/**
 * The domain refused a join account's sign-in on one device (16.19): devices get no more of this password until it is
 * changed. `device` is null when the device is outside what the technician may see.
 */
export type CredentialsRefused = { secret_version: number; at: string; detail: string | null; device: { id: number; name: string } | null };
/** What the server reads from a certificates part's settings. */
export type CertDetail = {
  store: string; thumbprint: string; subject: string; issuer: string; not_before: string; not_after: string; self_signed: boolean; expired: boolean; not_yet_valid: boolean;
};

/** One part of a bundle. `id` is the server's, stable across edits; secrets are never returned, only whether one is stored. */
export type ConfigPart = {
  id: number; type: ConfigType; settings: Record<string, any>; secret_fields: string[]; has_secrets: Record<string, boolean>; secret_version: number;
  credentials_refused?: CredentialsRefused | null; details?: { certificates?: CertDetail[] } | null;
};

export type Configuration = {
  id: number; name: string; description: string;
  all_clients: boolean; clients: { id: number; name: string }[]; device_class: ConfigDeviceClass;
  parts: ConfigPart[];
  /** The distinct part types, in part order. */
  types: ConfigType[];
  revision: number;
  mode: ConfigMode; rollout: ConfigRollout | null;
  used_by_count: number; devices: ConfigDeviceCounts;
  created_at: string; created_by_name: string | null; updated_at: string; updated_by_name: string | null;
};
/**
 * Whether nothing that is edited changed between two loads of a configuration: the rest is how devices are doing. A change to a
 * part (its password too) or to the mode makes a new revision.
 */
export function sameConfiguration(a: Configuration, b: Configuration): boolean {
  const of = (c: Configuration) => JSON.stringify([c.id, c.revision, c.name, c.description ?? "", c.all_clients, c.clients.map((x) => x.id).sort((x, y) => x - y), c.device_class, c.parts.map((p) => p.id)]);
  return of(a) === of(b);
}
export type ConfigurationDetail = Configuration & {
  used_by: { policy_id: number; policy_name: string; disabled: boolean }[];
  overrides: { device_id: number; device_name: string; disabled: boolean }[];
};
/** A revision keeps the parts' settings, never their secrets: only whether a part's secret changed. */
export type ConfigRevisionPart = { id: number; type: ConfigType; settings: Record<string, any>; secret_changed?: boolean };
export type ConfigRevision = { revision: number; mode?: ConfigMode; parts: ConfigRevisionPart[]; note: string | null; changed_at: string; changed_by_name: string | null };

export type ConfigKeyState = { key: string; state: string; detail: string };
export type ConfigUserState = { sid: string; account: string; state: string; detail: string };
export type ConfigSource = { kind: "policy"; policy_id: number; policy_name: string } | { kind: "device" };

/** A local administrator password part on one device (16.34): which account, and when it was and is next rotated. */
export type ConfigRotation = { account: string; sid: string; rotated_at: string | null; due_at: string | null };

/** How one part of a bundle is doing on one device. */
export type ConfigPartState = {
  rotation?: ConfigRotation | null;
  part_id: number; type: ConfigType; label: string; state: string;
  detail: string | null; warnings: string[] | null; keys: ConfigKeyState[] | null; users: ConfigUserState[] | null;
  applied_at: string | null; checked_at: string | null; drift_corrections: number; last_drift_at: string | null;
  skipped_keys: string[] | null; overridden_by: { key: string; configuration_id: number; name: string }[] | null;
  /** Group Policy settings only: the names of the settings behind the keys that are not applied, by key in lowercase. */
  key_labels?: Record<string, string>;
  /** State `acknowledged`: it failed, for a reason a technician acknowledged. */
  acknowledged?: { at: string; by_name: string | null; note: string; /** It does not count against compliance either. */ excused?: boolean } | null;
};

/** A device of a configuration (`GET /rmm/configurations/{id}/devices`): one row per device, its worst part state. */
export type ConfigDevice = {
  device_id: number; device_name: string; client_id: number; client_name: string; online: boolean; state: string; revision: number | null;
  sources: ConfigSource[] | null; agent_supported: boolean; parts: ConfigPartState[] | null;
  /** In the running pilot. `mode`: what the device does with it. */
  pilot?: boolean; mode?: ConfigMode;
};

/** One configuration on a device (`GET /rmm/devices/{id}/configurations`), with its worst part state. */
export type DeviceConfigItem = {
  configuration_id: number; name: string; state: string; revision: number | null; current_revision: number;
  sources: ConfigSource[] | null; parts: ConfigPartState[] | null; pilot?: boolean; mode?: ConfigMode;
};
export type DeviceConfigurations = { supported: boolean; items: DeviceConfigItem[]; reported_at: string | null };

/** An item of a policy's `configurations` list (merged by `id`). */
export type PolicyConfiguration = { id: string; configuration_id: number; disabled?: boolean };

// ---------------------------------------------------------------- local administrator passwords (16.21)

/** `GET /rmm/devices/{id}`'s `admin_password`. `unconfirmed`: a rotation may or may not have reached the device. */
export type AdminPasswordSummary = {
  managed: boolean; has_password: boolean; account: string | null; last_rotated_at: string | null; due_at: string | null; unconfirmed: boolean;
};
/**
 * A stored password (never the password itself). `pending`: escrowed, not yet confirmed set; `current`: the one the
 * device uses; `unknown`: the device could not tell whether it set it, so it or the current one works; `replaced`: an
 * older one, kept until `delete_after`. `rotated`: its part still rotates this device's password.
 */
export type AdminPasswordItem = {
  id: number; part_id: number; configuration_id: number | null; configuration_name: string | null; account_name: string; account_sid: string;
  builtin: boolean; state: "pending" | "current" | "unknown" | "replaced"; escrowed_at: string; set_at: string | null; replaced_at: string | null;
  delete_after: string | null; rotated: boolean;
};
/** An admin_password part as the device reported it. */
export type AdminPasswordPart = {
  part_id: number; configuration_id: number; configuration_name: string; state: string; detail: string | null; rotation: ConfigRotation | null; rotated: boolean;
};
export type AdminPasswords = { items: AdminPasswordItem[]; total: number; parts: AdminPasswordPart[]; connected: boolean };
/** A row of `GET /rmm/admin-passwords`: a stored password across devices, kept after the device record is deleted (`device_id` null). */
export type AdminPasswordRow = Omit<AdminPasswordItem, "rotated" | "part_id"> & {
  part_id: number | null; device_id: number | null; client_id: number | null; client_name: string | null; device_name: string; serial: string | null;
  device_exists: boolean; device_online: boolean | null;
};

/** The first agent release that applies configurations. */
export const CONFIG_AGENT = "0.1.44";

// ---------------------------------------------------------------- the catalog

/** The headings the editor groups its sections under, in order. */
export const CONFIG_GROUPS = ["Network", "Apps and browsers", "User experience", "Device", "Security", "Advanced"] as const;
export type ConfigGroup = (typeof CONFIG_GROUPS)[number];

/**
 * The part types, in the order the editor lists them. `label` names one part, `section` the editor section, `short` a
 * chip. `multiple`: a bundle may hold several parts of the type (Wi-Fi networks), otherwise at most one. `scope` is
 * the usual one; registry values, scripts, and wallpaper decide it from their settings (agent protocol 16.5).
 */
export const CONFIG_TYPES: Record<ConfigType, {
  label: string; section: string; short: string; icon: LucideIcon; scope: ConfigScope; multiple: boolean; blurb: string; group: ConfigGroup;
}> = {
  wifi: {
    label: "Wi-Fi network", section: "Wi-Fi networks", short: "Wi-Fi", icon: Wifi, scope: "machine", multiple: true, group: "Network",
    blurb: "Networks every user of the device connects to: with a password, or enterprise networks with PEAP and the user's sign-in.",
  },
  vpn: {
    label: "VPN connection", section: "VPN connections", short: "VPN", icon: Waypoints, scope: "machine", multiple: true, group: "Network",
    blurb: "Connections in Windows' own VPN client for every user: IKEv2, SSTP, or L2TP, with split tunneling.",
  },
  firewall_rules: {
    label: "Firewall rules", section: "Firewall rules", short: "Firewall", icon: BrickWall, scope: "machine", multiple: true, group: "Network",
    blurb: "Windows Firewall rules that allow or block traffic by port, address, and program.",
  },
  browser: {
    label: "Chrome, Edge, and Brave", section: "Chrome, Edge, and Brave", short: "Chrome, Edge, Brave", icon: AppWindow, scope: "machine", multiple: false, group: "Apps and browsers",
    blurb: "Browser policies: homepage, extensions, password manager, notifications, and more.",
  },
  firefox: {
    label: "Firefox", section: "Firefox", short: "Firefox", icon: Flame, scope: "machine", multiple: false, group: "Apps and browsers",
    blurb: "Firefox policies: homepage, extensions, saved passwords, notifications, and more.",
  },
  onedrive: {
    label: "OneDrive", section: "OneDrive", short: "OneDrive", icon: Cloud, scope: "machine", multiple: false, group: "Apps and browsers",
    blurb: "Back up Desktop, Documents, and Pictures to OneDrive, Files On-Demand, and silent sign-in.",
  },
  office: {
    label: "Office security", section: "Office security", short: "Office", icon: FileText, scope: "user", multiple: false, group: "Apps and browsers",
    blurb: "Macros from the internet, macro warnings, Protected View, and the update channel.",
  },
  taskbar: {
    label: "Taskbar and Start", section: "Taskbar and Start", short: "Taskbar", icon: LayoutPanelLeft, scope: "user", multiple: false, group: "User experience",
    blurb: "Start on the left, Search, Task View, and Widgets, for each user.",
  },
  explorer: {
    label: "File Explorer", section: "File Explorer", short: "Explorer", icon: FolderOpen, scope: "user", multiple: false, group: "User experience",
    blurb: "File name extensions, the right-click menu, where File Explorer opens, the navigation pane, and desktop icons, for each user.",
  },
  wallpaper: {
    label: "Wallpaper and lock screen", section: "Wallpaper and lock screen", short: "Wallpaper", icon: Image, scope: "user", multiple: false, group: "User experience",
    blurb: "A desktop background for each user and a lock screen image for the device, from the file library.",
  },
  mapped_drives: {
    label: "Mapped drives", section: "Mapped drives", short: "Drives", icon: HardDrive, scope: "user", multiple: true, group: "User experience",
    blurb: "Network drives for each user, such as S: for the shared folder.",
  },
  printers: {
    label: "Printers", section: "Printers", short: "Printers", icon: Printer, scope: "machine", multiple: true, group: "User experience",
    blurb: "Printers from a print server and network printers by address, and the default printer.",
  },
  domain_join: {
    label: "Domain join", section: "Domain join", short: "Domain", icon: Building, scope: "machine", multiple: false, group: "Device",
    blurb: "Join workgroup devices to an Active Directory domain, in the OU you choose.",
  },
  device_name: {
    label: "Device name", section: "Device name", short: "Name", icon: Tag, scope: "machine", multiple: false, group: "Device",
    blurb: "Name devices by a pattern, such as the client's abbreviation and the serial number.",
  },
  time: {
    label: "Time and time zone", section: "Time and time zone", short: "Time", icon: Clock, scope: "machine", multiple: false, group: "Device",
    blurb: "The time zone, automatic time zone, and the time servers the clock follows.",
  },
  power: {
    label: "Power and sleep", section: "Power and sleep", short: "Power", icon: BatteryCharging, scope: "machine", multiple: false, group: "Device",
    blurb: "The power plan, when the display and the device sleep, and what the lid and power button do.",
  },
  background_activity: {
    label: "Background activity", section: "Background activity", short: "Background", icon: Gauge, scope: "machine", multiple: false, group: "Device",
    blurb: "Microsoft services and tasks Windows works without, such as compatibility scans and error reporting, turned off to free the disk and processor.",
  },
  screen_lock: {
    label: "Screen lock and sign-in", section: "Screen lock and sign-in", short: "Screen lock", icon: Lock, scope: "machine", multiple: false, group: "Device",
    blurb: "Lock after inactivity, a notice before sign-in, the last user's name, and Ctrl+Alt+Del.",
  },
  local_accounts: {
    label: "Local accounts", section: "Local accounts", short: "Accounts", icon: UserCog, scope: "machine", multiple: false, group: "Device",
    blurb: "Rename or turn off the built-in Administrator, and turn off Guest.",
  },
  admin_password: {
    label: "Local admin password", section: "Local admin password", short: "Admin password", icon: KeySquare, scope: "machine", multiple: false, group: "Device",
    blurb: "A unique, rotating password for a local administrator on each device, stored here.",
  },
  local_groups: {
    label: "Local group membership", section: "Local groups", short: "Groups", icon: Users, scope: "machine", multiple: true, group: "Device",
    blurb: "Add members to local groups such as Administrators and Remote Desktop Users, or remove them.",
  },
  password_policy: {
    label: "Password and lockout policy", section: "Password and lockout policy", short: "Passwords", icon: KeyRound, scope: "machine", multiple: false, group: "Device",
    blurb: "Length, age, history, and complexity of local account passwords, and when accounts lock.",
  },
  remote_desktop: {
    label: "Remote Desktop", section: "Remote Desktop", short: "Remote Desktop", icon: ScreenShare, scope: "machine", multiple: false, group: "Device",
    blurb: "Allow Remote Desktop connections, require Network Level Authentication, and open the firewall for it.",
  },
  bitlocker: {
    label: "BitLocker", section: "BitLocker", short: "BitLocker", icon: LockKeyhole, scope: "machine", multiple: false, group: "Security",
    blurb: "BitLocker turned on by itself on every device that is ready for it, with the recovery key stored here first.",
  },
  firewall_profiles: {
    label: "Windows Firewall", section: "Windows Firewall", short: "Firewall on", icon: BrickWallShield, scope: "machine", multiple: false, group: "Security",
    blurb: "Windows Firewall kept on for each kind of network, and unexpected inbound connections blocked.",
  },
  certificates: {
    label: "Certificates", section: "Certificates", short: "Certificates", icon: BadgeCheck, scope: "machine", multiple: true, group: "Security",
    blurb: "Trusted root and intermediate certificates, and trusted publishers, in the device's certificate stores.",
  },
  hardening: {
    label: "Security hardening", section: "Security hardening", short: "Hardening", icon: ShieldCheck, scope: "machine", multiple: false, group: "Security",
    blurb: "Old protocols off, SMB signing, LSA protection, AutoRun off, and PowerShell logging.",
  },
  restrictions: {
    label: "Restrictions and privacy", section: "Restrictions and privacy", short: "Restrictions", icon: Ban, scope: "machine", multiple: false, group: "Security",
    blurb: "USB storage, the camera, Microsoft accounts, consumer features, diagnostic data, and location.",
  },
  features_services: {
    label: "Features and services", section: "Features and services", short: "Features", icon: Puzzle, scope: "machine", multiple: false, group: "Security",
    blurb: "Windows optional features on or off, and how services start.",
  },
  group_policy: {
    label: "Group Policy settings", section: "Group Policy settings", short: "Group Policy", icon: ClipboardList, scope: "machine", multiple: true, group: "Advanced",
    blurb: "Any Group Policy setting by its name, from Microsoft's or a software vendor's templates, for what the other sections do not cover.",
  },
  registry: {
    label: "Registry values", section: "Registry values", short: "Registry", icon: ListTree, scope: "machine", multiple: true, group: "Advanced",
    blurb: "Values to set or delete, for the device or for each user, for what the other sections do not cover.",
  },
  script: {
    label: "Check and fix script", section: "Check and fix scripts", short: "Scripts", icon: FileCode, scope: "machine", multiple: true, group: "Advanced",
    blurb: "A PowerShell check that runs every hour or day, and a fix that runs only when the check fails.",
  },
};
export const CONFIG_TYPE_ORDER = Object.keys(CONFIG_TYPES) as ConfigType[];
export const typeLabel = (t: string) => CONFIG_TYPES[t as ConfigType]?.label ?? t;
export const typeIcon = (t: string): LucideIcon => CONFIG_TYPES[t as ConfigType]?.icon ?? AppWindow;

/** The first `# comment` line of a script, as its name. */
export function scriptTitle(code: string | null | undefined): string {
  const first = (code ?? "").split(/\r?\n/).map((l) => l.trim()).find((l) => l);
  return first?.startsWith("#") ? first.replace(/^#+\s*/, "").slice(0, 80) : "";
}

/** A part in words: a Wi-Fi network by its name, registry values by their first key, a script by its first comment, others by type. */
export function partLabel(type: string, settings: Record<string, any> | null | undefined): string {
  if (type === "wifi" && settings?.ssid) return String(settings.ssid);
  if (type === "vpn" && settings?.name) return String(settings.name);
  if (type === "browser" && settings?.browsers?.length) return browserNames(settings.browsers) || typeLabel(type);
  if (type === "local_groups" && settings?.groups?.length) return settings.groups.map((g: { group: string }) => groupLabel(g.group)).join(", ");
  if (type === "mapped_drives" && settings?.drives?.length) return `Drives ${settings.drives.map((d: { letter: string }) => `${d.letter.toUpperCase()}:`).join(" ")}`;
  if (type === "printers") {
    const names = [...(settings?.tcpip ?? []).map((p: { name: string }) => p.name), ...(settings?.shared ?? []).map((p: { path: string }) => p.path.split("\\").pop())];
    if (names.length) return names.length > 2 ? `${names.slice(0, 2).join(", ")} and ${names.length - 2} more` : names.join(", ");
  }
  if (type === "certificates" && settings?.certificates?.length) {
    const first = settings.certificates[0];
    const more = settings.certificates.length > 1 ? ` and ${settings.certificates.length - 1} more` : "";
    return `${first.name || CERT_STORES.find((s) => s.value === first.store)?.label || "Certificate"}${more}`;
  }
  if (type === "firewall_rules" && settings?.rules?.length) return settings.rules.length === 1 ? String(settings.rules[0].name) : `${settings.rules[0].name} and ${settings.rules.length - 1} more`;
  if (type === "group_policy") return groupPolicyLabel(settings?.policies) || typeLabel(type);
  if (type === "registry" && settings?.values?.length) {
    const first = settings.values[0];
    const more = settings.values.length > 1 ? ` and ${settings.values.length - 1} more` : "";
    return `${settings.hive === "user" ? "HKCU" : "HKLM"}\\${first.path}${first.name ? `\\${first.name}` : ""}${more}`;
  }
  if (type === "script") return scriptTitle(settings?.detect) || typeLabel(type);
  return typeLabel(type);
}

/** The most parts one configuration holds. */
export const MAX_PARTS = 50;

export const DEVICE_CLASS_LABEL: Record<ConfigDeviceClass, string> = { workstation: "Workstations", server: "Servers", all: "Workstations and servers" };

// ---------------------------------------------------------------- states

export const CONFIG_STATE: Record<string, { label: string; tone: Tone; help: string }> = {
  pending: { label: "Pending", tone: "gray", help: "Sent to the device; its agent has not reported this revision yet." },
  applied: { label: "Applied", tone: "green", help: "In place on the device." },
  waiting_sign_in: { label: "Waits for sign-in", tone: "blue", help: "Applied for the users signed in; the others get it at their next sign-in." },
  waiting_secret: { label: "Waits for the server", tone: "blue", help: "The agent needs the password from the server and tries again when it is connected." },
  waiting_download: { label: "Downloading", tone: "blue", help: "A file from the library is on its way to the device." },
  waiting_network: { label: "Waits for the network", tone: "blue", help: "It needs something on the network that is not there now, such as a domain controller, or a VPN connection that is in use." },
  waiting_restart: { label: "Waits for a restart", tone: "blue", help: "Windows applies the change at the next restart. The agent restarts a device only for a domain join or a new name, when the part says so." },
  in_progress: { label: "In progress", tone: "blue", help: "BitLocker is being turned on, or Windows is encrypting the drive." },
  differs: { label: "Differs", tone: "yellow", help: "Report only: the device has something else than this configuration sets. Nothing was changed." },
  removing: { label: "Removing", tone: "blue", help: "No longer applied; the agent is undoing what it set." },
  failed: { label: "Failed", tone: "red", help: "The agent tried and could not apply it." },
  acknowledged: { label: "Acknowledged", tone: "gray", help: "It fails for a reason a technician acknowledged. It shows as failed again if the reason changes." },
  not_applicable: { label: "Not applicable", tone: "gray", help: "It does not apply to this device." },
  overridden: { label: "Overridden", tone: "gray", help: "A stronger configuration sets everything this one sets." },
  unsupported: { label: "Agent too old", tone: "yellow", help: `Devices need agent ${CONFIG_AGENT} or later for configurations; some sections need a newer one.` },
  contested: { label: "Contested", tone: "yellow", help: "Something else keeps changing it, usually Group Policy. The agent sets it again at each hourly check." },
};
export const stateOf = (s: string | null | undefined) => CONFIG_STATE[s ?? "pending"] ?? { label: s ?? "", tone: "gray" as Tone, help: "" };
/**
 * States from the one that most needs a technician to the least, for a bundle's state from its parts' states: one
 * failed part fails the bundle; an applied part outranks one that does not apply to the device.
 */
const STATE_ORDER = [
  "failed", "differs", "unsupported", "waiting_secret", "waiting_download", "waiting_network", "waiting_restart", "in_progress", "pending", "removing", "waiting_sign_in", "applied", "acknowledged", "overridden", "not_applicable",
];
export function worstState(states: (string | null | undefined)[]): string {
  let best = "";
  let rank = Infinity;
  for (const s of states) {
    if (!s) continue;
    const r = STATE_ORDER.indexOf(s);
    const rr = r < 0 ? STATE_ORDER.length : r;
    if (rr < rank) { rank = rr; best = s; }
  }
  return best || "pending";
}
/** Device states grouped as the counts are: `waiting` covers pending, sign-in, server, and removing. */
export const isWaiting = (s: string) => ["pending", "waiting_sign_in", "waiting_secret", "waiting_download", "waiting_network", "waiting_restart", "in_progress", "removing"].includes(s);

// ---------------------------------------------------------------- hooks

/**
 * Creating, changing, restoring, deleting, and assigning configurations, and trying one on a device: Edit automation,
 * which acts across clients, so the server refuses these writes to technicians limited to selected clients.
 * Retry is not covered: it has its own rule on the server.
 */
export function useCanEditConfigurations(): boolean {
  const user = useUser();
  const canEdit = useCanEdit("automation.edit");
  return canEdit && (user.role === "admin" || user.all_clients);
}

/** Every configuration, for pickers (the policy editor). Shares the "list" prefix so saves refresh it. */
export function useConfigurationList(enabled = true) {
  return useQuery({
    queryKey: ["list", "/rmm/configurations", "picker"],
    queryFn: () => api.get<List<Configuration>>("/rmm/configurations", { limit: 500, sort: "name" }),
    staleTime: 30_000,
    enabled,
  });
}

export const deviceConfigsKey = (deviceId: number) => ["rmm-device-configurations", deviceId];

/** A device's configurations. The device page, its Overview, and its Configurations tab share one request. */
export function useDeviceConfigurations(deviceId: number, enabled = true) {
  return useQuery({
    queryKey: deviceConfigsKey(deviceId),
    queryFn: () => api.get<DeviceConfigurations>(`/rmm/devices/${deviceId}/configurations`),
    enabled,
    refetchInterval: 60_000,
  });
}

// ---------------------------------------------------------------- Wi-Fi

export const WIFI_SECURITY: { value: WifiSecurity; label: string; help: string }[] = [
  { value: "wpa2_personal", label: "WPA2-Personal", help: "Also for a network in WPA2/WPA3 mixed mode." },
  { value: "wpa3_personal", label: "WPA3-Personal", help: "Only devices whose Wi-Fi adapter supports WPA3 can join." },
  { value: "open", label: "Open", help: "No password." },
  { value: "wpa2_enterprise", label: "WPA2-Enterprise", help: "Users sign in with their own account (PEAP), checked by a RADIUS server." },
  { value: "wpa3_enterprise", label: "WPA3-Enterprise", help: "As WPA2-Enterprise, on Windows 11 only." },
];

export function ssidProblem(ssid: string): string | null {
  if (!ssid) return "Enter the network name.";
  if (new TextEncoder().encode(ssid).length > 32) return "A network name is at most 32 bytes.";
  if (/[\u0000-\u001f\u007f]/.test(ssid)) return "The network name cannot hold control characters.";
  return null;
}

export function wifiPasswordProblem(pw: string): string | null {
  if (/^[0-9a-fA-F]{64}$/.test(pw)) return null;
  if (pw.length < 8 || pw.length > 63) return "A Wi-Fi password is 8 to 63 characters, or exactly 64 hex digits.";
  if (!/^[\x20-\x7e]+$/.test(pw)) return "Use only printable ASCII characters (letters, digits, spaces, and symbols).";
  return null;
}

// ---------------------------------------------------------------- certificates

export const CERT_STORES: { value: "root" | "ca" | "trusted_publisher"; label: string; help: string }[] = [
  { value: "root", label: "Trusted root", help: "Trusted Root Certification Authorities: a self-signed CA certificate." },
  { value: "ca", label: "Intermediate", help: "Intermediate Certification Authorities: a CA certificate issued by a root." },
  { value: "trusted_publisher", label: "Trusted publisher", help: "Trusted Publishers: a code-signing certificate whose signed scripts and programs run without asking." },
];

// ---------------------------------------------------------------- browsers

export const BROWSERS: { value: BrowserName; label: string }[] = [{ value: "chrome", label: "Chrome" }, { value: "edge", label: "Edge" }, { value: "brave", label: "Brave" }];
/** Browsers in the order of BROWSERS, each once; unknown ones are left out. */
export const orderedBrowsers = (b: readonly string[] | null | undefined): BrowserName[] => BROWSERS.map((x) => x.value).filter((x) => b?.includes(x));
/** Browsers in words: "Chrome and Edge", "Chrome, Edge, and Brave". */
export function browserNames(b: readonly string[] | null | undefined): string {
  const names = orderedBrowsers(b).map((x) => BROWSERS.find((y) => y.value === x)!.label);
  return names.length > 2 ? `${names.slice(0, -1).join(", ")}, and ${names[names.length - 1]}` : names.join(" and ");
}

export type CuratedKind = "text" | "list" | "bool" | "choice";
/**
 * A setting the browser form offers by name. `toPolicies` builds the entries for one browser; `fromPolicies` reads the
 * value back for one browser, looking names up among the entries meant for that browser.
 */
export type CuratedSetting = {
  key: string; label: string; help: string; kind: CuratedKind; group: string;
  /** Policy names per browser; the first is the one the value is read back from. None: the browser does not have it. */
  names: Record<BrowserName, string[]>;
  choices?: { value: string; label: string }[];
  /** For "bool": the answer it starts with when it is switched on (No when left out). */
  startYes?: boolean;
  placeholder?: string;
  /** The browsers ignore it on Windows devices that are not domain-joined or managed. */
  workgroup?: boolean;
  /** Users may be allowed to change it (written as recommended). */
  recommendable?: boolean;
  toPolicies: (v: any, b: BrowserName) => { name: string; value: PolicyValue }[];
  fromPolicies: (find: (name: string) => PolicyValue | undefined, b: BrowserName) => any;
};

const same = (...names: string[]): Record<BrowserName, string[]> => ({ chrome: names, edge: names, brave: names });
const braveOnly = (name: string): Record<BrowserName, string[]> => ({ chrome: [], edge: [], brave: [name] });
const one = (name: string, conv: (v: any) => PolicyValue = (v) => v) => ({
  toPolicies: (v: any) => [{ name, value: conv(v) }],
  fromPolicies: (find: (n: string) => PolicyValue | undefined) => find(name),
});

export const CURATED: CuratedSetting[] = [
  {
    key: "homepage", label: "Homepage", group: "Start pages", kind: "text", placeholder: "https://intranet.example", workgroup: true, recommendable: true,
    help: "The page the Home button opens.", names: same("HomepageLocation", "HomepageIsNewTabPage"),
    toPolicies: (v) => [{ name: "HomepageLocation", value: String(v) }, { name: "HomepageIsNewTabPage", value: false }],
    fromPolicies: (find) => find("HomepageLocation"),
  },
  {
    key: "startup_pages", label: "Pages that open at start", group: "Start pages", kind: "list", placeholder: "https://intranet.example", workgroup: true, recommendable: true,
    help: "The browser opens these pages when it starts.", names: same("RestoreOnStartupURLs", "RestoreOnStartup"),
    toPolicies: (v) => [{ name: "RestoreOnStartup", value: 4 }, { name: "RestoreOnStartupURLs", value: v as string[] }],
    fromPolicies: (find) => find("RestoreOnStartupURLs"),
  },
  {
    key: "new_tab_page", label: "New tab page", group: "Start pages", kind: "text", placeholder: "https://intranet.example", workgroup: true, recommendable: true,
    help: "The page a new tab shows.", names: same("NewTabPageLocation"), ...one("NewTabPageLocation"),
  },
  {
    key: "force_extensions", label: "Install these extensions", group: "Extensions", kind: "list", placeholder: "aapbdbdomjkkjkaonfhkkikfgjllcleb",
    help: "Extension IDs from the browser's store (Brave uses Chrome's); users cannot remove them. For an extension from elsewhere, add ;<update URL> after the ID (only on domain-joined or managed devices).",
    names: same("ExtensionInstallForcelist"), ...one("ExtensionInstallForcelist"),
  },
  {
    key: "block_extensions", label: "Block these extensions", group: "Extensions", kind: "list", placeholder: "* (all extensions)",
    help: "Extension IDs users cannot install. Enter * to block every extension except the allowed ones below.",
    names: same("ExtensionInstallBlocklist"), ...one("ExtensionInstallBlocklist"),
  },
  {
    key: "allow_extensions", label: "Allow these extensions", group: "Extensions", kind: "list", placeholder: "aapbdbdomjkkjkaonfhkkikfgjllcleb",
    help: "Extension IDs users may install even when * is blocked.", names: same("ExtensionInstallAllowlist"), ...one("ExtensionInstallAllowlist"),
  },
  {
    key: "password_manager", label: "Save passwords in the browser", group: "Privacy and sign-in", kind: "bool", recommendable: true,
    help: "No: the browser never offers to save passwords.", names: same("PasswordManagerEnabled"), ...one("PasswordManagerEnabled"),
  },
  {
    key: "browser_signin", label: "Browser sign-in", group: "Privacy and sign-in", kind: "choice",
    help: "Whether users can sign in to the browser with an account.",
    choices: [{ value: "1", label: "Allowed" }, { value: "0", label: "Not allowed" }, { value: "2", label: "Required" }],
    names: same("BrowserSignin"), ...one("BrowserSignin", Number),
  },
  {
    key: "sync_off", label: "Turn off sync", group: "Privacy and sign-in", kind: "bool", startYes: true,
    help: "Yes: bookmarks, passwords, and history are not synced to the user's account.", names: same("SyncDisabled"), ...one("SyncDisabled"),
  },
  {
    key: "private_mode", label: "Private windows", group: "Privacy and sign-in", kind: "choice",
    help: "Incognito in Chrome, InPrivate in Edge, private windows in Brave.",
    choices: [{ value: "0", label: "Available" }, { value: "1", label: "Not available" }, { value: "2", label: "Always private" }],
    names: { ...same("IncognitoModeAvailability"), edge: ["InPrivateModeAvailability"] },
    toPolicies: (v, b) => [{ name: b === "edge" ? "InPrivateModeAvailability" : "IncognitoModeAvailability", value: Number(v) }],
    fromPolicies: (find, b) => find(b === "edge" ? "InPrivateModeAvailability" : "IncognitoModeAvailability"),
  },
  {
    key: "dev_tools", label: "Developer tools", group: "Security", kind: "choice",
    help: "Whether users can open the developer tools.",
    choices: [{ value: "1", label: "Allowed" }, { value: "0", label: "Allowed, except on extensions the policy installs" }, { value: "2", label: "Not allowed" }],
    names: same("DeveloperToolsAvailability"), ...one("DeveloperToolsAvailability", Number),
  },
  {
    key: "safe_browsing", label: "Dangerous site protection", group: "Security", kind: "choice",
    help: "Safe Browsing in Chrome and Brave, SmartScreen in Edge. Enhanced applies to Chrome alone; Edge and Brave then get On.",
    choices: [{ value: "1", label: "On" }, { value: "2", label: "Enhanced (Chrome)" }, { value: "0", label: "Off" }],
    names: { ...same("SafeBrowsingProtectionLevel"), edge: ["SmartScreenEnabled"] },
    toPolicies: (v, b) => (b === "edge" ? [{ name: "SmartScreenEnabled", value: Number(v) !== 0 }]
      : [{ name: "SafeBrowsingProtectionLevel", value: b === "brave" ? Math.min(Number(v), 1) : Number(v) }]),
    fromPolicies: (find, b) => {
      if (b !== "edge") return find("SafeBrowsingProtectionLevel");
      const e = find("SmartScreenEnabled");
      return e === undefined ? undefined : e ? 1 : 0;
    },
  },
  {
    // Not `recommendable`, like notifications below: Edge takes both policies only as mandatory.
    key: "popups", label: "Pop-ups", group: "Security", kind: "choice",
    help: "Whether sites may open pop-up windows.",
    choices: [{ value: "2", label: "Blocked" }, { value: "1", label: "Allowed" }],
    names: same("DefaultPopupsSetting"), ...one("DefaultPopupsSetting", Number),
  },
  {
    key: "notifications", label: "Website notifications", group: "Security", kind: "choice",
    help: "The push notifications websites show on the desktop. Blocked: no website can show them or ask to.",
    choices: [{ value: "2", label: "Blocked for every website" }, { value: "3", label: "Each website asks" }, { value: "1", label: "Allowed for every website" }],
    names: same("DefaultNotificationsSetting"), ...one("DefaultNotificationsSetting", Number),
  },
  {
    key: "brave_rewards_off", label: "Turn off Brave Rewards", group: "Brave", kind: "bool", startYes: true,
    help: "Yes: no Rewards button, no ads from Brave, and no tokens to earn.", names: braveOnly("BraveRewardsDisabled"), ...one("BraveRewardsDisabled"),
  },
  {
    key: "brave_wallet_off", label: "Turn off Brave Wallet", group: "Brave", kind: "bool", startYes: true,
    help: "Yes: the cryptocurrency wallet built into Brave is gone.", names: braveOnly("BraveWalletDisabled"), ...one("BraveWalletDisabled"),
  },
  {
    key: "brave_vpn_off", label: "Turn off Brave VPN", group: "Brave", kind: "bool", startYes: true,
    help: "Yes: Brave does not offer or connect its paid VPN.", names: braveOnly("BraveVPNDisabled"), ...one("BraveVPNDisabled"),
  },
  {
    key: "brave_ai_off", label: "Turn off Leo, the AI assistant", group: "Brave", kind: "bool", startYes: true,
    help: "Yes: users cannot open Leo, Brave's AI chat.", names: braveOnly("BraveAIChatEnabled"),
    toPolicies: (v) => [{ name: "BraveAIChatEnabled", value: !v }],
    fromPolicies: (find) => { const v = find("BraveAIChatEnabled"); return v === undefined ? undefined : !v; },
  },
  {
    key: "brave_tor_off", label: "Turn off private windows with Tor", group: "Brave", kind: "bool", startYes: true,
    help: "Yes: users cannot open Tor windows, which hide the websites they visit from your network and its filters.", names: braveOnly("TorDisabled"), ...one("TorDisabled"),
  },
];
/** The curated settings at least one of these browsers has. */
export const curatedFor = (all: BrowserName[]) => CURATED.filter((c) => all.some((b) => c.names[b].length > 0));

export const POLICY_NAME_RE = /^[A-Za-z][A-Za-z0-9]{0,99}$/;

export function policyValueProblem(v: PolicyValue): string | null {
  if (typeof v === "boolean") return null;
  if (typeof v === "number") return Number.isInteger(v) && v >= 0 && v <= 4294967295 ? null : "A number is a whole number from 0 to 4,294,967,295.";
  if (Array.isArray(v)) {
    if (v.length === 0) return "Add at least one entry.";
    if (v.length > 1000) return "A list holds at most 1,000 entries.";
    if (v.some((s) => s.length > 2048)) return "Each entry is at most 2,048 characters.";
    if (v.some((s) => s.includes("\u0000"))) return "Entries cannot hold a NUL character.";
    return null;
  }
  if (v.length > 8192) return "Text is at most 8,192 characters.";
  if (v.includes("\u0000")) return "Text cannot hold a NUL character.";
  return null;
}

// ---------------------------------------------------------------- taskbar

export const TASKBAR: { key: TaskbarKey; label: string; help: string; choices: { value: string; label: string }[]; win11?: boolean }[] = [
  { key: "start_alignment", label: "Start and taskbar icons", help: "Where the Start button and the taskbar icons sit. Windows 11 only.", win11: true,
    choices: [{ value: "left", label: "Left" }, { value: "center", label: "Center" }] },
  { key: "search", label: "Search on the taskbar", help: "How Search shows on the taskbar.",
    choices: [{ value: "hidden", label: "Hidden" }, { value: "icon", label: "Icon" }, { value: "box", label: "Search box" }, { value: "icon_label", label: "Icon and label" }] },
  { key: "task_view", label: "Task View button", help: "The button that shows open windows and desktops.", choices: [{ value: "false", label: "Hidden" }, { value: "true", label: "Shown" }] },
  { key: "widgets", label: "Widgets", help: "The news and weather button. Some Windows builds refuse this change; the device then says so.", choices: [{ value: "false", label: "Hidden" }, { value: "true", label: "Shown" }] },
  { key: "copilot", label: "Copilot button", help: "Only on Windows builds that have the button.", choices: [{ value: "false", label: "Hidden" }, { value: "true", label: "Shown" }] },
  { key: "start_recent_files", label: "Recent files in Start", help: "Recently opened files in Start and jump lists.", choices: [{ value: "false", label: "Hidden" }, { value: "true", label: "Shown" }] },
];
export const taskbarLabel = (k: string) => TASKBAR.find((t) => t.key === k)?.label ?? k;
/** The choice label of a stored taskbar value (booleans are stored as true/false). */
export function taskbarValueLabel(k: string, v: string | boolean): string {
  const def = TASKBAR.find((t) => t.key === k);
  return def?.choices.find((c) => c.value === String(v))?.label ?? String(v);
}

// ---------------------------------------------------------------- Windows Firewall

export const FIREWALL_PROFILES: { value: "domain" | "private" | "public"; label: string; help: string }[] = [
  { value: "domain", label: "Domain networks", help: "The network of the device's own Active Directory domain." },
  { value: "private", label: "Private networks", help: "Networks marked as private, such as an office or a home." },
  { value: "public", label: "Public networks", help: "Every other network, such as a hotel or an airport. Windows treats a new network as public." },
];

// ---------------------------------------------------------------- pilots

/** Who a pilot is for: "10% of devices and the group Front desk". */
export function pilotWho(p: { percent: number; group_id?: number | null; group_name?: string }): string {
  return [p.percent > 0 ? `${p.percent}% of its devices` : "", p.group_name ? `the group ${p.group_name}` : ""].filter(Boolean).join(" and ");
}

/** The starting points for a new configuration. */
export function useConfigTemplates(enabled = true) {
  return useQuery({
    queryKey: ["configuration-templates"], queryFn: () => api.get<List<ConfigTemplate>>("/rmm/configuration-templates"), staleTime: Infinity, enabled,
  });
}

// ---------------------------------------------------------------- summaries and conflict keys

/** The parts of a bundle in a few words: "BWL-Office, BWL-Guest · Taskbar and Start". */
export function bundleSummary(parts: { type: string; settings: Record<string, any> }[] | null | undefined): string {
  if (!parts?.length) return "Nothing configured";
  const out: string[] = [];
  for (const t of CONFIG_TYPE_ORDER) {
    const mine = parts.filter((p) => p.type === t);
    if (!mine.length) continue;
    const labels = mine.map((p) => partLabel(p.type, p.settings)).join(", ");
    out.push(t === "wifi" ? `Wi-Fi ${labels}` : t === "browser" ? labels : typeLabel(t));
  }
  return out.join(" · ");
}

/** One line saying what a part sets. */
export function summarize(type: string, s: Record<string, any> | null | undefined): string {
  if (!s) return "";
  if (type === "wifi") {
    const sec = WIFI_SECURITY.find((x) => x.value === s.security)?.label ?? s.security;
    return `${sec}${s.hidden ? " · hidden network" : ""}${s.auto_connect === false ? " · connects when chosen" : ""}`;
  }
  if (type === "browser" || type === "firefox") {
    const n = (s.policies ?? []).length;
    return `${n} ${n === 1 ? "policy" : "policies"}`;
  }
  if (type === "taskbar") {
    const vals = Object.entries(s.values ?? {}) as [string, TaskbarValue][];
    return vals.map(([k, v]) => `${taskbarLabel(k)}: ${taskbarValueLabel(k, v.value)}${v.mode === "enforce" ? " (enforced)" : ""}`).join(" · ") || "Nothing set";
  }
  const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
  const set = (o: Record<string, any> | null | undefined) => Object.values(o ?? {}).filter((v) => v !== null && v !== undefined).length;
  if (type === "explorer") return count(Object.keys(s.values ?? {}).length, "setting");
  if (type === "group_policy") return `${s.hive === "user" ? "Each user" : "The device"} · ${count((s.policies ?? []).length, "setting")}`;
  if (type === "registry") return `${s.hive === "user" ? "Each user" : "The device"} · ${count((s.values ?? []).length, "value")}`;
  if (type === "script") return `${s.run_as === "user" ? "As each signed-in user" : "As SYSTEM"} · ${s.check === "daily" ? "daily" : "hourly"}${s.fix ? " · fixes" : " · reports only"}`;
  if (type === "features_services") return [s.features?.length ? count(s.features.length, "feature") : "", s.services?.length ? count(s.services.length, "service") : ""].filter(Boolean).join(" · ");
  if (type === "wallpaper") return [s.desktop ? "Desktop" : "", s.lock_screen ? "Lock screen" : ""].filter(Boolean).join(" and ");
  if (type === "time") return [s.time_zone ?? (s.automatic_time_zone === true ? "Automatic time zone" : ""), s.ntp ? count(s.ntp.servers?.length ?? 0, "time server") : ""].filter(Boolean).join(" · ");
  if (type === "power") return count(set(s) - (s.ac ? 1 : 0) - (s.dc ? 1 : 0) + set(s.ac) + set(s.dc), "setting");
  if (type === "local_accounts") return count(set(s.administrator) + set(s.guest), "setting");
  if (type === "domain_join") return `${s.domain ?? ""}${s.ou ? ` · ${String(s.ou).split(",")[0]}` : ""} · as ${s.username ?? ""}`;
  if (type === "device_name") return `Pattern ${s.pattern ?? ""}`;
  if (type === "admin_password") return `${s.account === "builtin" ? "Built-in Administrator" : s.name ?? ""} · every ${s.every_days ?? 30} days · ${s.length ?? 24} characters`;
  if (type === "local_groups") {
    const g = (s.groups ?? []) as { add?: string[]; remove?: string[] }[];
    const add = g.reduce((n, x) => n + (x.add?.length ?? 0), 0);
    const rem = g.reduce((n, x) => n + (x.remove?.length ?? 0), 0);
    return [add ? `adds ${count(add, "member")}` : "", rem ? `removes ${count(rem, "member")}` : ""].filter(Boolean).join(" · ");
  }
  if (type === "mapped_drives") return (s.drives ?? []).map((d: { letter: string; path: string }) => `${d.letter.toUpperCase()}: ${d.path}`).join(" · ");
  if (type === "printers") return [s.shared?.length ? count(s.shared.length, "shared printer") : "", s.tcpip?.length ? count(s.tcpip.length, "network printer") : "", s.default_printer ? "default set" : ""].filter(Boolean).join(" · ");
  if (type === "certificates") {
    const by = (st: string) => (s.certificates ?? []).filter((c: { store: string }) => c.store === st).length;
    return CERT_STORES.map((x) => (by(x.value) ? `${by(x.value)} ${x.label.toLowerCase()}` : "")).filter(Boolean).join(" · ");
  }
  if (type === "background_activity") {
    const by = (v: boolean) => BACKGROUND.filter((b) => s[b.key] === v).length;
    return [by(true) ? `${by(true)} turned off` : "", by(false) ? `${by(false)} left on` : ""].filter(Boolean).join(" · ");
  }
  if (type === "firewall_rules") return count((s.rules ?? []).length, "rule");
  if (type === "bitlocker") return `${s.method === "XtsAes256" ? "XTS-AES 256" : "XTS-AES 128"} · ${s.used_space_only === false ? "whole drive" : "used space only"}`;
  if (type === "firewall_profiles") {
    const all = (s.profiles ?? []).length === FIREWALL_PROFILES.length;
    const on = all ? "On for every network" : `On for ${(s.profiles ?? []).map((p: string) => FIREWALL_PROFILES.find((x) => x.value === p)?.label.toLowerCase() ?? p).join(" and ")}`;
    return [on, s.block_inbound ? "unexpected connections blocked" : "", s.log_dropped === true ? "logs dropped packets" : ""].filter(Boolean).join(" · ");
  }
  if (type === "vpn") return `${s.server ?? ""} · ${String(s.tunnel ?? "").toUpperCase()}${s.split_tunneling ? " · split tunneling" : ""}`;
  if (type === "onedrive") {
    const f = (s.folder_backup?.folders ?? []).map((x: string) => KNOWN_FOLDERS.find((k) => k.value === x)?.label ?? x);
    return [f.length ? `Backs up ${f.join(", ")}` : "", s.files_on_demand !== undefined ? `Files On-Demand ${s.files_on_demand ? "on" : "off"}` : "", s.silent_account_config ? "silent sign-in" : ""].filter(Boolean).join(" · ");
  }
  if (type === "office") return [(s.apps ?? ["word", "excel", "powerpoint"]).map((a: string) => OFFICE_APPS.find((x) => x.value === a)?.label ?? a).join(", "), s.update_channel ? "update channel" : ""].filter(Boolean).join(" · ");
  return count(set(s), "setting");
}

/** A conflict key in words: "Chrome: HomepageLocation", "Search on the taskbar", "Wi-Fi network acme". */
export function keyLabel(key: string): string {
  const [kind, ...rest] = key.split(":");
  const tail = rest.join(":");
  if (kind === "chrome") return `Chrome: ${tail}`;
  if (kind === "edge") return `Edge: ${tail}`;
  if (kind === "brave") return `Brave: ${tail}`;
  if (kind === "firefox") return `Firefox: ${tail}`;
  if (kind === "taskbar") return taskbarLabel(tail);
  if (kind === "wifi") return `Wi-Fi network ${tail}`;
  const from = (list: { key: string; label: string }[], k: string) => list.find((x) => x.key === k)?.label ?? k;
  if (kind === "explorer") return `File Explorer: ${from(EXPLORER, tail)}`;
  // NetBIOS has one key for every adapter: hardening:netbios (16.14).
  if (kind === "hardening") return from(HARDENING, tail === "netbios" ? "netbios_off" : tail);
  if (kind === "restrictions") return from(RESTRICTIONS, tail);
  if (kind === "background") return from(BACKGROUND, tail);
  if (kind === "password") return `Password policy: ${tail === "complexity" ? "Complexity" : from(PASSWORD_FIELDS, tail)}`;
  if (kind === "feature") return tail === "smb1protocol" ? "SMB1" : `Feature ${tail}`;
  if (kind === "service") return `Service ${tail}`;
  if (kind === "time") return tail === "ntp" ? "Time servers" : "Time zone";
  if (kind === "power") {
    if (tail === "plan") return "Power plan";
    if (tail === "hibernate") return "Hibernation";
    const [side, field] = tail.split(".");
    return `${from(POWER_FIELDS, field ?? "")} (${side === "dc" ? "on battery" : "plugged in"})`;
  }
  if (kind === "screen_lock") return ({ inactivity: "Lock after inactivity", banner: "Notice before sign-in", hide_last_user: "Last user's name", ctrl_alt_del: "Ctrl+Alt+Del" } as Record<string, string>)[tail] ?? tail;
  if (kind === "wallpaper") return tail === "desktop" ? "Desktop background" : "Lock screen image";
  if (kind === "accounts") {
    if (tail.endsWith(".password")) return `Password of ${tail === "administrator.password" ? "the built-in Administrator" : tail.slice(0, -".password".length)}`;
    return ({ "administrator.name": "Administrator's name", "administrator.disabled": "Administrator account", "guest.disabled": "Guest account" } as Record<string, string>)[tail] ?? tail;
  }
  if (kind === "registry") return rest.slice(1).join(":").replace("|", "\\") || tail;
  if (kind === "script") return "Check and fix script";
  if (kind === "domain") return "Domain join";
  if (kind === "device") return "Device name";
  if (kind === "group") {
    const [g, ...m] = tail.split(":");
    return `${groupLabel(g ?? "")}: ${m.join(":")}`;
  }
  if (kind === "drive") return `Drive ${tail.toUpperCase()}:`;
  if (kind === "printer") return tail === "default" ? "Default printer" : `Printer ${tail}`;
  if (kind === "cert") {
    const [store, thumb] = tail.split(":");
    return `${CERT_STORES.find((s) => s.value === store)?.label ?? store} certificate ${(thumb ?? "").slice(0, 8).toUpperCase()}…`;
  }
  if (kind === "bitlocker") return "BitLocker";
  if (kind === "fwprofile") return FIREWALL_PROFILES.find((x) => x.value === tail)?.label ?? tail;
  if (kind === "firewall") return `Firewall rule ${rest.slice(1).join(":")}`;
  if (kind === "vpn") return `VPN ${tail}`;
  if (kind === "onedrive") return ({ folder_backup: "Folder backup", files_on_demand: "Files On-Demand", silent_account_config: "Silent sign-in" } as Record<string, string>)[tail] ?? tail;
  if (kind === "rdp") return ({ enabled: "Remote Desktop", nla_required: "Network Level Authentication", firewall: "Remote Desktop firewall rules" } as Record<string, string>)[tail] ?? tail;
  if (kind === "office") {
    if (tail === "update_channel") return "Office update channel";
    const [app, f] = tail.split(".");
    const what = ({ block_internet_macros: "macros from the internet", vba_warnings: "macro warnings", protected_view: "Protected View" } as Record<string, string>)[f ?? ""] ?? f;
    return `${OFFICE_APPS.find((x) => x.value === app)?.label ?? app}: ${what}`;
  }
  return key;
}
