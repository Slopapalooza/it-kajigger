// Configurations: the shapes of docs/api/rmm.md ("Configurations"), the settings of each part type (agent protocol
// 16.2 to 16.4), and what the configuration pages, the policy editor, and the device page share. A configuration is a
// named bundle of parts of different types (Wi-Fi networks, Chrome and Edge, Taskbar and Start); policies and device
// overrides attach whole bundles.
import { useQuery } from "@tanstack/react-query";
import { AppWindow, LayoutPanelLeft, Wifi, type LucideIcon } from "lucide-react";
import type { Tone } from "@/components/ui";
import { api, type List } from "./api";
import { useCanEdit, useUser } from "./scope";

export type ConfigType = "wifi" | "browser" | "taskbar";
export type ConfigScope = "machine" | "user";
export type ConfigDeviceClass = "workstation" | "server" | "all";

// ---------------------------------------------------------------- settings per type

export type WifiSecurity = "wpa2_personal" | "wpa3_personal" | "open";
export type WifiSettings = { ssid: string; security: WifiSecurity; auto_connect: boolean; hidden: boolean };

export type BrowserName = "chrome" | "edge";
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

export type ConfigDeviceCounts = { applied: number; waiting: number; failed: number; other: number };

/** One part of a bundle. `id` is the server's, stable across edits; secrets are never returned, only whether one is stored. */
export type ConfigPart = {
  id: number; type: ConfigType; settings: Record<string, any>; secret_fields: string[]; has_secrets: Record<string, boolean>; secret_version: number;
};

export type Configuration = {
  id: number; name: string; description: string;
  all_clients: boolean; clients: { id: number; name: string }[]; device_class: ConfigDeviceClass;
  parts: ConfigPart[];
  /** The distinct part types, in part order. */
  types: ConfigType[];
  revision: number;
  used_by_count: number; devices: ConfigDeviceCounts;
  created_at: string; created_by_name: string | null; updated_at: string; updated_by_name: string | null;
};
export type ConfigurationDetail = Configuration & {
  used_by: { policy_id: number; policy_name: string; disabled: boolean }[];
  overrides: { device_id: number; device_name: string; disabled: boolean }[];
};
/** A revision keeps the parts' settings, never their secrets: only whether a part's secret changed. */
export type ConfigRevisionPart = { id: number; type: ConfigType; settings: Record<string, any>; secret_changed?: boolean };
export type ConfigRevision = { revision: number; parts: ConfigRevisionPart[]; note: string | null; changed_at: string; changed_by_name: string | null };

export type ConfigKeyState = { key: string; state: string; detail: string };
export type ConfigUserState = { sid: string; account: string; state: string; detail: string };
export type ConfigSource = { kind: "policy"; policy_id: number; policy_name: string } | { kind: "device" };

/** How one part of a bundle is doing on one device. */
export type ConfigPartState = {
  part_id: number; type: ConfigType; label: string; state: string;
  detail: string | null; warnings: string[] | null; keys: ConfigKeyState[] | null; users: ConfigUserState[] | null;
  applied_at: string | null; checked_at: string | null; drift_corrections: number; last_drift_at: string | null;
  skipped_keys: string[] | null; overridden_by: { key: string; configuration_id: number; name: string }[] | null;
};

/** A device of a configuration (`GET /rmm/configurations/{id}/devices`): one row per device, its worst part state. */
export type ConfigDevice = {
  device_id: number; device_name: string; client_id: number; client_name: string; online: boolean; state: string; revision: number | null;
  sources: ConfigSource[] | null; agent_supported: boolean; parts: ConfigPartState[] | null;
};

/** One configuration on a device (`GET /rmm/devices/{id}/configurations`), with its worst part state. */
export type DeviceConfigItem = {
  configuration_id: number; name: string; state: string; revision: number | null; current_revision: number;
  sources: ConfigSource[] | null; parts: ConfigPartState[] | null;
};
export type DeviceConfigurations = { supported: boolean; items: DeviceConfigItem[]; reported_at: string | null };

/** An item of a policy's `configurations` list (merged by `id`). */
export type PolicyConfiguration = { id: string; configuration_id: number; disabled?: boolean };

/** The first agent release that applies configurations. */
export const CONFIG_AGENT = "0.1.44";

// ---------------------------------------------------------------- the catalog

/**
 * The part types, in the order the editor lists them. `label` names one part, `section` the editor section, `short` a
 * chip. `multiple`: a bundle may hold several parts of the type (Wi-Fi networks), otherwise at most one.
 */
export const CONFIG_TYPES: Record<ConfigType, {
  label: string; section: string; short: string; icon: LucideIcon; scope: ConfigScope; multiple: boolean; blurb: string;
}> = {
  wifi: {
    label: "Wi-Fi network", section: "Wi-Fi networks", short: "Wi-Fi", icon: Wifi, scope: "machine", multiple: true,
    blurb: "Networks every user of the device connects to, each with its password.",
  },
  browser: {
    label: "Chrome and Edge", section: "Chrome and Edge", short: "Chrome and Edge", icon: AppWindow, scope: "machine", multiple: false,
    blurb: "Browser policies: homepage, extensions, password manager, and more.",
  },
  taskbar: {
    label: "Taskbar and Start", section: "Taskbar and Start", short: "Taskbar", icon: LayoutPanelLeft, scope: "user", multiple: false,
    blurb: "Start on the left, Search, Task View, and Widgets, for each user.",
  },
};
export const CONFIG_TYPE_ORDER = Object.keys(CONFIG_TYPES) as ConfigType[];
export const typeLabel = (t: string) => CONFIG_TYPES[t as ConfigType]?.label ?? t;
export const typeIcon = (t: string): LucideIcon => CONFIG_TYPES[t as ConfigType]?.icon ?? AppWindow;

/** A part in words: a Wi-Fi network by its name, the others by their type. */
export function partLabel(type: string, settings: Record<string, any> | null | undefined): string {
  if (type === "wifi" && settings?.ssid) return String(settings.ssid);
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
  removing: { label: "Removing", tone: "blue", help: "No longer applied; the agent is undoing what it set." },
  failed: { label: "Failed", tone: "red", help: "The agent tried and could not apply it." },
  not_applicable: { label: "Not applicable", tone: "gray", help: "It does not apply to this device." },
  overridden: { label: "Overridden", tone: "gray", help: "A stronger configuration sets everything this one sets." },
  unsupported: { label: "Agent too old", tone: "yellow", help: `Devices need agent ${CONFIG_AGENT} or later for configurations.` },
  contested: { label: "Contested", tone: "yellow", help: "Something else keeps changing it, usually Group Policy. The agent sets it again at each hourly check." },
};
export const stateOf = (s: string | null | undefined) => CONFIG_STATE[s ?? "pending"] ?? { label: s ?? "", tone: "gray" as Tone, help: "" };
/**
 * States from the one that most needs a technician to the least, for a bundle's state from its parts' states: one
 * failed part fails the bundle; an applied part outranks one that does not apply to the device.
 */
const STATE_ORDER = ["failed", "unsupported", "waiting_secret", "pending", "removing", "waiting_sign_in", "applied", "overridden", "not_applicable"];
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
export const isWaiting = (s: string) => ["pending", "waiting_sign_in", "waiting_secret", "removing"].includes(s);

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

// ---------------------------------------------------------------- browsers

export const BROWSERS: { value: BrowserName; label: string }[] = [{ value: "chrome", label: "Chrome" }, { value: "edge", label: "Edge" }];

export type CuratedKind = "text" | "list" | "bool" | "choice";
/**
 * A setting the browser form offers by name. `toPolicies` builds the entries for one browser; `fromPolicies` reads the
 * value back for one browser, looking names up among the entries meant for that browser.
 */
export type CuratedSetting = {
  key: string; label: string; help: string; kind: CuratedKind; group: string;
  /** Policy names per browser; the first is the one the value is read back from. */
  names: Record<BrowserName, string[]>;
  choices?: { value: string; label: string }[];
  placeholder?: string;
  /** Chrome and Edge ignore it on Windows devices that are not domain-joined or managed. */
  workgroup?: boolean;
  /** Users may be allowed to change it (written as recommended). */
  recommendable?: boolean;
  toPolicies: (v: any, b: BrowserName) => { name: string; value: PolicyValue }[];
  fromPolicies: (find: (name: string) => PolicyValue | undefined, b: BrowserName) => any;
};

const one = (name: string, conv: (v: any) => PolicyValue = (v) => v) => ({
  toPolicies: (v: any) => [{ name, value: conv(v) }],
  fromPolicies: (find: (n: string) => PolicyValue | undefined) => find(name),
});

export const CURATED: CuratedSetting[] = [
  {
    key: "homepage", label: "Homepage", group: "Start pages", kind: "text", placeholder: "https://intranet.example", workgroup: true, recommendable: true,
    help: "The page the Home button opens.", names: { chrome: ["HomepageLocation", "HomepageIsNewTabPage"], edge: ["HomepageLocation", "HomepageIsNewTabPage"] },
    toPolicies: (v) => [{ name: "HomepageLocation", value: String(v) }, { name: "HomepageIsNewTabPage", value: false }],
    fromPolicies: (find) => find("HomepageLocation"),
  },
  {
    key: "startup_pages", label: "Pages that open at start", group: "Start pages", kind: "list", placeholder: "https://intranet.example", workgroup: true, recommendable: true,
    help: "The browser opens these pages when it starts.", names: { chrome: ["RestoreOnStartupURLs", "RestoreOnStartup"], edge: ["RestoreOnStartupURLs", "RestoreOnStartup"] },
    toPolicies: (v) => [{ name: "RestoreOnStartup", value: 4 }, { name: "RestoreOnStartupURLs", value: v as string[] }],
    fromPolicies: (find) => find("RestoreOnStartupURLs"),
  },
  {
    key: "new_tab_page", label: "New tab page", group: "Start pages", kind: "text", placeholder: "https://intranet.example", workgroup: true, recommendable: true,
    help: "The page a new tab shows.", names: { chrome: ["NewTabPageLocation"], edge: ["NewTabPageLocation"] }, ...one("NewTabPageLocation"),
  },
  {
    key: "force_extensions", label: "Install these extensions", group: "Extensions", kind: "list", placeholder: "aapbdbdomjkkjkaonfhkkikfgjllcleb",
    help: "Extension IDs from the browser's store; users cannot remove them. For an extension from elsewhere, add ;<update URL> after the ID (only on domain-joined or managed devices).",
    names: { chrome: ["ExtensionInstallForcelist"], edge: ["ExtensionInstallForcelist"] }, ...one("ExtensionInstallForcelist"),
  },
  {
    key: "block_extensions", label: "Block these extensions", group: "Extensions", kind: "list", placeholder: "* (all extensions)",
    help: "Extension IDs users cannot install. Enter * to block every extension except the allowed ones below.",
    names: { chrome: ["ExtensionInstallBlocklist"], edge: ["ExtensionInstallBlocklist"] }, ...one("ExtensionInstallBlocklist"),
  },
  {
    key: "allow_extensions", label: "Allow these extensions", group: "Extensions", kind: "list", placeholder: "aapbdbdomjkkjkaonfhkkikfgjllcleb",
    help: "Extension IDs users may install even when * is blocked.", names: { chrome: ["ExtensionInstallAllowlist"], edge: ["ExtensionInstallAllowlist"] }, ...one("ExtensionInstallAllowlist"),
  },
  {
    key: "password_manager", label: "Save passwords in the browser", group: "Privacy and sign-in", kind: "bool", recommendable: true,
    help: "Off: the browser never offers to save passwords.", names: { chrome: ["PasswordManagerEnabled"], edge: ["PasswordManagerEnabled"] }, ...one("PasswordManagerEnabled"),
  },
  {
    key: "browser_signin", label: "Browser sign-in", group: "Privacy and sign-in", kind: "choice",
    help: "Whether users can sign in to the browser with an account.",
    choices: [{ value: "1", label: "Allowed" }, { value: "0", label: "Not allowed" }, { value: "2", label: "Required" }],
    names: { chrome: ["BrowserSignin"], edge: ["BrowserSignin"] }, ...one("BrowserSignin", Number),
  },
  {
    key: "sync_off", label: "Turn off sync", group: "Privacy and sign-in", kind: "bool",
    help: "On: bookmarks, passwords, and history are not synced to the user's account.", names: { chrome: ["SyncDisabled"], edge: ["SyncDisabled"] }, ...one("SyncDisabled"),
  },
  {
    key: "private_mode", label: "Private windows", group: "Privacy and sign-in", kind: "choice",
    help: "Incognito in Chrome, InPrivate in Edge.",
    choices: [{ value: "0", label: "Available" }, { value: "1", label: "Not available" }, { value: "2", label: "Always private" }],
    names: { chrome: ["IncognitoModeAvailability"], edge: ["InPrivateModeAvailability"] },
    toPolicies: (v, b) => [{ name: b === "chrome" ? "IncognitoModeAvailability" : "InPrivateModeAvailability", value: Number(v) }],
    fromPolicies: (find, b) => find(b === "chrome" ? "IncognitoModeAvailability" : "InPrivateModeAvailability"),
  },
  {
    key: "dev_tools", label: "Developer tools", group: "Security", kind: "choice",
    help: "Whether users can open the developer tools.",
    choices: [{ value: "1", label: "Allowed" }, { value: "0", label: "Allowed, except on extensions the policy installs" }, { value: "2", label: "Not allowed" }],
    names: { chrome: ["DeveloperToolsAvailability"], edge: ["DeveloperToolsAvailability"] }, ...one("DeveloperToolsAvailability", Number),
  },
  {
    key: "safe_browsing", label: "Dangerous site protection", group: "Security", kind: "choice",
    help: "Safe Browsing in Chrome, SmartScreen in Edge. Enhanced applies to Chrome; Edge turns SmartScreen on.",
    choices: [{ value: "1", label: "On" }, { value: "2", label: "Enhanced (Chrome)" }, { value: "0", label: "Off" }],
    names: { chrome: ["SafeBrowsingProtectionLevel"], edge: ["SmartScreenEnabled"] },
    toPolicies: (v, b) => (b === "chrome" ? [{ name: "SafeBrowsingProtectionLevel", value: Number(v) }] : [{ name: "SmartScreenEnabled", value: Number(v) !== 0 }]),
    fromPolicies: (find, b) => {
      if (b === "chrome") return find("SafeBrowsingProtectionLevel");
      const e = find("SmartScreenEnabled");
      return e === undefined ? undefined : e ? 1 : 0;
    },
  },
  {
    key: "popups", label: "Pop-ups", group: "Security", kind: "choice", recommendable: true,
    help: "Whether sites may open pop-up windows.",
    choices: [{ value: "2", label: "Blocked" }, { value: "1", label: "Allowed" }],
    names: { chrome: ["DefaultPopupsSetting"], edge: ["DefaultPopupsSetting"] }, ...one("DefaultPopupsSetting", Number),
  },
];

/** Every policy name the curated settings write, per browser, lowercase. */
export const curatedNames = (b: BrowserName) => new Set(CURATED.flatMap((c) => c.names[b].map((n) => n.toLowerCase())));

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

/** `browsers` of an entry as the label of the "Only for" choice. */
export const onlyForLabel = (b: BrowserName[] | undefined) => (!b?.length || b.length > 1 ? "Both" : b[0] === "chrome" ? "Chrome" : "Edge");

/** A policy value for a short summary. */
export function describeValue(v: PolicyValue): string {
  if (typeof v === "boolean") return v ? "true" : "false";
  if (Array.isArray(v)) return v.length === 1 ? v[0]! : `${v.length} entries`;
  return String(v);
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

// ---------------------------------------------------------------- summaries and conflict keys

/** The parts of a bundle in a few words: "BWL-Office, BWL-Guest · Taskbar and Start". */
export function bundleSummary(parts: { type: string; settings: Record<string, any> }[] | null | undefined): string {
  if (!parts?.length) return "Nothing configured";
  const out: string[] = [];
  for (const t of CONFIG_TYPE_ORDER) {
    const mine = parts.filter((p) => p.type === t);
    if (!mine.length) continue;
    out.push(t === "wifi" ? `Wi-Fi ${mine.map((p) => partLabel(p.type, p.settings)).join(", ")}` : typeLabel(t));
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
  if (type === "browser") {
    const b = (s.browsers ?? []).map((x: string) => BROWSERS.find((y) => y.value === x)?.label ?? x).join(" and ");
    const n = (s.policies ?? []).length;
    return `${b || "No browser"} · ${n} ${n === 1 ? "policy" : "policies"}`;
  }
  if (type === "taskbar") {
    const vals = Object.entries(s.values ?? {}) as [string, TaskbarValue][];
    return vals.map(([k, v]) => `${taskbarLabel(k)}: ${taskbarValueLabel(k, v.value)}${v.mode === "enforce" ? " (enforced)" : ""}`).join(" · ") || "Nothing set";
  }
  return "";
}

/** A conflict key in words: "Chrome: HomepageLocation", "Search on the taskbar", "Wi-Fi network acme". */
export function keyLabel(key: string): string {
  const [kind, ...rest] = key.split(":");
  const tail = rest.join(":");
  if (kind === "chrome") return `Chrome: ${tail}`;
  if (kind === "edge") return `Edge: ${tail}`;
  if (kind === "taskbar") return taskbarLabel(tail);
  if (kind === "wifi") return `Wi-Fi network ${tail}`;
  return key;
}
