// Configurations: named bundles of parts. Bluewater Logistics' office Wi-Fi (two networks), Chrome and Edge settings
// and a workstation taskbar for every client, and "Harborview clinic PCs": two clinic networks plus a taskbar that wins
// over the general one on clinical PCs. The policies that apply them are in rmm.ts (Windows workstations, Clinical
// workstations). Part states are made up from each device so they stay the same on every visit: one failure, users
// waiting to sign in, an overridden part, a contested browser setting, and desktops without a Wi-Fi adapter.

import { devices, type DemoDevice } from "./base";
import { configurationsOf, policiesListing } from "./rmm";
import { DemoError, daysAgo, get, hoursAgo, minutesAgo, newId, notSaved, on, type Ctx } from "../server";

type PartType =
  | "wifi" | "browser" | "taskbar" | "explorer" | "wallpaper" | "time" | "power" | "screen_lock" | "local_accounts" | "password_policy"
  | "hardening" | "restrictions" | "features_services" | "registry" | "script";
type Part = { id: number; type: PartType; settings: Record<string, any>; has_password: boolean; secret_version: number };
type Rec = {
  id: number; name: string; description: string; all_clients: boolean; client_ids: number[];
  device_class: "workstation" | "server" | "all"; parts: Part[]; revision: number;
  created_at: string; created_by_name: string; updated_at: string; updated_by_name: string;
};
type RevisionPart = { id: number; type: PartType; settings: Record<string, any>; secret_changed: boolean };
type Revision = { revision: number; parts: RevisionPart[]; note: string | null; changed_at: string; changed_by_name: string };

const CLIENT_NAMES: Record<number, string> = { 1: "Summit Ridge Accounting", 2: "Harborview Dental", 3: "Bluewater Logistics" };
const WORKGROUP_WARNING = "This device is not domain-joined or managed, so Chrome and Edge ignore some policies here (for example the homepage and startup pages).";
const TYPES: PartType[] = [
  "wifi", "browser", "taskbar", "explorer", "wallpaper", "time", "power", "screen_lock", "local_accounts", "password_policy",
  "hardening", "restrictions", "features_services", "registry", "script",
];
const MULTIPLE = new Set<PartType>(["wifi", "registry", "script"]);
const LABELS: Record<string, string> = {
  browser: "Chrome and Edge", taskbar: "Taskbar and Start", explorer: "File Explorer", wallpaper: "Wallpaper and lock screen", time: "Time and time zone",
  power: "Power and sleep", screen_lock: "Screen lock and sign-in", local_accounts: "Local accounts", password_policy: "Password and lockout policy",
  hardening: "Security hardening", restrictions: "Restrictions and privacy", features_services: "Features and services",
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
  features_services: { features: [{ name: "MicrosoftWindowsPowerShellV2Root", state: "disabled" }], services: [{ name: "RemoteRegistry", startup: "disabled", status: "stopped" }] },
  registry: { hive: "machine", values: [{ path: "SOFTWARE\\Acme\\Client", name: "Server", type: "sz", data: "app.acme.example" }, { path: "SOFTWARE\\Acme\\Client", name: "Port", type: "dword", data: 8443 }] },
  script: {
    run_as: "system", language: "powershell", check: "daily", timeout_seconds: 300,
    detect: "# BitLocker is on for drive C:\nif ((Get-BitLockerVolume -MountPoint C:).ProtectionStatus -eq 'On') { exit 0 } else { exit 1 }\n",
  },
};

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
    parts: [{ id: 21, type: "browser", settings: browserSettings, has_password: false, secret_version: 0 }],
    revision: 2, created_at: daysAgo(30), created_by_name: "Alex Morgan", updated_at: daysAgo(6), updated_by_name: "Alex Morgan",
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
    parts: (["time", "power", "screen_lock", "explorer", "wallpaper", "hardening", "restrictions", "password_policy", "features_services", "registry", "script"] as PartType[])
      .map((type, i) => ({ id: 51 + i, type, settings: acme[type]!, has_password: false, secret_version: 0 })),
    revision: 1, created_at: daysAgo(15), created_by_name: "Priya Shah", updated_at: daysAgo(15), updated_by_name: "Priya Shah",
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
    { revision: 2, parts: [rp(21, "browser", browserSettings)], note: "Edge too", changed_at: daysAgo(6), changed_by_name: "Alex Morgan" },
    { revision: 1, parts: [rp(21, "browser", browserSettingsChromeOnly)], note: null, changed_at: daysAgo(30), changed_by_name: "Alex Morgan" },
  ]],
  [3, [{ revision: 1, parts: [rp(31, "taskbar", records[2]!.parts[0]!.settings)], note: null, changed_at: daysAgo(18), changed_by_name: "Marcus Lee" }]],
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
function partLabel(p: { type: string; settings: Record<string, any> }): string {
  if (p.type === "wifi") return String(p.settings.ssid);
  if (p.type === "registry") return `${p.settings.hive === "user" ? "HKCU" : "HKLM"}\\${p.settings.values?.[0]?.path ?? ""}`;
  if (p.type === "script") return String(p.settings.detect ?? "").split("\n")[0]!.replace(/^#\s*/, "") || "Check and fix script";
  return LABELS[p.type] ?? p.type;
}

/** The conflict keys a part sets (agent protocol 16.2 to 16.4). */
function keysOf(p: Part): string[] {
  if (p.type === "wifi") return [`wifi:${String(p.settings.ssid).toLowerCase()}`];
  if (p.type === "taskbar" || p.type === "explorer") return Object.keys(p.settings.values ?? {}).map((k) => `${p.type}:${k}`);
  if (p.type === "registry") return (p.settings.values as { path: string; name: string }[]).map((v) => `registry:${p.settings.hive === "user" ? "hku" : "hklm"}:${v.path}|${v.name}`.toLowerCase());
  if (p.type === "script") return [`script:${p.id}`];
  if (p.type === "features_services") return [...(p.settings.features ?? []).map((f: any) => `feature:${f.name.toLowerCase()}`), ...(p.settings.services ?? []).map((x: any) => `service:${x.name.toLowerCase()}`)];
  if (p.type !== "browser") return Object.keys(p.settings).filter((k) => !["skip_admins", "on_domain"].includes(k)).map((k) => `${p.type}:${k}`);
  const all = p.settings.browsers as string[];
  return (p.settings.policies as { name: string; browsers?: string[] }[]).flatMap((x) => (x.browsers?.length ? x.browsers : all).map((b) => `${b}:${x.name}`));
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
    const parts = rec.parts.map((part) => {
      const skipped: string[] = [];
      const by: Taken[] = [];
      for (const k of keysOf(part)) {
        const winner = taken.get(k.toLowerCase());
        if (winner) { skipped.push(k); by.push({ key: k, configuration_id: winner.id, name: winner.name }); }
      }
      return { part, skipped, by };
    });
    // A bundle's own parts never share a key, so its keys are taken only after all its parts are checked.
    for (const p of rec.parts) for (const k of keysOf(p)) if (!taken.has(k.toLowerCase())) taken.set(k.toLowerCase(), rec);
    out.push({ rec, sources: item.sources, parts });
  }
  return out;
}

function partState(d: DemoDevice, rec: Rec, part: Part, allSkipped: boolean, index: number) {
  const user = d.last_user ?? `${d.hostname.slice(0, 3)}\\user`;
  const base = {
    part_id: part.id, type: part.type, label: partLabel(part),
    detail: null as string | null, warnings: [] as string[], keys: [] as { key: string; state: string; detail: string }[],
    users: [] as { sid: string; account: string; state: string; detail: string }[],
    applied_at: daysAgo(2 + (d.id % 5)) as string | null, checked_at: minutesAgo(5 + (d.id % 50)) as string | null, drift_corrections: 0, last_drift_at: null as string | null,
  };
  if (allSkipped) return { ...base, state: "overridden", applied_at: null, checked_at: null, detail: "A stronger configuration sets everything this part sets." };
  if (!d.online) return { ...base, state: "pending", detail: "The device is offline; it applies the current revision when it reconnects.", checked_at: hoursAgo(26) };
  if (part.type === "wifi") {
    if (d.device_type !== "laptop" && rec.id === 1) return { ...base, state: "not_applicable", detail: "This device has no Wi-Fi adapter." };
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
    return { ...base, state: "applied", keys: [{ key: "hardening:netbios_off", state: "applied", detail: "2 network adapters" }] };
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
  if (part.type === "wallpaper" && d.id % 5 === 1) {
    return { ...base, state: "waiting_download", detail: "Downloading acme-lock.jpg (2.1 MB) from the library.", applied_at: null };
  }
  if (part.type !== "taskbar" && part.type !== "explorer" && part.type !== "wallpaper") return { ...base, state: "applied" };
  // Taskbar, File Explorer, and the desktop background: the signed-in user has it; every third device has a second user who has not signed in since.
  const users = [{ sid: `S-1-5-21-3141592653-589793238-462643383-${1100 + d.id}`, account: user, state: "applied", detail: "" }];
  if (d.id % 3 === 0) users.push({ sid: `S-1-5-21-3141592653-589793238-462643383-${1200 + d.id}`, account: `${d.hostname.slice(0, 3)}\\temp.staff`, state: "waiting_sign_in", detail: "" });
  const waiting = users.some((u) => u.state === "waiting_sign_in");
  const drift = part.id === 43 && d.id % 2 === 0;
  return {
    ...base, users, state: waiting ? "waiting_sign_in" : "applied", detail: waiting ? `1 of ${users.length} users waits for sign-in` : null,
    drift_corrections: drift ? 2 : 0, last_drift_at: drift ? daysAgo(1) : null,
    ...(part.type === "explorer" && d.id % 2 === 1 ? { warnings: ["Gallery and the right-click menu change after File Explorer restarts or the user signs in again."] } : {}),
  };
}

const ORDER = ["failed", "unsupported", "waiting_secret", "waiting_download", "waiting_restart", "pending", "removing", "waiting_sign_in", "applied", "overridden", "not_applicable"];
const worst = (states: string[]) => states.reduce((a, b) => (ORDER.indexOf(b) < ORDER.indexOf(a) ? b : a), "not_applicable");

/** Every device a configuration applies to: its worst part state and a row per part. */
function deviceRows(r: Rec) {
  const rows: Record<string, any>[] = [];
  const perClient = new Map<number, number>();
  for (const d of devices) {
    const hit = resolved(d).find((x) => x.rec.id === r.id);
    if (!hit) continue;
    const index = perClient.get(d.client_id) ?? 0;
    perClient.set(d.client_id, index + 1);
    const parts = hit.parts.map(({ part, skipped, by }) => ({
      ...partState(d, r, part, skipped.length > 0 && skipped.length === keysOf(part).length, index), skipped_keys: skipped, overridden_by: by,
    }));
    rows.push({
      device_id: d.id, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, online: d.online, agent_supported: true,
      sources: hit.sources, state: worst(parts.map((p) => p.state)), revision: d.online ? r.revision : Math.max(1, r.revision - 1), parts,
    });
  }
  return rows;
}

const group = (s: string) => (s === "applied" ? "applied" : s === "failed" ? "failed" : ["pending", "waiting_sign_in", "waiting_secret", "waiting_download", "waiting_restart", "removing"].includes(s) ? "waiting" : "other");

const partRow = (p: Part) => ({
  id: p.id, type: p.type, settings: p.settings, secret_fields: p.type === "wifi" ? ["password"] : [],
  has_secrets: p.type === "wifi" ? { password: p.has_password } : {}, secret_version: p.secret_version,
});

function row(r: Rec, clientId?: number | null) {
  const counts = { applied: 0, waiting: 0, failed: 0, other: 0 };
  for (const d of deviceRows(r)) if (!clientId || d.client_id === clientId) counts[group(d.state) as keyof typeof counts]++;
  return {
    id: r.id, name: r.name, description: r.description, all_clients: r.all_clients,
    clients: r.client_ids.map((id) => ({ id, name: CLIENT_NAMES[id] ?? `Client ${id}` })), device_class: r.device_class,
    parts: r.parts.map(partRow), types: TYPES.filter((t) => r.parts.some((p) => p.type === t)),
    revision: r.revision, used_by_count: policiesListing(r.id).length, devices: counts, failed: counts.failed,
    created_at: r.created_at, created_by_name: r.created_by_name, updated_at: r.updated_at, updated_by_name: r.updated_by_name,
  };
}

const recOf = (id: string) => {
  const r = records.find((x) => String(x.id) === id);
  if (!r) throw new DemoError(404, "configuration not found", "not_found");
  return r;
};

/** The parts list of a POST or PATCH, checked as the server does, built on the stored parts it names by id. */
function partsOf(body: Record<string, any>, current: Part[]): { parts: Part[]; secretChanged: Set<number> } {
  const list = body.parts as { id?: number; type: PartType; settings: Record<string, any>; secrets?: { password?: string } }[] | undefined;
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
    const old = p.id ? current.find((x) => x.id === p.id) : undefined;
    if (p.id && !old) throw new DemoError(400, `parts: part ${p.id} is not in this configuration`, "bad_request");
    if (old && old.type !== p.type) throw new DemoError(400, "parts: the type of a part cannot change", "bad_request");
    const part: Part = old ? { ...old, settings: p.settings } : { id: newId(), type: p.type, settings: p.settings, has_password: false, secret_version: 0 };
    if (p.type === "wifi") {
      if (p.settings.security === "open") part.has_password = false;
      else if (p.secrets?.password) { part.has_password = true; part.secret_version++; secretChanged.add(part.id); }
      else if (!part.has_password) throw new DemoError(400, `parts: ${p.settings.ssid}: secrets.password: required`, "invalid");
    }
    return part;
  });
  return { parts, secretChanged };
}

function list(ctx: Ctx) {
  const q = ctx.query;
  const clientId = q.get("client_id") ? Number(q.get("client_id")) : null;
  let rows = records.filter((r) => !clientId || r.all_clients || r.client_ids.includes(clientId)).map((r) => row(r, clientId));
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

export function register() {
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
      created_at: now, created_by_name: "Alex Morgan", updated_at: now, updated_by_name: "Alex Morgan",
    };
    records.push(r);
    revisions.set(r.id, [{ revision: 1, parts: snapshot(parts, secretChanged), note: null, changed_at: now, changed_by_name: "Alex Morgan" }]);
    return row(r);
  });
  on("PATCH", "/rmm/configurations/:id", (c) => {
    const r = recOf(c.params.id!);
    const b = (c.body ?? {}) as Record<string, any>;
    if ("name" in b && !String(b.name ?? "").trim()) throw new DemoError(400, "name is required", "bad_request");
    let changed = false;
    if ("parts" in b) {
      const { parts, secretChanged } = partsOf(b, r.parts);
      changed = secretChanged.size > 0 || JSON.stringify(parts.map((p) => [p.id, p.settings])) !== JSON.stringify(r.parts.map((p) => [p.id, p.settings]));
      r.parts = parts;
      if (changed) {
        r.revision++;
        revisions.get(r.id)?.unshift({ revision: r.revision, parts: snapshot(parts, secretChanged), note: b.note ?? null, changed_at: new Date().toISOString(), changed_by_name: "Alex Morgan" });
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
      if (p.type === "wifi" && p.settings.security !== "open" && !now?.has_password) {
        throw new DemoError(400, `${p.settings.ssid}: secrets.password: required (the network has no stored password)`, "invalid");
      }
      return now ? { ...now, settings: p.settings, has_password: p.type === "wifi" && p.settings.security !== "open" && now.has_password } : { id: newId(), type: p.type, settings: p.settings, has_password: false, secret_version: 0 };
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
    if (state) rows = rows.filter((d) => group(d.state) === state);
    const text = (c.query.get("q") ?? "").trim().toLowerCase();
    if (text) rows = rows.filter((d) => String(d.device_name).toLowerCase().includes(text));
    const rank = { failed: 0, waiting: 1, applied: 2, other: 3 } as Record<string, number>;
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
  on("POST", "/rmm/configurations/:id/policies", () => { throw notSaved(); });
  on("DELETE", "/rmm/configurations/:id/policies/:policyId", () => { throw notSaved(); });
  get("/rmm/devices/:id/configurations", (c) => {
    const d = devices.find((x) => String(x.id) === c.params.id);
    if (!d) throw new DemoError(404, "device not found", "not_found");
    const items = resolved(d).map((x) => {
      const r = x.rec;
      const one = deviceRows(r).find((y) => y.device_id === d.id)!;
      return { configuration_id: r.id, name: r.name, state: one.state, revision: one.revision, current_revision: r.revision, sources: one.sources, parts: one.parts };
    });
    return { supported: true, items, reported_at: d.online ? minutesAgo(4) : hoursAgo(26) };
  });
}
